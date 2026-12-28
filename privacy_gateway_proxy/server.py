"""Starlette application that pseudonymizes requests and restores responses."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, suppress
from contextvars import Context, ContextVar
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import parse_qsl, unquote

import anyio.lowlevel
import httpx
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from privacy_gateway.audit import RequestAuditLog, error_code
from privacy_gateway.locations import refuse_remote_location
from privacy_gateway.model import ConfigError, LeakageError
from privacy_gateway.windows_acl import refuse_if_open, refuse_open_folder
from privacy_gateway_proxy import audit_trail, tool_policy
from privacy_gateway_proxy.session_key import is_valid_key, session_key_for
from privacy_gateway_proxy.settings import (
    UNCHECKED_BLOCK,
    ProxySettings,
    audit_dir_for,
    check_bind,
    is_loopback,
    is_normal_path,
)
from privacy_gateway_proxy.transform import TextRef

TRANSFORMED_PATHS = {"/v1/messages", "/v1/messages/count_tokens"}
CLIENT_QUERY = "beta=true"  # sent by Claude Code with every request
QUERY_NAMES = frozenset({"beta", "limit", "before_id", "after_id"})
QUERY_VALUE_RE = re.compile(r"[A-Za-z0-9_.:-]{0,128}")
CONTENT_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
AUTH_HEADER = "x-pgw-auth"
MAX_BODY_BYTES = ProxySettings.max_body_bytes
RETRY_AFTER_S = "10"
CLIENT_CLOSED = 499
REFUSAL_WINDOW_S = 60.0
PROXY_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
REQUEST_DROP_HEADERS = {
    "host",
    "content-length",
    "connection",
    "transfer-encoding",
    "accept-encoding",
    "x-pgw-session",
    AUTH_HEADER,
    "cookie",
    "forwarded",
    "x-real-ip",
    "via",
}
REQUEST_DROP_PREFIXES = ("x-forwarded-",)
UNSCANNED_HEADERS = frozenset({"x-api-key", "authorization"})
UUID_HEADERS = frozenset({"x-claude-code-session-id", "x-client-request-id"})
UUID_RE = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
RESPONSE_DROP_HEADERS = {"content-length", "content-encoding", "transfer-encoding", "connection"}
UPSTREAM_TIMEOUT = httpx.Timeout(600.0, connect=10.0)
SESSION_CACHE_SIZE = 64
STOP_WAIT_S = 10.0
DEBUG_FILE_MODE = 0o600
DEBUG_FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
LOGGED_SEGMENTS = 2
ID_SEGMENT_RE = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
# Path segments the logs may show: the API version and the route words of the Anthropic API.
ROUTE_WORDS = frozenset(
    {
        "v1", "messages", "count_tokens", "batches", "results", "cancel", "models", "files",
        "content", "skills", "versions", "complete", "health",
    }
)
# A skill version is a microsecond timestamp; only there a number segment is not scanned.
SKILL_VERSION_RE = re.compile(r"/v1/skills/[^/]+/versions/(?:1[5-9]|2[01])\d{14}")
ERROR_TYPES = frozenset(
    {
        "invalid_request_error", "authentication_error", "billing_error", "permission_error",
        "not_found_error", "request_too_large", "rate_limit_error", "api_error",
        "overloaded_error", "timeout_error",
    }
)
MAX_ERROR_BODY = 64 * 1024
PURGE_RETRY_S = 60.0
AUDIT_JOBS = 64
_claim = threading.Lock()


_transform: Any
_stream_restorer_factory: Any

try:
    from privacy_gateway_proxy import transform as _transform
except ImportError:
    _transform = None

try:
    from privacy_gateway_proxy.streaming import StreamRestorer as _stream_restorer_factory
except ImportError:
    _stream_restorer_factory = None


def create_app(settings: ProxySettings, gateway: Any, client: httpx.AsyncClient | None = None):
    """Build the proxy application for one gateway and one upstream client."""
    check_bind(settings)
    upstream = client if client is not None else httpx.AsyncClient(timeout=UPSTREAM_TIMEOUT)
    sessions = _Sessions()
    slots = asyncio.Semaphore(settings.max_concurrent)
    # The only thread that touches gateway sessions, `sessions` and the vault.
    worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pgw-worker")
    # Writes the audit lines of the event loop. Each write makes some forty system calls, and next
    # to a running check every one of them waits for the interpreter lock. It gets value-free
    # arguments only. Never shut down: the end of the process waits for its queue.
    # `audit_room` bounds that queue. Who finds no room waits with its lines, none is dropped.
    audit_room = asyncio.Semaphore(AUDIT_JOBS)
    work = _Work(gateway)
    auditor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pgw-audit")
    _refuse_locations(settings, gateway)
    trail = RequestAuditLog(audit_dir_for(settings))
    refusals = RefusalThrottle()
    tool_trail = RequestAuditLog(audit_dir_for(settings), prefix=tool_policy.AUDIT_PREFIX)
    tool_policy.check_settings(
        settings.tool_restore_rules, settings.tool_restore_on_deny, _known_classes(gateway)
    )

    async def health(request: Request) -> Response:
        return JSONResponse({"status": "ok"})

    purging: asyncio.Task[None] | None = None

    async def purge_later() -> None:
        while sessions.unpurged:
            await asyncio.sleep(PURGE_RETRY_S)
            with suppress(RuntimeError):  # still locked, or the shutdown has begun
                await _in_worker(worker, _purge_left, gateway, sessions)

    async def proxy(request: Request) -> Response:
        nonlocal purging
        held = _HeldAudit(auditor, audit_room, work)
        line = _RequestLine(trail)
        started = time.perf_counter()
        token = _held.set(held)
        try:
            return await _dispatch(
                request, settings, gateway, upstream, sessions, line, tool_trail, slots, refusals,
                worker,
            )
        except BaseException:
            held.add(line.write_missing, short_path(request.scope["path"]), started)
            raise
        finally:
            _held.reset(token)
            if sessions.unpurged and (purging is None or purging.done()):
                purging = asyncio.create_task(purge_later())
            await held.flush()

    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        try:
            yield
        finally:
            work.stopping = True
            if purging is not None:
                purging.cancel()
            await _stop_worker(worker, gateway, sessions, work)

    app = Starlette(
        routes=[
            Route("/health", health, methods=["GET"]),
            Route("/{path:path}", proxy, methods=PROXY_METHODS),
        ],
        middleware=[Middleware(_CountedRequests, work=work)],
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.gateway = gateway
    app.state.client = upstream
    app.state.sessions = sessions
    app.state.worker = worker
    app.state.trail = trail
    app.state.refusals = refusals
    _redact_access_log()
    with _claim:  # last, so a failed start claims nothing; one worker thread owns the vault
        if getattr(gateway, "_vault", None) is not None or getattr(gateway, "_served", False):
            raise ConfigError(
                "this gateway has an open vault or serves another app, pass a new gateway"
            )
        gateway._served = True
    return app


class _Sessions(OrderedDict[str, Any]):
    """The cached sessions by key, and the ids of request sessions the vault did not purge yet."""

    def __init__(self) -> None:
        super().__init__()
        self.unpurged: list[str] = []


class _Work:
    """What still runs. The gateway is free once its vault is closed and no request is open."""

    def __init__(self, gateway: Any) -> None:
        self._gateway = gateway
        self.requests = 0
        self.writes = 0
        self.stopping = False
        self.closed = False

    def settle(self) -> None:
        """Free the gateway once; the last request (event loop) or the close (worker) does it."""
        with _claim:
            if self.closed and not self.requests and self._gateway is not None:
                self._gateway._served = False
                self._gateway = None


class _CountedRequests:
    """Counts each request until its answer is sent and audited; refuses new ones at the end."""

    def __init__(self, app: Any, work: _Work) -> None:
        self._app = app
        self._work = work

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        # as the route: any other method on /health is an ordinary request
        health = scope["type"] == "http" and scope["path"] == "/health"
        if scope["type"] != "http" or (health and scope["method"] in ("GET", "HEAD")):
            await self._app(scope, receive, send)
            return
        if self._work.stopping:
            _warn_refused(503, scope["path"])
            answer = _error("privacy_gateway_busy", "the proxy is shutting down", 503)
            await answer(scope, receive, send)
            return
        self._work.requests += 1
        try:
            await self._app(scope, receive, send)
        finally:
            self._work.requests -= 1
            self._work.settle()


class _RequestLine:
    """The request log for one request; both threads see here whether its line was tried."""

    def __init__(self, trail: RequestAuditLog) -> None:
        self._trail = trail
        self.key = "-"
        self.streaming = False
        self.tried = False

    def write(self, event: str, fields: dict[str, object]) -> None:
        self.tried = True
        self._trail.write(event, fields)

    def write_missing(self, path: str, started: float) -> None:
        """The line of a request that was cancelled or failed before it had one."""
        if not self.tried:
            _record(self, self.key, path, self.streaming, started, "error", "ok", [], None)


class _HeldAudit:
    """Audit writes of one request, finished by the audit thread before its answer goes on.

    Holds bound log methods with value-free arguments, never a session or a mapping.
    """

    def __init__(self, auditor: ThreadPoolExecutor, room: asyncio.Semaphore, work: _Work) -> None:
        self._auditor = auditor
        self._room = room
        self._work = work
        self._writes: list[Callable[[], Any]] = []

    def add(self, write: Callable[..., Any], *args: Any, **fields: Any) -> None:
        self._writes.append(partial(write, *args, **fields))

    async def flush(self) -> None:
        """Every line is tried once. A cancelled request still waits for the end of its writes."""
        writes, self._writes = self._writes, []
        if not writes:
            return

        def run() -> int:
            failed = 0
            for write in writes:
                try:
                    write()
                except Exception:  # noqa: BLE001 - only counted, its text may quote content
                    failed += 1
            return failed

        async def in_turn() -> int:
            async with self._room:
                # an empty context: from Python 3.14 on a thread may inherit the one of a request
                return await asyncio.wrap_future(self._auditor.submit(Context().run, run))

        cancelled: asyncio.CancelledError | None = None
        self._work.writes += len(writes)
        writing = asyncio.create_task(in_turn())
        # Starlette ends a stream through anyio, which cancels again on every turn of the loop
        with anyio.CancelScope(shield=True):
            while not writing.done():
                try:
                    await asyncio.wait([writing])
                except asyncio.CancelledError as exc:
                    cancelled = exc
        self._work.writes -= len(writes)
        failed = writing.result()
        if failed:
            logging.getLogger("privacy_gateway_proxy").warning("audit writes failed: %d", failed)
        if cancelled is not None:
            raise cancelled
        if failed:
            raise RuntimeError("audit line not written")
        # a cancellation the shield kept away: nothing more is sent
        await anyio.lowlevel.checkpoint_if_cancelled()


# set while the event loop handles a request; a job in the worker thread does not see it
_held: ContextVar[_HeldAudit | None] = ContextVar("pgw_held_audit", default=None)


def _write_audit(write: Callable[..., Any], *args: Any, **fields: Any) -> None:
    held = _held.get()
    if held is None:
        write(*args, **fields)
    else:
        held.add(write, *args, **fields)


def _error_codes(exc: BaseException) -> str:
    """The code of an error and of those it hides: a failed purge must not hide an audit line."""
    codes = [error_code(exc)]
    while (exc := exc.__context__) is not None:
        codes.append(error_code(exc))
    return " after ".join(codes)


async def _in_worker(worker: ThreadPoolExecutor, job: Callable[..., Any], *args: Any) -> Any:
    """Run `job` in the worker thread; a cancelled caller still waits until its turn has ended.

    So the slot it frees afterwards is no longer in use, neither by the job nor in the queue.
    A job that fails is reported by a fixed code only, because the text may quote content.
    """
    cancelled: asyncio.CancelledError | None = None

    def unless_cancelled() -> tuple[Any, str | None]:
        try:
            return (job(*args) if cancelled is None else None), None
        except Exception as exc:  # noqa: BLE001 - by code only
            return None, _error_codes(exc)

    # an empty context: from Python 3.14 on a thread may inherit the one of a request
    future = asyncio.wrap_future(worker.submit(Context().run, unless_cancelled))
    while not future.done():
        try:
            await asyncio.wait([future])
        except asyncio.CancelledError as exc:
            cancelled = exc
    result, error = future.result()
    if cancelled is not None:
        if error is not None:  # nobody else sees it, and it may be an audit line not written
            logging.getLogger("privacy_gateway_proxy").warning(
                "job of a cancelled caller failed: %s", error
            )
        raise cancelled
    if error is not None:
        raise RuntimeError(f"check failed: {error}")
    return result


async def _stop_worker(
    worker: ThreadPoolExecutor, gateway: Any, sessions: _Sessions, work: _Work
) -> None:
    """Close the vault in the thread that opened it, after the queued jobs, and end the thread.

    Then wait for the open requests. What is left after STOP_WAIT_S is reported, and the wait goes
    on: uvicorn ends the process by signal as soon as this returns, whatever a thread still writes.
    """

    def close() -> str | None:
        left = None
        try:
            _purge_left(gateway, sessions)
        except Exception as exc:  # noqa: BLE001 - by code only, its text may quote content
            left = f"{len(sessions.unpurged)} sessions not purged at shutdown: {error_code(exc)}"
        try:
            gateway.close()
        except Exception as exc:  # noqa: BLE001 - by code only, its text may quote content
            return f"vault not closed at shutdown: {error_code(exc)}"
        work.closed = True
        work.settle()
        return left

    loop = asyncio.get_running_loop()
    deadline = loop.time() + STOP_WAIT_S
    closing = asyncio.wrap_future(worker.submit(close))
    worker.shutdown(wait=False)  # queued jobs still run, new ones are refused
    done, _ = await asyncio.wait([closing], timeout=STOP_WAIT_S)
    error = closing.result() if done else "vault not closed at shutdown: still checking"
    if error is not None:
        logging.getLogger("privacy_gateway_proxy").warning("%s", error)
    while work.requests and loop.time() < deadline:
        await asyncio.sleep(0.05)
    if work.requests:
        logging.getLogger("privacy_gateway_proxy").warning(
            "shutdown: still open: %d requests, %d audit writes not confirmed",
            work.requests, work.writes,
        )
    while work.requests or not closing.done():
        await asyncio.sleep(0.05)


class RefusalThrottle:
    """At most one audit line per key and `window_s`; the refusals in between are only counted.

    shortcut: the count after the last line of a flood shows only with the next refusal of the
    same key and is lost on restart; flush it on a timer if that ever matters.
    """

    def __init__(self, window_s: float = REFUSAL_WINDOW_S) -> None:
        self.window_s = window_s
        self.clock: Callable[[], float] = time.monotonic
        self._last: dict[tuple[str, str], float] = {}
        self._suppressed: dict[tuple[str, str], int] = {}

    def admit(self, key: tuple[str, str]) -> int | None:
        """The count of refusals skipped since the last line, or None when this one is skipped."""
        now = self.clock()
        last = self._last.get(key)
        if last is not None and now - last < self.window_s:
            self._suppressed[key] = self._suppressed.get(key, 0) + 1
            return None
        self._last[key] = now
        return self._suppressed.pop(key, 0)


def _refuse_locations(settings: ProxySettings, gateway: Any) -> None:
    """Stop the start: a log refused at its first write is refused after the request."""
    config = getattr(gateway, "config", None)
    core_log = getattr(getattr(config, "audit", None), "path", None)
    vault = getattr(config, "vault", None)
    requests = Path(audit_dir_for(settings))
    private = [requests, core_log, settings.debug_dir]
    private += [getattr(vault, "db_path", None), getattr(vault, "key_file", None)]
    for path in private:
        if path is not None:
            refuse_remote_location(Path(path))
    refuse_open_folder(requests, *requests.glob("*.jsonl"))
    if core_log is not None:
        refuse_open_folder(Path(core_log).parent, Path(core_log))
    if settings.debug_dir is not None:
        refuse_open_folder(settings.debug_dir)


class _QueryRedactingFilter(logging.Filter):
    """Cuts the query string off the request line of the uvicorn access log."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            record.args = (*args[:2], short_path(args[2].partition("?")[0]), *args[3:])
        return True


def short_path(path: str) -> str:
    """The first two segments plus `/…` when more follow; a segment outside ROUTE_WORDS as `…`."""
    if path in TRANSFORMED_PATHS:
        return path
    segments = path.split("/")
    kept = [
        segment if not segment or segment in ROUTE_WORDS else "…"
        for segment in segments[: LOGGED_SEGMENTS + 1]
    ]
    return "/".join(kept) + ("/…" if len(segments) > LOGGED_SEGMENTS + 1 else "")


def _redact_access_log() -> None:
    # httpx logs every upstream request with its full URL (path IDs, query) at INFO.
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(item, _QueryRedactingFilter) for item in access.filters):
        access.addFilter(_QueryRedactingFilter())


async def _dispatch(
    request: Request,
    settings: ProxySettings,
    gateway: Any,
    client: httpx.AsyncClient,
    sessions: _Sessions,
    trail: RequestAuditLog,
    tool_trail: RequestAuditLog,
    slots: asyncio.Semaphore,
    refusals: RefusalThrottle,
    worker: ThreadPoolExecutor,
) -> Response:
    """Auth, size limit and admission; the request holds a slot until its upstream call starts."""
    logged = _normal_path(request) or "-"
    if is_loopback(settings.listen_host) and not _host_allowed(request.headers.get("host", "")):
        return _denied(
            gateway, request, settings, trail, refusals, logged, "host_refused",
            "privacy_gateway_forbidden", "host header is not loopback", 403,
        )
    if not _authorized(request, settings):
        reason = "auth_invalid" if request.headers.get(AUTH_HEADER) else "auth_missing"
        return _denied(
            gateway, request, settings, trail, refusals, logged, reason,
            "privacy_gateway_unauthorized", "missing or wrong auth token", 401,
        )
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > settings.max_body_bytes:
        return _too_large(gateway, request, settings, trail, logged)
    try:
        await asyncio.wait_for(slots.acquire(), settings.admission_wait_s)
    except TimeoutError:
        response = _refused(
            gateway, request, settings, trail, logged, "privacy_gateway_busy",
            "too many requests in progress, retry later", 503,
        )
        response.headers["retry-after"] = RETRY_AFTER_S
        return response
    released = False

    def release_slot() -> None:
        nonlocal released
        if not released:
            released = True
            slots.release()

    try:
        try:
            raw = await _read_body(request, settings.max_body_bytes, settings.admission_wait_s)
        except ClientDisconnect:
            return _disconnected(gateway, request, settings, trail, logged)
        except TimeoutError:
            return _refused(
                gateway, request, settings, trail, logged, "privacy_gateway_request_timeout",
                "request body stalled", 408,
            )
        if raw is None:
            return _too_large(gateway, request, settings, trail, logged)
        return await _admitted(
            request, raw, settings, gateway, client, sessions, trail, tool_trail, release_slot,
            worker,
        )
    finally:
        release_slot()


async def _client_gone(request: Request) -> bool:
    """True when the client closed; the first probe resumes reading, the loop turn reads EOF."""
    if await request.is_disconnected():
        return True
    await asyncio.sleep(0)
    return await request.is_disconnected()


async def _read_body(request: Request, limit: int, idle_s: float) -> bytes | None:
    """The body, or None past `limit` bytes (chunked too); TimeoutError after `idle_s` silence."""
    chunks: list[bytes] = []
    size = 0
    loop = asyncio.get_running_loop()
    async with asyncio.timeout(idle_s) as deadline:
        async for chunk in request.stream():
            deadline.reschedule(loop.time() + idle_s)
            size += len(chunk)
            if size > limit:
                return None
            chunks.append(chunk)
    return b"".join(chunks)


async def _admitted(
    request: Request,
    raw: bytes,
    settings: ProxySettings,
    gateway: Any,
    client: httpx.AsyncClient,
    sessions: _Sessions,
    trail: RequestAuditLog,
    tool_trail: RequestAuditLog,
    release_slot: Callable[[], None],
    worker: ThreadPoolExecutor,
) -> Response:
    path = _normal_path(request)
    if path is None:
        return _rejected(
            gateway, request, settings, trail, "-", "request path is not in normal form", 400
        )
    if not _query_allowed(request.url.query):
        return _malformed(gateway, settings, trail, path, "query string is not allowed")
    in_query = request.url.query and await _in_worker(
        worker, _query_findings, request, gateway, sessions, settings
    )
    if in_query:
        return _malformed(gateway, settings, trail, path, _query_message(in_query))
    if not (request.method == "POST" and path in TRANSFORMED_PATHS):
        key = session_key_for(request.headers, None, settings)
        if key is not None and not is_valid_key(key):
            return _session_refused(gateway, settings, trail, short_path(path))
        blocked, header_hits = await _in_worker(
            worker, _passthrough_findings, request, gateway, sessions, key, settings
        )
        if blocked:
            return _malformed(
                gateway, settings, trail, short_path(path),
                f"request path contains sensitive data ({blocked})",
            )
        if header_hits:
            return _headers_blocked(gateway, settings, trail, short_path(path), header_hits)
    if request.method in CONTENT_METHODS:
        if request.method == "POST" and path in TRANSFORMED_PATHS:
            if request.headers.get("content-encoding"):
                return _rejected(
                    gateway, request, settings, trail, path,
                    "request body is not a transformable JSON object",
                )
            body = _parse_json(raw)
            if not isinstance(body, dict):
                return _malformed(
                    gateway, settings, trail, path, "request body must be a JSON object"
                )
            problem = _shape_error(body)
            if problem is not None:
                return _malformed(gateway, settings, trail, path, problem)
            return await _transformed(
                request, body, settings, gateway, client, sessions, trail, tool_trail,
                release_slot, worker,
            )
        if path not in settings.passthrough_paths:
            return _rejected(
                gateway, request, settings, trail, path,
                "request method or path is not allowed",
            )
    elif raw:
        return _rejected(
            gateway, request, settings, trail, path, "request must not carry a body"
        )
    release_slot()
    trail.tried = True  # a forwarded request that is not transformed has no line
    return await _passthrough(request, raw, settings, client)


def _passthrough_findings(
    request: Request,
    gateway: Any,
    sessions: _Sessions,
    key: str | None,
    settings: ProxySettings,
) -> tuple[str, list[audit_trail.Hit]]:
    """What blocks a request that is not transformed: classes in its path, hits in its headers."""
    blocked = _path_findings(request, gateway, sessions, key)
    if blocked:
        return blocked, []
    headers = _request_headers(request.headers, None, settings)
    session, release = _request_session(gateway, sessions, key)
    try:
        return "", _header_hits(headers, session, settings)
    finally:
        release()


def _path_findings(
    request: Request, gateway: Any, sessions: _Sessions, key: str | None
) -> str:
    """Classes found in the decoded path segments by the read-only scan, comma-joined."""
    path = unquote(request.url.path)
    segments = path.split("/")
    version = len(segments) - 1 if SKILL_VERSION_RE.fullmatch(path) else -1
    leaves = [
        TextRef(("path", index), segment)
        for index, segment in enumerate(segments)
        if segment and ID_SEGMENT_RE.fullmatch(segment) is None and index != version
    ]
    leaves.extend(_query_leaves(request))
    return _scan_classes(leaves, gateway, sessions, key)


def _query_leaves(request: Request) -> list[TextRef]:
    return [
        TextRef(("query", index), value)
        for index, (_, value) in enumerate(parse_qsl(request.url.query, keep_blank_values=True))
        if value
    ]


def _query_findings(
    request: Request, gateway: Any, sessions: _Sessions, settings: ProxySettings
) -> str:
    """Classes found in the query values, for every method and path."""
    leaves = _query_leaves(request)
    if not leaves:
        return ""
    key = session_key_for(request.headers, None, settings)
    return _scan_classes(leaves, gateway, sessions, key if key and is_valid_key(key) else None)


def _scan_classes(
    leaves: list[TextRef], gateway: Any, sessions: _Sessions, key: str | None
) -> str:
    session, release = _request_session(gateway, sessions, key)
    try:
        hits = audit_trail.scan(session, leaves) or []
    finally:
        release()
    return _class_names(hits)


def _class_names(hits: list[audit_trail.Hit]) -> str:
    return ", ".join(sorted({hit.data_class for hit in hits}))


def _query_allowed(query: str) -> bool:
    """True for no query, or only known parameter names with plain identifier-like values."""
    if not query:
        return True
    for pair in query.split("&"):
        name, _, value = pair.partition("=")
        if name not in QUERY_NAMES or QUERY_VALUE_RE.fullmatch(value) is None:
            return False
    return True


def _shape_error(body: dict) -> str | None:
    check = getattr(_transform, "request_shape_error", None)
    return check(body) if check is not None else None


def _authorized(request: Request, settings: ProxySettings) -> bool:
    if not settings.auth_token:
        return True
    given = request.headers.get(AUTH_HEADER, "").encode("utf-8")
    return hmac.compare_digest(given, settings.auth_token.encode("utf-8"))


def _normal_path(request: Request) -> str | None:
    """The request path when raw and decoded form agree and are normal, else None."""
    raw_path = request.scope.get("raw_path")
    raw = raw_path.decode("latin-1") if raw_path else request.url.path
    path = request.url.path
    return path if raw == path and is_normal_path(path) else None


async def _transformed(
    request: Request,
    body: dict,
    settings: ProxySettings,
    gateway: Any,
    client: httpx.AsyncClient,
    sessions: _Sessions,
    trail: RequestAuditLog,
    tool_trail: RequestAuditLog,
    release_slot: Callable[[], None],
    worker: ThreadPoolExecutor,
) -> Response:
    path = request.url.path
    key = session_key_for(request.headers, body, settings)
    if key is not None and not is_valid_key(key):
        return _session_refused(gateway, settings, trail, path)
    label = key if key is not None else f"request-{secrets.token_hex(8)}"
    trail.key, trail.streaming = label, body.get("stream") is True

    def check() -> Response | _Checked:
        session, release = _request_session(gateway, sessions, key)
        try:
            return _check(request, body, settings, gateway, session, label, trail)
        finally:
            release()  # the answer is restored from the snapshot, not from the vault

    checked = await _in_worker(worker, check)
    if isinstance(checked, Response):
        return checked
    return await _forward(request, checked, settings, gateway, client, tool_trail, release_slot)


class _Checked(NamedTuple):
    """A request the worker cleared for the upstream, and all that its answer needs."""

    key: str
    payload: bytes
    headers: dict[str, str]
    session: Any  # a snapshot: the live session may hold unconfirmed tokens of a later request
    fields: int
    streaming: bool
    started: float
    record: Callable[..., str]


def _check(
    request: Request,
    body: dict,
    settings: ProxySettings,
    gateway: Any,
    session: Any,
    key: str,
    trail: RequestAuditLog,
) -> Response | _Checked:
    """Pseudonymize and rescan one request in the worker, as one job.

    Split in two, another request of the same session could teach it a value in between.
    """
    started = time.perf_counter()
    path = request.url.path
    streaming = body.get("stream") is True
    include_system = settings.transform_system
    notice = settings.placeholder_notice
    fields = _field_count(body, include_system)
    recorder = audit_trail.Recorder(session)
    checked = audit_trail.checked_refs(_transform, body, include_system, notice)

    def record(verdict: str, leakage: str, **parts: Any) -> str:
        return _record(
            trail, key, path, streaming, started, verdict, leakage, checked, recorder, **parts
        )

    try:
        new_body, fields = _transform.pseudonymize_request(
            body,
            recorder,
            include_system=include_system,
            notice=notice,
        )
    except LeakageError as exc:
        _audit(gateway, key, path, fields, session, "failed", streaming, started, include_system)
        unchecked = audit_trail.unchecked_refs(_transform, body, include_system)
        observed = audit_trail.scan(session, audit_trail.unchecked_leaves(unchecked))
        record("blocked", "fail", unchecked=unchecked, observed=observed)
        if settings.debug_originals:
            _debug_dump(settings, key, body, "-FAILED-original")
        return _leak_response(exc)

    payload = json.dumps(new_body).encode("utf-8")
    unchecked = audit_trail.unchecked_refs(_transform, new_body, include_system)
    rescan = audit_trail.rescan_body(session, new_body, checked, settings.rescan_budget_s)
    outcome = {
        "unchecked": unchecked, "observed": rescan.hits, "payload": payload, "rescan": rescan
    }
    if rescan.reason == audit_trail.TIMEOUT:
        _audit(gateway, key, path, fields, session, "failed", streaming, started, include_system)
        record("error", "ok", **outcome)
        return _error("privacy_gateway_timeout", "rescan exceeded its time budget", 503)
    blocking = rescan.blocking
    if not blocking and settings.unchecked_fields == UNCHECKED_BLOCK:
        blocking = audit_trail.unchecked_blocking(rescan.hits, new_body, include_system)
    if blocking:
        _audit(gateway, key, path, fields, session, "failed", streaming, started, include_system)
        record("blocked", "ok", **outcome)
        return _leak_response(LeakageError(audit_trail.as_leaks(blocking)))

    forwarded = _request_headers(request.headers, len(payload), settings)
    header_hits = _header_hits(forwarded, session, settings)
    # the query again, now with what this body and requests since the first scan taught the session
    query = [] if request.url.query == CLIENT_QUERY else _query_leaves(request)
    query_hits = audit_trail.scan(session, query) or []
    if header_hits or query_hits:
        _audit(gateway, key, path, fields, session, "failed", streaming, started, include_system)
        hits = [*rescan.hits, *header_hits, *query_hits]
        record("blocked", "ok", **{**outcome, "rescan": audit_trail.Rescan("findings", hits)})
        if header_hits:
            return _leak_response(LeakageError(audit_trail.as_leaks(header_hits)))
        return _error("invalid_request_error", _query_message(_class_names(query_hits)), 400)

    _debug_dump(settings, key, new_body)
    return _Checked(
        key, payload, forwarded, session.snapshot(), fields, streaming, started,
        partial(record, **outcome),
    )


async def _forward(
    request: Request,
    checked: _Checked,
    settings: ProxySettings,
    gateway: Any,
    client: httpx.AsyncClient,
    tool_trail: RequestAuditLog,
    release_slot: Callable[[], None],
) -> Response:
    """Send a checked request and restore its answer."""
    path = request.url.path
    key, payload, forwarded, session, fields, streaming, started, record = checked
    include_system = settings.transform_system
    held = _held.get()
    hold_audit = getattr(session, "hold_audit", None)
    restores = hold_audit() if hold_audit is not None else None
    try:
        upstream_request = client.build_request(
            "POST",
            _upstream_url(request, settings),
            content=payload,
            headers=forwarded,
        )
    except UnicodeEncodeError:
        record("error", "ok")
        return _unencodable_header()
    release_slot()
    if await _client_gone(request):
        _audit(
            gateway, key, path, fields, session, "rejected", streaming, started, include_system
        )
        record("error", "ok")
        _warn_refused(CLIENT_CLOSED, path)
        return _error("privacy_gateway_disconnected", "client closed the connection", CLIENT_CLOSED)
    try:
        response = await client.send(upstream_request, stream=True)
    except httpx.HTTPError as exc:
        _audit(
            gateway, key, path, fields, session, "upstream_error", streaming, started,
            include_system,
        )
        record("error", "ok")
        return _upstream_error(exc)

    try:
        _audit(gateway, key, path, fields, session, "ok", streaming, started, include_system)
        request_id = record("ok", "ok", upstream_status=response.status_code)
        await held.flush()
    except BaseException:
        await response.aclose()
        raise
    headers = _response_headers(response.headers)
    if response.status_code >= 400:
        try:
            raw_body = await response.aread()
        finally:
            await response.aclose()
        logging.getLogger("privacy_gateway_proxy").warning(
            "upstream %s on %s: %s",
            response.status_code,
            short_path(path),
            _error_type(raw_body),
        )
        return Response(raw_body, status_code=response.status_code, headers=headers)
    lenient = _LenientSession(session)
    guard = tool_policy.ToolGuard(
        settings.tool_restore_rules,
        settings.tool_restore_on_deny,
        _entries(session),
        streaming=streaming,
    )

    def audit_restores() -> None:
        if restores:
            held.add(restores.flush)

    tools_held = 0

    def audit_tools() -> None:
        nonlocal tools_held
        if len(guard.entries) > tools_held:
            fields = guard.audit_fields(request_id, tools_held)
            held.add(tool_trail.write, tool_policy.AUDIT_EVENT, fields)
            tools_held = len(guard.entries)

    if streaming:
        restorer = _stream_restorer_factory(lenient.restore_text, guard)
        return _UpstreamStream(
            response,
            _restored_stream(response, restorer, held, audit_restores, audit_tools),
            status_code=response.status_code,
            headers=headers,
        )
    try:
        raw_body = await response.aread()
    finally:
        await response.aclose()
    data = _parse_json(raw_body)
    if not isinstance(data, dict):
        return Response(raw_body, status_code=response.status_code, headers=headers)
    try:
        restored = guard.restore_response(_transform.restore_response(data, lenient))
    finally:
        audit_restores()
        audit_tools()
    if guard.blocked:
        return _error(tool_policy.ERROR_TYPE, guard.message(), 422)
    return JSONResponse(restored, status_code=response.status_code, headers=headers)


class _LenientSession:
    """A session whose restore leaves unknown tokens standing instead of failing."""

    def __init__(self, session: Any) -> None:
        self._session = session

    def pseudonymize_many(self, texts: list[str]) -> list[str]:
        return self._session.pseudonymize_many(texts)

    def restore_text(self, text: str) -> str:
        return self._session.restore(text, mode="lenient").text


async def _passthrough(
    request: Request, raw: bytes, settings: ProxySettings, client: httpx.AsyncClient
) -> Response:
    try:
        upstream_request = client.build_request(
            request.method,
            _upstream_url(request, settings),
            content=raw or None,
            headers=_request_headers(request.headers, len(raw) if raw else None, settings),
        )
    except UnicodeEncodeError:
        return _unencodable_header()
    try:
        response = await client.send(upstream_request, stream=True)
    except httpx.HTTPError as exc:
        return _upstream_error(exc)
    return _UpstreamStream(
        response,
        _forwarded_stream(response),
        status_code=response.status_code,
        headers=_response_headers(response.headers),
    )


class _UpstreamStream(StreamingResponse):
    """A streamed answer that closes its upstream even when the client left before the start."""

    def __init__(self, upstream: httpx.Response, content: Any, **options: Any) -> None:
        super().__init__(content, **options)
        self._upstream = upstream

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            try:
                await self.body_iterator.aclose()  # its last audit lines belong to this request
            finally:
                await self._upstream.aclose()


async def _restored_stream(
    response: httpx.Response,
    restorer: Any,
    held: _HeldAudit,
    audit_restores: Callable[[], None],
    audit_tools: Callable[[], None],
) -> AsyncIterator[bytes]:
    """Restore piece by piece; the audit lines of a piece are on disk before it is sent."""
    try:
        async for chunk in _raw_chunks(response):
            restored = restorer.feed(chunk)
            audit_restores()
            audit_tools()
            await held.flush()
            if restored:
                yield restored
            if getattr(restorer, "closed", False):
                break
        tail = restorer.finish()
        audit_restores()
        audit_tools()
        await held.flush()
        if tail:
            yield tail
    finally:
        try:
            audit_restores()
            audit_tools()
            await held.flush()
        finally:
            await response.aclose()


async def _forwarded_stream(response: httpx.Response) -> AsyncIterator[bytes]:
    try:
        async for chunk in _raw_chunks(response):
            yield chunk
    finally:
        await response.aclose()


USAGE_COUNTERS = frozenset(
    {
        "input_tokens",
        "output_tokens",
        "cache_creation_input_tokens",
        "cache_read_input_tokens",
    }
)


def _log_usage(chunk: bytes) -> None:
    if b'"message_start"' not in chunk:
        return
    usage = None
    for line in chunk.splitlines():
        if not line.startswith(b"data:") or b'"message_start"' not in line:
            continue
        try:
            event = json.loads(line[5:])
        except (ValueError, RecursionError):
            return
        message = event.get("message") if isinstance(event, dict) else None
        usage = message.get("usage") if isinstance(message, dict) else None
        break
    if isinstance(usage, dict):
        counters = {
            k: v for k, v in usage.items() if type(v) is int and k in USAGE_COUNTERS
        }
        logging.getLogger("privacy_gateway_proxy").info("upstream usage %s", counters)


async def _raw_chunks(response: httpx.Response) -> AsyncIterator[bytes]:
    if response.is_stream_consumed:
        yield await response.aread()
        return
    async for chunk in response.aiter_bytes():
        _log_usage(chunk)
        yield chunk


def _purge_left(gateway: Any, sessions: _Sessions) -> None:
    """Purge the request sessions an earlier attempt left behind; runs in the worker."""
    while sessions.unpurged:
        gateway.vault.purge(sessions.unpurged[0])
        sessions.unpurged.pop(0)


def _request_session(
    gateway: Any, sessions: _Sessions, key: str | None
) -> tuple[Any, Callable[[], None]]:
    """The cached session of a key, or, without a key, a new session only for this request.

    The second item purges that request session from the vault; it does nothing for a key.
    """
    with suppress(Exception):  # tried again later, this request does not depend on it
        _purge_left(gateway, sessions)
    if key is not None:
        return _session_for(gateway, sessions, key), _keep
    try:
        session = gateway.session()
    except Exception:
        left = getattr(gateway, "_unpurged", [])
        sessions.unpurged.extend(left)
        left.clear()
        raise
    released = False

    def release() -> None:
        nonlocal released
        if released:
            return
        released = True
        purge = getattr(getattr(gateway, "vault", None), "purge", None)
        session_id = getattr(session, "session_id", None)
        if purge is not None and session_id:
            try:
                purge(session_id)
            except Exception:
                sessions.unpurged.append(session_id)
                raise

    return session, release


def _keep() -> None:
    """Release of a keyed session: it stays for the next request of that conversation."""


def _session_for(gateway: Any, sessions: _Sessions, key: str) -> Any:
    session = sessions.pop(key, None)
    if session is None:
        session = gateway.session(key)
    sessions[key] = session
    while len(sessions) > SESSION_CACHE_SIZE:
        sessions.popitem(last=False)
    return session


def _entries(session: Any) -> Any:
    entries = getattr(session, "entries", None)
    return entries() if callable(entries) else {}


def _known_classes(gateway: Any) -> Any:
    registry = getattr(getattr(gateway, "config", None), "registry", None)
    return None if registry is None else {item.name for item in registry}


def _field_count(body: dict, include_system: bool) -> int:
    collect = getattr(_transform, "collect_request_texts", None)
    if collect is None:
        return 0
    return len(collect(body, include_system=include_system))


def _debug_dump(settings: ProxySettings, session_key: str, body: dict, suffix: str = "") -> None:
    directory = settings.debug_dir
    if directory is None:
        return
    refuse_remote_location(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(directory, 0o700)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%f")
    name = f"{stamp}-{audit_trail.audit_id(session_key)}{suffix}.json"
    descriptor = os.open(directory / name, DEBUG_FILE_FLAGS, DEBUG_FILE_MODE)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        refuse_if_open(descriptor, directory / name)
        json.dump(body, handle, ensure_ascii=False)


def _parse_json(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def _upstream_url(request: Request, settings: ProxySettings) -> str:
    url = f"{settings.upstream_base_url.rstrip('/')}{request.url.path}"
    query = request.url.query
    return f"{url}?{query}" if query else url


def _request_headers(
    headers: Mapping[str, str], content_length: int | None, settings: ProxySettings
) -> dict[str, str]:
    dropped = REQUEST_DROP_HEADERS | {settings.header_name.lower()}
    forwarded = {
        name: value
        for name, value in headers.items()
        if name.lower() not in dropped and not name.lower().startswith(REQUEST_DROP_PREFIXES)
    }
    forwarded["accept-encoding"] = "identity"
    if content_length is not None:
        forwarded["content-length"] = str(content_length)
    return forwarded


def _header_hits(
    forwarded: Mapping[str, str], session: Any, settings: ProxySettings
) -> list[audit_trail.Hit]:
    """Findings of a blocking class in the values of the forwarded headers.

    The upstream credentials (`x-api-key`, `authorization`) are not scanned, nor the client's
    session and request id headers when they hold a plain UUID; with `PGW_PROXY_UNCHECKED_FIELDS=allow`
    nothing is scanned. Headers are addressed by position, never by name.
    """
    if settings.unchecked_fields != UNCHECKED_BLOCK:
        return []
    leaves = [
        TextRef(("headers", index), value)
        for index, (name, value) in enumerate(forwarded.items())
        if name.lower() not in UNSCANNED_HEADERS and not _known_header(name, value)
    ]
    hits = audit_trail.scan(session, leaves) or []
    return [hit for hit in hits if hit.data_class in audit_trail.UNCHECKED_BLOCKING_CLASSES]


def _known_header(name: str, value: str) -> bool:
    return name.lower() in UUID_HEADERS and UUID_RE.fullmatch(value) is not None


def _headers_blocked(
    gateway: Any,
    settings: ProxySettings,
    trail: RequestAuditLog,
    path: str,
    hits: list[audit_trail.Hit],
) -> Response:
    """Refuse a forwarded request whose headers carry sensitive data, without an upstream call."""
    started = time.perf_counter()
    _audit(gateway, "-", path, 0, None, "failed", False, started, settings.transform_system)
    rescan = audit_trail.Rescan("findings", hits, hits)
    _record(trail, "-", path, False, started, "blocked", "ok", [], None, rescan=rescan)
    return _leak_response(LeakageError(audit_trail.as_leaks(hits)))


def _response_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {
        name: value
        for name, value in headers.items()
        if name.lower() not in RESPONSE_DROP_HEADERS
    }


def _host_allowed(value: str) -> bool:
    host = value.strip().lower()
    if host.startswith("["):
        host = f"{host.partition(']')[0]}]"
    else:
        host = host.partition(":")[0]
    return is_loopback(host)


def _unencodable_header() -> Response:
    """400 without the exception text, which would quote a character of the header value."""
    return _error("privacy_gateway_request", "a request header cannot be encoded", 400)


def _error(kind: str, message: str, status: int) -> Response:
    return JSONResponse(
        {"type": "error", "error": {"type": kind, "message": message}}, status_code=status
    )


def _rejected(
    gateway: Any,
    request: Request,
    settings: ProxySettings,
    trail: RequestAuditLog,
    path: str,
    message: str,
    status: int = 422,
    kind: str = "privacy_gateway_rejected",
    refused: dict[str, object] | None = None,
) -> Response:
    """Refuse a request the proxy must not forward, without an upstream call."""
    path = short_path(path)
    started = time.perf_counter()
    _audit(gateway, "-", path, 0, None, "rejected", False, started, settings.transform_system)
    _record(trail, "-", path, False, started, "error", "ok", [], None, refused=refused)
    return _error(kind, message, status)


def _denied(
    gateway: Any,
    request: Request,
    settings: ProxySettings,
    trail: RequestAuditLog,
    refusals: RefusalThrottle,
    path: str,
    reason: str,
    kind: str,
    message: str,
    status: int,
) -> Response:
    """A 401/403 before the body is read; logs only a fixed reason, never a header value."""
    group = path if path in TRANSFORMED_PATHS else "other"
    suppressed = refusals.admit((reason, group))
    if suppressed is None:
        return _error(kind, message, status)
    _warn_refused(status, path)
    refused = {"status": status, "reason": reason, "method": request.method,
               "suppressed": suppressed}
    return _rejected(gateway, request, settings, trail, path, message, status, kind, refused)


def _refused(
    gateway: Any,
    request: Request,
    settings: ProxySettings,
    trail: RequestAuditLog,
    path: str,
    kind: str,
    message: str,
    status: int,
) -> Response:
    """A `_rejected` answer plus a value-free journal line, since the audit verdict is `error`."""
    _warn_refused(status, path)
    return _rejected(gateway, request, settings, trail, path, message, status, kind)


def _warn_refused(status: int, path: str) -> None:
    logging.getLogger("privacy_gateway_proxy").warning(
        "refused %s on %s before the upstream call", status, short_path(path)
    )


def _too_large(
    gateway: Any, request: Request, settings: ProxySettings, trail: RequestAuditLog, path: str
) -> Response:
    return _refused(
        gateway, request, settings, trail, path, "privacy_gateway_too_large",
        "request body is too large", 413,
    )


def _disconnected(
    gateway: Any, request: Request, settings: ProxySettings, trail: RequestAuditLog, path: str
) -> Response:
    return _refused(
        gateway, request, settings, trail, path, "privacy_gateway_disconnected",
        "client closed the connection", CLIENT_CLOSED,
    )


def _malformed(
    gateway: Any, settings: ProxySettings, trail: RequestAuditLog, path: str, message: str
) -> Response:
    """Refuse a request of unexpected form with an Anthropic-style 400 and a `blocked` audit line."""
    path = short_path(path)
    started = time.perf_counter()
    _audit(gateway, "-", path, 0, None, "rejected", False, started, settings.transform_system)
    _record(trail, "-", path, False, started, "blocked", "ok", [], None)
    return _error("invalid_request_error", message, 400)


def _query_message(classes: str) -> str:
    return f"query string contains sensitive data ({classes})"


def _session_refused(
    gateway: Any, settings: ProxySettings, trail: RequestAuditLog, path: str
) -> Response:
    """Refuse a request whose session key is unusable; the key itself is never logged."""
    path = short_path(path)
    started = time.perf_counter()
    _audit(gateway, "-", path, 0, None, "rejected", False, started, settings.transform_system)
    _record(trail, "-", path, False, started, "error", "ok", [], None)
    return _error("privacy_gateway_session", "session key has an unusable form", 400)


def _error_type(raw_body: bytes) -> str:
    """The `error.type` of an upstream error body when it is a known Anthropic type, else `-`."""
    if len(raw_body) > MAX_ERROR_BODY:
        return "-"
    try:
        error = json.loads(raw_body).get("error")
    except (ValueError, AttributeError, RecursionError):
        return "-"
    kind = error.get("type") if isinstance(error, dict) else None
    return kind if isinstance(kind, str) and kind in ERROR_TYPES else "-"


def _leak_response(exc: LeakageError) -> Response:
    classes = sorted({leak.data_class for leak in exc.leaks if leak.data_class})
    message = (
        f"fail-closed: {len(exc.leaks)} potential leak(s) "
        f"(classes: {', '.join(classes) or 'none'})"
    )
    return _error("privacy_gateway_leak", message, 422)


def _upstream_error(exc: httpx.HTTPError) -> Response:
    return _error(
        "privacy_gateway_upstream", f"upstream request failed: {type(exc).__name__}", 502
    )


def _record(
    trail: RequestAuditLog,
    session_key: str,
    path: str,
    streaming: bool,
    started: float,
    verdict: str,
    leakage: str,
    checked: list[Any],
    recorder: audit_trail.Recorder | None,
    *,
    unchecked: list[Any] | None = None,
    observed: list[Any] | None = None,
    payload: bytes | None = None,
    rescan: audit_trail.Rescan | None = None,
    upstream_status: int | None = None,
    refused: dict[str, object] | None = None,
) -> str:
    fields = audit_trail.entry(
        session_key=session_key,
        path=path,
        streaming=streaming,
        duration_ms=int((time.perf_counter() - started) * 1000),
        verdict=verdict,
        checked=checked,
        findings=recorder.findings if recorder is not None else [],
        unchecked=unchecked or [],
        observed=observed,
        leakage=leakage,
        payload=payload,
        rescan=rescan if rescan is not None else audit_trail.Rescan("skipped"),
        failed_index=recorder.failed_index if recorder is not None else None,
        failed_leaks=recorder.failed_leaks if recorder is not None else None,
        upstream_status=upstream_status,
        refused=refused,
    )
    _write_audit(trail.write, "proxy_request", fields)
    return str(fields["request_id"])


def _audit(
    gateway: Any,
    session_key: str,
    path: str,
    fields: int,
    session: Any,
    leakage: str,
    streaming: bool,
    started: float,
    system_transformed: bool,
) -> None:
    event = getattr(getattr(gateway, "audit", None), "proxy_request", None)
    if event is None:
        return
    _write_audit(
        event,
        path=path,
        fields=fields,
        tokens=_token_count(session),
        leakage=leakage,
        streaming=streaming,
        duration_ms=int((time.perf_counter() - started) * 1000),
        system_transformed=system_transformed,
    )


def _token_count(session: Any) -> int:
    entries = getattr(session, "entries", None)
    return len(entries()) if entries is not None else 0
