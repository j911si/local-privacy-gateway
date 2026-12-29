"""Detection runs in one worker thread, the event loop keeps answering (synthetic data only)."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import json
import re
import sqlite3
import threading
import time
import traceback
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from privacy_gateway import Gateway
from privacy_gateway import api as core
from privacy_gateway import audit as audit_module
from privacy_gateway.model import ConfigError, Leak, LeakageError, VaultError
from privacy_gateway.vault import Vault
from privacy_gateway_proxy import server, tool_policy
from privacy_gateway_proxy.server import create_app as real_create_app
from privacy_gateway_proxy.settings import ProxySettings

from . import test_tool_restore_policy as policy
from ._send import IBAN, MAIL, UPSTREAM, entries

WAIT_S = 10
HOLD = "haltepunkt"
OTHER_MAIL = "max.muster@firma-test.de"
OTHER_IBAN = "DE02120300000000202051"
KEY_A = "0b1c2d3e-5f6a-4b7c-8d9e-0a1b2c3d4e5f"
KEY_B = "1c2d3e4f-6a7b-4c8d-9e0f-1a2b3c4d5e6f"
IBAN_TOKEN = re.compile(r"<IBAN_\d{3}>")
MAIL_TOKEN = re.compile(r"<EMAIL_\d{3}>")


class Hold:
    """A call the worker cannot finish before the test opens it; it never waits forever."""

    def __init__(self) -> None:
        self.entered = threading.Event()
        self.gate = threading.Event()
        self.opened: bool | None = None

    def block(self) -> None:
        if self.entered.is_set():
            return
        self.entered.set()
        self.opened = self.gate.wait(WAIT_S)

    async def reached(self) -> None:
        async with asyncio.timeout(2 * WAIT_S):
            while not self.entered.is_set():
                await asyncio.sleep(0.01)


class Call:
    """One request driven over raw ASGI, so a streamed answer is visible while it runs."""

    def __init__(
        self,
        app: Any,
        body: dict | None,
        key: str | None = None,
        method: str = "POST",
        path: str = "/v1/messages",
        query: str = "",
        extra: tuple[tuple[bytes, bytes], ...] = (),
    ) -> None:
        self._parts: asyncio.Queue[bytes] = asyncio.Queue()
        self._body = json.dumps(body).encode() if body is not None else b""
        self._delivered = False
        self.status: int | None = None
        self.data = b""
        headers = [(b"host", b"127.0.0.1:8787"), (b"content-type", b"application/json"), *extra]
        if key is not None:
            headers.append((b"x-pgw-session", key.encode()))
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": method, "scheme": "http", "path": path, "raw_path": path.encode(),
            "root_path": "", "query_string": query.encode(), "headers": headers,
            "server": ("127.0.0.1", 8787), "client": ("127.0.0.1", 50000),
        }
        self.task = asyncio.create_task(app(scope, self._receive, self._send))

    async def _receive(self) -> dict:
        if self._delivered:
            await asyncio.Event().wait()
        self._delivered = True
        return {"type": "http.request", "body": self._body, "more_body": False}

    async def _send(self, message: dict) -> None:
        if message["type"] == "http.response.start":
            self.status = message["status"]
        elif message.get("body"):
            self.data += message["body"]
            self._parts.put_nowait(message["body"])

    async def part(self) -> str:
        return (await asyncio.wait_for(self._parts.get(), 2 * WAIT_S)).decode()

    async def done(self) -> Call:
        await asyncio.wait_for(self.task, 3 * WAIT_S)
        return self

    @property
    def text(self) -> str:
        return self.data.decode()


class Upstream:
    """Keeps what it received; answers with the user text it got, or as `reply` says."""

    def __init__(self) -> None:
        self.sent: list[str] = []
        self.reply: Callable[[str], Any] | None = None

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(request.content.decode())
        reply = self.reply(self.sent[-1]) if self.reply is not None else None
        if reply is not None:
            return await reply
        text = json.loads(request.content)["messages"][0]["content"] if request.content else "ok"
        return httpx.Response(200, json={"content": [{"type": "text", "text": text}]})


@pytest.fixture
def gateway(monkeypatch: pytest.MonkeyPatch) -> Iterator[Gateway]:
    monkeypatch.setenv("PGW_SKIP_USER_CONFIG", "1")
    with Gateway() as instance:
        yield instance


@pytest.fixture
def hold() -> Iterator[Hold]:
    held = Hold()
    yield held
    held.gate.set()


@pytest.fixture
def seen(gateway: Gateway, monkeypatch: pytest.MonkeyPatch, hold: Hold) -> list[str]:
    """Every text the detection got; one that contains HOLD blocks at its first run."""
    texts: list[str] = []
    run = gateway._pipeline.run

    def holding(text: str, *args: Any) -> Any:
        texts.append(text)
        if HOLD in text:
            hold.block()
        return run(text, *args)

    monkeypatch.setattr(gateway._pipeline, "run", holding)
    return texts


def _app(gateway: Gateway, upstream: Upstream, tmp_path: Path, **overrides: Any) -> Any:
    settings = ProxySettings(
        upstream_base_url=UPSTREAM, audit_dir=tmp_path / "audit", placeholder_notice=False,
        **overrides,
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
    return server.create_app(settings, gateway, client=client)


def _body(text: str, **extra: Any) -> dict[str, Any]:
    return {
        "model": "claude-x", "max_tokens": 16,
        "messages": [{"role": "user", "content": text}], **extra,
    }


def _delta(text: str) -> bytes:
    data = {
        "type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text},
    }
    return f"event: content_block_delta\ndata: {json.dumps(data)}\n\n".encode()


async def _logged(caplog: pytest.LogCaptureFixture, text: str) -> None:
    async with asyncio.timeout(WAIT_S):
        while text not in caplog.text:
            await asyncio.sleep(0.01)


def stored_sessions(gateway: Gateway) -> int:
    """Counted over a connection of its own: the proxy's belongs to its worker thread."""
    with Gateway(gateway.config) as reader:
        return len(reader.vault.list_sessions())


@pytest.mark.asyncio
async def test_health_and_another_stream_go_on_while_a_request_is_checked(
    gateway: Gateway, tmp_path: Path, hold: Hold, seen: list[str]
) -> None:
    pieces: asyncio.Queue[bytes | None] = asyncio.Queue()
    upstream = Upstream()

    async def stream() -> AsyncIterator[bytes]:
        while (piece := await pieces.get()) is not None:
            yield piece

    async def streamed() -> httpx.Response:
        return httpx.Response(
            200, content=stream(), headers={"content-type": "text/event-stream"}
        )

    upstream.reply = lambda sent: streamed() if '"stream"' in sent else None
    app = _app(gateway, upstream, tmp_path)
    answer = Call(app, _body(f"Konto {IBAN}", stream=True), KEY_A)
    pieces.put_nowait(_delta("eins <IBAN_001> "))
    assert IBAN in await answer.part()

    large = Call(app, _body(f"{HOLD} {MAIL}"), KEY_B)
    await hold.reached()
    health = await Call(app, None, method="GET", path="/health").done()
    pieces.put_nowait(_delta("zwei <IBAN_001> "))
    second = await answer.part()
    hold.gate.set()
    pieces.put_nowait(None)
    await answer.done()
    await large.done()

    assert hold.opened is True  # False: /health and the stream came only after the check
    assert health.status == 200
    assert "zwei" in second and IBAN in second
    assert large.status == 200 and MAIL in large.text


@pytest.mark.asyncio
async def test_two_requests_of_one_session_do_not_interleave(
    gateway: Gateway, tmp_path: Path, hold: Hold, seen: list[str]
) -> None:
    upstream = Upstream()
    app = _app(gateway, upstream, tmp_path)
    one = Call(app, _body(f"{HOLD} erstens {MAIL} und {IBAN}"), KEY_A)
    await hold.reached()
    two = Call(app, _body(f"zweitens {MAIL} und {OTHER_IBAN}"), KEY_A)
    for _ in range(20):
        await asyncio.sleep(0)
    hold.gate.set()
    await one.done()
    await two.done()

    order = [
        name for text in seen for name in ("erstens", "zweitens") if name in text
    ]
    assert order == sorted(order) and {"erstens", "zweitens"} == set(order)
    first, second = sorted(upstream.sent, key=lambda sent: "zweitens" in sent)
    assert MAIL_TOKEN.findall(first) == MAIL_TOKEN.findall(second) != []
    (iban_one,), (iban_two,) = IBAN_TOKEN.findall(first), IBAN_TOKEN.findall(second)
    assert iban_one != iban_two
    assert MAIL in one.text and IBAN in one.text and OTHER_IBAN not in one.text
    assert MAIL in two.text and OTHER_IBAN in two.text and IBAN not in two.text


@pytest.mark.asyncio
async def test_a_cancelled_request_keeps_its_slot_until_its_check_ends(
    gateway: Gateway, tmp_path: Path, hold: Hold, seen: list[str]
) -> None:
    upstream = Upstream()
    app = _app(gateway, upstream, tmp_path, max_concurrent=1, admission_wait_s=0.2)
    gone = Call(app, _body(f"{HOLD} {MAIL}"))
    await hold.reached()
    gone.task.cancel()
    busy = await Call(app, _body("hallo"), KEY_A).done()
    still_held = not gone.task.done()
    during = stored_sessions(gateway)
    hold.gate.set()
    with pytest.raises(asyncio.CancelledError):
        await gone.done()
    after = stored_sessions(gateway)
    later = await Call(app, _body("hallo"), KEY_A).done()

    assert hold.opened is True
    assert busy.status == 503
    assert still_held
    assert (during, after) == (1, 0)
    assert later.status == 200
    assert len(upstream.sent) == 1 and MAIL not in upstream.sent[0]


@pytest.mark.asyncio
async def test_a_leak_in_one_conversation_leaves_the_other_alone(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold, seen: list[str]
) -> None:
    check = core.check_leakage

    def leaking(text: str, *args: Any, **kwargs: Any) -> Any:
        if "undicht" in text:
            raise LeakageError([Leak("known_value", "EMAIL", 0, 1)])
        return check(text, *args, **kwargs)

    monkeypatch.setattr(core, "check_leakage", leaking)
    upstream = Upstream()
    app = _app(gateway, upstream, tmp_path)
    leak = Call(app, _body(f"{HOLD} undicht {MAIL}"), KEY_A)
    await hold.reached()
    fine = Call(app, _body(f"dicht {OTHER_MAIL}"), KEY_B)
    for _ in range(20):
        await asyncio.sleep(0)
    hold.gate.set()
    await leak.done()
    await fine.done()

    assert leak.status == 422
    assert MAIL not in leak.text and OTHER_MAIL not in leak.text
    assert fine.status == 200
    assert OTHER_MAIL in fine.text and MAIL not in fine.text
    assert len(upstream.sent) == 1
    assert "undicht" not in upstream.sent[0] and OTHER_MAIL not in upstream.sent[0]


@pytest.mark.asyncio
async def test_an_exception_in_the_check_sends_nothing_and_frees_the_slot(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = gateway._pipeline.run
    reached: list[bool] = []

    def broken(text: str, *args: Any) -> Any:
        if "defekt" in text:
            reached.append(True)
            raise RuntimeError("synthetic")
        return run(text, *args)

    monkeypatch.setattr(gateway._pipeline, "run", broken)
    upstream = Upstream()
    app = _app(gateway, upstream, tmp_path, max_concurrent=1, admission_wait_s=0.2)
    failed = Call(app, _body(f"defekt {MAIL}"))
    with pytest.raises(RuntimeError, match="check failed: RuntimeError") as caught:
        await failed.done()
    assert "synthetic" not in "".join(traceback.format_exception(caught.value))
    left = stored_sessions(gateway)
    later = await Call(app, _body("hallo"), KEY_A).done()

    assert reached
    assert failed.status == 500
    assert MAIL not in failed.text
    assert left == 0
    assert later.status == 200
    assert len(upstream.sent) == 1 and "hallo" in upstream.sent[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("stream", [False, True])
async def test_an_answer_does_not_use_the_unconfirmed_tokens_of_a_later_request(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold, stream: bool
) -> None:
    check = core.check_leakage

    def holding(text: str, *args: Any, **kwargs: Any) -> Any:
        if HOLD in text:  # the new token is in the session here, but not confirmed
            hold.block()
        return check(text, *args, **kwargs)

    monkeypatch.setattr(core, "check_leakage", holding)
    received, answer_now = asyncio.Event(), asyncio.Event()
    upstream = Upstream()

    async def late() -> httpx.Response:
        received.set()
        await answer_now.wait()
        text = f"{MAIL_TOKEN.findall(upstream.sent[0])[0]} <IBAN_001>"
        if stream:
            return httpx.Response(200, content=_delta(text))
        return httpx.Response(200, json={"content": [{"type": "text", "text": text}]})

    upstream.reply = lambda sent: late() if "frueh" in sent else None
    app = _app(gateway, upstream, tmp_path)
    early = Call(app, _body(f"frueh {MAIL}", stream=stream), KEY_A)
    await asyncio.wait_for(received.wait(), 2 * WAIT_S)
    later = Call(app, _body(f"{HOLD} {IBAN}"), KEY_A)
    await hold.reached()
    answer_now.set()
    await early.done()
    hold.gate.set()
    await later.done()

    assert hold.opened is True
    assert MAIL in early.text
    assert IBAN not in early.text and "<IBAN_001>" in early.text
    assert IBAN in later.text


@pytest.mark.asyncio
async def test_every_vault_access_of_the_proxy_is_in_one_worker_thread(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    threads: dict[str, set[int]] = {}

    def recorded(name: str, method: Callable[..., Any]) -> Callable[..., Any]:
        def call(*args: Any, **kwargs: Any) -> Any:
            threads.setdefault(name, set()).add(threading.get_ident())
            return method(*args, **kwargs)

        return call

    names = [
        "__init__", "create_session", "get_or_create_session", "find_session", "max_counters",
        "revision", "delete_tokens", "append_surface_forms", "store", "confirm_tokens", "load",
        "purge",
    ]
    for name in names:
        monkeypatch.setattr(Vault, name, recorded(name, getattr(Vault, name)))
    app = _app(gateway, Upstream(), tmp_path)
    calls = [
        Call(app, _body(f"Konto {IBAN}"), KEY_A),
        Call(app, _body(f"Konto {IBAN}")),
        Call(app, _body(f"Konto {IBAN}", stream=True), KEY_A),
        Call(app, _body(f"Konto {IBAN}", stream=True)),
        Call(app, _body("hallo", x_extra={"note": IBAN})),
        Call(app, _body("hallo"), KEY_B, query="beta=true"),
        Call(app, None, method="GET", path="/v1/models", query="limit=5"),
        Call(app, None, KEY_A, method="GET", path=f"/v1/files/{MAIL}"),
    ]
    statuses = [(await call.done()).status for call in calls]

    assert statuses == [200, 200, 200, 200, 422, 200, 200, 400]
    used = set().union(*threads.values())
    assert {"__init__", "create_session", "get_or_create_session", "store", "purge"} <= set(threads)
    assert len(used) == 1
    assert threading.get_ident() not in used


@pytest.mark.asyncio
async def test_the_shutdown_finishes_the_cleanup_and_ends_the_worker(
    gateway: Gateway, tmp_path: Path
) -> None:
    app = _app(gateway, Upstream(), tmp_path)
    async with app.router.lifespan_context(app):
        call = await Call(app, _body(f"Konto {IBAN}", stream=True)).done()

    assert call.status == 200
    assert stored_sessions(gateway) == 0
    assert gateway._vault is None  # closed in the thread that opened it
    with pytest.raises(RuntimeError):
        app.state.worker.submit(print)


@pytest.mark.asyncio
async def test_a_check_that_outlasts_the_shutdown_still_purges_and_closes_the_vault(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold, seen: list[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(server, "STOP_WAIT_S", 0.05)
    app = _app(gateway, Upstream(), tmp_path)
    lifespan = app.router.lifespan_context(app)
    await lifespan.__aenter__()
    call = Call(app, _body(f"{HOLD} {MAIL}"))
    await hold.reached()
    stopping = asyncio.create_task(lifespan.__aexit__(None, None, None))
    await _logged(caplog, "shutdown: still open: 1 requests")
    still_checking = not call.task.done() and not stopping.done()
    during = stored_sessions(gateway)
    hold.gate.set()
    await call.done()
    await stopping

    assert hold.opened is True
    assert still_checking
    assert (during, stored_sessions(gateway)) == (1, 0)
    assert gateway._vault is None


@pytest.mark.asyncio
async def test_nothing_is_checked_or_reopened_once_the_shutdown_has_begun(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold, seen: list[str]
) -> None:
    upstream = Upstream()
    app = _app(gateway, upstream, tmp_path)
    scan = server._query_findings

    def holding(*args: Any) -> str:
        hold.block()
        return scan(*args)

    monkeypatch.setattr(server, "_query_findings", holding)
    lifespan = app.router.lifespan_context(app)
    await lifespan.__aenter__()
    call = Call(app, _body(f"Konto {IBAN}"), query="beta=true")
    await hold.reached()
    stopping = asyncio.create_task(lifespan.__aexit__(None, None, None))
    for _ in range(20):
        await asyncio.sleep(0)
    hold.gate.set()  # the next job of this request would come behind the close
    with pytest.raises(RuntimeError, match="shutdown"):
        await call.done()
    await stopping
    app.state.worker.shutdown()

    assert hold.opened is True
    assert call.status == 500
    assert upstream.sent == []
    assert gateway._vault is None
    assert stored_sessions(gateway) == 0


def test_a_failed_close_after_the_shutdown_is_not_logged_with_its_text(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(server, "STOP_WAIT_S", 0.05)

    def broken() -> None:
        hold.block()
        raise ValueError(f"synthetic {MAIL}")

    app = _app(gateway, Upstream(), tmp_path)
    monkeypatch.setattr(gateway, "close", broken)

    async def serve() -> None:
        lifespan = app.router.lifespan_context(app)
        await lifespan.__aenter__()
        stopping = asyncio.create_task(lifespan.__aexit__(None, None, None))
        await _logged(caplog, "still checking")
        hold.gate.set()
        await stopping

    loop = asyncio.new_event_loop()
    loop.run_until_complete(serve())
    loop.close()
    gc.collect()
    monkeypatch.undo()

    assert "vault not closed at shutdown: still checking" in caplog.text
    assert "synthetic" not in caplog.text and MAIL not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("key", [KEY_A, None])
async def test_a_value_the_body_teaches_is_refused_in_the_query(
    gateway: Gateway, tmp_path: Path, key: str | None
) -> None:
    upstream = Upstream()
    app = _app(gateway, upstream, tmp_path, debug_dir=tmp_path / "dumps")
    call = await Call(app, _body("Frau Schneider"), key, query="beta=Schneider").done()

    (entry,) = entries(tmp_path / "audit")
    assert entry["verdict"] == "blocked"
    assert entry["outgoing"]["rescan"]["status"] == "findings"
    assert "Schneider" not in json.dumps(entry)
    assert not list(tmp_path.glob("dumps/*"))
    assert call.status == 400
    assert "Schneider" not in call.text
    assert upstream.sent == []


@pytest.mark.asyncio
async def test_a_value_another_request_teaches_meanwhile_is_refused_in_the_query(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold
) -> None:
    scan = server._query_findings

    def holding(*args: Any) -> str:
        found = scan(*args)
        hold.block()
        return found

    monkeypatch.setattr(server, "_query_findings", holding)
    upstream = Upstream()
    app = _app(gateway, upstream, tmp_path)
    late = Call(app, _body("Bitte Schneider kontaktieren"), KEY_A, query="beta=Schneider")
    await hold.reached()
    teaching = Call(app, _body("Frau Schneider"), KEY_A)
    for _ in range(20):
        await asyncio.sleep(0)
    hold.gate.set()
    await teaching.done()
    await late.done()

    assert hold.opened is True
    assert (teaching.status, late.status) == (200, 400)
    assert len(upstream.sent) == 1 and "Schneider" not in upstream.sent[0]


@pytest.mark.asyncio
async def test_repeated_cancellation_does_not_lose_the_purge(
    gateway: Gateway, tmp_path: Path, hold: Hold, seen: list[str]
) -> None:
    upstream = Upstream()
    app = _app(gateway, upstream, tmp_path)
    gone = Call(app, _body(f"{HOLD} {MAIL}"))
    await hold.reached()
    behind = [Call(app, _body(f"Konto {IBAN} {i}"), KEY_A) for i in range(3)]
    for _ in range(20):
        await asyncio.sleep(0)
    hold.gate.set()
    while not gone.task.done():
        gone.task.cancel()
        await asyncio.sleep(0)
    for call in behind:
        await call.done()

    assert stored_sessions(gateway) == 1  # only the keyed conversation
    assert len(upstream.sent) == 3 and MAIL not in "".join(upstream.sent)


@pytest.mark.asyncio
async def test_a_cancelled_request_in_the_queue_keeps_its_slot_and_is_never_checked(
    gateway: Gateway, tmp_path: Path, hold: Hold, seen: list[str]
) -> None:
    app = _app(gateway, Upstream(), tmp_path, max_concurrent=2, admission_wait_s=0.2)
    first = Call(app, _body(f"{HOLD} {MAIL}"), KEY_A)
    await hold.reached()
    waiting = Call(app, _body("wartend"), KEY_B, query="beta=wartend")
    for _ in range(20):
        await asyncio.sleep(0)
    waiting.task.cancel()
    third = await Call(app, _body("hallo"), KEY_B).done()
    hold.gate.set()
    await first.done()
    with pytest.raises(asyncio.CancelledError):
        await waiting.done()

    assert hold.opened is True
    assert third.status == 503
    assert not any("wartend" in text for text in seen)


@pytest.mark.asyncio
@pytest.mark.parametrize("stream", [False, True])
async def test_a_request_session_is_gone_before_the_upstream_gets_the_request(
    gateway: Gateway, tmp_path: Path, stream: bool
) -> None:
    left: list[int] = []

    async def answer(sent: str) -> httpx.Response:
        left.append(stored_sessions(gateway))
        token = IBAN_TOKEN.findall(sent)[0]
        if stream:
            return httpx.Response(200, content=_delta(token))
        return httpx.Response(200, json={"content": [{"type": "text", "text": token}]})

    upstream = Upstream()
    upstream.reply = answer
    call = await Call(
        _app(gateway, upstream, tmp_path), _body(f"Konto {IBAN}", stream=stream)
    ).done()

    assert left == [0]
    assert call.status == 200 and IBAN in call.text


@pytest.mark.asyncio
async def test_a_stream_the_client_never_reads_leaves_no_session(
    gateway: Gateway, tmp_path: Path
) -> None:
    class Gone(Call):
        async def _send(self, message: dict) -> None:
            raise OSError("synthetic")

    app = _app(gateway, Upstream(), tmp_path)
    call = Gone(app, _body(f"Konto {IBAN}", stream=True))
    await asyncio.wait([call.task], timeout=WAIT_S)

    assert call.task.exception() is not None
    assert stored_sessions(gateway) == 0


@pytest.mark.asyncio
async def test_nothing_is_sent_when_the_request_session_cannot_be_purged(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reached: list[str] = []

    def broken(self: Vault, session_id: str) -> None:
        reached.append(session_id)
        raise RuntimeError("synthetic")

    monkeypatch.setattr(Vault, "purge", broken)
    upstream = Upstream()
    call = Call(_app(gateway, upstream, tmp_path), _body(f"Konto {IBAN}"))
    with pytest.raises(RuntimeError, match="check failed: RuntimeError"):
        await call.done()

    assert reached
    assert call.status == 500
    assert upstream.sent == []


def test_a_gateway_with_an_open_vault_is_refused(gateway: Gateway, tmp_path: Path) -> None:
    assert gateway.vault.list_sessions() == []
    with pytest.raises(ConfigError, match="vault"):
        _app(gateway, Upstream(), tmp_path)


def test_a_gateway_serves_only_one_application(gateway: Gateway, tmp_path: Path) -> None:
    settings = ProxySettings(upstream_base_url=UPSTREAM, audit_dir=tmp_path / "audit")
    real_create_app(settings, gateway)
    with pytest.raises(ConfigError, match="new gateway"):
        real_create_app(settings, gateway)


def test_an_unknown_session_is_not_named_in_the_error(gateway: Gateway) -> None:
    with pytest.raises(VaultError) as caught:
        gateway.vault.load("synthetic-session-id")
    assert "synthetic-session-id" not in str(caught.value)


def _core_lines(gateway: Gateway) -> list[dict[str, Any]]:
    path = gateway.config.audit.path
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def checks(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """The thread of every location check; both audit logs make one before each write."""
    threads: list[int] = []
    refuse = audit_module.refuse_remote_location

    def noted(path: Path) -> None:
        threads.append(threading.get_ident())
        refuse(path)

    monkeypatch.setattr(audit_module, "refuse_remote_location", noted)
    return threads


@pytest.mark.asyncio
async def test_the_event_loop_writes_no_audit_line(
    gateway: Gateway, tmp_path: Path, checks: list[int]
) -> None:
    upstream = Upstream()
    app = _app(gateway, upstream, tmp_path, auth_token="t" * 32)
    token = ((b"x-pgw-auth", b"t" * 32),)
    answered = await Call(app, _body(f"Konto {IBAN}"), KEY_A, extra=token).done()
    denied = await Call(app, _body("hallo"), KEY_A).done()
    unknown = await Call(app, _body("hallo"), KEY_A, path="/v1/unbekannt", extra=token).done()
    malformed = await Call(app, _body("hallo"), KEY_A, query="x=1", extra=token).done()

    async def streamed() -> httpx.Response:
        return httpx.Response(200, content=_delta("eins <IBAN_001> "))

    upstream.reply = lambda sent: streamed()
    stream = await Call(app, _body(f"Konto {IBAN}", stream=True), KEY_A, extra=token).done()

    assert [answered.status, denied.status, malformed.status, stream.status] == [200, 401, 400, 200]
    assert unknown.status >= 400
    assert IBAN in answered.text and IBAN in stream.text
    assert len(entries(tmp_path / "audit")) == 5
    assert [line["event"] for line in _core_lines(gateway)].count("restore") >= 2
    assert checks and threading.get_ident() not in checks


@pytest.mark.asyncio
async def test_each_piece_is_audited_on_disk_before_the_client_gets_it(
    gateway: Gateway, tmp_path: Path, checks: list[int]
) -> None:
    pieces: asyncio.Queue[bytes | None] = asyncio.Queue()
    audited: list[int] = []

    class Reader(Call):
        async def _send(self, message: dict) -> None:
            if message.get("body"):
                audited.append([line["event"] for line in _core_lines(gateway)].count("restore"))
            await super()._send(message)

    async def stream() -> AsyncIterator[bytes]:
        while (piece := await pieces.get()) is not None:
            yield piece

    async def streamed() -> httpx.Response:
        return httpx.Response(200, content=stream())

    upstream = Upstream()
    upstream.reply = lambda sent: streamed()
    app = _app(gateway, upstream, tmp_path)
    call = Reader(app, _body(f"Konto {IBAN}", stream=True), KEY_A)
    pieces.put_nowait(_delta("eins <IBAN_001> "))
    await call.part()
    before = len(checks)
    pieces.put_nowait(_delta("zwei ") + _delta("drei "))  # one network piece, two restores
    await call.part()
    after = len(checks)
    pieces.put_nowait(None)
    await call.done()

    assert audited[:2] == [1, 3]
    assert after == before + 1  # one write for both, the location is checked before every write


@pytest.mark.asyncio
@pytest.mark.parametrize("line", ["request", "restore"])
@pytest.mark.parametrize("stream", [False, True])
async def test_an_answer_whose_audit_line_fails_is_held_back(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stream: bool, line: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    closed: list[bool] = []
    reached: list[bool] = []

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            if stream:
                yield _delta("eins <IBAN_001> ")
            else:
                yield json.dumps({"content": [{"type": "text", "text": "<IBAN_001>"}]}).encode()

        async def aclose(self) -> None:
            closed.append(True)

    append = audit_module.AuditLog._append

    def refused(*args: Any) -> None:
        reached.append(True)
        raise PermissionError("synthetic")

    def no_restore(log: Any, lines: str) -> None:
        if '"event": "restore"' in lines:
            refused()
        append(log, lines)

    async def answer() -> httpx.Response:
        if line == "request":
            monkeypatch.setattr(audit_module, "refuse_remote_location", refused)
        else:
            monkeypatch.setattr(audit_module.AuditLog, "_append", no_restore)
        return httpx.Response(200, stream=Body())

    upstream = Upstream()
    upstream.reply = lambda sent: answer()
    call = Call(_app(gateway, upstream, tmp_path), _body(f"Konto {IBAN}", stream=stream), KEY_A)
    with pytest.raises(RuntimeError, match="audit line not written") as caught:
        await call.done()

    assert len(reached) == (2 if line == "request" else 1)  # each line is tried once
    assert "synthetic" not in "".join(traceback.format_exception(caught.value)) + caplog.text
    assert len(upstream.sent) == 1
    assert IBAN not in call.text
    assert closed
    assert len(entries(tmp_path / "audit")) == (0 if line == "request" else 1)


@pytest.mark.asyncio
async def test_a_cancelled_request_still_gets_its_audit_lines(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold
) -> None:
    app = _app(gateway, Upstream(), tmp_path)
    first = await Call(app, _body("hallo"), KEY_A).done()
    refuse = audit_module.refuse_remote_location

    def slow(path: Path) -> None:
        hold.block()
        refuse(path)

    monkeypatch.setattr(audit_module, "refuse_remote_location", slow)
    running = Call(app, _body("x"), KEY_A, query="x=1")
    await hold.reached()
    queued = Call(app, _body("x"), KEY_A, path="/v1/messages/count_tokens", query="x=2")
    for _ in range(20):
        await asyncio.sleep(0)
    waiting = []
    for _ in range(2):
        for call in (running, queued):
            call.task.cancel()
        await asyncio.sleep(0.05)
        waiting.append(not running.task.done() and not queued.task.done())
    hold.gate.set()
    done, _ = await asyncio.wait([running.task, queued.task], timeout=WAIT_S)

    assert waiting == [True, True]
    assert len(done) == 2 and running.task.cancelled() and queued.task.cancelled()
    assert first.status == 200
    lines = entries(tmp_path / "audit")[1:]
    assert [line["verdict"] for line in lines] == ["blocked"] * 2
    assert [line["path"] for line in lines] == ["/v1/messages", "/v1/messages/count_tokens"]


@pytest.mark.asyncio
async def test_a_failed_audit_line_of_a_cancelled_request_is_reported_without_its_text(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold,
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = _app(gateway, Upstream(), tmp_path)

    def broken(path: Path) -> None:
        hold.block()
        raise OSError(f"synthetic {MAIL}")

    monkeypatch.setattr(audit_module, "refuse_remote_location", broken)
    call = Call(app, _body("x"), KEY_A, query="x=1")
    await hold.reached()
    call.task.cancel()
    await asyncio.sleep(0.05)
    waiting = not call.task.done()
    hold.gate.set()
    await asyncio.wait([call.task], timeout=WAIT_S)
    for _ in range(3):
        gc.collect()
        await asyncio.sleep(0.01)

    assert waiting and call.task.cancelled()
    assert "audit writes failed: 2" in caplog.text
    assert "never retrieved" not in caplog.text
    assert "synthetic" not in caplog.text and MAIL not in caplog.text


@pytest.mark.asyncio
async def test_a_failed_audit_line_does_not_stop_the_other_one(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: Any, **fields: Any) -> None:
        raise OSError("synthetic")

    monkeypatch.setattr(gateway.audit, "proxy_request", broken)
    upstream = Upstream()
    call = Call(_app(gateway, upstream, tmp_path), _body("hallo"), KEY_A)
    with pytest.raises(RuntimeError, match="audit line not written"):
        await call.done()

    assert len(upstream.sent) == 1
    assert [entry["verdict"] for entry in entries(tmp_path / "audit")] == ["ok"]


@pytest.mark.asyncio
@pytest.mark.parametrize("refusal", ["in a slot", "before a slot"])
@pytest.mark.parametrize("slots", [1, 128])
async def test_a_blocked_audit_log_holds_requests_back_and_loses_no_line(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold,
    refusal: str, slots: int,
) -> None:
    submitted: list[int] = []
    submit = server.ThreadPoolExecutor.submit

    def counted(self: Any, *args: Any) -> Any:
        if self._thread_name_prefix == "pgw-audit":
            submitted.append(1)
        return submit(self, *args)

    refuse = audit_module.refuse_remote_location

    def slow(path: Path) -> None:
        hold.block()
        refuse(path)

    monkeypatch.setattr(server.ThreadPoolExecutor, "submit", counted)
    monkeypatch.setattr(audit_module, "refuse_remote_location", slow)
    upstream = Upstream()
    app = _app(gateway, upstream, tmp_path, max_concurrent=slots)
    if refusal == "in a slot":
        calls = [Call(app, _body("x"), KEY_A, query="x=1") for _ in range(300)]
    else:
        big = ((b"content-length", b"999999999999"),)
        calls = [Call(app, _body("x"), KEY_A, extra=big) for _ in range(300)]
    await hold.reached()
    for _ in range(2000):  # one slot after the other, each refusal frees its own at once
        await asyncio.sleep(0)
    pending = len(submitted)
    started = time.perf_counter()
    health = await Call(app, None, method="GET", path="/health").done()
    took = time.perf_counter() - started
    hold.gate.set()
    for call in calls:
        await call.done()

    assert pending == 64
    assert health.status == 200 and took < 0.25
    assert {call.status for call in calls} == {400 if refusal == "in a slot" else 413}
    assert len(entries(tmp_path / "audit")) == 300
    assert upstream.sent == []


@pytest.mark.asyncio
async def test_failed_upstream_calls_do_not_fill_the_audit_queue(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold
) -> None:
    """These lines are written after the slot is free; cancelled while waiting, none is lost."""
    monkeypatch.setattr(server, "AUDIT_JOBS", 4)
    refuse = audit_module.refuse_remote_location
    submitted: list[int] = []
    submit = server.ThreadPoolExecutor.submit

    def counted(self: Any, *args: Any) -> Any:
        if self._thread_name_prefix == "pgw-audit":
            submitted.append(1)
        return submit(self, *args)

    def slow(path: Path) -> None:
        if threading.current_thread().name.startswith("pgw-audit"):
            hold.block()
        refuse(path)

    async def unreachable() -> httpx.Response:
        raise httpx.ConnectError("synthetic")

    monkeypatch.setattr(server.ThreadPoolExecutor, "submit", counted)
    monkeypatch.setattr(audit_module, "refuse_remote_location", slow)
    upstream = Upstream()
    upstream.reply = lambda sent: unreachable()
    app = _app(gateway, upstream, tmp_path, max_concurrent=1)
    calls = [Call(app, _body("hallo"), f"key-{index}") for index in range(20)]
    async with asyncio.timeout(WAIT_S):
        while len(upstream.sent) < 20:
            await asyncio.sleep(0.01)
    await asyncio.sleep(0.05)
    pending = len(submitted)
    for _ in range(3):
        calls[-1].task.cancel()
        await asyncio.sleep(0.02)
    waiting = not calls[-1].task.done()
    hold.gate.set()
    _, open_calls = await asyncio.wait([call.task for call in calls], timeout=WAIT_S)
    for number in range(8):  # more than the queue has room for
        calls.insert(0, await Call(app, _body("hallo"), f"later-{number}").done())

    assert not open_calls
    assert pending == 4
    assert waiting and calls[-1].task.cancelled()
    assert {call.status for call in calls[:-1]} == {502}
    lines = entries(tmp_path / "audit")
    assert [line["verdict"] for line in lines] == ["error"] * 28
    assert len({line["session"] for line in lines}) == 28  # each request has its own line


@pytest.mark.asyncio
async def test_a_worker_job_does_not_see_the_audit_lines_held_for_a_request() -> None:
    """Python 3.14 can start a thread with the context of the request that started it."""
    worker = server.ThreadPoolExecutor(max_workers=1)
    worker.submit(server._held.set, object()).result()

    assert worker.submit(server._held.get).result() is not None
    assert await server._in_worker(worker, server._held.get) is None
    worker.shutdown()


@pytest.mark.asyncio
async def test_the_gateway_stays_taken_until_the_audit_lines_are_written(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(server, "STOP_WAIT_S", 0.05)
    app = _app(gateway, Upstream(), tmp_path)
    refuse = audit_module.refuse_remote_location

    def slow(path: Path) -> None:
        hold.block()
        refuse(path)

    lifespan = app.router.lifespan_context(app)
    await lifespan.__aenter__()
    monkeypatch.setattr(audit_module, "refuse_remote_location", slow)
    call = Call(app, _body("x"), KEY_A, query="x=1")
    await hold.reached()
    stopping = asyncio.create_task(lifespan.__aexit__(None, None, None))
    await _logged(caplog, "shutdown: still open: 1 requests, 2 audit writes not confirmed")
    taken = gateway._served and not stopping.done()
    hold.gate.set()
    await call.done()
    await stopping

    assert taken
    assert not gateway._served and gateway._vault is None
    assert len(entries(tmp_path / "audit")) == 1


@pytest.mark.asyncio
async def test_a_header_finding_decides_the_answer_before_a_query_finding(
    gateway: Gateway, tmp_path: Path
) -> None:
    upstream = Upstream()
    call = await Call(
        _app(gateway, upstream, tmp_path), _body("Frau Schneider"), KEY_A,
        query="beta=Schneider", extra=((b"x-note", b"Schneider"),),
    ).done()

    (entry,) = entries(tmp_path / "audit")
    assert call.status == 422 and "privacy_gateway_leak" in call.text
    paths = [finding["path"] for finding in entry["outgoing"]["rescan"]["findings"]]
    assert len(paths) == 2 and any(path.startswith("headers") for path in paths)
    assert "Schneider" not in call.text + json.dumps(entry)
    assert upstream.sent == []


@pytest.mark.asyncio
@pytest.mark.parametrize("then", ["next", "idle", "shutdown"])
async def test_a_request_session_is_purged_once_the_vault_is_free_again(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, then: str
) -> None:
    monkeypatch.setattr(server, "PURGE_RETRY_S", 0.05 if then == "idle" else 60, raising=False)
    locked = [True]
    purge = Vault.purge

    def busy(self: Vault, session_id: str) -> None:
        if locked[0]:
            raise sqlite3.OperationalError("database is locked")
        purge(self, session_id)

    monkeypatch.setattr(Vault, "purge", busy)
    upstream = Upstream()
    app = _app(gateway, upstream, tmp_path)
    async with app.router.lifespan_context(app):
        failed = Call(app, _body(f"Konto {IBAN}"))
        with pytest.raises(RuntimeError, match="check failed: OperationalError"):
            await failed.done()
        left = stored_sessions(gateway)
        locked[0] = False
        if then == "next":
            await Call(app, _body("hallo"), KEY_A).done()
            assert stored_sessions(gateway) == 1  # only the one with a key
        if then == "idle":
            deadline = time.monotonic() + WAIT_S
            while stored_sessions(gateway) and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
            assert stored_sessions(gateway) == 0

    assert left == 1
    assert not any(IBAN in sent or "IBAN_" in sent for sent in upstream.sent)
    assert stored_sessions(gateway) == (1 if then == "next" else 0)


def test_two_applications_built_at_once_do_not_share_a_gateway(tmp_path: Path) -> None:
    meet = threading.Barrier(2)

    class Watched(Gateway):
        """Its claim is read by both threads before either sets it, unless a lock prevents that."""

        @property
        def _served(self) -> bool:
            claimed = self.__dict__.get("claimed", False)
            with contextlib.suppress(threading.BrokenBarrierError):
                meet.wait(0.5)
            return claimed

        @_served.setter
        def _served(self, value: bool) -> None:
            self.__dict__["claimed"] = value

    settings = ProxySettings(upstream_base_url=UPSTREAM, audit_dir=tmp_path / "audit")
    shared, results = Watched(), []

    def build() -> None:
        try:
            real_create_app(settings, shared)
            results.append("built")
        except ConfigError:
            results.append("refused")

    threads = [threading.Thread(target=build) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WAIT_S)
    assert sorted(results) == ["built", "refused"]


@pytest.mark.asyncio
async def test_a_gateway_is_free_after_a_failed_start_and_after_a_clean_stop(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = ProxySettings(upstream_base_url=UPSTREAM, audit_dir=tmp_path / "audit")

    def broken(*args: Any) -> None:
        raise ConfigError("synthetic")

    with monkeypatch.context() as patch:
        patch.setattr(tool_policy, "check_settings", broken)
        with pytest.raises(ConfigError, match="synthetic"):
            real_create_app(settings, gateway)
    app = real_create_app(settings, gateway)
    async with app.router.lifespan_context(app):
        with pytest.raises(ConfigError, match="new gateway"):
            real_create_app(settings, gateway)
    app = real_create_app(settings, gateway)
    async with app.router.lifespan_context(app):
        pass


@pytest.mark.asyncio
async def test_the_upstream_answer_is_closed_when_the_client_left_before_it_started(
    gateway: Gateway, tmp_path: Path
) -> None:
    closed: list[bool] = []

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield _delta("eins ")

        async def aclose(self) -> None:
            closed.append(True)

    class Gone(Call):
        async def _send(self, message: dict) -> None:
            raise OSError("synthetic")

    async def streamed() -> httpx.Response:
        return httpx.Response(200, stream=Body())

    upstream = Upstream()
    upstream.reply = lambda sent: streamed()
    call = Gone(_app(gateway, upstream, tmp_path), _body("hallo", stream=True), KEY_A)
    await asyncio.wait([call.task], timeout=WAIT_S)

    assert call.task.exception() is not None
    assert closed


class Leaver(Call):
    """A client that closes the connection when `gone` is set."""

    def __init__(self, *args: Any, **options: Any) -> None:
        self.gone = asyncio.Event()
        super().__init__(*args, **options)

    async def _receive(self) -> dict:
        if not self._delivered:
            return await super()._receive()
        await self.gone.wait()
        return {"type": "http.disconnect"}


def _slow_audit(monkeypatch: pytest.MonkeyPatch, hold: Hold) -> None:
    """The next write of the audit thread blocks until the test opens `hold`."""
    refuse = audit_module.refuse_remote_location

    def slow(path: Path) -> None:
        if threading.current_thread().name.startswith("pgw-audit"):
            hold.block()
        refuse(path)

    monkeypatch.setattr(audit_module, "refuse_remote_location", slow)


def _tool_lines(tmp_path: Path) -> list[dict[str, Any]]:
    files = sorted((tmp_path / "audit").glob("tool-restore-*.jsonl"))
    return [json.loads(line) for path in files for line in path.read_text().splitlines()]


@pytest.mark.asyncio
async def test_a_refusal_that_waits_for_its_audit_line_holds_no_slot(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold
) -> None:
    upstream = Upstream()
    app = _app(gateway, upstream, tmp_path, max_concurrent=1, admission_wait_s=0.2)
    _slow_audit(monkeypatch, hold)
    refused = Call(app, _body("x"), KEY_A, query="x=1")
    await hold.reached()
    valid = Call(app, _body("hallo"), KEY_A)
    async with asyncio.timeout(WAIT_S):
        while not upstream.sent and not valid.task.done():
            await asyncio.sleep(0.01)
    await asyncio.sleep(0.3)
    hold.gate.set()

    assert (await valid.done()).status == 200
    assert (await refused.done()).status == 400


@pytest.mark.asyncio
async def test_a_closed_stream_waits_for_its_audit_lines_without_spinning(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold
) -> None:
    pieces: asyncio.Queue[bytes] = asyncio.Queue()

    async def stream() -> AsyncIterator[bytes]:
        while True:
            yield await pieces.get()

    async def streamed() -> httpx.Response:
        return httpx.Response(200, content=stream())

    upstream = Upstream()
    upstream.reply = lambda sent: streamed()
    call = Leaver(
        _app(gateway, upstream, tmp_path), _body(f"Konto {IBAN}", stream=True), KEY_A
    )
    pieces.put_nowait(_delta("eins "))
    await call.part()
    _slow_audit(monkeypatch, hold)
    waits: list[int] = []
    wait = asyncio.wait

    def counted(*args: Any, **options: Any) -> Any:
        waits.append(1)
        return wait(*args, **options)

    monkeypatch.setattr(asyncio, "wait", counted)
    pieces.put_nowait(_delta("zwei <IBAN_001> "))
    await hold.reached()
    call.gone.set()
    await asyncio.sleep(0.2)
    waiting, turns = not call.task.done(), len(waits)
    hold.gate.set()
    await call.done()

    assert waiting
    assert turns < 5
    assert IBAN not in call.text  # the client had left before the piece was sent
    assert [line["event"] for line in _core_lines(gateway)].count("restore") == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("when", ["in the check", "before the slot", "at the upstream"])
async def test_a_request_that_ends_without_a_line_gets_one(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold,
    seen: list[str], when: str,
) -> None:
    async def never() -> httpx.Response:
        return await asyncio.Event().wait()  # type: ignore[return-value]

    upstream = Upstream()
    upstream.reply = lambda sent: never()
    app = _app(gateway, upstream, tmp_path, max_concurrent=1, admission_wait_s=WAIT_S)
    if when == "in the check":
        monkeypatch.setattr(server, "_check", lambda *args: 1 / 0)
        with pytest.raises(RuntimeError, match="check failed: ZeroDivisionError"):
            await Call(app, _body("hallo"), KEY_A).done()
    else:
        call = Call(app, _body("hallo"), KEY_A)
        async with asyncio.timeout(WAIT_S):
            while not upstream.sent:
                await asyncio.sleep(0.01)
        if when == "before the slot":
            slot = Call(app, _body(HOLD), KEY_B)  # keeps the only slot while it is checked
            await hold.reached()
            call.task.cancel()
            await asyncio.wait([call.task])
            waiting = Call(app, _body("hallo"), KEY_A, path="/v1/messages/count_tokens")
            await asyncio.sleep(0.05)
            waiting.task.cancel()
            await asyncio.wait([waiting.task])
            slot.task.cancel()
            hold.gate.set()
            await asyncio.wait([slot.task])
        else:
            call.task.cancel()
            call.task.cancel()
            await asyncio.wait([call.task])

    lines = entries(tmp_path / "audit")
    assert {line["verdict"] for line in lines} == {"error"}
    if when == "before the slot":
        paths = [line["path"] for line in lines]
        assert paths == ["/v1/messages", "/v1/messages/count_tokens", "/v1/messages"]
    else:
        assert len(lines) == 1


@pytest.mark.asyncio
async def test_the_line_of_a_cancelled_request_names_the_stream_it_asked_for(
    gateway: Gateway, tmp_path: Path, hold: Hold, seen: list[str]
) -> None:
    app = _app(gateway, Upstream(), tmp_path)
    call = Call(app, _body(HOLD, stream=True), KEY_A)
    await hold.reached()
    call.task.cancel()
    await asyncio.sleep(0.05)
    hold.gate.set()
    await asyncio.wait([call.task], timeout=WAIT_S)

    assert [(e["verdict"], e["streaming"]) for e in entries(tmp_path / "audit")] == [("error", True)]


@pytest.mark.asyncio
async def test_a_request_whose_address_cannot_be_parsed_gets_a_line(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(request: Any) -> None:
        raise ValueError("synthetic")

    monkeypatch.setattr(server, "_normal_path", broken)
    with pytest.raises(ValueError, match="synthetic"):
        await Call(_app(gateway, Upstream(), tmp_path), _body("hallo"), KEY_A).done()

    lines = entries(tmp_path / "audit")
    assert [(line["verdict"], line["path"]) for line in lines] == [("error", "/v1/messages")]


@pytest.mark.asyncio
async def test_an_audit_line_the_checking_thread_cannot_write_is_reported_after_a_cancellation(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold,
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = _app(gateway, Upstream(), tmp_path)

    def broken(path: Path) -> None:
        if threading.current_thread().name.startswith("pgw-worker"):
            hold.block()
            raise OSError(f"synthetic {MAIL}")

    monkeypatch.setattr(audit_module, "refuse_remote_location", broken)
    call = Call(app, _body("Frau Schneider"), KEY_A, query="beta=Schneider")
    await hold.reached()
    call.task.cancel()
    await asyncio.sleep(0.05)
    hold.gate.set()
    await asyncio.wait([call.task], timeout=WAIT_S)

    assert call.task.cancelled()
    assert "job of a cancelled caller failed: OSError" in caplog.text
    assert "synthetic" not in caplog.text and MAIL not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [False, True])
async def test_a_failed_purge_does_not_hide_a_failed_audit_line(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold,
    caplog: pytest.LogCaptureFixture, cancel: bool,
) -> None:
    def broken(self: Any, event: str, fields: dict[str, object]) -> None:
        hold.block()
        monkeypatch.setattr(Vault, "purge", locked)
        raise PermissionError(f"synthetic {MAIL}")

    def locked(*args: Any) -> None:
        raise sqlite3.OperationalError("synthetic")

    monkeypatch.setattr(audit_module.RequestAuditLog, "write", broken)
    app = _app(gateway, Upstream(), tmp_path)
    call = Call(app, _body("Frau Schneider"), None, query="beta=Schneider")
    await hold.reached()
    if cancel:
        call.task.cancel()
        await asyncio.sleep(0.05)
    hold.gate.set()
    await asyncio.wait([call.task], timeout=WAIT_S)

    told = caplog.text if cancel else str(call.task.exception())
    assert "failed: OperationalError after PermissionError" in told
    assert "synthetic" not in told and MAIL not in told


@pytest.mark.asyncio
async def test_a_failed_purge_at_shutdown_is_named_and_frees_the_gateway(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def locked(*args: Any) -> None:
        raise sqlite3.OperationalError("synthetic")

    app = _app(gateway, Upstream(), tmp_path)
    async with app.router.lifespan_context(app):
        await Call(app, _body("hallo"), KEY_A).done()
        app.state.sessions.unpurged.append("synthetic-id")
        monkeypatch.setattr(Vault, "purge", locked)

    assert "1 sessions not purged at shutdown: OperationalError" in caplog.text
    assert "vault not closed" not in caplog.text and "synthetic" not in caplog.text
    assert not gateway._served


@pytest.mark.asyncio
async def test_a_failed_request_line_is_not_replaced_by_a_second_one(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tried: list[str] = []

    def broken(self: Any, event: str, fields: dict[str, object]) -> None:
        tried.append(str(fields["verdict"]))
        raise OSError("synthetic")

    monkeypatch.setattr(audit_module.RequestAuditLog, "write", broken)
    with pytest.raises(RuntimeError, match="audit line not written"):
        await Call(_app(gateway, Upstream(), tmp_path), _body("hallo"), KEY_A).done()

    assert tried == ["ok"]


@pytest.mark.asyncio
@pytest.mark.parametrize("stream", [False, True])
async def test_a_tool_value_is_audited_before_the_client_gets_it(
    gateway: Gateway, tmp_path: Path, stream: bool
) -> None:
    lines_at_value: list[int] = []

    class Reader(Call):
        async def _send(self, message: dict) -> None:
            if IBAN.encode() in message.get("body", b""):
                lines_at_value.append(len(_tool_lines(tmp_path)))
            await super()._send(message)

    calls = [policy.tool("Write", {"content": "<IBAN_001>"}, f"t{index}") for index in range(2)]

    async def pieces() -> AsyncIterator[bytes]:
        for index, block in enumerate(calls):
            yield policy.tool_stream(index, block["name"], block["input"])

    async def answer() -> httpx.Response:
        if stream:
            return httpx.Response(200, content=pieces())
        return httpx.Response(200, json=policy.response(*calls))

    upstream = Upstream()
    upstream.reply = lambda sent: answer()
    app = _app(
        gateway, upstream, tmp_path, tool_restore_rules=policy.rules(policy.WRITE_IBAN)
    )
    await Reader(app, _body(f"Konto {IBAN}", stream=stream), KEY_A).done()

    lines = _tool_lines(tmp_path)
    assert lines_at_value == ([1, 2] if stream else [1])
    assert [len(line["entries"]) for line in lines] == ([1, 1] if stream else [2])
    assert len({line["request_id"] for line in lines}) == 1


@pytest.mark.asyncio
async def test_the_decisions_before_a_failing_tool_are_audited(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    restore = tool_policy.ToolGuard.restore_input

    def failing(self: Any, index: int, name: Any, value: Any) -> Any:
        if index:
            raise RecursionError("synthetic")
        return restore(self, index, name, value)

    monkeypatch.setattr(tool_policy.ToolGuard, "restore_input", failing)
    calls = [policy.tool("Write", {"content": "<IBAN_001>"}) for _ in range(2)]

    async def answer() -> httpx.Response:
        return httpx.Response(200, json=policy.response(*calls))

    upstream = Upstream()
    upstream.reply = lambda sent: answer()
    app = _app(gateway, upstream, tmp_path, tool_restore_rules=policy.rules(policy.WRITE_IBAN))
    call = Call(app, _body(f"Konto {IBAN}"), KEY_A)
    with pytest.raises(RecursionError):
        await call.done()

    assert IBAN not in call.text
    assert [len(line["entries"]) for line in _tool_lines(tmp_path)] == [1]


@pytest.mark.asyncio
async def test_the_name_of_an_unknown_exception_reaches_no_log(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(*args: Any) -> None:
        raise type(IBAN, (Exception,), {})("synthetic")

    monkeypatch.setattr(gateway._pipeline, "run", broken)
    with pytest.raises(RuntimeError, match="check failed: other") as caught:
        await Call(_app(gateway, Upstream(), tmp_path), _body("hallo"), KEY_A).done()

    core = _core_lines(gateway)
    assert [line["exc_type"] for line in core if line["event"] == "error"] == ["other"]
    printed = "".join(traceback.format_exception(caught.value)) + caplog.text
    assert IBAN not in printed + json.dumps(core)


@pytest.mark.asyncio
async def test_a_session_whose_creation_and_purge_fail_is_purged_later(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(gateway, Upstream(), tmp_path)

    def failing(message: str) -> Callable[..., None]:
        def fail(*args: Any) -> None:
            raise sqlite3.OperationalError(message)

        return fail

    with monkeypatch.context() as patch:
        patch.setattr(Vault, "max_counters", failing("first"))
        patch.setattr(Vault, "purge", failing("second"))
        with pytest.raises(sqlite3.OperationalError, match="first"):
            app.state.worker.submit(gateway.session).result()
        with pytest.raises(RuntimeError, match="check failed: OperationalError"):
            await Call(app, _body("hallo")).done()
    left = stored_sessions(gateway)
    await Call(app, _body("hallo"), KEY_A).done()

    assert left == 2
    assert stored_sessions(gateway) == 1  # only the one with a key


@pytest.mark.asyncio
async def test_a_running_stream_keeps_the_gateway_until_its_last_audit_line(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(server, "STOP_WAIT_S", 0.2)
    pieces: asyncio.Queue[bytes | None] = asyncio.Queue()

    async def stream() -> AsyncIterator[bytes]:
        while (piece := await pieces.get()) is not None:
            yield piece

    async def streamed() -> httpx.Response:
        return httpx.Response(200, content=stream())

    upstream = Upstream()
    upstream.reply = lambda sent: streamed()
    app = _app(gateway, upstream, tmp_path)
    lifespan = app.router.lifespan_context(app)
    await lifespan.__aenter__()
    call = Call(app, _body(f"Konto {IBAN}", stream=True), KEY_A)
    pieces.put_nowait(_delta("eins "))
    await call.part()
    stopping = asyncio.create_task(lifespan.__aexit__(None, None, None))
    await _logged(caplog, "shutdown: still open: 1 requests, 0 audit writes")
    taken = gateway._served and not stopping.done()
    late = await Call(app, _body("hallo"), KEY_B).done()
    posted = await Call(app, _body("hallo"), KEY_B, path="/health").done()
    health = await Call(app, None, method="GET", path="/health").done()
    pieces.put_nowait(_delta("zwei <IBAN_001> "))
    pieces.put_nowait(None)
    await call.done()
    await stopping

    assert taken and not gateway._served
    assert IBAN in call.text
    assert (late.status, posted.status, health.status) == (503, 503, 200)
    assert "refused 503 on /v1/messages" in caplog.text


@pytest.mark.asyncio
async def test_the_usual_query_passes_when_its_word_is_a_password(
    gateway: Gateway, tmp_path: Path
) -> None:
    app = _app(gateway, Upstream(), tmp_path)
    first = await Call(app, _body('{"password": "true"}'), KEY_A, query="beta=true").done()
    # the scan before the body knows the key of the header, so the key goes into the body here
    keyed = {"metadata": {"user_id": f"user_1_account_2_session_{KEY_B}"}}
    taught = await Call(app, _body('{"password": "true"}', **keyed), query="beta=true").done()
    later = await Call(app, _body("hallo", **keyed), query="beta=true").done()
    other = await Call(app, _body("hallo", **keyed), query="after_id=true").done()

    assert [call.status for call in (first, taught, later, other)] == [200, 200, 200, 400]
