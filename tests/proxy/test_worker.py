"""Detection runs in one worker thread, the event loop keeps answering (synthetic data only)."""

from __future__ import annotations

import asyncio
import gc
import json
import re
import threading
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from privacy_gateway import Gateway
from privacy_gateway import api as core
from privacy_gateway.model import ConfigError, Leak, LeakageError, VaultError
from privacy_gateway.vault import Vault
from privacy_gateway_proxy import server
from privacy_gateway_proxy.server import create_app as real_create_app
from privacy_gateway_proxy.settings import ProxySettings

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
    ) -> None:
        self._parts: asyncio.Queue[bytes] = asyncio.Queue()
        self._body = json.dumps(body).encode() if body is not None else b""
        self._delivered = False
        self.status: int | None = None
        self.data = b""
        headers = [(b"host", b"127.0.0.1:8787"), (b"content-type", b"application/json")]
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

    def broken(text: str, *args: Any) -> Any:
        if "defekt" in text:
            raise RuntimeError("synthetic")
        return run(text, *args)

    monkeypatch.setattr(gateway._pipeline, "run", broken)
    upstream = Upstream()
    app = _app(gateway, upstream, tmp_path, max_concurrent=1, admission_wait_s=0.2)
    failed = Call(app, _body(f"defekt {MAIL}"))
    with pytest.raises(RuntimeError, match="synthetic"):
        await failed.done()
    left = stored_sessions(gateway)
    later = await Call(app, _body("hallo"), KEY_A).done()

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
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold: Hold, seen: list[str]
) -> None:
    monkeypatch.setattr(server, "STOP_WAIT_S", 0.05)
    app = _app(gateway, Upstream(), tmp_path)
    async with app.router.lifespan_context(app):
        call = Call(app, _body(f"{HOLD} {MAIL}"))
        await hold.reached()
    still_checking = not call.task.done()
    during = stored_sessions(gateway)
    hold.gate.set()
    await call.done()
    app.state.worker.shutdown()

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
    """Closes the event loop at once, as the end of the process does."""
    monkeypatch.setattr(server, "STOP_WAIT_S", 0.05)

    def broken() -> None:
        hold.block()
        raise ValueError(f"synthetic {MAIL}")

    app = _app(gateway, Upstream(), tmp_path)
    monkeypatch.setattr(gateway, "close", broken)

    async def serve() -> None:
        async with app.router.lifespan_context(app):
            pass
        hold.gate.set()
        app.state.worker.shutdown()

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
    def broken(self: Vault, session_id: str) -> None:
        raise RuntimeError("synthetic")

    monkeypatch.setattr(Vault, "purge", broken)
    upstream = Upstream()
    call = Call(_app(gateway, upstream, tmp_path), _body(f"Konto {IBAN}"))
    with pytest.raises(RuntimeError, match="synthetic"):
        await call.done()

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
