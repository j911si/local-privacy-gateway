"""Body limit, admission, disconnect and connect timeout of the proxy (synthetic data only)."""

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from starlette.requests import Request

from privacy_gateway.model import ConfigError
from privacy_gateway_proxy import server
from privacy_gateway_proxy.settings import ProxySettings, load_settings
from tests.proxy.test_server import UPSTREAM, _recording_handler, build, request_body


def _settings(tmp_path: Path, **values: object) -> ProxySettings:
    return ProxySettings(upstream_base_url=UPSTREAM, audit_dir=tmp_path / "audit", **values)


def _verdicts(tmp_path: Path) -> list[str]:
    return [
        json.loads(line)["verdict"]
        for path in sorted((tmp_path / "audit").glob("audit-*.jsonl"))
        for line in path.read_text(encoding="utf-8").splitlines()
    ]


async def _chunks(data: bytes, gate: asyncio.Event | None = None) -> AsyncIterator[bytes]:
    for start in range(0, len(data), 4096):
        yield data[start : start + 4096]
    if gate is not None:
        await gate.wait()


@pytest.mark.asyncio
async def test_a_body_over_the_declared_limit_gets_413_without_upstream_call(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    called: list[httpx.Request] = []
    settings = _settings(tmp_path, max_body_bytes=1000)
    client, _, _ = build(monkeypatch, _recording_handler(called), settings=settings)
    body = request_body()
    body["messages"][0]["content"] = "x" * 2000
    async with client:
        response = await client.post("/v1/messages", json=body)

    assert response.status_code == 413
    assert response.json()["error"]["type"] == "privacy_gateway_too_large"
    assert called == []
    assert _verdicts(tmp_path) == ["error"]


@pytest.mark.asyncio
async def test_a_chunked_body_without_content_length_is_cut_off_at_the_limit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    called: list[httpx.Request] = []
    settings = _settings(tmp_path, max_body_bytes=10_000, max_concurrent=1)
    client, _, _ = build(monkeypatch, _recording_handler(called), settings=settings)
    data = json.dumps({**request_body(), "padding": "x" * 50_000}).encode()
    async with client:
        sent: list[httpx.Request] = []

        async def keep(request: httpx.Request) -> None:
            sent.append(request)

        client.event_hooks["request"] = [keep]
        response = await client.post("/v1/messages", content=_chunks(data))
        assert "content-length" not in sent[0].headers
        follow_up = await client.post("/v1/messages", json=request_body())

    assert response.status_code == 413
    assert response.json()["error"]["type"] == "privacy_gateway_too_large"
    assert len(called) == 1  # only the follow-up: the slot of the refused request was released
    assert follow_up.status_code == 200
    assert _verdicts(tmp_path)[0] == "error"


@pytest.mark.asyncio
async def test_a_request_past_the_admission_wait_gets_503_while_health_answers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    called: list[httpx.Request] = []
    settings = _settings(tmp_path, max_concurrent=1, admission_wait_s=0.2)
    client, _, _ = build(monkeypatch, _recording_handler(called), settings=settings)
    gate = asyncio.Event()
    held = json.dumps(request_body()).encode()

    async def trickle() -> AsyncIterator[bytes]:
        for byte in held[:-1]:
            yield bytes([byte])
            if not gate.is_set():
                await asyncio.sleep(0.05)
        yield held[-1:]

    async with client:
        first = asyncio.create_task(client.post("/v1/messages", content=trickle()))
        await asyncio.sleep(0.05)
        busy = await client.post("/v1/messages", json=request_body())
        health = await client.get("/health")
        gate.set()
        done = await first

    assert busy.status_code == 503
    assert busy.headers["retry-after"] == server.RETRY_AFTER_S
    assert busy.json()["error"]["type"] == "privacy_gateway_busy"
    assert health.status_code == 200
    assert done.status_code == 200
    assert len(called) == 1
    assert sorted(_verdicts(tmp_path)) == ["error", "ok"]


@pytest.mark.asyncio
async def test_a_stalled_upload_gets_408_and_frees_its_slot(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    called: list[httpx.Request] = []
    settings = _settings(tmp_path, max_concurrent=1, admission_wait_s=0.2)
    client, _, _ = build(monkeypatch, _recording_handler(called), settings=settings)
    never = asyncio.Event()
    async with client:
        stalled = await client.post("/v1/messages", content=_chunks(b'{"model"', never))
        later = await client.post("/v1/messages", json=request_body())

    assert stalled.status_code == 408
    assert stalled.json()["error"]["type"] == "privacy_gateway_request_timeout"
    assert later.status_code == 200
    assert len(called) == 1
    assert _verdicts(tmp_path) == ["error", "ok"]


@pytest.mark.asyncio
async def test_a_normal_and_a_one_megabyte_request_still_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called: list[httpx.Request] = []
    client, _, _ = build(monkeypatch, _recording_handler(called))
    large = request_body()
    large["messages"][0]["content"] = "Der Bericht zur Wartung ist fertig. " * 30_000
    assert len(json.dumps(large)) > 1_000_000
    async with client:
        normal = await client.post("/v1/messages", json=request_body())
        big = await client.post("/v1/messages", json=large)

    assert (normal.status_code, big.status_code) == (200, 200)
    assert len(called) == 2


@pytest.mark.asyncio
async def test_a_client_gone_before_the_upstream_call_is_not_forwarded(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    called: list[httpx.Request] = []

    async def gone(self: Request) -> bool:
        return True

    monkeypatch.setattr(Request, "is_disconnected", gone)
    client, _, _ = build(monkeypatch, _recording_handler(called), settings=_settings(tmp_path))
    async with client:
        response = await client.post("/v1/messages", json=request_body())

    assert response.status_code == server.CLIENT_CLOSED
    assert called == []
    assert _verdicts(tmp_path) == ["error"]


@pytest.mark.asyncio
async def test_an_upstream_connect_timeout_is_a_502_and_frees_the_slot(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("synthetic", request=request)

    settings = _settings(tmp_path, max_concurrent=1, admission_wait_s=0.2)
    client, _, _ = build(monkeypatch, handler, settings=settings)
    async with client:
        first = await client.post("/v1/messages", json=request_body())
        second = await client.post("/v1/messages", json=request_body())

    assert (first.status_code, second.status_code) == (502, 502)
    assert _verdicts(tmp_path) == ["error", "error"]
    assert server.UPSTREAM_TIMEOUT.connect == 10.0


def test_the_limits_come_from_the_environment_and_are_validated() -> None:
    env = {
        "PGW_PROXY_MAX_BODY_BYTES": "2048",
        "PGW_PROXY_MAX_CONCURRENT": "2",
        "PGW_PROXY_ADMISSION_WAIT": "1.5",
    }
    settings = load_settings(env)
    assert (settings.max_body_bytes, settings.max_concurrent, settings.admission_wait_s) == (
        2048, 2, 1.5,
    )
    for name, value in [
        ("PGW_PROXY_MAX_BODY_BYTES", "0"),
        ("PGW_PROXY_MAX_CONCURRENT", "x"),
        ("PGW_PROXY_ADMISSION_WAIT", "nan"),
        ("PGW_PROXY_ADMISSION_WAIT", "-1"),
    ]:
        with pytest.raises(ConfigError):
            load_settings({name: value})
