"""401 and 403 write one value-free audit line per reason, path group and window."""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest

from privacy_gateway import Gateway
from privacy_gateway_proxy import server
from privacy_gateway_proxy.settings import ProxySettings

UPSTREAM = "https://upstream.test"
TOKEN = "synthetic-test-token-4c7e19"
WRONG = "synthetic-wrong-token-8d2a55"
HOST = "synthetic-foreign-host.test"
SECRETS = (TOKEN, WRONG, HOST)
BODY = b'{"model":"claude-x","max_tokens":1,"messages":[]}'
REFUSED_KEYS = {"status", "reason", "method", "suppressed"}


@pytest.fixture
def gateway(monkeypatch: pytest.MonkeyPatch) -> Iterator[Gateway]:
    monkeypatch.setenv("PGW_SKIP_USER_CONFIG", "1")
    with Gateway() as instance:
        yield instance


def _app(gateway: Gateway, tmp_path: Path, seen: list[httpx.Request], **values: object):
    def upstream(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"content": []})

    settings = ProxySettings(
        upstream_base_url=UPSTREAM, audit_dir=tmp_path / "audit", **values
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
    return server.create_app(settings, gateway, client=client)


def _client(app) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8787"
    )


def _lines(tmp_path: Path) -> list[dict]:
    return [
        json.loads(line)
        for path in sorted((tmp_path / "audit").glob("audit-*.jsonl"))
        for line in path.read_text(encoding="utf-8").splitlines()
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("headers", "status", "reason", "values"),
    [
        ({}, 401, "auth_missing", {"auth_token": TOKEN}),
        ({"x-pgw-auth": WRONG}, 401, "auth_invalid", {"auth_token": TOKEN}),
        ({"host": HOST}, 403, "host_refused", {}),
    ],
)
async def test_a_refusal_writes_one_value_free_line_without_reading_the_body(
    gateway: Gateway, tmp_path: Path, headers: dict[str, str], status: int, reason: str,
    values: dict[str, object],
) -> None:
    seen: list[httpx.Request] = []
    read: list[bytes] = []

    async def body() -> AsyncIterator[bytes]:
        read.append(BODY)
        yield BODY

    async with _client(_app(gateway, tmp_path, seen, **values)) as client:
        response = await client.post(
            "/v1/messages?beta=true", content=body(), headers=headers
        )

    assert response.status_code == status
    assert seen == []
    assert read == []
    [line] = _lines(tmp_path)
    assert line["path"] == "/v1/messages"
    assert line["verdict"] == "error"
    assert line["fields"] == []
    assert line["outgoing"]["upstream_status"] is None
    assert line["refused"] == {
        "status": status, "reason": reason, "method": "POST", "suppressed": 0,
    }


@pytest.mark.asyncio
async def test_no_token_and_no_host_value_reach_any_file_or_log(
    gateway: Gateway, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    seen: list[httpx.Request] = []
    async with _client(_app(gateway, tmp_path, seen, auth_token=TOKEN)) as client:
        await client.post(f"/v1/messages?beta={WRONG}", content=BODY)
        await client.post(f"/v1/{WRONG}", content=BODY, headers={"x-pgw-auth": WRONG})
        await client.post(f"/v1/{HOST}?beta={HOST}", content=BODY, headers={"host": HOST})

    assert seen == []
    assert len(_lines(tmp_path)) == 3
    texts = [path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()]
    texts.append(caplog.text.encode())
    for secret in SECRETS:
        forms = {secret.encode(), hashlib.sha256(secret.encode()).hexdigest().encode()}
        for form in forms:
            assert not any(form in text for text in texts)


@pytest.mark.asyncio
async def test_a_flood_writes_one_line_and_counts_the_rest(
    gateway: Gateway, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    seen: list[httpx.Request] = []
    app = _app(gateway, tmp_path, seen, auth_token=TOKEN)
    now = [1000.0]
    app.state.refusals.clock = lambda: now[0]
    caplog.set_level(logging.WARNING, logger="privacy_gateway_proxy")
    async with _client(app) as client:
        for _ in range(50):
            assert (await client.post("/v1/messages", content=BODY)).status_code == 401
        assert len(_lines(tmp_path)) == 1
        now[0] += server.REFUSAL_WINDOW_S
        await client.post("/v1/messages", content=BODY)

    lines = _lines(tmp_path)
    assert [line["refused"]["suppressed"] for line in lines] == [0, 49]
    assert caplog.text.count("refused 401") == 2
    old = list(tmp_path.rglob("audit.jsonl"))
    assert old
    assert sum(path.read_text().count('"rejected"') for path in old) <= 2
    assert seen == []


@pytest.mark.asyncio
async def test_a_tokenless_hello_does_not_hide_a_refused_message_request(
    gateway: Gateway, tmp_path: Path
) -> None:
    seen: list[httpx.Request] = []
    async with _client(_app(gateway, tmp_path, seen, auth_token=TOKEN)) as client:
        await client.head("/api/hello")
        await client.post("/v1/messages", content=BODY)
        await client.post(f"/v1/{WRONG}", content=BODY)

    assert [(line["path"], line["refused"]["method"]) for line in _lines(tmp_path)] == [
        ("/…/…", "HEAD"), ("/v1/messages", "POST"),
    ]
    assert seen == []


@pytest.mark.asyncio
async def test_other_rejections_carry_no_refused_object(
    gateway: Gateway, tmp_path: Path
) -> None:
    seen: list[httpx.Request] = []
    async with _client(_app(gateway, tmp_path, seen)) as client:
        await client.post("/v1/other", content=BODY)

    [line] = _lines(tmp_path)
    assert "refused" not in line


def test_refused_keys_are_the_reviewed_set() -> None:
    entry = server.audit_trail.entry(
        session_key="-", path="-", streaming=False, duration_ms=0, verdict="error",
        checked=[], findings=[], unchecked=[], observed=None, leakage="ok", payload=None,
        rescan=server.audit_trail.Rescan("skipped"),
        refused={"status": 401, "reason": "auth_missing", "method": "GET", "suppressed": 0},
    )
    assert set(entry["refused"]) == REFUSED_KEYS
