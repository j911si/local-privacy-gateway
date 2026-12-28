"""A query value that only the body or an earlier request identifies is not forwarded."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from privacy_gateway import Gateway
from privacy_gateway_proxy import server
from privacy_gateway_proxy.settings import ProxySettings

from ._send import BASE, UPSTREAM, ok_upstream, send

NAME = "Schneider"
QUERY = f"?beta={NAME}"


@pytest.fixture
def gateway(monkeypatch: pytest.MonkeyPatch) -> Iterator[Gateway]:
    monkeypatch.setenv("PGW_SKIP_USER_CONFIG", "1")
    with Gateway() as instance:
        yield instance


def _body(text: str, *, keyed: bool = True, **extra: object) -> dict:
    body = {**BASE, "messages": [{"role": "user", "content": text}], **extra}
    if not keyed:
        del body["metadata"]
    return body


def _proxy(gateway: Gateway, tmp_path: Path, sent: list[httpx.Request]) -> httpx.AsyncClient:
    """One application for several requests, so its sessions stay in memory."""

    def upstream(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return ok_upstream(request)

    app = server.create_app(
        ProxySettings(upstream_base_url=UPSTREAM, audit_dir=tmp_path / "audit"), gateway,
        client=httpx.AsyncClient(transport=httpx.MockTransport(upstream)),
    )
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8787"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/v1/messages", "/v1/messages/count_tokens"])
@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("keyed", [False, True])
async def test_a_value_the_body_teaches_is_refused_in_the_query(
    gateway: Gateway, tmp_path: Path, path: str, stream: bool, keyed: bool
) -> None:
    body = _body(f"Frau {NAME}", keyed=keyed, stream=stream)
    run = await send(gateway, tmp_path, body, path=path + QUERY)
    assert run.status == 400
    assert not run.sent
    assert "PERSON_LAST_NAME" in run.body.decode()
    assert NAME not in run.body.decode()
    assert [entry["verdict"] for entry in run.entries] == ["blocked"]
    assert run.entries[0]["outgoing"]["rescan"]["findings"][-1]["cls"] == "PERSON_LAST_NAME"
    assert NAME not in json.dumps(run.entries)


@pytest.mark.asyncio
async def test_a_value_an_earlier_request_taught_is_refused_in_the_query(
    gateway: Gateway, tmp_path: Path
) -> None:
    # the key is in the body, so the scan before the body is read uses another session
    first = await send(gateway, tmp_path, _body(f"Frau {NAME}"))
    assert first.status == 200
    run = await send(gateway, tmp_path, _body("hallo"), path=f"/v1/messages{QUERY}")
    assert run.status == 400
    assert not run.sent


@pytest.mark.asyncio
async def test_a_header_finding_decides_the_answer_before_a_query_finding(
    gateway: Gateway, tmp_path: Path
) -> None:
    run = await send(
        gateway, tmp_path, _body(f"Frau {NAME}"), headers={"x-note": NAME},
        path=f"/v1/messages{QUERY}",
    )
    assert run.status == 422
    assert not run.sent
    assert len(run.entries[0]["outgoing"]["rescan"]["findings"]) == 2


@pytest.mark.asyncio
async def test_the_usual_query_is_still_forwarded(gateway: Gateway, tmp_path: Path) -> None:
    run = await send(gateway, tmp_path, _body(f"Frau {NAME}"), path="/v1/messages?beta=true")
    assert run.status == 200
    assert run.sent[0].url.query == b"beta=true"
    assert NAME not in run.sent[0].content.decode()


@pytest.mark.asyncio
async def test_the_query_of_claude_code_passes_when_the_word_is_a_password_in_the_body(
    gateway: Gateway, tmp_path: Path
) -> None:
    async with _proxy(gateway, tmp_path, []) as proxy:
        first = await proxy.post("/v1/messages?beta=true", json=_body('{"password": "true"}'))
        later = await proxy.post("/v1/messages?beta=true", json=_body("hallo"))
        other = await proxy.post("/v1/messages?after_id=true", json=_body("hallo"))
        both = await proxy.post("/v1/messages?beta=true&limit=1", json=_body("hallo"))
    statuses = [answer.status_code for answer in (first, later, other, both)]
    assert statuses == [200, 200, 400, 400]


@pytest.mark.asyncio
@pytest.mark.parametrize("place", ["query", "header"])
async def test_a_value_another_request_teaches_just_before_sending_is_refused(
    gateway: Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str
) -> None:
    """The check for a closed client gives other requests of the session a turn."""
    sent: list[httpx.Request] = []
    gone = server._client_gone
    async with _proxy(gateway, tmp_path, sent) as proxy:

        async def taught_meanwhile(request: Any) -> bool:
            monkeypatch.setattr(server, "_client_gone", gone)
            assert (await proxy.post("/v1/messages", json=_body(f"Frau {NAME}"))).is_success
            return await gone(request)

        monkeypatch.setattr(server, "_client_gone", taught_meanwhile)
        answer = await proxy.post(
            "/v1/messages" + (QUERY if place == "query" else ""), json=_body("hallo"),
            headers={"x-note": NAME} if place == "header" else {},
        )
    assert answer.status_code == (400 if place == "query" else 422)
    assert len(sent) == 1
