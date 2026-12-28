"""A query value that only the body or an earlier request identifies is not forwarded."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from privacy_gateway import Gateway

from ._send import BASE, send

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
    body = _body('{"password": "true"}')
    for query, status in (("beta=true", 200), ("beta=true", 200), ("after_id=true", 400)):
        run = await send(gateway, tmp_path, body, path=f"/v1/messages?{query}")
        assert run.status == status
