"""A text `document` inside a `tool_result` is pseudonymized like one at message level."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from privacy_gateway import Gateway
from privacy_gateway_proxy import transform

from ._send import BASE, IBAN, MAIL, send

NAME = "Frau Müller"
DATA = f"Brief an {NAME}, IBAN {IBAN}, Mail {MAIL}."
DOC_PATH = "messages[0].content[1].content[0]"
PDF = {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0xLjQK"}


def _body(source: dict[str, Any], **extra: Any) -> dict[str, Any]:
    document = {"type": "document", "source": source, **extra}
    result = {"type": "tool_result", "tool_use_id": "t1", "content": [document]}
    content = [{"type": "text", "text": "hallo"}, result]
    return {**BASE, "messages": [{"role": "user", "content": content}]}


TEXT_BODY = _body({"type": "text", "media_type": "text/plain", "data": DATA})


@pytest.fixture
def gateway(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Gateway]:
    monkeypatch.setenv("PGW_SKIP_USER_CONFIG", "1")
    monkeypatch.setenv("PGW_VAULT_DB", str(tmp_path / "vault.db"))
    monkeypatch.setenv("PGW_VAULT_KEY_FILE", str(tmp_path / "vault.key"))
    with Gateway() as instance:
        yield instance


def _echo_token(request: httpx.Request) -> httpx.Response:
    data = json.loads(request.content)["messages"][0]["content"][-1]["content"][0]["source"]["data"]
    token = data.split("IBAN ")[1].split(",")[0]
    return httpx.Response(200, json={"content": [{"type": "text", "text": f"Konto {token}"}]})


@pytest.mark.asyncio
async def test_a_text_document_in_a_tool_result_is_pseudonymized_and_restored(
    gateway: Gateway, tmp_path: Path
) -> None:
    run = await send(gateway, tmp_path, TEXT_BODY, handler=_echo_token)

    assert run.status == 200
    sent = run.sent[0].content.decode()
    for value in (IBAN, MAIL, "Müller"):
        assert value not in sent
    data = json.loads(sent)["messages"][0]["content"][-1]["content"][0]["source"]["data"]
    assert "<IBAN_001>" in data
    assert json.loads(run.body)["content"][0]["text"] == f"Konto {IBAN}"

    entry = run.entries[-1]
    sent_path = "messages[0].content[2].content[0]"  # the placeholder notice comes first
    fields = {item["path"]: item for item in entry["fields"]}
    assert fields[f"{sent_path}.source.data"]["status"] == "checked"
    assert sent_path not in fields
    assert not [hit for hit in entry["outgoing"]["rescan"]["findings"] if sent_path in hit["path"]]


@pytest.mark.asyncio
async def test_two_rounds_send_identical_bytes(gateway: Gateway, tmp_path: Path) -> None:
    first = await send(gateway, tmp_path, TEXT_BODY)
    second = await send(gateway, tmp_path, TEXT_BODY)

    assert first.status == second.status == 200
    assert first.sent[0].content == second.sent[0].content


def test_title_and_context_stay_unchecked_like_at_message_level() -> None:
    body = _body({"type": "text", "data": "x"}, title="T", context="C")
    unchecked = {
        (transform.format_path(ref.path), ref.reason)
        for ref in transform.collect_unchecked(body)
        if ref.path[0] == "messages"
    }

    assert unchecked == {(f"{DOC_PATH}.title", "other"), (f"{DOC_PATH}.context", "other")}


def test_a_binary_document_in_a_tool_result_stays_unchecked_as_a_whole() -> None:
    body = _body(PDF, title="T")
    unchecked = {
        (transform.format_path(ref.path), ref.reason)
        for ref in transform.collect_unchecked(body)
        if ref.path[0] == "messages"
    }

    assert unchecked == {(DOC_PATH, "other")}
    assert not [ref for ref in transform.collect_request_texts(body) if "content" in ref.path[3:]]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "source",
    [
        {"type": "text", "data": {"x": MAIL}},
        {"type": "text", "data": "ok", "x": MAIL},
        {"type": "text", "media_type": MAIL, "data": "ok"},
    ],
)
async def test_a_mail_outside_the_text_data_still_blocks(
    gateway: Gateway, tmp_path: Path, source: dict[str, Any]
) -> None:
    run = await send(gateway, tmp_path, _body(source))

    assert run.status == 422
    assert run.sent == []
