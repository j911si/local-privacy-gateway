"""`tool_result` and `tool_use` inside a `tool_result` are pseudonymized like at message level."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from privacy_gateway import Gateway

from ._send import BASE, IBAN, send

ORG = "Beispielwerk GmbH"  # not a blocking class: left in plain text instead of giving 422
TEXT = f"Rechnung der Firma {ORG}, IBAN {IBAN}."
BLOCKS = {
    "tool_result_string": {"type": "tool_result", "tool_use_id": "t2", "content": TEXT},
    "tool_result_blocks": {
        "type": "tool_result",
        "tool_use_id": "t2",
        "content": [{"type": "text", "text": TEXT}],
    },
    "tool_use_value": {"type": "tool_use", "id": "t2", "name": "n", "input": {"a": [TEXT]}},
    "tool_use_key": {"type": "tool_use", "id": "t2", "name": "n", "input": {TEXT: "x"}},
}
SENT_PATH = "messages[0].content[2].content[0]"  # the placeholder notice comes first


@pytest.fixture
def gateway(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Gateway]:
    monkeypatch.setenv("PGW_SKIP_USER_CONFIG", "1")
    monkeypatch.setenv("PGW_VAULT_DB", str(tmp_path / "vault.db"))
    monkeypatch.setenv("PGW_VAULT_KEY_FILE", str(tmp_path / "vault.key"))
    with Gateway() as instance:
        yield instance


def _echo(request: httpx.Request) -> httpx.Response:
    sent = json.loads(request.content)["messages"][0]["content"][-1]["content"][0]
    return httpx.Response(200, json={"content": [{"type": "text", "text": json.dumps(sent)}]})


@pytest.mark.asyncio
@pytest.mark.parametrize("block", BLOCKS.values(), ids=BLOCKS)
async def test_a_nested_block_is_pseudonymized_restored_and_byte_stable(
    gateway: Gateway, tmp_path: Path, block: dict[str, Any]
) -> None:
    result = {"type": "tool_result", "tool_use_id": "t1", "content": [block]}
    content = [{"type": "text", "text": "hallo"}, result]
    body = {**BASE, "messages": [{"role": "user", "content": content}]}

    first = await send(gateway, tmp_path, body, handler=_echo)
    second = await send(gateway, tmp_path, body, handler=_echo)

    assert first.status == second.status == 200
    sent = first.sent[0].content.decode()
    assert "Beispielwerk" not in sent and IBAN not in sent
    assert "<IBAN_001>" in sent
    assert second.sent[0].content == first.sent[0].content
    assert json.loads(json.loads(first.body)["content"][0]["text"]) == block

    fields = [f for f in first.entries[-1]["fields"] if f["path"].startswith(SENT_PATH)]
    assert fields and {field["status"] for field in fields} == {"checked"}


@pytest.mark.asyncio
@pytest.mark.parametrize("block", BLOCKS.values(), ids=BLOCKS)
async def test_an_organization_alone_does_not_leave_in_plain_text(
    gateway: Gateway, tmp_path: Path, block: dict[str, Any]
) -> None:
    only_org = json.loads(json.dumps(block).replace(f", IBAN {IBAN}", ""))
    result = {"type": "tool_result", "tool_use_id": "t1", "content": [only_org]}
    body = {**BASE, "messages": [{"role": "user", "content": [result]}]}

    run = await send(gateway, tmp_path, body)

    assert run.status == 200
    assert "Beispielwerk" not in run.sent[0].content.decode()
