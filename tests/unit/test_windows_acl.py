"""On Windows the key and token files must not be readable by broad groups, as 0600 on POSIX."""

from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

from privacy_gateway.model import VaultError
from privacy_gateway.vault import load_or_create_key
from privacy_gateway.windows_acl import sddl_is_broad
from privacy_gateway_proxy.settings import ConfigError, _read_token_file

windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows ACLs")

# Everyone, Anonymous, Interactive, Authenticated Users, BUILTIN\Users
BROAD_SIDS = {"S-1-1-0", "S-1-5-7", "S-1-5-4", "S-1-5-11", "S-1-5-32-545"}
# ReadData, GenericAll, GenericRead
READ_BITS = 0x1 | 0x10000000 | 0x80000000
ACL_SCRIPT = (
    "(Get-Acl -LiteralPath $env:PGW_ACL_PATH).Access | ForEach-Object { '{0}|{1}|{2}' -f "
    "$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value, "
    "[int64]$_.FileSystemRights, $_.AccessControlType }"
)


def broad_readers(path: Path) -> list[str]:
    """Allow entries of the effective DACL (inherited included) that let broad groups read."""
    shell = shutil.which("pwsh") or "powershell"
    # keep a pwsh 7 PSModulePath out of a Windows PowerShell 5.1 fallback
    env = {k: v for k, v in os.environ.items() if k != "PSModulePath"}
    run = subprocess.run(
        [shell, "-NoProfile", "-NonInteractive", "-Command", ACL_SCRIPT],
        env={**env, "PGW_ACL_PATH": str(path)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    out = run.stdout
    entries = [line.split("|") for line in out.splitlines() if line.count("|") == 2]
    assert entries, f"no ACL entries read for {path}"
    return [
        f"{sid} rights={rights}"
        for sid, rights, kind in entries
        if kind == "Allow" and sid in BROAD_SIDS and int(rights) & READ_BITS
    ]


@pytest.fixture
def outside_profile() -> Iterator[Path]:
    """A directory on the system drive, outside the user profile and its ACLs."""
    root = Path(os.environ.get("SystemDrive", "C:") + "\\") / f"pgw-acl-{uuid.uuid4().hex}"
    root.mkdir()
    yield root
    shutil.rmtree(root, ignore_errors=True)


@pytest.mark.parametrize(
    ("sddl", "broad"),
    [
        ("D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;S-1-5-21-1-2-3-1001)", False),
        ("D:AI(A;ID;0x1301bf;;;AU)(A;ID;FA;;;SY)", True),
        ("D:(A;ID;0x1200a9;;;BU)", True),
        ("D:(D;;FA;;;WD)(A;;FA;;;SY)", False),
        ('D:(XA;;FR;;;WD;(@User.Title=="x"))', True),
        ("D:NO_ACCESS_CONTROL", True),
        ("", True),
    ],
)
def test_sddl_is_broad(sddl: str, broad: bool) -> None:
    assert sddl_is_broad(sddl) is broad


@windows_only
def test_key_in_profile_is_private(tmp_path: Path) -> None:
    key = tmp_path / "vault.key"
    load_or_create_key(key)
    assert broad_readers(key) == []


@windows_only
def test_key_outside_profile_is_refused(outside_profile: Path) -> None:
    key = outside_profile / "keys" / "vault.key"
    if not broad_readers(outside_profile):
        pytest.skip("system drive ACL is not broad here, nothing to refuse")
    with pytest.raises(VaultError):
        load_or_create_key(key)
    assert not key.exists()
    key.write_bytes(bytes(32))
    with pytest.raises(VaultError):
        load_or_create_key(key)


@windows_only
def test_broad_token_file_is_refused(outside_profile: Path) -> None:
    token = outside_profile / "proxy-auth-token"
    token.write_text("synthetic-test-token\n", encoding="utf-8")
    if not broad_readers(token):
        pytest.skip("system drive ACL is not broad here, nothing to refuse")
    with pytest.raises(ConfigError):
        _read_token_file(token)


@windows_only
def test_unreadable_acl_leaves_no_key_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(path: Path) -> bool:
        raise OSError(5, "cannot read the file permissions", str(path))

    monkeypatch.setattr("privacy_gateway.vault.open_to_others", fail)
    key = tmp_path / "vault.key"
    with pytest.raises(OSError):
        load_or_create_key(key)
    assert not key.exists()
