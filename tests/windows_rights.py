"""What a Windows account may be unable to do, told apart from a failed test.

A test is skipped only when Windows itself reports the missing right. In CI that is a failure, so
the checks always run there; only the standard-user job sets PGW_TEST_STANDARD_USER.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

ERROR_ACCESS_DENIED = 5
ERROR_PRIVILEGE_NOT_HELD = 1314


def missing(right: str) -> None:
    if "CI" in os.environ and os.environ.get("PGW_TEST_STANDARD_USER") != "1":
        pytest.fail(f"CI must run this test, but this account lacks: {right}")
    pytest.skip(f"this account lacks: {right}")


def symlink(link: Path, target: Path, *, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError as error:
        if getattr(error, "winerror", None) != ERROR_PRIVILEGE_NOT_HELD:
            raise
        missing("SeCreateSymbolicLinkPrivilege (administrator or Developer Mode)")


def need_restore_privilege() -> None:
    """Privilege names are the same in every display language."""
    listed = subprocess.run(["whoami", "/priv"], capture_output=True, check=True).stdout
    assert b"SeChangeNotifyPrivilege" in listed, "no privilege list"  # every account has it
    if b"SeRestorePrivilege" not in listed:
        missing("SeRestorePrivilege (administrator)")


def need_share(unc: Path) -> None:
    try:
        os.listdir(unc.anchor)  # the share itself, a refusal further down is a real failure
    except OSError as error:
        if getattr(error, "winerror", None) != ERROR_ACCESS_DENIED:
            raise
        missing(f"access to the administrative share {unc.drive}")


def guest_account() -> str:
    """The local Guest account as icacls takes it; its name depends on the display language."""
    script = (
        "[Security.Principal.NTAccount]::new($env:COMPUTERNAME)"
        ".Translate([Security.Principal.SecurityIdentifier]).Value"
    )
    run = subprocess.run(
        ["powershell", "-NoProfile", "-Command", script], capture_output=True, check=True
    )
    machine = run.stdout.decode("ascii").strip()
    assert re.fullmatch(r"S-1-5-21-\d+-\d+-\d+", machine), machine
    return f"*{machine}-501"


def icacls(path: Path, *arguments: str) -> None:
    run = subprocess.run(
        ["icacls", str(path), *arguments],
        capture_output=True,
        encoding="oem",  # not the ANSI code page: umlauts in a German message broke the reader
        errors="replace",
        check=False,
    )
    assert run.returncode == 0, run.stdout + run.stderr
