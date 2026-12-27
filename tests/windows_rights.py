"""What a Windows account may be unable to do, told apart from a failed test.

A test is skipped only when Windows itself reports the missing right. In CI that is a failure, so
the checks always run there; only the standard-user job sets PGW_TEST_STANDARD_USER.
"""

from __future__ import annotations

import os
import struct
import subprocess
from pathlib import Path

import pytest

ERROR_ACCESS_DENIED = 5
ERROR_PRIVILEGE_NOT_HELD = 1314
SID_TYPE_DOMAIN = 3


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
    if b"SeChangeNotifyPrivilege" not in listed:  # every account has it
        pytest.fail("whoami returned no privilege list")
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
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    sid, domain = ctypes.create_string_buffer(68), ctypes.create_unicode_buffer(256)
    sid_size, domain_size, kind = wintypes.DWORD(68), wintypes.DWORD(256), wintypes.DWORD()
    name = ctypes.c_wchar_p(os.environ["COMPUTERNAME"])
    sizes = ctypes.byref(sid_size), domain, ctypes.byref(domain_size), ctypes.byref(kind)
    if not advapi32.LookupAccountNameW(None, name, sid, *sizes):
        raise ctypes.WinError(ctypes.get_last_error())
    # the machine itself, not its computer account in a Windows domain
    assert kind.value == SID_TYPE_DOMAIN, kind.value
    parts = struct.unpack_from(f"<{sid.raw[1]}I", sid.raw, 8)
    assert len(parts) == 4 and parts[0] == 21, "not a machine SID"
    return "*S-1-5-" + "-".join(map(str, parts)) + "-501"


def icacls(path: Path, *arguments: str) -> None:
    run = subprocess.run(
        ["icacls", str(path), *arguments],
        capture_output=True,
        encoding="oem",  # not the ANSI code page: umlauts in a German message broke the reader
        errors="replace",
        check=False,
    )
    assert run.returncode == 0, run.stdout + run.stderr
