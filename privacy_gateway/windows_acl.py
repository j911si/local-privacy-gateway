"""Windows counterpart of the 0600 file mode: private files are local and only this account's."""

from __future__ import annotations

import errno
import os
import re
import tempfile
from pathlib import Path

# SYSTEM, local Administrators, and Owner Rights (safe because the owner itself is checked)
_TRUSTED = frozenset({"SY", "BA", "OW"})
_SID = r"(?:S-[0-9-]+|[A-Z]{2})"
# plain allow and deny entries only: any other entry type or an unknown DACL form does not match
_SDDL = re.compile(rf"O:({_SID})D:[A-Z]*((?:\((?:A|D);[A-Z]*;[^;()]*;;;{_SID}\))*)")
_ALLOWED = re.compile(rf"\(A;[^()]*;({_SID})\)")
# Windows resolves links, junctions, SUBST and mapped drives; a share ends up as \\?\UNC\server
_LOCAL_PATH = re.compile(r"(?s)\\\\\?\\([A-Za-z]:\\).*")
_LOCAL_DRIVES = frozenset({2, 3, 6})  # removable, fixed, RAM disk; not unknown, remote or CD
_SE_FILE_OBJECT = 1
_OWNER_AND_DACL = 1 | 4
_TOKEN_QUERY = 8
_TOKEN_USER = 1


def sddl_is_private(sddl: str, user: str) -> bool:
    """True when the owner and every allow entry are this user, SYSTEM or Administrators."""
    match = _SDDL.fullmatch(sddl)
    if match is None:
        return False
    # SDDL writes the built-in Administrator account (RID 500) as LA
    trusted = _TRUSTED | {user} | ({"LA"} if user.endswith("-500") else set())
    return {match.group(1), *_ALLOWED.findall(match.group(2))} <= trusted


def refuse_if_open(descriptor: int, path: Path) -> None:
    """On Windows raise unless the file is on a local drive and closed to other accounts."""
    if os.name != "nt":
        return
    if os.path.islink(path):
        raise PermissionError(errno.EACCES, "a symbolic link is refused", str(path))
    local = _LOCAL_PATH.fullmatch(_final_path(descriptor))
    if local is None or _drive_type(local.group(1)) not in _LOCAL_DRIVES:
        raise PermissionError(
            errno.EACCES, "not on a local drive, network locations are refused", str(path)
        )
    if not sddl_is_private(_file_sddl(descriptor), _user_sid()):
        raise PermissionError(
            errno.EACCES, "other accounts can open this file, keep it in your profile", str(path)
        )


def refuse_open_folder(folder: Path, *logs: Path) -> None:
    """On Windows raise when a new file in `folder` or one of the existing `logs` is refused.

    Called before any work: a log refused only at its first write is refused too late.
    """
    if os.name != "nt":
        return
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=folder, prefix=".pgw-acl-") as probe:
        refuse_if_open(probe.fileno(), Path(probe.name))
    for log in logs:
        if os.path.lexists(log):  # a dangling link must fail here, not at the first write
            with log.open("rb") as handle:
                refuse_if_open(handle.fileno(), log)


# ctypes is imported inside the functions, so no other module can pick it up from this one


def _unreadable(error: int) -> None:
    # never OSError(error): Python turns code 2 into FileNotFoundError, which callers may skip
    raise PermissionError(errno.EACCES, f"cannot read the file permissions (Windows error {error})")


def _checked(succeeded: int) -> None:
    import ctypes

    if not succeeded:
        _unreadable(ctypes.get_last_error())  # type: ignore[attr-defined]


def _final_path(descriptor: int) -> str:
    """Where the opened file really is, with a drive letter or as a network path."""
    import ctypes
    import msvcrt

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    handle = ctypes.c_void_p(msvcrt.get_osfhandle(descriptor))  # type: ignore[attr-defined]
    # 32768 characters hold the longest Windows path; a longer one would stay empty and is refused
    buffer = ctypes.create_unicode_buffer(32768)
    _checked(kernel32.GetFinalPathNameByHandleW(handle, buffer, 32768, 0))
    return buffer.value


def _drive_type(root: str) -> int:
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32")  # type: ignore[attr-defined]
    return kernel32.GetDriveTypeW(root)


def _file_sddl(descriptor: int) -> str:
    """Owner and effective DACL of the opened file itself, not of whatever the path names now."""
    import ctypes
    import msvcrt

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]
    kernel32 = ctypes.WinDLL("kernel32")  # type: ignore[attr-defined]
    security, text = ctypes.c_void_p(), ctypes.c_void_p()
    handle = ctypes.c_void_p(msvcrt.get_osfhandle(descriptor))  # type: ignore[attr-defined]
    status = advapi32.GetSecurityInfo(
        handle, _SE_FILE_OBJECT, _OWNER_AND_DACL, None, None, None, None, ctypes.byref(security)
    )
    if status:
        _unreadable(status)
    try:
        _checked(
            advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                security, 1, _OWNER_AND_DACL, ctypes.byref(text), None
            )
        )
        return ctypes.wstring_at(text)
    finally:
        kernel32.LocalFree(text)
        kernel32.LocalFree(security)


def _user_sid() -> str:
    """SID of the account this process runs as."""
    import ctypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]
    kernel32 = ctypes.WinDLL("kernel32")  # type: ignore[attr-defined]
    token, text = ctypes.c_void_p(), ctypes.c_void_p()
    # -1 is the pseudo handle of the current process
    _checked(advapi32.OpenProcessToken(ctypes.c_void_p(-1), _TOKEN_QUERY, ctypes.byref(token)))
    try:
        # TOKEN_USER starts with the pointer to the SID; pointer, attributes and SID need 84 bytes
        user = ctypes.create_string_buffer(256)
        size = ctypes.c_ulong()
        _checked(
            advapi32.GetTokenInformation(token, _TOKEN_USER, user, 256, ctypes.byref(size))
        )
        _checked(
            advapi32.ConvertSidToStringSidW(
                ctypes.c_void_p.from_buffer(user), ctypes.byref(text)
            )
        )
        return ctypes.wstring_at(text)
    finally:
        kernel32.LocalFree(text)
        kernel32.CloseHandle(token)
