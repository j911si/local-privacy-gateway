"""Windows counterpart of the 0600 file mode: only this account may open a private file."""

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
    """On Windows raise when another account can open the file or its ACL cannot be read."""
    if os.name != "nt":
        return
    if os.path.islink(path):
        raise PermissionError(errno.EACCES, "a symbolic link is refused", str(path))
    if not sddl_is_private(_file_sddl(descriptor), _user_sid()):
        raise PermissionError(
            errno.EACCES, "other accounts can open this file, keep it in your profile", str(path)
        )


def refuse_open_folder(folder: Path) -> None:
    """On Windows raise when a new file in `folder` or a log already there is open to others.

    Called before any work: a log refused only at its first write is refused too late.
    """
    if os.name != "nt":
        return
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=folder, prefix=".pgw-acl-") as probe:
        refuse_if_open(probe.fileno(), Path(probe.name))
    for log in folder.glob("*.jsonl"):
        with log.open("rb") as handle:
            refuse_if_open(handle.fileno(), log)


# ctypes is imported inside the functions, so no other module can pick it up from this one


def _checked(succeeded: int) -> None:
    import ctypes

    if not succeeded:
        error = ctypes.get_last_error()  # type: ignore[attr-defined]
        raise OSError(error, "cannot read the file permissions")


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
        raise OSError(status, "cannot read the file permissions")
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
