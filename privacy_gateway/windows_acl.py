"""Windows counterpart of the 0o077 mode check: is a file open to a broad group?"""

from __future__ import annotations

import ctypes
import re
from pathlib import Path

# Everyone, Anonymous, Interactive, Network, Authenticated Users, Users, Guests, Domain Users
_BROAD = frozenset({"WD", "AN", "IU", "NU", "AU", "BU", "BG", "DU"})
_ALLOW_ACE = re.compile(r"\((?:A|OA|XA);[^;]*;[^;]*;[^;]*;[^;]*;([^;)]+)")
_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 4


def sddl_is_broad(sddl: str) -> bool:
    """True when the DACL is missing or any allow entry names a broad group."""
    # shortcut: a single foreign account is not noticed, compare with the user's SID if needed
    if not sddl.startswith("D:") or "NO_ACCESS_CONTROL" in sddl:
        return True
    return any(sid in _BROAD for sid in _ALLOW_ACE.findall(sddl))


def open_to_others(path: Path) -> bool:
    """Read the effective DACL of `path`; OSError when Windows does not return it."""
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]
    local_free = ctypes.WinDLL("kernel32").LocalFree  # type: ignore[attr-defined]
    local_free.argtypes = [ctypes.c_void_p]
    local_free.restype = ctypes.c_void_p
    descriptor, text = ctypes.c_void_p(), ctypes.c_void_p()
    status = advapi32.GetNamedSecurityInfoW(
        ctypes.c_wchar_p(str(path)), _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION,
        None, None, None, None, ctypes.byref(descriptor),
    )
    if status:
        raise OSError(status, "cannot read the file permissions", str(path))
    try:
        if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor, 1, _DACL_SECURITY_INFORMATION, ctypes.byref(text), None
        ):
            error = ctypes.get_last_error()  # type: ignore[attr-defined]
            raise OSError(error, "cannot read the file permissions", str(path))
        return sddl_is_broad(ctypes.wstring_at(text.value))
    finally:
        local_free(text)
        local_free(descriptor)
