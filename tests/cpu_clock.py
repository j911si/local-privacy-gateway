"""CPU time of this process, fine enough to compare two short measurements on Windows too."""

from __future__ import annotations

import sys
import time

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    # time.process_time() moves in steps of 15.6 ms there: 2 ms of work read as 0 or as 15.6.
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel32.QueryProcessCycleTime.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_ulonglong)]
    _kernel32.QueryProcessCycleTime.restype = wintypes.BOOL

    def _cycles() -> int:
        value = ctypes.c_ulonglong()
        if not _kernel32.QueryProcessCycleTime(_kernel32.GetCurrentProcess(), ctypes.byref(value)):
            raise ctypes.WinError(ctypes.get_last_error())
        return value.value

    def _cycles_per_second() -> float:
        """Cycles of one second by the coarse clock, read right after two of its steps."""
        step = time.process_time()
        while (started := time.process_time()) == step:
            pass
        first = _cycles()
        while (now := time.process_time()) < started + 1:
            pass
        return (_cycles() - first) / (now - started)

    _RATE = _cycles_per_second()

    def cpu_seconds() -> float:
        # 10 % too long on purpose: a limit in seconds never gets looser than with the system clock,
        # and a ratio of two readings stays the same.
        return 1.1 * _cycles() / _RATE
else:
    cpu_seconds = time.process_time
