"""Value-free JSON Lines audit log."""

from __future__ import annotations

import builtins
import errno
import json
import os
import re
import sqlite3
import stat
import sys
import threading
from collections.abc import Callable
from datetime import UTC, date, datetime
from pathlib import Path

from . import model
from .locations import refuse_remote_location
from .windows_acl import refuse_if_open

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

DAILY_FILE = re.compile(r"^audit-(\d{4}-\d{2}-\d{2})\.jsonl$")
RETENTION_DAYS = 180
RECORD_VERSION = 2


class AuditLog:
    """Appends one JSON object per event; disabled when path is None."""

    def __init__(self, path: Path | None) -> None:
        self._path = Path(path) if path is not None else None
        self._lock = threading.Lock()  # the proxy writes from two threads

    def pseudonymize(
        self,
        audit_id: str,
        counts: dict[str, int],
        token_count: int,
        leakage: str,
        duration_ms: int,
    ) -> None:
        self._write(
            "pseudonymize",
            audit_id=audit_id,
            counts=counts,
            token_count=token_count,
            leakage=leakage,
            duration_ms=duration_ms,
        )

    def session_pseudonymize(
        self,
        audit_id: str,
        new_tokens: int,
        reused_tokens: int,
        leakage: str,
        duration_ms: int,
    ) -> None:
        self._write(
            "session_pseudonymize",
            audit_id=audit_id,
            new_tokens=new_tokens,
            reused_tokens=reused_tokens,
            leakage=leakage,
            duration_ms=duration_ms,
        )

    def proxy_request(
        self,
        path: str,
        fields: int,
        tokens: int,
        leakage: str,
        streaming: bool,
        duration_ms: int,
        *,
        system_transformed: bool = True,
    ) -> None:
        self._write(
            "proxy_request",
            path=path,
            fields=fields,
            tokens=tokens,
            leakage=leakage,
            streaming=streaming,
            duration_ms=duration_ms,
            system_transformed=system_transformed,
        )

    def restore(
        self, audit_id: str, restored_count: int, unknown_token_count: int, mode: str
    ) -> None:
        self._write(
            "restore",
            audit_id=audit_id,
            restored_count=restored_count,
            unknown_token_count=unknown_token_count,
            mode=mode,
        )

    def vault_purge(self, sessions: int) -> None:
        self._write("vault_purge", sessions=sessions)

    def error(self, exc_type: str, stage: str) -> None:
        self._write("error", exc_type=exc_type, stage=stage)

    def batch(self) -> AuditBatch:
        """A log that holds its lines until `flush` writes them here."""
        return AuditBatch(self)

    def _write(self, event: str, **fields: object) -> None:
        if self._path is None:
            return
        record = {"ts": datetime.now(UTC).isoformat(), "event": event, **fields}
        self._append(json.dumps(record, ensure_ascii=False) + "\n")

    def _append(self, lines: str) -> None:
        """Write complete lines; the location and the permissions are checked every time."""
        refuse_remote_location(self._path)
        parent = self._path.parent
        parent.mkdir(parents=True, exist_ok=True)
        os.chmod(parent, 0o700)
        with self._lock:
            _append_to(self._path, lines)


def _append_to(path: Path, lines: str, flags: int = 0) -> None:
    """Append complete lines, on a new line if a failed write left a piece of one."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | flags, 0o600)
    try:
        if hasattr(os, "fchmod"):  # missing on Windows before Python 3.13
            os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "a", encoding="utf-8", closefd=False) as handle:
            refuse_if_open(descriptor, path)
            if stat.S_ISREG(os.fstat(descriptor).st_mode):
                if fcntl is not None:
                    # held until the file is closed: no other process writes after the check
                    fcntl.flock(descriptor, fcntl.LOCK_EX)
                if not _ends_a_line(descriptor, path):
                    lines = "\n" + lines
            handle.write(lines)
        log = os.fstat(descriptor)
        if stat.S_ISREG(log.st_mode) and not log.st_nlink:
            raise FileNotFoundError(errno.ENOENT, "the audit log was deleted during the write")
    finally:
        os.close(descriptor)


def _ends_a_line(descriptor: int, path: Path) -> bool:
    """Whether the open log is empty or ends a line; False when unsure, an empty line does no harm."""
    log = os.fstat(descriptor)
    if not log.st_size:
        return True
    # The open file itself, not its name: a pipe that took the name would lose a line to this reader.
    same = {
        "linux": f"/proc/self/fd/{descriptor}",
        "darwin": f"/.vol/{log.st_dev}/{log.st_ino}",
        "win32": path,  # no pipes among the files there
    }.get(sys.platform)
    if same is None:
        return False
    try:
        with open(same, "rb") as handle:
            if not os.path.samestat(os.fstat(handle.fileno()), log):
                return False
            handle.seek(-1, os.SEEK_END)
            return handle.read(1) == b"\n"
    except OSError:
        return False


def error_code(exc: BaseException) -> str:
    """The type name of a built-in, sqlite3 or own exception; `other` for a name others chose."""
    name = type(exc).__name__
    known = any(getattr(module, name, None) is type(exc) for module in (builtins, sqlite3, model))
    return name if known else "other"


class AuditBatch(AuditLog):
    """Lines of one answer, written together so that they share one check of the location."""

    def __init__(self, log: AuditLog) -> None:
        super().__init__(log._path)
        self._log = log
        self._lines: list[str] = []

    def _append(self, lines: str) -> None:
        self._lines.append(lines)

    def __len__(self) -> int:
        return len(self._lines)

    def flush(self) -> None:
        lines, self._lines = self._lines, []
        if lines:
            self._log._append("".join(lines))


class RequestAuditLog:
    """Daily `audit-YYYY-MM-DD.jsonl` files (UTC) for value-free v2 entries."""

    def __init__(
        self,
        directory: Path,
        *,
        clock: Callable[[], datetime] | None = None,
        prefix: str = "audit",
    ) -> None:
        self.directory = Path(directory).expanduser()
        self._clock = clock if clock is not None else (lambda: datetime.now(UTC))
        self._rotated_on: date | None = None
        self._prefix = prefix
        self._lock = threading.Lock()

    def write(self, event: str, fields: dict[str, object]) -> Path:
        """Append one entry to today's file, rotating old files once per day and process."""
        with self._lock:
            return self._append(event, fields)

    def _append(self, event: str, fields: dict[str, object]) -> Path:
        now = self._clock().astimezone(UTC)
        refuse_remote_location(self.directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        os.chmod(self.directory, 0o700)
        today = now.date()
        if self._rotated_on != today:
            rotate(self.directory, today, prefix=self._prefix)
            self._rotated_on = today
        path = self.directory / f"{self._prefix}-{today.isoformat()}.jsonl"
        record = {"v": RECORD_VERSION, "event": event, "ts": now.isoformat(), **fields}
        line = json.dumps(record, ensure_ascii=False) + "\n"
        _append_to(path, line, getattr(os, "O_NOFOLLOW", 0))
        return path


def rotate(
    directory: Path, today: date, keep_days: int = RETENTION_DAYS, *, prefix: str = "audit"
) -> list[Path]:
    """Delete daily `prefix-` files dated `keep_days` or more days before `today`; others stay."""
    daily = re.compile(rf"^{re.escape(prefix)}-(\d{{4}}-\d{{2}}-\d{{2}})\.jsonl$")
    removed: list[Path] = []
    for path in Path(directory).iterdir():
        match = daily.match(path.name)
        if match is None or not path.is_file() or path.is_symlink():
            continue
        try:
            day = date.fromisoformat(match.group(1))
        except ValueError:
            continue
        if (today - day).days >= keep_days:
            path.unlink()
            removed.append(path)
    return removed

