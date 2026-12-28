"""Command line interface behind the `pgw` entry point."""

from __future__ import annotations

import argparse
import errno
import io
import json
import os
import re
import sqlite3
import stat
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, nullcontext, redirect_stderr
from pathlib import Path
from typing import TextIO

from privacy_gateway.api import Gateway
from privacy_gateway.locations import refuse_remote_location
from privacy_gateway.model import LeakageError, PrivacyGatewayError, SummaryReport
from privacy_gateway.windows_acl import refuse_if_open

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FAIL_CLOSED = 2

REPORT_FORMATS = ("json", "text")
RESTORE_MODES = ("strict", "lenient")
LINE_ENDING = re.compile(r"\r\n|\r|\n")
FILE_COMMANDS = ("pseudonymize", "restore")
NO_FILE = {errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.ENAMETOOLONG}


def _read_input(source: str) -> tuple[str, list[str], os.stat_result | None]:
    """Return the text with LF line endings, which the rules expect, its endings and its file."""
    if source == "-":
        sys.stdin.reconfigure(encoding="utf-8", newline="")  # Windows pipes default to cp1252
        raw, origin = sys.stdin.read(), _redirected_file(sys.stdin)
    else:
        with open(source, encoding="utf-8", newline="") as handle:
            raw, origin = handle.read(), os.fstat(handle.fileno())
    return LINE_ENDING.sub("\n", raw), LINE_ENDING.findall(raw), origin


def _redirected_file(stream: TextIO | None) -> os.stat_result | None:
    """The file behind `< file` or `>> file`; None for a pipe, a terminal or a closed stream."""
    if stream is None:
        return None
    try:
        descriptor = stream.fileno()
    except (OSError, ValueError):  # replaced by an object without a descriptor
        return None
    found = os.fstat(descriptor)
    return found if stat.S_ISREG(found.st_mode) else None


def _stat(path: str | Path) -> os.stat_result | None:
    try:
        return os.stat(path)
    except FileNotFoundError:
        return None


def _refuse_overwriting(args: argparse.Namespace) -> None:
    """Raise when an output is the input or the other output, through links too.

    Called before any work and again before the first write, because a path can change until then.
    """
    if _messages_hit(args):
        raise PrivacyGatewayError("standard error goes into the input or an output")
    out, session_file = args.out, getattr(args, "session_file", None)
    source = _redirected_file(sys.stdin) if args.file == "-" else _stat(args.file)
    first = _redirected_file(sys.stdout) if out is None else _stat(out)
    second = None if session_file is None else _stat(session_file)
    first_name = "standard output" if out is None else "--out"
    for option, existing in ((first_name, first), ("--session-file", second)):
        if source is not None and existing is not None and os.path.samestat(source, existing):
            raise PrivacyGatewayError(f"{option} is the input file, choose another file")
    if first is not None and second is not None:
        same = os.path.samestat(first, second)
    else:
        same = None not in (out, session_file) and os.path.realpath(out) == os.path.realpath(session_file)
    if same:
        raise PrivacyGatewayError(f"--session-file is the file behind {first_name}, choose another file")


class _HeldMessages(io.StringIO):
    """Messages for a file, kept back until every path can be compared with that file."""

    def __init__(self, target: TextIO | None) -> None:
        super().__init__()
        self.target = target

    def release(self, harmful: bool) -> None:
        text = self.getvalue()
        self.seek(0)
        self.truncate()
        if text and self.target is not None and not harmful:
            self.target.write(text)
            self.target.flush()


def _messages_hit(args: argparse.Namespace) -> bool:
    """Whether standard error goes into the input or a named output, where a message does harm."""
    named = [args.out, getattr(args, "session_file", None)]
    if args.file != "-":
        named.append(args.file)
    return _errors_go_to([path for path in named if path is not None], args.file == "-")


def _errors_go_to(paths: Sequence[str | Path], stdin: bool) -> bool:
    """Compare the file the messages end in, also while they are held back; True when unsure."""
    try:
        errors = _redirected_file(sys.stderr.target if isinstance(sys.stderr, _HeldMessages) else sys.stderr)
        if errors is None:
            return False
        source = _redirected_file(sys.stdin) if stdin else None
    except OSError:
        return True
    if source is not None and os.path.samestat(errors, source):
        return True
    for path in paths:
        try:
            if os.path.samestat(errors, os.stat(path)):
                return True
        except ValueError:  # a NUL byte names no file
            continue
        except OSError as exc:
            if exc.errno not in NO_FILE:
                return True
    return False


@contextmanager
def _open_private(target: Path, *protected: os.stat_result | None) -> Iterator[TextIO]:
    """Open `target` for writing with its content intact, unless it is a `protected` file.

    A file created here is removed again when an error leaves it empty.
    """
    try:
        descriptor, created = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), True
    except FileExistsError:
        descriptor, created = os.open(target, os.O_WRONLY | os.O_CREAT, 0o600), False
    opened = os.fstat(descriptor)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as handle:
            refuse_if_open(descriptor, target)
            if any(other is not None and os.path.samestat(opened, other) for other in protected):
                raise PrivacyGatewayError("the input, --out and --session-file must be different files")
            yield handle
    except BaseException:
        if created:
            left = _stat(target)
            if left is not None and os.path.samestat(left, opened) and left.st_size == 0:
                os.unlink(target)
        raise


def _replace_content(handle: TextIO, text: str) -> None:
    if stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
        handle.truncate()
    handle.write(text)


def _write_private(target: Path, text: str, *protected: os.stat_result | None) -> None:
    with _open_private(target, *protected) as handle:
        _replace_content(handle, text)


def _write_output(
    target: Path | None, text: str, endings: list[str], *protected: os.stat_result | None
) -> None:
    if len(LINE_ENDING.findall(text)) == len(endings):  # none was inside a value, so they pair up
        original = iter(endings)
        text = LINE_ENDING.sub(lambda _: next(original), text)
    elif len(set(endings)) > 1:
        print("warning: mixed line endings and a value across lines, the output uses LF", file=sys.stderr)
        text = LINE_ENDING.sub("\n", text)
    elif endings and endings[0] != "\n":  # a restored value can bring its own line endings
        text = LINE_ENDING.sub(endings[0], text)
    if target is None:
        sys.stdout.reconfigure(encoding="utf-8", newline="")
        sys.stdout.write(text)
        return
    _write_private(target, text, *protected)


def _write_report(report_format: str | None, report: SummaryReport) -> None:
    if report_format is None:
        return
    if report_format == "json":
        payload = {
            "counts": report.counts,
            "tokens": report.tokens,
            "leakage": report.leakage,
            "duration_ms": report.duration_ms,
        }
        print(json.dumps(payload, sort_keys=True), file=sys.stderr)
        return
    for name in sorted(report.counts):
        print(f"{name}: {report.counts[name]}", file=sys.stderr)
    print(f"tokens: {len(report.tokens)}", file=sys.stderr)
    print(f"leakage: {report.leakage}", file=sys.stderr)


def _pseudonymize(args: argparse.Namespace) -> int:
    text, endings, source = _read_input(args.file)
    with Gateway(args.config) as gateway:
        try:
            if args.session_key is None:
                result = gateway.pseudonymize(text)
                output, session_id, report = result.text, result.session_id, result.report
            else:
                session = gateway.session(args.session_key)
                output, session_id, report = session.pseudonymize(text), session.session_id, None
        except LeakageError as exc:
            classes = sorted({leak.data_class for leak in exc.leaks if leak.data_class})
            print(
                f"fail-closed: {len(exc.leaks)} potential leak(s) detected "
                f"(classes: {', '.join(classes) or 'none'})",
                file=sys.stderr,
            )
            return EXIT_FAIL_CLOSED
        _refuse_overwriting(args)
        # opened before the output is replaced, so an unusable session file costs nothing; a named
        # pipe only afterwards, because opening it waits for a reader who may want the output first
        existing = None if args.session_file is None else _stat(args.session_file)
        pipe = existing is not None and stat.S_ISFIFO(existing.st_mode)
        early = args.session_file is not None and not pipe
        id_file = _open_private(args.session_file, source) if early else nullcontext()
        with id_file as handle:
            held = None if handle is None else os.fstat(handle.fileno())
            _write_output(args.out, output, endings, source, held)
            if set(endings) in ({"\r\n"}, {"\r"}) and "\n" not in output:
                print("warning: every line ending is inside a replaced value, restored values use LF", file=sys.stderr)
            print(f"session: {session_id}", file=sys.stderr)
            if handle is not None:
                _replace_content(handle, session_id)
        if pipe:
            if isinstance(sys.stderr, _HeldMessages):  # the reader may wait for the message first
                if _messages_hit(args):
                    raise PrivacyGatewayError("standard error goes into the input or an output")
                sys.stderr.release(harmful=False)
            with _open_private(args.session_file, source) as handle:
                opened = os.fstat(handle.fileno())
                if not (stat.S_ISFIFO(opened.st_mode) and os.path.samestat(opened, existing)):
                    raise PrivacyGatewayError("--session-file is no longer the named pipe it was")
                handle.write(session_id)
        if report is not None:
            _write_report(args.report, report)
    return EXIT_OK


def _restore(args: argparse.Namespace) -> int:
    text, endings, source = _read_input(args.file)
    with Gateway(args.config) as gateway:
        result = gateway.restore(text, args.session, args.mode)
    _refuse_overwriting(args)
    _write_output(args.out, result.text, endings, source)
    if result.unknown_tokens:
        print(f"unknown tokens: {', '.join(result.unknown_tokens)}", file=sys.stderr)
    return EXIT_OK


def _validate(args: argparse.Namespace) -> int:
    text, _, _ = _read_input(args.file)
    with Gateway(args.config) as gateway:
        counts = gateway.scan(text).counts_by_class()
    if not counts:
        print("no sensitive data detected")
        return EXIT_OK
    for name in sorted(counts):
        print(f"{name}: {counts[name]}")
    return EXIT_FAIL_CLOSED


def _classes(args: argparse.Namespace) -> int:
    with Gateway(args.config) as gateway:
        for data_class in gateway.config.registry:
            print(f"{data_class.name}\t{data_class.policy.value}\t{data_class.priority}")
    return EXIT_OK


def _vault(args: argparse.Namespace) -> int:
    with Gateway(args.config) as gateway:
        if args.vault_command == "list":
            for info in gateway.vault.list_sessions():
                print(f"{info.id}\t{info.created_at}\t{info.token_count}")
            return EXIT_OK
        if args.session is not None:
            gateway.vault.purge(args.session)
            purged = 1
        else:
            purged = gateway.vault.purge_older_than(args.older_than)
        gateway.audit.vault_purge(purged)
        print(f"purged {purged} session(s)")
    return EXIT_OK


COMMANDS = {
    "pseudonymize": _pseudonymize,
    "restore": _restore,
    "validate": _validate,
    "classes": _classes,
    "vault": _vault,
}


def _build_parser() -> argparse.ArgumentParser:
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--config", type=Path, default=None, help="extra configuration file")

    parser = argparse.ArgumentParser(prog="pgw", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    pseudonymize = commands.add_parser("pseudonymize", parents=[shared])
    pseudonymize.add_argument("file", nargs="?", default="-")
    pseudonymize.add_argument("--out", type=Path, default=None)
    pseudonymize.add_argument("--session-file", type=Path, default=None)
    pseudonymize.add_argument("--session-key", default=None)
    pseudonymize.add_argument("--report", choices=REPORT_FORMATS, default=None)

    restore = commands.add_parser("restore", parents=[shared])
    restore.add_argument("file", nargs="?", default="-")
    restore.add_argument("--session", required=True)
    restore.add_argument("--mode", choices=RESTORE_MODES, default=None)
    restore.add_argument("--out", type=Path, default=None)

    validate = commands.add_parser("validate", parents=[shared])
    validate.add_argument("file", nargs="?", default="-")

    commands.add_parser("classes", parents=[shared])

    vault = commands.add_parser("vault", parents=[shared])
    vault_commands = vault.add_subparsers(dest="vault_command", required=True)
    vault_commands.add_parser("list")
    purge = vault_commands.add_parser("purge")
    selection = purge.add_mutually_exclusive_group(required=True)
    selection.add_argument("--session", default=None)
    selection.add_argument("--older-than", type=int, default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run one command and return its process exit code."""
    words = sys.argv[1:] if argv is None else argv
    if not _messages_wait(words):
        return _run(_build_parser().parse_args(words))
    held, args = _HeldMessages(sys.stderr), None
    try:
        with redirect_stderr(held):
            args = _build_parser().parse_args(words)
            return _run(args)
    finally:
        if args is None:  # a wrong call: any word can be a path
            possible = [part for word in words for part in (word, word.partition("=")[2])]
            held.release(_errors_go_to(possible, _reads_stdin(words)))
        else:  # `-- classes` gets here too and names no output
            held.release(args.command in FILE_COMMANDS and _messages_hit(args))


def _messages_wait(words: Sequence[str]) -> bool:
    """Whether messages wait until the end, when every path can be compared with their file."""
    if sys.stderr is None:
        return words[:1] in (["pseudonymize"], ["restore"])
    if words and words[0] in COMMANDS and words[0] not in FILE_COMMANDS:
        return False
    try:
        return _redirected_file(sys.stderr) is not None
    except OSError:
        return True


def _reads_stdin(words: Sequence[str]) -> bool:
    """Whether a wrong call may mean standard input: no word after the command names a file."""
    names = [
        word
        for before, word in zip(["", *words], words, strict=False)
        if word == "-" or not (word.startswith("-") or (before.startswith("--") and "=" not in before))
    ]
    return len(names) < 2 or names[1] == "-"


def _run(args: argparse.Namespace) -> int:
    try:
        if args.command in FILE_COMMANDS and _messages_hit(args):
            return EXIT_ERROR
        # before anything is read, restored or written, so a refused path leaves nothing behind
        for target in (getattr(args, "out", None), getattr(args, "session_file", None)):
            if target is not None:
                refuse_remote_location(target)
        if args.command in FILE_COMMANDS:
            _refuse_overwriting(args)
        return COMMANDS[args.command](args)
    except PrivacyGatewayError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except sqlite3.Error as exc:
        # the message can quote a stored value
        print(f"error: the vault cannot be read or written: {type(exc).__name__}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
