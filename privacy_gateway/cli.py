"""Command line interface behind the `pgw` entry point."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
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


def _read_input(source: str) -> tuple[str, list[str], os.stat_result | None]:
    """Return the text with LF line endings, which the rules expect, its endings and its file."""
    if source == "-":
        sys.stdin.reconfigure(encoding="utf-8", newline="")  # Windows pipes default to cp1252
        raw, origin = sys.stdin.read(), _redirected_file(sys.stdin)
    else:
        with open(source, encoding="utf-8", newline="") as handle:
            raw, origin = handle.read(), os.fstat(handle.fileno())
    return LINE_ENDING.sub("\n", raw), LINE_ENDING.findall(raw), origin


def _redirected_file(stream: TextIO) -> os.stat_result | None:
    """The file behind `< file` or `>> file`; None for a pipe or a terminal."""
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


def _messages_hit_a_file(args: argparse.Namespace) -> bool:
    """Whether standard error goes into the input or a named output, where a message does harm."""
    errors = _redirected_file(sys.stderr)
    if errors is None:
        return False
    source = _redirected_file(sys.stdin) if args.file == "-" else _stat(args.file)
    named = (args.out, getattr(args, "session_file", None))
    files = (source, *(None if path is None else _stat(path) for path in named))
    return any(found is not None and os.path.samestat(errors, found) for found in files)


@contextmanager
def _open_private(target: Path, *protected: os.stat_result | None) -> Iterator[TextIO]:
    """Open `target` for writing with its content intact, unless it is a `protected` file."""
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as handle:
        refuse_if_open(descriptor, target)
        opened = os.fstat(descriptor)
        if any(other is not None and os.path.samestat(opened, other) for other in protected):
            raise PrivacyGatewayError("the input, --out and --session-file must be different files")
        yield handle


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
        # opened before the output is replaced, so an unusable session file costs nothing
        id_file = nullcontext() if args.session_file is None else _open_private(args.session_file, source)
        with id_file as handle:
            held = None if handle is None else os.fstat(handle.fileno())
            _write_output(args.out, output, endings, source, held)
            if set(endings) in ({"\r\n"}, {"\r"}) and "\n" not in output:
                print("warning: every line ending is inside a replaced value, restored values use LF", file=sys.stderr)
            print(f"session: {session_id}", file=sys.stderr)
            if handle is not None:
                _replace_content(handle, session_id)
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
    args = _build_parser().parse_args(argv)
    try:
        if args.command in ("pseudonymize", "restore") and _messages_hit_a_file(args):
            return EXIT_ERROR
        # before anything is read, restored or written, so a refused path leaves nothing behind
        for target in (getattr(args, "out", None), getattr(args, "session_file", None)):
            if target is not None:
                refuse_remote_location(target)
        if args.command in ("pseudonymize", "restore"):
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
