from __future__ import annotations

import errno
import io
import os
import sqlite3
import subprocess
import sys
import time
from itertools import product
from pathlib import Path
from typing import IO, Any

import pytest

from privacy_gateway import cli
from privacy_gateway.cli import _write_private, main
from privacy_gateway.model import PrivacyGatewayError

CLASS_COUNT = 141
FIXTURE = "customer_letter_de"
IBAN = "DE89370400440532013000"
GLUED_LOGIN = "Sehr geehrter Herr Wendland, Ihr Login lautet Wendland2024."
REPO_ROOT = Path(__file__).resolve().parents[2]


INHERITED_ENV = ("PATH", "HOME")


def run(
    env: dict[str, str], *args: str, stdin: str | IO[Any] | None = None
) -> subprocess.CompletedProcess[str]:
    inherited = {name: os.environ[name] for name in INHERITED_ENV if name in os.environ}
    return subprocess.run(
        [sys.executable, "-m", "privacy_gateway.cli", *args],
        **({"input": stdin} if stdin is None or isinstance(stdin, str) else {"stdin": stdin}),
        capture_output=True,
        encoding="utf-8",
        cwd=REPO_ROOT,
        env={**inherited, "PYTHONIOENCODING": "utf-8", **env},
        check=False,
    )


def test_pseudonymize_then_restore_round_trip(
    gateway_env: dict[str, str], fixtures_dir: Path, tmp_path: Path
) -> None:
    source = fixtures_dir / f"{FIXTURE}.txt"
    session_file = tmp_path / "session.txt"
    pseudonymized = run(
        gateway_env, "pseudonymize", str(source), "--session-file", str(session_file)
    )
    assert pseudonymized.returncode == 0
    assert IBAN not in pseudonymized.stdout
    assert "session: " in pseudonymized.stderr
    session_id = session_file.read_text(encoding="utf-8")

    restored = run(gateway_env, "restore", "--session", session_id, stdin=pseudonymized.stdout)
    assert restored.returncode == 0
    assert restored.stdout == source.read_text(encoding="utf-8")


@pytest.mark.posix_only
def test_output_files_are_private(
    gateway_env: dict[str, str], fixtures_dir: Path, tmp_path: Path
) -> None:
    out = tmp_path / "out.txt"
    session_file = tmp_path / "session.txt"

    result = run(
        gateway_env,
        "pseudonymize",
        str(fixtures_dir / f"{FIXTURE}.txt"),
        "--out",
        str(out),
        "--session-file",
        str(session_file),
    )

    assert result.returncode == 0
    assert os.stat(out).st_mode & 0o777 == 0o600
    assert os.stat(session_file).st_mode & 0o777 == 0o600


def test_session_key_reuses_the_token_across_two_calls(gateway_env: dict[str, str]) -> None:
    first = run(
        gateway_env,
        "pseudonymize",
        "-",
        "--session-key",
        "conversation-1",
        stdin=f"Sehr geehrte Frau Müller, Ihre IBAN {IBAN} ist vorgemerkt.",
    )
    assert first.returncode == 0
    assert "<PERSON_FEMALE_001>" in first.stdout

    second = run(
        gateway_env,
        "pseudonymize",
        "-",
        "--session-key",
        "conversation-1",
        stdin="Müller ruft morgen an.",
    )
    assert second.returncode == 0
    assert second.stdout == "<PERSON_FEMALE_001> ruft morgen an."
    sessions = [line for line in first.stderr.splitlines() if line.startswith("session: ")]
    assert second.stderr.splitlines() == sessions


def test_validate_exits_two_when_something_is_found(
    gateway_env: dict[str, str], fixtures_dir: Path
) -> None:
    result = run(gateway_env, "validate", str(fixtures_dir / f"{FIXTURE}.txt"))
    assert result.returncode == 2
    assert "IBAN: 1" in result.stdout


def test_validate_exits_zero_for_harmless_text(gateway_env: dict[str, str]) -> None:
    result = run(gateway_env, "validate", "-", stdin="Hello world.")
    assert result.returncode == 0


def test_classes_lists_every_registered_class(gateway_env: dict[str, str]) -> None:
    result = run(gateway_env, "classes")
    assert result.returncode == 0
    assert len(result.stdout.splitlines()) == CLASS_COUNT


def test_vault_list_and_purge(
    gateway_env: dict[str, str], fixtures_dir: Path, tmp_path: Path
) -> None:
    session_file = tmp_path / "session.txt"
    pseudonymized = run(
        gateway_env,
        "pseudonymize",
        str(fixtures_dir / f"{FIXTURE}.txt"),
        "--session-file",
        str(session_file),
    )
    session_id = session_file.read_text(encoding="utf-8")

    listed = run(gateway_env, "vault", "list")
    assert listed.returncode == 0
    assert session_id in listed.stdout

    purged = run(gateway_env, "vault", "purge", "--session", session_id)
    assert purged.returncode == 0

    restored = run(
        gateway_env, "restore", "--session", session_id, stdin=pseudonymized.stdout
    )
    assert restored.returncode == 1
    assert restored.stderr.startswith("error: ")


def test_pseudonymize_without_session_key_replaces_a_name_glued_to_digits(
    gateway_env: dict[str, str], tmp_path: Path
) -> None:
    source = tmp_path / "in.txt"
    source.write_text(GLUED_LOGIN, encoding="utf-8")
    result = run(gateway_env, "pseudonymize", str(source))
    assert result.returncode == 0, result.stderr
    assert "Wendland" not in result.stdout
    assert result.stdout == (
        "Sehr geehrter Herr <PERSON_MALE_001>, Ihr Login lautet <PERSON_MALE_001>2024."
    )


@pytest.mark.parametrize("ending", ["\n", "\r\n", "\r", "mixed"])
@pytest.mark.parametrize("piped", [False, True])
def test_round_trip_keeps_line_endings_byte_for_byte(
    gateway_env: dict[str, str], tmp_path: Path, ending: str, piped: bool
) -> None:
    first, second, third = ("\r\n", "\n", "\r") if ending == "mixed" else (ending,) * 3
    original = f"Grüße an Ágnes, {IBAN}{first}zweite Zeile{second}{third}ohne Ende".encode()
    source, safe, back = (tmp_path / name for name in ("in.txt", "safe.txt", "back.txt"))
    session_file = tmp_path / "session.txt"
    source.write_bytes(original)
    inherited = {name: os.environ[name] for name in INHERITED_ENV if name in os.environ}

    def pgw(args: list[str], given: Path, out: Path) -> None:
        target = ["-"] if piped else [str(given), "--out", str(out)]
        done = subprocess.run(
            [sys.executable, "-m", "privacy_gateway.cli", *args, *target],
            input=given.read_bytes() if piped else None,
            capture_output=True,
            cwd=REPO_ROOT,
            env={**inherited, **gateway_env, "PYTHONIOENCODING": "cp1252"},  # a Windows pipe
            check=True,
        )
        if piped:
            out.write_bytes(done.stdout)

    pgw(["pseudonymize", "--session-file", str(session_file)], source, safe)
    assert safe.read_bytes() == original.replace(IBAN.encode(), b"<IBAN_001>")
    assert session_file.read_bytes().strip() == session_file.read_bytes()
    session_id = session_file.read_text(encoding="utf-8")
    pgw(["restore", "--session", session_id], safe, back)
    assert back.read_bytes() == original


def test_line_endings_do_not_change_what_is_detected(
    gateway_env: dict[str, str], fixtures_dir: Path, tmp_path: Path
) -> None:
    # git may check the file out with CRLF on Windows
    lf = (fixtures_dir / "k8s_log_excerpt.txt").read_bytes().replace(b"\r\n", b"\n")
    outputs = []
    for name, data in (("lf", lf), ("crlf", lf.replace(b"\n", b"\r\n"))):
        (tmp_path / name).write_bytes(data)
        out = tmp_path / f"{name}.safe"
        done = run(gateway_env, "pseudonymize", str(tmp_path / name), "--out", str(out))
        assert done.returncode == 0, done.stderr
        outputs.append(out.read_bytes())
    assert outputs[1] == outputs[0].replace(b"\n", b"\r\n")


def test_line_endings_come_back_exactly_or_with_a_warning(
    gateway_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """Every combination in front of, inside and behind a value. Nothing may be lost silently."""
    for name, value in gateway_env.items():
        monkeypatch.setenv(name, value)
    source, safe, session, back = (tmp_path / name for name in ("in", "safe", "sid", "back"))
    endings = ("\n", "\r\n", "\r")
    for before, inside, behind in product(endings, (" ", *endings), ("", *endings)):
        original = f"Vorab{before}Name: Anna{inside}Müller{behind}{'Ende' if behind else ''}".encode()
        source.write_bytes(original)
        files = ["--out", str(safe), "--session-file", str(session)]
        assert main(["pseudonymize", str(source), *files]) == 0
        warned = "warning: " in capsys.readouterr().err
        assert "Müller" not in safe.read_text(encoding="utf-8")
        session_id = session.read_text(encoding="utf-8")
        assert main(["restore", "--session", session_id, str(safe), "--out", str(back)]) == 0
        capsys.readouterr()
        lossy = inside != " " and len({before, inside, behind} - {""}) > 1
        assert warned is lossy, original
        lf = original.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        assert back.read_bytes() == (lf if lossy else original)


@pytest.mark.parametrize("ending", ["\r\n", "\r"])
def test_a_value_across_lines_keeps_the_line_ending(
    gateway_env: dict[str, str], tmp_path: Path, ending: str
) -> None:
    """Only when no line break is left outside the values the ending is lost, with a warning."""
    for tail, warned in ((f"{ending}Ende", False), ("", True)):
        original = f"Name: Anna{ending}Müller{tail}".encode()
        (tmp_path / "in").write_bytes(original)
        files = ["--out", str(tmp_path / "safe"), "--session-file", str(tmp_path / "sid")]
        done = run(gateway_env, "pseudonymize", str(tmp_path / "in"), *files)
        assert "Müller" not in (tmp_path / "safe").read_text(encoding="utf-8")
        assert ("line ending" in done.stderr) is warned
        session = (tmp_path / "sid").read_text(encoding="utf-8")
        run(gateway_env, "restore", "--session", session, str(tmp_path / "safe"), "--out", str(tmp_path / "back"))
        expected = original.replace(ending.encode(), b"\n") if warned else original
        assert (tmp_path / "back").read_bytes() == expected


def _link(kind: str, name: Path, target: Path) -> Path:
    """Another name for `target`: the same path spelled differently, a link, or a second link."""
    if kind == "dotdot":
        (name.parent / "sub").mkdir(exist_ok=True)
        return name.parent / "sub" / ".." / target.name
    if kind == "symlink":
        try:
            name.symlink_to(target)
        except OSError as exc:
            if getattr(exc, "winerror", None) != 1314:
                raise
            pytest.skip("creating symbolic links needs a right this account lacks (WinError 1314)")
    elif kind == "hardlink":
        os.link(target, name)
    return name if kind in ("symlink", "hardlink") else target


@pytest.mark.parametrize("kind", ["same", "dotdot", "symlink", "hardlink"])
@pytest.mark.parametrize("redirected", [False, True])
@pytest.mark.parametrize(
    ("name", "option"),
    [("pseudonymize", "--out"), ("pseudonymize", "--session-file"), ("restore", "--out")],
)
def test_the_input_file_is_never_overwritten(
    gateway_env: dict[str, str], tmp_path: Path, name: str, option: str, redirected: bool, kind: str
) -> None:
    source = tmp_path / "in.txt"
    content = f"IBAN {IBAN}"
    source.write_text(content, encoding="utf-8")
    args = [name, option, str(_link(kind, tmp_path / "other.txt", source))]
    if name == "restore":
        made = run(gateway_env, "pseudonymize", stdin=content)
        args += ["--session", made.stderr.rsplit("session: ", 1)[1].strip()]
        content = made.stdout
        assert IBAN not in content
        source.write_text(content, encoding="utf-8")
    if redirected:
        with source.open("rb") as handle:
            result = run(gateway_env, *args, stdin=handle)
    else:
        result = run(gateway_env, *args, str(source))
    assert result.returncode == 1, result.stderr
    assert option in result.stderr
    assert result.stdout == ""
    assert source.read_text(encoding="utf-8") == content


@pytest.mark.posix_only
@pytest.mark.parametrize("option", ["--out", "--session-file"])
def test_a_path_that_becomes_the_input_only_during_the_run_does_not_overwrite_it(
    gateway_env: dict[str, str], tmp_path: Path, option: str
) -> None:
    source = tmp_path / "in.txt"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    # the audit log creates the folder, so the path leads to the input only after the first check
    env = {**gateway_env, "PGW_AUDIT_LOG": str(tmp_path / "later" / "audit.jsonl")}
    target = f"{tmp_path}/later/../in.txt"
    result = run(env, "pseudonymize", str(source), option, target)
    assert result.returncode == 1
    assert option in result.stderr
    assert source.read_text(encoding="utf-8") == f"IBAN {IBAN}"


@pytest.mark.posix_only
def test_an_existing_output_survives_when_the_session_file_becomes_its_second_link(
    gateway_env: dict[str, str], tmp_path: Path
) -> None:
    saved = tmp_path / "saved.txt"
    saved.write_text("before", encoding="utf-8")
    os.link(saved, tmp_path / "alias.txt")
    env = {**gateway_env, "PGW_AUDIT_LOG": str(tmp_path / "later" / "audit.jsonl")}
    result = run(
        env, "pseudonymize", "--out", str(saved), "--session-file",
        f"{tmp_path}/later/../alias.txt", stdin=f"IBAN {IBAN}",
    )  # fmt: skip
    assert result.returncode == 1
    assert "--session-file" in result.stderr
    assert saved.read_text(encoding="utf-8") == "before"


@pytest.mark.parametrize("mode", ["r+b", "ab"])
@pytest.mark.parametrize("redirected", [False, True])
@pytest.mark.parametrize("command", ["pseudonymize", "restore"])
def test_standard_output_never_goes_into_the_input_file(
    gateway_env: dict[str, str], tmp_path: Path, command: str, redirected: bool, mode: str
) -> None:
    made = run(gateway_env, "pseudonymize", stdin=f"IBAN {IBAN}")
    session_id = made.stderr.rsplit("session: ", 1)[1].strip()
    source = tmp_path / "in.txt"
    source.write_text(made.stdout, encoding="utf-8")
    args = [command] + (["--session", session_id] if command == "restore" else [])
    with source.open("rb") as read, source.open(mode) as write:
        result = subprocess.run(
            [sys.executable, "-m", "privacy_gateway.cli", *args, *([] if redirected else [str(source)])],
            env={**os.environ, **gateway_env}, stdin=read if redirected else subprocess.DEVNULL,
            stdout=write, stderr=subprocess.PIPE, encoding="utf-8", check=False,
        )  # fmt: skip
    assert result.returncode == 1, result.stderr
    assert "standard output" in result.stderr
    assert source.read_text(encoding="utf-8") == made.stdout


@pytest.mark.parametrize("mode", ["r+b", "ab"])
@pytest.mark.parametrize("with_stdout", [False, True])
@pytest.mark.parametrize("command", ["pseudonymize", "restore"])
def test_no_message_goes_into_the_input_file(
    gateway_env: dict[str, str], tmp_path: Path, command: str, with_stdout: bool, mode: str
) -> None:
    source = tmp_path / "in.txt"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    args = [command, str(source)] + (["--session", "x"] if command == "restore" else [])
    with source.open(mode) as write:
        result = subprocess.run(
            [sys.executable, "-m", "privacy_gateway.cli", *args],
            env={**os.environ, **gateway_env}, stdin=subprocess.DEVNULL, check=False,
            stdout=write if with_stdout else subprocess.DEVNULL, stderr=write,
        )  # fmt: skip
    assert result.returncode == 1
    assert source.read_text(encoding="utf-8") == f"IBAN {IBAN}"


@pytest.mark.parametrize("session_file", ["missing/id", "folder"])
def test_an_unusable_session_file_keeps_the_existing_output(
    gateway_env: dict[str, str], tmp_path: Path, session_file: str
) -> None:
    saved = tmp_path / "saved.txt"
    saved.write_text("before", encoding="utf-8")
    (tmp_path / "folder").mkdir()
    result = run(
        gateway_env, "pseudonymize", "--out", str(saved), "--session-file",
        str(tmp_path / session_file), stdin=f"IBAN {IBAN}",
    )  # fmt: skip
    assert result.returncode == 1
    assert "Traceback" not in result.stderr
    assert saved.read_text(encoding="utf-8") == "before"


def _pgw_with_messages_in(
    env: dict[str, str], messages: Path, *args: str, mode: str = "r+b", **streams: object
) -> subprocess.CompletedProcess[str]:
    """Run pgw with stderr opened on `messages` without emptying it, like `2<>file` or `2>>file`."""
    with messages.open(mode) as handle:
        return subprocess.run(
            [sys.executable, "-m", "privacy_gateway.cli", *args], env={**os.environ, **env},
            check=False, encoding="utf-8", stderr=handle,
            **{"stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE, **streams},
        )  # fmt: skip


@pytest.mark.parametrize("mode", ["r+b", "ab"])
@pytest.mark.parametrize(
    "args",
    [
        ("pseudonymize", "in.txt", "--out", "in.txt/child"),
        ("pseudonymize", "in.txt/child", "--out", "in.txt"),
        ("restore", "in.txt", "--session", "x", "--out", "in.txt/child"),
        ("restore", "in.txt"),  # argparse: --session is missing
        ("restore", "--out=in.txt"),
    ],
)
def test_no_failed_check_writes_into_a_named_file(
    gateway_env: dict[str, str], tmp_path: Path, args: tuple[str, ...], mode: str
) -> None:
    source = tmp_path / "in.txt"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    full = [word.replace("in.txt", str(source)) for word in args]
    result = _pgw_with_messages_in(gateway_env, source, *full, mode=mode)
    assert result.returncode in (1, 2)
    assert source.read_text(encoding="utf-8") == f"IBAN {IBAN}"


@pytest.mark.parametrize("mode", ["r+b", "ab"])
@pytest.mark.parametrize(
    "args",
    [
        ("restore", "-"),
        ("restore",),
        ("pseudonymize", "--report", "invalid"),
        ("--bad", "restore", "in.txt", "--session", "x"),
        ("restor", "in.txt"),
    ],
)
def test_a_wrong_call_writes_no_usage_message_into_the_input(
    gateway_env: dict[str, str], tmp_path: Path, args: tuple[str, ...], mode: str
) -> None:
    source = tmp_path / "in.txt"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    full = [word.replace("in.txt", str(source)) for word in args]
    with source.open("rb") as stdin:
        result = _pgw_with_messages_in(gateway_env, source, *full, mode=mode, stdin=stdin)
    assert result.returncode == 2
    assert source.read_text(encoding="utf-8") == f"IBAN {IBAN}"


@pytest.mark.parametrize(
    "args",
    [
        ("classes", "--bad"),
        ("vault", "purge"),
        ("vault", "purge", "--older-than", "LOG"),
        ("validate", "in.txt", "--bad"),
        ("restore", "in.txt"),
    ],
)
def test_a_wrong_call_is_reported_in_a_log_that_is_no_input(
    gateway_env: dict[str, str], tmp_path: Path, args: tuple[str, ...]
) -> None:
    log = tmp_path / "log"
    log.write_text("old\n", encoding="utf-8")
    full = [word.replace("LOG", str(log)) for word in args]
    with log.open("rb") as unused:
        result = _pgw_with_messages_in(gateway_env, log, *full, mode="ab", stdin=unused)
    assert result.returncode == 2
    assert log.read_text(encoding="utf-8").startswith("old\nusage: ")


@pytest.mark.parametrize("args", [("--", "classes"), ("--", "validate", "-")])
def test_a_leading_separator_works_with_messages_in_a_file(
    gateway_env: dict[str, str], tmp_path: Path, args: tuple[str, ...]
) -> None:
    source = tmp_path / "in.txt"
    source.write_text("kein Fund", encoding="utf-8")
    with source.open("rb") as stdin:
        result = _pgw_with_messages_in(gateway_env, source, *args, stdin=stdin)
    assert result.returncode == 0
    assert source.read_text(encoding="utf-8") == "kein Fund"


@pytest.mark.posix_only
@pytest.mark.parametrize("args", [(), ("classes", "--bad"), ("vault", "purge"), ("validate", "--bad")])
def test_a_wrong_call_with_closed_standard_error_shows_the_usage(
    gateway_env: dict[str, str], args: tuple[str, ...]
) -> None:
    result = subprocess.run(
        ["sh", "-c", 'exec "$0" -m privacy_gateway.cli "$@" 2>&-', sys.executable, *args],
        env={**os.environ, **gateway_env}, stdout=subprocess.PIPE, encoding="utf-8", check=False,
    )  # fmt: skip
    assert result.returncode == 2
    assert result.stdout.startswith("usage: ")


@pytest.mark.parametrize(
    ("args", "content"),
    [
        (("validate", "in.txt", "--bad"), b"kein Fund"),
        (("validate", "-", "--bad"), b"kein Fund"),
        (("validate", "-", "--config", "missing.toml"), b"kein Fund"),
        (("validate", "in.txt"), b"no UTF-8: \xff"),
        (("classes", "--bad"), b"another file"),
        (("classes", "--config", "missing.toml"), b"another file"),
        (("vault", "purge"), b"another file"),
    ],
)
def test_no_message_of_the_other_commands_overwrites_a_file(
    gateway_env: dict[str, str], tmp_path: Path, args: tuple[str, ...], content: bytes
) -> None:
    source = tmp_path / "in.txt"
    source.write_bytes(content)
    with source.open("rb") as stdin:
        result = _pgw_with_messages_in(gateway_env, source, *args, stdin=stdin, cwd=tmp_path)
    assert result.returncode in (1, 2)
    assert source.read_bytes() == content


@pytest.mark.parametrize(
    "args",
    [(), ("restore", "--", "in.txt"), ("--", "restore", "in.txt"), ("--", "classes", "--bad")],
)
def test_a_wrong_call_is_appended_to_a_log(
    gateway_env: dict[str, str], tmp_path: Path, args: tuple[str, ...]
) -> None:
    log = tmp_path / "log"
    log.write_text("old\n", encoding="utf-8")
    with log.open("rb") as unused, log.open("ab") as messages:
        if os.name == "posix":
            messages.seek(0)  # where `2>>log` of a shell starts, unlike open()
        result = subprocess.run(
            [sys.executable, "-m", "privacy_gateway.cli", *args], env={**os.environ, **gateway_env},
            stdin=unused, stderr=messages, check=False,
        )  # fmt: skip
    assert result.returncode == 2
    text = log.read_text(encoding="utf-8")
    assert text.startswith("old\nusage: ")
    assert "error: " in text


@pytest.mark.posix_only
def test_a_leading_separator_keeps_the_session_id_off_standard_output(
    gateway_env: dict[str, str], tmp_path: Path
) -> None:
    source = tmp_path / "in.txt"
    source.write_text("kein Fund", encoding="utf-8")
    script = 'exec "$0" -m privacy_gateway.cli -- pseudonymize "$1" 2>&-'
    result = subprocess.run(
        ["sh", "-c", script, sys.executable, str(source)], env={**os.environ, **gateway_env},
        stdout=subprocess.PIPE, encoding="utf-8", check=False,
    )  # fmt: skip
    assert (result.returncode, result.stdout) == (0, "kein Fund")


@pytest.mark.posix_only
@pytest.mark.parametrize("existing", [False, True])
def test_an_output_that_does_not_fit_keeps_the_old_content(
    gateway_env: dict[str, str], tmp_path: Path, existing: bool
) -> None:
    import resource

    source, saved, session = (tmp_path / name for name in ("in.txt", "saved.txt", "sid"))
    source.write_text("kein Fund. " * 30_000, encoding="utf-8")
    if existing:
        saved.write_text("before", encoding="utf-8")
        session.write_text("old", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "privacy_gateway.cli", "pseudonymize", str(source), "--out", str(saved), "--session-file", str(session)],
        env={**os.environ, **gateway_env}, capture_output=True, encoding="utf-8", check=False,
        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_FSIZE, (200_000, 200_000)),
    )  # fmt: skip
    assert result.returncode == 1
    assert "error: " in result.stderr
    left = [path.read_text(encoding="utf-8") for path in (saved, session) if path.exists()]
    assert left == (["before", "old"] if existing else [])


@pytest.mark.parametrize("failing", [1, 2])
@pytest.mark.parametrize("existing", [False, True])
def test_a_full_disk_keeps_the_old_content_of_the_file_it_hits(
    gateway_env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], existing: bool, failing: int,
) -> None:  # fmt: skip
    for name, value in gateway_env.items():
        monkeypatch.setenv(name, value)
    source, saved, session = (tmp_path / name for name in ("in.txt", "saved.txt", "sid"))
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    if existing:
        saved.write_text("before", encoding="utf-8")
        session.write_text("old", encoding="utf-8")
    calls = []

    def full(descriptor: int) -> None:
        calls.append(descriptor)
        if len(calls) == failing:
            raise OSError(errno.ENOSPC, "synthetic")

    monkeypatch.setattr("privacy_gateway.cli.os.fsync", full)
    files = ["--out", str(saved), "--session-file", str(session)]
    assert main(["pseudonymize", str(source), *files]) == 1
    assert "synthetic" in capsys.readouterr().err
    left = [path.read_text(encoding="utf-8") if path.exists() else None for path in (saved, session)]
    # the session id is written last, so its file cannot give away an id whose output failed
    out = "IBAN <IBAN_001>" if failing == 2 else "before" if existing else None
    assert left == [out, "old" if existing else None]


@pytest.mark.parametrize("existing", [False, True])
def test_an_output_that_fails_while_it_is_replaced_keeps_none_of_the_added_text(
    gateway_env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, existing: bool
) -> None:
    for name, value in gateway_env.items():
        monkeypatch.setenv(name, value)
    source, saved = tmp_path / "in.txt", tmp_path / "saved.txt"
    source.write_text("kein Fund. " * 20, encoding="utf-8")
    if existing:
        saved.write_text("before", encoding="utf-8")
    write_all, calls = cli._write_all, []

    def fails_the_second_time(handle: io.FileIO, data: bytes) -> None:
        calls.append(data)
        if len(calls) == 2:
            write_all(handle, data[:3])
            raise OSError(errno.EIO, "synthetic")
        write_all(handle, data)

    monkeypatch.setattr(cli, "_write_all", fails_the_second_time)
    assert main(["pseudonymize", str(source), "--out", str(saved)]) == 1
    assert (saved.read_text(encoding="utf-8") if saved.exists() else None) == ("keiore" if existing else None)


@pytest.mark.posix_only
@pytest.mark.parametrize("old", ["x" * 100, "old"])
def test_what_another_program_appends_meanwhile_survives_an_error(
    gateway_env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, old: str
) -> None:
    for name, value in gateway_env.items():
        monkeypatch.setenv(name, value)
    source, session = tmp_path / "in.txt", tmp_path / "sid"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    session.write_text(old, encoding="utf-8")

    def fails(*args: object) -> None:
        with session.open("a", encoding="utf-8") as handle:
            handle.write("from another program")
        raise BrokenPipeError(errno.EPIPE, "synthetic")

    monkeypatch.setattr("privacy_gateway.cli._write_output", fails)
    assert main(["pseudonymize", str(source), "--session-file", str(session)]) == 1
    assert session.read_text(encoding="utf-8") == old + "from another program"


def test_the_session_file_holds_no_id_while_the_output_is_written(
    gateway_env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in gateway_env.items():
        monkeypatch.setenv(name, value)
    source, session = tmp_path / "in.txt", tmp_path / "sid"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    session.touch()
    seen = []
    monkeypatch.setattr(cli, "_write_output", lambda *args: seen.append(session.read_bytes()))
    assert main(["pseudonymize", str(source), "--session-file", str(session)]) == 0
    assert seen == [b""]
    assert len(session.read_bytes()) == 32


def test_an_append_before_the_replacement_survives_its_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    saved = tmp_path / "saved.txt"
    saved.write_text("old", encoding="utf-8")

    def full(descriptor: int) -> None:
        raise OSError(errno.ENOSPC, "synthetic")

    monkeypatch.setattr("privacy_gateway.cli.os.fsync", full)
    with pytest.raises(OSError, match="synthetic"), cli._open_private(saved) as handle:
        with saved.open("a", encoding="utf-8") as other:
            other.write("from another program")
        cli._replace_content(handle, b"x" * 100)
    assert saved.read_text(encoding="utf-8") == "oldfrom another program"


@pytest.mark.posix_only
def test_a_damaged_vault_writes_no_message_over_standard_output(
    gateway_env: dict[str, str], tmp_path: Path
) -> None:
    run(gateway_env, "pseudonymize", stdin="kein Fund")
    Path(gateway_env["PGW_VAULT_DB"]).write_bytes(b"damaged " * 200)
    data = tmp_path / "data"
    data.write_text("before" * 20, encoding="utf-8")
    result = subprocess.run(
        ["sh", "-c", 'exec "$0" -m privacy_gateway.cli vault list 1<>"$1" 2>&-', sys.executable, str(data)],
        env={**os.environ, **gateway_env}, check=False,
    )  # fmt: skip
    assert result.returncode == 1
    assert data.read_text(encoding="utf-8") == "before" * 20


@pytest.mark.posix_only
def test_input_that_is_no_utf8_gets_no_message_with_standard_error_closed(
    gateway_env: dict[str, str], tmp_path: Path
) -> None:
    source = tmp_path / "in.txt"
    source.write_bytes(b"no UTF-8: \xff")
    result = subprocess.run(
        ["sh", "-c", 'exec "$0" -m privacy_gateway.cli validate "$1" >>"$1" 2>&-', sys.executable, str(source)],
        env={**os.environ, **gateway_env}, check=False,
    )  # fmt: skip
    assert result.returncode == 1
    assert source.read_bytes() == b"no UTF-8: \xff"


def test_a_replaced_file_keeps_its_identity_and_nothing_of_a_longer_content(tmp_path: Path) -> None:
    saved = tmp_path / "saved.txt"
    saved.write_text("before", encoding="utf-8")
    old = os.stat(saved)
    for text in ("a longer content", "short", ""):
        _write_private(saved, text)
        assert saved.read_text(encoding="utf-8") == text
    assert os.path.samestat(old, os.stat(saved))


@pytest.mark.parametrize("role", ["input", "stdin", "--out", "new --out", "stdout", "--session-file"])
def test_the_audit_log_is_neither_input_nor_output(
    gateway_env: dict[str, str], tmp_path: Path, role: str
) -> None:
    source, log = tmp_path / "in.txt", tmp_path / "log"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    if role != "new --out":
        log.write_text("before", encoding="utf-8")
    env = {**os.environ, **gateway_env, "PGW_AUDIT_LOG": str(log)}
    given = {"input": [str(log)], "stdin": ["-"]}.get(role, [str(source)])
    option = role.removeprefix("new ")
    args = ["pseudonymize", *given, *([option, str(log)] if option.startswith("--") else [])]
    with (log if role != "new --out" else source).open("rb") as stdin, (
        log if role == "stdout" else tmp_path / "other"
    ).open("ab") as stdout:
        result = subprocess.run(
            [sys.executable, "-m", "privacy_gateway.cli", *args], env=env, stdin=stdin,
            stdout=stdout, stderr=subprocess.PIPE, encoding="utf-8", check=False,
        )  # fmt: skip
    assert result.returncode == 1, result.stderr
    assert "audit log" in result.stderr
    assert log.exists() is (role != "new --out")
    assert role == "new --out" or log.read_text(encoding="utf-8") == "before"


@pytest.mark.parametrize("end", ["/", "/."])
@pytest.mark.parametrize("option", ["--out", "--session-file"])
def test_an_output_named_like_a_folder_does_not_replace_a_file(
    gateway_env: dict[str, str], tmp_path: Path, option: str, end: str
) -> None:
    saved = tmp_path / "saved.txt"
    saved.write_text("before", encoding="utf-8")
    result = run(gateway_env, "pseudonymize", option, f"{saved}{end}", stdin=f"IBAN {IBAN}")
    assert result.returncode == 2
    assert "names a folder" in result.stderr
    args = ("pseudonymize", option, f"{saved}{end}")
    assert _pgw_with_messages_in(gateway_env, saved, *args, mode="ab").returncode == 2
    assert saved.read_text(encoding="utf-8") == "before"


@pytest.mark.posix_only
def test_a_session_pipe_without_write_permission_keeps_the_existing_output(
    gateway_env: dict[str, str], tmp_path: Path
) -> None:
    if os.geteuid() == 0:
        pytest.skip("root may write to every pipe")
    saved, session = tmp_path / "saved.txt", tmp_path / "sid"
    saved.write_text("before", encoding="utf-8")
    os.mkfifo(session, 0o400)
    result = run(
        gateway_env, "pseudonymize", "--out", str(saved), "--session-file", str(session),
        stdin=f"IBAN {IBAN}",
    )  # fmt: skip
    assert result.returncode == 1
    assert "not writable" in result.stderr
    assert saved.read_text(encoding="utf-8") == "before"


FSTAT_FAILS = """
import os, sys
real, broken = os.fstat, int(sys.argv[1])
def fstat(descriptor):
    if descriptor == broken:
        raise OSError(5, "synthetic")
    return real(descriptor)
os.fstat = fstat
from privacy_gateway.cli import main
sys.exit(main(sys.argv[2:]))
"""


@pytest.mark.parametrize("descriptor", [0, 2])
@pytest.mark.parametrize("args", [("restore", "-", "--session", "x"), ("restore", "-")])
def test_a_stream_that_cannot_be_inspected_gets_no_message(
    gateway_env: dict[str, str], tmp_path: Path, args: tuple[str, ...], descriptor: int
) -> None:
    source = tmp_path / "in.txt"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    with source.open("rb") as stdin, source.open("r+b") as messages:
        result = subprocess.run(
            [sys.executable, "-c", FSTAT_FAILS, str(descriptor), *args], cwd=REPO_ROOT,
            env={**os.environ, **gateway_env}, stdin=stdin, stdout=subprocess.PIPE, stderr=messages, check=False,
        )  # fmt: skip
    assert result.returncode in (1, 2)
    assert source.read_text(encoding="utf-8") == f"IBAN {IBAN}"


@pytest.mark.posix_only
def test_a_session_pipe_is_not_awaited_when_the_messages_cannot_be_checked_any_more(
    gateway_env: dict[str, str], tmp_path: Path
) -> None:
    os.mkfifo(tmp_path / "sid")  # nobody reads it
    script = FSTAT_FAILS.replace("== broken", "== broken and os.path.exists('out.txt')")
    with (tmp_path / "log").open("wb") as messages:
        result = subprocess.run(
            [sys.executable, "-c", script, "2", "pseudonymize", "--out", "out.txt", "--session-file", "sid"],
            cwd=tmp_path, env={**os.environ, **gateway_env}, input=b"kein Fund", stderr=messages,
            check=False, timeout=20,
        )  # fmt: skip
    assert result.returncode == 1
    assert (tmp_path / "out.txt").read_text(encoding="utf-8") == "kein Fund"
    assert (tmp_path / "log").read_bytes() == b""


def test_an_uninspectable_input_is_still_reported_outside_a_file(gateway_env: dict[str, str]) -> None:
    result = subprocess.run(
        [sys.executable, "-c", FSTAT_FAILS, "0", "restore", "-", "--session", "x"], cwd=REPO_ROOT,
        env={**os.environ, **gateway_env}, input="", capture_output=True, encoding="utf-8", check=False,
    )  # fmt: skip
    assert result.returncode == 1
    assert result.stderr.startswith("error: ")


@pytest.mark.posix_only
@pytest.mark.parametrize("session_file", [None, "."])
def test_messages_spare_an_output_that_is_reachable_only_during_the_run(
    gateway_env: dict[str, str], tmp_path: Path, session_file: str | None
) -> None:
    source, saved = tmp_path / "in.txt", tmp_path / "saved.txt"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    saved.write_text("before", encoding="utf-8")
    env = {**gateway_env, "PGW_AUDIT_LOG": str(tmp_path / "later" / "audit.jsonl")}
    args = ["pseudonymize", str(source), "--out", f"{tmp_path}/later/../saved.txt"]
    args += [] if session_file is None else ["--session-file", session_file]
    assert _pgw_with_messages_in(env, saved, *args).returncode == 1
    assert saved.read_text(encoding="utf-8") == "before"


def test_messages_still_reach_a_log_file(gateway_env: dict[str, str], tmp_path: Path) -> None:
    source, log = tmp_path / "in.txt", tmp_path / "log"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    log.write_text("old\n", encoding="utf-8")
    with log.open("rb") as unused:  # standard input is not the input here
        made = _pgw_with_messages_in(
            gateway_env, log, "pseudonymize", str(source), mode="ab", stdin=unused
        )
    assert made.returncode == 0
    assert _pgw_with_messages_in(gateway_env, log, "restore", mode="ab").returncode == 2
    text = log.read_text(encoding="utf-8")
    assert text.startswith("old\n")
    assert "\nsession: " in text
    assert "--session" in text


def test_both_streams_can_share_one_new_file(gateway_env: dict[str, str], tmp_path: Path) -> None:
    source, both = tmp_path / "in.txt", tmp_path / "both"
    source.write_text("kein Fund", encoding="utf-8")
    both.touch()
    with both.open("ab") as out:
        made = _pgw_with_messages_in(
            gateway_env, both, "pseudonymize", str(source), mode="ab", stdout=out
        )
    assert made.returncode == 0
    text = both.read_text(encoding="utf-8")
    assert "kein Fund" in text
    assert "session: " in text


@pytest.mark.posix_only
def test_a_closed_standard_error_is_no_failure(gateway_env: dict[str, str], tmp_path: Path) -> None:
    source = tmp_path / "in.txt"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    script = 'exec "$0" -m privacy_gateway.cli "$@" 2>&-'
    env = {**os.environ, **gateway_env}
    call = ["sh", "-c", script, sys.executable]
    made = subprocess.run(
        [*call, "pseudonymize", str(source), "--session-key", "k"],
        env=env, stdout=subprocess.PIPE, encoding="utf-8", check=False,
    )  # fmt: skip
    assert made.returncode == 0
    assert "IBAN_" in made.stdout
    assert "session:" not in made.stdout
    failed = subprocess.run(
        [*call, "restore", str(source), "--session", "x"],
        env=env, stdout=subprocess.PIPE, encoding="utf-8", check=False,
    )  # fmt: skip
    assert (failed.returncode, failed.stdout) == (1, "")


@pytest.mark.posix_only
def test_two_named_pipes_are_written_one_after_the_other(
    gateway_env: dict[str, str], tmp_path: Path
) -> None:
    data, session = tmp_path / "data", tmp_path / "session"
    os.mkfifo(data)
    os.mkfifo(session)
    with subprocess.Popen(["cat", data, session], stdout=subprocess.PIPE, encoding="utf-8") as reader:
        try:
            made = subprocess.run(
                [sys.executable, "-m", "privacy_gateway.cli", "pseudonymize", "--out", str(data), "--session-file", str(session)],
                env={**os.environ, **gateway_env}, input=f"IBAN {IBAN}", capture_output=True,
                encoding="utf-8", check=False, timeout=20,
            )  # fmt: skip
            read = reader.communicate(timeout=20)[0]
        finally:
            reader.kill()
    assert made.returncode == 0
    assert read.startswith("IBAN <IBAN_")
    assert read.endswith(made.stderr.rsplit("session: ", 1)[1].strip())


@pytest.mark.posix_only
@pytest.mark.parametrize("becomes", ["input", "other", "pipe", "data", "missing"])
def test_a_session_pipe_that_is_replaced_during_the_output_gets_nothing(
    gateway_env: dict[str, str], tmp_path: Path, becomes: str
) -> None:
    source, other, data, session = (tmp_path / name for name in ("in.txt", "other", "data", "sid"))
    text = "abc\n" * 65536  # more than a pipe holds, so the output waits for the reader
    source.write_text(text, encoding="utf-8")
    other.write_text("before", encoding="utf-8")
    os.mkfifo(data)
    os.mkfifo(session)
    os.mkfifo(tmp_path / "pipe")
    listening = os.open(data if becomes == "data" else tmp_path / "pipe", os.O_RDONLY | os.O_NONBLOCK)
    targets = {"input": source, "other": other, "pipe": tmp_path / "pipe", "data": data}
    with subprocess.Popen(
        [sys.executable, "-m", "privacy_gateway.cli", "pseudonymize", str(source), "--out", str(data), "--session-file", str(session)],
        env={**os.environ, **gateway_env}, stderr=subprocess.PIPE, encoding="utf-8",
    ) as made:  # fmt: skip
        try:
            with data.open(encoding="utf-8") as reader:
                read = reader.read(1)
                session.unlink()
                if becomes != "missing":
                    session.hardlink_to(targets[becomes])
                read += reader.read()
            messages = made.communicate(timeout=20)[1]
        finally:
            made.kill()
    received = os.read(listening, 100)
    os.close(listening)
    assert received == b""
    assert read == text
    assert source.read_text(encoding="utf-8") == text
    assert other.read_text(encoding="utf-8") == "before"
    assert made.returncode == 1
    assert "--session-file" in messages
    assert session.exists() is (becomes != "missing")


@pytest.mark.posix_only
def test_a_session_pipe_is_not_awaited_when_the_session_cannot_be_announced(
    gateway_env: dict[str, str], tmp_path: Path
) -> None:
    source, log, data, session = (tmp_path / name for name in ("in.txt", "log", "data", "sid"))
    text = "abc\n" * 65536
    source.write_text(text, encoding="utf-8")
    os.mkfifo(data)
    os.mkfifo(session)  # nobody reads it, a reader may wait for the message in the log
    with log.open("wb") as messages, subprocess.Popen(
        [sys.executable, "-m", "privacy_gateway.cli", "pseudonymize", str(source), "--out", str(data), "--session-file", str(session)],
        env={**os.environ, **gateway_env}, stderr=messages,
    ) as made:  # fmt: skip
        try:
            with data.open(encoding="utf-8") as reader:
                read = reader.read(1)
                data.unlink()
                data.hardlink_to(log)
                read += reader.read()
            code = made.wait(timeout=20)
        finally:
            made.kill()
    assert (code, read) == (1, text)
    assert log.read_text(encoding="utf-8") == ""


@pytest.mark.posix_only
def test_the_session_is_announced_in_a_log_file_before_its_pipe_is_opened(
    gateway_env: dict[str, str], tmp_path: Path
) -> None:
    out, log, session = tmp_path / "out.txt", tmp_path / "log", tmp_path / "sid"
    os.mkfifo(session)
    with log.open("wb") as messages, subprocess.Popen(
        [sys.executable, "-m", "privacy_gateway.cli", "pseudonymize", "--out", str(out), "--session-file", str(session)],
        env={**os.environ, **gateway_env}, stdin=subprocess.PIPE, stderr=messages, encoding="utf-8",
    ) as made:  # fmt: skip
        try:
            made.stdin.write(f"IBAN {IBAN}")
            made.stdin.close()
            deadline = time.monotonic() + 20
            while "session: " not in log.read_text(encoding="utf-8") and time.monotonic() < deadline:
                time.sleep(0.05)
            announced = log.read_text(encoding="utf-8")
            reader = os.open(session, os.O_RDONLY | os.O_NONBLOCK)  # a waiting pgw goes on
            made.wait(timeout=20)
            session_id = os.read(reader, 100).decode()
            os.close(reader)
        finally:
            made.kill()
    assert made.returncode == 0
    assert announced.rstrip().endswith(f"session: {session_id}")
    assert log.read_text(encoding="utf-8") == announced


@pytest.mark.parametrize("existing", [False, True])
def test_a_failed_output_leaves_no_new_session_file(
    gateway_env: dict[str, str], tmp_path: Path, existing: bool
) -> None:
    session_file = tmp_path / "new.sid"
    if existing:
        session_file.touch()
    result = run(
        gateway_env, "pseudonymize", "--out", str(tmp_path), "--session-file", str(session_file),
        stdin=f"IBAN {IBAN}",
    )  # fmt: skip
    assert result.returncode == 1
    assert session_file.exists() is existing


def test_the_open_file_is_compared_before_it_is_emptied(tmp_path: Path) -> None:
    source = tmp_path / "in.txt"
    source.write_text("before", encoding="utf-8")
    with pytest.raises(PrivacyGatewayError, match="--out"):
        _write_private(source, "x", os.stat(source))
    assert source.read_text(encoding="utf-8") == "before"


@pytest.mark.parametrize("exists", [False, True])
@pytest.mark.parametrize(
    ("name", "other"),
    [("out.txt", "out.txt"), ("out.txt", "sub/../out.txt"), ("out.txt", "OUT.txt"),
     ("caf\u00e9.txt", "cafe\u0301.txt")],
)  # fmt: skip
def test_the_session_file_never_overwrites_the_output(
    gateway_env: dict[str, str], tmp_path: Path, name: str, other: str, exists: bool
) -> None:
    out, session_file = tmp_path / name, tmp_path / other
    (tmp_path / "sub").mkdir()
    out.write_text("before", encoding="utf-8")
    same = session_file.exists()  # depends on the disk for the last two pairs
    if not exists:
        out.unlink()
    result = run(
        gateway_env, "pseudonymize", "--out", str(out), "--session-file", str(session_file),
        stdin=f"IBAN {IBAN}",
    )  # fmt: skip
    assert result.returncode == (1 if same else 0), result.stderr
    assert not same or "--session-file" in result.stderr
    if same and exists:
        assert out.read_text(encoding="utf-8") == "before"
    elif same:  # refused at the latest when both files are open, before anything is written
        assert not out.exists() or out.read_text(encoding="utf-8") == ""
    else:
        assert out.read_text(encoding="utf-8") == "IBAN <IBAN_001>"
    if not same:
        session_id = result.stderr.rsplit("session: ", 1)[1].strip()
        assert session_file.read_text(encoding="utf-8") == session_id


def test_redirected_input_that_cannot_be_identified_is_refused(
    gateway_env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    source = tmp_path / "in.txt"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    for name, value in gateway_env.items():
        monkeypatch.setenv(name, value)

    fstat = os.fstat
    with source.open(encoding="utf-8") as handle:

        def broken(descriptor: int) -> os.stat_result:
            if descriptor == handle.fileno():
                raise OSError("cannot identify")
            return fstat(descriptor)

        monkeypatch.setattr(sys, "stdin", handle)
        monkeypatch.setattr("privacy_gateway.cli.os.fstat", broken)
        code = main(["pseudonymize", "--out", str(source)])
        monkeypatch.undo()
    assert code == 1
    assert "cannot identify" in capsys.readouterr().err
    assert source.read_text(encoding="utf-8") == f"IBAN {IBAN}"


def test_a_new_name_that_differs_only_in_case_is_allowed_where_the_disk_allows_it(
    gateway_env: dict[str, str], tmp_path: Path
) -> None:
    source, out = tmp_path / "Brief.txt", tmp_path / "brief.txt"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    same = out.exists()
    result = run(gateway_env, "pseudonymize", str(source), "--out", str(out))
    assert result.returncode == (1 if same else 0)
    assert source.read_text(encoding="utf-8") == f"IBAN {IBAN}"
    assert same or out.read_text(encoding="utf-8") == "IBAN <IBAN_001>"


@pytest.mark.parametrize("command", [("pseudonymize",), ("vault", "list")])
def test_a_damaged_vault_is_an_error_message_not_a_traceback(
    gateway_env: dict[str, str], command: tuple[str, ...]
) -> None:
    assert run(gateway_env, "pseudonymize", stdin=f"IBAN {IBAN}").returncode == 0
    vault = Path(gateway_env["PGW_VAULT_DB"])
    for extra in ("-wal", "-shm"):
        Path(f"{vault}{extra}").unlink(missing_ok=True)
    damaged = b"not a database " * 500
    vault.write_bytes(damaged)
    result = run(gateway_env, *command, stdin=f"IBAN {IBAN}")
    assert result.returncode == 1
    assert result.stderr.startswith("error: ")
    assert "Traceback" not in result.stderr
    assert IBAN not in result.stdout + result.stderr
    assert vault.read_bytes() == damaged


@pytest.mark.parametrize(
    "damage",
    [
        "UPDATE sessions SET created_at = CAST(x'53454e54494e454cff' AS TEXT)",
        "UPDATE mappings SET attributes_json = '{SENTINEL'",
        f"UPDATE mappings SET attributes_json = '{'[' * 10_000}'",
        "UPDATE mappings SET nonce = x'53'",
        "UPDATE mappings SET nonce = 'SENTINEL'",
    ],
)
def test_a_damaged_row_ends_without_a_traceback_and_without_its_content(
    gateway_env: dict[str, str], damage: str
) -> None:
    made = run(gateway_env, "pseudonymize", stdin=f"IBAN {IBAN}")
    session_id = made.stderr.rsplit("session: ", 1)[1].strip()
    connection = sqlite3.connect(gateway_env["PGW_VAULT_DB"])
    connection.execute(damage)
    connection.commit()
    connection.close()
    command = ("vault", "list") if "created_at" in damage else ("restore", "--session", session_id)
    result = run(gateway_env, *command, stdin=made.stdout)
    assert result.returncode == 1
    assert result.stderr.startswith("error: ")
    assert "Traceback" not in result.stderr
    assert "SENTINEL" not in result.stdout + result.stderr
