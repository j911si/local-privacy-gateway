from __future__ import annotations

import os
import subprocess
import sys
from itertools import product
from pathlib import Path
from typing import IO, Any

import pytest

from privacy_gateway.cli import main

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
    content = f"IBAN {IBAN}".encode()
    source.write_bytes(content)
    args = [name, option, str(_link(kind, tmp_path / "other.txt", source))]
    if name == "restore":
        made = run(gateway_env, "pseudonymize", stdin=f"IBAN {IBAN}")
        args += ["--session", made.stderr.rsplit("session: ", 1)[1].strip()]
    if redirected:
        with source.open("rb") as handle:
            result = run(gateway_env, *args, stdin=handle)
    else:
        result = run(gateway_env, *args, str(source))
    assert result.returncode == 1, result.stderr
    assert option in result.stderr
    assert result.stdout == ""
    assert source.read_bytes() == content


@pytest.mark.parametrize("session_file", ["out.txt", "OUT.txt", "sub/../out.txt"])
@pytest.mark.parametrize("exists", [False, True])
def test_the_session_file_never_overwrites_the_output(
    gateway_env: dict[str, str], tmp_path: Path, session_file: str, exists: bool
) -> None:
    out = tmp_path / "out.txt"
    (tmp_path / "sub").mkdir()
    if exists:
        out.write_text("before", encoding="utf-8")
        if not (tmp_path / session_file).exists():
            pytest.skip("this disk tells upper and lower case apart, so these are two files")
    result = run(
        gateway_env, "pseudonymize", "--out", str(out),
        "--session-file", str(tmp_path / session_file), stdin=f"IBAN {IBAN}",
    )  # fmt: skip
    assert result.returncode == 1
    assert "--session-file" in result.stderr
    assert not exists or out.read_text(encoding="utf-8") == "before"
    assert exists or not out.exists()


def test_a_new_name_that_differs_only_in_case_is_allowed_where_the_disk_allows_it(
    gateway_env: dict[str, str], tmp_path: Path
) -> None:
    source, out = tmp_path / "Brief.txt", tmp_path / "brief.txt"
    source.write_text(f"IBAN {IBAN}", encoding="utf-8")
    same = out.exists()
    result = run(gateway_env, "pseudonymize", str(source), "--out", str(out))
    assert result.returncode == (1 if same else 0)
    assert source.read_text(encoding="utf-8") == f"IBAN {IBAN}"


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
