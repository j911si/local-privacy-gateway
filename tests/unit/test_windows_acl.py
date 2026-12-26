"""On Windows no other account may open the gateway's private files, as with 0600 on POSIX."""

from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from privacy_gateway import windows_acl
from privacy_gateway.audit import AuditLog, RequestAuditLog
from privacy_gateway.cli import _write_private
from privacy_gateway.vault import Vault, load_or_create_key
from privacy_gateway.windows_acl import refuse_if_open, refuse_open_folder, sddl_is_private
from privacy_gateway_proxy.settings import ConfigError, ProxySettings, _read_token_file

windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows ACLs")

USER = "S-1-5-21-1-2-3-1001"
OTHER = "S-1-5-21-1-2-3-1002"
SECRET = "synthetic-secret"
# Everyone, Authenticated Users, Users, Guests, Local Service, and one single other account
OTHERS = ["*S-1-1-0", "*S-1-5-11", "*S-1-5-32-545", "*S-1-5-32-546", "*S-1-5-19", "Guest"]


@pytest.mark.parametrize(
    ("sddl", "private"),
    [
        (f"O:{USER}D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;{USER})", True),
        (f"O:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;{USER})", True),
        ("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)", True),
        (f"O:{USER}D:(D;;FA;;;WD)(A;;FA;;;SY)", True),
        (f"O:{USER}D:(A;;FA;;;{USER})(A;;FR;;;{OTHER})", False),
        (f"O:{USER}D:(A;;WD;;;{OTHER})", False),
        (f"O:{OTHER}D:(A;;FA;;;{USER})", False),
        (f"O:{OTHER}D:(A;;FA;;;OW)", False),
        (f"O:{USER}D:AI(A;ID;0x1301bf;;;AU)(A;ID;FA;;;SY)", False),
        (f"O:{USER}D:(A;ID;0x1200a9;;;BU)", False),
        (f"O:{USER}D:(A;;FA;;;LA)", False),
        (f'O:{USER}D:(XA;;FR;;;WD;(@User.Title=="x"))', False),
        (f"O:{USER}D:(OA;;FR;;;{USER})", False),
        (f"O:{USER}D:NO_ACCESS_CONTROL", False),
        (f"O:{USER}", False),
        (f"D:(A;;FA;;;{USER})", False),
        ("", False),
    ],
)
def test_sddl_is_private(sddl: str, private: bool) -> None:
    assert sddl_is_private(sddl, USER) is private


def test_the_built_in_administrator_is_known_by_its_alias() -> None:
    assert sddl_is_private("O:LAD:(A;;FA;;;LA)", "S-1-5-21-1-2-3-500")


def icacls(path: Path, *arguments: str) -> None:
    run = subprocess.run(
        ["icacls", str(path), *arguments], capture_output=True, text=True, check=False
    )
    assert run.returncode == 0, run.stdout + run.stderr


def _vault_key(folder: Path) -> Path:
    """Outside `folder`, so the key stays private and the database alone decides."""
    return folder.parent / f"{folder.name}.key"


@pytest.fixture
def folder() -> Iterator[Path]:
    """A plain folder in the profile; tmp_path is no proof, Python gives its 0700 an own ACL."""
    root = Path(os.environ["LOCALAPPDATA"]) / f"pgw-acl-{uuid.uuid4().hex}"
    root.mkdir()
    yield root
    shutil.rmtree(root)
    _vault_key(root).unlink(missing_ok=True)


def _key(folder: Path) -> Path:
    load_or_create_key(folder / "vault.key")
    return folder / "vault.key"


def _token(folder: Path) -> Path:
    path = folder / "token"
    path.write_text(SECRET, encoding="utf-8")
    assert _read_token_file(path) == SECRET
    return path


def _cli_output(folder: Path) -> Path:
    _write_private(folder / "out.txt", SECRET)
    return folder / "out.txt"


def _audit(folder: Path) -> Path:
    AuditLog(folder / "audit.jsonl").vault_purge(1)
    return folder / "audit.jsonl"


def _request_audit(folder: Path) -> Path:
    clock = datetime(2026, 1, 2, tzinfo=UTC)
    return RequestAuditLog(folder, clock=lambda: clock).write("proxy_request", {})


def _vault(folder: Path) -> Path:
    with Vault(folder / "vault.db", _vault_key(folder)):
        pass
    return folder / "vault.db"


def _dump(folder: Path) -> Path:
    from privacy_gateway_proxy.server import _debug_dump

    settings = ProxySettings(debug_dir=folder)
    _debug_dump(settings, "key", {"text": SECRET})
    return next(folder.glob("*.json"))


WRITERS = [_key, _token, _cli_output, _audit, _request_audit, _vault, _dump]


@windows_only
@pytest.mark.parametrize("use", WRITERS)
def test_a_folder_in_the_profile_works(folder: Path, use: Callable[[Path], Path]) -> None:
    assert use(folder).stat().st_size > 0


@windows_only
@pytest.mark.parametrize("use", WRITERS)
def test_a_folder_open_to_others_is_refused(folder: Path, use: Callable[[Path], Path]) -> None:
    icacls(folder, "/grant", "*S-1-5-11:(OI)(CI)R")
    with pytest.raises((PermissionError, ConfigError)):
        use(folder)
    assert not (folder / "vault.key").exists()
    left = [path for path in folder.iterdir() if path.name != "token"]
    assert all(path.stat().st_size == 0 for path in left)


def test_the_proxy_checks_every_log_folder_at_the_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("httpx")
    from privacy_gateway import Gateway
    from privacy_gateway_proxy import server

    checked: list[tuple[Path, list[Path]]] = []
    monkeypatch.setattr(
        server, "refuse_open_folder", lambda folder, *logs: checked.append((folder, list(logs)))
    )
    old = tmp_path / "requests" / "audit-2026-01-02.jsonl"
    old.parent.mkdir()
    old.touch()
    settings = ProxySettings(audit_dir=tmp_path / "requests", debug_dir=tmp_path / "dumps")
    with Gateway() as gateway:
        server.create_app(settings, gateway)
        core = Path(gateway.config.audit.path)
    assert checked == [(old.parent, [old]), (core.parent, [core]), (tmp_path / "dumps", [])]


@windows_only
def test_the_proxy_does_not_start_with_an_open_log_folder(folder: Path) -> None:
    from privacy_gateway import Gateway
    from privacy_gateway_proxy import server

    settings = ProxySettings(audit_dir=folder)
    with Gateway() as gateway:
        server.create_app(settings, gateway)
        log = _request_audit(folder)
        icacls(log, "/grant", "*S-1-5-11:R")
        with pytest.raises(PermissionError):
            server.create_app(settings, gateway)
        log.unlink()
        icacls(folder, "/grant", "*S-1-5-11:(OI)(CI)R")
        with pytest.raises(PermissionError):
            server.create_app(settings, gateway)
    assert list(folder.iterdir()) == []


@windows_only
def test_an_open_core_log_is_found_under_any_name(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from privacy_gateway import Gateway
    from privacy_gateway_proxy import server

    log = folder / "events.log"
    log.touch()
    icacls(log, "/grant", "*S-1-5-11:R")
    monkeypatch.setenv("PGW_AUDIT_LOG", str(log))
    with Gateway() as gateway:
        assert Path(gateway.config.audit.path) == log
        with pytest.raises(PermissionError, match="other accounts"):
            server.create_app(ProxySettings(audit_dir=folder / "requests"), gateway)


@pytest.fixture(params=["share", "mapped drive", "subst drive", "link to a share"])
def remote(folder: Path, request: pytest.FixtureRequest) -> Iterator[Path]:
    """`folder`, private and on this machine, reached over the network."""
    share, rest = f"\\\\localhost\\{folder.drive[0]}$", folder.relative_to(folder.anchor)
    unc = Path(f"{share}\\{rest}")
    assert unc.is_dir()
    if request.param == "share":
        yield unc
    elif request.param == "mapped drive":
        subprocess.run(["net", "use", "Q:", share], check=True, capture_output=True)
        yield Path("Q:\\") / rest
        subprocess.run(["net", "use", "Q:", "/delete", "/y"], check=True, capture_output=True)
    elif request.param == "subst drive":
        subprocess.run(["subst", "R:", share], check=True, capture_output=True)
        yield Path("R:\\") / rest
        subprocess.run(["subst", "R:", "/d"], check=True, capture_output=True)
    else:
        link = folder.parent / f"{folder.name}-link"
        link.symlink_to(unc, target_is_directory=True)
        yield link
        link.rmdir()


@windows_only
@pytest.mark.parametrize("use", WRITERS)
def test_a_network_location_is_refused(remote: Path, use: Callable[[Path], Path]) -> None:
    with pytest.raises((PermissionError, ConfigError), match="not on a local drive"):
        use(remote)
    left = [path for path in remote.iterdir() if path.name != "token"]
    assert all(path.stat().st_size == 0 for path in left)


@windows_only
def test_a_vault_or_proxy_log_on_the_network_is_refused(remote: Path, folder: Path) -> None:
    from privacy_gateway import Gateway
    from privacy_gateway_proxy import server

    with pytest.raises(PermissionError, match="not on a local drive"):
        Vault(remote / "vault.db", _vault_key(folder))
    with Gateway() as gateway:
        for settings in (
            ProxySettings(audit_dir=remote),
            ProxySettings(audit_dir=folder / "requests", debug_dir=remote),
        ):
            with pytest.raises(PermissionError, match="not on a local drive"):
                server.create_app(settings, gateway)
    assert [path.name for path in folder.iterdir()] == ["requests"]


@pytest.mark.parametrize(
    ("final", "drive_type", "accepted"),
    [
        ("\\\\?\\C:\\Users\\x\\vault.key", 3, True),
        ("\\\\?\\E:\\vault.key", 2, True),
        ("\\\\?\\Z:\\vault.key", 4, False),
        ("\\\\?\\Z:\\vault.key", 0, False),
        ("\\\\?\\Z:\\vault.key", 1, False),
        ("\\\\?\\UNC\\server\\share\\vault.key", 3, False),
        ("\\\\?\\Volume{1}\\vault.key", 3, False),
        ("\\\\server\\share\\vault.key", 3, False),
        ("", 3, False),
    ],
)
def test_only_a_known_local_drive_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, final: str, drive_type: int, accepted: bool
) -> None:
    with (tmp_path / "file").open("wb") as handle, monkeypatch.context() as patch:
        patch.setattr(windows_acl, "_final_path", lambda descriptor: final)
        patch.setattr(windows_acl, "_drive_type", lambda root: drive_type)
        patch.setattr(windows_acl, "_file_sddl", lambda descriptor: f"O:{USER}D:")
        patch.setattr(windows_acl, "_user_sid", lambda: USER)
        patch.setattr(windows_acl.os, "name", "nt")
        if accepted:
            refuse_if_open(handle.fileno(), tmp_path / "file")
        else:
            with pytest.raises(PermissionError, match="not on a local drive"):
                refuse_if_open(handle.fileno(), tmp_path / "file")


@windows_only
@pytest.mark.parametrize("suffix", ["", "-wal", "-shm", "-journal"])
def test_a_dangling_link_in_the_vault_folder_is_refused(folder: Path, suffix: str) -> None:
    target = folder / "elsewhere"
    (folder / f"vault.db{suffix}").symlink_to(target)
    with pytest.raises(PermissionError, match="symbolic link"):
        _vault(folder)
    assert not target.exists()


@windows_only
def test_a_dangling_log_link_stops_the_start(folder: Path) -> None:
    link = folder / "events.log"
    link.symlink_to(folder / "elsewhere")
    with pytest.raises(OSError):
        refuse_open_folder(folder, link)
    assert not (folder / "elsewhere").exists()


def test_windows_error_2_is_no_missing_file(monkeypatch: pytest.MonkeyPatch) -> None:
    """The vault skips side files that are absent; a failed check must not look like one."""
    monkeypatch.setattr("ctypes.get_last_error", lambda: 2, raising=False)
    with pytest.raises(PermissionError, match="Windows error 2"):
        windows_acl._checked(0)


@windows_only
def test_an_open_vault_folder_is_refused_before_side_files_exist(folder: Path) -> None:
    _vault(folder)
    icacls(folder / "vault.db", "/inheritance:d")
    icacls(folder, "/grant", "*S-1-5-11:(OI)(CI)R")
    before = (folder / "vault.db").read_bytes()
    with pytest.raises(PermissionError):
        _vault(folder)
    assert [path.name for path in folder.iterdir()] == ["vault.db"]
    assert (folder / "vault.db").read_bytes() == before


@windows_only
@pytest.mark.parametrize("account", OTHERS)
def test_an_existing_key_and_token_open_to_one_other_account_are_refused(
    folder: Path, account: str
) -> None:
    key, token = _key(folder), _token(folder)
    for path in (key, token):
        icacls(path, "/grant", f"{account}:R")
    with pytest.raises(PermissionError):
        load_or_create_key(key)
    with pytest.raises(ConfigError):
        _read_token_file(token)


@windows_only
def test_a_foreign_owner_is_refused(folder: Path) -> None:
    key = _key(folder)
    icacls(key, "/setowner", "*S-1-5-32-546")
    with pytest.raises(PermissionError):
        load_or_create_key(key)


@windows_only
def test_a_refused_output_file_keeps_its_content(folder: Path) -> None:
    out = _cli_output(folder)
    icacls(out, "/grant", "*S-1-1-0:R")
    with pytest.raises(PermissionError):
        _write_private(out, "x")
    assert out.read_text(encoding="utf-8") == SECRET


@windows_only
def test_a_symbolic_link_to_the_key_is_refused(folder: Path) -> None:
    link = folder / "link.key"
    link.symlink_to(_key(folder))
    with pytest.raises(PermissionError):
        load_or_create_key(link)


@windows_only
def test_the_system_drive_outside_the_profile_is_checked() -> None:
    """The default ACL of a new folder on C: lets every signed-in user read."""
    root = Path(os.environ["SystemDrive"] + "\\") / f"pgw-acl-{uuid.uuid4().hex}"
    root.mkdir()
    try:
        with pytest.raises(PermissionError):
            load_or_create_key(root / "vault.key")
        assert not (root / "vault.key").exists()
    finally:
        shutil.rmtree(root)


@pytest.mark.parametrize("reader", ["_final_path", "_drive_type", "_file_sddl", "_user_sid"])
def test_an_unreadable_acl_refuses_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reader: str
) -> None:
    def fail(*_: object) -> str:
        raise OSError(5, "cannot read the file permissions")

    with (tmp_path / "file").open("wb") as handle, monkeypatch.context() as patch:
        patch.setattr(windows_acl, "_final_path", lambda descriptor: "\\\\?\\C:\\file")
        patch.setattr(windows_acl, "_drive_type", lambda root: 3)
        patch.setattr(windows_acl, "_file_sddl", lambda descriptor: f"O:{USER}D:")
        patch.setattr(windows_acl, "_user_sid", lambda: USER)
        patch.setattr(windows_acl.os, "name", "nt")
        refuse_if_open(handle.fileno(), tmp_path / "file")
        patch.setattr(windows_acl, reader, fail)
        with pytest.raises(OSError, match="cannot read"):
            refuse_if_open(handle.fileno(), tmp_path / "file")


@windows_only
def test_an_unreadable_acl_leaves_no_key_file(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(descriptor: int) -> str:
        raise OSError(5, "cannot read the file permissions")

    monkeypatch.setattr(windows_acl, "_file_sddl", fail)
    with pytest.raises(OSError, match="cannot read"):
        load_or_create_key(folder / "vault.key")
    assert not (folder / "vault.key").exists()
