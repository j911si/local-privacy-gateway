"""Keys, tokens, vault, audit logs and dumps are refused in cloud folders and on network mounts."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

import pytest
from windows_rights import symlink

from privacy_gateway import locations
from privacy_gateway.audit import AuditLog, RequestAuditLog
from privacy_gateway.locations import _filesystem, _in_cloud_folder, refuse_remote_location
from privacy_gateway.vault import Vault, load_or_create_key
from privacy_gateway_proxy.settings import ConfigError, ProxySettings, _read_token_file


@pytest.mark.parametrize(
    ("folder", "cloud"),
    [
        ("OneDrive", True),
        ("OneDrive - Contoso", True),
        ("Dropbox (Personal)", True),
        ("Google Drive", True),
        ("My Drive", True),
        ("iCloudDrive", True),
        ("Nextcloud", True),
        ("Library/Mobile Documents/com~apple~CloudDocs", True),
        ("Library/CloudStorage/Box-Box", True),
        (".config/privacy-gateway", False),
        (".local/share/privacy-gateway", False),
        (".dropbox-dist", False),
        ("onedriver", False),
        ("Library/Application Support", False),
    ],
)
def test_known_cloud_folders(tmp_path: Path, folder: str, cloud: bool) -> None:
    assert _in_cloud_folder(tmp_path / folder / "vault.key") is cloud


@pytest.mark.parametrize("marker", [".dropbox.cache", ".stfolder"])
def test_a_renamed_sync_folder_is_known_by_its_marker(tmp_path: Path, marker: str) -> None:
    (tmp_path / marker).mkdir()
    assert _in_cloud_folder(tmp_path / "a" / "vault.key")


@pytest.mark.parametrize("marker", [".dropbox.cache", ".stfolder"])
def test_the_synced_folder_itself_is_refused(tmp_path: Path, marker: str) -> None:
    (tmp_path / marker).mkdir()
    assert _in_cloud_folder(tmp_path)


def test_a_moved_onedrive_is_known_by_its_variable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OneDriveCommercial", str(tmp_path / "work"))
    assert _in_cloud_folder(Path(os.path.realpath(tmp_path)) / "work" / "vault.key")
    assert not _in_cloud_folder(Path(os.path.realpath(tmp_path)) / "home" / "vault.key")


MOUNTS = b"""22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
30 22 0:40 / /home/x/na\x0cs rw - cifs //server/share rw
31 22 0:41 / /home/x/my\\040nfs rw shared:2 master:1 - nfs4 server:/data rw
"""


@pytest.mark.parametrize(
    ("mount_id", "kind"), [("22", "ext4"), ("30", "cifs"), ("31", "nfs4"), ("2", ""), ("0", "")]
)
def test_the_mount_id_names_the_file_system(mount_id: str, kind: str) -> None:
    assert _filesystem(mount_id, MOUNTS) == kind


@pytest.mark.skipif(locations.sys.platform != "linux", reason="reads /proc")
def test_linux_asks_the_kernel_for_the_mount(tmp_path: Path) -> None:
    assert locations._on_local_disk(tmp_path / "missing" / "vault.key")
    assert not locations._on_local_disk(Path("/proc/self/vault.key"))


@pytest.mark.skipif(locations.sys.platform != "linux", reason="reads /proc")
@pytest.mark.parametrize("kind", ["cifs", "nfs", "nfs4", "smb3", "fuse.sshfs", "fuse.rclone", "9p", ""])
def test_a_network_or_unknown_file_system_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    monkeypatch.setattr(locations, "_filesystem", lambda mount_id, mounts: kind)
    with pytest.raises(PermissionError, match="not on a local drive"):
        refuse_remote_location(tmp_path / "vault.key")


@pytest.mark.posix_only
def test_macos_accepts_only_the_startup_disk(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(locations.sys, "platform", "darwin")
    assert locations._on_local_disk(Path("/usr/missing/vault.key"))
    assert not locations._on_local_disk(Path("/dev/missing/vault.key"))  # its own file system


def test_an_unknown_system_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(locations.sys, "platform", "freebsd14")
    assert not locations._on_local_disk(tmp_path)


def _token(folder: Path) -> None:
    _read_token_file(folder / "token")


def _dump(folder: Path) -> None:
    from privacy_gateway_proxy.server import _debug_dump

    _debug_dump(ProxySettings(debug_dir=folder), "key", {"text": "synthetic"})


WRITERS: list[Callable[[Path], object]] = [
    lambda folder: load_or_create_key(folder / "vault.key"),
    lambda folder: Vault(folder / "vault.db", folder.parent / "vault.key"),
    lambda folder: AuditLog(folder / "audit.jsonl").vault_purge(1),
    lambda folder: RequestAuditLog(folder).write("proxy_request", {}),
    _token,
    _dump,
]


@pytest.mark.parametrize("use", WRITERS)
def test_nothing_is_created_in_a_cloud_folder(
    tmp_path: Path, use: Callable[[Path], object]
) -> None:
    with pytest.raises((PermissionError, ConfigError), match="cloud-synced"):
        use(tmp_path / "OneDrive")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("kind", ["symlink", "junction"])
def test_a_link_into_a_cloud_folder_is_refused(tmp_path: Path, kind: str) -> None:
    (tmp_path / "Dropbox").mkdir()
    if kind == "symlink":
        symlink(tmp_path / "private", tmp_path / "Dropbox", directory=True)
    elif os.name == "nt":  # needs no special right
        import _winapi

        _winapi.CreateJunction(str(tmp_path / "Dropbox"), str(tmp_path / "private"))
    else:
        pytest.skip("junctions exist on Windows only")
    with pytest.raises(PermissionError, match="cloud-synced"):
        load_or_create_key(tmp_path / "private" / "vault.key")
    assert list((tmp_path / "Dropbox").iterdir()) == []


@pytest.mark.parametrize("name", ["PGW_VAULT_DB", "PGW_VAULT_KEY_FILE", "PGW_AUDIT_LOG", "debug", "audit"])
def test_the_proxy_does_not_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    from privacy_gateway import Gateway
    from privacy_gateway_proxy import server

    cloud = tmp_path / "Dropbox" / "file"
    if name.startswith("PGW"):
        monkeypatch.setenv(name, str(cloud))
    settings = ProxySettings(
        audit_dir=cloud if name == "audit" else tmp_path / "requests",
        debug_dir=cloud if name == "debug" else None,
    )
    with Gateway() as gateway, pytest.raises(PermissionError, match="cloud-synced"):
        server.create_app(settings, gateway)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("option", ["--out", "--session-file"])
@pytest.mark.parametrize("existing", [False, True])
def test_the_cli_writes_nothing_into_a_cloud_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], option: str, existing: bool
) -> None:
    from privacy_gateway.cli import main

    source = tmp_path / "in.txt"
    source.write_text("IBAN DE89370400440532013000", encoding="utf-8")
    cloud = tmp_path / "Dropbox"
    cloud.mkdir()
    target = cloud / "file.txt"
    if existing:
        target.write_text("kept", encoding="utf-8")
    other = "--session-file" if option == "--out" else "--out"
    local = tmp_path / "local.txt"

    assert main(["pseudonymize", str(source), option, str(target), other, str(local)]) == 1
    assert "cloud-synced folders are refused, choose a local folder" in capsys.readouterr().err
    assert not local.exists()
    assert [path.read_text(encoding="utf-8") for path in cloud.iterdir()] == ["kept"] * existing


@pytest.mark.parametrize("folder", ["OneDrive", "share"])
def test_restore_does_not_open_the_vault_for_a_refused_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    folder: str,
) -> None:
    from privacy_gateway import cli

    monkeypatch.setattr(cli, "Gateway", lambda *_: pytest.fail("vault opened"))
    if folder == "share":
        monkeypatch.setattr(locations, "_on_local_disk", lambda real: False)
    target = tmp_path / folder / "clear.txt"
    assert cli.main(["restore", "in.txt", "--session", "s", "--out", str(target)]) == 1
    assert "choose a local folder" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []
