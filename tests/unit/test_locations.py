"""Keys, tokens, vault, audit logs and dumps are refused in cloud folders and on network mounts."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

import pytest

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


@pytest.mark.posix_only
def test_a_link_into_a_cloud_folder_is_refused(tmp_path: Path) -> None:
    (tmp_path / "Dropbox").mkdir()
    (tmp_path / "private").symlink_to(tmp_path / "Dropbox")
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
