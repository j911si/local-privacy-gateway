"""Private files stay on this machine: cloud-synced folders and network mounts are refused."""

from __future__ import annotations

import errno
import os
import re
import sys
from pathlib import Path

# Default folder names of sync clients, also "OneDrive - Contoso" and "Dropbox (Personal)"
_CLOUD_NAME = re.compile(
    r"(?i)(onedrive|dropbox|google ?drive|icloud ?drive|nextcloud|owncloud)( ?[-(].*)?"
    r"|my drive|meine ablage"
)
# macOS keeps iCloud Drive and every File Provider client (OneDrive, Dropbox, Google) here
_CLOUD_MACOS = re.compile(r"(?i)/Library/(Mobile Documents|CloudStorage)(/|$)")
# Dropbox and Syncthing mark the top of a synced folder, whatever its name is
_CLOUD_MARKERS = (".dropbox.cache", ".stfolder")
_CLOUD_ENV = ("OneDrive", "OneDriveConsumer", "OneDriveCommercial")
# Any other type (nfs, cifs, fuse.sshfs, 9p, ...) is a network mount or cannot be told from one
_LOCAL_FILESYSTEMS = frozenset(
    {
        "bcachefs", "btrfs", "ecryptfs", "exfat", "ext2", "ext3", "ext4", "f2fs", "fuseblk", "jfs",
        "nilfs2", "ntfs", "ntfs3", "overlay", "ramfs", "reiserfs", "tmpfs", "vfat", "xfs", "zfs",
    }
)  # fmt: skip


def refuse_remote_location(path: Path) -> None:
    """Raise when `path`, links resolved, is in a known cloud folder or not on a local disk.

    Reads and creates nothing at `path`. Unknown sync clients are not recognized. Network drives on
    Windows are refused by `windows_acl` on the opened file.
    """
    real = Path(os.path.realpath(path))
    if _in_cloud_folder(real):
        raise PermissionError(errno.EACCES, "cloud-synced folders are refused, choose a local folder", str(path))
    if not _on_local_disk(real):
        raise PermissionError(
            errno.EACCES, "not on a local drive or not verifiable, choose a local folder", str(path)
        )


def _in_cloud_folder(real: Path) -> bool:
    roots = [os.path.realpath(os.environ[name]) for name in _CLOUD_ENV if os.environ.get(name)]
    return (
        any(_CLOUD_NAME.fullmatch(part) for part in real.parts)
        or _CLOUD_MACOS.search(real.as_posix()) is not None
        or any(real.is_relative_to(root) for root in roots)
        or any(os.path.lexists(top / name) for top in (real, *real.parents) for name in _CLOUD_MARKERS)
    )


def _on_local_disk(real: Path) -> bool:
    if sys.platform == "darwin":
        # Python cannot read the file system type here, so only the startup disk counts as local
        startup = {os.stat(top).st_dev for top in ("/", "/System/Volumes/Data") if os.path.exists(top)}
        return os.stat(_existing(real)).st_dev in startup
    if sys.platform.startswith("linux"):
        fd = os.open(_existing(real), os.O_PATH)
        try:
            info = Path(f"/proc/self/fdinfo/{fd}").read_text()
        finally:
            os.close(fd)
        mount = re.search(r"^mnt_id:\s*(\d+)$", info, re.MULTILINE)
        mounts = Path("/proc/self/mountinfo").read_bytes()
        return mount is not None and _filesystem(mount[1], mounts) in _LOCAL_FILESYSTEMS
    return sys.platform == "win32"


def _existing(real: Path) -> Path:
    """`real` or its nearest folder that exists; any other error than a missing file is raised."""
    for path in (real, *real.parents):
        try:
            os.stat(path)
        except (FileNotFoundError, NotADirectoryError):
            continue
        return path
    raise FileNotFoundError(errno.ENOENT, "no existing folder", str(real))


def _filesystem(mount_id: str, mounts: bytes) -> str:
    """Type of the mount with this id; the kernel names it, so hidden mounts cannot mislead."""
    for line in mounts.split(b"\n"):
        if line.split(b" ", 1)[0] == mount_id.encode():
            return line.partition(b" - ")[2].split(b" ")[0].decode()
    return ""
