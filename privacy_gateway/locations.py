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
        raise PermissionError(errno.EACCES, "cloud-synced folders are refused", str(path))
    if not _on_local_disk(real):
        raise PermissionError(
            errno.EACCES, "not on a local drive, network locations are refused", str(path)
        )


def _in_cloud_folder(real: Path) -> bool:
    roots = [os.path.realpath(os.environ[name]) for name in _CLOUD_ENV if os.environ.get(name)]
    return (
        any(_CLOUD_NAME.fullmatch(part) for part in real.parts)
        or _CLOUD_MACOS.search(real.as_posix()) is not None
        or any(real.is_relative_to(root) for root in roots)
        or any(os.path.lexists(top / name) for top in real.parents for name in _CLOUD_MARKERS)
    )


def _on_local_disk(real: Path) -> bool:
    if sys.platform == "darwin":
        # Python cannot read the file system type here; Finder mounts shares and disks in /Volumes
        return real.parts[1:2] not in (("Volumes",), ("Network",), ("net",))
    if sys.platform.startswith("linux"):
        mounts = Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="surrogateescape")
        return _filesystem(real, mounts) in _LOCAL_FILESYSTEMS
    return True


def _filesystem(real: Path, mounts: str) -> str:
    """Type of the file system that holds `real`: the deepest mount point, the last one mounted."""
    parents = {str(folder) for folder in (real, *real.parents)}
    longest, found = 0, ""
    for line in mounts.splitlines():
        point = line.split(" ", 5)[4]
        if "\\" in point:  # spaces and the like are written as \040
            point = re.sub(r"\\([0-7]{3})", lambda code: chr(int(code[1], 8)), point)
        if point in parents and len(point) >= longest:
            longest, found = len(point), line.partition(" - ")[2].split(" ")[0]
    return found
