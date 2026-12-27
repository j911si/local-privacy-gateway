"""The release check must refuse packages that differ from the commit."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
INFO = "demo_pkg-1.0.dist-info/"


def git(folder: Path, *args: str) -> None:
    who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false"]
    subprocess.run(["git", *who, *args], cwd=folder, check=True, capture_output=True)


def verify(folder: Path) -> subprocess.CompletedProcess[str]:
    script = ROOT / "scripts" / "verify_dist.py"
    command = [sys.executable, "-I", str(script), "dist"]
    return subprocess.run(command, cwd=folder, capture_output=True, text=True, check=False)


def record(files: dict[str, str]) -> str:
    rows = []
    for name, text in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(text.encode()).digest()).decode()
        rows.append(f"{name},sha256={digest.rstrip('=')},{len(text.encode())}")
    return "\n".join([*rows, f"{INFO}RECORD,,"]) + "\n"


@pytest.fixture
def project(tmp_path: Path, request: pytest.FixtureRequest) -> Path:
    """A tiny project with a hand-made wheel and sdist, so no build backend is needed."""
    files = {
        "LICENSE": "MIT\n",
        "README.md": "Demo\n",
        "privacy_gateway/__init__.py": f'__version__ = "{getattr(request, "param", "1.0")}"\n',
        "pyproject.toml": '[project]\nname = "demo-pkg"\nversion = "1.0"\nrequires-python = ">=3.12"\n'
        'dependencies = ["pyyaml>=6"]\n[project.scripts]\npgw = "privacy_gateway:x"\n',
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_bytes(text.encode())
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "x")
    metadata = (
        "Metadata-Version: 2.5\nName: demo-pkg\nVersion: 1.0\nRequires-Python: >=3.12\n"
        "Requires-Dist: pyyaml>=6\n\nDemo\n"
    )
    dist = tmp_path / "dist"
    dist.mkdir()
    with tarfile.open(dist / "demo_pkg-1.0.tar.gz", "w:gz") as archive:
        for name, text in {**files, "PKG-INFO": metadata}.items():
            entry = tarfile.TarInfo(f"demo_pkg-1.0/{name}")
            entry.size = len(text.encode())
            archive.addfile(entry, io.BytesIO(text.encode()))
    wheel = {
        "privacy_gateway/__init__.py": files["privacy_gateway/__init__.py"],
        f"{INFO}METADATA": metadata,
        f"{INFO}WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{INFO}entry_points.txt": "[console_scripts]\npgw = privacy_gateway:x\n",
        f"{INFO}licenses/LICENSE": files["LICENSE"],
    }
    wheel[f"{INFO}RECORD"] = record(wheel)
    with zipfile.ZipFile(dist / "demo_pkg-1.0-py3-none-any.whl", "w") as archive:
        for name, text in wheel.items():
            archive.writestr(name, text)
    return tmp_path


def rewrite(project: Path, name: str, old: str, new: str) -> None:
    path = project / "dist" / "demo_pkg-1.0-py3-none-any.whl"
    with zipfile.ZipFile(path) as archive:
        files = {entry: archive.read(entry).decode() for entry in archive.namelist()}
    assert old in files.setdefault(name, "")
    files[name] = files[name].replace(old, new) if old else new
    with zipfile.ZipFile(path, "w") as archive:
        for entry, text in files.items():
            archive.writestr(entry, text)


def test_matching_packages_pass(project: Path) -> None:
    done = verify(project)
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("project", ["1.1"], indirect=True)
def test_another_version_in_the_code_is_refused(project: Path) -> None:
    assert "__version__ does not match" in verify(project).stderr


@pytest.mark.parametrize(
    ("name", "old", "new", "message"),
    [
        ("privacy_gateway/__init__.py", "1", "2", "contents differ"),
        ("privacy_gateway/extra.py", "", "y = 1", "files differ"),
        (f"{INFO}entry_points.txt", "pgw", "PGW", "RECORD"),
        (f"{INFO}RECORD", "", "", "RECORD"),
        (f"{INFO}WHEEL", "1.0", "1.1", "RECORD"),
    ],
)
def test_a_changed_wheel_is_refused(
    project: Path, name: str, old: str, new: str, message: str
) -> None:
    if name.endswith("RECORD"):
        with zipfile.ZipFile(next((project / "dist").glob("*.whl"))) as archive:
            old = archive.read(name).decode()
        new = old.replace(",20\n", ",21\n", 1)
        assert new != old
    rewrite(project, name, old, new)
    done = verify(project)
    assert done.returncode != 0
    assert message in done.stderr


def test_other_files_or_names_are_refused(project: Path) -> None:
    dist = project / "dist"
    wheel = dist / "demo_pkg-1.0-py3-none-any.whl"
    shutil.copy(wheel, dist / "second-1.0-py3-none-any.whl")
    assert "one wheel and one sdist" in verify(project).stderr
    (dist / "second-1.0-py3-none-any.whl").unlink()
    wheel.rename(dist / "demo_pkg-1.0-cp312-none-any.whl")
    assert "does not match pyproject.toml" in verify(project).stderr


@pytest.mark.parametrize(
    ("name", "old", "new", "message"),
    [
        ("WHEEL", "Root-Is-Purelib: true\n", "", "WHEEL is incomplete"),
        ("WHEEL", "py3-none-any", "cp312-none-any", "WHEEL is incomplete"),
        ("entry_points.txt", "pgw", "PGW", "does not match pyproject.toml"),
    ],
)
def test_wrong_metadata_with_a_matching_record_is_refused(
    project: Path, name: str, old: str, new: str, message: str
) -> None:
    rewrite(project, INFO + name, old, new)
    with zipfile.ZipFile(next((project / "dist").glob("*.whl"))) as archive:
        files = {entry: archive.read(entry).decode() for entry in archive.namelist()}
    before = files.pop(f"{INFO}RECORD")
    rewrite(project, f"{INFO}RECORD", before, record(files))
    assert message in verify(project).stderr


@pytest.mark.parametrize("wrong", ["nonsense", "2.4\nMetadata-Version: 2.5"])
def test_a_wrong_metadata_version_in_both_packages_is_refused(project: Path, wrong: str) -> None:
    dist = project / "dist"
    old, new = "Metadata-Version: 2.5", f"Metadata-Version: {wrong}"
    with zipfile.ZipFile(next(dist.glob("*.whl"))) as archive:
        files = {entry: archive.read(entry).decode() for entry in archive.namelist()}
    before = files.pop(f"{INFO}RECORD")
    files[f"{INFO}METADATA"] = files[f"{INFO}METADATA"].replace(old, new)
    rewrite(project, f"{INFO}METADATA", old, new)
    rewrite(project, f"{INFO}RECORD", before, record(files))
    sdist = dist / "demo_pkg-1.0.tar.gz"
    with tarfile.open(sdist) as archive:
        entries = {m.name: archive.extractfile(m).read() for m in archive.getmembers()}
    entries["demo_pkg-1.0/PKG-INFO"] = files[f"{INFO}METADATA"].encode()
    with tarfile.open(sdist, "w:gz") as archive:
        for name, data in entries.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    assert "metadata does not match" in verify(project).stderr


def test_an_sdist_that_is_not_gzip_is_refused(project: Path) -> None:
    sdist = project / "dist" / "demo_pkg-1.0.tar.gz"
    sdist.write_bytes(gzip.decompress(sdist.read_bytes()))
    done = verify(project)
    assert done.returncode != 0
    assert "not a gzip file" in done.stderr
