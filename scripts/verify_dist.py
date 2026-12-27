"""Check that dist/ holds one wheel and one sdist with exactly the files of the current commit.

Usage: python -I scripts/verify_dist.py <dist folder>, in a clone at the commit to compare with.
"""

import base64
import csv
import hashlib
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from configparser import ConfigParser
from email.parser import BytesParser
from pathlib import Path

PACKAGES = ("privacy_gateway/", "privacy_gateway_proxy/")


def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def fail(message: str) -> None:
    raise SystemExit(f"FAILED: {message}")  # not assert, python -O drops those


def compare(kind: str, found: dict[str, bytes], expected: dict[str, bytes]) -> None:
    if found.keys() != expected.keys():
        fail(f"{kind}: files differ from the commit: {sorted(found.keys() ^ expected.keys())}")
    changed = sorted(name for name in found if found[name] != expected[name])
    if changed:
        fail(f"{kind}: contents differ from the commit: {changed}")
    print(f"{kind}: {len(found)} files identical to the commit")


def unique(kind: str, names: list[str]) -> None:
    if len(names) != len(set(names)):
        fail(f"{kind}: a file name occurs twice")


def main(dist: Path) -> None:
    names = git("ls-tree", "-r", "-z", "--name-only", "HEAD").decode().split("\0")[:-1]
    source = {name: git("cat-file", "blob", f"HEAD:{name}") for name in names}
    files = sorted(path.name for path in dist.iterdir() if path.name != ".gitignore")  # by uv
    if [name.endswith((".whl", ".tar.gz")) for name in files] != [True, True]:
        fail(f"expected one wheel and one sdist, found {files}")
    wheels, sdists = list(dist.glob("*.whl")), list(dist.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        fail(f"expected one wheel and one sdist, found {files}")

    found = {}
    with tarfile.open(sdists[0], "r:gz") as archive:
        members = archive.getmembers()
        unique("sdist", [member.name for member in members])
        root = sdists[0].name.removesuffix(".tar.gz") + "/"
        for member in members:
            if not member.isfile() or not member.name.startswith(root):
                fail(f"sdist: unexpected entry {member.name}")
            found[member.name.removeprefix(root)] = archive.extractfile(member).read()
    sdist_info = found.pop("PKG-INFO", b"")
    compare("sdist", found, source)

    with zipfile.ZipFile(wheels[0]) as archive:
        unique("wheel", archive.namelist())
        content = {name: archive.read(name) for name in archive.namelist()}
    info = "-".join(wheels[0].name.split("-")[:2]) + ".dist-info/"
    extra = {name.removeprefix(info): content.pop(name) for name in list(content) if name.startswith(info)}
    compare("wheel", content, {n: data for n, data in source.items() if n.startswith(PACKAGES)})
    if extra.keys() != {"METADATA", "WHEEL", "RECORD", "entry_points.txt", "licenses/LICENSE"}:
        fail(f"wheel: unexpected metadata files {sorted(extra)}")
    if extra["licenses/LICENSE"] != source["LICENSE"] or extra["METADATA"] != sdist_info:
        fail("license or metadata differ")
    record = [[f"{info}RECORD", "", ""]]
    for name, data in {**content, **{info + n: d for n, d in extra.items() if n != "RECORD"}}.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        record.append([name, f"sha256={digest}", str(len(data))])
    if sorted(csv.reader(extra["RECORD"].decode().splitlines())) != sorted(record):
        fail("wheel: RECORD does not match the files")
    wheel = BytesParser().parsebytes(extra["WHEEL"])
    if [wheel.get_all(name) for name in ("Wheel-Version", "Root-Is-Purelib", "Tag")] != [
        ["1.0"], ["true"], ["py3-none-any"]
    ]:
        fail("wheel: WHEEL is incomplete or not for py3-none-any")
    project = tomllib.loads(source["pyproject.toml"].decode())["project"]
    stem = f"{project['name'].replace('-', '_')}-{project['version']}"
    scripts = ConfigParser(delimiters="=", interpolation=None)
    scripts.optionxform = str  # command names are case-sensitive
    scripts.read_string(extra["entry_points.txt"].decode())
    metadata = BytesParser().parsebytes(sdist_info)
    if (
        {name: dict(scripts[name]) for name in scripts.sections()}
        != {"console_scripts": project["scripts"]}
        or metadata.get_all("Metadata-Version") != ["2.5"]  # what the pinned hatchling writes
        or metadata.get_all("Name") != [project["name"]]
        or metadata.get_all("Version") != [project["version"]]
        or sorted(metadata.get_all("Requires-Dist")) != sorted(project["dependencies"])
        or metadata["Requires-Python"] != project["requires-python"]
        or files != [f"{stem}-py3-none-any.whl", f"{stem}.tar.gz"]
    ):
        fail("metadata does not match pyproject.toml")
    if f'__version__ = "{project["version"]}"' not in source["privacy_gateway/__init__.py"].decode():
        fail("__version__ does not match pyproject.toml")
    text = metadata.get_payload(decode=True)
    if text.strip() != source["README.md"].strip():
        fail("the description is not the README of the commit")
    print("metadata: same in both packages, description is the README")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
