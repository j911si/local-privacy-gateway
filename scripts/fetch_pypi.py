"""Download all files of a version from PyPI and write their hashes to <folder>/SHA256.

Usage: python -I scripts/fetch_pypi.py <version> <folder>
"""

import hashlib
import json
import sys
import urllib.request
from pathlib import Path

version, folder = sys.argv[1], Path(sys.argv[2])
folder.mkdir(exist_ok=True)
with urllib.request.urlopen(f"https://pypi.org/pypi/privacy-gateway/{version}/json") as response:
    files = json.load(response)["urls"]
lines = []
for file in files:
    with urllib.request.urlopen(file["url"]) as response:
        data = response.read()
    (folder / Path(file["filename"]).name).write_bytes(data)
    lines.append(f"{hashlib.sha256(data).hexdigest()} {file['filename']}\n")
(folder / "SHA256").write_text("".join(lines), encoding="utf-8")
print("".join(lines), end="")
