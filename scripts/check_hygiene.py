"""Look for secrets, personal paths and working files in the current commit. Needs Docker.

Usage: python -I scripts/check_hygiene.py [--accept]
Prints places, never the text found there: the log of a CI run is public. Made-up secrets of the
tests are listed one by one as hashes in made_up_secrets.txt; --accept writes that list anew.
"""

import codecs
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

# gitleaks 8.30.1
IMAGE = (
    "ghcr.io/gitleaks/gitleaks"
    "@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
)
KNOWN = Path(__file__).with_name("made_up_secrets.txt")
# "/users/" in lower case is a usual web address; a Windows name may hold spaces
HOME = re.compile(
    rb"/(?:home|Users)/+([^/\\\s\"'`<>(){}\[\]|,;:*$%]+)"
    rb"|(?i:(?:\\|\b[a-z]:/+)(?:home|users)[/\\]+)([^/\\\r\n\"'`<>|:*%]+)"
)
MADE_UP_NAMES = {
    *["u", "annika", "anna", "testuser", "me", "you", "x", "user", "runner", "Shared", "www-data", "ubuntu", "someone", "li"],
    *["bwagner", "buildbot", "awendland", "annaberg", "anna_berg", "alex", "EC2-USER", "thomask"],
    *["anna.beispiel", "abeispiel", "Administrator", "Public", "Beispiel Anna", "pgwtest"],
}
PRIVATE_HOST = re.compile(rb"[a-z0-9-]+\.ts\.net\b", re.IGNORECASE)
WORKING_FILE = re.compile(
    r"(^|/)(HANDOFF|PROJECT-STATUS|\.env|\.hypothesis|junit\.xml)"
    r"|\.(db|sqlite3?|key|pem|jsonl|log|bak)(-|$)",
    re.IGNORECASE,
)
# tests/fixtures/vault_v010/vault.sqlite3: made-up values, for the migration test
FIXTURE = "da4de412d34d32689401b491f5af6210a278a553a9cb1b0f633c3f971f5e8f40"


def run(*args: str) -> bytes:
    return subprocess.run(args, check=True, stdout=subprocess.PIPE).stdout


def secrets(folder: str) -> list[tuple[str, str]]:
    """(place, hash) of every gitleaks finding."""
    report = run(
        "docker", "run", "--rm", "--network", "none", "-v", f"{folder}:/repo:ro", IMAGE,
        "dir", "/repo", "--no-banner", "--log-level", "error",
        "--report-format", "json", "--report-path", "-", "--exit-code", "0",
    )
    return [
        (
            f"{item['File'].removeprefix('/repo/')}:{item['StartLine']} {item['RuleID']}",
            hashlib.sha256(item["Secret"].encode()).hexdigest(),
        )
        for item in json.loads(report)
    ]


def places(files: dict[str, bytes]) -> list[str]:
    found = []
    for name, data in files.items():
        if WORKING_FILE.search(name) and hashlib.sha256(data).hexdigest() != FIXTURE:
            found.append(f"{name}: working file")
        if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            data = data.decode("utf-16", errors="replace").encode()
        for number, line in enumerate(data.splitlines(), 1):
            names = {
                b"".join(match).decode(errors="replace").strip(" .") for match in HOME.findall(line)
            }
            if names - MADE_UP_NAMES:
                found.append(f"{name}:{number}: home folder of a name not listed as made up")
            if PRIVATE_HOST.search(line):
                found.append(f"{name}:{number}: private host name")
    return found


def main() -> None:
    # not "git archive": .gitattributes can leave files out of it
    names = run("git", "ls-tree", "-r", "-z", "--name-only", "HEAD").decode().split("\0")[:-1]
    files = {name: run("git", "cat-file", "blob", f"HEAD:{name}") for name in names}
    with tempfile.TemporaryDirectory() as folder:
        for name, data in files.items():
            path = Path(folder, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        findings = secrets(folder)
    in_tests = {digest for place, digest in findings if place.startswith("tests/")}
    if sys.argv[1:] == ["--accept"]:
        KNOWN.write_text("".join(f"{digest}\n" for digest in sorted(in_tests)), encoding="ascii")
        return
    known = set(KNOWN.read_text(encoding="ascii").split())
    problems = places(files) + [
        f"{place}: possible secret"
        for place, digest in findings
        if not place.startswith("tests/") or digest not in known
    ]
    print("\n".join(problems))
    print(f"{len(files)} files, {len(findings)} made-up or possible secrets")
    sys.exit(bool(problems))


if __name__ == "__main__":
    main()
