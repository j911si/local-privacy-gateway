"""Write counts, failures and skip reasons of JUnit files as Markdown to stdout.

Usage: python -I scripts/test_summary.py <folder with junit-<system>-<part>/junit.xml>
Reports only. Whether a run passed is decided by the result of its jobs.
"""

import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path


def main(folder: Path) -> None:
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    skipped: dict[str, Counter[str]] = defaultdict(Counter)
    failures = []
    for path in sorted(folder.glob("junit-*/junit.xml")):
        system = path.parent.name.removeprefix("junit-").rpartition("-")[0]
        for case in ET.parse(path).getroot().iter("testcase"):
            bad = case.find("failure") if case.find("failure") is not None else case.find("error")
            skip = case.find("skipped")
            state = "failed" if bad is not None else "skipped" if skip is not None else "passed"
            counts[system][state] += 1
            if bad is not None:
                message = " ".join((bad.get("message") or "no message").split())
                failures.append((system, f"{case.get('classname')}::{case.get('name')}", message))
            if skip is not None:
                skipped[system][skip.get("message") or "no reason"] += 1
    print("| system | passed | failed | skipped |\n|---|---|---|---|")
    for system, count in counts.items():
        print(f"| {system} | {count['passed']} | {count['failed']} | {count['skipped']} |")
    for system, name, message in failures[:50]:
        text = message[:300].replace("`", "'")
        print(f"\n- **{system}** `{name}`\n  `{text}`")
    if len(failures) > 50:
        print(f"\n{len(failures) - 50} more failures are in the logs.")
    for system, reasons in skipped.items():
        print(f"\n<details><summary>{system}: skipped</summary>\n")
        for reason, number in reasons.most_common():
            print(f"- {number} × {reason.replace('<', '&lt;')}")
        print("\n</details>")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main(Path(sys.argv[1]))
