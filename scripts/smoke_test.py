"""Round trip through an installed package with synthetic data, CLI and proxy.

Usage: python -I scripts/smoke_test.py <bin or Scripts folder of the environment> <version>.
Nothing leaves the machine: the upstream is a local dummy, the home folder an empty temporary one.
"""

import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

IBAN, MAIL, NAME = "DE89370400440532013000", "anna.petersen@example.com", "Petersen"
TEXT = f"Sehr geehrte Frau {NAME}, bitte 120 EUR an {IBAN}, Rückfragen an {MAIL}.\n"


def check(ok: bool, what: str) -> None:
    if not ok:
        raise SystemExit(f"FAILED: {what}")  # not assert, python -O drops those


def is_clean(text: str) -> bool:
    return not any(value in text for value in (IBAN, MAIL, NAME))


def cli(scripts: Path, home: Path, env: dict[str, str]) -> None:
    for ending in ("\n", "\r\n"):
        original = (TEXT * 2).replace("\n", ending).encode()
        (home / "in.txt").write_bytes(original)
        for args in (
            ["pseudonymize", "in.txt", "--out", "safe.txt", "--session-file", "sid"],
            ["restore", "--session", "", "safe.txt", "--out", "back.txt"],
        ):
            if args[0] == "restore":
                args[2] = (home / "sid").read_text(encoding="utf-8").strip()
            subprocess.run([scripts / "pgw", *args], env=env, cwd=home, check=True)
        safe = (home / "safe.txt").read_bytes()
        check(is_clean(safe.decode()) and b"<IBAN_001>" in safe, "a value is left in the output")
        check((home / "back.txt").read_bytes() == original, f"not byte-identical with {ending!r}")
    print("cli: round trip byte-identical with LF and CRLF")


def proxy(scripts: Path, home: Path, env: dict[str, str]) -> None:
    seen: list[str] = []

    class Upstream(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            seen.append(json.dumps(body, ensure_ascii=False))
            content = [{"type": "text", "text": body["messages"][-1]["content"][-1]["text"]}]
            usage = {"input_tokens": 1, "output_tokens": 1}
            answer = {"id": "msg_1", "type": "message", "role": "assistant", "model": "test"}
            answer |= {"content": content, "stop_reason": "end_turn", "usage": usage}
            data = json.dumps(answer).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args: object) -> None:
            pass

    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = env | {
        "PGW_PROXY_LISTEN": f"127.0.0.1:{port}",
        "PGW_PROXY_UPSTREAM": f"http://127.0.0.1:{upstream.server_port}",
    }
    base, errors = f"http://127.0.0.1:{port}", home / "stderr"
    with errors.open("wb") as handle:
        server = subprocess.Popen(
            [scripts / "pgw-proxy", "serve"], cwd=home, env=env, stdout=handle, stderr=handle
        )
        try:
            for _ in range(150):
                try:
                    urllib.request.urlopen(f"{base}/health").close()
                    break
                except OSError:
                    time.sleep(0.2)
            else:
                check(False, "the proxy does not start: " + errors.read_text(errors="replace"))
            message = {"role": "user", "content": TEXT}
            request = urllib.request.Request(
                f"{base}/v1/messages",
                data=json.dumps({"model": "test", "max_tokens": 9, "messages": [message]}).encode(),
                headers={
                    "content-type": "application/json",
                    "x-api-key": "synthetic",
                    "anthropic-version": "2023-06-01",
                },
            )
            with urllib.request.urlopen(request) as response:
                answer = json.load(response)["content"][0]["text"]
        finally:
            server.terminate()
            server.wait(10)
    check(len(seen) == 1 and is_clean(seen[0]) and "<IBAN_001>" in seen[0], "upstream saw a value")
    check(answer == TEXT, "the answer is not restored")
    logs = [path.read_text(encoding="utf-8") for path in home.rglob("*.jsonl")]
    check(any("proxy_request" in log for log in logs), "no request audit log")
    check(is_clean("".join(logs) + errors.read_text(errors="replace")), "a value is in a log")
    print("proxy: round trip ok, upstream and logs without values")


def main(scripts: Path, version: str) -> None:
    code = "import privacy_gateway; print(privacy_gateway.__version__)"
    installed = subprocess.check_output([scripts / "python", "-I", "-c", code], text=True).strip()
    check(installed == version, f"installed {installed}, expected {version}")
    with tempfile.TemporaryDirectory(dir=Path.home(), prefix="pgw-smoke-") as folder:
        kept = {k: v for k, v in os.environ.items() if not k.startswith(("PGW_", "ANTHROPIC_", "XDG_"))}
        env = kept | {"HOME": folder, "USERPROFILE": folder}
        cli(scripts, Path(folder), env)
        proxy(scripts, Path(folder), env)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), sys.argv[2])
