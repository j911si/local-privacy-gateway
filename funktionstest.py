"""Rundlauf mit synthetischen Daten gegen eine frische Installation. Aufruf: funktionstest.py <venv/bin> <Version>.
Kein Kontakt nach außen: der Upstream ist ein lokaler Attrappen-Server, HOME ein leerer Temp-Ordner."""
import http.server, json, os, pathlib, socket, subprocess, sys, tempfile, threading, time, urllib.request

bin_, version = pathlib.Path(sys.argv[1]).resolve(), sys.argv[2]
IBAN, MAIL = "DE89370400440532013000", "anna.petersen@example.com"
TEXT = f"Sehr geehrte Frau Petersen, bitte 120 EUR an {IBAN}, Rückfragen an {MAIL}.\n"
seen = []

class Upstream(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        seen.append(json.dumps(body, ensure_ascii=False))
        out = json.dumps({"id": "msg_1", "type": "message", "role": "assistant", "model": "test",
            "content": [{"type": "text", "text": body["messages"][-1]["content"][-1]["text"]}],
            "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 1}}).encode()
        self.send_response(200); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out))); self.end_headers(); self.wfile.write(out)
    def log_message(self, *a): pass

cache = pathlib.Path.home() / ".cache"; cache.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir=cache) as home:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PGW_", "ANTHROPIC_"))} | {"HOME": home, "USERPROFILE": home, "PYTHONUTF8": "1"}
    run = lambda *a: subprocess.run([bin_ / a[0], *a[1:]], env=env, cwd=home, check=True, capture_output=True, text=True)
    h = pathlib.Path(home); (h / "in.txt").write_bytes(TEXT.encode())
    run("pgw", "pseudonymize", "in.txt", "--out", "safe.txt", "--session-file", "sid")
    safe = (h / "safe.txt").read_text(encoding="utf-8")
    assert IBAN not in safe and MAIL not in safe and "Petersen" not in safe and "<IBAN_001>" in safe, safe
    run("pgw", "restore", "--session", (h / "sid").read_text().strip(), "safe.txt", "--out", "back.txt")
    back = (h / "back.txt").read_bytes()
    assert back.replace(b"\r\n", b"\n") == TEXT.encode(), back
    if back != TEXT.encode(): print("ABWEICHUNG: nur Zeilenenden, LF wurde zu CRLF")
    print("CLI-Rundlauf ok")

    up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    err = open(h / "err", "w")
    proxy = subprocess.Popen([bin_ / "pgw-proxy", "serve"], cwd=home, stdout=subprocess.DEVNULL, stderr=err,
        env=env | {"PGW_PROXY_LISTEN": f"127.0.0.1:{port}", "PGW_PROXY_UPSTREAM": f"http://127.0.0.1:{up.server_port}"})
    try:
        for _ in range(100):
            try: assert json.load(urllib.request.urlopen(base + "/health"))["status"] == "ok"; break
            except OSError: time.sleep(0.2)
        else: raise SystemExit("Proxy startet nicht: " + (h / "err").read_text())
        req = urllib.request.Request(base + "/v1/messages", headers={"content-type": "application/json", "x-api-key": "synthetic", "anthropic-version": "2023-06-01"},
            data=json.dumps({"model": "test", "max_tokens": 9, "messages": [{"role": "user", "content": TEXT}]}).encode())
        answer = json.load(urllib.request.urlopen(req))["content"][0]["text"]
        assert len(seen) == 1 and IBAN not in seen[0] and MAIL not in seen[0] and "Petersen" not in seen[0] and "<IBAN_001>" in seen[0], seen
        assert answer == TEXT, answer
        logs = "".join(p.read_text(errors="replace") for p in h.rglob("*.jsonl")) + (h / "err").read_text()
        assert logs and IBAN not in logs and MAIL not in logs and "Petersen" not in logs
        print("Proxy-Rundlauf ok, Upstream und Logs ohne Klartext")
    finally:
        proxy.terminate(); proxy.wait(10); err.close()
got = subprocess.check_output([bin_ / "python", "-I", "-c", "import privacy_gateway as p; print(p.__version__)"], text=True).strip()
assert got == version, got
