"""SOC dashboard: a live view of the broker's audit log for a security analyst.

    uv run python -m mybroker.dashboard                      # http://127.0.0.1:8300, reads $SENTINEL_AUDIT_LOG
    uv run python -m mybroker.dashboard --log audit/demo.jsonl --port 8300

Read-only: it only reads the audit log (and the audit key, to show whether the log verifies). It never talks to
the broker, the tools or the sandbox. Binds to 127.0.0.1 by default. Standard library only.
"""

import argparse
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from mybroker import assistant, audit

PAGE = Path(__file__).with_name("dashboard.html")


def read_records(log: Path, after: int) -> list[dict]:
    if not log.exists():
        return []
    out = []
    with log.open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(rec.get("seq"), int) and rec["seq"] > after:
                for k in ("mac", "prev_mac", "hash", "prev_hash", "sig"):
                    rec.pop(k, None)
                out.append(rec)
    return out


def integrity(log: Path) -> dict:
    if not log.exists():
        return {"status": "NO LOG", "detail": f"{log} does not exist yet"}
    try:
        ok, msgs = audit.verify(log, audit.load_key())
    except FileNotFoundError as e:
        return {"status": "UNKNOWN", "detail": str(e)}
    return {"status": "INTACT" if ok else "TAMPERED", "detail": "; ".join(msgs) or "every record and the head verify"}


def make_handler(log: Path):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # keep the terminal quiet
            pass

        def send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            url = urlparse(self.path)
            if url.path == "/":
                self.send(200, PAGE.read_bytes(), "text/html; charset=utf-8")
            elif url.path == "/api/records":
                try:
                    after = int((parse_qs(url.query).get("after") or ["-1"])[0])
                except ValueError:  # a malformed cursor means "from the start", not a server error
                    after = -1
                body = json.dumps({"log": str(log), "records": read_records(log, after)}, default=str)
                self.send(200, body.encode(), "application/json")
            elif url.path == "/api/ask":
                q = (parse_qs(url.query).get("q") or [""])[0][:300]
                recs = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines() if x.strip()] if log.exists() else []
                body = json.dumps(assistant.answer(q, recs, log) if q else {"answer": "Ask a question.", "evidence": []})
                self.send(200, body.encode(), "application/json")
            elif url.path == "/api/integrity":
                self.send(200, json.dumps(integrity(log)).encode(), "application/json")
            else:
                self.send(404, b"not found", "text/plain")

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m mybroker.dashboard", description="SOC dashboard")
    parser.add_argument("--log", type=Path, default=Path(os.environ.get("SENTINEL_AUDIT_LOG") or audit.DEFAULT_LOG))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8300)
    args = parser.parse_args(argv)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(args.log))
    print(f"SOC dashboard  http://{args.host}:{args.port}   (audit log: {args.log})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
