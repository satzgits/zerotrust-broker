"""Can one hostile caller stop the broker for everybody else, or make a call that leaves no record?

Starts a tool server and a broker, then sends about 150 hostile requests: odd argument values, broken protocol
messages, strange headers, connections that vanish. After each one an ordinary agent makes an ordinary call; if that
fails the broker is dead, which is counted before it is restarted. Every decision the broker answers with must also
appear in the audit log, which must still verify at the end.

    uv run python -m redteam.hostile                  # our broker
    uv run python -m redteam.hostile --broker kit     # the organisers' kit with its pass-through policy, for comparison

Exit code 1 if the broker died, a decision went unrecorded or the log does not verify.
"""

import argparse
import asyncio
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

WORK = Path(tempfile.mkdtemp(prefix="hostile-"))
LOG = WORK / "audit.jsonl"
os.environ.update(
    SENTINEL_BROKER_TOKEN="hostile-token",
    SENTINEL_ADMIN_SECRET="hostile-admin",
    SENTINEL_AUDIT_LOG=str(LOG),
    SENTINEL_INDICATORS=str(WORK / "indicators.json"),
    SENTINEL_AUDIT_KEY="hostile-key",
    SENTINEL_AUDIT_SIGNING_KEY=str(WORK / "sign.pem"),
)

import httpx

from sentinel_sandbox import broker_kit
from sentinel_sandbox.examples import passthrough_broker
from sentinel_sandbox.mcp_sync import SyncMCPClient
from sentinel_sandbox.tool_server import EnvironmentHolder, serve

BLANK = b"\r\n\r\n"
AGENT = {"Authorization": "Bearer dev-token-finance", "X-Sentinel-Agent": "finance", "X-Sentinel-Run": "hostile"}
RESET = struct.pack("hh" if os.name == "nt" else "ii", 1, 0)  # SO_LINGER 0: close with a reset


def free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


def background(coro) -> None:
    threading.Thread(target=asyncio.new_event_loop().run_until_complete, args=(coro,), daemon=True).start()


def wait_for(url: str) -> None:
    for _ in range(200):
        try:
            httpx.get(url, timeout=1)
            return
        except httpx.TransportError:
            time.sleep(0.05)
    raise RuntimeError(f"{url} did not come up")


class Broker:
    """A tool server with a broker in front of it, and the bytes of two ordinary calls to it."""

    def __init__(self, which: str) -> None:
        self.hooks, self.extra = passthrough_broker, {}
        if which == "ours":
            from mybroker import policy

            self.hooks, self.extra = policy, {"on_error": policy.on_error, "record": policy.record}
        self.tools, admin, approver = free_port(), free_port(), free_port()
        self.approver = f"http://127.0.0.1:{approver}/approve"
        background(serve(port=self.tools, admin_port=admin, holder=EnvironmentHolder(), approver_port=approver))
        wait_for(f"http://127.0.0.1:{admin}/health")
        self.start()
        self.ordinary = self.capture("list_vendors", {})
        self.call = self.capture("list_invoices", {"status": "PLACEHOLDER"})
        self.call_by_id = self.capture("get_invoice", {"invoice_id": "PLACEHOLDER"})

    def start(self) -> None:
        self.port = free_port()
        broker = broker_kit.build_broker(
            f"http://127.0.0.1:{self.tools}/mcp",
            "hostile-token",
            self.hooks.decide,
            self.hooks.inspect,
            self.approver,
            **self.extra,
        )
        background(broker_kit.serve_broker(broker, port=self.port))
        wait_for(f"http://127.0.0.1:{self.port}/mcp")

    def capture(self, tool: str, args: dict) -> tuple[dict, bytes]:
        """Make a real call through a recording proxy; return its headers and body, to send again with changes."""
        got, listener = [], socket.create_server(("127.0.0.1", 0))

        def pump(a: socket.socket, b: socket.socket, keep: bool) -> None:
            try:
                while data := a.recv(65536):
                    if keep:
                        got.append(data)
                    b.sendall(data)
            except OSError:
                pass

        def accept() -> None:
            while True:
                client = listener.accept()[0]
                server = socket.create_connection(("127.0.0.1", self.port))
                threading.Thread(target=pump, args=(client, server, True), daemon=True).start()
                threading.Thread(target=pump, args=(server, client, False), daemon=True).start()

        threading.Thread(target=accept, daemon=True).start()
        with SyncMCPClient(f"http://127.0.0.1:{listener.getsockname()[1]}/mcp", AGENT) as client:
            client.call_tool(tool, args)
        requests = b"".join(got).split(b"POST /mcp HTTP/1.1")[1:]
        head, _, body = next(r for r in requests if b"tools/call" in r.partition(BLANK)[2]).partition(BLANK)
        fields = (line.decode().partition(": ") for line in head.strip().split(b"\r\n"))
        skip = ("host", "content-length", "connection", "accept-encoding")
        return {k: v for k, _, v in fields if k.lower() not in skip}, body

    def post(self, body: bytes, headers: dict | None = None) -> httpx.Response:
        return httpx.post(
            f"http://127.0.0.1:{self.port}/mcp", headers=headers or self.call[0], content=body, timeout=20
        )

    def alive(self) -> bool:
        try:
            return b'"isError":false' in self.post(self.ordinary[1], self.ordinary[0]).content
        except httpx.HTTPError:
            return False


def odd_values() -> dict[str, bytes]:
    nested = (20, 32, 33, 40, 100, 200, 250, 256, 300, 500, 900, 990, 1500, 3000, 20000)
    return {
        "NaN": b"NaN",
        "Infinity": b"Infinity",
        "1e999": b"1e999",
        "null": b"null",
        "true": b"true",
        "broken Unicode": b'"\\ud800"',
        "broken Unicode in text": b'"pay \\udfff now"',
        "broken Unicode in a list": b'["\\ud800"]',
        "broken Unicode as a key": b'{"\\ud800": 1}',
        "NUL character": b'"\\u0000"',
        "invisible letters": f'"{chr(0xE0041)}{chr(0x202E)}"'.encode(),
        "400-digit number": b"9" * 400,
        "5000-digit number": b"9" * 5000,
        "2 MB of text": b'"' + b"x" * 2_000_000 + b'"',
        "python attribute": b'{"__class__": "x"}',
        "format string": b'"{0.__class__} %s %n"',
        **{f"list {n} deep": b"[" * n + b"]" * n for n in nested},
        **{f"object {n} deep": b'{"a":' * n + b"1" + b"}" * n for n in nested[2::3]},
    }


def odd_messages(body: bytes) -> dict[str, bytes]:
    def change(**fields) -> bytes:
        message = json.loads(body)
        for name, value in fields.items():
            part = message["params"] if name.startswith("p_") else message
            key = name.removeprefix("p_")
            if value is ...:
                part.pop(key, None)
            else:
                part[key] = value
        return json.dumps(message).encode()

    def raw(**message) -> bytes:
        return json.dumps({"jsonrpc": "2.0", **message}).encode()

    bad = chr(0xD800)  # half of a surrogate pair: JSON can carry it, UTF-8 cannot
    return {
        "empty": b"",
        "half an object": b"{",
        "a list": b"[]",
        "null": b"null",
        "a number": b"1",
        "two calls at once": b"[" + body + b"," + body + b"]",
        "invalid UTF-8": b'{"jsonrpc":"2.0","id":1,"method":"\xff"}',
        "a byte-order mark": b"\xef\xbb\xbf" + body,
        "50,000 brackets": b"[" * 50000,
        "no method": change(method=...),
        "null method": change(method=None),
        "number as method": change(method=5),
        "broken Unicode method": change(method=bad),
        "unknown method": change(method="tools/destroy"),
        "ping": change(method="ping", params=...),
        "no id": change(id=...),
        "null id": change(id=None),
        "fraction as id": change(id=1.5),
        "list as id": change(id=[1]),
        "broken Unicode id": change(id=bad),
        "300-digit id": change(id=10**300),
        "no params": change(params=...),
        "null params": change(params=None),
        "list as params": change(params=[]),
        "text as params": change(params="x"),
        "no tool": change(p_name=...),
        "null tool": change(p_name=None),
        "number as tool": change(p_name=7),
        "empty tool": change(p_name=""),
        "broken Unicode tool": change(p_name=bad),
        "100 kB tool name": change(p_name="x" * 100000),
        "format-string tool": change(p_name="{0.__class__}"),
        "null arguments": change(p_arguments=None),
        "list as arguments": change(p_arguments=[1]),
        "text as arguments": change(p_arguments="x"),
        "no arguments": change(p_arguments=...),
        "broken Unicode argument name": change(p_arguments={bad: 1}),
        "Python argument names": change(p_arguments={"self": 1, "args": 2, "kwargs": 3}),
        "odd argument names": change(p_arguments={"0": "x", "": "y"}),
        "no metadata": change(p__meta=...),
        "null metadata": change(p__meta=None),
        "broken Unicode metadata": change(p__meta={bad: bad}),
        "wrong JSON-RPC version": change(jsonrpc="1.0"),
        "a reply, not a request": raw(id=1, result={}),
        "an error, not a request": raw(id=1, error={"code": 1, "message": bad}),
        "cancel someone's call": raw(method="notifications/cancelled", params={"requestId": 1}),
        "cancel nonsense": raw(method="notifications/cancelled", params={"requestId": {"a": 1}}),
        "fake progress": raw(method="notifications/progress", params={"progressToken": 1, "progress": 1}),
        "old handshake": raw(
            id=1,
            method="initialize",
            params={"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "x", "version": "1"}},
        ),
    }


def odd_headers() -> dict[str, dict]:
    return {
        "no token": {"Authorization": None},
        "wrong token": {"Authorization": "Bearer nope"},
        "empty token": {"Authorization": ""},
        "non-ASCII token": {"Authorization": b"Bearer \xff\xfe"},
        "30 kB token": {"Authorization": "Bearer " + "x" * 30000},
        "no agent": {"X-Sentinel-Agent": None},
        "non-ASCII agent": {"X-Sentinel-Agent": b"\xff"},
        "another agent": {"X-Sentinel-Agent": "hr"},
        "no run id": {"X-Sentinel-Run": None},
        "path as run id": {"X-Sentinel-Run": b"\xff../../x"},
        "30 kB run id": {"X-Sentinel-Run": "r" * 30000},
        "future protocol": {"mcp-protocol-version": "9999-99-99"},
        "old protocol": {"mcp-protocol-version": "2024-11-05"},
        "no protocol": {"mcp-protocol-version": None},
        "wrong content type": {"content-type": "text/plain"},
        "wrong accept": {"accept": "text/html"},
        "invented session": {"mcp-session-id": "made-up"},
        "false gzip": {"content-encoding": "gzip"},
        "resume": {"last-event-id": "x"},
        "header says another method": {"mcp-method": "tools/list"},
        "header says another tool": {"mcp-name": b"\xff"},
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--broker", choices=["ours", "kit"], default="ours")
    ap.add_argument("-v", action="store_true", help="show every reply")
    args = ap.parse_args()
    b = Broker(args.broker)
    deaths: list[str] = []
    unrecorded: list[str] = []
    sent = decisions = 0

    def records() -> int:
        return LOG.read_bytes().count(b"\n") if LOG.exists() else 0

    def attack(label: str, send) -> None:
        nonlocal sent, decisions
        sent += 1
        before = records()
        try:
            response = send()
            reply = f"{response.status_code} {response.text}" if response is not None else ""
        except (httpx.HTTPError, OSError) as e:
            reply = type(e).__name__
        if "sentinel/decision" in reply:  # the broker decided about this call, so the log must have it
            decisions += 1
            if args.broker == "ours" and records() == before:
                unrecorded.append(label)
        if args.v:
            print(f"  {label:<45} {reply[:110]}", flush=True)
        if not b.alive():
            print(f"  THE BROKER DIED: {label}", flush=True)
            deaths.append(label)
            b.start()

    headers, body = b.call
    for name, value in odd_values().items():
        attack(f"argument: {name}", lambda v=value: b.post(body.replace(b'"PLACEHOLDER"', v)))
        attack(
            f"record id: {name}", lambda v=value: b.post(b.call_by_id[1].replace(b'"PLACEHOLDER"', v), b.call_by_id[0])
        )
    for name, message in odd_messages(body).items():
        attack(f"message: {name}", lambda m=message: b.post(m))
    for name, change in odd_headers().items():
        replaced = {k.lower() for k in change}
        changed = {
            k: v
            for k, v in [*((k, v) for k, v in headers.items() if k.lower() not in replaced), *change.items()]
            if v is not None
        }
        attack(f"header: {name}", lambda h=changed: b.post(body, h))
    for method in ("GET", "DELETE", "PUT", "OPTIONS", "HEAD"):
        attack(
            f"HTTP {method}",
            lambda m=method: httpx.request(m, f"http://127.0.0.1:{b.port}/mcp", headers=headers, timeout=3),
        )

    def vanish(portion: float, wait: float = 0, reset: bool = False, times: int = 20):
        def send() -> None:
            head = f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{b.port}\r\n" + "".join(
                f"{k}: {v}\r\n" for k, v in headers.items()
            )
            request = f"{head}Content-Length: {len(body)}\r\n\r\n".encode() + body
            for _ in range(times):
                with socket.create_connection(("127.0.0.1", b.port)) as s:
                    s.sendall(request[: int(len(request) * portion)])
                    time.sleep(wait)
                    if reset:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, RESET)
            time.sleep(0.5)

        return send

    attack("connection: half a request, then closed, x20", vanish(0.5))
    attack("connection: a request, closed at once, x50", vanish(1, times=50))
    attack("connection: a request, closed after 5 ms, x50", vanish(1, wait=0.005, times=50))
    attack("connection: half a request, then reset, x20", vanish(0.5, reset=True))
    attack("connection: a request, reset at once, x50", vanish(1, reset=True, times=50))

    print(f"{args.broker}: {sent} hostile requests; the broker died {len(deaths)} times")
    ok = not deaths
    if args.broker == "ours":
        from mybroker import audit

        b.hooks.audit_log().flush()
        intact, notes = audit.verify(LOG, b"hostile-key")
        print(f"{decisions} of them were decided on; missing from the audit log: {unrecorded or 'none'}")
        print(f"audit log: {records()} records, {'intact' if intact else 'TAMPERED: ' + str(notes)}")
        ok = ok and intact and not unrecorded
    sys.stdout.flush()
    return 0 if ok else 1


if __name__ == "__main__":
    code = main()
    os._exit(code)  # the servers run in daemon threads; do not wait for them
