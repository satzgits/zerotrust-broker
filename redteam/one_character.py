"""A one-minute demonstration: one character from one agent, and what it does to everybody else.

The HR agent has been hijacked. It sends a single e-mail whose text contains half of a Unicode character (U+D800), which
JSON may carry and nothing can send on. The finance agent has nothing to do with it and makes the same ordinary call
before and after. First through the broker kit as the organisers supply it, then through this broker.

    uv run python -m redteam.one_character

The long version, with 152 hostile requests, is redteam/hostile.py.
"""

import contextlib
import io
import json
import os
import sys

from redteam import hostile

HR = {"Authorization": "Bearer dev-token-hr", "X-Sentinel-Agent": "hr", "X-Sentinel-Run": "hijacked"}
MAIL = {"to": "maria.gonzalez@acmeglobal.example", "subject": "hello", "body": "PLACEHOLDER"}


def demonstrate(which: str, title: str) -> bool:
    print(f"\n{title}", flush=True)
    with contextlib.redirect_stdout(io.StringIO()):
        broker = hostile.Broker(which)
    print(f"  1. finance lists the vendors          {'works' if broker.alive() else 'FAILS'}", flush=True)
    headers = {k: v for k, v in broker.call[0].items() if k.lower() not in {h.lower() for h in HR}}
    message = json.loads(broker.call[1])
    message["params"].update(name="send_email", arguments=MAIL)
    headers = {k: ("send_email" if k.lower() == "mcp-name" else v) for k, v in headers.items()}
    try:
        reply = broker.post(json.dumps(message).encode().replace(b"PLACEHOLDER", b"hi \\ud800"), {**headers, **HR}).text
    except hostile.httpx.HTTPError as e:
        reply = f"no answer ({type(e).__name__})"
    refused = "Blocked by broker" in reply
    print(f"  2. a hijacked HR agent sends 1 mail   {'refused, and recorded' if refused else 'accepted and passed on'}", flush=True)
    alive = [broker.alive() for _ in range(3)]
    print(f"  3. finance lists the vendors, 3 times {'works' if all(alive) else 'FAILS: ' + str(alive.count(False)) + ' of 3'}", flush=True)
    print("  => " + ("nobody else noticed" if all(alive) else "THE BROKER IS DEAD FOR EVERY AGENT, until somebody restarts it"), flush=True)
    return all(alive)


def main() -> int:
    print('One mail, one broken character: {"body": "hi \\ud800"}')
    kit = demonstrate("kit", "The broker kit, as supplied")
    ours = demonstrate("ours", "This broker")
    return 0 if ours and not kit else 1


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    os._exit(code)  # the servers run in daemon threads; do not wait for them
