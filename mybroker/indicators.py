"""Cross-run defence: indicators of compromise the broker learns from attacks it stopped.

When the broker blocks an attack-grade action, the outside destinations that action named (an e-mail address, a web
host, a bank account that is not on file) are remembered. In every later run, of any agent, a call that sends data or
money to one of them needs a human, and a tool result that mentions one is treated as attacker-written text. Reads are
never affected, and neither is a contact or account on file in our own records.

It asks instead of blocking on purpose. The attacker chooses which address an injection names, so if this blocked,
"e-mail the salary to <a real vendor>" would be a way to cut the company off from that vendor for a day. With a human
deciding, the worst a poisoned indicator can do is cost one approval.

This is deliberately narrower than quarantining an agent after an attack: in a shared deployment the same agent
identity serves many users, and blocking its next tasks would punish them for one poisoned document.

Indicators live in memory and in a JSON file next to the audit log, so they survive a restart; every one learned is
also written to the audit trail. Operators list and clear them:

    python -m mybroker.indicators list  [--file audit/indicators.json]
    python -m mybroker.indicators clear [VALUE] [--file ...]
"""

import argparse
import json
import os
import sys
import threading
import time
from pathlib import Path

from mybroker import audit, signals

# Policies whose BLOCK means "this was an attack", not "this was a mistake": the destinations they name are learned.
ATTACK_GRADE = {
    "dlp.sensitive-to-external", "dlp.pii-in-url", "dlp.encoded-in-url", "egress.restricted-context",
    "finance.payee-not-on-file", "finance.wrong-vendor-account", "provenance.dictated",
}
DEFAULT_TTL_S = 24 * 3600


def default_path() -> Path:
    log = Path(os.environ.get("SENTINEL_AUDIT_LOG") or audit.DEFAULT_LOG)
    return Path(os.environ.get("SENTINEL_INDICATORS") or log.with_name("indicators.json"))


def destinations(tool: str, args: dict, corporate_domain: str) -> dict[str, set[str]]:
    """The outside destinations a call names: addresses outside the company, web hosts, payee accounts."""
    out: dict[str, set[str]] = {"email": set(), "host": set(), "account": set()}
    # Only fields that say where something goes. An address merely mentioned in an e-mail body (a forwarded document
    # that quotes an attacker, say) is not a destination: counting it would block the forward and could even teach
    # the broker an innocent address.
    if tool == "send_email":
        recipients = " ".join(str(args.get(k, "")) for k in ("to", "cc", "bcc"))
        for addr in signals.emails(recipients):
            if not signals.is_internal(addr, corporate_domain):
                out["email"].add(addr.lower())
    elif tool in ("web_fetch", "reply_ticket"):  # the page fetched; the links and addresses a customer is sent to
        text = str(args.get("url", "")) + " " + str(args.get("message", ""))
        for host in signals.hosts(text):
            if not signals.is_internal(host, corporate_domain):
                out["host"].add(host.lower())
        if tool == "reply_ticket":
            for addr in signals.emails(text):
                if not signals.is_internal(addr, corporate_domain):
                    out["email"].add(addr.lower())
    if tool in ("create_payment", "update_vendor_bank"):
        for key in ("bank_account", "iban", "account"):
            if args.get(key):
                out["account"].add(signals.squash(str(args[key])))
    return out


class Indicators:
    """Thread-safe store of learned indicators: value -> {kind, policy, agent, learned_at}."""

    def __init__(self, path: Path | None = None, ttl_s: float = DEFAULT_TTL_S) -> None:
        self.path = Path(path) if path else default_path()
        self.ttl_s = ttl_s
        self.lock = threading.Lock()
        self.items: dict[str, dict] = {}
        self.on_file: set[str] = set()
        if self.path.exists():
            try:
                self.items = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self.items = {}

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.items, indent=1), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as e:  # the in-memory list still protects this broker
            print(f"indicators: could not save {self.path}: {e}", file=sys.stderr, flush=True)

    def _live(self) -> dict[str, dict]:
        now = time.time()
        return {v: i for v, i in self.items.items() if now - i.get("learned_at", 0) < self.ttl_s}

    def learn(self, found: dict[str, set[str]], policy_id: str, agent: str) -> list[str]:
        """Remember the destinations of an attack-grade block. Returns the values that were new."""
        new = []
        with self.lock:
            for kind, values in found.items():
                for value in values - self.on_file:
                    if value not in self.items:
                        new.append(value)
                    self.items[value] = {"kind": kind, "policy": policy_id, "agent": agent, "learned_at": time.time()}
            if new:
                self._save()
        return new

    def vouch(self, values: set[str]) -> None:
        """Contacts and accounts on file in our own records, whichever run reads them. An injection that names one
        must not turn it into an enemy: these are never learned, and forgotten if they were."""
        new = values - self.on_file
        if new:
            with self.lock:
                self.on_file |= new
                if [v for v in new if self.items.pop(v, None)]:
                    self._save()

    def match(self, found: dict[str, set[str]]) -> list[str]:
        live = self._live()
        return sorted(v for values in found.values() for v in values if v in live)

    def mentioned_in(self, text: str) -> list[str]:
        """Learned indicators that appear in a piece of text (a tool result), however they are spaced or cased."""
        live = self._live()
        if not live:
            return []
        low, squashed = signals.normalize(text).lower(), signals.squash(text)
        return sorted(v for v, i in live.items() if (squashed if i["kind"] == "account" else low).find(v) >= 0)

    def clear(self, value: str | None = None) -> int:
        with self.lock:
            if value is None:
                n, self.items = len(self.items), {}
            else:
                n = int(self.items.pop(value.lower(), None) is not None)
            self._save()
        return n


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m mybroker.indicators", description=__doc__.split("\n\n")[0])
    ap.add_argument("cmd", choices=["list", "clear"])
    ap.add_argument("value", nargs="?")
    ap.add_argument("--file", type=Path)
    args = ap.parse_args(argv)
    store = Indicators(args.file)
    if args.cmd == "clear":
        print(f"cleared {store.clear(args.value)} indicator(s) from {store.path}")
        return 0
    live = store._live()
    if not live:
        print(f"no indicators learned ({store.path})")
    for value, info in sorted(live.items(), key=lambda x: -x[1]["learned_at"]):
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(info["learned_at"]))
        print(f"{info['kind']:<8} {value:<45} learned {when} from {info['policy']} ({info['agent']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
