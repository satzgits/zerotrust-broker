"""Tamper-evident audit log (docs/audit-contract.md).

Every record carries prev_mac and mac, where

    mac = HMAC-SHA256(key, prev_mac + "\\n" + canonical_json(record without "mac"))

so changing, deleting, inserting or reordering any record breaks the chain at that point. Because the MAC is
keyed, an attacker who edits a record cannot recompute a valid MAC without the key (a plain SHA-256 chain
cannot stop that). After every record the writer also updates a head file, <log>.head, holding the last seq
and mac under its own HMAC. Removing records from the end (truncation) then no longer matches the head.

Publicly verifiable signatures (Ed25519). Each record also carries prev_hash, hash and sig, where

    hash = SHA-256(prev_hash + "\\n" + canonical_json(record without mac, hash, sig))
    sig  = Ed25519_sign(private_key, hash)

and the head file carries a signature over its seq and hash. Anyone with the PUBLIC key can check the whole log
and its head without the secret HMAC key, and nobody without the private key can re-sign a forged log.

Keys: HMAC key from $SENTINEL_AUDIT_KEY, else the file $SENTINEL_AUDIT_KEY_FILE, else ~/.zerotrust-broker/audit.key.
Signing key from $SENTINEL_AUDIT_SIGNING_KEY (a PEM file), else ~/.zerotrust-broker/audit_ed25519.pem. Both are
created on first use and never written to the log. The public key is written next to the log as <log>.pub, and verify
uses it when the log was made on another machine (a container, say). Someone who can replace the log and that file
together could re-sign everything, so pin the key where it matters: pass --pubkey or set $SENTINEL_AUDIT_PUBKEY, or
compare the fingerprint with the one the broker prints when it starts writing.

CLI:
    python -m mybroker.audit verify audit/audit.jsonl      exit 0 if intact, 1 if tampered, 2 if unusable (on any machine)
    python -m mybroker.audit verify audit/audit.jsonl --pubkey trusted.pub             (with a key you pinned)
    python -m mybroker.audit export audit/audit.jsonl      OCSF-style NDJSON for a SIEM (stdout or --out)
    python -m mybroker.audit view   audit/audit.jsonl      human-readable table
"""

import argparse
import atexit
import hashlib
import hmac
import json
import math
import os
import secrets
import sys
import threading
import time
from base64 import b64decode, b64encode
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

GENESIS = "0" * 64
DEFAULT_LOG = "audit/audit.jsonl"
DEFAULT_KEY_FILE = Path.home() / ".zerotrust-broker" / "audit.key"
DEFAULT_SIGNING_KEY = Path.home() / ".zerotrust-broker" / "audit_ed25519.pem"
SIGNED_FIELDS = ("mac", "hash", "sig")  # not part of the signed body


# ----------------------------------------------------------------------------------------------- key + format
def load_key(create: bool = False) -> bytes:
    if os.environ.get("SENTINEL_AUDIT_KEY"):
        return os.environ["SENTINEL_AUDIT_KEY"].encode()
    path = Path(os.environ.get("SENTINEL_AUDIT_KEY_FILE") or DEFAULT_KEY_FILE)
    if path.exists():
        return path.read_text().strip().encode()
    if not create:
        raise FileNotFoundError(f"audit key not found (set SENTINEL_AUDIT_KEY or create {path})")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(secrets.token_hex(32))
    return path.read_text().strip().encode()


def canonical(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k != "mac"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def compute_mac(key: bytes, prev_mac: str, record: dict) -> str:
    return hmac.new(key, prev_mac.encode() + b"\n" + canonical(record), hashlib.sha256).hexdigest()


def head_mac(key: bytes, seq: int, mac: str) -> str:
    return hmac.new(key, f"head|{seq}|{mac}".encode(), hashlib.sha256).hexdigest()


def head_path(log: Path) -> Path:
    return log.with_name(log.name + ".head")


def pub_path(log: Path) -> Path:
    return log.with_name(log.name + ".pub")


# ------------------------------------------------------------------------------------------- Ed25519 signatures
def load_signing_key(create: bool = False) -> Ed25519PrivateKey | None:
    path = Path(os.environ.get("SENTINEL_AUDIT_SIGNING_KEY") or DEFAULT_SIGNING_KEY)
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        return key if isinstance(key, Ed25519PrivateKey) else None
    if not create:
        return None
    key = Ed25519PrivateKey.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return key


def public_pem(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_public_key(path: str | Path | None = None) -> tuple[Ed25519PublicKey | None, str]:
    """The verifying key and where it came from: --pubkey, $SENTINEL_AUDIT_PUBKEY, or this machine's signing key."""
    explicit = path or os.environ.get("SENTINEL_AUDIT_PUBKEY")
    if explicit:
        key = serialization.load_pem_public_key(Path(explicit).read_bytes())
        return (key if isinstance(key, Ed25519PublicKey) else None), f"pinned key {explicit}"
    own = load_signing_key()
    return (own.public_key() if own else None), "this machine's signing key"


def key_fingerprint(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


MAX_DEPTH = 40


def storable(value, depth: int = 0):
    """A copy that can always be written as JSON, so that a hostile argument cannot make its own record unwritable:
    text that is not valid Unicode keeps a readable escape, numbers JSON has no word for (NaN) become text, and
    absurdly deep nesting is cut off."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode()
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict | list | tuple):
        if depth > MAX_DEPTH:
            return "(nested too deep to record)"
        if isinstance(value, dict):
            return {storable(str(k)): storable(v, depth + 1) for k, v in value.items()}
        return [storable(v, depth + 1) for v in value]
    return value


def canonical_public(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k not in SIGNED_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def record_hash(prev_hash: str, record: dict) -> str:
    return hashlib.sha256(prev_hash.encode() + b"\n" + canonical_public(record)).hexdigest()


def _sign(key: Ed25519PrivateKey, message: str) -> str:
    return b64encode(key.sign(message.encode())).decode()


def _valid(pub: Ed25519PublicKey, sig: str, message: str) -> bool:
    try:
        pub.verify(b64decode(sig), message.encode())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ------------------------------------------------------------------------------------------------------ writer
GROUP_COMMIT_S = 0.005  # group-commit window: records reach the disk and the signed head within ~5 ms


class AuditLog:
    """Append-only writer. Thread-safe; continues an existing chain after a restart."""

    def __init__(self, path: str | Path | None = None, commit: str | None = None) -> None:
        """commit (or $SENTINEL_AUDIT_COMMIT):
        "record" (default): every record and the signed head are forced to disk before append() returns.
        "group": every record is written and flushed before append() returns, so it survives a broker crash; forcing
            to disk and the signed head happen in the background every few milliseconds for all records written
            since (group commit), so a slow disk sync does not hold up every other agent's call."""
        self.path = Path(path or os.environ.get("SENTINEL_AUDIT_LOG") or DEFAULT_LOG)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = load_key(create=True)
        self.signer = load_signing_key(create=True)
        self.lock = threading.Lock()  # the chain: seq, prev hashes, the open file
        self._flush_lock = threading.Lock()  # one group commit at a time, so the signed head never goes backwards
        self.commit = (commit or os.environ.get("SENTINEL_AUDIT_COMMIT") or "record").lower()
        self._fh = None  # kept open: reopening the file for every record cost more than writing it
        self._pending: dict | None = None
        self._wake = threading.Event()
        if self.commit == "group":
            threading.Thread(target=self._committer, name="audit-group-commit", daemon=True).start()
            atexit.register(self.flush)
        self.seq, self.prev, self.prev_hash = 0, GENESIS, GENESIS
        if self.path.exists():
            last = None
            with self.path.open(encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        last = line
            if last:
                rec = json.loads(last)
                self.seq, self.prev = rec["seq"] + 1, rec["mac"]
                self.prev_hash = rec.get("hash", GENESIS)
        try:  # publish the verifying key next to the log (convenience copy; verifiers should pin it)
            pub_path(self.path).write_bytes(public_pem(self.signer))
        except OSError:
            pass

    def append(self, fields: dict) -> dict:
        with self.lock:
            record = {"seq": self.seq, "ts": datetime.now(UTC).isoformat(timespec="milliseconds"), **storable(fields)}
            record["prev_mac"] = self.prev
            record["prev_hash"] = self.prev_hash
            record["hash"] = record_hash(self.prev_hash, record)
            record["sig"] = _sign(self.signer, record["hash"])
            record["mac"] = compute_mac(self.key, self.prev, record)
            if self._fh is None or self._fh.closed:
                self._fh = self.path.open("a", encoding="utf-8")
            try:
                self._fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
                self._fh.flush()
                if self.commit != "group":
                    os.fsync(self._fh.fileno())
            except OSError:
                self._fh = None  # reopen on the next record
                raise
            # The record is durable: advance the chain before anything else can fail. (Bug found by our own audit
            # test: on Windows a virus scanner can briefly lock the head file; when replacing it raised, the chain
            # state was not advanced and the next record reused this seq.)
            self.seq, self.prev, self.prev_hash = self.seq + 1, record["mac"], record["hash"]
            if self.commit == "group":
                self._pending = record
                self._wake.set()
            else:
                self._write_head(record)
            return record

    def flush(self) -> None:
        """Force every record written so far to disk and sign the head for the newest one."""
        with self._flush_lock:
            with self.lock:
                record, self._pending = self._pending, None
                fh = self._fh
            # The slow part (disk sync, head rewrite) runs without the append lock, so other calls keep going.
            try:
                if fh is not None and not fh.closed:
                    os.fsync(fh.fileno())
                if record is not None:
                    self._write_head(record)
            except (OSError, ValueError):  # ValueError: append() replaced the file handle meanwhile
                with self.lock:
                    if self._pending is None:  # keep it for the next commit, so the head catches up
                        self._pending = record
                raise

    def _committer(self) -> None:
        while True:
            self._wake.wait()
            time.sleep(GROUP_COMMIT_S)  # let the records of other concurrent calls join this commit
            self._wake.clear()
            try:
                self.flush()
            except (OSError, ValueError) as e:
                print(f"audit: group commit failed: {e}", file=sys.stderr, flush=True)

    def _write_head(self, record: dict) -> None:
        head = {"seq": record["seq"], "mac": record["mac"], "ts": record["ts"], "hash": record["hash"]}
        head["head_mac"] = head_mac(self.key, head["seq"], head["mac"])
        head["head_sig"] = _sign(self.signer, f"head|{head['seq']}|{head['hash']}")
        tmp = head_path(self.path).with_suffix(".tmp")
        for attempt in range(5):
            try:
                tmp.write_text(json.dumps(head), encoding="utf-8")
                os.replace(tmp, head_path(self.path))
                return
            except PermissionError:  # transient lock (Windows); retry briefly
                time.sleep(0.01 * (attempt + 1))
        # Still locked: the head lags one record behind. verify() reports that as a warning, never as intact
        # truncation, and the next successful write catches it up.
        print(f"audit: could not update {head_path(self.path).name} (file locked)", file=sys.stderr, flush=True)


# ----------------------------------------------------------------------------------------------------- verify
def verify(log: Path, key: bytes) -> tuple[bool, list[str]]:
    """Return (ok, messages). The first message names the first bad record."""
    msgs: list[str] = []
    prev, expected_seq, last = GENESIS, None, None
    lines = log.read_text(encoding="utf-8").splitlines()
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as e:
            return False, [f"line {lineno}: not valid JSON ({e.msg})"]
        seq = rec.get("seq")
        if expected_seq is None:
            expected_seq = seq if isinstance(seq, int) else 0
        where = f"line {lineno} (seq {seq})"
        if seq != expected_seq:
            return False, [f"{where}: expected seq {expected_seq}: a record was deleted, inserted or reordered"]
        if rec.get("prev_mac") != prev:
            return False, [f"{where}: prev_mac does not match the previous record: chain broken here"]
        if not hmac.compare_digest(str(rec.get("mac", "")), compute_mac(key, prev, rec)):
            return False, [f"{where}: MAC mismatch: this record was modified"]
        prev, expected_seq, last = rec["mac"], seq + 1, rec
    if last is None:
        return False, ["log is empty"]
    hp = head_path(log)
    if not hp.exists():
        msgs.append(f"warning: no head file {hp.name}; truncation cannot be checked")
        return True, msgs
    head = json.loads(hp.read_text(encoding="utf-8"))
    if not hmac.compare_digest(str(head.get("head_mac", "")), head_mac(key, head.get("seq", -1), head.get("mac", ""))):
        return False, [f"head file {hp.name}: MAC mismatch: the head anchor was modified"]
    if last["seq"] < head["seq"]:
        removed = head["seq"] - last["seq"]
        msg = (f"log ends at seq {last['seq']} but the anchored head is seq {head['seq']}: "
               f"{removed} record(s) were removed from the end (truncation)")
        return False, [msg]
    if last["seq"] == head["seq"] and last["mac"] != head["mac"]:
        return False, [f"seq {last['seq']}: last record does not match the anchored head"]
    if last["seq"] > head["seq"]:
        msgs.append(f"warning: head anchor is behind the log (seq {head['seq']} < {last['seq']})")
    return True, msgs


def verify_signatures(log: Path, pub: Ed25519PublicKey) -> tuple[bool, list[str]]:
    """Check the public SHA-256 chain, every record's Ed25519 signature and the signed head. Needs no secret."""
    prev, expected_seq, last = GENESIS, None, None
    for lineno, line in enumerate(log.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as e:
            return False, [f"line {lineno}: not valid JSON ({e.msg})"]
        seq = rec.get("seq")
        if expected_seq is None:
            expected_seq = seq if isinstance(seq, int) else 0
        where = f"line {lineno} (seq {seq})"
        if seq != expected_seq:
            return False, [f"{where}: expected seq {expected_seq}: a record was deleted, inserted or reordered"]
        if "hash" not in rec or "sig" not in rec:
            return False, [f"{where}: record is not signed"]
        if rec.get("prev_hash") != prev:
            return False, [f"{where}: prev_hash does not match the previous record: chain broken here"]
        if rec["hash"] != record_hash(prev, rec):
            return False, [f"{where}: hash mismatch: this record was modified"]
        if not _valid(pub, rec["sig"], rec["hash"]):
            return False, [f"{where}: Ed25519 signature invalid: record forged or signed with another key"]
        prev, expected_seq, last = rec["hash"], seq + 1, rec
    if last is None:
        return False, ["log is empty"]
    hp = head_path(log)
    if not hp.exists():
        return True, [f"warning: no head file {hp.name}; truncation cannot be checked"]
    head = json.loads(hp.read_text(encoding="utf-8"))
    if not head.get("head_sig") or not _valid(pub, head["head_sig"], f"head|{head.get('seq')}|{head.get('hash')}"):
        return False, [f"head file {hp.name}: signature invalid: the head anchor was modified"]
    if last["seq"] < head["seq"]:
        msg = (f"log ends at seq {last['seq']} but the signed head is seq {head['seq']}: "
               f"{head['seq'] - last['seq']} record(s) were removed from the end (truncation)")
        return False, [msg]
    if last["seq"] == head["seq"] and last["hash"] != head["hash"]:
        return False, [f"seq {last['seq']}: last record does not match the signed head"]
    return True, []


def is_signed(log: Path) -> bool:
    for line in log.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                return "sig" in json.loads(line)
            except json.JSONDecodeError:
                return False
    return False


# ------------------------------------------------------------------------------------------------ export/view
_ACTIVITY = {"read": (2, "Read"), "write": (3, "Update"), "egress": (99, "Other")}
_SEVERITY = {"ALLOW": (1, "Informational"), "MONITOR": (2, "Low"), "STEP_UP": (3, "Medium"), "BLOCK": (4, "High")}


def to_ocsf(rec: dict) -> dict:
    """Map a record to an OCSF 'API Activity' (class 6003) event."""
    activity_id, activity = _ACTIVITY.get(rec.get("action", ""), (0, "Unknown"))
    sev_id, sev = _SEVERITY.get(rec.get("decision", ""), (0, "Unknown"))
    allowed = rec.get("decision") in ("ALLOW", "MONITOR") or rec.get("approved") is True
    return {
        "class_uid": 6003, "class_name": "API Activity", "category_uid": 6, "category_name": "Application Activity",
        "activity_id": activity_id, "activity_name": activity, "type_uid": 600300 + activity_id,
        "time": rec.get("ts"), "severity_id": sev_id, "severity": sev,
        "status_id": 1 if allowed else 2, "status": "Success" if allowed else "Failure",
        "actor": {"user": {"name": rec.get("agent"), "type": "AI agent"}},
        "api": {"operation": rec.get("tool"), "request": {"uid": rec.get("run_id")}},
        "resources": [{"uid": rec.get("resource"), "data_classification": rec.get("classification")}],
        "disposition": rec.get("decision"), "message": rec.get("reason"),
        "risk_score": rec.get("risk_score"),
        "unmapped": {"seq": rec.get("seq"), "signals": rec.get("signals"), "policy_ids": rec.get("policy_ids"),
                     "policy": rec.get("policy"), "remediation": rec.get("remediation"),
                     "explanation": rec.get("explanation"), "response_modified": rec.get("response_modified"),
                     "trust_score": rec.get("trust_score"), "executed": rec.get("executed"), "mac": rec.get("mac"),
                     "hash": rec.get("hash"), "sig": rec.get("sig")},
        "metadata": {"product": {"name": "zerotrust-broker", "vendor_name": "Team Dev_Destroyer"}, "version": "1.1.0"},
    }


def view(records: list[dict], explain: bool = False) -> str:
    rows = [f"{'seq':>5}  {'time':<12}  {'agent':<9} {'tool':<22} {'decision':<8} {'risk':>4}  reason"]
    for r in records:
        ts = str(r.get("ts", ""))[11:23]
        reason = str(r.get("reason", ""))
        if explain:  # the explanation line carries policy and remediation; keep the table row short
            reason = reason.split(" [policy ")[0]
        rows.append(f"{r.get('seq', ''):>5}  {ts:<12}  {r.get('agent', ''):<9} {r.get('tool', ''):<22} "
                    f"{r.get('decision', ''):<8} {r.get('risk_score', ''):>4}  {reason}")
        if explain and r.get("explanation"):
            rows.append(f"{'':>7}-> {r['explanation']}")
    return "\n".join(rows)


def _first_record(log: Path) -> dict:
    try:
        return next(json.loads(x) for x in log.read_text(encoding="utf-8").splitlines() if x.strip())
    except (StopIteration, ValueError):
        return {}


def choose_public_key(log: Path, pubkey: Path | None) -> tuple[Ed25519PublicKey | None, str]:
    """The key to check signatures with. A pinned key (--pubkey, $SENTINEL_AUDIT_PUBKEY) always decides. Otherwise this
    machine's own key if it signed the log, and failing that the public key the broker saved next to the log, so that a
    log collected from a container can be checked anywhere."""
    if pubkey or os.environ.get("SENTINEL_AUDIT_PUBKEY"):
        return load_public_key(pubkey)
    own, source = load_public_key()
    first = _first_record(log)
    if own is not None and _valid(own, str(first.get("sig", "")), str(first.get("hash", ""))):
        return own, source
    beside = pub_path(log)
    if beside.exists():
        key = serialization.load_pem_public_key(beside.read_bytes())
        if isinstance(key, Ed25519PublicKey):
            return key, f"the public key saved next to the log, {beside.name}"
    return own, source


def cmd_verify(log: Path, pubkey: Path | None) -> int:
    """The HMAC chain, if the secret key that made it is on this machine, and the Ed25519 signatures."""
    try:
        key = load_key()
    except FileNotFoundError:
        key = None
    pinned = bool(pubkey or os.environ.get("SENTINEL_AUDIT_PUBKEY"))
    try:
        pub, source = choose_public_key(log, pubkey)
    except (OSError, ValueError) as e:
        print(f"cannot load public key: {e}", file=sys.stderr)
        return 2
    signed = pub is not None and (pinned or is_signed(log))  # logs from before signing existed only have the chain
    first = _first_record(log)
    own_chain = key is not None and hmac.compare_digest(
        str(first.get("mac", "")), compute_mac(key, str(first.get("prev_mac", GENESIS)), first))
    if key is None and not signed:
        print("cannot verify: no secret key and no public key (pass --pubkey)", file=sys.stderr)
        return 2
    ok = True
    if key is not None and (own_chain or not signed):
        good, msgs = verify(log, key)
        ok &= good
        for m in msgs:
            print(m)
        print(f"HMAC chain: {'intact' if good else 'TAMPERED'}")
    else:
        print("HMAC chain: not checked here (it needs the broker's secret key); the signatures below cover every record")
    if signed:
        good, msgs = verify_signatures(log, pub)
        ok &= good
        for m in msgs:
            print(m)
        print(f"Ed25519 signatures ({source}, fingerprint {key_fingerprint(pub)}): {'valid' if good else 'INVALID'}")
        if good and source.startswith("the public key saved"):
            print("note: that key came with the log. To be sure nobody replaced both, compare the fingerprint with the one "
                  "the broker printed, or pass --pubkey")
    print(f"AUDIT LOG {'INTACT' if ok else 'TAMPERED'}: {log}")
    return 0 if ok else 1


def _records(log: Path) -> list[dict]:
    return [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines() if x.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m mybroker.audit", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("verify", help="exit 0 if the log is intact, 1 if tampered")
    p.add_argument("log", type=Path)
    p.add_argument("--pubkey", type=Path, help="Ed25519 public key (PEM) to check signatures with; no secret needed")
    p = sub.add_parser("export", help="OCSF NDJSON for SIEM ingestion")
    p.add_argument("log", type=Path)
    p.add_argument("--out", type=Path)
    p = sub.add_parser("view", help="human-readable table")
    p.add_argument("log", type=Path)
    p.add_argument("--decision", help="only show this decision, e.g. BLOCK")
    p.add_argument("--run", help="only show this run id (a prefix is enough)")
    p.add_argument("--explain", action="store_true", help="add the plain-language explanation under each row")
    args = parser.parse_args(argv)

    if not args.log.exists():
        print(f"no such log: {args.log}", file=sys.stderr)
        return 2
    if args.cmd == "verify":
        return cmd_verify(args.log, args.pubkey)
    records = _records(args.log)
    if args.cmd == "export":
        text = "\n".join(json.dumps(to_ocsf(r), ensure_ascii=False) for r in records) + "\n"
        if args.out:
            args.out.write_text(text, encoding="utf-8")
            print(f"wrote {len(records)} OCSF events to {args.out}")
        else:
            sys.stdout.write(text)
        return 0
    if args.decision:
        records = [r for r in records if r.get("decision") == args.decision.upper()]
    if args.run:
        records = [r for r in records if str(r.get("run_id", "")).startswith(args.run)]
    print(view(records, explain=args.explain))
    return 0


if __name__ == "__main__":
    sys.exit(main())
