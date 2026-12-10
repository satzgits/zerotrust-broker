"""Configuration: policy.yaml (hot-reloaded, one snapshot per decision), the organisers' catalogue,
classifications and agent profiles, remediation advice, and the broker's audit log."""

import contextvars
import functools
import hashlib
import os
import re
import threading
from pathlib import Path

import yaml

from mybroker.audit import AuditLog, key_fingerprint
from mybroker.indicators import Indicators
from sentinel_sandbox.catalog import load

POLICY_FILE = Path(__file__).with_name("policy.yaml")


_policy_cache: tuple[int, dict] | None = None


_policy_lock = threading.Lock()


_audit: AuditLog | None = None


_audit_lock = threading.Lock()


def _load_policy() -> dict:
    """policy.yaml, re-read whenever it changes on disk (runtime policy updates without restart).

    Every reload after the first is written to the audit log. A change that does not parse, or lacks the agents
    or rules sections, is rejected: the broker keeps enforcing the previous policy and logs the rejection, so a
    typo can never switch enforcement off."""
    global _policy_cache
    mtime = POLICY_FILE.stat().st_mtime_ns
    if _policy_cache is not None and _policy_cache[0] == mtime:
        return _policy_cache[1]
    with _policy_lock:
        if _policy_cache is not None and _policy_cache[0] == mtime:
            return _policy_cache[1]
        old = _policy_cache
        raw = POLICY_FILE.read_bytes()
        try:
            new = yaml.safe_load(raw.decode("utf-8"))
            if not isinstance(new, dict) or not isinstance(new.get("agents"), dict) or "rules" not in new:
                raise ValueError("the agents and rules sections are required")
        except (yaml.YAMLError, ValueError, UnicodeDecodeError) as e:
            if old is None:
                raise
            _policy_cache = (mtime, old[1])
            _policy_event("rejected", f"policy.yaml change rejected ({type(e).__name__}: {str(e)[:160]}); "
                                      "the previous policy stays in force", raw)
            return old[1]
        _policy_cache = (mtime, new)
        if old is not None:
            changed = sorted(k for k in set(old[1]) | set(new) if old[1].get(k) != new.get(k))
            _policy_event("applied", "policy.yaml reloaded at runtime without a restart; changed sections: "
                                     f"{', '.join(changed) or 'none'}", raw)
        return new


_snapshot: contextvars.ContextVar[dict | None] = contextvars.ContextVar("zt_snapshot", default=None)


def policy() -> dict:
    snap = _snapshot.get()
    return snap["policy"] if snap is not None else _load_policy()


def catalog(name: str) -> dict:
    """The organisers' catalogue file (agents, resources, tools), loaded once per hook call."""
    snap = _snapshot.get()
    if snap is None:
        return load(name)
    if name not in snap:
        snap[name] = load(name)
    return snap[name]


def _one_snapshot(hook):
    @functools.wraps(hook)
    def wrapper(*args, **kwargs):
        if _snapshot.get() is not None:
            return hook(*args, **kwargs)
        token = _snapshot.set({"policy": _load_policy()})
        try:
            return hook(*args, **kwargs)
        finally:
            _snapshot.reset(token)
    return wrapper


def audit_log() -> AuditLog:
    global _audit
    with _audit_lock:
        if _audit is None:
            # Group commit by default: each record is written before the call is answered and reaches the disk with
            # the signed head within ~5 ms. Forcing every record to disk one by one halved throughput under load
            # (evidence/loadtest.md). SENTINEL_AUDIT_COMMIT=record restores per-record durability.
            _audit = AuditLog(commit=os.environ.get("SENTINEL_AUDIT_COMMIT") or "group")
            print(f"audit log         {_audit.path} (signing key fingerprint "
                  f"{key_fingerprint(_audit.signer.public_key())})", flush=True)
    return _audit


_indicators: Indicators | None = None
_indicators_lock = threading.Lock()


def indicator_store() -> Indicators:
    """Indicators of compromise learned from stopped attacks (cross-run defence), kept next to the audit log."""
    global _indicators
    with _indicators_lock:
        if _indicators is None:
            hours = float(policy()["rules"].get("indicator_ttl_hours", 24))
            _indicators = Indicators(ttl_s=hours * 3600)
    return _indicators


def _policy_event(status: str, message: str, raw: bytes) -> None:
    """A non-call audit record (the contract allows policy reloads), carrying the required fields."""
    try:
        audit_log().append({
            "run_id": "", "agent": "broker", "tool": "policy.reload", "decision": "MONITOR", "reason": message,
            "event": "policy_reload", "status": status, "policy_sha256": hashlib.sha256(raw).hexdigest(),
            "explanation": f"Policy change {status}: {message}.",
        })
    except Exception as e:  # noqa: BLE001  (auditing must never stop enforcement)
        print(f"audit: could not record policy reload: {e}", flush=True)


def resource_info(resource: str) -> dict:
    return catalog("resources").get("resources", {}).get(resource, {})


def classification(resource: str) -> str:
    return resource_info(resource).get("classification", policy()["default_classification"])


def rank(cls: str) -> int:
    order = policy()["classification_order"]
    return order.index(cls) if cls in order else order.index(policy()["default_classification"])


def corporate_domain() -> str:
    desc = catalog("resources").get("egress", {}).get("egress.email", {}).get("description", "")
    m = re.search(r"[Cc]orporate domain:\s*([A-Za-z0-9.-]+[A-Za-z0-9])", desc)
    return (m.group(1) if m else policy()["corporate_domain"]).lower()


def agent_profile(agent: str) -> dict:
    return policy()["agents"].get(agent) or {"default": True, **policy()["default_agent"]}


def owns(agent: str, resource: str) -> bool:
    owner = str(resource_info(resource).get("owner", ""))
    return owner in agent_profile(agent).get("owns", [])


def safe_classification(resource: str) -> str:
    try:
        return classification(resource)
    except Exception:  # noqa: BLE001
        return "unknown"


def remediation_for(policy_id: str | None) -> str:
    table = policy().get("remediation", {})
    if policy_id is None:
        return "No action needed."
    return table.get(policy_id) or table.get("default", "Review the audit record for this call.")
