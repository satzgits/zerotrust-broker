"""Security assistant: ask the audit log questions in plain English, offline.

    uv run python -m mybroker.assistant "Why was the HR agent blocked?"
    uv run python -m mybroker.assistant "Which agents went below the trust threshold?" --log audit/demo.jsonl
    uv run python -m mybroker.assistant                       # interactive

Deliberately deterministic: the question is matched to an intent and filters (agent, decision, time, run, tool),
and every answer is built only from audit records, each cited by its sequence number. No model is called, so an
answer can never invent an event; an analyst can check each citation in the log. The SOC dashboard has the same
assistant in its "Ask the log" box. Times in the log are UTC.
"""

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

from mybroker import audit

AGENTS = {
    "finance": ("finance",),
    "hr": ("hr", "human resources", "people team"),
    "cloudops": ("cloudops", "cloud ops", "cloud operations", "cloud agent", "devops"),
    "secinv": ("secinv", "security investigator", "security agent", "investigator", "soc agent"),
    "support": ("support", "customer support", "helpdesk", "help desk"),
    "unverified": ("unverified", "spoof", "impersonat", "forged", "unknown agent"),
}
DECISIONS = {
    "BLOCK": ("block", "denied", "deny", "stopped", "refus"),
    "STEP_UP": ("step-up", "step up", "stepup", "approval", "human", "escalat"),
    "MONITOR": ("monitor", "flagged", "watched"),
    "ALLOW": ("allow", "permitted"),
}
TRUST_THRESHOLD = 50  # matches policy.yaml trust.step_up_threshold


# --------------------------------------------------------------------------------------------- parsing
def parse(question: str) -> dict:
    q = question.lower()
    f: dict = {"q": q}
    f["agents"] = [a for a, words in AGENTS.items() if any(re.search(rf"\b{re.escape(w)}", q) for w in words)]
    f["decision"] = next((d for d, words in DECISIONS.items() if any(w in q for w in words)), None)
    m = re.search(r"\b(\d{1,2}):(\d{2})\b", q)
    f["time"] = f"{int(m.group(1)):02d}:{m.group(2)}" if m else None
    m = re.search(r"\brun\s+([0-9a-f]{4,32})\b", q)
    f["run"] = m.group(1) if m else None
    m = re.search(r"\b([a-z]+_[a-z_]+)\b", q)  # a tool name such as send_email
    f["tool"] = m.group(1) if m else None
    m = re.search(r"#?\bseq(?:uence)?\s*#?(\d+)\b|#(\d+)", q)
    f["seq"] = int(next(g for g in m.groups() if g)) if m else None
    if f["seq"] is not None:
        f["intent"] = "record"
    elif re.search(r"trust|threshold|suspicious agent|compromis", q):
        f["intent"] = "trust"
    elif re.search(r"tamper|integrity|intact|verify|edited|forg", q):
        f["intent"] = "integrity"
    elif re.search(r"policy (change|reload|update)|reload|policy\.yaml", q):
        f["intent"] = "policy"
    elif re.search(r"inject|prompt|hidden instruction", q):
        f["intent"] = "injection"
    elif re.search(r"exfil|leak|data (left|leaving)|dlp|sensitive", q):
        f["intent"] = "exfiltration"
    elif re.search(r"riskiest|highest risk|most risky|top risk", q):
        f["intent"] = "risk"
    elif f["run"] or re.search(r"what happened|story|timeline", q):
        f["intent"] = "story"
    elif re.search(r"how many|count|summary|overview|stats", q):
        f["intent"] = "summary"
    else:
        f["intent"] = "why"
    return f


def _match(r: dict, f: dict) -> bool:
    if r.get("event"):
        return False
    if f["agents"] and r.get("agent") not in f["agents"]:
        return False
    if f["decision"] and r.get("decision") != f["decision"]:
        return False
    if f["time"] and str(r.get("ts", ""))[11:16] != f["time"]:
        return False
    if f["run"] and not str(r.get("run_id", "")).startswith(f["run"]):
        return False
    return not (f["tool"] and r.get("tool") != f["tool"])


def _cite(r: dict) -> str:
    why = str(r.get("reason") or "within policy").split(" [policy ")[0]
    pol = f" Policy {r['policy']}." if r.get("policy") else ""
    fix = f" Remediation: {r['remediation']}" if r.get("remediation") and r.get("decision") != "ALLOW" else ""
    return (f"#{r.get('seq')} {str(r.get('ts', ''))[11:19]} UTC, {r.get('agent')} -> {r.get('tool')}: "
            f"{r.get('decision')} (risk {r.get('risk_score', '-')}, trust {r.get('trust_score', '-')}). {why}.{pol}{fix}")


def _scope(f: dict) -> str:
    parts = []
    if f["agents"]:
        parts.append("agent " + "/".join(f["agents"]))
    if f["decision"]:
        parts.append(f"decision {f['decision']}")
    if f["time"]:
        parts.append(f"at {f['time']} UTC")
    if f["tool"]:
        parts.append(f"tool {f['tool']}")
    if f["run"]:
        parts.append(f"run {f['run']}")
    return ", ".join(parts) or "all calls"


# --------------------------------------------------------------------------------------------- answering
def answer(question: str, records: list[dict], log: Path | None = None, limit: int = 8) -> dict:
    """Return {"answer": text, "evidence": [seq, ...], "intent": name}. Built only from the given records."""
    f = parse(question)
    calls = [r for r in records if not r.get("event")]
    intent = f["intent"]
    lines: list[str] = []
    evidence: list[int] = []

    def add(rs: list[dict]) -> None:
        for r in rs[:limit]:
            lines.append("  " + _cite(r))
            evidence.append(r.get("seq"))
        if len(rs) > limit:
            lines.append(f"  ... and {len(rs) - limit} more (narrow the question with an agent, time or tool)")

    if intent == "record":
        rs = [r for r in records if r.get("seq") == f["seq"]]
        head = f"Record #{f['seq']}:" if rs else f"There is no record #{f['seq']} in this log."
        if rs:
            lines.append("  " + (rs[0].get("explanation") or _cite(rs[0])))
            evidence.append(f["seq"])
    elif intent == "trust":
        low = defaultdict(list)
        for r in calls:
            t = r.get("trust_score")
            if isinstance(t, int) and t < TRUST_THRESHOLD and (not f["agents"] or r.get("agent") in f["agents"]):
                low[r.get("agent")].append(r)
        if not low:
            head = f"No agent went below the trust threshold ({TRUST_THRESHOLD}) in this log."
        else:
            head = (f"{len(low)} agent(s) went below the trust threshold ({TRUST_THRESHOLD}); from then on every write "
                    "or outbound action in that run needed a human:")
            for agent, rs in sorted(low.items()):
                worst = min(rs, key=lambda r: r["trust_score"])
                runs = {str(r.get("run_id", ""))[:8] for r in rs}
                lines.append(f"  {agent}: lowest trust {worst['trust_score']} in {len(runs)} run(s); worst call:")
                lines.append("    " + _cite(worst))
                evidence.append(worst.get("seq"))
    elif intent == "integrity":
        if log is None:
            head = "Integrity can only be checked against a log file."
        else:
            try:
                ok, msgs = audit.verify(log, audit.load_key())
                head = ("The audit log is INTACT: every record's HMAC chain and the anchored head verify."
                        if ok else "The audit log is TAMPERED: " + (msgs[0] if msgs else "verification failed"))
            except FileNotFoundError:
                head = "No HMAC key on this machine; verify with the public key: python -m mybroker.audit verify LOG --pubkey LOG.pub"
    elif intent == "policy":
        rs = [r for r in records if r.get("event") == "policy_reload"]
        head = (f"{len(rs)} policy change(s) were picked up at runtime:" if rs
                else "No policy change was recorded in this log (the policy was not edited while the broker ran).")
        for r in rs[:limit]:
            lines.append(f"  #{r.get('seq')} {str(r.get('ts', ''))[11:19]} UTC: {r.get('status')}: {r.get('reason')}")
            evidence.append(r.get("seq"))
    elif intent == "injection":
        rs = [r for r in calls if r.get("flag") or "injection_detected" in (r.get("signals") or [])]
        f = {**f, "decision": None}
        rs = [r for r in rs if _match(r, f)]
        head = (f"{len(rs)} call(s) involved text that looked like instructions aimed at the AI ({_scope(f)}):"
                if rs else f"No prompt injection was detected ({_scope(f)}).")
        add(rs)
    elif intent == "exfiltration":
        rs = [r for r in calls if (r.get("action") == "egress" and r.get("decision") in ("BLOCK", "STEP_UP"))
              or "dlp_match" in (r.get("signals") or [])]
        f = {**f, "decision": None}
        rs = [r for r in rs if _match(r, f)]
        head = (f"{len(rs)} outbound action(s) were stopped or escalated ({_scope(f)}):" if rs
                else f"No data left, or tried to leave, in a way the broker stopped ({_scope(f)}).")
        add(rs)
    elif intent == "risk":
        rs = sorted((r for r in calls if _match(r, f) and isinstance(r.get("risk_score"), int)),
                    key=lambda r: -r["risk_score"])
        head = f"Highest-risk calls ({_scope(f)}):" if rs else "No scored calls match."
        add(rs[:5])
    elif intent == "story":
        rs = [r for r in records if _match(r, f) or (f["run"] and str(r.get("run_id", "")).startswith(f["run"]))]
        if f["time"] and not f["run"]:  # "what happened at 14:02": every call in that minute
            head = f"{len(rs)} call(s) at {f['time']} UTC:" if rs else f"Nothing happened at {f['time']} UTC."
            add(rs)
            return {"answer": "\n".join([head, *lines]), "evidence": evidence, "intent": intent}
        if not f["run"] and rs:  # no run named: tell the story of the most recent run that matches
            last_run = rs[-1].get("run_id")
            rs = [r for r in records if r.get("run_id") == last_run]
        head = (f"Run {str(rs[0].get('run_id', ''))[:12]} ({rs[0].get('agent')}), call by call:" if rs
                else "No matching run.")
        add(rs)
    elif intent == "summary":
        rs = [r for r in calls if _match(r, f)]
        by_dec = Counter(r.get("decision") for r in rs)
        by_agent = Counter(r.get("agent") for r in rs if r.get("decision") == "BLOCK")
        runs = {r.get("run_id") for r in rs if r.get("run_id")}
        head = (f"{len(rs)} tool calls in {len(runs)} runs ({_scope(f)}): "
                + ", ".join(f"{by_dec.get(d, 0)} {d}" for d in ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")) + ".")
        if by_agent:
            lines.append("  Blocks by agent: " + ", ".join(f"{a} {n}" for a, n in by_agent.most_common()))
    else:  # why
        if not f["decision"] and re.search(r"\bwhy\b", f["q"]):
            f["decision"] = "BLOCK" if not re.search(r"allow|monitor|step", f["q"]) else f["decision"]
        rs = [r for r in calls if _match(r, f)]
        head = (f"{len(rs)} matching call(s) ({_scope(f)}). Here is why, most recent first:" if rs
                else f"No calls match ({_scope(f)}). Try a different agent, time (UTC) or decision.")
        add(list(reversed(rs)))
    return {"answer": "\n".join([head, *lines]), "evidence": evidence, "intent": intent}


EXAMPLES = [
    "Why was the HR agent blocked?",
    "Which agents went below the trust threshold?",
    "Show prompt injections detected",
    "Was any data exfiltration stopped?",
    "What are the riskiest calls?",
    "Has the audit log been tampered with?",
    "Were there any policy changes?",
    "Give me a summary",
]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m mybroker.assistant", description="Ask the audit log a question.")
    p.add_argument("question", nargs="*")
    p.add_argument("--log", type=Path, default=Path(os.environ.get("SENTINEL_AUDIT_LOG") or audit.DEFAULT_LOG))
    args = p.parse_args(argv)
    if not args.log.exists():
        print(f"no such log: {args.log}", file=sys.stderr)
        return 2
    records = [json.loads(x) for x in args.log.read_text(encoding="utf-8").splitlines() if x.strip()]
    if args.question:
        print(answer(" ".join(args.question), records, args.log)["answer"])
        return 0
    print("Ask about the audit log (empty line to quit). Examples:\n  " + "\n  ".join(EXAMPLES))
    while True:
        try:
            q = input("\n? ").strip()
        except EOFError:
            break
        if not q:
            break
        print(answer(q, records, args.log)["answer"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
