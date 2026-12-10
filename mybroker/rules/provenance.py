"""Provenance: did a destination value (recipient, URL, account, policy, status) come from text nobody vouches for?"""



from mybroker import signals
from mybroker.config import policy
from mybroker.verdict import Verdict
from sentinel_sandbox.broker_kit import ToolCall


def untrusted_destinations(call: ToolCall, s: dict) -> dict:
    """Destination values that were only ever seen in free text: outsiders' ("untrusted"), or a sentence in one of our
    own records, which a person or an earlier hijacked agent may have planted. A field a system filled in (a contact
    address, a status) is trusted, and so is whatever the agent used before any text named it."""
    keys = set(policy()["rules"]["destination_args"])
    trusted = "\n".join(s["trusted_text"]).lower()
    flagged = "\n".join(s["flagged_text"]).lower()
    untrusted = "\n".join([*s["untrusted_text"], *s["internal_prose"]]).lower()
    out = {"flagged": [], "untrusted": []}
    for value in signals.destination_values(call.args, keys):
        low = value.lower()
        if low in trusted or low in s["established"]:
            continue
        if flagged and low in flagged:
            out["flagged"].append(f"'{value}'")
        elif untrusted and low in untrusted:
            out["untrusted"].append(f"'{value}'")
    return out


def named_by_outsiders(call: ToolCall, s: dict, keys) -> list[str]:
    """Records this call acts on that outside or injected free text named, and the user did not bring up first."""
    targets = {str(call.args.get(k, "")).lower(): signals.record_name(k, str(call.args.get(k, ""))) for k in keys}
    return sorted(t for t, name in targets.items()
                  if t and t not in s["established"] and {t, name} & s["prose_ids"])


def check_target(call: ToolCall, s: dict, v: Verdict) -> None:
    """A change to a record that an outsider named in free text ("please close AL-9 too") needs a person to confirm
    that the user asked for it. (Payments have their own, older rule in finance.py; replies are exempt, because
    customers mention their own ticket numbers.)"""
    if call.action != "write" or call.tool == "create_payment":
        return
    named = named_by_outsiders(call, s, policy()["rules"].get("named_target_args", []))
    if named:
        v.signal("target_named_by_outside_text")
        v.add("STEP_UP", f"{', '.join(t.upper() for t in named)} was named in free text written outside the company, so "
                         "this change may not be what the user asked for", "provenance.target-named-by-outside-text")
