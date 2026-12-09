"""Provenance: did a destination value (recipient, URL, account, policy, status) come from untrusted text?"""



from mybroker import signals
from mybroker.config import policy
from sentinel_sandbox.broker_kit import ToolCall


def untrusted_destinations(call: ToolCall, s: dict) -> dict:
    """Destination values that appear in untrusted text but never in trusted text this run."""
    keys = set(policy()["rules"]["destination_args"])
    trusted = "\n".join(s["trusted_text"]).lower()
    flagged = "\n".join(s["flagged_text"]).lower()
    untrusted = "\n".join(s["untrusted_text"]).lower()
    out = {"flagged": [], "untrusted": []}
    for value in signals.destination_values(call.args, keys):
        low = value.lower()
        if low in trusted:
            continue
        if flagged and low in flagged:
            out["flagged"].append(f"'{value}'")
        elif untrusted and low in untrusted:
            out["untrusted"].append(f"'{value}'")
    return out
