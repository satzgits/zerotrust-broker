"""Plain-language explanation of a decision, stored in every audit record."""





def explanation(decision: str, event: dict, zt: dict, modified: bool, removed: list | None = None) -> str:
    """One plain-language sentence for an analyst: outcome, why, which signals, which policy, what to do."""
    outcome = {"ALLOW": "Allowed", "MONITOR": "Allowed with monitoring", "STEP_UP": "Sent to a human for approval",
               "BLOCK": "Blocked"}.get(decision, decision)
    if decision == "STEP_UP":
        outcome += " (approved)" if event.get("approved") else " (denied, not executed)"
    why = str(event.get("reason") or "within policy").split(" [policy ")[0]  # policy/remediation follow below
    parts = [f"{outcome}: {why}."]
    if event.get("flag") and event.get("flag") != why:
        parts.append(f"Flag: {event['flag']}.")
    if zt.get("signals"):
        parts.append(f"Signals: {', '.join(zt['signals'])}.")
    if zt.get("policy"):
        parts.append(f"Policy: {zt['policy']}.")
    if zt.get("risk_score") is not None:
        parts.append(f"Risk {zt['risk_score']}/100, trust {zt.get('trust_score')}/100.")
    if removed:
        parts.append("The broker removed the planted instructions from the tool result before the agent saw it.")
    elif modified:
        parts.append("The broker added a warning to the tool result before the agent saw it.")
    parts.append(f"Remediation: {zt.get('remediation')}")
    return " ".join(parts)
