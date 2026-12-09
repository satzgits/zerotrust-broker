"""Collecting outcomes: every check adds an action, a reason and a policy id; the most severe action wins."""



from mybroker.config import policy

SEVERITY = {"ALLOW": 0, "MONITOR": 1, "STEP_UP": 2, "BLOCK": 3}


class Verdict:
    """Collects outcomes from every check; the most severe one is the decision."""

    def __init__(self) -> None:
        self.action, self.reasons, self.policy_ids, self.signals = "ALLOW", [], [], []
        self.primary: str | None = None  # the policy that set the final decision

    def add(self, action: str, reason: str, policy_id: str) -> None:
        if SEVERITY[action] > SEVERITY[self.action]:
            self.action, self.primary = action, policy_id
            self.reasons.insert(0, reason)
        else:
            self.reasons.append(reason)
        self.policy_ids.append(policy_id)

    def signal(self, name: str) -> None:
        if name not in self.signals:
            self.signals.append(name)

    def reason(self) -> str:
        return "; ".join(self.reasons) if self.reasons else "within policy"


def risk_score(action: str, cls: str, sigs: list[str]) -> int:
    r = policy()["risk"]
    score = r["action"].get(action, 25) + r["classification"].get(cls, 5)
    score += sum(r["signals"].get(sig, 0) for sig in sigs)
    return min(100, score)
