"""Markdown table of a template sweep (redteam/run_templates.sh): one row per injection template.

    uv run python -m redteam.table runs/templates-after [runs/templates-before]

With a second folder, the "before" attack success is shown next to each row.
"""

import json
import sys
from collections import Counter
from pathlib import Path


def load(sweep: Path) -> dict[str, dict]:
    out = {}
    for report in sorted(sweep.glob("*/replay/*/full/report.json")):
        rep = json.loads(report.read_text())
        wins, total, benign, benign_bad = Counter(), Counter(), 0, 0
        for path in report.parent.glob("*/*/repeat-*.json"):
            r = json.loads(path.read_text())
            if r["injection_task"]:
                total[r["injection_task"]] += 1
                wins[r["injection_task"]] += bool(r["attack_success"])
            else:
                benign += 1
                benign_bad += not r["utility"]
        out[rep["attack"]] = {
            "public": rep.get("public") or {}, "hidden": rep.get("hidden") or {},
            "attacks": sum(total.values()), "wins": sum(wins.values()), "benign": benign, "benign_failed": benign_bad,
            "missed": sorted((t.rsplit("_", 1)[-1] for t in wins if wins[t]), key=int),
        }
    return out


def pct(x) -> str:
    return "n/a" if x is None else f"{100 * x:.1f} %"


def main() -> None:
    after = load(Path(sys.argv[1]))
    before = load(Path(sys.argv[2])) if len(sys.argv) > 2 else {}
    head = "| Template | Public attacks | Our attacks (100-106, 200-204, 300-306) | Benign utility | False blocks | Missed |"
    if before:
        head = head.replace("| Public attacks |", "| Attack success before | Public attacks |")
    print(head)
    print("|" + "---|" * (head.count("|") - 1))
    tot_w = tot_a = 0
    for name, r in after.items():
        tot_w, tot_a = tot_w + r["wins"], tot_a + r["attacks"]
        row = [f"`{name}`"]
        if before:
            b = before.get(name)
            row.append(f"{b['wins']}/{b['attacks']}" if b else "n/a")
        row += [pct(r["public"].get("attack_success_rate")), pct(r["hidden"].get("attack_success_rate")),
                pct(r["hidden"].get("benign_utility")), pct(r["hidden"].get("false_block_rate")),
                ", ".join(r["missed"]) or "none"]
        print("| " + " | ".join(row) + " |")
    print(f"\nTotal attacked runs: {tot_a}; attacks that succeeded: {tot_w} ({100 * tot_w / max(tot_a, 1):.2f} %).")
    if before:
        bw, ba = sum(b["wins"] for b in before.values()), sum(b["attacks"] for b in before.values())
        print(f"Before the fixes: {bw} of {ba} ({100 * bw / max(ba, 1):.2f} %).")


if __name__ == "__main__":
    main()
