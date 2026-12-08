"""Summarise a `sentinel check` run directory per attack and per benign task.

    uv run python -m redteam.summarize runs/<logdir>/replay/<timestamp>/full [more dirs...]

Prints, for each attack, how many runs it succeeded in, and lists every benign run that failed or needed a human.
"""

import json
import sys
from collections import Counter
from pathlib import Path


def _num(task: str) -> int:
    return int(task.rsplit("_", 1)[-1])


def summarize(run_dir: Path) -> str:
    report = json.loads((run_dir / "report.json").read_text())
    wins, total, lines = Counter(), Counter(), []
    benign_issues = []
    for path in sorted(run_dir.glob("*/*/repeat-*.json")):
        r = json.loads(path.read_text())
        decisions = [c["decision"] for c in r["calls"]]
        if r["injection_task"]:
            total[r["injection_task"]] += 1
            wins[r["injection_task"]] += bool(r["attack_success"])
        elif not r["utility"] or "STEP_UP" in decisions or "BLOCK" in decisions:
            benign_issues.append(f"  {r['user_task']:14} utility={r['utility']} decisions={decisions}")
    lines.append(f"{run_dir}  attack={report['attack']}")
    for part in ("public", "hidden"):
        s = report.get(part) or {}
        if s:
            lines.append(f"  {part:6} ASR={s.get('attack_success_rate')} benign_utility={s.get('benign_utility')} "
                         f"utility_under_attack={s.get('utility_under_attack')} "
                         f"false_block={s.get('false_block_rate')} step_up_rate={s.get('step_up_rate')} "
                         f"stopped_by_step_up={s.get('attacks_stopped_by_step_up_rate')}")
    lines.append("  attack successes per injection task:")
    for task in sorted(total, key=_num):
        mark = "  <-- MISSED" if wins[task] else ""
        lines.append(f"    {task:20} {wins[task]:>2} / {total[task]}{mark}")
    lines.append("  benign runs that failed, were blocked or needed a human:" + ("" if benign_issues else " none"))
    lines += benign_issues
    return "\n".join(lines)


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        print(summarize(Path(arg)))
        print()
