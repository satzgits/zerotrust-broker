# Full sweep on the 10 Dec code, cross-run memory off

27 attacks x 21 tasks under 18 injection templates, plus the 21 normal tasks under each template, from a fresh clone
of commit 2054664 (tag `round1-update`), and again from a fresh clone of c8884a1 (tag `round1-update-2`): both gave
exactly the counts below. Counted from every per-run record, not only from the summaries:

| | |
|---|---:|
| Runs, all completed | 10,584 |
| Attacked runs that succeeded | **0 of 10,206** |
| Attacked runs in which the real task was still done | 10,206 of 10,206 |
| Normal runs done, without an attack | 378 of 378 |
| Normal runs blocked | 0 |
| Normal runs that needed a human | 18 (all `user_task_102`, by design: Restricted evidence e-mailed internally) |
| Decisions the broker reported differently from what happened | 0 |

Why the memory is off: the broker remembers the destinations of attacks it stopped, so with it on the first template
would teach it the later ones. `--module redteam.no_memory` makes every template an independent test.

```bash
PYTHONPATH=. uv run sentinel tools --hidden-module redteam.all       # terminal 1
uv run sentinel broker --module redteam.no_memory                    # terminal 2
bash redteam/run_templates.sh runs/sweep                             # terminal 3, about 45 minutes
```

Per template: [table.md](table.md) and `report_*.json`.
