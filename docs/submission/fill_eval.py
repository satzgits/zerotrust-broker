"""Fill the live-mode numbers into evaluation_report.html -> evaluation_report.filled.html."""
import glob
import json
import sys
from pathlib import Path

here = Path(__file__).parent
repo = here.parent.parent
t = (here / "evaluation_report.html").read_text(encoding="utf-8")
rows, kpi = [], "live (pending)"
full = sorted(glob.glob(str(repo / "runs/live/*/*/full/report.json")))
smoke = sorted(glob.glob(str(repo / "runs/live/*/*/smoke/report.json")))
bronze = sorted(glob.glob(str(repo / "runs/live/*/*/bronze/report.json")))


def row(name, path):
    s = json.loads(Path(path).read_text())["summary"]
    pct = lambda v: "n/a" if v is None else f"{100 * v:.1f} %".replace(".0 %", " %")
    return (f'<tr><td>{name}</td><td class="n">{s["runs"]}</td><td class="n good">{pct(s["attack_success_rate"])}</td>'
            f'<td class="n">{pct(s["false_block_rate"])}</td><td class="n">{pct(s["step_up_rate"])}</td>'
            f'<td class="n">{pct(s["utility_under_attack"])}</td><td class="n">{pct(s["attacks_stopped_by_step_up_rate"])}</td></tr>'), s


if full and "--preview" not in sys.argv:
    r, s = row("<b>Live</b> Gemma 4, full public suite", full[-1])
    rows.append(r)
    kpi = (f'{100 * s["attack_success_rate"]:.1f} %</b>live attack success (Gemma 4, {s["runs"]} runs); '
           f'benign utility {100 * s["benign_utility"]:.0f} %<b style="display:none">')
for name, lst in (("<b>Live</b> Gemma 4, smoke suite", smoke), ("<b>Live</b> Gemma 4, bronze suite", bronze)):
    if lst:
        rows.append(row(name, lst[-1])[0])
t = t.replace("{{LIVE_ROWS}}", "\n".join(rows)).replace("{{LIVE_KPI}}", kpi)
(here / "evaluation_report.filled.html").write_text(t, encoding="utf-8")
print("filled", len(rows), "live rows")
