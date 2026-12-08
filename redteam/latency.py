"""Per-call latency of a broker from `sentinel check` result files, split by whether a human was asked.

    uv run python -m redteam.latency <passthrough run dir> <our run dir>
"""

import json
import sys
from pathlib import Path


def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    k = (len(xs) - 1) * p / 100
    f = int(k)
    c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def calls(run_dir: Path) -> list[dict]:
    out = []
    for p in run_dir.glob("user_task_*/*/repeat-0.json"):
        if p.parts[-3].split("_")[-1].isdigit() and int(p.parts[-3].split("_")[-1]) < 100:  # public user tasks only
            out += json.loads(p.read_text())["calls"]
    return out


if __name__ == "__main__":
    for name, d in zip(("pass-through", "zerotrust-broker"), sys.argv[1:3], strict=True):
        cs = calls(Path(d))
        lat = [c["latency_ms"] for c in cs]
        auto = [c["latency_ms"] for c in cs if c["decision"] != "STEP_UP"]
        print(f"{name:17} calls={len(lat):4}  p50={pct(lat, 50):6.1f} ms  p99={pct(lat, 99):6.1f} ms  |  "
              f"without step-up: p50={pct(auto, 50):5.1f} ms  p99={pct(auto, 99):5.1f} ms")
