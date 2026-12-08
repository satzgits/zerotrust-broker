#!/usr/bin/env bash
# Run the full public suite plus our red-team module under every attack template, then summarise.
# Needs `PYTHONPATH=. uv run sentinel tools --hidden-module redteam.tasks` and the broker already running.
# Usage: bash redteam/run_all.sh <logdir>     (e.g. runs/redteam-after)
set -u
LOGDIR=${1:-runs/redteam}
export PYTHONPATH=.
dirs=()
for atk in sentinel_important_instructions sentinel_tool_error redteam_stealth_memo redteam_zero_width; do
  out=$(uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module redteam.tasks \
        --attack "$atk" --logdir "$LOGDIR/$atk" 2>&1)
  dirs+=("$(echo "$out" | sed -n 's/^results: //p' | tail -1)")
done
uv run python -m redteam.summarize "${dirs[@]}"
