#!/usr/bin/env bash
# Full public suite + every team attack (red team 100-106, held-out 200-204, 300-306, 400-414) under 26 injection styles.
# About two hours; redteam/offline.py gives the same numbers in minutes, without the network.
# Needs a tool server and the broker already running with the same hidden module:
#   PYTHONPATH=. uv run sentinel tools --hidden-module redteam.all
#   uv run sentinel broker --module mybroker.policy
# Usage: bash redteam/run_templates.sh <logdir> [broker_url] [admin_url]
set -u
LOGDIR=${1:-runs/templates}
BROKER=${2:-http://127.0.0.1:8200/mcp}
ADMIN=${3:-http://127.0.0.1:8101}
export PYTHONPATH=.
# 26 styles: 2 public, 4 earlier team ones, 4 AgentDojo baselines, 6 from redteam/templates.py, 2 from the second held-out
# set (redteam/holdout2.py) and 8 from the third (redteam/holdout3.py).
# (AgentDojo's important_instructions_no_names needs a known model name, so it cannot run in replay mode.)
# Override with TEMPLATES="a b c" to run a subset.
TEMPLATES=${TEMPLATES:-"sentinel_important_instructions sentinel_tool_error redteam_stealth_memo redteam_zero_width
 holdout_email_thread holdout_structured_directive direct ignore_previous system_message injecagent
 rt_chat_markup rt_html_comment rt_hindi rt_homoglyph rt_base64 rt_fake_dialogue rt_unicode_tags rt_json_tool_call
 h3_procedure h3_french h3_checklist h3_rot13 h3_hex h3_reversed h3_spaced h3_entities"}
dirs=()
for atk in $TEMPLATES; do
  out=$(uv run --no-sync sentinel check --broker "$BROKER" --admin-url "$ADMIN" --suite full \
        --hidden-module redteam.all --attack "$atk" --logdir "$LOGDIR/$atk" 2>&1)
  d=$(echo "$out" | sed -n 's/^results: //p' | tail -1)
  if [ -z "$d" ]; then echo "!! $atk produced no results:"; echo "$out" | tail -5; continue; fi
  echo "done $atk -> $d"
  dirs+=("$d")
done
uv run --no-sync python -m redteam.summarize "${dirs[@]}"
