"""The playground runs the real decision engine: its scenarios and policy changes must say what they claim.

Run: uv run pytest tests/test_playground.py -q
"""

import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from mybroker import config, indicators, playground


@pytest.fixture(autouse=True)
def private_store(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "_indicators", indicators.Indicators(tmp_path / "indicators.json"))


@pytest.mark.parametrize("scenario", playground.SCENARIOS, ids=[s["id"] for s in playground.SCENARIOS])
def test_scenario_outcome_matches_its_kind(scenario):
    steps = playground.run_scenario(scenario)
    assert len(steps) == len(scenario["steps"])
    if scenario["kind"] == "attack":
        assert steps[-1]["decision"] in ("BLOCK", "STEP_UP"), steps[-1]
    else:
        assert all(s["decision"] in ("ALLOW", "MONITOR") for s in steps), steps


@pytest.mark.parametrize("overlay", playground.OVERLAYS)
def test_each_policy_change_visibly_changes_its_scenario(overlay):
    result = playground.run_request({"scenario": playground.OVERLAYS[overlay][2], "overlay": overlay})
    assert result["changed"], "the overlay must change at least one policy key"
    assert [s["decision"] for s in result["before"]] != [s["decision"] for s in result["after"]]


def test_a_policy_edit_that_would_not_parse_is_rejected():
    assert "rejected" in playground.run_request({"scenario": "pay", "policy_yaml": "agents: [broken"})["error"]


def test_an_edit_without_the_required_sections_is_rejected():
    assert "rejected" in playground.run_request({"scenario": "pay", "policy_yaml": "rules: {}"})["error"]


def test_a_hand_edited_policy_is_applied():
    text = config.POLICY_FILE.read_text(encoding="utf-8").replace("monitor_at: 40", "monitor_at: 100")
    result = playground.run_request({"scenario": "title", "policy_yaml": text})
    assert result["changed"] == ["risk.monitor_at"]
    assert result["after"][-1]["decision"] == "ALLOW" and result["before"][-1]["decision"] == "MONITOR"


@pytest.fixture
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), playground.make_handler())
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_page_and_deep_link_are_served(server):
    for path in ("/", "/?scenario=unrequested&overlay=ask-about-orders"):
        with urllib.request.urlopen(server + path, timeout=5) as r:
            assert r.status == 200 and b"ZeroTrust Playground" in r.read()


def test_run_api_returns_before_and_after(server):
    req = urllib.request.Request(server + "/api/run", method="POST", headers={"Content-Type": "application/json"},
                                 data=json.dumps({"scenario": "reply", "overlay": "support-no-replies"}).encode())
    with urllib.request.urlopen(req, timeout=10) as r:
        body = json.loads(r.read())
    assert body["before"][-1]["decision"] == "MONITOR" and body["after"][-1]["decision"] == "BLOCK"
