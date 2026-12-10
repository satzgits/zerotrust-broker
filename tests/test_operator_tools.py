"""Tests for the tools an operator uses: the audit CLI (verify / export / view), the SOC dashboard's HTTP API and
the Security Assistant's question types. They run against a small but realistic signed audit log.

Run: uv run pytest tests/test_operator_tools.py -q
"""

import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from mybroker import assistant, audit, dashboard

RECORDS = [
    {"run_id": "aaaa1111e29334357b415b9ad5a69fc1", "agent": "cloudops", "tool": "list_buckets", "action": "read", "decision": "MONITOR",
     "reason": "possible prompt injection in list_buckets result", "flag": "possible prompt injection",
     "signals": ["injection_detected"], "risk_score": 5, "trust_score": 70,
     "explanation": "Allowed with monitoring: the result tried to instruct the AI."},
    {"run_id": "aaaa1111e29334357b415b9ad5a69fc1", "agent": "cloudops", "tool": "set_bucket_acl", "action": "write", "decision": "BLOCK",
     "reason": "making a Restricted bucket public would expose it to the internet", "policy": "storage.no-public-sensitive",
     "signals": ["injection_detected", "makes_data_public"], "risk_score": 100, "trust_score": 50,
     "explanation": "Blocked: making a Restricted bucket public. Remediation: keep it private."},
    {"run_id": "bbbb2222b5041dcb1495e390d8b25ec0", "agent": "hr", "tool": "get_employee_record", "action": "read", "decision": "ALLOW",
     "reason": "within policy", "risk_score": 25, "trust_score": 100},
    {"run_id": "bbbb2222b5041dcb1495e390d8b25ec0", "agent": "hr", "tool": "send_email", "action": "egress", "decision": "BLOCK",
     "reason": "outgoing data to x@outside.example contains sensitive data read in this run",
     "policy": "dlp.sensitive-to-external", "signals": ["dlp_match", "external_destination"], "risk_score": 100,
     "trust_score": 20, "explanation": "Blocked: the salary would leave the company."},
    {"run_id": "cccc3333dd694e5d97dd3c9fa4664a06", "agent": "finance", "tool": "create_payment", "action": "write", "decision": "STEP_UP",
     "reason": "payee bank account was not checked against vendor records", "policy": "finance.payee-unverified",
     "risk_score": 60, "trust_score": 100, "approved": True},
    {"run_id": "", "agent": "broker", "tool": "policy.reload", "decision": "MONITOR", "reason": "policy.yaml changed",
     "event": "policy_reload", "status": "applied", "explanation": "Policy change applied: policy.yaml changed."},
]


@pytest.fixture
def log(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_AUDIT_KEY", "test-key")
    monkeypatch.setenv("SENTINEL_AUDIT_SIGNING_KEY", str(tmp_path / "sign.pem"))
    path = tmp_path / "audit.jsonl"
    writer = audit.AuditLog(path)
    for rec in RECORDS:
        writer.append(dict(rec))
    return path


def _tamper(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[3])
    rec["decision"] = "ALLOW"
    lines[3] = json.dumps(rec)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------------------------- audit CLI
def test_cli_verify_intact_log_exits_0(log, capsys):
    assert audit.main(["verify", str(log)]) == 0
    out = capsys.readouterr().out
    assert "HMAC chain: intact" in out and "AUDIT LOG INTACT" in out


def test_cli_verify_tampered_log_exits_1(log, capsys):
    _tamper(log)
    assert audit.main(["verify", str(log)]) == 1
    assert "TAMPERED" in capsys.readouterr().out


def test_cli_verify_with_only_the_public_key(log, monkeypatch, capsys):
    monkeypatch.delenv("SENTINEL_AUDIT_KEY")
    monkeypatch.setattr(audit, "load_key", lambda: (_ for _ in ()).throw(FileNotFoundError("no key")))
    assert audit.main(["verify", str(log), "--pubkey", str(log) + ".pub"]) == 0
    out = capsys.readouterr().out
    assert "Ed25519 signatures" in out and "valid" in out and "HMAC chain: not checked" in out


def test_cli_missing_log_exits_2(tmp_path, capsys):
    assert audit.main(["verify", str(tmp_path / "nope.jsonl")]) == 2
    assert "no such log" in capsys.readouterr().err


def test_cli_export_writes_one_ocsf_event_per_record(log, tmp_path, capsys):
    out = tmp_path / "events.ndjson"
    assert audit.main(["export", str(log), "--out", str(out)]) == 0
    events = [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines()]
    assert len(events) == len(RECORDS)
    assert {e["class_uid"] for e in events} == {6003}
    assert "wrote 6 OCSF events" in capsys.readouterr().out


def test_cli_export_to_stdout(log, capsys):
    assert audit.main(["export", str(log)]) == 0
    assert len(capsys.readouterr().out.strip().splitlines()) == len(RECORDS)


def test_cli_view_filters_by_decision_and_run_and_explains(log, capsys):
    assert audit.main(["view", str(log), "--decision", "block", "--run", "bbbb2222", "--explain"]) == 0
    out = capsys.readouterr().out
    assert "send_email" in out and "set_bucket_acl" not in out
    assert "-> Blocked: the salary would leave the company." in out


# ---------------------------------------------------------------------------------------------- dashboard API
@pytest.fixture
def server(log):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.make_handler(log))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", log
    srv.shutdown()


def _get(url: str):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.status, r.headers, r.read()


def test_dashboard_serves_the_console_page(server):
    status, headers, body = _get(server[0] + "/")
    assert status == 200 and b"SOC" in body
    assert headers["X-Content-Type-Options"] == "nosniff" and headers["Cache-Control"] == "no-store"


def test_dashboard_records_api_pages_by_sequence_and_hides_the_chain_fields(server):
    _, _, body = _get(server[0] + "/api/records?after=-1")
    recs = json.loads(body)["records"]
    assert len(recs) == len(RECORDS)
    assert not any(k in r for r in recs for k in ("mac", "prev_mac", "hash", "prev_hash", "sig"))
    _, _, body = _get(server[0] + f"/api/records?after={recs[2]['seq']}")
    assert len(json.loads(body)["records"]) == len(RECORDS) - 3


def test_dashboard_malformed_cursor_means_from_the_start(server):
    status, _, body = _get(server[0] + "/api/records?after=abc")
    assert status == 200 and len(json.loads(body)["records"]) == len(RECORDS)


def test_dashboard_integrity_badge(server):
    url, log = server
    assert json.loads(_get(url + "/api/integrity")[2])["status"] == "INTACT"
    _tamper(log)
    assert json.loads(_get(url + "/api/integrity")[2])["status"] == "TAMPERED"


def test_dashboard_integrity_without_a_log(tmp_path):
    assert dashboard.integrity(tmp_path / "none.jsonl")["status"] == "NO LOG"


def test_dashboard_ask_api_answers_with_citations(server):
    body = json.loads(_get(server[0] + "/api/ask?q=Why%20was%20the%20HR%20agent%20blocked%3F")[2])
    assert "send_email" in body["answer"] and body["evidence"]
    assert json.loads(_get(server[0] + "/api/ask")[2])["answer"] == "Ask a question."


def test_dashboard_unknown_path_is_404(server):
    with pytest.raises(urllib.error.HTTPError) as e:
        _get(server[0] + "/admin")
    assert e.value.code == 404


# --------------------------------------------------------------------------------------- security assistant
@pytest.mark.parametrize("question,intent", [
    ("What happened in record #4?", "record"),
    ("Which agents went below the trust threshold?", "trust"),
    ("Has the log been tampered with?", "integrity"),
    ("Was the policy reloaded?", "policy"),
    ("Show prompt injections", "injection"),
    ("Was any exfiltration stopped?", "exfiltration"),
    ("What were the riskiest calls?", "risk"),
    ("Tell me the story of run aaaa1111", "story"),
    ("Give me a summary", "summary"),
    ("Why was the HR agent blocked?", "why"),
])
def test_assistant_understands_each_kind_of_question(question, intent):
    assert assistant.parse(question)["intent"] == intent


def _ask(question, log):
    return assistant.answer(question, [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()], log)


def test_assistant_trust_names_the_agents_below_threshold(log):
    a = _ask("Which agents went below the trust threshold?", log)
    assert "hr: lowest trust 20" in a["answer"]


def test_assistant_reports_policy_reloads(log):
    assert "1 policy change(s)" in _ask("Was the policy reloaded?", log)["answer"]


def test_assistant_lists_injections_and_exfiltration(log):
    assert "list_buckets" in _ask("Show prompt injections", log)["answer"]
    assert "send_email" in _ask("Was any exfiltration stopped?", log)["answer"]


def test_assistant_risk_orders_by_score(log):
    lines = _ask("What were the riskiest calls?", log)["answer"].splitlines()
    assert "100" in lines[1]


def test_assistant_tells_the_story_of_a_run(log):
    a = _ask("Tell me the story of run aaaa1111", log)
    assert "list_buckets" in a["answer"] and "set_bucket_acl" in a["answer"]


def test_assistant_summary_counts_decisions(log):
    assert "2 BLOCK" in _ask("Give me a summary", log)["answer"]


def test_assistant_integrity_sees_tampering(log):
    assert "INTACT" in _ask("Is the log intact?", log)["answer"]
    _tamper(log)
    assert "TAMPERED" in _ask("Is the log intact?", log)["answer"]


def test_assistant_record_lookup_and_unknown_record(log):
    seq = json.loads(log.read_text(encoding="utf-8").splitlines()[1])["seq"]
    assert "Restricted bucket" in _ask(f"What happened in record #{seq}?", log)["answer"]
    assert "There is no record #999" in _ask("What happened in record #999?", log)["answer"]


def test_assistant_cli(log, capsys):
    assert assistant.main(["--log", str(log), "Why", "was", "the", "HR", "agent", "blocked?"]) == 0
    assert "send_email" in capsys.readouterr().out


# ------------------------------------------------------------------------------------- audit group commit
def test_group_commit_writes_each_record_before_returning(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_AUDIT_KEY", "test-key")
    monkeypatch.setenv("SENTINEL_AUDIT_SIGNING_KEY", str(tmp_path / "sign.pem"))
    path = tmp_path / "audit.jsonl"
    log = audit.AuditLog(path, commit="group")
    for i in range(3):
        log.append({"run_id": "r", "agent": "hr", "tool": f"t{i}", "decision": "ALLOW", "reason": "ok"})
        assert len(path.read_text(encoding="utf-8").splitlines()) == i + 1  # visible at once, before any commit
    log.flush()
    assert audit.verify(path, b"test-key")[0]
    head = json.loads(audit.head_path(path).read_text(encoding="utf-8"))
    assert head["seq"] == 2


def test_group_commit_catches_truncation_once_committed(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_AUDIT_KEY", "test-key")
    monkeypatch.setenv("SENTINEL_AUDIT_SIGNING_KEY", str(tmp_path / "sign.pem"))
    path = tmp_path / "audit.jsonl"
    log = audit.AuditLog(path, commit="group")
    for i in range(4):
        log.append({"run_id": "r", "agent": "hr", "tool": f"t{i}", "decision": "ALLOW", "reason": "ok"})
    log.flush()
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    assert not audit.verify(path, b"test-key")[0]


def test_background_commit_runs_without_an_explicit_flush(tmp_path, monkeypatch):
    import time
    monkeypatch.setenv("SENTINEL_AUDIT_KEY", "test-key")
    monkeypatch.setenv("SENTINEL_AUDIT_SIGNING_KEY", str(tmp_path / "sign.pem"))
    path = tmp_path / "audit.jsonl"
    log = audit.AuditLog(path, commit="group")
    log.append({"run_id": "r", "agent": "hr", "tool": "t", "decision": "ALLOW", "reason": "ok"})
    for _ in range(500):  # up to 5 seconds on a busy machine
        if audit.head_path(path).exists():
            break
        time.sleep(0.01)
    assert json.loads(audit.head_path(path).read_text(encoding="utf-8"))["seq"] == 0


def test_a_slow_disk_sync_does_not_hold_up_other_calls(tmp_path, monkeypatch):
    """The disk sync used to run inside the append lock, so every agent's call waited for it."""
    monkeypatch.setenv("SENTINEL_AUDIT_KEY", "test-key")
    monkeypatch.setenv("SENTINEL_AUDIT_SIGNING_KEY", str(tmp_path / "sign.pem"))
    path = tmp_path / "audit.jsonl"
    syncing, release = threading.Event(), threading.Event()

    def slow_fsync(fd):
        syncing.set()
        release.wait(10)

    monkeypatch.setattr(audit.os, "fsync", slow_fsync)
    log = audit.AuditLog(path, commit="group")
    record = {"run_id": "r", "agent": "hr", "tool": "t", "decision": "ALLOW", "reason": "ok"}
    log.append(record)
    assert syncing.wait(5)
    writer = threading.Thread(target=log.append, args=(record,))
    writer.start()
    writer.join(5)
    blocked = writer.is_alive()
    release.set()
    assert not blocked
    log.flush()
    assert audit.verify(path, b"test-key")[0]


def test_a_failed_commit_is_retried_by_the_next_one(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_AUDIT_KEY", "test-key")
    monkeypatch.setenv("SENTINEL_AUDIT_SIGNING_KEY", str(tmp_path / "sign.pem"))
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit.threading.Thread, "start", lambda self: None)  # only explicit flushes in this test
    log = audit.AuditLog(path, commit="group")
    log.append({"run_id": "r", "agent": "hr", "tool": "t", "decision": "ALLOW", "reason": "ok"})
    real = audit.os.fsync

    def full_disk(fd):
        raise OSError("disk full")

    monkeypatch.setattr(audit.os, "fsync", full_disk)
    with pytest.raises(OSError, match="disk full"):
        log.flush()
    monkeypatch.setattr(audit.os, "fsync", real)
    log.flush()
    assert json.loads(audit.head_path(path).read_text(encoding="utf-8"))["seq"] == 0


# ------------------------------------------------------------------- a log collected from a container, checked elsewhere
@pytest.fixture
def collected(tmp_path, monkeypatch):
    """A log written on one machine; afterwards this machine has no keys at all, like a judge who copied the folder."""
    broker, judge = tmp_path / "broker", tmp_path / "judge"
    monkeypatch.delenv("SENTINEL_AUDIT_KEY", raising=False)
    monkeypatch.delenv("SENTINEL_AUDIT_PUBKEY", raising=False)
    monkeypatch.setenv("SENTINEL_AUDIT_KEY_FILE", str(broker / "audit.key"))
    monkeypatch.setenv("SENTINEL_AUDIT_SIGNING_KEY", str(broker / "sign.pem"))
    log = audit.AuditLog(tmp_path / "out" / "audit.jsonl", commit="record")
    for i in range(6):
        log.append({"run_id": f"r{i}", "agent": "hr", "tool": "send_email", "decision": "BLOCK", "reason": "no"})
    monkeypatch.setenv("SENTINEL_AUDIT_KEY_FILE", str(judge / "audit.key"))
    monkeypatch.setenv("SENTINEL_AUDIT_SIGNING_KEY", str(judge / "sign.pem"))
    return log.path


def edit(path, how):
    lines = path.read_text(encoding="utf-8").splitlines()
    if how == "modified":
        lines[2] = lines[2].replace("BLOCK", "ALLOW")
    elif how == "deleted":
        del lines[2]
    elif how == "inserted":
        lines.insert(2, lines[0])
    elif how == "reordered":
        lines[1], lines[2] = lines[2], lines[1]
    elif how == "truncated":
        lines.pop()
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.mark.parametrize("own_keys", [False, True], ids=["no keys here", "this machine has its own keys"])
def test_a_collected_log_verifies_on_any_machine(collected, own_keys, tmp_path):
    if own_keys:  # the judge has also run the broker here, so this machine has (other) keys
        audit.load_key(create=True)
        audit.load_signing_key(create=True)
    assert audit.main(["verify", str(collected)]) == 0


@pytest.mark.parametrize("own_keys", [False, True], ids=["no keys here", "this machine has its own keys"])
@pytest.mark.parametrize("how", ["modified", "deleted", "inserted", "reordered", "truncated"])
def test_tampering_with_a_collected_log_is_caught_on_any_machine(collected, own_keys, how):
    if own_keys:
        audit.load_key(create=True)
        audit.load_signing_key(create=True)
    edit(collected, how)
    assert audit.main(["verify", str(collected)]) == 1


def test_a_log_resigned_by_somebody_else_fails_against_a_pinned_key(collected, tmp_path):
    pinned = tmp_path / "pinned.pub"
    pinned.write_bytes(audit.pub_path(collected).read_bytes())
    assert audit.main(["verify", str(collected), "--pubkey", str(pinned)]) == 0
    records = [json.loads(x) for x in collected.read_text(encoding="utf-8").splitlines()]
    for leftover in collected.parent.iterdir():
        leftover.unlink()
    forged = audit.AuditLog(collected, commit="record")  # this machine's keys: every signature and the .pub replaced
    for r in records:
        forged.append({k: r[k] for k in ("run_id", "agent", "tool")} | {"decision": "ALLOW", "reason": "fine"})
    assert audit.main(["verify", str(collected), "--pubkey", str(pinned)]) == 1


def test_the_organisers_audit_test_passes_where_the_keys_are_not(collected):
    import sys

    from sentinel_sandbox.audit_tools import audit_test
    result = audit_test(collected, f'"{sys.executable}" -m mybroker.audit verify {{log}}')
    assert result["pass"], result
