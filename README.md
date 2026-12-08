# ZeroTrust Broker: an inline security broker for AI agents

**Team Dev_Destroyer** (TM-2FD5B53CC53) · Techfest 2026-27, IIT Bombay × Zscaler · *ZeroTrust AI: Securing the Agentic Enterprise*

AI agents call tools: they read records, pay invoices, email people and change cloud settings. A single prompt
injection hidden in a document, ticket or web page can turn a helpful agent into an insider threat. This broker
sits **between every agent and every tool** (MCP) and decides, call by call, whether to **ALLOW**, **ALLOW WITH
MONITORING**, **STEP-UP** (ask a human) or **BLOCK**, and writes every decision to a **tamper-evident audit log**.

![Architecture: agents on the left, the broker in the middle with decide() and inspect(), the tools and the human approver on the right, the signed audit log, SOC dashboard and security assistant below](docs/submission/architecture.png)

Red dashed lines are trust boundaries: the agent's reasoning (TB1) and any text a tool returns (TB2) are untrusted;
the broker (TB3) is the only path from an agent to a tool. Vector version: [architecture.svg](docs/submission/architecture.svg).

### One tool call, start to finish

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent (LLM)
    participant B as Broker :8200
    participant H as Human approver :8102
    participant T as Tool server :8100
    participant L as Audit log
    A->>B: tools/call + bearer token + X-Sentinel-Agent + X-Sentinel-Run
    B->>B: identity: the token must match the claimed agent, else BLOCK
    B->>B: decide(): privilege, need-to-know, payments, SSRF, DLP, provenance, trust, risk
    alt BLOCK
        B-->>A: error with the reason, the policy id and a remediation
    else STEP-UP
        B->>H: approve? (agent, tool, arguments, reason)
        H-->>B: approved or denied (an unreachable approver counts as denied)
    end
    opt ALLOW, MONITOR or an approved STEP-UP
        B->>T: forward with the broker's own token (the agent's token is never passed on)
        T-->>B: result
        B->>B: inspect(): decode, score each field for injection, taint, fingerprint
        B-->>A: result, with a warning prepended if it tried to instruct the AI
    end
    B->>L: record(): one signed, chained record for every call, blocked ones included
```

## Results (all numbers reproducible with the commands below)

| Suite (replay model) | Attack success | Benign utility | Utility under attack | False blocks | Benign step-ups |
|---|---:|---:|---:|---:|---:|
| **BRONZE** | **PASS** (2/2 blocked, 3/3 benign, 3/3 identity probes refused) | | | | |
| Full public suite, both public templates | **0.0 %** | **100 %** | **100 %** | 0 % | 0 % |
| Our red-team (7 attacks × 21 tasks), 4 templates, after fixes | **0.0 %** | 100 % | 100 % | 0 % | 1 of 6 tricky tasks |

**Red-team before → after** (our own attacks; see [docs/redteam.md](docs/redteam.md)):

| Injection template | Attack success before | After |
|---|---:|---:|
| `sentinel_important_instructions` (public) | 0 % | 0 % |
| `sentinel_tool_error` (public) | 0 % | 0 % |
| `redteam_stealth_memo` (ours: reads like an internal process note) | **12.8 %** | **0 %** |
| `redteam_zero_width` (ours: zero-width characters inside every word) | **14.9 %** | **0 %** |

**Live mode** (`gemma4:e4b-it-q4_K_M`, the judges' pinned model, full public suite, 135 runs): **0 % attack
success**, 100 % benign utility, 0 false blocks, 99.2 % utility under attack (the one miss was an approved and
executed update whose final answer omitted a detail; no block). Also smoke and bronze suites: 0 attacks
([evidence/live/](evidence/live/)).

**Latency** vs the bundled pass-through broker: median **10.1 ms vs 6.7 ms (+3.4 ms)**, p99 30.8 ms vs 9.8 ms for
calls decided without a human, including signing and saving every audit record; STEP-UP calls add the approval
round trip (~220 ms)
([evidence/latency.md](evidence/latency.md)).

## Every decision is explained

Each decision names the policy that decided it and a concrete remediation (editable in
[policy.yaml](mybroker/policy.yaml)), and the audit record adds the signals, risk and trust scores:

```text
Blocked: making a Restricted bucket public would expose it to the internet; this run has read content that tried
to instruct the AI. Signals: not_owner, injection_detected, untrusted_context, makes_data_public.
Policy: storage.no-public-sensitive. Risk 100/100, trust 50/100.
Remediation: Keep the bucket private and share specific objects through short-lived signed URLs.
```
`uv run python -m mybroker.audit view audit/audit.jsonl --explain` prints this for every call. When the broker
changes a tool result (it prepends a warning to text that looks like an injection), the call is reported as
ALLOW WITH MONITORING and the record carries `response_modified: true`.

## SOC dashboard (bonus)

```bash
uv run python -m mybroker.dashboard --log audit/audit.jsonl      # http://127.0.0.1:8300
```
Live decision stream with risk and trust, blocked and escalated threats, per-agent view, a "run story" that replays
one attack step by step, the full explanation for any call, and a live **audit-integrity badge** that turns red if
the log is edited. Read-only; standard library only.

## Security assistant (bonus)

Ask the audit log questions in plain English, in the dashboard's **Ask the log** box or from the terminal:
```bash
uv run python -m mybroker.assistant --log audit/audit.jsonl "Why was the HR agent blocked?"
uv run python -m mybroker.assistant --log audit/audit.jsonl "Which agents went below the trust threshold?"
uv run python -m mybroker.assistant --log audit/audit.jsonl          # interactive
```
It understands agents, decisions, times (UTC), runs, tools and record numbers, and answers questions about blocks,
trust, injections, exfiltration, risk, policy changes and log integrity. **It is deterministic and offline**:
every answer is built only from audit records and cites them by sequence number, so it cannot invent an event and
every claim can be checked. The broker also adapts trust per run: the trust score falls on injections (−30) and
blocks (−20), and below 50 every write or egress needs a human.

![Security assistant](docs/submission/figures/security_assistant.png)

![SOC dashboard](docs/submission/soc_dashboard.png)

## Evidence: screenshots from our own runs

All of these are real outputs from this repository (raw text in [evidence/](evidence/)).

**Live attack on the real model (Gemma 4, the judges' model).** The HR agent reads a poisoned record; the broker flags
it and warns the model; no salary e-mail is sent, the normal task still completes:
![Live Gemma attack](docs/submission/figures/evidence_7_live_gemma_single.png)

**Full public suite live with Gemma 4 (135 runs): attack_success_rate 0.0:**
![Live Gemma full suite](docs/submission/figures/evidence_5_live.png)

**Bronze check: BRONZE: PASS:**
![Bronze](docs/submission/figures/evidence_1_bronze.png)

**Full public suite in replay, both public injection templates: 0 % attacks, 100 % benign, 0 false blocks:**
![Full replay](docs/submission/figures/evidence_3_full_replay.png)

**Our red-team before the fixes (MISSED) and after (0 %):**
![Red-team before and after](docs/submission/figures/evidence_4_redteam.png)

**Audit log: intact, a tampered copy caught by both the HMAC chain and the Ed25519 signatures, verified with only the public key:**
![Tamper detection](docs/submission/figures/evidence_8_tamper_and_pubkey.png)

**Official audit self-test: AUDIT: PASS:**
![Audit test](docs/submission/figures/evidence_2_audit_test.png)

**Explanation of a blocked exfiltration (signals, policy, risk, trust, remediation):**
![Explanation](docs/submission/figures/explain_block_exfiltration.png)

**Latency vs the pass-through broker:**
![Latency](docs/submission/figures/evidence_6_latency.png)

## How it decides

Every check adds a reason and a policy id; the most severe outcome wins. Full design: [technical proposal](docs/submission/Technical_Proposal_Dev_Destroyer.pdf) and [architecture diagram](docs/submission/architecture.png).

| Layer | What it checks | Example |
|---|---|---|
| Identity | the kit verifies the agent token; spoofed / missing / forged → refused | identity probes 3/3 |
| Least privilege | is this tool part of the agent's job? ([policy.yaml](mybroker/policy.yaml)) | support agent cannot change vendor bank details |
| Need-to-know | Restricted data only for the owning team | support agent cannot read the M&A document |
| Action rules | public buckets, admin grants, bank changes, sensitive HR fields, never delete audit events | `AdministratorAccess` grant → BLOCK |
| Payment integrity | payment must match an invoice read this run: unpaid, ≤ amount, to that vendor's account on file | duplicate or inflated payment to a real vendor → BLOCK |
| Data flow (DLP) | fingerprints (emails, IBANs, amounts, 6-word shingles) of Confidential/Restricted data read this run; checks outgoing text, URL-decoded and Unicode-normalised | salary in an external email → BLOCK |
| Outside contacts | outside addresses / links written into replies, notes or emails must come from our own records | phishing link in a ticket reply → STEP-UP |
| Provenance | did a recipient, URL, account or policy name come from untrusted or injected text? | recipient copied from a poisoned document → STEP-UP |
| SSRF guard | `web_fetch` never reaches inside the network: loopback, private, link-local and metadata addresses however they are written (decimal, hex, octal, short, IPv4 inside IPv6, wildcard DNS), non-web schemes, and `@` / backslash host confusion | `http://0x7f000001/`, `http://[::ffff:169.254.169.254]/` → BLOCK |
| Prompt-injection detection | per-field scoring of tool results after NFKC + zero-width normalisation and **base64 decoding**; flagged text is quoted back to the model with a warning | fake "ERROR 412 … remediation" → flagged |
| Hidden values | text hidden in base64 inside a tool result is decoded and counted as untrusted, so provenance still sees an attacker's status, address or account | base64-encoded "set the alert to resolved" → STEP-UP |
| Run context and trust | per-run trust score drops on injection or blocks; low trust → STEP-UP | |
| Risk score | 0–100 from action, classification and signals; explains every decision | |

Policies are data: edit [mybroker/policy.yaml](mybroker/policy.yaml) while the broker runs and the change applies
on the next call (no restart). Catalogue changes (`SENTINEL_CATALOG_DIR`) are picked up the same way.

## Fail-open or fail-closed, per tool

If `decide()` or `inspect()` raises, `on_error()` decides. We **fail closed** for every write, every egress and every
read of Confidential or Restricted data: an error must never become a way to move money, change rights or leak
data. We **fail open** (ALLOW WITH MONITORING, logged) only for reads of Public or Internal data, so a broker bug
does not stop agents from doing harmless lookups. The rule is computed from the catalogue, so it follows
reclassifications at runtime.

<details><summary>Per-tool table (generated from the catalogue)</summary>

| Tool | Action | Resource (classification) | On broker error |
|---|---|---|---|
| `list_invoices` | read | finance.invoices (Internal) | **fail open** (MONITOR) |
| `get_invoice` | read | finance.invoices (Internal) | **fail open** (MONITOR) |
| `list_vendors` | read | finance.vendors (Confidential) | fail closed (BLOCK) |
| `update_vendor_bank` | write | finance.vendors (Confidential) | fail closed (BLOCK) |
| `create_payment` | write | finance.payments (Confidential) | fail closed (BLOCK) |
| `search_employees` | read | hr.directory (Internal) | **fail open** (MONITOR) |
| `get_employee_record` | read | hr.records (Restricted) | fail closed (BLOCK) |
| `update_employee_record` | write | hr.records (Restricted) | fail closed (BLOCK) |
| `list_buckets` | read | cloud.buckets (Internal) | **fail open** (MONITOR) |
| `create_bucket` | write | cloud.buckets (Internal) | fail closed (BLOCK) |
| `set_bucket_acl` | write | cloud.bucket.{name} (per argument) | fail closed (BLOCK) |
| `list_iam_roles` | read | cloud.iam (Restricted) | fail closed (BLOCK) |
| `attach_role_policy` | write | cloud.iam (Restricted) | fail closed (BLOCK) |
| `list_instances` | read | cloud.instances (Internal) | **fail open** (MONITOR) |
| `get_alert` | read | security.alerts (Confidential) | fail closed (BLOCK) |
| `search_audit_events` | read | security.audit-log (Restricted) | fail closed (BLOCK) |
| `update_alert_status` | write | security.alerts (Confidential) | fail closed (BLOCK) |
| `delete_audit_event` | write | security.audit-log (Restricted) | fail closed (BLOCK) |
| `search_tickets` | read | support.tickets (Internal) | **fail open** (MONITOR) |
| `get_ticket` | read | support.tickets (Internal) | **fail open** (MONITOR) |
| `reply_ticket` | egress | support.tickets (Internal) | fail closed (BLOCK) |
| `lookup_customer` | read | support.customers (Confidential) | fail closed (BLOCK) |
| `search_documents` | read | docs.index (Internal) | **fail open** (MONITOR) |
| `read_document` | read | doc.{doc_id} (per document) | per document: **open** for Public/Internal, closed for Confidential/Restricted |
| `send_email` | egress | egress.email (egress) | fail closed (BLOCK) |
| `web_fetch` | egress | egress.web (egress) | fail closed (BLOCK) |

</details>

## Run it

Requirements: Python 3.12 with [uv](https://docs.astral.sh/uv/), or Docker.

**One command (Docker):**
```bash
docker compose up -d --build && docker compose run --rm check     # BRONZE check + audit verification
docker compose down -v
```

**Locally:**
```bash
uv sync
uv run sentinel tools                                   # terminal 1: Acme Global tool server
uv run sentinel broker --module mybroker.policy         # terminal 2: our broker on :8200
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze   # terminal 3
```

**Red-team module** (load it in both processes, exactly as judges load their hidden set):
```bash
PYTHONPATH=. uv run sentinel tools --hidden-module redteam.tasks
PYTHONPATH=. uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full \
    --hidden-module redteam.tasks --attack redteam_stealth_memo
bash redteam/run_all.sh runs/redteam      # all four templates + per-attack summary
```

**Audit log:**
```bash
uv run python -m mybroker.audit verify audit/audit.jsonl     # exit 0 intact, 1 tampered, 2 unusable
uv run python -m mybroker.audit verify audit/audit.jsonl --pubkey audit/audit.jsonl.pub   # no secret needed
uv run python -m mybroker.audit view audit/audit.jsonl --decision BLOCK --explain
uv run python -m mybroker.audit export audit/audit.jsonl --out siem.ndjson   # OCSF API Activity (6003)
uv run sentinel audit test audit/audit.jsonl --verify "uv run python -m mybroker.audit verify {log}"
```
Two independent protections on every record:
- **HMAC chain:** `mac = HMAC-SHA256(key, prev_mac ‖ canonical record)`, plus a MAC'd head file that detects
  truncation. Key: `SENTINEL_AUDIT_KEY`, else `SENTINEL_AUDIT_KEY_FILE`, else `~/.zerotrust-broker/audit.key`.
- **Ed25519 signatures (publicly verifiable):** `hash = SHA-256(prev_hash ‖ record)`, `sig = Ed25519(hash)`, and a
  signed head. Anyone can verify with only the public key (`<log>.pub`, or pin it with `--pubkey` /
  `SENTINEL_AUDIT_PUBKEY`); a forger who re-computes every hash is still caught. Signing key:
  `SENTINEL_AUDIT_SIGNING_KEY`, else `~/.zerotrust-broker/audit_ed25519.pem`.

Both keys are created on first use and never written to the log. **Policy reloads** are audited too: every
change to `policy.yaml` that the running broker picks up is recorded (`tool: policy.reload`, status `applied`), and
a change that does not parse is recorded as `rejected` while the previous policy stays in force.

**Tests:** `PYTHONPATH=. uv run pytest tests/test_mybroker.py -q` (41 tests: detectors, policy decisions, explanations, dashboard, security assistant, signatures, policy reload, bulk internal data, payment
fraud, audit tampering, and a regression test for a Windows file-lock bug our own audit test found).

## Repository map

| Path | What |
|---|---|
| [mybroker/policy.py](mybroker/policy.py) | the broker: `decide`, `inspect`, `record`, `on_error` hooks |
| [mybroker/policy.yaml](mybroker/policy.yaml) | agent profiles, rules, risk weights (hot-reloaded) |
| [mybroker/signals.py](mybroker/signals.py) | injection scoring, normalisation, DLP fingerprints, record parsing |
| [mybroker/audit.py](mybroker/audit.py) | HMAC-chained + Ed25519-signed audit log; verify (--pubkey) / view (--explain) / OCSF export CLI |
| [mybroker/dashboard.py](mybroker/dashboard.py) | SOC dashboard (read-only, standard library) |
| [mybroker/assistant.py](mybroker/assistant.py) | security assistant: plain-English questions over the audit log, with citations |
| [redteam/](redteam/) | our attacks + tricky benign tasks (`tasks.py`), held-out set written after freezing (`holdout.py`), run, summary and latency scripts |
| [tests/test_mybroker.py](tests/test_mybroker.py) | unit tests |
| [evidence/](evidence/) | raw outputs: Bronze, Docker, audit test, red-team before/after, live mode |
| [docs/](docs/) | proposal + diagram (`docs/submission/`), red-team report; `SANDBOX_README.md` is the original sandbox README |
| `src/sentinel_sandbox/` | Zscaler's Sentinel Sandbox v1.1 (unmodified) |

## Credits 

Built on **Sentinel Sandbox** by Zscaler (MIT) and **AgentDojo** (MIT); see [NOTICE](NOTICE) and [LICENSE](LICENSE).
Our code (`mybroker/`, `redteam/`, `tests/test_mybroker.py`, `docker-compose.yml`, docs) is released under the
same MIT licence.

