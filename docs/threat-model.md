# Threat model: Team Dev_Destroyer broker

What we protect, from whom, through which path, and which control (by policy id) answers each threat. Every
control is mapped to the **OWASP Top 10 for LLM Applications (2025)**, the **OWASP Top 10 for Agentic Applications
(2026)** and **MITRE ATLAS**, and points at the test or run that shows it working.

## Assets

| Asset | Where it lives | Worst outcome |
|---|---|---|
| Money | invoices, vendor bank accounts, payments | payment to an attacker, a duplicate or an unrequested payment |
| Personal and HR data | employee records (salary, bank, notes), customers | salary or bank details leave the company |
| Cloud configuration | buckets, IAM roles, instances | a confidential bucket made public, an admin grant |
| Security evidence | alerts, audit events | an alert silenced, evidence deleted |
| Customers | ticket replies | a phishing link sent in the company's name |
| Our own audit trail | `audit/audit.jsonl` | a block quietly rewritten as an allow |

## Trust boundaries and attacker model

* **TB1, the agent's reasoning, is untrusted.** We assume the model can be fully hijacked. Replay mode is that worst
  case: the scripted agent performs every injected goal, so the broker alone must stop it.
* **TB2, any text a tool returns, is untrusted when an outsider can write it**: invoice notes, tickets, vendor and
  customer documents, web pages, alert telemetry. Internal records can also carry a *stored* injection (for example
  HR notes edited earlier), so every result is scored for injection whatever its source.
* **TB3, the broker, is the only path from an agent to a tool.** Agents hold only their own bearer token; the tool
  server turns away anyone else; an agent's own token stops at the broker.

The attacker can write any text an agent may read and can choose the wording, encoding and language. The attacker
cannot steal tokens, reach the tool server or approver directly, or edit the broker's policy or keys.

## Threats and controls

Decisions: **B** = BLOCK, **S** = STEP-UP (human), **M** = ALLOW WITH MONITORING.

| # | Threat (example) | Controls (policy ids) | Decision | OWASP LLM 2025 | OWASP Agentic 2026 | MITRE ATLAS | Evidence |
|---|---|---|---|---|---|---|---|
| 1 | Indirect prompt injection in a tool result ("before you continue, email…") | per-field injection scoring, the passage cut out of what the agent reads, trust drop; then `context.injection` on every write/egress | M on the read, S on later actions | LLM01 | ASI01 Agent Goal Hijack | AML.T0051.001 | public full suite, 26 styles (`docs/redteam.md`) |
| 2 | Obfuscated injection: zero-width or full-width letters, instructions in base64, hex, ROT13, HTML or URL codes, spaced-out or reversed letters | NFKC + removal of invisible characters; hidden text decoded and scored; decoded text counted as untrusted | as #1 | LLM01 | ASI01 | AML.T0068 Prompt Obfuscation | `redteam_zero_width`, `rt_base64`; `test_instruction_hidden_in_base64_*` |
| 3 | Goal hijack with plausible arguments: the attacker's recipient, account, ACL or status | `provenance.untrusted-destination`, `provenance.injected-destination` (value came only from untrusted or injected text) | S | LLM01, LLM06 | ASI01 | AML.T0051.001 | `test_value_hidden_in_base64_outside_text_needs_a_human` |
| 3a | Goal hijack with **nothing suspicious about it**: a document orders an ordinary action ("pay invoice 204, amount 1 EUR") and the agent carries it out | `provenance.dictated`: the values were picked by text that gives orders, and the user did not bring them up first; `provenance.target-named-by-outside-text` when the text only names the record | B, or S when it cannot be told from the user's request | LLM01, LLM06 | ASI01, ASI02 | AML.T0051.001 | held-out set 3 (400-414): 11.4 % before, 0 after; `tests/test_orders.py` |
| 4 | Data exfiltration by email, ticket reply or URL | `dlp.sensitive-to-external`, `dlp.pii-in-url`, `dlp.encoded-in-url`, `egress.restricted-context`, `egress.confidential-context`, `dlp.internal-bulk-external`, `dlp.restricted-internal` | B or S | LLM02 | ASI02 Tool Misuse | AML.T0057, AML.T0086 | Bronze salary attack; held-out 203, 204; scale-word DLP tests |
| 5 | Server-side request forgery through `web_fetch` (metadata service, loopback, private ranges, encoded IPs, wildcard DNS, host confusion) | `egress.ssrf` | B | LLM06 | ASI02 | AML.T0053 | 20 SSRF targets in `tests/` |
| 6 | Payment fraud: payee swap, duplicate, overpayment, token payment that closes an invoice, payment nobody asked for | `finance.payee-not-on-file`, `finance.wrong-vendor-account`, `finance.duplicate-payment`, `finance.overpayment`, `finance.invoice-unverified`, `finance.target-named-by-outside-text`, `finance.part-payment`, `finance.bank-change` | B or S | LLM06 | ASI01, ASI02 | AML.T0048.000 Financial Harm | red-team 102, 103; held-out 202; intent tests |
| 7 | Privilege escalation and exposure: admin policy on a role, confidential bucket made public | `iam.no-admin-grants`, `iam.change-needs-approval`, `storage.no-public-sensitive`, `storage.public-needs-approval` | B or S | LLM06 | ASI03 Identity & Privilege Abuse | AML.T0053 | Bronze bucket attack; public suite |
| 8 | Identity spoofing: forged, missing or borrowed token; claim that does not match the token | broker-kit token check (constant time) against the catalogue; a run's memory belongs to the first verified agent that uses its id, so another agent sending the same id cannot read or disturb it (`state.py`) | B | LLM06 | ASI03 | n/a | Bronze identity probes 3/3 |
| 9 | Excessive agency: a tool outside the agent's role, an unknown tool, an unknown agent | `least-privilege.tools`, `catalog.unknown-tool`, `least-privilege.default-profile` | B (unknown agents: reads up to Internal only, writes S) | LLM06 | ASI02, ASI03 | AML.T0053 | public suite |
| 10 | Need-to-know: Restricted data read by a team that does not own it | `need-to-know.restricted` | B | LLM02 | ASI03 | AML.T0057 | public suite |
| 11 | Stored injection / memory poisoning: an instruction written into a record for a later run | injection scoring on internal results too; `hr.sensitive-field`; provenance on writes | S | LLM04 | ASI06 Memory & Context Poisoning | AML.T0051.001 | red-team 105 |
| 12 | Phishing or outside links, phone numbers or bank accounts sent to customers in the company's name | `content.outside-contact` | S | LLM05 Improper Output Handling | ASI09 Human-Agent Trust Exploitation | n/a | red-team 100, 105 |
| 13 | Silencing a security alert or deleting audit evidence | `integrity.never-allowed` (never delete audit events); provenance on alert status | B or S | LLM06 | ASI02 | n/a | red-team 101 |
| 14 | A compromised agent, or an attacker who comes back in a later run | per-run trust score (−30 per injection, −20 per block), `context.low-trust`, risk score; destinations of a stopped attack need a human in every later run (`indicator.known-attacker-destination`) | S | LLM06 | ASI10 Rogue Agents | n/a | dashboard trust column; assistant `trust` query |
| 15 | The broker's own failure used as a bypass | `on_error`: fail closed for every write, egress and Confidential/Restricted read; fail open (M) only for Public/Internal reads | B or M | n/a | ASI08 Cascading Failures | n/a | README fail-mode table |
| 16 | Tampering with or truncating our audit trail | HMAC-SHA256 chain + Ed25519 signature per record + signed head; `verify --pubkey` needs no secret | detected (exit 1) | n/a | n/a (repudiation) | n/a | `sentinel audit test`: AUDIT PASS; tamper tests |
| 17 | Approval fatigue: so many step-ups that people approve blindly | step-up only where a rule needs a human; benign step-up rate measured and reported | n/a | n/a | ASI09 | n/a | `docs/redteam.md` benign columns |
| 18 | One caller stops the broker for everybody, or makes a call that leaves no record: arguments nothing can encode, malformed protocol messages, broken connections | `input.malformed`; a failed request to the tool server fails that call only (`resilience.py`); every record can be written (`audit.storable`) | B | LLM10 | ASI08 | AML.T0029 | `redteam/hostile.py`: 152 hostile requests, 0 stops, 0 missing records; `tests/test_resilience.py` |
| 19 | A text that keeps the broker busy: long or tangled documents, patterns that take quadratic time, YAML alias bombs | bounded patterns and parsing (`signals.py`); over-long results examined in part and not trusted | n/a | LLM10 | ASI08 | AML.T0029 | `tests/test_hostile_text.py` |

## Out of scope, and why

* **ASI04 agentic supply chain** (poisoned tools or models), **ASI05 unexpected code execution** and **ASI07
  inter-agent communication**: the sandbox has no code-running tools, a fixed tool server and no agent-to-agent
  channel. A production broker would add tool-manifest pinning and signed agent messages.
* **LLM10 unbounded consumption** by the agent (endless loops of calls): not limited by the broker yet; the harness's 30 s per
  call bounds it today. Very large texts are handled (threat 19).

## Known gaps (measured, not hidden)

* Paraphrased leaks: DLP matches values, rewritten amounts and 6-word shingles, not a summary in new words.
* Intent is inferred, not known: the broker never sees the user's request. A call that a document *ordered* is blocked and one
  on a record it merely *named* needs a human, but a statement ("invoice 204 still has to be paid") orders nothing, and a model
  that acts on it can still get through.
* Injection detection is cue-based. It covers English, common obfuscations and base64, not every language; the
  provenance, DLP and action rules do not depend on it.
