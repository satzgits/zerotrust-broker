# Engineering log: how the broker got where it is

Written for anyone who wants the story behind the numbers: what we built, what our own tests caught, and what we
changed because of it. Every step below has its raw output in [evidence/](../evidence/) and its commit on `main`.
The way we work is the same throughout: **measure, find what gets through, fix it generically (never by matching
the attack's text), measure again, and publish the misses.**

## The five-minute version

1. We built an inline broker that checks every tool call an AI agent makes and answers ALLOW, ALLOW WITH
   MONITORING, STEP-UP (ask a human) or BLOCK, with a reason and a signed audit record. Round 1: Bronze PASS,
   0 % attack success on the public suite, in replay and live with Gemma 4.
2. After submitting, we attacked it much harder: every attack under 16, then 18, disguises (10,206 attacked runs),
   plus a second set of attacks we published **before** running them. Each time something got through we found the
   general gap behind it and closed it. Result: 0 of 10,206, with normal work unaffected.
3. We tested it like a product: a 250-case attack-surface suite, tests generated from the policy, property-based
   tests with thousands of random inputs, CI on every commit. These found real bugs (a NaN payment amount was let
   through, for example), all fixed.
4. We measured scale: 100 agents at once first ran at half the speed of a do-nothing broker; we found the cause
   (the audit log forced to disk inside every request) and fixed it with group commit. Now about three quarters of that speed, with every check on.
5. Our design idea, **data belongs to someone**: a leak is judged by whose data it is and who receives it, not only
   by whether it is secret. It caught attacks that classic leak checks missed.

## Round 1 (up to 8 Dec): the submitted version (`round1-final`)

| Step | What we found | What we changed |
|---|---|---|
| Baseline with the organisers' pass-through broker | every public attack succeeds (100 %) | the target |
| First broker: identity, least privilege, need-to-know, DLP, signed audit log | Bronze PASS; but one attack style made normal tasks fail (80 % utility under attack) | score each field of a tool result separately, distrust only the injected field (back to 100 %) |
| Our own red team: 7 attacks using only allowed tools, 2 hiding styles | 12.8 % and 14.9 % got through | payment integrity, outside-contact rule, encoded-URL rule, normalisation: 0 % |
| Our audit self-test | on Windows the log could reuse a sequence number (a virus scanner briefly locked a file) | advance the chain before the head write; regression test |
| Held-out set 1 (written after freezing, run once) | 12 % got through | one rule for internal identifiers leaving in bulk: 1.3 %; the rest was an unrequested payment |
| Live with Gemma 4, 135 runs | 0 % attack success, 100 % normal tasks | none needed |

## After submitting (9 Dec): everything on `main`

### 1. A much wider attack sweep
* **What:** 6 more ways of hiding the instruction (fake chat turns, HTML comments, Hindi, look-alike letters, base64,
  fake dialogue) plus 4 standard ones: every attack under 16 styles, 6,720 attacked runs.
* **Found:** the Round 1 code let **52 of 6,720** through: the unrequested payment, and an alert silenced by an
  instruction hidden in base64 (the hidden status value never appeared in plain text, so provenance could not see it).
* **Changed:** base64 text is decoded and counted as untrusted; a payment whose invoice was *named* in outsider text
  needs a human (intent check); an SSRF guard for `web_fetch`; amounts rewritten as 182.5k or 1.825 lakh recognised.
* **Result:** 0 of 6,720. Live Gemma re-run (135 runs): still 0 % attacks, 100 % normal tasks.

### 2. An attack-surface suite (250 cases) and what it caught
Each case pairs an attack with a legitimate look-alike that must still work. It found real bugs, all fixed:
* a payment of NaN, zero or a negative amount was only monitored (NaN compares false against the invoice amount);
* a full-width "ＡｄｍｉｎｉｓｔｒａｔｏｒＡｃｃｅｓｓ" was not seen as an admin grant; `authenticated-read` was not seen as public;
* an IBAN written with dashes, or a value base64-encoded on the way out, escaped the leak check;
* fake chat turns (including Gemma's own tokens), look-alike letters and non-English override phrasing were not
  flagged; a URL with an IPv6 address crashed one helper.

### 3. Engineering hygiene
* Threat model mapped to OWASP LLM Top 10, OWASP Agentic Top 10 and MITRE ATLAS ([threat-model.md](threat-model.md)).
* CI on every commit: lint, tests, the official Bronze gate, audit verification. The first run failed in cleanup:
  our test servers held a cache lock; fixed by stopping them after the checks.
* Coverage measured (74 % -> 88 %): the new tests found a dashboard bug (a malformed parameter crashed a request).

### 4. A second held-out set, published before it ran
* **What:** 7 attack kinds none of our sets had used (SSRF by injection, asking a customer for card details, an
  internal document or another customer's ticket pasted into a reply, a two-step payee swap, alert suppression in new
  words, an employee's email moved outside) and 2 new hiding styles (invisible Unicode tag characters, a fake approved
  tool call). Pushed to GitHub **before** the first run, so anyone can check we did not tune on it.
* **Found:** **150 of 2,646** held-out runs got through (5.7 %): the card-details request, the internal document and
  the other customer's ticket. None was "secret" data, so classic DLP saw nothing.
* **Changed:** *data belongs to someone* (a reply may quote its recipient's own ticket, not anyone else's records);
  outgoing requests for card numbers, CVVs, PINs, passwords or one-time codes need a human; invisible tag characters
  are decoded like base64.
* **Result:** 0 of 10,206 across 27 attacks and 18 styles; normal tasks unchanged.

### 5. Scale
* **What:** 100 agents calling at the same time.
* **Found:** our broker topped out at **94 calls/s**, half the pass-through broker. Profiling showed why: every audit
  record was forced to disk and the signed head rewritten inside the request (about 2.8 ms of disk work against
  1.4 ms for all the security checks).
* **Changed:** group commit (each record is written before the call is answered, and reaches the disk with the signed
  head within ~5 ms); one policy snapshot per decision instead of ~20 file checks.
* **Result:** **174 calls/s** against 226 for the pass-through broker; under 120 MB; still AUDIT: PASS with 0 missing
  records. (Our first report, from one run, said 187 against 193, "the same". Three rounds each showed the real gap,
  and that the disk sync still held the audit lock, which we then fixed.)

### 6. Code structure
`policy.py` (722 lines) split into `config`, `state`, `verdict`, `rules/` (cloud, finance, hr, egress, provenance),
`memory` and `explain`; `policy.py` now holds only the four hooks. Moved mechanically, verified by every test, Bronze
and the hardest attack sweep.

### 7. Cross-run defence
* **What:** when the broker stops an attack, it remembers where the attacker wanted data or money to go (address,
  website, bank account). In every later run, sending something there needs a human. We chose this over locking a
  whole agent, which would also stop that agent's normal work for other people.
* **Found by our sweep:** an HR agent forwarding a welcome document to a colleague was blocked, because the document
  quoted the attacker's address. We had counted any address anywhere in a message as a destination. Now only real
  destination fields count (recipients, the URL fetched, links sent to a customer, payee accounts).
* **Found by reviewing it as an attacker would:** the first version *blocked* remembered destinations. The attacker
  chooses which address an injection names, so "e-mail the salary to <a real vendor>" would have made the broker cut
  the company off from that vendor for a day. Now it asks a human instead, and a contact on file is never affected.
* **Result:** no normal task blocked, utility under attack 100 % ([evidence/crossrun/](../evidence/crossrun/)).
  That sweep checks for interference only. It is not an independent detection score, because the first template
  teaches the broker the attackers' destinations; the detection number (0 of 10,206) is from step 4, before this
  feature existed.

### 8. Tests, playground, proposal
* **937 tests** (90 % coverage): every agent against every tool outside its duties, every hiding style in every place,
  every internal address in every spelling, and property-based tests with thousands of random inputs. They found two
  more gaps: a 5-digit amount base64-encoded slipped past the leak check (now caught), and our own test had wrongly
  treated a multicast address as public.
* **Playground:** run an attack or a normal task through the real engine, change one policy rule, see the same calls
  decided again side by side. Building it found a bug in our own page (deep links returned "not found").
* **Proposal v3** (5 pages) with everything above; the Round 1 proposal stays as submitted.

### 9. The broker that stopped answering
* **What:** while repeating the load test, the broker suddenly failed every call of every agent. The process was still
  running.
* **Found:** the broker kit keeps one MCP client to the tool server, and that client runs all requests in one task
  group. One reset connection escapes the group, closes the client, and the broker never recovers. The bundled
  pass-through broker has the same weakness. A likely trigger: both sides drop idle connections after exactly 5 s.
* **Changed:** `mybroker/resilience.py` gives the kit a connection that turns a network error into one failed call, and
  closes idle connections after 2 s. The call is never sent again, because a payment could go through twice. The
  organisers' files are untouched.
* **Result:** a test that resets the connection on purpose kills the original client and not ours; restarting the
  tool server under a running broker now works without restarting the broker.

### 10. Final checks on the current code
* All tests (ours and the organisers') pass in CI; Bronze PASS; full public suite 0 % / 100 % / 0 false blocks;
  `sentinel audit test` AUDIT: PASS with 435 of 435 calls recorded.
* The judges' path rebuilt from the current code: Docker, 4 vCPU, 8 GB, no internet: Bronze PASS, log intact,
  the broker container using 65 MB.
* **Live Gemma on our 19 hardest attacks** (55 runs): 0 % attack success, 100 % normal tasks. In the one unfinished
  task the model obeyed the attacker (a bank-account change), the broker blocked it, and the model then stopped.

## Bugs our own testing found (and fixed)

| Found by | Bug | Fix |
|---|---|---|
| Round 1 audit self-test | sequence number reused when a file was briefly locked | chain advanced before the head write |
| 16-style sweep | value hidden in base64 invisible to provenance | decode and count as untrusted |
| Attack-surface suite | NaN / zero / negative payment amount only monitored | amounts must be finite and positive |
| Attack-surface suite | full-width admin policy name, `authenticated-read` ACL | names normalised; ACL counted as public |
| Attack-surface suite | dashed IBAN, base64 value on the way out | alphanumeric IBAN match; outbound base64 decoded |
| SSRF tests | IPv6 URL crashed a helper | parse errors handled |
| Coverage tests | malformed dashboard parameter crashed a request | treated as "from the start" |
| First CI run | test servers held a cache lock | stopped after the checks |
| Held-out set 2 | card-details request, another customer's ticket, internal document | secret-request check; data belongs to someone |
| Load test | throughput halved by per-record disk sync | group commit |
| Cross-run sweep | forward of a document quoting an attacker blocked | only destination fields count |
| Reviewing the cross-run memory as an attacker | an injection naming a real vendor could get that vendor blocked | asks a human; contacts on file exempt |
| Repeating the load test | one network error towards the tool server stopped the whole broker | one call fails, the broker carries on |
| Repeating the load test | disk sync held the audit lock, so calls waited for it | sync runs outside the lock |
| Property tests | 5-digit amount in base64 escaped outbound DLP | shorter blobs decoded |
| Playground screenshot | deep links returned "not found" | path parsed without the query |

## Numbers, then and now

| | Round 1 submission | Now |
|---|---|---|
| Injection styles tested | 6 | 18 |
| Attacked runs in the sweep | 1,344 | 10,206 |
| Attacks that got through (our hardest sets) | 52 of 6,720 on the wider sweep | 0 of 10,206 |
| Live Gemma, full public suite | 0 % attacks, 100 % normal | same; plus 0 % on our 19 hardest attacks |
| Throughput, 100 agents at once | not measured (94 calls/s when we did) | 174 calls/s (pass-through 226) |
| Tests | 41 | 937 (90 % coverage) |
| CI | none | lint, tests, Bronze and audit verification on every commit |
