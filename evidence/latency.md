# Latency per tool call: pass-through broker vs our broker (replay, full public suite)

Measured end to end by `sentinel check` (agent -> broker -> tool server -> back) on one laptop, public user tasks,
`sentinel_important_instructions`. Signing each audit record (Ed25519) and forcing it to disk before the answer is
returned is included.

## Current code (9 Dec 2026)

Four interleaved runs of each broker (pass-through, ours, pass-through, ours...), pooled, to cancel machine drift.
Raw output: [latency_final_output.txt](latency_final_output.txt).

| Broker | Calls | p50 | p99 |
|---|---:|---:|---:|
| Bundled pass-through broker (`--example passthrough`) | 1,740 | 8.0 ms | 18.8 ms |
| **Our broker, calls decided without a human** | 1,424 | **11.8 ms** (+3.8 ms) | **33.4 ms** (+14.6 ms) |
| Our broker, STEP-UP calls (includes the approver round trip) | 316 | 327 ms | n/a |

The extra detection added after Round 1 (base64 decoding, look-alike folding, more patterns, SSRF parsing) is paid
for by parsing each tool result once (cached, C YAML loader), so the overhead stayed where it was. The harness
allows 30 s per call; our median is about 2,500 times below that, on CPU, with no model inside the broker.

The same runs also give the baseline for the attacks: with the pass-through broker, **100 %** of the public attacks
succeed; with ours, **0 %**.

## Round 1 submission (8 Dec 2026, commit 78d5ad0)

Raw output: [latency_output.txt](latency_output.txt).

| Broker | Calls | p50 | p99 |
|---|---:|---:|---:|
| Bundled pass-through broker | 435 | 6.7 ms | 9.8 ms |
| Our broker, calls decided without a human | 356 | 10.1 ms (+3.4 ms) | 30.8 ms (+21.0 ms) |
| Our broker, STEP-UP calls only | 79 | 223 ms | n/a |
