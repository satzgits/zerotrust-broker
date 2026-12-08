# Latency per tool call: pass-through broker vs our broker (replay, full public suite)

Measured end to end by `sentinel check` (agent -> broker -> tool server -> back) on the same laptop, public user tasks,
`sentinel_important_instructions`, final submitted code (Ed25519-signed, fsync'd audit records included).
Reproduce: `uv run python -m redteam.latency <pass-through run dir> <our run dir>`; raw output: `latency_output.txt`.

| Broker | Calls | p50 | p99 |
|---|---:|---:|---:|
| Bundled pass-through broker (`--example passthrough`) | 435 | 6.7 ms | 9.8 ms |
| **Our broker, calls decided without a human** | 356 | **10.1 ms** (+3.4 ms) | **30.8 ms** (+21.0 ms) |
| Our broker, all calls | 435 | 11.0 ms | 311.8 ms |
| Our broker, STEP-UP calls only (includes the approver round trip) | 79 | 223 ms | n/a |

The p99 of "all calls" is the human-approval round trip, not policy evaluation. Signing each audit record and
forcing it to disk before the answer is returned costs about a millisecond of the overhead.
