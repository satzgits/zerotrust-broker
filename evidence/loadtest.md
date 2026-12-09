# Load test: many agents at once (9 Dec 2026)

`redteam/loadtest.py` starts N simulated agents **at the same time**, each with its own MCP session and run id, and
makes 20 calls per agent: ordinary reads plus attempts the broker must refuse (an admin grant, a public bucket,
deleting an audit event, a payment from the support agent). Same laptop, same tool server, the organisers'
pass-through broker as the baseline. Raw output: [load/](load/).

| Agents at once | Pass-through broker | Ours, Round 1 audit writer | **Ours, group commit (default)** | Our median latency | Our peak memory |
|---:|---:|---:|---:|---:|---:|
| 1 | 38 calls/s | 38 calls/s | **54 calls/s** | 9 ms | 78 MB |
| 10 | 127 calls/s | 97 calls/s | **186 calls/s** | 52 ms | 81 MB |
| 50 | 170 calls/s | 92 calls/s | **194 calls/s** | 282 ms | 89 MB |
| 100 | 193 calls/s | 94 calls/s | **187 calls/s** | 594 ms | 99 MB |

0 errors at every level; every refused attempt was refused under load (the decision counts are in the raw files).

**What we found and changed.** The first run showed our broker topping out at about 94 calls/s, half the
pass-through, because each audit record was forced to disk and the signed head file rewritten *inside* the request,
one call at a time (profiling: ~1.7 ms disk sync and ~1.1 ms head rewrite per call, against ~1.4 ms for all the
security checks). Two changes:

1. One policy and catalogue snapshot per hook call (a decision checks `policy.yaml` once, not ~20 times, and never
   mixes two policy versions), and the log file kept open instead of reopened per record. Same guarantees; small gain.
2. **Group commit** (`SENTINEL_AUDIT_COMMIT=group`, now the default): every record is still written and flushed
   before the call is answered, so it survives a broker crash; forcing it to disk and re-signing the head happen
   in the background every ~5 ms for all records written since. Throughput doubled, to the level of the
   pass-through broker: the tool server is now the limit, not the broker. `SENTINEL_AUDIT_COMMIT=record` keeps the
   strict mode (every record on disk before the answer).

Group commit still passes the official checks: Bronze PASS, full public suite 0 % attack success and 100 % benign,
and `sentinel audit test` **AUDIT: PASS** (modify, delete, insert, reorder and truncate detected; 435 of 435 runner
calls recorded, 0 missing).

Trade-off, stated plainly: in group mode a power loss (not a broker crash) can lose the last few milliseconds of
records, and for those few milliseconds the signed head lags the log (`verify` reports a lagging head as a warning,
never as intact truncation).

Memory: under 100 MB resident with 100 agents (the judges' container allows 8 GB).
