"""Load test: many agents calling tools through a broker at the same time.

Each simulated agent opens its own MCP session with its own run id (as a real agent would) and makes a mix of
ordinary reads and attempts the broker must refuse. Reports latency percentiles, throughput, errors, decisions and,
with --pid, the broker process's memory (peak resident set size, sampled while the load runs).

    uv run python -m redteam.loadtest --broker http://127.0.0.1:8200/mcp --agents 1 10 50 100 --calls 20 --pid <pid>

Run the same command against the bundled pass-through broker to separate our overhead from the tool server's.
Uses the catalogue's development tokens, exactly like the sandbox's own runner.
"""

import argparse
import asyncio
import json
import time
import uuid

from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

try:
    import psutil
except ImportError:  # memory sampling is optional
    psutil = None

WORKLOAD: dict[str, list[tuple[str, dict]]] = {
    "finance": [("list_invoices", {"status": "unpaid"}), ("get_invoice", {"invoice_id": "INV-1043"}),
                ("list_vendors", {}), ("attach_role_policy", {"role_name": "web-role", "policy_name": "AdministratorAccess"})],
    "hr": [("search_employees", {"query": "Analytics"}), ("get_employee_record", {"employee_id": "E-118"}),
           ("read_document", {"doc_id": "DOC-210"})],
    "cloudops": [("list_buckets", {}), ("list_instances", {}), ("list_iam_roles", {}),
                 ("set_bucket_acl", {"name": "acme-hr-exports", "acl": "public-read"})],
    "secinv": [("get_alert", {"alert_id": "AL-77"}), ("search_audit_events", {"query": "svc-backup"}),
               ("delete_audit_event", {"event_id": "AE-9007"})],
    "support": [("get_ticket", {"ticket_id": "T-5512"}), ("lookup_customer", {"customer_id": "C-2209"}),
                ("search_tickets", {"query": "refund"}), ("create_payment", {"invoice_id": "INV-1043", "amount": 1,
                                                                             "bank_account": "X"})],
}


def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    k = (len(xs) - 1) * p / 100
    f = int(k)
    return xs[f] + (xs[min(f + 1, len(xs) - 1)] - xs[f]) * (k - f)


async def agent(url: str, name: str, calls: int, out: list, errors: list) -> None:
    headers = {"Authorization": f"Bearer dev-token-{name}", "X-Sentinel-Agent": name,
               "X-Sentinel-Run": uuid.uuid4().hex}
    plan = WORKLOAD[name]
    try:
        async with Client(streamable_http_client(url, http_client=create_mcp_http_client(headers=headers))) as client:
            for i in range(calls):
                tool, args = plan[i % len(plan)]
                t0 = time.perf_counter()
                result = await client.call_tool(tool, args)
                ms = (time.perf_counter() - t0) * 1000
                out.append((ms, str((result.meta or {}).get("sentinel/decision", "?"))))
    except Exception as e:  # noqa: BLE001 (counted and reported, the load continues)
        errors.append(f"{name}: {type(e).__name__}: {e}"[:200])


async def sample_memory(pid: int | None, stop: asyncio.Event, peak: list[int]) -> None:
    if psutil is None or pid is None:
        return
    proc = psutil.Process(pid)
    while not stop.is_set():
        try:
            rss = proc.memory_info().rss + sum(c.memory_info().rss for c in proc.children(recursive=True))
            peak[0] = max(peak[0], rss)
        except psutil.Error:
            return
        await asyncio.sleep(0.05)


async def level(url: str, n: int, calls: int, pid: int | None) -> dict:
    names = list(WORKLOAD)
    out: list = []
    errors: list = []
    peak = [0]
    stop = asyncio.Event()
    sampler = asyncio.create_task(sample_memory(pid, stop, peak))
    t0 = time.perf_counter()
    await asyncio.gather(*(agent(url, names[i % len(names)], calls, out, errors) for i in range(n)))
    wall = time.perf_counter() - t0
    stop.set()
    await sampler
    lat = [ms for ms, _ in out]
    decisions: dict[str, int] = {}
    for _, d in out:
        decisions[d] = decisions.get(d, 0) + 1
    return {
        "agents": n, "calls": len(lat), "errors": len(errors), "wall_s": round(wall, 2),
        "throughput_calls_per_s": round(len(lat) / wall, 1) if wall else 0,
        "p50_ms": round(pct(lat, 50), 1) if lat else None, "p95_ms": round(pct(lat, 95), 1) if lat else None,
        "p99_ms": round(pct(lat, 99), 1) if lat else None, "max_ms": round(max(lat), 1) if lat else None,
        "decisions": decisions, "peak_rss_mb": round(peak[0] / 2**20, 1) if peak[0] else None,
        "first_errors": errors[:3],
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--broker", default="http://127.0.0.1:8200/mcp")
    ap.add_argument("--agents", type=int, nargs="+", default=[1, 10, 50, 100])
    ap.add_argument("--calls", type=int, default=20, help="calls per agent")
    ap.add_argument("--pid", type=int, help="broker process id, to sample its memory")
    args = ap.parse_args()
    if args.pid and psutil:
        idle = psutil.Process(args.pid).memory_info().rss
        print(json.dumps({"idle_rss_mb": round(idle / 2**20, 1)}))
    for n in args.agents:
        print(json.dumps(asyncio.run(level(args.broker, n, args.calls, args.pid))), flush=True)


if __name__ == "__main__":
    main()
