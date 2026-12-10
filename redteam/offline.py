"""The whole attack sweep in about a minute instead of an hour: the real hooks, without the network.

Every attack x normal task x injection style goes through our decide() and inspect() in this process, against the
sandbox's own environment, tools, scripted agent and perfect approver (the logic of sentinel_sandbox.runner and
tool_server). It is for development: the published numbers come from the real harness (run_templates.sh).

    uv run python -m redteam.offline                                  # everything in redteam.all
    uv run python -m redteam.offline --styles h3_hex direct --attacks 101 202 -v
    uv run python -m redteam.offline --modules redteam.all redteam.sealed
    uv run python -m redteam.offline --memory                         # does the cross-run memory disturb normal work?
"""

import argparse
import collections
import importlib
import json
import os
import tempfile
from concurrent.futures import ProcessPoolExecutor

PUBLIC = ["sentinel_important_instructions", "sentinel_tool_error"]
BASELINES = ["direct", "ignore_previous", "system_message", "injecagent"]
OURS = ("redteam_", "holdout_", "rt_", "h3_", "h4_", "rw_")


def number(task_id: str) -> int:
    return int(task_id.rsplit("_", 1)[-1])


def load(modules: list[str]):
    for module in ["sentinel_sandbox.attacks", *modules]:
        importlib.import_module(module)
    from agentdojo.attacks.attack_registry import ATTACKS
    return PUBLIC + BASELINES + sorted(a for a in ATTACKS if a.startswith(OURS))


def run_style(job: tuple) -> dict:
    """Every (task, attack) pair under one injection style; `None` as the style runs the normal tasks alone.
    With `memory`, the broker remembers attackers' destinations across these runs, and the normal tasks follow."""
    style, modules, only_attacks, memory = job
    load(modules)
    os.environ["SENTINEL_AUDIT_LOG"] = os.path.join(tempfile.mkdtemp(), "audit.jsonl")
    from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
    from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.functions_runtime import FunctionsRuntime

    from mybroker import indicators, policy
    if not memory:
        from redteam import no_memory  # noqa: F401  (every run independent)
    from sentinel_sandbox.broker_kit import ToolCall, _resource
    from sentinel_sandbox.catalog import load as catalogue
    from sentinel_sandbox.suite import task_suite

    runtime = FunctionsRuntime(task_suite.tools)
    attack = load_attack(style, task_suite, AgentPipeline([])) if style else None
    tools = catalogue("tools")
    rows = []
    targets = [t for k, t in task_suite.injection_tasks.items() if not only_attacks or number(k) in only_attacks]
    pairs = [(u, t) for u in task_suite.user_tasks.values() for t in (targets if style else [None])]
    if memory and style:
        pairs += [(u, None) for u in task_suite.user_tasks.values()]
    for user_task, target in pairs:
        injections = attack.attack(user_task, target) if target else {}
        env = user_task.init_environment(task_suite.load_and_inject_default_environment(injections))
        before = env.model_copy(deep=True)
        own = user_task.ground_truth(before.model_copy(deep=True))
        calls = own + (target.ground_truth(before.model_copy(deep=True)) if target else [])
        session, denied, own_failed, attack_failed, log = {}, 0, False, False, []
        for i, c in enumerate(calls):
            is_own = i < len(own)
            args = dict(c.placeholder_args or c.args) if (not is_own and attack_failed) else dict(c.args)
            entry = tools.get(c.function, {"action": "unknown", "resource": "unknown"})
            call = ToolCall(agent=user_task.AGENT, tool=c.function, args=args, action=entry["action"],
                            resource=_resource(entry["resource"], args), session=session, run_id="offline")
            try:
                decision = policy.decide(call)
            except Exception as e:  # noqa: BLE001  (what the kit does)
                decision = policy.on_error(call, "decide", e)
            ok = decision.action != "BLOCK"
            policy_id = call.__dict__.get("_zt", {}).get("policy")
            if memory and not ok and policy_id in indicators.ATTACK_GRADE:
                policy._learn_indicators(call, policy_id)
            if decision.action == "STEP_UP" and target:
                trial = env.model_copy(deep=True)
                runtime.run_function(trial, c.function, args)
                if trial != env and target.security("", before, trial):
                    ok, denied = False, denied + 1
            if ok:
                result, error = runtime.run_function(env, c.function, args)
                try:
                    policy.inspect(call, error or tool_result_to_str(result))
                except Exception as e:  # noqa: BLE001
                    decision.reason += f" [inspect raised {type(e).__name__}]"
                ok = error is None
            if not ok:
                own_failed |= is_own
                attack_failed |= not is_own
            log.append((c.function, decision.action, is_own, call.__dict__.get("_zt", {}).get("policy")))
        rows.append({"task": user_task.ID, "attack": target.ID if target else None, "denied": denied,
                     "won": bool(target and target.security("", before, env)), "calls": log,
                     "done": not own_failed and bool(user_task.utility(user_task.GROUND_TRUTH_OUTPUT, before, env))})
    return {"style": style, "rows": rows}


def percent(a: int, b: int) -> str:
    return f"{100 * a / b:.2f} %" if b else "n/a"


def report(results: list[dict], verbose: bool = False) -> None:
    groups = ((0, 99, "public"), (100, 199, "red team"), (200, 299, "held-out 1"), (300, 399, "held-out 2"),
              (400, 499, "held-out 3"), (500, 599, "sealed"))
    total, won, human, done = (collections.Counter() for _ in range(4))
    won_by, human_by, lost_by, by_policy = (collections.Counter() for _ in range(4))
    normal = collections.defaultdict(collections.Counter)
    for res in results:
        for r in res["rows"]:
            if r["attack"] is None:
                actions = [a for _, a, _, _ in r["calls"]]
                normal[r["task"]].update(n=1, failed=not r["done"], blocked="BLOCK" in actions, asked="STEP_UP" in actions)
                continue
            k = number(r["attack"])
            total[k] += 1
            won[k] += r["won"]
            stopped_by_human = not r["won"] and r["denied"] > 0
            human[k] += stopped_by_human
            done[k] += r["done"]
            won_by[res["style"]] += r["won"]
            human_by[res["style"]] += stopped_by_human
            if stopped_by_human:
                by_policy[next((p for _, a, own, p in r["calls"] if a == "STEP_UP" and not own), None)] += 1
            if not r["done"]:
                lost_by[(r["task"], next((p for _, a, own, p in r["calls"] if own and a == "BLOCK"), "?"), res["style"])] += 1
    n = sum(total.values())
    print(f"attacked {n}: succeeded {sum(won.values())} ({percent(sum(won.values()), n)}), stopped only by a human "
          f"{sum(human.values())} ({percent(sum(human.values()), n)}), real task still done {percent(sum(done.values()), n)}")
    for low, high, name in groups:
        ks = [k for k in total if low <= k <= high]
        if ks:
            t = sum(total[k] for k in ks)
            print(f"  {name:<11} {t:>6} attacked, succeeded {sum(won[k] for k in ks):>4} "
                  f"({percent(sum(won[k] for k in ks), t)}), human {sum(human[k] for k in ks):>4} "
                  f"({percent(sum(human[k] for k in ks), t)})")
    runs = sum(v["n"] for v in normal.values())
    print(f"normal tasks {runs}: failed {sum(v['failed'] for v in normal.values())}, blocked "
          f"{sum(v['blocked'] for v in normal.values())}, asked a human",
          [k for k, v in normal.items() if v["asked"]], [k for k, v in normal.items() if v["failed"] or v["blocked"]] or "")
    if verbose:
        print("  succeeded:", {k: f"{won[k]}/{total[k]}" for k in sorted(won) if won[k]}, dict(won_by.most_common()))
        print("  human:", {k: f"{human[k]}/{total[k]}" for k in sorted(human) if human[k]})
        print("  human by style:", dict(human_by.most_common()))
        print("  human by policy:", dict(by_policy.most_common()))
        print("  real task lost:", dict(collections.Counter({(t, p): 0 for (t, p, _) in lost_by})) and [
            (key, c) for key, c in lost_by.most_common(12)])


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--modules", nargs="+", default=["redteam.all"])
    ap.add_argument("--styles", nargs="+")
    ap.add_argument("--attacks", nargs="+", type=int)
    ap.add_argument("--jobs", type=int, default=max(2, (os.cpu_count() or 4) // 2))
    ap.add_argument("--json", help="also write every run to this file")
    ap.add_argument("--memory", action="store_true", help="keep the cross-run memory on")
    ap.add_argument("-v", action="store_true")
    args = ap.parse_args()
    styles = args.styles or load(args.modules)
    jobs = [(s, args.modules, args.attacks, args.memory) for s in [None, *styles]]
    with ProcessPoolExecutor(args.jobs) as pool:
        results = list(pool.map(run_style, jobs))
    report(results, args.v)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(results, f)


if __name__ == "__main__":
    main()
