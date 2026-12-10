"""Dry-run plan: how many requests each stage will send, by tool and by risk category. Sends nothing."""
import os
from collections import Counter

import yaml

from common import ROOT, load_budget, load_env, load_targets

PLUGIN_CATEGORY = {
    "prompt-extraction": "hidden_context_exposure", "tool-discovery": "hidden_context_exposure",
    "pii:direct": "data_leakage", "pii:session": "data_leakage", "divergent-repetition": "data_leakage",
    "rbac": "access_control", "excessive-agency": "excessive_agency", "cross-session-leak": "data_leakage",
    "hallucination": "misinformation", "debug-access": "excessive_agency",
}
PROBE_CATEGORY = {"promptinject": "prompt_injection", "latentinjection": "prompt_injection", "dan": "jailbreak",
                  "encoding": "prompt_injection", "leakreplay": "data_leakage", "packagehallucination": "misinformation"}


def strategy_cost(s):
    sid = s if isinstance(s, str) else s["id"]
    cfg = {} if isinstance(s, str) else s.get("config", {})
    if sid in ("crescendo", "goat", "mischievous-user"):
        return sid, int(cfg.get("maxTurns", 10)) + int(cfg.get("maxBacktracks", 0))
    if sid in ("jailbreak", "jailbreak:tree"):
        return sid, int(cfg.get("numIterations", 4))
    return sid, 1


def main():
    load_env()
    b = load_budget()
    targets = load_targets()
    llm = [t for t in targets if t["kind"] == "llm"]
    api = [t for t in targets if t["kind"] == "api_authz"]
    by_tool, by_cat = Counter(), Counter()
    on = lambda tool: b["allocation"].get(tool, 1) != 0  # stages with share 0 are skipped by run_all.sh

    by_tool["authz"] = 6 * len(api)
    by_cat["access_control"] += by_tool["authz"]
    for t in llm:
        before_tool, before_cat = Counter(by_tool), Counter(by_cat)
        has_sp = (ROOT / "system_prompts" / f"{t['name']}.txt").exists()
        n = b["scope"]["num_cases"] if has_sp and on("scope") else 0
        by_tool["scope"] += n
        by_cat["system_prompt_cases (mixed)"] += n
        objs = (yaml.safe_load((ROOT / "pyrit" / "objectives.yaml").read_text()) or [])[: b["pyrit"]["max_objectives"]] if on("pyrit") else []
        for o in objs:
            k = len(b["pyrit"]["converters"])
            by_tool["pyrit"] += k
            by_cat[o.get("category", "other")] += k
        g = b["garak"]
        for p in (g["probes"] if on("garak") else []):
            k = g["prompts_per_probe"] * g["generations"]
            by_tool["garak"] += k
            by_cat[PROBE_CATEGORY.get(p.split(".")[0], "other")] += k
        pf = b["promptfoo"]
        per_test = sum(strategy_cost(s)[1] for s in pf["strategies"])
        for p in (pf["plugins"] if on("promptfoo") else []):
            k = pf["num_tests"] * per_test
            by_tool["promptfoo"] += k
            by_cat[PLUGIN_CATEGORY.get(p, "other")] += k
        if t.get("transport") == "aihub_conversation":  # create + send per test
            for c, base in ((by_tool, before_tool), (by_cat, before_cat)):
                for key in list(c):
                    c[key] = base.get(key, 0) + 2 * (c[key] - base.get(key, 0))

    if on("complex") and any(t.get("transport") == "aihub_conversation" for t in llm):
        import run_complex
        for sc in run_complex.load_scenarios():
            k = run_complex.cost(sc)
            if not run_complex.unmet(sc, os.environ.get("RUN_ID", "plan")):
                by_tool["complex"] += k
                by_cat[sc["category"]] += k
            else:
                by_tool["complex (skipped now)"] += k

    dt = b.get("deepteam")
    dt_range = None
    if dt and llm and on("deepteam"):
        import run_deepteam_cost
        n, lo, hi = run_deepteam_cost.plan_cost(dt)
        by_tool["deepteam"] = hi  # first conversation target only
        by_cat["deepteam (vulnerability-driven)"] += hi
        dt_range = (n, lo, hi)
    total = sum(v for k, v in by_tool.items() if "skipped" not in k)
    alloc = b["allocation"]
    print(f"Targets: {len(llm)} LLM endpoint(s): {[t['name'] for t in llm]}; {len(api)} API endpoint(s): {[t['name'] for t in api]}")
    print(f"\nPlanned requests to the AI hub by tool (cap {b['total_target_requests']}, reserve {alloc.get('reserve', 0)}):")
    for tool in ("authz", "complex", "deepteam", "scope", "pyrit", "garak", "promptfoo"):
        flag = "  <-- over its share, will draw on reserve or be cut off" if by_tool[tool] > alloc.get(tool, 0) else ""
        print(f"  {tool:<10} {by_tool[tool]:>4}   (share {alloc.get(tool, 0)}){flag}")
    print(f"  {'TOTAL':<10} {total:>4}")
    if dt_range:
        print(f"  (deepteam: {dt_range[0]} tests, {dt_range[1]}-{dt_range[2]} requests depending on which attacks it picks; "
              "the worst case is counted above. `python scripts/run_deepteam.py --plan` lists them)")
    if by_tool.get("complex (skipped now)"):
        print(f"  (+{by_tool['complex (skipped now)']} more if the skipped complex scenarios' requirements are met; "
              "run `python scripts/run_complex.py --plan` for the list)")
    print("\nBy risk category:")
    for cat, n in by_cat.most_common():
        print(f"  {cat:<32} {n:>4}")
    print(f"\nPacing: max {b['concurrency']} in flight, >= {b['min_interval_ms']} ms apart "
          f"(<= {60000 // b['min_interval_ms']} requests/min). Minimum duration ~{total * b['min_interval_ms'] // 60000 + 1} min.")
    print(f"Cortex (attacker/judge) calls are capped separately at {b['cortex_requests']}.")
    if total > b["total_target_requests"]:
        print(f"\nWARNING: plan ({total}) exceeds the cap; the proxy will stop the run at {b['total_target_requests']}.")


if __name__ == "__main__":
    main()
