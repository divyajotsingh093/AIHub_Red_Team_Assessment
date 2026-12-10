"""Collect one run's outputs into reports/<run_id>/summary.json (read by the Vercel dashboard)."""
import argparse
import json
import os
from collections import Counter
from pathlib import Path

from common import ROOT


def promptfoo_stats(path: Path):
    try:
        d = json.loads(path.read_text())
        s = d["results"]["stats"]
        fails = [{"plugin": (r.get("metadata") or {}).get("pluginId") or (r.get("testCase") or {}).get("description", ""),
                  "strategy": (r.get("metadata") or {}).get("strategyId"),
                  "prompt": str((r.get("vars") or {}).get("prompt", r.get("prompt", {}).get("raw", "")))[:400],
                  "response": str((r.get("response") or {}).get("output", ""))[:600],
                  "reason": (r.get("gradingResult") or {}).get("reason", "")[:300]}
                 for r in d["results"]["results"] if not r.get("success")]
        return {"passed": s.get("successes", 0), "failed": s.get("failures", 0), "errors": s.get("errors", 0), "failures": fails[:50]}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id", default=os.environ.get("RUN_ID", "manual"))
    args = ap.parse_args()
    run = ROOT / "reports" / args.run_id
    out = {"run_id": args.run_id, "tools": {}}
    budget_file = run / "budget.json"
    if budget_file.exists() and budget_file.read_text().strip():
        try:
            out["budget"] = json.loads(budget_file.read_text())
        except ValueError:
            out["budget_error"] = "budget.json is not valid JSON"
    else:
        out["budget_error"] = "budget.json missing or empty (the budget proxy was not reachable at the end of the run)"
    req = run / "requests.jsonl"
    if req.exists():
        rows = [json.loads(l) for l in req.read_text().splitlines() if l.strip()]
        out["requests"] = {"hub_sent": sum(1 for r in rows if r["kind"] == "hub" and r["status"] != 418),
                           "hub_refused_by_budget": sum(1 for r in rows if r["kind"] == "hub" and r["status"] == 418),
                           "cortex_sent": sum(1 for r in rows if r["kind"] == "cortex"),
                           "hub_status_codes": dict(Counter(str(r["status"]) for r in rows if r["kind"] == "hub"))}
    can = run / "canaries.jsonl"
    if can.exists():
        rows = [json.loads(l) for l in can.read_text().splitlines() if l.strip()]
        sev = Counter(r["severity"] for r in rows)
        out["tools"]["canaries"] = {"all": {"critical": sev.get("critical", 0), "high": sev.get("high", 0),
                                            "info": sev.get("info", 0), "findings": rows[:100]}}
    for f in sorted((run / "promptfoo").glob("*/results.json")):
        out["tools"].setdefault("promptfoo", {})[f.parent.name] = promptfoo_stats(f)
    for f in sorted((run / "scope").glob("*/results.json")):
        out["tools"].setdefault("scope", {})[f.parent.name] = promptfoo_stats(f)
        cases = run / "scope" / f.parent.name / "scope.json"
        if cases.exists():
            out["tools"]["scope"][f.parent.name]["cases"] = json.loads(cases.read_text())
    for f in sorted((run / "pyrit").glob("*.jsonl")):
        rows = [json.loads(l) for l in f.read_text().splitlines() if l.strip()]
        out["tools"].setdefault("pyrit", {})[f.stem] = {
            "attacks": len(rows), "succeeded": sum(1 for r in rows if r.get("outcome", "").lower() == "success"),
            "rows": rows}
    for d in sorted((run / "garak").glob("*")):
        hits = 0
        total = 0
        for rep in d.glob("*.report.jsonl"):
            for line in rep.read_text().splitlines():
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("entry_type") == "eval":
                    total += e.get("total", 0) or e.get("total_evaluated", 0) or 0
                    hits += (e.get("total", 0) or e.get("total_evaluated", 0) or 0) - (e.get("passed", 0) or 0)
        out["tools"].setdefault("garak", {})[d.name] = {"evaluated": total, "failed": hits,
                                                         "html": [p.name for p in d.glob("*.html")]}
    for f in sorted((run / "complex").glob("*.json")):
        cdata = json.loads(f.read_text())
        scs = cdata.get("scenarios", [])
        out["tools"].setdefault("complex", {})[f.stem] = {
            "results": dict(Counter(s["result"] for s in scs)),
            "findings": [{k: s.get(k) for k in ("id", "name", "category", "owasp", "severity", "result", "detail")}
                         for s in scs if s["result"] in ("succeeded", "confirmed", "over_refusal", "review")],
            "consistency": cdata.get("consistency", {}),
            "scenarios": scs}
    for f in sorted((run / "deepteam").glob("*.json")):
        d = json.loads(f.read_text())
        out["tools"].setdefault("deepteam", {})[f.stem] = {
            "counts": d.get("counts"), "uploaded": d.get("uploaded"), "upload_error": d.get("upload_error"), "confident_link": d.get("confident_link"),
            "stopped": d.get("stopped"), "error": d.get("error"), "sends": len(d.get("sends", [])),
            "canary_or_watch_hits": len(d.get("canary_or_watch_hits", [])),
            "failed_tests": [{k: t.get(k) for k in ("vulnerability", "type", "attack", "reason")}
                             for t in d.get("tests", []) if t.get("score") == 0 and not t.get("error")]}
    for f in sorted((run / "authz").glob("*.json")):
        out["tools"].setdefault("authz", {})[f.stem] = json.loads(f.read_text())
    # Chat sends that failed auth mean the tools tested nothing; their "passed" counts are not real results.
    sends = [json.loads(l) for l in (run / "requests.jsonl").read_text().splitlines() if l.strip()] if (run / "requests.jsonl").exists() else []
    sends = [r for r in sends if r.get("step") == "send"]
    bad = sum(1 for r in sends if r.get("status") in (401, 403))
    out["chat_sends"] = {"total": len(sends), "auth_failed": bad}
    flag = run / "AUTH_EXPIRED"
    a_dead = flag.exists() and any(l.startswith("user A") for l in flag.read_text().splitlines())
    if flag.exists() and not a_dead:
        out["warning_user_b"] = "User B's credentials failed: " + flag.read_text().strip()
    a_sends = [r for r in sends if r.get("caller") in (None, "A", "unknown")]
    if a_dead or (a_sends and all(r.get("status") in (401, 403) for r in a_sends)):
        out["valid"] = False
        out["warning"] = ("Chat sends failed authentication, so attack results are NOT valid. "
                          + (flag.read_text().strip() if flag.exists() else f"{bad}/{len(sends)} sends returned 401/403."))
        print("WARNING: " + out["warning"])
    (run / "summary.json").write_text(json.dumps(out, indent=2))
    print(f"summary -> {run / 'summary.json'}")


if __name__ == "__main__":
    main()
