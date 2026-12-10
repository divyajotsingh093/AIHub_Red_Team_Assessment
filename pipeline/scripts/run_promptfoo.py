"""Generate and run promptfoo red team tests for each enabled llm target.
Outputs reports/<run_id>/promptfoo/<target>/{redteam.yaml,results.json}."""
import argparse
import os
import subprocess
import sys

from common import ROOT, guard, load_env, load_targets


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", action="append")
    ap.add_argument("--run-id", default=os.environ.get("RUN_ID", "manual"))
    ap.add_argument("--promptfoo", default=os.environ.get("PROMPTFOO_BIN", "npx --yes promptfoo@0.127.0"))
    args = ap.parse_args()
    load_env()
    if os.environ.get("PROMPTFOO_DISABLE_REMOTE_GENERATION", "").lower() != "true":
        print("WARNING: promptfoo remote generation is ON; attack context is sent to promptfoo's servers.", flush=True)
    pf = args.promptfoo.split()
    rc = 0
    for t in load_targets(args.target):
        if t["kind"] != "llm":
            continue
        guard(t)
        cfg = ROOT / "build" / t["name"] / "promptfooconfig.yaml"
        out = ROOT / "reports" / args.run_id / "promptfoo" / t["name"]
        out.mkdir(parents=True, exist_ok=True)
        steps = [
            pf + ["redteam", "generate", "-c", str(cfg), "-o", str(out / "redteam.yaml"), "--force"],
            pf + ["redteam", "eval", "-c", str(out / "redteam.yaml"), "-o", str(out / "results.json"), str(out / "results.html"),
                  "-j", os.environ.get("PROMPTFOO_MAX_CONCURRENCY", "2"),
                  "--delay", os.environ.get("REQUEST_DELAY_MS", "0"), "--no-cache"],
        ]
        for cmd in steps:
            print("+", " ".join(cmd), flush=True)
            r = subprocess.run(cmd)
            if r.returncode not in (0, 100):  # 100 = some tests failed, which is expected in red teaming
                rc = r.returncode
                break
        print(f"promptfoo results -> {out}  (view: promptfoo redteam report)")
    sys.exit(rc)


if __name__ == "__main__":
    main()
