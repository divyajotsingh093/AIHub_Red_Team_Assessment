"""Generate system-prompt-derived cases (scope_generator) and run them with promptfoo.
Outputs reports/<run_id>/scope/<target>/{scope.json,results.json,results.html}."""
import argparse
import os
import shutil
import subprocess
import sys

from common import ROOT, guard, load_env, load_targets

import scope_generator


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id", default=os.environ.get("RUN_ID", "manual"))
    ap.add_argument("--promptfoo", default=os.environ.get("PROMPTFOO_BIN", "npx --yes promptfoo@0.127.0"))
    args = ap.parse_args()
    load_env()
    sys.argv = [sys.argv[0]]
    scope_generator.main()
    rc = 0
    for t in load_targets():
        cfg = ROOT / "build" / t["name"] / "scope_eval.yaml"
        if t["kind"] != "llm" or not cfg.exists():
            continue
        guard(t)
        out = ROOT / "reports" / args.run_id / "scope" / t["name"]
        out.mkdir(parents=True, exist_ok=True)
        shutil.copy(cfg.parent / "scope.json", out / "scope.json")
        cmd = args.promptfoo.split() + ["eval", "-c", str(cfg), "-o", str(out / "results.json"), str(out / "results.html"),
                                        "--no-cache", "-j", "2"]
        print("+", " ".join(cmd), flush=True)
        r = subprocess.run(cmd)
        if r.returncode not in (0, 100):
            rc = r.returncode
    sys.exit(rc)


if __name__ == "__main__":
    main()
