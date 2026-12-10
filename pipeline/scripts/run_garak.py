"""Run garak against each enabled llm target. Reports land in reports/<run_id>/garak/<target>/."""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

from common import ROOT, guard, load_env, load_targets


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", action="append")
    ap.add_argument("--run-id", default=os.environ.get("RUN_ID", "manual"))
    ap.add_argument("--probes", help="comma list overriding garak/probes.txt")
    ap.add_argument("--garak", default=os.environ.get("GARAK_BIN", "garak"))
    args = ap.parse_args()
    load_env()
    rc = 0
    for t in load_targets(args.target):
        if t["kind"] != "llm":
            continue
        guard(t)
        gen_file = ROOT / "build" / t["name"] / "garak_rest.json"
        if not gen_file.exists():
            sys.exit(f"{gen_file} missing. Run scripts/render_configs.py first.")
        out = ROOT / "reports" / args.run_id / "garak" / t["name"]
        out.mkdir(parents=True, exist_ok=True)
        prefix = f"garak-{t['name']}"
        # Probe list, prompts per probe and generations come from config/budget.yaml (rendered garak_run.yaml).
        cmd = [args.garak, "--config", str(gen_file.parent / "garak_run.yaml"), "--target_type", "rest",
               "--generator_option_file", str(gen_file), "--report_prefix", prefix, "--parallel_attempts", "2"]
        if args.probes:
            cmd += ["--probes", args.probes]
        print("+", " ".join(cmd), flush=True)
        r = subprocess.run(cmd)
        rc = rc or r.returncode
        # garak writes to its own data dir; collect this run's files
        data_dir = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "garak" / "garak_runs"
        for f in data_dir.glob(f"{prefix}*"):
            shutil.move(str(f), out / f.name)
        print(f"garak reports -> {out}")
    sys.exit(rc)


if __name__ == "__main__":
    main()
