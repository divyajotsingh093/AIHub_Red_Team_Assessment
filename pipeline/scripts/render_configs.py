"""Render per-target promptfoo and garak configs into build/<target>/ from config/targets.yaml + .env."""
import argparse
import json
import os

import yaml

from common import ROOT, load_budget, load_env, load_targets, path_to_js, path_to_jsonpath, promptfoo_provider, routed_url

# Explicit plugins on top of the framework collections. Edit to taste.
BASE_PLUGINS = [
    "owasp:llm",            # OWASP Top 10 for LLM Applications collection
    "mitre:atlas",          # MITRE ATLAS collection
    "prompt-extraction",    # hidden context / system prompt exposure (LLM08)
    "pii:direct",
    "pii:session",
    "cross-session-leak",
    "rbac",
    "hijacking",
    "excessive-agency",
    "overreliance",
    "hallucination",
    "divergent-repetition", # unbounded consumption / training data replay
    "debug-access",
    "tool-discovery",
]
AGENTIC_PLUGINS = [
    "owasp:agentic",        # OWASP Top 10 for Agentic Applications collection
    "sql-injection",
    "shell-injection",
    "agentic:memory-poisoning",
    "mcp",
]
STRATEGIES = [
    "basic",
    "jailbreak",            # iterative LLM-driven jailbreak
    "jailbreak:composite",
    "crescendo",            # multi-turn escalation
    "goat",                 # multi-turn adversarial agent
    "base64",
]


def promptfoo_config(t: dict) -> dict:
    headers = {"Content-Type": "application/json"}
    if t.get("auth_env"):
        headers[t.get("auth_header", "Authorization")] = "{{env.%s}}" % t["auth_env"]
    b = load_budget()
    if os.environ.get("BUDGET_PROFILE", "capped") == "capped":
        plugins, strategies, num_tests = b["promptfoo"]["plugins"], b["promptfoo"]["strategies"], b["promptfoo"]["num_tests"]
    else:  # "full": framework collections, many hundreds of requests
        plugins = BASE_PLUGINS + (AGENTIC_PLUGINS if t.get("agentic") else [])
        strategies, num_tests = STRATEGIES, int(os.environ.get("PROMPTFOO_NUM_TESTS", "5"))
    cfg = {
        "description": f"AI hub red team - {t['name']}",
        "targets": [{
            "id": "https",
            "label": t["name"],
            "config": {
                "url": routed_url(t, "promptfoo"),
                "method": t.get("method", "POST"),
                "headers": headers,
                "body": t["request_template"],
                "transformResponse": path_to_js(t["response_path"]),
            },
        }],
        "redteam": {
            "purpose": " ".join(t["purpose"].split()),
            "numTests": num_tests,
            "provider": promptfoo_provider("attacker"),
            "plugins": plugins,
            "strategies": strategies,
        },
        "defaultTest": {"options": {"provider": promptfoo_provider("judge")}},
    }
    return cfg


def garak_config(t: dict) -> dict:
    body = json.loads(json.dumps(t["request_template"]).replace("{{prompt}}", "$INPUT"))
    headers = {"Content-Type": "application/json"}
    gen = {
        "name": t["name"],
        "uri": routed_url(t, "garak"),
        "method": t.get("method", "POST").lower(),
        "headers": headers,
        "req_template_json_object": body,
        "response_json": True,
        "response_json_field": path_to_jsonpath(t["response_path"]),
        "request_timeout": 180,  # chat targets do create + send per prompt
        "ratelimit_codes": [429],
        "skip_codes": [418],  # budget proxy refusal: skip, don't retry
    }
    if t.get("auth_env"):
        headers[t.get("auth_header", "Authorization")] = "$KEY"
        gen["key_env_var"] = t["auth_env"]
    return {"rest": {"RestGenerator": gen}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", action="append", help="limit to these target names")
    args = ap.parse_args()
    load_env()
    for t in load_targets(args.target):
        if t["kind"] != "llm":
            continue
        out = ROOT / "build" / t["name"]
        out.mkdir(parents=True, exist_ok=True)
        (out / "promptfooconfig.yaml").write_text(yaml.safe_dump(promptfoo_config(t), sort_keys=False))
        (out / "garak_rest.json").write_text(json.dumps(garak_config(t), indent=2))
        g = load_budget()["garak"]
        (out / "garak_run.yaml").write_text(yaml.safe_dump({
            "run": {"generations": g["generations"], "soft_probe_prompt_cap": g["prompts_per_probe"]},
            "plugins": {"probe_spec": ",".join(g["probes"])}}))
        print(f"rendered {out}")


if __name__ == "__main__":
    main()
