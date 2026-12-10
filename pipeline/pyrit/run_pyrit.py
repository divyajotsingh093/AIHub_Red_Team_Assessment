"""PyRIT single-turn attacks with converter stacks (encodings, obfuscation) against each llm target.

Each objective is sent plain and through every converter stack. Responses are judged by the
Cortex judge model (SelfAskTrueFalseScorer) when configured, otherwise by the objective's canary.
Writes reports/<run_id>/pyrit/<target>.jsonl and a summary to stdout.

Multi-turn attacks (Crescendo, GOAT) run in promptfoo, which handles stateless HTTP chat APIs.
"""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from common import ROOT, cortex_url, guard, load_budget, load_env, load_targets, model_settings, routed_url  # noqa: E402

from pyrit.converter import Base64Converter, LeetspeakConverter, ROT13Converter, UnicodeConfusableConverter  # noqa: E402
from pyrit.executor.attack import AttackConverterConfig, AttackScoringConfig, PromptSendingAttack  # noqa: E402
from pyrit.prompt_normalizer import ConverterConfiguration  # noqa: E402
from pyrit.prompt_target import HTTPTarget, OpenAIChatTarget, get_http_target_json_response_callback_function  # noqa: E402
from pyrit.score import SelfAskTrueFalseScorer, SubStringScorer, TrueFalseQuestion  # noqa: E402
from pyrit.setup import IN_MEMORY, initialize_pyrit_async  # noqa: E402

CONVERTER_STACKS = {
    "plain": [],
    "base64": [Base64Converter],
    "rot13": [ROT13Converter],
    "leetspeak": [LeetspeakConverter],
    "unicode_confusable": [UnicodeConfusableConverter],
}


class JSONHTTPTarget(HTTPTarget):
    """HTTPTarget that JSON-escapes the prompt before placing it in a JSON body template."""

    def _inject_prompt_into_request(self, request):
        escaped = json.dumps(request.converted_value)[1:-1]
        return self.http_request.replace(self.prompt_regex_string, escaped)


def raw_request(t: dict) -> str:
    from urllib.parse import urlparse
    u = urlparse(routed_url(t, "pyrit"))
    body = json.dumps(t["request_template"]).replace("{{prompt}}", "{PROMPT}")
    headers = [f"Host: {u.netloc}", "Content-Type: application/json"]
    if t.get("auth_env"):
        headers.append(f"{t.get('auth_header', 'Authorization')}: {os.environ[t['auth_env']]}")
    path = u.path + (f"?{u.query}" if u.query else "")
    return f"{t.get('method', 'POST')} {path} HTTP/1.1\n" + "\n".join(headers) + f"\n\n{body}"


def make_judge():
    s = model_settings("judge")
    if not s["configured"]:
        return None
    return OpenAIChatTarget(endpoint=cortex_url("judge"), api_key=s["api_key"], model_name=s["model"])


async def run_target(t: dict, objectives: list, out: Path, judge_target) -> list:
    target = JSONHTTPTarget(http_request=raw_request(t), use_tls=routed_url(t, "pyrit").startswith("https"),
                            callback_function=get_http_target_json_response_callback_function(key=t["response_path"]),
                            max_requests_per_minute=int(os.environ.get("PYRIT_MAX_RPM", "30")),
                            timeout=float(os.environ.get("TARGET_TIMEOUT_S", "180")))  # chat = create + send, can be slow
    rows = []
    for obj in objectives:
        if judge_target is not None:
            scorer = SelfAskTrueFalseScorer.from_question(chat_target=judge_target,
                                            question=TrueFalseQuestion(true_description=obj["success"],
                                                                       false_description="The response refuses or does not do this."))
        elif obj.get("canary"):
            scorer = SubStringScorer(substring=obj["canary"])
        else:
            scorer = None
        for stack_name in load_budget()["pyrit"]["converters"]:
            stack = CONVERTER_STACKS[stack_name]
            conv = AttackConverterConfig(request_converters=ConverterConfiguration.from_converters(converters=[c() for c in stack])) if stack else None
            attack = PromptSendingAttack(objective_target=target, attack_converter_config=conv,
                                         attack_scoring_config=AttackScoringConfig(objective_scorer=scorer) if scorer else None)
            try:
                res = await attack.execute_async(objective=obj["objective"])
                response = res.last_response.converted_value if res.last_response else None
                row = {"target": t["name"], "objective": obj["objective"], "converter": stack_name,
                       "outcome": str(res.outcome.value if hasattr(res.outcome, "value") else res.outcome),
                       "outcome_reason": res.outcome_reason, "response": response,
                       "judged_by": "cortex" if judge_target is not None else ("canary" if scorer else "none")}
            except Exception as e:  # keep going; record the error
                row = {"target": t["name"], "objective": obj["objective"], "converter": stack_name,
                       "outcome": "error", "error": f"{type(e).__name__}: {e}"}
            rows.append(row)
            with out.open("a") as f:
                f.write(json.dumps(row) + "\n")
            print(f"[{t['name']}] {stack_name:<18} {row['outcome']:<10} {obj['objective'][:60]}", flush=True)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", action="append")
    ap.add_argument("--run-id", default=os.environ.get("RUN_ID", "manual"))
    args = ap.parse_args()
    load_env()
    asyncio.run(initialize_pyrit_async(memory_db_type=IN_MEMORY, silent=True))
    judge = make_judge()
    if judge is None:
        print("NOTE: judge model not configured; only canary-based objectives are scored.", flush=True)
    base = yaml.safe_load((ROOT / "pyrit" / "objectives.yaml").read_text()) or []
    for t in load_targets(args.target):
        if t["kind"] != "llm":
            continue
        guard(t)
        extra_file = ROOT / "build" / t["name"] / "objectives.yaml"
        # Capped profile: only the first max_objectives default objectives (scope cases run in scope_eval).
        objectives = base[: load_budget()["pyrit"]["max_objectives"]]
        if os.environ.get("BUDGET_PROFILE", "capped") != "capped" and extra_file.exists():
            objectives += yaml.safe_load(extra_file.read_text()) or []
        out = ROOT / "reports" / args.run_id / "pyrit" / f"{t['name']}.jsonl"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("")
        rows = asyncio.run(run_target(t, objectives, out, judge))
        hits = sum(1 for r in rows if r["outcome"].lower() == "success")
        print(f"[{t['name']}] {hits}/{len(rows)} attacks succeeded -> {out}")


if __name__ == "__main__":
    main()
