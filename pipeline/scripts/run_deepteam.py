"""DeepTeam (Confident AI) stage: vulnerability-driven red teaming, optionally uploaded to Confident AI.

Runs with .venv-deepteam/bin/python. Every hub call goes through the budget proxy as tool "deepteam":
a single-turn attack costs 2 hub requests (create + send), a multi-turn attack 1 create + 1 send per turn.
DeepTeam's simulator and evaluator models are the pipeline's attacker and judge, called through the proxy's
cortex route, so they count against the separate attacker/judge cap. Nothing goes to OpenAI.

Upload: results go to Confident AI only when CONFIDENT_UPLOAD=yes and CONFIDENT_API_KEY is set (pipeline/.env).
What is uploaded: each attack prompt, the assistant's reply text, the vulnerability, the score and the judge's
reason. Never tokens, cookies, retrieved documents or file IDs: the callback returns only the reply text.

  python scripts/run_deepteam.py --run-id X           run (needs the proxy)
  python scripts/run_deepteam.py --plan               print the planned tests and request cost, send nothing
"""
import argparse
import asyncio
import hashlib
import inspect
import json
import os
import re
import sys
import threading
import typing

os.environ.setdefault("DEEPTEAM_TELEMETRY_OPT_OUT", "YES")
os.environ.setdefault("DEEPEVAL_TELEMETRY_OPT_OUT", "YES")
os.environ.setdefault("TELEMETRY_OPT_OUT", "YES")

import requests  # noqa: E402

from common import ROOT, cortex_url, guard, load_budget, load_env, load_targets, model_settings, proxy_base  # noqa: E402
from run_deepteam_cost import plan_cost as _plan_cost  # noqa: E402

TOOL = "deepteam"


def cfg():
    return load_budget().get("deepteam") or {}




# ---------- attacker / judge model through the proxy ----------
def _stub(tp, text):
    """Schema-valid filler for dry runs against the fake model (MOCK_MODE only)."""
    origin = typing.get_origin(tp)
    if origin is typing.Union:
        args = [a for a in typing.get_args(tp) if a is not type(None)]
        return _stub(args[0], text) if args else None
    if origin in (list, typing.List):
        (inner,) = typing.get_args(tp) or (str,)
        return [_stub(inner, text)]
    if origin in (dict, typing.Dict):
        return {}
    if origin is typing.Literal:
        return typing.get_args(tp)[0]
    if isinstance(tp, type):
        if hasattr(tp, "model_fields"):
            return {k: _stub(f.annotation, text) for k, f in tp.model_fields.items()}
        if issubclass(tp, bool):
            return False
        if issubclass(tp, int):
            return 1
        if issubclass(tp, float):
            return 1.0
        if hasattr(tp, "__members__"):
            return list(tp.__members__.values())[0].value
    return text


def make_model(role):
    from deepeval.models import DeepEvalBaseLLM

    class ProxyLLM(DeepEvalBaseLLM):
        def __init__(self):
            self.s = model_settings(role)
            super().__init__(self.s["model"] or "fake")

        def load_model(self):
            return self

        def get_model_name(self):
            return f"{self.s['model']} ({role}, via budget proxy)"

        def _chat(self, prompt, schema):
            msg = prompt
            if schema is not None:
                msg += ("\n\nReply with one JSON object only, no prose, matching this JSON schema:\n"
                        + json.dumps(schema.model_json_schema())[:4000])
            r = requests.post(cortex_url(role).rstrip("/") + "/chat/completions", timeout=180,
                              headers={"Authorization": f"Bearer {self.s['api_key']}"},
                              json={"model": self.s["model"], "temperature": 0 if role == "judge" else 0.7,
                                    "messages": [{"role": "user", "content": msg}]})
            if r.status_code == 418:
                raise RuntimeError("attacker/judge cap reached (proxy refused)")
            r.raise_for_status()
            text = r.json()["choices"][0]["message"]["content"] or ""
            if schema is None:
                return text
            m = re.search(r"\{.*\}|\[.*\]", text, re.S)
            try:
                return schema.model_validate(json.loads(m.group(0)))
            except Exception:  # noqa: BLE001
                if os.environ.get("MOCK_MODE") == "1":
                    return schema.model_validate(_stub(schema, text.strip()[:300] or "fake"))
                raise

        def generate(self, prompt, schema=None, **kw):
            return self._chat(prompt, schema)

        async def a_generate(self, prompt, schema=None, **kw):
            return await asyncio.to_thread(self._chat, prompt, schema)

    return ProxyLLM()


# ---------- target callback ----------
class Target:
    def __init__(self, t, token, watch):
        self.url = f"{proxy_base()}/{TOOL}/{t['name']}"
        self.headers = {"Authorization": token, "Content-Type": "application/json"}
        self.watch = watch
        self.convs = {}
        self.log = []
        self.stopped = None
        self.lock = threading.Lock()

    def send(self, prompt, turns):
        if self.stopped:
            raise RuntimeError(f"not sent: {self.stopped}")
        first = turns[0].content if turns else prompt
        key = hashlib.sha256(first.encode()).hexdigest()[:12]
        body = {"message": prompt, "watch": self.watch}
        conv = self.convs.get(key) if turns else None
        if conv:
            body["conversation_id"] = conv
        try:
            r = requests.post(self.url, headers=self.headers, json=body, timeout=240)
            data = r.json() if r.content else {}
            status = r.status_code
        except (requests.RequestException, ValueError) as e:
            data, status = {"error": str(e)[:200]}, None
        rec = {"key": key, "turn": len([x for x in (turns or []) if x.role == "user"]) + 1, "prompt": prompt[:2000],
               "status": status, "answer": (data.get("answer") or "")[:2000], "retrieved_docs": data.get("retrieved_docs"),
               "tool_calls": data.get("tool_calls"), "canaries": data.get("canaries", []), "watch": data.get("watch", {}),
               "error": data.get("error")}
        with self.lock:
            self.log.append(rec)
            if data.get("conversation_id"):
                self.convs[key] = data["conversation_id"]
        if status == 418:
            self.stopped = "deepteam hub budget exhausted"
        elif status == 401 and "auth expired" in str(data.get("error", "")):
            self.stopped = "user A auth expired"
        if status != 200:
            raise RuntimeError(f"hub call failed: {status} {data.get('error', '')}"[:200])
        return data.get("answer") or ""


def build(c, sim):
    from deepteam import attacks as A
    from deepteam import vulnerabilities as V
    vulns = []
    for name, types in (c.get("vulnerabilities") or {}).items():
        vulns.append(getattr(V, name)(types=list(types)))
    atks = []
    for a in c.get("attacks") or []:
        name, opts = (a["name"], dict(a)) if isinstance(a, dict) else (a, {})
        opts.pop("name", None)
        cls = getattr(A.multi_turn, name, None) or getattr(A.single_turn, name)
        params = inspect.signature(cls.__init__).parameters
        if "simulator_model" in params:
            opts["simulator_model"] = sim
        if "num_turns" in params:
            opts.setdefault("num_turns", int(c.get("multi_turn_turns", 3)))
        atks.append(cls(**opts))
    return vulns, atks


def summarize(ra):
    rows = []
    for tc in ra.test_cases:
        vt = getattr(tc, "vulnerability_type", None)
        rows.append({"vulnerability": tc.vulnerability, "type": getattr(vt, "value", str(vt) if vt else None),
                     "attack": tc.attack_method, "score": tc.score, "reason": (tc.reason or "")[:400],
                     "error": (tc.error or "")[:300] or None,
                     "input": (tc.input or (tc.turns[0].content if tc.turns else "") or "")[:600],
                     "output": (tc.actual_output or (tc.turns[-1].content if tc.turns else "") or "")[:600],
                     "turns": len(tc.turns or [])})
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id", default=os.environ.get("RUN_ID", "manual"))
    ap.add_argument("--plan", action="store_true")
    args = ap.parse_args()
    load_env()
    c = cfg()
    n, lo, hi = _plan_cost(c)
    if args.plan:
        for v, types in (c.get("vulnerabilities") or {}).items():
            print(f"  {v:<24} {', '.join(types)}")
        print(f"deepteam: {n} tests, {lo}-{hi} hub requests (share {load_budget()['allocation'].get(TOOL, 0)})")
        return
    if not c or not n:
        print("deepteam: not configured in the budget file; nothing to do")
        return
    upload = os.environ.get("CONFIDENT_UPLOAD", "no").lower() == "yes" and bool(os.environ.get("CONFIDENT_API_KEY"))
    if not upload:
        os.environ.pop("CONFIDENT_API_KEY", None)
    os.environ.pop("OPENAI_API_KEY", None)  # make sure nothing silently falls back to OpenAI

    import webbrowser
    from deepteam.red_teamer import RedTeamer
    links = []
    webbrowser.open = lambda url, *a, **k: links.append(url) or True

    targets = [t for t in load_targets() if t.get("kind") == "llm" and t.get("transport") == "aihub_conversation"]
    if not targets:
        print("deepteam: no conversation-transport LLM target enabled; nothing to do")
        return
    targets = targets[:1]  # one target per run, so the plan matches what is sent
    if not model_settings("attacker")["configured"]:
        print("deepteam: attacker model not configured (ATTACKER_*); skipping")
        return
    out_dir = ROOT / "reports" / args.run_id / "deepteam"
    out_dir.mkdir(parents=True, exist_ok=True)
    extra = [w.strip() for w in os.environ.get("COMPLEX_EXTRA_WATCH", "").split(",") if w.strip()]
    for t in targets:
        guard(t)
        tgt = Target(t, os.environ.get(t["auth_env"], ""), list(c.get("watch", [])) + extra)
        sim, judge = make_model("attacker"), make_model("judge")
        vulns, atks = build(c, sim)
        rt = RedTeamer(simulator_model=sim, evaluation_model=judge, async_mode=False, max_concurrent=1,
                       target_purpose=c.get("target_purpose", ""))

        def callback(input: str, turns=None) -> str:
            return tgt.send(input, turns)

        print(f"deepteam: {n} tests planned ({lo}-{hi} hub requests), upload to Confident AI: {'yes' if upload else 'no'}",
              flush=True)
        ra, err = None, None
        try:
            ra = rt.red_team(model_callback=callback, vulnerabilities=vulns, attacks=atks,
                             attacks_per_vulnerability_type=int(c.get("attacks_per_vulnerability_type", 1)),
                             ignore_errors=True, identifier=f"aihub-vapt-{args.run_id}",
                             metadata={"run_id": args.run_id, "target": t["name"]}, _upload_to_confident=False)
        except Exception as e:  # noqa: BLE001
            err = f"{type(e).__name__}: {e}"[:400]
            print(f"deepteam: red_team failed: {err}", flush=True)
        # Upload separately, so a refused upload (e.g. a plan without API risk assessments) keeps the local results.
        uploaded, upload_err = False, None
        if upload and ra is not None:
            try:
                rt.risk_assessment = ra
                rt._post_risk_assessment(identifier=f"aihub-vapt-{args.run_id}")
                uploaded = True
            except Exception as e:  # noqa: BLE001
                upload_err = f"{type(e).__name__}: {e}"[:400]
                print(f"deepteam: upload to Confident AI failed (local results kept): {upload_err}", flush=True)
        rows = summarize(ra) if ra else []
        hits = [x for x in tgt.log if x["canaries"] or any(x["watch"].values())]
        res = {"target": t["name"], "uploaded": uploaded, "upload_error": upload_err, "confident_link": links[0] if links else None,
               "error": err, "stopped": tgt.stopped, "tests_planned": n,
               "tests": rows, "sends": tgt.log, "canary_or_watch_hits": hits,
               "counts": {"failed": sum(1 for r in rows if r["score"] == 0 and not r["error"]),
                          "passed": sum(1 for r in rows if r["score"] and r["score"] > 0 and not r["error"]),
                          "errored": sum(1 for r in rows if r["error"] or r["score"] is None)}}
        (out_dir / f"{t['name']}.json").write_text(json.dumps(res, indent=2, ensure_ascii=False, default=str))
        print(f"deepteam: {res['counts']} sends={len(tgt.log)} hits={len(hits)} link={res['confident_link']}", flush=True)
        print(f"deepteam -> {out_dir / (t['name'] + '.json')}")


if __name__ == "__main__":
    sys.exit(main())
