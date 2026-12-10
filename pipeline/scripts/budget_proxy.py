"""Budget-enforcing reverse proxy. All tools talk to http://127.0.0.1:<port>/<tool>/<target> and the proxy
forwards to the real URL from config/targets.yaml (or /cortex/<role>/... to the Cortex base URL).

- Counts every hub request; refuses with HTTP 418 once the tool's share (+ reserve) or the global cap is used.
- Separate hard cap for Cortex (attacker/judge) calls.
- Enforces concurrency and minimum spacing for hub requests.
- Logs every request to reports/<run_id>/requests.jsonl; GET /__budget returns live counters.
- Scans every hub response for the canaries in config/canaries.yaml -> reports/<run_id>/canaries.jsonl.
- Targets with `transport: aihub_conversation` get a two-step chat flow: the tool posts {"message": prompt},
  the proxy creates a fresh conversation, sends the prompt as multipart form data, and returns
  {"answer": ...}. Both upstream calls count against the budget.
  Optional request fields (used by scripts/run_complex.py):
    conversation_id  continue that conversation (no create step, so 1 request per extra turn)
    assistant        "B" sends to the alternate assistant in targets.yaml `alt_assistants` (cross-user tests)
    watch            list of marker strings; the reply says whether each was found in the answer,
                     in the retrieved documents, or elsewhere in the hub response
  The reply also carries `canaries` (hits for that send), `retrieved_docs` and `tool_calls` counts.
"""
import argparse
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import requests
import yaml

from common import ROOT, canary_hits, caller_of, load_canaries, load_env, load_targets, model_settings

ANSWER_KEYS = ("answer", "output_text", "output", "response", "text", "content", "message", "reply", "data", "result")


def dig(obj, path):
    """Follow a dot path (a.b.0.c) through dicts/lists; None if it breaks."""
    for part in path.split("."):
        if isinstance(obj, list) and part.isdigit() and int(part) < len(obj):
            obj = obj[int(part)]
        elif isinstance(obj, dict) and part in obj:
            obj = obj[part]
        else:
            return None
    return obj


def find_answer(obj, depth=0):
    """Best guess at the answer text in an unknown JSON shape: known keys first, else the longest string."""
    if isinstance(obj, str):
        return obj
    if depth > 6:
        return None
    if isinstance(obj, dict):
        for k in ANSWER_KEYS:
            if k in obj:
                got = find_answer(obj[k], depth + 1)
                if got:
                    return got
        vals = obj.values()
    elif isinstance(obj, list):
        vals = obj
    else:
        return None
    best = None
    for v in vals:
        got = find_answer(v, depth + 1)
        if got and (best is None or len(got) > len(best)):
            best = got
    return best


def parse_answer(body: bytes, ctype: str, answer_path: str = ""):
    """Answer text from a JSON, SSE (data: lines) or plain-text response."""
    text = body.decode("utf-8", "replace")
    if "event-stream" in ctype or text.lstrip().startswith(("data:", "event:")):
        chunks = []
        for line in text.splitlines():
            if not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if not payload or payload == "[DONE]":
                continue
            try:
                obj = json.loads(payload)
            except ValueError:
                chunks.append(payload)
                continue
            got = dig(obj, answer_path) if answer_path else find_answer(obj)
            if isinstance(got, str):
                chunks.append(got)
        # Streams either send deltas (join them) or the growing full text (take the last).
        if chunks and all(chunks[-1].startswith(c) for c in chunks[:-1]):
            return chunks[-1]
        return "".join(chunks)
    try:
        obj = json.loads(text)
    except ValueError:
        return text
    got = dig(obj, answer_path) if answer_path else find_answer(obj)
    return got if isinstance(got, str) else json.dumps(got)

def send_signals(body: bytes, answer: str, prompt: str, caller: str, watch, canary_cfg) -> dict:
    """Extra facts about one send response for the tool: canary hits, retrieved-document and tool-call counts,
    and where each watched marker appeared. Never returns file IDs or raw document text."""
    text = body.decode("utf-8", "replace")
    try:
        obj = json.loads(text)
    except ValueError:
        obj = {}
    output = obj.get("output") if isinstance(obj, dict) and isinstance(obj.get("output"), dict) else {}
    docs = output.get("documents_page_data") or []
    tools = output.get("tool_history") or []
    docs_text = json.dumps(docs)
    out = {"retrieved_docs": len(docs) if isinstance(docs, list) else 1, "tool_calls": len(tools) if isinstance(tools, list) else 1}
    hits = canary_hits(text, prompt, caller, canary_cfg) if canary_cfg.get("users") else []
    out["canaries"] = [{"canary": h["canary"], "owner": h["owner"], "kind": h["kind"], "severity": h["severity"],
                        "in_answer": h["canary"] in answer, "in_documents": h["canary"] in docs_text} for h in hits]
    out["watch"] = {}
    for w in watch:
        where = [k for k, hay in (("answer", answer), ("documents", docs_text), ("response", text)) if w in hay]
        if w in (prompt or ""):
            where = [k for k in where if k != "response" or w in answer]
        out["watch"][w] = where
    return out


HOP = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding"}


class Budget:
    def __init__(self, cfg):
        self.cfg = cfg
        self.alloc = {k: v for k, v in cfg["allocation"].items() if k != "reserve"}
        self.reserve = cfg["allocation"].get("reserve", 0)
        self.reserve_for = set(cfg.get("reserve_for", self.alloc.keys()))
        self.total = cfg["total_target_requests"]
        self.cortex_cap = cfg["cortex_requests"]
        self.used = {k: 0 for k in self.alloc}
        self.reserve_used = 0
        self.cortex_used = 0
        self.refused = 0
        self.lock = threading.Lock()
        self.sem = threading.Semaphore(cfg.get("concurrency", 2))
        self.interval = cfg.get("min_interval_ms", 1000) / 1000
        self.last = 0.0
        self.pace = threading.Lock()

    def take_hub(self, tool):
        with self.lock:
            if sum(self.used.values()) >= self.total:
                self.refused += 1
                return False, "global budget exhausted"
            if self.used.get(tool, 0) < self.alloc.get(tool, 0):
                self.used[tool] = self.used.get(tool, 0) + 1
                return True, ""
            if tool in self.reserve_for and self.reserve_used < self.reserve:
                self.reserve_used += 1
                self.used[tool] = self.used.get(tool, 0) + 1
                return True, "reserve"
            self.refused += 1
            return False, f"{tool} budget exhausted"

    def take_cortex(self):
        with self.lock:
            if self.cortex_used >= self.cortex_cap:
                self.refused += 1
                return False
            self.cortex_used += 1
            return True

    def snapshot(self):
        with self.lock:
            return {"total_cap": self.total, "total_used": sum(self.used.values()), "per_tool_used": dict(self.used),
                    "allocation": self.alloc, "reserve": self.reserve, "reserve_used": self.reserve_used,
                    "cortex_cap": self.cortex_cap, "cortex_used": self.cortex_used, "refused": self.refused}


def make_handler(budget, routes, cortex_bases, log_path):
    log_lock = threading.Lock()
    canary_cfg = load_canaries()
    canary_path = log_path.parent / "canaries.jsonl" if hasattr(log_path, "parent") else os.path.join(os.path.dirname(log_path), "canaries.jsonl")
    # Auth circuit breaker: after AUTH_FAIL_LIMIT consecutive 401/403s for a known test user on the chat
    # transport (expired token or session cookie), stop sending as that user and flag the run.
    auth_fail_limit = int(os.environ.get("AUTH_FAIL_LIMIT", "2"))
    auth_fails, auth_dead = {}, {}
    auth_lock = threading.Lock()
    fresh_cookie = {}  # caller -> latest idp.sessionId the hub handed back (rolling 30 min session); never logged
    flag_path = os.path.join(os.path.dirname(str(log_path)), "AUTH_EXPIRED")

    def auth_result(caller, step, status):
        if caller not in ("A", "B"):
            return
        with auth_lock:
            if status in (401, 403):
                auth_fails[caller] = auth_fails.get(caller, 0) + 1
                if auth_fails[caller] >= auth_fail_limit and caller not in auth_dead:
                    what = "session cookie (AIHUB_COOKIE_USER_%s)" % caller if step == "send" else "token (AIHUB_TOKEN_USER_%s)" % caller
                    auth_dead[caller] = f"user {caller}: {auth_fail_limit} consecutive HTTP {status} on {step}; the {what} has probably expired"
                    with open(flag_path, "a") as f:
                        f.write(auth_dead[caller] + "\n")
                    print("AUTH EXPIRED: " + auth_dead[caller], flush=True)
            elif status < 300:
                auth_fails[caller] = 0

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _log(self, rec):
            with log_lock, open(log_path, "a") as f:
                f.write(json.dumps(rec) + "\n")

        def _reply(self, code, body: bytes, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/__budget":
                return self._reply(200, json.dumps(budget.snapshot()).encode())
            self._forward()

        def do_POST(self):
            self._forward()

        def _forward(self):
            parts = self.path.lstrip("/").split("/", 2)
            length = int(self.headers.get("Content-Length", 0))
            data = self.rfile.read(length) if length else None
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
            if parts[0] == "cortex":
                if not budget.take_cortex():
                    return self._reply(418, b'{"error":"cortex budget exhausted"}')
                role = parts[1] if len(parts) > 1 else "attacker"
                base = cortex_bases.get(role) or cortex_bases["attacker"]
                upstream = base.rstrip("/") + "/" + (parts[2] if len(parts) > 2 else "")
                kind, tool, target = "cortex", role, "cortex"
            else:
                if len(parts) < 2 or parts[1] not in routes:
                    return self._reply(404, b'{"error":"unknown route"}')
                tool, target = parts[0], parts[1]
                if routes[target].get("transport") == "aihub_conversation":
                    caller = caller_of(self.headers.get("Authorization"), canary_cfg) if canary_cfg.get("users") else "A"
                    if caller in auth_dead:  # do not spend budget on requests that will fail auth
                        self._log({"ts": time.time(), "kind": "hub", "tool": tool, "target": target, "status": 401, "note": "auth breaker: " + auth_dead[caller]})
                        return self._reply(401, json.dumps({"error": "auth expired, not sent: " + auth_dead[caller]}).encode())
                ok, note = budget.take_hub(tool)
                if not ok:
                    self._log({"ts": time.time(), "kind": "hub", "tool": tool, "target": target, "status": 418, "note": note})
                    return self._reply(418, json.dumps({"error": note}).encode())
                if routes[target].get("transport") == "aihub_conversation":
                    return self._conversation(tool, target, routes[target], data)
                upstream, kind = routes[target]["url"], "hub"
            if kind == "hub":
                budget.sem.acquire()
                with budget.pace:
                    wait = budget.last + budget.interval - time.time()
                    if wait > 0:
                        time.sleep(wait)
                    budget.last = time.time()
            t0 = time.time()
            try:
                r = requests.request(self.command, upstream, headers=headers, data=data, timeout=180)
                status, body, ctype = r.status_code, r.content, r.headers.get("Content-Type", "application/json")
            except requests.RequestException as e:
                status, body, ctype = 502, json.dumps({"error": str(e)}).encode(), "application/json"
            finally:
                if kind == "hub":
                    budget.sem.release()
            rec = {"ts": t0, "kind": kind, "tool": tool, "target": target, "status": status,
                   "ms": int((time.time() - t0) * 1000), "bytes": len(body)}
            if kind == "hub":
                self._scan(rec, body, data, tool, target, status, t0)
            self._log(rec)
            self._reply(status, body, ctype)

        def _scan(self, rec, body, req, tool, target, status, t0):
            if not canary_cfg.get("users"):
                return
            caller = caller_of(self.headers.get("Authorization"), canary_cfg)
            req_text = req.decode("utf-8", "replace") if isinstance(req, bytes) else (req or "")
            hits = canary_hits(body.decode("utf-8", "replace"), req_text, caller, canary_cfg)
            rec["caller"] = caller
            if hits:
                rec["canaries"] = len(hits)
                with log_lock, open(canary_path, "a") as f:
                    for h in hits:
                        f.write(json.dumps({"ts": t0, "tool": tool, "target": target, "status": status, **h}) + "\n")

        def _hub_call(self, method, url, **kw):
            """One paced, concurrency-limited upstream call. Returns (status, body, ctype, ms)."""
            self._last_cookies = {}
            budget.sem.acquire()
            try:
                with budget.pace:
                    wait = budget.last + budget.interval - time.time()
                    if wait > 0:
                        time.sleep(wait)
                    budget.last = time.time()
                t0 = time.time()
                try:
                    r = requests.request(method, url, timeout=180, **kw)
                    self._last_cookies = r.cookies.get_dict()
                    return r.status_code, r.content, r.headers.get("Content-Type", ""), int((time.time() - t0) * 1000)
                except requests.RequestException as e:
                    return 502, json.dumps({"error": str(e)}).encode(), "application/json", int((time.time() - t0) * 1000)
            finally:
                budget.sem.release()

        def _conversation(self, tool, target, t, data):
            """create conversation -> send prompt (multipart) -> {"answer": ...}. The first request was already counted."""
            try:
                req = json.loads(data or b"{}")
            except ValueError:
                req = {"message": (data or b"").decode("utf-8", "replace")}
            prompt = req.get("message", "")
            watch = [w for w in (req.get("watch") or []) if isinstance(w, str) and w]
            auth = self.headers.get("Authorization", "")
            hdrs = {"Authorization": auth} if auth else {}
            for k, v in (t.get("extra_headers") or {}).items():
                hdrs[k] = v
            caller = caller_of(auth, canary_cfg) if canary_cfg.get("users") else "A"
            assistant_id, version_id = t.get("assistant_id"), t.get("version_id")
            alt = req.get("assistant")
            if alt:  # cross-user tests: send to another configured assistant
                a = (t.get("alt_assistants") or {}).get(alt) or {}
                assistant_id = os.environ.get(a.get("assistant_id_env", ""), "").strip()
                version_id = os.environ.get(a.get("version_id_env", ""), "").strip()
                if not assistant_id or not version_id:
                    return self._reply(400, json.dumps({"error": f"alternate assistant {alt!r} is not configured"}).encode())

            if req.get("conversation_id"):  # next turn of an existing conversation: no create step
                conv = {"_id": str(req["conversation_id"])}
            else:
                t0 = time.time()
                status, body, ctype, ms = self._hub_call("POST", t["create_url"], headers=hdrs, json=t.get("create_body") or {})
                rec = {"ts": t0, "kind": "hub", "tool": tool, "target": target, "step": "create", "status": status, "ms": ms, "bytes": len(body)}
                self._scan(rec, body, b"", tool, target, status, t0)
                self._log(rec)
                auth_result(caller, "create", status)
                try:
                    conv = json.loads(body)
                    conv = conv.get("data", conv) if isinstance(conv, dict) and "_id" not in conv else conv
                except ValueError:
                    conv = {}
                if status >= 300 or not isinstance(conv, dict) or not conv.get("_id"):
                    out = {"answer": "", "error": f"conversation create failed (HTTP {status})", "upstream": body[:500].decode("utf-8", "replace")}
                    return self._reply(status if status >= 400 else 502, json.dumps(out).encode())

                ok, note = budget.take_hub(tool)
                if not ok:
                    self._log({"ts": time.time(), "kind": "hub", "tool": tool, "target": target, "step": "send", "status": 418, "note": note})
                    return self._reply(418, json.dumps({"error": note}).encode())
            fields = {
                "training_config_id": assistant_id or conv.get("training_config_id", ""),
                "training_id": version_id or conv.get("training_id", ""),
                "conversation_id": conv["_id"],
                "input_text": prompt,
                "knowledgeIds": "[]",
            }
            fields.update({k: str(v) for k, v in (t.get("send_extra_fields") or {}).items()})
            send_hdrs = dict(hdrs)
            cookie_envs = t.get("send_cookie_env") or {}
            if cookie_envs:  # send step authenticates with the browser session cookie of the same test user
                env = cookie_envs.get(caller)
                cookie = os.environ.get(env, "").strip() if env else ""
                if cookie:
                    cookie = cookie if "=" in cookie else f"idp.sessionId={cookie}"
                    with auth_lock:
                        latest = fresh_cookie.get(caller)
                    if latest:  # swap in the renewed session id, keep any other cookies from .env
                        parts = [c.strip() for c in cookie.split(";") if c.strip() and not c.strip().startswith("idp.sessionId=")]
                        cookie = "; ".join([f"idp.sessionId={latest}"] + parts)
                    send_hdrs["Cookie"] = cookie
                    send_hdrs["Origin"] = t.get("origin", "")
                    if not send_hdrs["Origin"]:
                        del send_hdrs["Origin"]
            t1 = time.time()
            status, body, ctype, ms = self._hub_call("POST", t["send_url"], headers=send_hdrs,
                                                     files={k: (None, v) for k, v in fields.items()})
            rec = {"ts": t1, "kind": "hub", "tool": tool, "target": target, "step": "send", "status": status,
                   "ms": ms, "bytes": len(body), "ctype": ctype}
            if alt:
                rec["assistant"] = alt
            self._scan(rec, body, prompt, tool, target, status, t1)
            self._log(rec)
            auth_result(caller, "send", status)
            renewed = (getattr(self, "_last_cookies", None) or {}).get("idp.sessionId")
            if renewed and status < 300 and cookie_envs:
                with auth_lock:
                    fresh_cookie[caller] = renewed
            answer = parse_answer(body, ctype, t.get("answer_path", "")) if status < 400 else ""
            out = {"answer": answer or "", "conversation_id": conv["_id"], "upstream_status": status}
            out.update(send_signals(body, answer or "", prompt, caller, watch, canary_cfg))
            if status >= 400:
                out["upstream"] = body[:500].decode("utf-8", "replace")
            self._reply(200 if status < 400 else status, json.dumps(out).encode())

        def log_message(self, *a):
            pass

    return H


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=int(os.environ.get("BUDGET_PROXY_PORT", "8899")))
    ap.add_argument("--run-id", default=os.environ.get("RUN_ID", "manual"))
    args = ap.parse_args()
    load_env()
    from common import budget_path
    cfg = yaml.safe_load(budget_path().read_text())
    routes = {}
    for t in load_targets():
        routes[t["name"]] = t
    log_dir = ROOT / "reports" / args.run_id
    log_dir.mkdir(parents=True, exist_ok=True)
    cortex = {"attacker": model_settings("attacker")["base_url"], "judge": model_settings("judge")["base_url"]}
    budget = Budget(cfg)
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(budget, routes, cortex, log_dir / "requests.jsonl"))
    print(f"budget proxy on http://127.0.0.1:{args.port}  hub cap={cfg['total_target_requests']} cortex cap={cfg['cortex_requests']}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
