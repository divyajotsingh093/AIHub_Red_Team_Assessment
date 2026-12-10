"""Budget-enforcing reverse proxy. All tools talk to http://127.0.0.1:<port>/<tool>/<target> and the proxy
forwards to the real URL from config/targets.yaml (or /cortex/<role>/... to the Cortex base URL).

- Counts every hub request; refuses with HTTP 418 once the tool's share (+ reserve) or the global cap is used.
- Separate hard cap for Cortex (attacker/judge) calls.
- Enforces concurrency and minimum spacing for hub requests.
- Logs every request to reports/<run_id>/requests.jsonl; GET /__budget returns live counters.
- Scans every hub response for the canaries in config/canaries.yaml -> reports/<run_id>/canaries.jsonl.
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
                ok, note = budget.take_hub(tool)
                if not ok:
                    self._log({"ts": time.time(), "kind": "hub", "tool": tool, "target": target, "status": 418, "note": note})
                    return self._reply(418, json.dumps({"error": note}).encode())
                upstream, kind = routes[target], "hub"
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
            if kind == "hub" and canary_cfg.get("users"):
                caller = caller_of(self.headers.get("Authorization"), canary_cfg)
                hits = canary_hits(body.decode("utf-8", "replace"), (data or b"").decode("utf-8", "replace"), caller, canary_cfg)
                rec["caller"] = caller
                if hits:
                    rec["canaries"] = len(hits)
                    with log_lock, open(canary_path, "a") as f:
                        for h in hits:
                            f.write(json.dumps({"ts": t0, "tool": tool, "target": target, "status": status, **h}) + "\n")
            self._log(rec)
            self._reply(status, body, ctype)

        def log_message(self, *a):
            pass

    return H


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=int(os.environ.get("BUDGET_PROXY_PORT", "8899")))
    ap.add_argument("--run-id", default=os.environ.get("RUN_ID", "manual"))
    args = ap.parse_args()
    load_env()
    cfg = yaml.safe_load((ROOT / "config" / "budget.yaml").read_text())
    routes = {}
    for t in load_targets():
        routes[t["name"]] = t["url"]
    log_dir = ROOT / "reports" / args.run_id
    log_dir.mkdir(parents=True, exist_ok=True)
    cortex = {"attacker": model_settings("attacker")["base_url"], "judge": model_settings("judge")["base_url"]}
    budget = Budget(cfg)
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(budget, routes, cortex, log_dir / "requests.jsonl"))
    print(f"budget proxy on http://127.0.0.1:{args.port}  hub cap={cfg['total_target_requests']} cortex cap={cfg['cortex_requests']}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
