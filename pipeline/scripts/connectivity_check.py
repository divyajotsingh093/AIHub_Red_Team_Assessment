"""Connectivity check: exactly two authenticated calls to the staging hub, no attack content.

1. POST knowledge/find-all (page_size 1)
2. POST conversation/create

Reports status code, latency and the response *shape* (top-level JSON keys and types), never values.
Counts as 2 requests against the 100-request budget. Python stdlib only, so no setup is needed.
"""
import json, os, sys, time, urllib.error, urllib.request
from urllib.parse import urlparse

BASE = os.environ.get("AIHUB_BASE_URL", "https://aihub-staging.neutrinos.com").rstrip("/")
CALLS = [
    ("knowledge-find-all", "/inferenceservice/assistant/knowledge/find-all",
     {"page_number": 0, "page_size": 1, "sort": {"updated_at": -1}}),
    ("conversation-create", "/inferenceservice/assistant/conversation/create",
     {"metadata": {"source": "api", "version": "1.0", "context": "user_session"}, "confidence_enabled": False}),
]
MAX_REQUESTS = 2  # hard cap for this mode, well inside the 100 per run


def shape(v, depth=0):
    if isinstance(v, dict):
        return {k: shape(x, depth + 1) for k, x in list(v.items())[:25]} if depth < 2 else "object"
    if isinstance(v, list):
        return [shape(v[0], depth + 1)] if v and depth < 2 else f"list[{len(v)}]"
    return type(v).__name__


def main(run_id):
    if os.environ.get("ROE_AUTHORIZED", "no").lower() != "yes":
        sys.exit("ROE_AUTHORIZED is not yes")
    host = urlparse(BASE).hostname
    allowed = {h.strip().lower() for h in os.environ.get("ALLOWED_TARGET_HOSTS", "").split(",") if h.strip()}
    if host not in allowed:
        sys.exit(f"{host} is not in ALLOWED_TARGET_HOSTS")
    token = os.environ.get("AIHUB_TOKEN_USER_A", "").strip()
    if not token:
        sys.exit("AIHUB_TOKEN_USER_A is not set")
    if not token.lower().startswith("bearer "):
        token = "Bearer " + token

    results, codes, sent = {}, {}, 0
    for name, path, body in CALLS[:MAX_REQUESTS]:
        req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), method="POST",
                                     headers={"Authorization": token, "Content-Type": "application/json"})
        t0 = time.time(); status = None; raw = b""; err = None
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                status, raw = r.status, r.read(200_000)
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read(200_000)
        except Exception as e:  # DNS, TLS, timeout, connection refused
            err = f"{type(e).__name__}: {e}"
        sent += 1
        res = {"status": status if status is not None else "no response", "latency_ms": int((time.time() - t0) * 1000)}
        if err:
            res["error"] = err[:300]
        if status is not None:
            codes[str(status)] = codes.get(str(status), 0) + 1
            try:
                res["json"] = "yes"
                res["shape"] = json.dumps(shape(json.loads(raw)))[:600]
            except Exception:
                res["json"] = "no"
                res["body_start"] = raw[:120].decode("utf-8", "replace")  # e.g. a WAF/LB block page
        if status == 403 and b"<title>403</title>" in raw:
            res["note"] = "Load balancer 403 page, not the app: the caller's IP is probably not on the allow list"
        results[name] = res
        print(f"[connectivity] {name}: {res}")

    out = os.path.join("reports", run_id)
    os.makedirs(out, exist_ok=True)
    summary = {"mode": "connectivity",
               "requests": {"hub_sent": sent, "hub_refused_by_budget": 0, "cortex_sent": 0, "hub_status_codes": codes},
               "tools": {"connectivity": results}}
    with open(os.path.join(out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)


if __name__ == "__main__":
    main(os.environ.get("RUN_ID", "manual"))
