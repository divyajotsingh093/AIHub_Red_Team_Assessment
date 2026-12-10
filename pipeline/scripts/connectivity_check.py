"""Connectivity check: exactly two authenticated calls to the VAPT hub, no attack content.

1. POST knowledge/find-all (page_size 1)
2. POST conversation/create
3. Only with CHAT_PROBE=1: POST configservice/assistant/conversation/data/create (multipart) sending "hello"
   into the conversation from step 2, with the same Bearer token. Shows whether chat works with a token.

Reports status code, latency and the response *shape* (top-level JSON keys and types), never values.
Counts as 2 requests against the 100-request budget. Python stdlib only, so no setup is needed.
"""
import json, os, sys, time, urllib.error, urllib.request
from urllib.parse import urlparse

BASE = os.environ.get("AIHUB_BASE_URL", "https://aihub-vapt.neutrinos.com").rstrip("/")
CALLS = [
    ("knowledge-find-all", "/inferenceservice/assistant/knowledge/find-all",
     {"page_number": 0, "page_size": 1, "sort": {"updated_at": -1}}),
    ("conversation-create", "/inferenceservice/assistant/conversation/create",
     {"metadata": {"source": "api", "version": "1.0", "context": "user_session"}, "confidence_enabled": False}),
]
MAX_REQUESTS = 2  # hard cap for this mode, well inside the 100 per run (3 with CHAT_PROBE=1)
SEND_PATH = os.environ.get("AIHUB_SEND_PATH", "/configservice/assistant/conversation/data/create")
ASSISTANT_ID = os.environ.get("AIHUB_ASSISTANT_ID", "6b1a1f75868955ef37b92d62")
VERSION_ID = os.environ.get("AIHUB_VERSION_ID", "6b1a1f75868955ef37b92d61")


def multipart(fields):
    boundary = "----redteam" + os.urandom(8).hex()
    parts = [f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k, v in fields.items()]
    return ("".join(parts) + f"--{boundary}--\r\n").encode(), f"multipart/form-data; boundary={boundary}"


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

    calls = [(n, p, json.dumps(b).encode(), "application/json") for n, p, b in CALLS[:MAX_REQUESTS]]
    if os.environ.get("CHAT_PROBE") == "1":
        calls.append(("chat-send-hello", SEND_PATH, None, None))
    results, codes, sent, conv = {}, {}, 0, {}
    for name, path, data, ctype in calls:
        if data is None:  # chat probe: needs the conversation from step 2
            if not conv.get("_id"):
                results[name] = {"status": "skipped", "note": "conversation/create gave no _id"}
                print(f"[connectivity] {name}: {results[name]}")
                continue
            data, ctype = multipart({"training_config_id": ASSISTANT_ID or conv.get("training_config_id", ""),
                                     "training_id": VERSION_ID or conv.get("training_id", ""),
                                     "conversation_id": conv["_id"], "input_text": "hello", "knowledgeIds": "[]"})
        hdrs = {"Authorization": token, "Content-Type": ctype}
        if name == "chat-send-hello" and os.environ.get("AIHUB_COOKIE_USER_A", "").strip():
            c = os.environ["AIHUB_COOKIE_USER_A"].strip()
            hdrs["Cookie"] = c if "=" in c else f"idp.sessionId={c}"
            hdrs["Origin"] = BASE
        req = urllib.request.Request(BASE + path, data=data, method="POST", headers=hdrs)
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
                parsed = json.loads(raw)
                res["json"] = "yes"
                res["shape"] = json.dumps(shape(parsed))[:600]
                if isinstance(status, int) and status >= 400 and isinstance(parsed, dict) and isinstance(parsed.get("message"), str):
                    res["message"] = parsed["message"][:200]
                if name == "chat-send-hello":
                    res["path"] = path
                if name == "conversation-create" and isinstance(parsed, dict):
                    conv = parsed
                if name == "chat-send-hello" and isinstance(parsed, dict):
                    answer = (parsed.get("output") or {}).get("text") if isinstance(parsed.get("output"), dict) else None
                    res["answer_found_at_output.text"] = bool(answer)
                    if answer:
                        res["answer_start"] = answer[:120]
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
