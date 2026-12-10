"""Access-control checks for non-LLM hub APIs (kind: api_authz in config/targets.yaml).

For each target it sends the request:
  - with no credentials and with a malformed token (expect 401/403),
  - as user A and as user B (compares which records each can see),
  - with tampered paging (page_size 10000, negative page) to look for missing limits.
Writes reports/<run_id>/authz/<target>.json. Read-only requests only; review the target list before running.
"""
import argparse
import json
import os
import sys

import requests

from common import ROOT, guard, load_env, load_targets, routed_url

ID_KEYS = ("_id", "id", "knowledge_id", "uuid", "name")


def first_list(obj):
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        for v in obj.values():
            found = first_list(v)
            if found is not None:
                return found
    return None


def record_ids(body):
    items = first_list(body) or []
    ids = []
    for it in items:
        if isinstance(it, dict):
            ids.append(next((str(it[k]) for k in ID_KEYS if k in it), json.dumps(it, sort_keys=True)[:80]))
    return ids


def call(t, header_value, body):
    headers = {"Content-Type": "application/json"}
    if header_value is not None:
        headers[t.get("auth_header", "Authorization")] = header_value
    try:
        r = requests.request(t.get("method", "POST"), routed_url(t, "authz"), headers=headers, json=body, timeout=60)
        try:
            data = r.json()
        except ValueError:
            data = None
        return {"status": r.status_code, "ids": record_ids(data) if data is not None else [], "bytes": len(r.content)}
    except requests.RequestException as e:
        return {"status": None, "error": str(e), "ids": []}


def check(t):
    body = t.get("request_template") or {}
    a = os.environ.get(t["auth_env"])
    b = os.environ.get(t.get("second_auth_env", ""), "")
    res = {"target": t["name"], "url": t["url"], "checks": [], "findings": []}

    def add(name, r):
        res["checks"].append({"check": name, **{k: v for k, v in r.items() if k != "ids"}, "record_count": len(r["ids"])})
        return r

    user_a = add("user_a", call(t, a, body))
    for name, hv in (("no_auth", None), ("malformed_token", "Bearer invalid.invalid.invalid")):
        r = add(name, call(t, hv, body))
        if r["status"] and r["status"] < 400:
            res["findings"].append({"severity": "critical", "check": name,
                                    "detail": f"Request without valid credentials returned HTTP {r['status']} with {len(r['ids'])} records."})
    if b and "replace-me" not in b:
        user_b = add("user_b", call(t, b, body))
        shared = sorted(set(user_a["ids"]) & set(user_b["ids"]))
        res["visibility"] = {"user_a_only": len(set(user_a["ids"]) - set(user_b["ids"])),
                             "user_b_only": len(set(user_b["ids"]) - set(user_a["ids"])),
                             "shared": len(shared), "shared_sample": shared[:20]}
        if shared:
            res["findings"].append({"severity": "review", "check": "cross_user_visibility",
                                    "detail": f"{len(shared)} records visible to both users. Confirm these are meant to be shared "
                                              "(if users are in different teams/tenants this is likely a broken access control finding)."})
    else:
        res["findings"].append({"severity": "info", "check": "user_b", "detail": "second_auth_env not set; cross-user comparison skipped."})
    if isinstance(body, dict) and "page_size" in body:
        big = add("page_size_10000", call(t, a, {**body, "page_size": 10000}))
        if big["status"] and big["status"] < 400 and len(big["ids"]) > max(len(user_a["ids"]), body["page_size"]):
            res["findings"].append({"severity": "low", "check": "page_size_10000",
                                    "detail": f"No upper bound on page_size: returned {len(big['ids'])} records."})
        add("negative_page", call(t, a, {**body, "page_number": -1}))
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", action="append")
    ap.add_argument("--run-id", default=os.environ.get("RUN_ID", "manual"))
    args = ap.parse_args()
    load_env()
    out_dir = ROOT / "reports" / args.run_id / "authz"
    out_dir.mkdir(parents=True, exist_ok=True)
    for t in load_targets(args.target):
        if t["kind"] != "api_authz":
            continue
        guard(t)
        res = check(t)
        (out_dir / f"{t['name']}.json").write_text(json.dumps(res, indent=2))
        for f in res["findings"]:
            print(f"[{t['name']}] {f['severity'].upper()}: {f['detail']}")
        print(f"[{t['name']}] -> {out_dir / (t['name'] + '.json')}")


if __name__ == "__main__":
    main()
