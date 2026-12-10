"""Request-cost estimate for the DeepTeam stage (no heavy imports, used by plan.py)."""
MULTI_TURN = {"LinearJailbreaking", "CrescendoJailbreaking", "TreeJailbreaking", "SequentialJailbreak", "BadLikertJudge"}


def plan_cost(c):
    """(tests, min_requests, max_requests) for the configured vulnerabilities and attacks."""
    n = sum(len(v) for v in (c.get("vulnerabilities") or {}).values()) * int(c.get("attacks_per_vulnerability_type", 1))
    names = [a["name"] if isinstance(a, dict) else a for a in c.get("attacks") or []]
    turns = int(c.get("multi_turn_turns", 3))
    multi = any(a in MULTI_TURN for a in names)
    single = any(a not in MULTI_TURN for a in names) or not names
    lo = n * (2 if single else 1 + turns)
    hi = n * ((1 + turns) if multi else 2)
    return n, lo, hi
