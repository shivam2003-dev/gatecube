"""Ratings and the quality gate. Deterministic: same findings, same result."""

SEVERITIES = ("critical", "high", "medium", "low")
CATEGORIES = ("vulnerability", "secret", "malware", "dependency", "iac", "crypto", "quality")
FACES = {"code": ("vulnerability", "secret", "iac", "crypto"), "supply": ("dependency", "malware"), "quality": ("quality",)}
WORST = {"critical": "E", "high": "D", "medium": "C", "low": "B"}


def grade(counts, lines, failed_steps=()):
    """counts: {(category, severity): open findings}. A face whose scan step failed gets no letter, never an A."""
    def total(cats, sevs=SEVERITIES):
        return sum(counts.get((c, s), 0) for c in cats for s in sevs)

    unknown = {"code": {"sast", "secrets", "cbom"} & set(failed_steps),
               "supply": {"deps", "malware"} & set(failed_steps),
               "quality": {"sast", "stats"} & set(failed_steps)}
    letters = {}
    for face in ("code", "supply"):
        worst = next((s for s in SEVERITIES if total(FACES[face], (s,))), None)
        letters[face] = WORST[worst] if worst else "A"
        if unknown[face] and letters[face] != "E":
            letters[face] = None
    density = total(FACES["quality"]) / max(lines / 1000, 1)
    letters["quality"] = None if unknown["quality"] else next(
        (l for limit, l in ((1, "A"), (5, "B"), (10, "C"), (20, "D")) if density <= limit), "E")

    conditions = [
        {"name": "No malware", "found": total(("malware",))},
        {"name": "No critical or high secrets", "found": total(("secret",), ("critical", "high"))},
        {"name": "No critical code or config issues", "found": total(("vulnerability", "iac", "crypto"), ("critical",))},
        {"name": "No critical dependency vulnerabilities", "found": total(("dependency",), ("critical",))},
    ]
    if any(c["found"] for c in conditions):
        gate = "failed"
    elif {"sast", "secrets", "deps", "malware", "cbom"} & set(failed_steps):
        gate = "unknown"
    else:
        gate = "passed"
    return {"faces": letters, "density": round(density, 1), "gate": gate, "conditions": conditions}


def regrade(conn, repo_id):
    """Recompute the latest finished scan's grades from the findings open now."""
    scan = conn.execute("select id, stats from scans where repo_id=%s and status in ('done','partial') "
                        "order by id desc limit 1", (repo_id,)).fetchone()
    if not scan:
        return
    from psycopg.types.json import Jsonb
    counts = {(r["category"], r["severity"]): r["n"] for r in conn.execute(
        "select category, severity, count(*) n from findings where repo_id=%s and status='open' group by 1,2", (repo_id,))}
    failed = [r["step"] for r in conn.execute("select step from scan_steps where scan_id=%s and status='failed'", (scan["id"],))]
    conn.execute("update scans set grades=%s where id=%s",
                 (Jsonb(grade(counts, scan["stats"].get("code", 0), failed)), scan["id"]))
