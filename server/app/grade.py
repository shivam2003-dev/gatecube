"""Ratings and the quality gate. Deterministic: same findings, same result."""
from psycopg.types.json import Jsonb

SEVERITIES = ("critical", "high", "medium", "low")
CATEGORIES = ("vulnerability", "secret", "malware", "dependency", "image", "iac", "crypto", "quality", "ai")  # ai is advice and belongs to no face
FACES = {"code": ("vulnerability", "secret", "iac", "crypto"), "supply": ("dependency", "image", "malware"), "quality": ("quality",)}
WORST = {"critical": "E", "high": "D", "medium": "C", "low": "B"}
MINUTES_PER_LINE = 30  # cost to write one line, the default of the SQALE method that SonarQube also uses
DEBT = ((0.05, "A"), (0.10, "B"), (0.20, "C"), (0.50, "D"))
LETTERS = "ABCDE"


def worst(*letters):
    return max((l for l in letters if l), default=None)


def debt_letter(ratio):
    return next((letter for limit, letter in DEBT if ratio <= limit), "E")


def grade(counts, lines, failed_steps=(), reliability=(), debt=0):
    """counts: {(category, severity): open findings}; reliability: severities of open reliability findings; debt: minutes.

    A face whose scan step failed gets no letter, never an A.
    """
    def total(cats, sevs=SEVERITIES):
        return sum(counts.get((c, s), 0) for c in cats for s in sevs)

    failed_steps = set(failed_steps)
    unknown = {"code": {"sast", "secrets", "cbom", "lint"} & failed_steps, "supply": {"deps", "malware", "images"} & failed_steps}
    letters = {}
    for face in ("code", "supply"):
        top = next((s for s in SEVERITIES if total(FACES[face], (s,))), None)
        letters[face] = WORST[top] if top else "A"
        if unknown[face] and letters[face] != "E":
            letters[face] = None
    ratio = debt / (MINUTES_PER_LINE * max(lines, 1))
    top = next((s for s in SEVERITIES if s in reliability), None)
    parts = {"reliability": WORST[top] if top else "A", "maintainability": debt_letter(ratio)}
    if {"sast", "stats", "lint"} & failed_steps:
        parts = {k: v if v == "E" else None for k, v in parts.items()}
    # The weaker half decides: tidy code that fails is not good code.
    letters["quality"] = worst(*parts.values()) if all(parts.values()) or "E" in parts.values() else None

    conditions = [
        {"name": "No malware", "found": total(("malware",))},
        {"name": "No critical or high secrets", "found": total(("secret",), ("critical", "high"))},
        {"name": "No critical code or config issues", "found": total(("vulnerability", "iac", "crypto"), ("critical",))},
        {"name": "No critical dependency vulnerabilities", "found": total(("dependency",), ("critical",))},
        {"name": "No critical image vulnerabilities that have a fix", "found": total(("image",), ("critical",))},
    ]
    if any(c["found"] for c in conditions):
        gate = "failed"
    elif {"sast", "secrets", "deps", "malware", "cbom", "lint", "images"} & failed_steps:
        gate = "unknown"
    else:
        gate = "passed"
    return {"faces": letters, "parts": parts, "debt_minutes": debt, "debt_ratio": round(ratio, 4), "gate": gate, "conditions": conditions}


def regrade(conn, repo_id):
    """Recompute the latest finished scan's grades from the findings open now."""
    scan = conn.execute("select id, stats from scans where repo_id=%s and status in ('done','partial') "
                        "order by id desc limit 1", (repo_id,)).fetchone()
    if not scan:
        return
    counts = {(r["category"], r["severity"]): r["n"] for r in conn.execute(
        # An image problem nobody has fixed yet cannot be solved by updating, so it is shown but does not count.
        "select category, severity, count(*) n from findings where repo_id=%s and status='open' "
        "and not (category='image' and coalesce(jsonb_array_length(meta->'fixed'), 0)=0) group by 1,2", (repo_id,))}
    failed = [r["step"] for r in conn.execute("select step from scan_steps where scan_id=%s and status='failed'", (scan["id"],))]
    unreliable = [r["severity"] for r in conn.execute(
        "select distinct severity from findings where repo_id=%s and status='open' and category='quality' and meta->>'aspect'='reliability'", (repo_id,))]
    debt = conn.execute("select coalesce(sum(coalesce((meta->>'effort')::float, 10)), 0) n from findings where repo_id=%s and status='open' "
                        "and category='quality' and coalesce(meta->>'aspect', '')<>'reliability'", (repo_id,)).fetchone()["n"]
    conn.execute("update scans set grades=%s where id=%s",
                 (Jsonb(grade(counts, scan["stats"].get("code", 0), failed, unreliable, round(debt))), scan["id"]))


def average(letters):
    """Average rating as (letter, number). Halves round to the weaker letter, as SonarQube portfolios do."""
    known = [LETTERS.index(l) + 1 for l in letters if l]
    if not known:
        return None
    return LETTERS[int(sum(known) / len(known) + 0.5) - 1]


def releasability(gates):
    """Share of repositories that pass the gate. One without a result does not count as passing."""
    if not gates:
        return None
    share = sum(g == "passed" for g in gates) / len(gates)
    return next((l for limit, l in ((0.8, "A"), (0.6, "B"), (0.4, "C"), (0.2, "D")) if share > limit), "E")
