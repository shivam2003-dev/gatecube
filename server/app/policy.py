"""What the gate asks for, chosen by the owner. Everything here is deterministic."""
import re
from fnmatch import fnmatchcase

import yaml

DEFAULT = {"scope": "all", "days": 30, "coverage": None, "deny": [], "strict_ai": False}
SAFETY = ("vulnerability", "iac", "crypto", "dependency", "malware", "secret")


def allowed(expression, deny):
    """False when every way to use the package needs a denied licence. "MIT OR GPL-3.0-only" is fine if MIT is."""
    ways = re.split(r"\s+OR\s+", expression.replace("(", " ").replace(")", " ").strip(), flags=re.I)
    bad = lambda name: any(fnmatchcase(name.strip().lower(), d.lower()) for d in deny)
    return any(not any(bad(part) for part in re.split(r"\s+(?:AND|WITH)\s+", way, flags=re.I)) for way in ways)


def denied(licences, deny):
    return [l for l in licences if not allowed(l, deny)] if deny else []


def judge_pull(added, new_licences, assisted, policy, failed):
    """The gate for one pull request. It looks only at what the change adds."""
    count = lambda cats, sevs: sum(f["category"] in cats and f["severity"] in sevs for f in added)
    real = [f for f in added if f["rule"] in ("package-not-found", "package-lookalike", "package-new")]
    conditions = [
        {"name": "Adds no malware", "found": count(("malware",), ("critical", "high", "medium", "low"))},
        {"name": "Adds no secret", "found": count(("secret",), ("critical", "high"))},
        {"name": "Adds no critical or high security finding", "found": count(("vulnerability", "iac", "crypto", "dependency"), ("critical", "high"))},
        {"name": "Every new package is real and established", "found": len(real)},
    ]
    if policy["deny"]:
        conditions.append({"name": "Adds no package with a licence you do not allow", "found": new_licences})
    if policy["strict_ai"] and assisted:
        conditions.append({"name": "AI-assisted change: adds no medium finding either", "found": count(SAFETY + ("quality",), ("medium",))})
    return {"gate": "failed" if any(c["found"] for c in conditions) else "unknown" if failed else "passed", "conditions": conditions}


def read_rule(body):
    """One Semgrep rule from YAML, alone or as the only entry under "rules"."""
    try:
        rule = yaml.safe_load(body)
    except yaml.YAMLError as exc:
        raise ValueError(f"The rule is not valid YAML: {exc}") from None
    if isinstance(rule, dict) and isinstance(rule.get("rules"), list) and len(rule["rules"]) == 1:
        rule = rule["rules"][0]
    if not isinstance(rule, dict) or not rule.get("languages") or not rule.get("message"):
        raise ValueError("The rule needs languages, message and a pattern")
    return rule
