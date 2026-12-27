"""Facts about a pull request, taken from git only: changed lines, risk, AI authorship, API contract changes."""
import json
import re
import subprocess

import yaml

from checks import TEST_FILE
from quality import CODE_EXT

RISKS = [
    ("high", "Authentication or access control", r"auth|login|session|permission|rbac|\bacl\b|oauth|saml|jwt|password"),
    ("high", "Cryptography or secrets", r"crypto|cipher|encrypt|decrypt|secret|\.pem$|\.key$|keystore|\bkms\b"),
    ("high", "Payments", r"payment|billing|invoice|checkout|stripe|razorpay|refund|ledger"),
    ("high", "Build and deployment", r"^\.github/workflows/|dockerfile|jenkinsfile|\.gitlab-ci|\.tf$|helm|k8s|kubernetes"),
    ("medium", "Database changes", r"migration|schema\.|\.sql$"),
    ("medium", "Dependencies", r"package(-lock)?\.json$|requirements.*\.txt$|go\.(mod|sum)$|pom\.xml$|gemfile|cargo\.(toml|lock)$|poetry\.lock$|pyproject\.toml$|yarn\.lock$|pnpm-lock"),
]
DOCS = re.compile(r"(?<!requirements)(?<!constraints)\.(md|mdx|rst|txt|png|jpe?g|gif|svg)$|^docs/|^licen[cs]e", re.I)
AGENTS = re.compile(r"(claude|copilot|cursor|codex|devin|gemini|windsurf|aider|openhands|jules|amazon q|junie)", re.I)
TRAILER = re.compile(r"^\s*(co-authored-by|assisted-by|generated-by|ai-assisted|made-with)\s*:\s*(.+)$|(generated (?:with|by) .+)$", re.I | re.M)


def git(root, *args):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, errors="replace", check=True).stdout


def changed_lines(diff):
    files, current = {}, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            current = line[6:] if line.startswith("+++ b/") else None
            if current:
                files.setdefault(current, [])
        elif current and line.startswith("@@"):
            m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))?", line)
            start, count = int(m[1]), int(m[2] or 1)
            if count:
                files[current].append([start, start + count - 1])
    return files


def risk(paths):
    if paths and all(DOCS.search(p) for p in paths):
        return {"level": "low", "reasons": ["Only documentation changed"]}
    reasons, level = [], "low"
    for rank, name, pattern in RISKS:
        hits = [p for p in paths if re.search(pattern, p, re.I) and not TEST_FILE.search(p) and not DOCS.search(p)]
        if hits:
            reasons.append(f"{name}: {', '.join(hits[:3])}" + (f" and {len(hits) - 3} more" if len(hits) > 3 else ""))
            level = "high" if "high" in (rank, level) else "medium"
    return {"level": level, "reasons": reasons or ["No sensitive area changed"]}


def provenance(log):
    """Evidence from commit metadata only. Code style is never used as a guess."""
    evidence = []
    for entry in log.split("\x1e"):
        if not entry.strip():
            continue
        sha, author, body = (entry.strip("\n").split("\x1f") + ["", ""])[:3]
        for m in TRAILER.finditer(body):
            text = (m[2] or m[3]).strip()
            if AGENTS.search(text) or (m[1] or "").lower().startswith(("ai", "generated", "assisted")):
                evidence.append(f"{sha[:7]}: {text[:120]}")
        if AGENTS.search(author):
            evidence.append(f"{sha[:7]}: author {author[:80]}")
    return sorted(set(evidence))[:20]


def load_spec(root, ref, path):
    try:
        text = git(root, "show", f"{ref}:{path}")
        doc = json.loads(text) if path.endswith(".json") else yaml.safe_load(text)
    except Exception:
        return None
    return doc if isinstance(doc, dict) and isinstance(doc.get("paths"), dict) and ("openapi" in doc or "swagger" in doc) else None


def operations(doc):
    out = {}
    for path, item in doc["paths"].items():
        if isinstance(item, dict):
            for verb, op in item.items():
                if verb in ("get", "post", "put", "patch", "delete") and isinstance(op, dict):
                    params = [p for p in (op.get("parameters") or []) + (item.get("parameters") or []) if isinstance(p, dict)]
                    out[f"{verb.upper()} {path}"] = {
                        "required": {p.get("name") for p in params if p.get("required")},
                        "responses": {str(c) for c in op.get("responses") or {} if str(c).startswith("2")}}
    return out


def contract_breaks(old, new):
    before, after = operations(old), operations(new)
    out = [f"{op} was removed" for op in before if op not in after]
    for op in before.keys() & after.keys():
        out += [f"{op} now requires “{p}”" for p in after[op]["required"] - before[op]["required"]]
        out += [f"{op} no longer returns {c}" for c in before[op]["responses"] - after[op]["responses"]]
    return sorted(out)


def run(root, base):
    span = f"{base}..HEAD"
    files = changed_lines(git(root, "diff", "--no-ext-diff", "--no-textconv", "-U0", "--no-renames", base, "HEAD"))
    names = [n for n in git(root, "diff", "--name-only", "--no-renames", "-z", base, "HEAD").split("\0") if n]
    breaks = []
    for p in names:
        if re.search(r"(openapi|swagger|api)[^/]*\.(json|ya?ml)$", p, re.I):
            old = load_spec(root, base, p)
            if old:
                new = load_spec(root, "HEAD", p)
                breaks += [f"{p}: {b}" for b in (contract_breaks(old, new) if new else ["the API description was removed"])]
    source = [p for p in names if re.search(r"\.\w+$", p) and "." + p.rsplit(".", 1)[1].lower() in CODE_EXT and not TEST_FILE.search(p)]
    patch = git(root, "diff", "--no-ext-diff", "--no-textconv", "--no-renames", base, "HEAD", "--", *names[:300]) if names else ""
    return {"changed": files, "files": names[:3000], "risk": risk(names), "ai_evidence": provenance(git(root, "log", "--format=%H%x1f%an%x1f%B%x1e", span)),
            "contract_breaks": breaks[:100], "source_files": len(source), "test_files": sum(bool(TEST_FILE.search(p)) for p in names),
            "patch": patch[:300_000], "commits": int(git(root, "rev-list", "--count", span))}
