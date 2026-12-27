"""Code size, complexity and duplication."""
import hashlib
import json
import os
import re
import subprocess
from collections import Counter, defaultdict
from datetime import datetime, timezone

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "target", ".venv", "venv",
             "__pycache__", ".next", "third_party", "bower_components", "Pods"}
CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".go", ".rb", ".php",
            ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".swift", ".rs", ".scala", ".m", ".lua", ".sol", ".vue"}
# Data and prose. Counting a lockfile as code would make the quality grade look better than it is.
NOT_CODE = {"JSON", "YAML", "XML", "SVG", "Markdown", "Text", "CSV", "TOML", "INI", "Properties", "reStructuredText",
            "AsciiDoc", "diff", "Jupyter Notebook"}
MAX_BYTES = 1_000_000
COMPLEXITY_LIMIT = 15
DUP_WINDOW = 10


def walk(root, exts=None):
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = os.path.join(base, name)
            if exts and os.path.splitext(name)[1].lower() not in exts:
                continue
            if ".min." in name or os.path.islink(path) or os.path.getsize(path) > MAX_BYTES:
                continue
            yield path, os.path.relpath(path, root)


def read(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def duplicates(files):
    """files: {relpath: text}. Returns (duplicated line count, blocks)."""
    windows = defaultdict(list)
    for rel, text in files.items():
        lines = [(n, re.sub(r"\s+", " ", l.strip())) for n, l in enumerate(text.splitlines(), 1)]
        # Drop blanks, lone brackets and imports: they repeat without being copied logic.
        lines = [(n, l) for n, l in lines
                 if len(l) > 2 and not l.startswith(("import ", "from ", "#include", "using ", "//", "#", "*"))]
        for i in range(len(lines) - DUP_WINDOW + 1):
            chunk = lines[i:i + DUP_WINDOW]
            digest = hashlib.blake2b("\n".join(l for _, l in chunk).encode(), digest_size=12).digest()
            windows[digest].append((rel, i, [n for n, _ in chunk]))
    dup_lines, pairs = defaultdict(set), {}
    for hits in windows.values():
        if len(hits) < 2:
            continue
        for rel, _, nums in hits:
            dup_lines[rel].update(nums)
        first, second = hits[0], hits[1]
        # Consecutive windows of one copied block share the same offset, so they merge.
        key = (first[0], second[0], second[1] - first[1])
        start, end, other = pairs.get(key, (first[2][0], first[2][-1], second[2][0]))
        pairs[key] = (min(start, first[2][0]), max(end, first[2][-1]), min(other, second[2][0]))
    blocks = [{"file": a, "line": s, "end": e, "other": b, "other_line": o}
              for (a, b, _), (s, e, o) in pairs.items()]
    blocks.sort(key=lambda b: b["line"] - b["end"])
    return sum(map(len, dup_lines.values())), blocks


def git(root, *args):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True,
                          errors="replace", check=True).stdout


def git_stats(root):
    rows = [r.split("\t") for r in git(root, "log", "--format=%ct%x09%aE").splitlines()]
    now = datetime.now(timezone.utc).timestamp()
    weeks = Counter(int((now - int(t)) // 604800) for t, _ in rows)
    return {"commits": len(rows), "contributors": len({e.lower() for _, e in rows}),
            "last_commit": int(rows[0][0]) if rows else None,
            "weekly_commits": [weeks.get(w, 0) for w in range(25, -1, -1)]}


def run(root):
    import lizard

    raw = subprocess.run(["cloc", "--json", "--quiet", "--exclude-dir=" + ",".join(sorted(SKIP_DIRS)), root],
                         capture_output=True, text=True, check=True).stdout
    cloc = json.loads(raw) if raw.strip() else {}
    cloc.pop("SUM", None)
    cloc.pop("header", None)
    languages = sorted(({"name": k, "files": v["nFiles"], "code": v["code"], "comment": v["comment"]}
                        for k, v in cloc.items() if k not in NOT_CODE), key=lambda x: -x["code"])

    texts, functions, unparsed = {}, [], 0
    for path, rel in walk(root, CODE_EXT):
        texts[rel] = read(path)
        try:
            info = lizard.analyze_file.analyze_source_code(rel, texts[rel])
            functions += [(rel, f) for f in info.function_list]
        except Exception:
            unparsed += 1

    findings = []
    for rel, f in functions:
        if f.cyclomatic_complexity > COMPLEXITY_LIMIT:
            ccn = f.cyclomatic_complexity
            findings.append({
                "category": "quality", "rule": "complex-function", "file": rel, "line": f.start_line,
                "severity": "high" if ccn > 50 else "medium" if ccn > 25 else "low",
                "title": f"{f.name[:80]} has {ccn} code paths",
                "description": f"Cyclomatic complexity is {ccn}; the limit is {COMPLEXITY_LIMIT}. "
                               "Split it into smaller functions so each path can be tested.",
                "key": f.name})
    dup, blocks = duplicates(texts)
    for b in blocks[:200]:
        findings.append({
            "category": "quality", "rule": "duplicated-block", "severity": "low",
            "file": b["file"], "line": b["line"],
            "title": f"Lines {b['line']} to {b['end']} are copied elsewhere",
            "description": f"The same block appears in {b['other']} at line {b['other_line']}. Move it to one shared place.",
            "key": b["other"]})
    lines = sum(t.count("\n") + 1 for t in texts.values())
    ccns = [f.cyclomatic_complexity for _, f in functions]
    return {"findings": findings, "stats": {
        **{k: sum(l[k] for l in languages) for k in ("code", "comment", "files")},
        "languages": languages[:20], "functions": len(ccns), "unparsed_files": unparsed,
        "avg_complexity": round(sum(ccns) / len(ccns), 1) if ccns else 0,
        "complex_functions": sum(c > COMPLEXITY_LIMIT for c in ccns),
        "duplication_pct": round(100 * dup / lines, 1) if lines else 0, **git_stats(root)}}
