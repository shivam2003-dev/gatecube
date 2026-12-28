"""Small, deliberate bugs. A test suite that still passes with one of them does not check that line."""
import re

SWAPS = [(r"==", "!="), (r"!=", "=="), (r"<=", ">"), (r">=", "<"), (r"(?<![<=>-])<(?![<=])", ">="), (r"(?<![<=>-])>(?![>=])", "<="),
         (r"\band\b", "or"), (r"\bor\b", "and"), (r"&&", "||"), (r"\|\|", "&&"), (r"\bTrue\b", "False"), (r"\bFalse\b", "True"),
         (r"\btrue\b", "false"), (r"\bfalse\b", "true"), (r"(?<=[\w)] )\+(?= [\w(])", "-"), (r"(?<=[\w)] )-(?= [\w(])", "+"),
         (r"\breturn (?!None|null|$)[^;\n]+", "return None")]
SKIP = re.compile(r"^\s*(#|//|\*|/\*|import |from |export \* |\"\"\"|@)|=>\s*$")


def mutants(files, spans, limit=12):
    """files: {path: text}; spans: {path: [[first, last], ...]}. One mutant per line, spread across files."""
    per_file = []
    for path, text in files.items():
        lines, found = text.split("\n"), []
        js = not path.endswith(".py")
        for first, last in spans.get(path, []):
            for n in range(first, min(last, len(lines)) + 1):
                line = lines[n - 1]
                if SKIP.search(line) or "'" in line and line.count("'") > 4:
                    continue
                for pattern, new in SWAPS:
                    if js and pattern.startswith(r"\breturn"):
                        new = "return null"
                    if js and re.search(r"</?[A-Za-z]", line) and pattern[-1] not in "=&|":
                        continue
                    changed = re.sub(pattern, new, line, count=1)
                    if changed != line:
                        found.append({"file": path, "line": n, "before": line.strip()[:200], "after": changed.strip()[:200],
                                      "content": "\n".join([*lines[:n - 1], changed, *lines[n:]])})
                        break
        if found:
            step = max(1, len(found) // limit)
            per_file.append(found[::step])
    out = []
    while per_file and len(out) < limit:
        for group in list(per_file):
            out.append(group.pop(0))
            if not group:
                per_file.remove(group)
    return out[:limit]
