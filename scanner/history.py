"""What git history says about the code: where change and complexity meet, what changes together, who knows it.

Results are about files. People are counted, never named or ranked.
"""
import re
import subprocess
from collections import Counter, defaultdict
from itertools import combinations
import posixpath


def log(root, *args):
    return subprocess.run(["git", "-C", root, "log", "--no-merges", "--no-renames", "--numstat", "--format=%x1e%ct%x1f%aE", *args],
                          capture_output=True, text=True, errors="replace", check=True).stdout


def commits(text, keep):
    for entry in text.split("\x1e")[1:]:
        head, _, body = entry.partition("\n")
        when, _, who = head.partition("\x1f")
        rows = [r.split("\t") for r in body.splitlines() if r.count("\t") == 2]
        yield int(when), who.lower(), [(f, int(a)) for a, _, f in rows if a.isdigit() and f in keep]


def rank(values):
    """Percentile of each value, 0 to 1."""
    order = sorted(values.values())
    import bisect
    return {k: bisect.bisect_right(order, v) / len(order) for k, v in values.items()}


def analyse(year, everything, complexity, is_test):
    """complexity: {file: summed cognitive complexity}."""
    times, pairs = Counter(), Counter()
    for _, who, files in year:
        names = sorted({f for f, _ in files if not is_test(f)})
        times.update(names)
        if 1 < len(names) <= 25:  # a huge commit says nothing about coupling
            pairs.update(combinations(names, 2))
    wrote = defaultdict(Counter)
    for _, who, files in everything:
        if "[bot]" not in who:
            for f, added in files:
                wrote[f][who] += added
    busy = {f: n for f, n in times.items() if n > 1 and complexity.get(f)}
    a, b = rank(busy), rank({f: complexity[f] for f in busy})
    spots = sorted(({"file": f, "commits": busy[f], "complexity": complexity[f], "authors": len(wrote[f]),
                     "score": round(100 * (a[f] * b[f]) ** 0.5)} for f in busy), key=lambda s: (-s["score"], -s["complexity"]))
    coupled = [{"a": x, "b": y, "together": n, "share": round(100 * 2 * n / (times[x] + times[y]))}
               for (x, y), n in pairs.items() if n >= 5 and 2 * n / (times[x] + times[y]) >= 0.5]
    # How many people can leave before most files have nobody left who wrote a real part of them.
    knows = {f: {p for p, n in c.items() if n >= 0.2 * sum(c.values())} for f, c in wrote.items() if sum(c.values())}
    left, gone = {f: set(p) for f, p in knows.items()}, 0
    while left and sum(not p for p in left.values()) * 2 <= len(left):
        top = Counter(p for ps in left.values() for p in ps).most_common(1)
        if not top:
            break
        gone += 1
        for ps in left.values():
            ps.discard(top[0][0])
    return {"hotspots": spots[:25], "coupling": sorted(coupled, key=lambda c: (-c["share"], -c["together"]))[:25],
            "bus_factor": gone, "single_author_pct": round(100 * sum(len(c) == 1 for c in wrote.values()) / len(wrote)) if wrote else 0}


IMPORTS = {(".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"): re.compile(r"""(?:\bfrom|\brequire\(|^\s*import)\s*['"](\.[^'"]+)""", re.M),
           (".dart",): re.compile(r"""^\s*(?:import|export|part)\s+['"]([^'":]+)['"]""", re.M),
           (".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"): re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.M)}
PY = re.compile(r"^(?:from\s+(\.*[\w.]*)\s+import\s+([\w, ]+)|import\s+([\w.]+))", re.M)
JAVA = re.compile(r"^\s*import\s+([\w.]+);?\s*$", re.M)


def graph(texts):
    """{file: files it imports}, for languages where an import names a file."""
    files, edges = set(texts), {}
    modules = {re.sub(r"(/__init__)?\.py$", "", f).replace("/", "."): f for f in files if f.endswith(".py")}
    classes = {}
    for f in files:
        if f.endswith((".java", ".kt")):
            m = re.search(r"^\s*package\s+([\w.]+)", texts[f], re.M)
            classes[f"{m[1] + '.' if m else ''}{posixpath.basename(f).rsplit('.', 1)[0]}"] = f
    for f, text in texts.items():
        here, out = posixpath.dirname(f), set()
        if f.endswith(".py"):
            package = here.replace("/", ".")
            for source, names, plain in PY.findall(text):
                base = plain or source
                if source.startswith("."):
                    up = len(source) - len(source.lstrip("."))
                    base = ".".join([*([p for p in package.split(".") if p][:len([p for p in package.split(".") if p]) - up + 1]), *filter(None, [source.lstrip(".")])])
                for name in [base, *(f"{base}.{n.strip().split(' ')[0]}" for n in names.split(","))]:
                    hit = modules.get(name) or modules.get(f"{package}.{name}")
                    if hit:
                        out.add(hit)
        elif f.endswith((".java", ".kt")):
            out = {classes[n] for n in JAVA.findall(text) if n in classes}
        else:
            for exts, rx in IMPORTS.items():
                if f.endswith(exts):
                    for target in rx.findall(text):
                        base = posixpath.normpath(posixpath.join(here, target))
                        out |= {c for c in (base, *(base + e for e in exts), *(f"{base}/index{e}" for e in exts)) if c in files}
        edges[f] = out - {f}
    return edges


def cycles(edges):
    """Groups of files that import each other in a circle (Tarjan, without recursion)."""
    index, low, stack, on, out = {}, {}, [], set(), []
    for start in sorted(edges):
        if start in index:
            continue
        work = [(start, iter(sorted(edges[start])))]
        index[start] = low[start] = len(index)
        stack.append(start)
        on.add(start)
        while work:
            node, it = work[-1]
            for n in it:
                if n not in index:
                    index[n] = low[n] = len(index)
                    stack.append(n)
                    on.add(n)
                    work.append((n, iter(sorted(edges[n]))))
                    break
                if n in on:
                    low[node] = min(low[node], index[n])
            else:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[node])
                if low[node] == index[node]:
                    group = []
                    while not group or group[-1] != node:
                        group.append(stack.pop())
                        on.discard(group[-1])
                    if len(group) > 1:
                        out.append(sorted(group))
    return sorted(out, key=len, reverse=True)
