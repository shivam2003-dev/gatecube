"""Runs one scan step inside a throwaway container.

Every step reads /src and writes /out/result.json. Repository content is hostile input:
nothing from the repository is executed, installed or used as scanner configuration.
"""
import base64
import glob
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

from quality import SKIP_DIRS

SRC, OUT, DB = "/src", Path("/out"), Path("/db")
INPUT = json.loads((OUT / "input.json").read_text()) if (OUT / "input.json").exists() else {}
SEVERITIES = ["low", "medium", "high", "critical"]


def sh(args, ok=(0,), env=None, timeout=None):
    p = subprocess.run(args, capture_output=True, text=True, errors="replace",
                       env={**os.environ, **(env or {})}, timeout=timeout)
    if p.returncode not in ok:
        raise RuntimeError(f"{args[0]} exited with {p.returncode}: {(p.stderr or p.stdout).strip()[-800:]}")
    return p


def rel(path):
    path = path or ""
    return path[len(SRC) + 1:] if path.startswith(SRC + "/") else path.lstrip("/")


TOKEN = re.compile(r"(?=[A-Za-z0-9+/=_\-]*\d)[A-Za-z0-9+/=_\-]{24,}")


def snippet(file, line, end=None):
    """A few lines around a finding, with long random-looking tokens masked."""
    try:
        lines = Path(SRC, file).read_text(errors="replace").splitlines()
    except OSError:
        return None
    first = max(1, line - 2)
    last = min(len(lines), min(end or line, line + 8) + 2)
    return {"start": first, "lines": [TOKEN.sub(lambda m: m[0][:4] + "****", l[:300]) for l in lines[first - 1:last]]}


# ---------- clone ----------

def clone():
    url = os.environ["CLONE_URL"]
    token = os.environ.pop("GIT_TOKEN", "")
    config = {"core.symlinks": "false", "core.hooksPath": "/dev/null", "protocol.allow": "never",
              "protocol.https.allow": "always", "http.followRedirects": "false"}
    if token:
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        config["http.https://github.com/.extraheader"] = f"Authorization: Basic {basic}"
    # Passed by environment so the token is never in argv or in /src/.git/config.
    env = {"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "GIT_CONFIG_COUNT": str(len(config))}
    for i, (k, v) in enumerate(config.items()):
        env[f"GIT_CONFIG_KEY_{i}"], env[f"GIT_CONFIG_VALUE_{i}"] = k, v
    sh(["git", "clone", "--quiet", "--single-branch", "--no-tags", "--template=", "--", url, SRC], env=env)
    head = subprocess.run(["git", "-C", SRC, "rev-parse", "HEAD"], capture_output=True, text=True)
    if head.returncode:
        raise RuntimeError("The repository is empty")
    branch = sh(["git", "-C", SRC, "rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    sha, base = head.stdout.strip(), None
    if INPUT.get("pull"):
        sh(["git", "-C", SRC, "fetch", "--quiet", "--no-tags", "origin", f"refs/pull/{int(INPUT['pull'])}/head",
            f"refs/heads/{INPUT['base_ref']}"], env=env)
        refs = [l.split("\t")[0] for l in Path(SRC, ".git/FETCH_HEAD").read_text().splitlines()]
        sha = refs[0]
        base = sh(["git", "-C", SRC, "merge-base", refs[0], refs[1]]).stdout.strip()
        sh(["git", "-C", SRC, "checkout", "--quiet", "--detach", base if INPUT.get("side") == "base" else sha], env=env)
    import images
    return {"sha": sha, "branch": branch, "base": base, "images": images.find(SRC)}


# ---------- code vulnerabilities, infrastructure config, best practices ----------

IAC = ("terraform.", "dockerfile.", "yaml.", "json.aws.", "generic.dockerfile.", "generic.nginx.")


def semgrep_finding(r):
    extra, meta = r["extra"], r["extra"].get("metadata", {})
    level = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(extra["severity"], extra["severity"].lower())
    if level not in SEVERITIES:
        level = "low"
    confidence = str(meta.get("confidence", "")).lower()
    if confidence == "low":
        level = SEVERITIES[max(0, SEVERITIES.index(level) - 1)]
    rule = r["check_id"].removeprefix("opt.rules.").removeprefix("tmp.custom.").removeprefix("tmp.")
    if meta.get("category", "security") != "security":
        category = "quality"
        aspect = {"correctness": "reliability", "performance": "efficiency"}.get(meta["category"], "maintainability")
    else:
        category = "iac" if rule.startswith(IAC) else "vulnerability"
    listed = lambda v: [v] if isinstance(v, str) else list(v or [])
    file, line = rel(r["path"]), r["start"]["line"]
    snip = snippet(file, line, r["end"]["line"])
    name = str(meta.get("title") or rule.split(".")[-1].replace("-", " ").replace("_", " "))
    return {"category": category, "rule": rule, "severity": level, "file": file, "line": line,
            "title": name[:1].upper() + name[1:], "description": extra["message"].strip(),
            "key": hashlib.sha256("".join("".join(snip["lines"]).split()).encode()).hexdigest()[:16] if snip else "",
            "meta": {"cwe": listed(meta.get("cwe")), "owasp": listed(meta.get("owasp")), "confidence": confidence,
                     "references": listed(meta.get("references"))[:5], "snippet": snip,
                     **({"aspect": aspect, "effort": 15} if category == "quality" else {})}}


def minified(root):
    """Scripts squeezed onto a few huge lines, and copied libraries too big to be written by hand.
    Nobody can act on a finding there, and one can stall the engine for minutes."""
    found = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            path = os.path.join(base, name)
            if not name.endswith((".js", ".mjs", ".cjs", ".css")) or os.path.islink(path) or not 4000 < os.path.getsize(path) < 1500000:
                continue
            with open(path, "rb") as fh:
                data = fh.read()
            if len(data) > 200_000 or sum(len(line) for line in data.split(b"\n") if len(line) > 1000) > len(data) / 2:
                found.append(os.path.relpath(path, root))
    return found


def sast():
    out, rules = "/tmp/sast.json", ["--config", "/opt/rules"]
    if INPUT.get("rules"):
        Path("/tmp/custom.yaml").write_text(json.dumps({"rules": INPUT["rules"]}))
        rules += ["--config", "/tmp/custom.yaml"]
    squeezed = minified(SRC)
    scan = lambda flags, limit: sh(["opengrep", "scan", *rules, "--json", "--output", out, *flags,
        "--disable-version-check", "--disable-nosem", "--timeout", "20", "--max-target-bytes", "1500000",
        "--max-memory", "3000", "--jobs", "4", "--quiet", "--no-git-ignore", "--x-ignore-semgrepignore-files",
        *[f"--exclude={d}" for d in (*sorted(SKIP_DIRS - {".git"}), "test", "tests", "__tests__", "*.min.js")],
        *[f"--exclude=/{glob.escape(f)}" for f in squeezed], SRC], ok=(0, 1), timeout=limit)
    shallow = False
    try:
        scan(["--enable-interfile", "--taint-intrafile"], 420)
    except subprocess.TimeoutExpired:
        # Better every other result without paths between files than no result at all.
        shallow = True
        scan([], 780)
    data = json.loads(Path(out).read_text())
    return {"findings": [semgrep_finding(r) for r in data["results"]],
            "stats": {"files_scanned": len(data["paths"].get("scanned", [])), "rule_errors": len(data["errors"]),
                      "minified_files": len(squeezed), "single_file_only": shallow}}


# ---------- secrets ----------

def dedupe_secrets(raw, in_head):
    """Collapse one leaked value into one finding. The value itself never leaves the container."""
    grouped = {}
    for r in raw:
        secret = r.get("Secret") or r.get("Match") or ""
        digest = hashlib.sha256(f"{r['RuleID']}:{secret}".encode()).hexdigest()[:16]
        entry = grouped.setdefault(digest, {"r": r, "secret": secret, "count": 0, "head": False})
        entry["count"] += 1
        if not entry["head"] and in_head(rel(r["File"]), secret):
            entry.update(head=True, r=r)
    findings = []
    for digest, e in grouped.items():
        r, generic = e["r"], e["r"]["RuleID"].startswith("generic")
        level = SEVERITIES[(2 if generic else 3) - (0 if e["head"] else 1)]
        name = r["RuleID"].replace("-", " ")
        findings.append({
            "category": "secret", "rule": r["RuleID"], "severity": level, "file": rel(r["File"]),
            "line": r.get("StartLine") or 1, "key": digest,
            "title": f"{name[:1].upper() + name[1:]} {'in current code' if e['head'] else 'in git history'}",
            "description": f"{r.get('Description', '')} Revoke this credential first, then remove it from the code. "
                           "Deleting the line alone does not help: the value stays in git history.",
            "meta": {"masked": e["secret"][:4] + "****" if len(e["secret"]) >= 12 else "****",
                     "commit": r.get("Commit", ""), "date": r.get("Date", ""), "in_head": e["head"],
                     "occurrences": e["count"]}})
    return findings


def secrets():
    out = "/tmp/gitleaks.json"
    sh(["gitleaks", "git", SRC, "--config", "/opt/gatecube/gitleaks.toml", "--ignore-gitleaks-allow",
        "--gitleaks-ignore-path", "/nonexistent", "--report-format", "json", "--report-path", out,
        "--exit-code", "0", "--no-banner", "--max-target-megabytes", "5"])
    cache = {}

    def in_head(file, secret):
        if file not in cache:
            try:
                cache[file] = Path(SRC, file).read_text(errors="replace")
            except OSError:
                cache[file] = ""
        return bool(secret) and secret in cache[file]

    return {"findings": dedupe_secrets(json.loads(Path(out).read_text() or "[]") or [], in_head)}


# ---------- dependencies, SBOM, known malicious packages ----------

def grype_finding(m):
    v, a = m["vulnerability"], m["artifact"]
    aliases = [r["id"] for r in m.get("relatedVulnerabilities", []) if r["id"] != v["id"]]
    cve = next((i for i in [v["id"], *aliases] if i.startswith("CVE-")), v["id"])
    level = v.get("severity", "").lower()
    fixed = (v.get("fix") or {}).get("versions") or []
    epss = max((e.get("epss", 0) for e in v.get("epss") or []), default=0)
    exploited = bool(v.get("knownExploited"))
    text = v.get("description") or next((r.get("description") for r in m.get("relatedVulnerabilities", [])
                                         if r.get("description")), "")
    where = rel((a.get("locations") or [{}])[0].get("path", ""))
    return {"category": "dependency", "rule": v["id"], "file": where, "line": None,
            "severity": level if level in SEVERITIES else "low",
            "title": f"{a['name']} {a['version']}: {cve}", "description": text,
            "key": f"{a['name']}@{a['version']}",
            "meta": {"package": a["name"], "version": a["version"], "ecosystem": a.get("type", ""), "cve": cve,
                     "fixed": fixed, "epss": epss, "exploited": exploited, "unrated": level not in SEVERITIES,
                     "references": [v["dataSource"]] if v.get("dataSource") else []}}


OSV_ECOSYSTEM = {"npm": "npm", "python": "PyPI", "gem": "RubyGems", "go-module": "Go",
                 "rust-crate": "crates.io", "dotnet": "NuGet"}


def norm(ecosystem, name):
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


def malicious_packages(artifacts, db):
    findings = []
    for a in artifacts:
        eco = OSV_ECOSYSTEM.get(a.get("type"))
        if not eco:
            continue
        rows = db.execute("select id from mal where eco=? and name=? and version in ('*', ?)",
                          (eco, norm(eco, a["name"]), a["version"])).fetchall()
        for (mal_id,) in rows:
            findings.append({
                "category": "malware", "rule": mal_id, "severity": "critical", "line": None,
                "file": rel((a.get("locations") or [{}])[0].get("path", "")), "key": f"{a['name']}@{a['version']}",
                "title": f"{a['name']} {a['version']} is a known malicious package",
                "description": "Remove this package. Treat every machine and pipeline that installed it as compromised, "
                               "and rotate the credentials they could reach.",
                "meta": {"package": a["name"], "version": a["version"], "ecosystem": eco,
                         "references": [f"https://osv.dev/vulnerability/{mal_id}"]}})
    return findings


IMPORTS = [(re.compile(r"""(?:from|require\(|import\(?)\s*['"]((?:@[\w.-]+/)?[\w.-]+)"""), (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue")),
           (re.compile(r"^\s*(?:from|import)\s+([A-Za-z_]\w*)", re.M), (".py",)),
           (re.compile(r'^\s*(?:import\s+)?(?:[\w.]+\s+)?"([\w.-]+\.[a-z]+/[^"]+)"', re.M), (".go",))]
# Python packages whose import name differs from the package name.
PY_IMPORT = {"pyyaml": "yaml", "pillow": "pil", "beautifulsoup4": "bs4", "scikit-learn": "sklearn", "opencv-python": "cv2",
             "python-dateutil": "dateutil", "pyjwt": "jwt", "python-dotenv": "dotenv", "psycopg2-binary": "psycopg2",
             "protobuf": "google", "attrs": "attr", "pycryptodome": "crypto", "djangorestframework": "rest_framework"}


def usage(root, direct):
    """Which packages the code imports, next to the ones the project asks for itself."""
    from quality import read, walk
    imported = {"npm": set(), "python": set(), "go-module": set()}
    for path, name in walk(root):
        for (rx, exts), kind in zip(IMPORTS, imported):
            if name.endswith(exts):
                imported[kind].update(m.lower() for m in rx.findall(read(path)))
    return {"direct": {n.lower() for _, n in direct}, **imported}


def is_used(a, used):
    """True, False, or None when it cannot be told: a transitive package can be reached through its parent."""
    name, kind = a["name"].lower(), a["type"]
    if kind not in used or not isinstance(used[kind], set):
        return None
    if kind == "python":
        candidates = {name.replace("-", "_"), PY_IMPORT.get(name, name)}
        return True if candidates & used[kind] else None
    hit = name in used[kind] or (kind == "go-module" and any(i == name or i.startswith(name + "/") for i in used[kind]))
    return True if hit else False if name in used["direct"] else None


LOCKS = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lock"}


def unpinned(root):
    """Manifests whose versions cannot be resolved. Without this, an unchecked project looks clean."""
    from quality import walk
    found = []
    for path, name in walk(root):
        base = os.path.basename(name)
        if base == "package.json":
            try:
                doc = json.loads(Path(path).read_text(errors="replace"))
                wants = isinstance(doc, dict) and (doc.get("dependencies") or doc.get("devDependencies"))
            except ValueError:
                continue
            here = Path(path).parent
            dirs = [here, *[p for p in here.parents if p == Path(root) or Path(root) in p.parents]]
            if wants and not any((d / l).exists() for d in dirs for l in LOCKS):
                found.append((name, "no lockfile", "Commit a lockfile (for npm: package-lock.json)."))
        elif re.fullmatch(r"requirements[\w.-]*\.txt", base):
            loose = [l for l in Path(path).read_text(errors="replace").splitlines()
                     if re.match(r"\s*[A-Za-z0-9]", l) and "==" not in l and "://" not in l]
            if loose:
                found.append((name, f"{len(loose)} unpinned", "Pin exact versions with ==."))
            continue
        elif base.endswith((".csproj", ".fsproj", ".vbproj")):
            here = Path(path).parent
            if re.search(r"<PackageReference\b", Path(path).read_text(errors="replace")) and not (here / "packages.lock.json").exists():
                found.append((name, "no lockfile", "Set RestorePackagesWithLockFile to true in the project and commit packages.lock.json."))
        else:
            for manifest, lock in (("pubspec.yaml", "pubspec.lock"), ("Cargo.toml", "Cargo.lock"), ("Gemfile", "Gemfile.lock"), ("composer.json", "composer.lock"),
                                   ("build.gradle", "gradle.lockfile"), ("build.gradle.kts", "gradle.lockfile")):
                here = Path(path).parent
                if base == manifest and not any((d / lock).exists() for d in [here, *[p for p in here.parents if p == Path(root) or Path(root) in p.parents]]):
                    if manifest.startswith("build.") and not re.search(r"^\s*(implementation|api|compile)\b", Path(path).read_text(errors="replace"), re.M):
                        continue
                    found.append((name, "no lockfile", f"Commit {lock}."))
    return [{"category": "dependency", "rule": "unresolved-versions", "severity": "low", "file": f, "line": 1, "key": "",
             "title": f"{os.path.basename(f)}: {why}, so it was not fully checked",
             "description": f"Exact versions are unknown, so known vulnerabilities here may be missed. {fix}"}
            for f, why, fix in found]


def deps():
    import sbom
    env = {"SYFT_CHECK_FOR_APP_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
           "GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_DB_VALIDATE_AGE": "false", "GRYPE_DB_CACHE_DIR": str(DB / "grype")}
    sh(["syft", "scan", f"dir:{SRC}", "-q", "-o", "syft-json=/tmp/syft.json"], env=env)
    doc = json.loads(Path("/tmp/syft.json").read_text())
    direct, nuget, open_ends = sbom.manifests(SRC)
    sbom.add_nuget(doc, nuget)
    Path("/tmp/syft.json").write_text(json.dumps(doc))
    sh(["syft", "convert", "/tmp/syft.json", "-q", "-o", "cyclonedx-json=/tmp/sbom.json"], env=env)
    sh(["grype", "sbom:/tmp/syft.json", "-q", "-o", "json", "--file", "/tmp/grype.json"], env=env)
    matches = json.loads(Path("/tmp/grype.json").read_text()).get("matches") or []
    artifacts, used = doc["artifacts"], usage(SRC, direct)
    places, needs = sbom.tree(doc, direct)
    head = sh(["git", "-C", SRC, "rev-parse", "HEAD"]).stdout.strip()
    bom = sbom.finish(json.loads(Path("/tmp/sbom.json").read_text()), doc, places, needs, open_ends,
                      {"name": INPUT.get("name") or "project", "sha": head}, INPUT.get("author") or "Gatecube")
    fields, total = sbom.quality(bom)
    packages, reach = [], {}
    for a in artifacts:
        eco = sbom.ECOSYSTEM.get(a["type"])
        if not eco:
            continue
        p = {"ecosystem": eco, "name": sbom.full_name(a), "version": a["version"], "purl": a.get("purl") or "", **places[a["id"]],
             "licences": sorted({l.get("spdxExpression") or l.get("value") or "" for l in a.get("licenses") or []} - {""}),
             "used": is_used(a, used), "file": rel((a.get("locations") or [{}])[0].get("path", ""))}
        packages.append(p)
        reach[(a["name"], a["version"])] = p
    db = sqlite3.connect(f"file:{DB}/malware.sqlite?mode=ro&immutable=1", uri=True)
    # The same version can be installed in several places; that is one problem with one fix.
    unique = {(f["rule"], f["key"], f["file"]): f for f in map(grype_finding, matches)}
    for f in unique.values():
        p = reach.get((f["meta"]["package"], f["meta"]["version"]))
        if p:
            f["meta"].update({k: p[k] for k in ("scope", "path", "dev", "used")})
    count = lambda scope: sum(p["scope"] == scope for p in packages)
    return {"packages": packages, "findings": list(unique.values()) + malicious_packages(artifacts, db) + unpinned(SRC),
            "sbom": bom, "stats": {"packages": len(packages), "direct": count("direct"), "transitive": count("transitive"),
                                   "scope_unknown": count("unknown"), "unresolved_manifests": open_ends[:50],
                                   "sbom_fields": fields, "sbom_components": total}}


def image():
    """OS and language packages in one container image, with known vulnerabilities. No repository content is mounted here."""
    import sbom
    tmp = OUT / "tmp"  # layers can be larger than memory, so they go to disk
    tmp.mkdir()
    env = {"SYFT_CHECK_FOR_APP_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false", "GRYPE_DB_AUTO_UPDATE": "false", "TMPDIR": str(tmp),
           "GRYPE_DB_VALIDATE_AGE": "false", "GRYPE_DB_CACHE_DIR": str(DB / "grype")}
    ref = INPUT["ref"]
    sh(["syft", "scan", f"registry:{ref}", "-q", "-o", f"syft-json={tmp}/syft.json"], env=env)
    sh(["grype", f"sbom:{tmp}/syft.json", "-q", "-o", "json", "--file", f"{tmp}/grype.json"], env=env)
    doc, found = json.loads((tmp / "syft.json").read_text()), json.loads((tmp / "grype.json").read_text())
    distro = doc.get("distro") or {}
    unique = {}
    for m in found.get("matches") or []:
        f = grype_finding(m)
        state = (m["vulnerability"].get("fix") or {}).get("state")
        f.update(category="image", key=f"{ref} {f['key']}")
        f["meta"].update(image=ref, inside=f["file"], wont_fix=state == "wont-fix", source_package=next((u["name"] for u in m["artifact"].get("upstreams") or []), None))
        unique.setdefault((f["rule"], f["key"]), f)
    packages = [{"ecosystem": sbom.ECOSYSTEM.get(a["type"], a["type"]), "name": sbom.full_name(a), "version": a["version"], "purl": a.get("purl") or "",
                 "scope": "unknown", "dev": False, "used": None, "path": [], "file": "", "image": ref,
                 "licences": sorted({l.get("spdxExpression") or l.get("value") or "" for l in a.get("licenses") or []} - {""})} for a in doc["artifacts"]]
    meta = (doc.get("source") or {}).get("metadata") or {}
    shutil.rmtree(tmp, ignore_errors=True)
    return {"findings": list(unique.values()), "packages": packages,
            "image": {"os": distro.get("prettyName") or distro.get("name") or "No operating system", "digest": meta.get("manifestDigest") or "",
                      "size": meta.get("imageSize") or 0, "packages": len(packages),
                      "eol": any(a.get("type") == "distro-eol" for p in found.get("alertsByPackage") or [] for a in p.get("alerts") or [])}}


# ---------- malware in files ----------

INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare")
DROPPER = re.compile(r"(curl|wget)[^\n|;&]*[|;&]+\s*(sudo\s+)?(ba|z)?sh|node\s+-e|base64\s+(-d|--decode)|"
                     r"powershell.*(-enc|downloadstring)|/dev/tcp/", re.I)
PY_DROPPER = re.compile(r"(exec|eval)\s*\(\s*(__import__|compile|base64|zlib|marshal|codecs)|"
                        r"(exec|eval)\s*\([^)\n]*b64decode", re.I)


def suspicious_scripts(root):
    from quality import read, walk
    findings = []

    def add(rule, file, line, title):
        findings.append({"category": "malware", "rule": rule, "severity": "high", "file": file, "line": line,
                         "key": "", "title": title, "meta": {"snippet": snippet(file, line)},
                         "description": "This pattern is common in supply chain attacks. Check who added it and what it runs."})

    for path, name in walk(root):
        base = os.path.basename(name)
        if base == "package.json":
            text = read(path)
            try:
                scripts = json.loads(text).get("scripts") or {}
            except (ValueError, AttributeError):
                continue
            for hook in INSTALL_HOOKS:
                if isinstance(scripts, dict) and DROPPER.search(str(scripts.get(hook, ""))):
                    line = next((i for i, l in enumerate(text.splitlines(), 1) if f'"{hook}"' in l), 1)
                    add("suspicious-install-script", name, line, f"The npm {hook} script downloads or decodes code")
        elif base.endswith(".py"):
            for i, l in enumerate(read(path).splitlines(), 1):
                if PY_DROPPER.search(l):
                    add("encoded-python-execution", name, i, "Python runs code that it decodes first")
                    break
    return findings


def malware():
    p = sh(["clamscan", "--recursive", "--infected", "--no-summary", f"--database={DB}/clamav",
            "--exclude-dir=^/src/\\.git$", "--max-filesize=50M", "--max-scansize=200M", SRC], ok=(0, 1))
    findings = suspicious_scripts(SRC)
    for line in p.stdout.splitlines():
        m = re.match(r"(.*): (.+) FOUND$", line)
        if m:
            findings.append({"category": "malware", "rule": m[2], "severity": "critical", "file": rel(m[1]), "line": None,
                             "key": "", "title": f"ClamAV detected {m[2]}",
                             "description": "This file matches a known malware signature. Do not open or run it. "
                                            "Confirm where it came from, then remove it."})
    return {"findings": findings}


# ---------- pull requests, AI input, fixes, custom rules ----------

def pull():
    import pr
    facts = pr.run(SRC, INPUT["base"])
    facts["patch"] = mask(facts["patch"])
    return facts


def mask(body):
    """Hide secrets in a patch. Removed lines count too: they are still in the history."""
    out = "/tmp/patch.json"
    p = subprocess.run(["gitleaks", "stdin", "--config", "/opt/gatecube/gitleaks.toml", "--ignore-gitleaks-allow", "--report-format", "json",
                        "--report-path", out, "--exit-code", "0", "--no-banner"], input=body, capture_output=True, text=True, timeout=300)
    if p.returncode:
        raise RuntimeError("The patch could not be checked for secrets")
    for r in json.loads(Path(out).read_text() or "[]") or []:
        if len(r.get("Secret") or "") >= 6:
            body = body.replace(r["Secret"], "****")
    return hide_tokens(body)


def hide_tokens(body):
    return TOKEN.sub(lambda m: m[0] if "/" in m[0] or "_" in m[0].strip("_") and m[0].lower() == m[0] else m[0][:4] + "****", body)


TEXT_EXT = {".tf", ".yaml", ".yml", ".json", ".toml", ".ini", ".conf", ".sh", ".sql", ".graphql", ".proto", ".html", ".ejs", ".erb",
            ".jinja", ".j2", ".xml", ".gradle", ".properties", ".md"}


def snapshot():
    """Source text for the AI steps, with every secret gitleaks knows and every long token masked."""
    from quality import CODE_EXT, read, walk
    out = "/tmp/leaks.json"
    sh(["gitleaks", "dir", SRC, "--config", "/opt/gatecube/gitleaks.toml", "--ignore-gitleaks-allow", "--report-format", "json",
        "--report-path", out, "--exit-code", "0", "--no-banner", "--max-target-megabytes", "5"])
    values = sorted({r["Secret"] for r in json.loads(Path(out).read_text() or "[]") or [] if len(r.get("Secret") or "") >= 6}, key=len, reverse=True)
    files, size, left_out = {}, 0, 0
    for path, name in walk(SRC):
        ext, base = os.path.splitext(name)[1].lower(), os.path.basename(name)
        if base in LOCKS or base.startswith(".env") or not (ext in CODE_EXT or ext in TEXT_EXT or base in ("Dockerfile", "go.mod", "requirements.txt")):
            continue
        text = read(path)
        if len(text) > 200_000 or size + len(text) > 25_000_000:
            left_out += 1
            continue
        for v in values:
            text = text.replace(v, "****")
        files[name] = hide_tokens(text)
        size += len(text)
    return {"files": files, "left_out": left_out}


def apply():
    """Apply exact text replacements and return the diff. Refuses anything ambiguous."""
    root, texts = Path(SRC).resolve(), {}
    for e in INPUT["edits"]:
        target = (root / e["path"]).resolve()
        if root not in target.parents or ".git" in target.relative_to(root).parts or not target.is_file():
            raise RuntimeError(f"The fix names a file that cannot be changed: {e['path']}")
        if "****" in e["new"]:
            raise RuntimeError("The fix touches a masked secret, so it cannot be applied automatically")
        text = texts.get(target) or target.read_bytes().decode()
        if text.count(e["old"]) != 1:
            raise RuntimeError(f"The text to replace in {e['path']} was found {text.count(e['old'])} times, not once")
        texts[target] = text.replace(e["old"], e["new"])
    for target, text in texts.items():  # only once every edit fits
        target.write_bytes(text.encode())
    return changes()


def changes():
    names = [n for n in sh(["git", "-C", SRC, "diff", "--name-only", "-z"]).stdout.split("\0") if n]
    if not names:
        raise RuntimeError("The fix changes nothing")
    broken = []
    for n in names:
        try:
            if n.endswith(".py"):
                compile(Path(SRC, n).read_text(), n, "exec", dont_inherit=True)
            elif n.endswith(".json"):
                json.loads(Path(SRC, n).read_text())
        except (SyntaxError, ValueError) as exc:
            broken.append(f"{n}: {exc}")
    return {"diff": sh(["git", "-C", SRC, "diff", "--no-ext-diff", "--no-textconv"]).stdout[:400_000], "syntax_errors": broken,
            "files": [{"path": n, "content": Path(SRC, n).read_text()} for n in names]}


def mutants():
    import mutate
    from quality import read
    files = {n: read(Path(SRC, n)) for n in INPUT["spans"] if Path(SRC, n).is_file()}
    return {"mutants": mutate.mutants(files, INPUT["spans"], INPUT.get("limit", 12))}


def rulecheck():
    """Prove a custom rule on its own examples before anyone can switch it on."""
    rule, ext = INPUT["rule"], INPUT["extension"]
    if not re.fullmatch(r"[a-z0-9]{1,6}", ext):
        raise RuntimeError("Unknown file type for the examples")
    root = Path("/tmp/examples")
    root.mkdir()
    for kind in ("bad", "good"):
        for i, code in enumerate(INPUT[kind]):
            (root / f"{kind}{i}.{ext}").write_text(code)
    Path("/tmp/rule.yaml").write_text(json.dumps({"rules": [rule]}))
    p = sh(["opengrep", "scan", "--config", "/tmp/rule.yaml", "--json", "--disable-version-check", "--disable-nosem", "--no-git-ignore", str(root)], ok=(0, 1, 2, 3, 4, 5, 7))
    try:
        data = json.loads(p.stdout)
    except ValueError:
        raise RuntimeError("The rule is not valid: " + p.stderr.strip()[-500:]) from None
    errors = [e["message"][:300] for e in data["errors"] if e["level"] == "error"]
    hit = {Path(r["path"]).stem for r in data["results"]}
    missed = [i for i in range(len(INPUT["bad"])) if f"bad{i}" not in hit]
    wrong = [i for i in range(len(INPUT["good"])) if f"good{i}" in hit]
    return {"ok": not (errors or missed or wrong), "errors": errors, "missed": missed, "wrong": wrong}


# ---------- vulnerability and malware databases ----------

def malware_rows(record):
    for a in record.get("affected", []):
        pkg = a.get("package", {})
        eco = pkg.get("ecosystem", "").split(":")[0]
        name = norm(eco, pkg.get("name", ""))
        events = [e for r in a.get("ranges", []) for e in r.get("events", [])]
        if any(e.get("introduced") == "0" for e in events) and not any("fixed" in e or "last_affected" in e for e in events):
            yield eco, name, "*", record["id"]
        else:
            for v in a.get("versions", []):
                yield eco, name, v, record["id"]


def update():
    status, now = {}, int(time.time())

    def attempt(name, fn):
        try:
            status[name] = {"ok": True, "at": now, "detail": fn() or ""}
        except Exception as exc:
            status[name] = {"ok": False, "at": now, "detail": str(exc)[-500:]}

    def grype():
        env = {"GRYPE_DB_CACHE_DIR": str(DB / "grype"), "GRYPE_CHECK_FOR_APP_UPDATE": "false"}
        sh(["grype", "db", "update"], env=env)
        info = json.loads(sh(["grype", "db", "status", "-o", "json"], env=env).stdout)
        return f"built {info.get('built', 'unknown')}"

    def clam():
        (DB / "clamav").mkdir(exist_ok=True)
        conf = Path("/tmp/freshclam.conf")
        conf.write_text(f"DatabaseDirectory {DB}/clamav\nDatabaseMirror database.clamav.net\nDatabaseOwner scan\n")
        sh(["freshclam", f"--config-file={conf}", "--stdout"])

    def osv():
        tmp = DB / "malware.tmp"
        tmp.unlink(missing_ok=True)
        db = sqlite3.connect(tmp)
        db.execute("create table mal(eco text, name text, version text, id text)")
        for eco in OSV_ECOSYSTEM.values():
            with tempfile.TemporaryFile(dir=DB) as fh:
                with urllib.request.urlopen(f"https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip", timeout=120) as r:
                    shutil.copyfileobj(r, fh, 1 << 20)
                with zipfile.ZipFile(fh) as z:
                    for entry in z.namelist():
                        if entry.startswith("MAL-"):
                            record = json.loads(z.read(entry))
                            if not record.get("withdrawn"):
                                db.executemany("insert into mal values (?,?,?,?)", malware_rows(record))
        db.execute("create index mal_idx on mal(eco, name)")
        db.commit()
        count = db.execute("select count(distinct id) from mal").fetchone()[0]
        db.close()
        if count < 1000:
            raise RuntimeError(f"only {count} malicious packages in the feed, keeping the previous copy")
        tmp.replace(DB / "malware.sqlite")
        return f"{count} malicious packages"

    attempt("vulnerabilities", grype)
    attempt("malicious_packages", osv)
    attempt("malware_signatures", clam)
    return {"databases": status}


def main():
    import crypto
    import lint
    import quality
    steps = {"clone": clone, "sast": sast, "secrets": secrets, "deps": deps, "malware": malware,
             "stats": lambda: quality.run(SRC), "lint": lambda: lint.run(SRC), "cbom": lambda: crypto.run(SRC), "update": update, "image": image,
             "pull": pull, "snapshot": snapshot, "apply": apply, "changes": changes, "mutants": mutants, "rulecheck": rulecheck}
    try:
        result = steps[sys.argv[1]]()
    except Exception as exc:
        message = str(exc) or type(exc).__name__
        (OUT / "error.txt").write_text(message[-1500:])
        sys.exit(message)
    (OUT / "result.json").write_text(json.dumps(result))


if __name__ == "__main__":
    main()
