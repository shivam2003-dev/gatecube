"""Runs one scan step inside a throwaway container.

Every step reads /src and writes /out/result.json. Repository content is hostile input:
nothing from the repository is executed, installed or used as scanner configuration.
"""
import base64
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
    return {"sha": head.stdout.strip(), "branch": branch}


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
    rule = r["check_id"].removeprefix("opt.rules.")
    if meta.get("category", "security") != "security":
        category = "quality"
    else:
        category = "iac" if rule.startswith(IAC) else "vulnerability"
    listed = lambda v: [v] if isinstance(v, str) else list(v or [])
    file, line = rel(r["path"]), r["start"]["line"]
    snip = snippet(file, line, r["end"]["line"])
    name = rule.split(".")[-1].replace("-", " ").replace("_", " ")
    return {"category": category, "rule": rule, "severity": level, "file": file, "line": line,
            "title": name[:1].upper() + name[1:], "description": extra["message"].strip(),
            "key": hashlib.sha256("".join("".join(snip["lines"]).split()).encode()).hexdigest()[:16] if snip else "",
            "meta": {"cwe": listed(meta.get("cwe")), "owasp": listed(meta.get("owasp")), "confidence": confidence,
                     "references": listed(meta.get("references"))[:5], "snippet": snip}}


def sast():
    out = "/tmp/semgrep.json"
    sh(["semgrep", "scan", "--config", "/opt/rules", "--json", "--output", out, "--metrics", "off",
        "--disable-version-check", "--disable-nosem", "--timeout", "20", "--max-target-bytes", "1500000",
        "--max-memory", "3000", "--jobs", "4", "--quiet", "--x-ignore-semgrepignore-files",
        *[f"--exclude={d}" for d in (*sorted(SKIP_DIRS - {".git"}), "test", "tests", "__tests__", "*.min.js")],
        SRC], ok=(0, 1))
    data = json.loads(Path(out).read_text())
    return {"findings": [semgrep_finding(r) for r in data["results"]],
            "stats": {"files_scanned": len(data["paths"].get("scanned", [])), "rule_errors": len(data["errors"])}}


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
    return [{"category": "dependency", "rule": "unresolved-versions", "severity": "low", "file": f, "line": 1, "key": "",
             "title": f"{os.path.basename(f)}: {why}, so it was not fully checked",
             "description": f"Exact versions are unknown, so known vulnerabilities here may be missed. {fix}"}
            for f, why, fix in found]


def deps():
    env = {"SYFT_CHECK_FOR_APP_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
           "GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_DB_VALIDATE_AGE": "false", "GRYPE_DB_CACHE_DIR": str(DB / "grype")}
    sh(["syft", "scan", f"dir:{SRC}", "-q", "-o", "cyclonedx-json=/tmp/sbom.json", "-o", "syft-json=/tmp/syft.json"], env=env)
    sh(["grype", "sbom:/tmp/syft.json", "-q", "-o", "json", "--file", "/tmp/grype.json"], env=env)
    artifacts = json.loads(Path("/tmp/syft.json").read_text())["artifacts"]
    matches = json.loads(Path("/tmp/grype.json").read_text()).get("matches") or []
    db = sqlite3.connect(f"file:{DB}/malware.sqlite?mode=ro&immutable=1", uri=True)
    # The same version can be installed in several places; that is one problem with one fix.
    unique = {(f["rule"], f["key"], f["file"]): f for f in map(grype_finding, matches)}
    return {"findings": list(unique.values()) + malicious_packages(artifacts, db) + unpinned(SRC),
            "sbom": json.loads(Path("/tmp/sbom.json").read_text()), "stats": {"packages": len(artifacts)}}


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
    import quality
    steps = {"clone": clone, "sast": sast, "secrets": secrets, "deps": deps, "malware": malware,
             "stats": lambda: quality.run(SRC), "cbom": lambda: crypto.run(SRC), "update": update}
    try:
        result = steps[sys.argv[1]]()
    except Exception as exc:
        message = str(exc) or type(exc).__name__
        (OUT / "error.txt").write_text(message[-1500:])
        sys.exit(message)
    (OUT / "result.json").write_text(json.dumps(result))


if __name__ == "__main__":
    main()
