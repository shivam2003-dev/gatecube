"""Runs scans one repository at a time, keeps databases fresh and watches GitHub for new commits."""
import hashlib
import logging
import signal
import threading
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import httpx
from psycopg.types.json import Jsonb

from . import ai, db, github, registry, sandbox
from .config import DB_UPDATE_HOURS, MAX_REPO_MB, PACKAGE_CHECKS, POLL_MINUTES, RESCAN_HOURS, SBOM_AUTHOR
from .grade import CATEGORIES, SEVERITIES, regrade
from .policy import DEFAULT, denied, judge_pull, read_rule
from .standards import classify

log = logging.getLogger("worker")
stop = threading.Event()

# A new scanner (for example an AI scan) is one more entry here plus a step in scanner/run.py.
STEPS = {
    "sast": {"memory": "4g", "cpus": 4, "timeout": 1800},
    "secrets": {"memory": "2g"},
    "deps": {"memory": "3g", "db": "ro"},
    "malware": {"memory": "3g", "db": "ro"},
    "stats": {"memory": "2g"},
    "lint": {"memory": "3g", "cpus": 3, "timeout": 1800},
    "cbom": {"memory": "1g"},
}


def text(value, limit):
    return str(value or "").replace("\x00", "")[:limit]


def scrub(value, depth=0):
    """Bound untrusted JSON before it is stored."""
    if isinstance(value, str):
        return text(value, 2000)
    if depth > 6:
        return None
    if isinstance(value, dict):
        return {text(k, 100): scrub(v, depth + 1) for k, v in list(value.items())[:50]}
    if isinstance(value, list):
        return [scrub(v, depth + 1) for v in value[:50]]
    return value if isinstance(value, (int, float, bool)) else None


def clean_findings(raw):
    """Validate sandbox output and give every finding a stable fingerprint without line numbers."""
    seen, out = {}, []
    for f in raw[:20000]:
        if f.get("category") not in CATEGORIES or f.get("severity") not in SEVERITIES:
            continue
        rule, file = text(f.get("rule"), 300), text(f.get("file"), 1000)
        base = "\x1f".join((f["category"], rule, file, text(f.get("key"), 300)))
        seen[base] = seen.get(base, 0) + 1
        line, meta = f.get("line"), scrub(f.get("meta") or {})
        meta["cwe"], meta["owasp"] = classify(f["category"], meta.get("cwe"))
        out.append({"fingerprint": hashlib.sha256(f"{base}\x1f{seen[base]}".encode()).hexdigest()[:32],
                    "category": f["category"], "rule": rule, "severity": f["severity"], "file": file,
                    "title": text(f.get("title"), 300), "description": text(f.get("description"), 4000),
                    "line": line if isinstance(line, int) and 0 < line < 2**31 else None,
                    "meta": Jsonb(meta)})
    return out


def store(conn, repo_id, scan_id, step, findings):
    """Upsert this step's findings. Anything it reported before and not now is fixed."""
    with conn.cursor() as cur:
        cur.executemany(
            """insert into findings (repo_id, fingerprint, step, category, rule, severity, title, description, file, line,
                                     meta, first_scan, last_scan)
               values (%(repo)s,%(fingerprint)s,%(step)s,%(category)s,%(rule)s,%(severity)s,%(title)s,%(description)s,
                       %(file)s,%(line)s,%(meta)s,%(scan)s,%(scan)s)
               on conflict (repo_id, fingerprint) do update set severity=excluded.severity, title=excluded.title,
                 description=excluded.description, line=excluded.line, meta=excluded.meta, last_scan=excluded.last_scan,
                 fixed_at=null, status=case when findings.status='fixed' then 'open' else findings.status end""",
            [{**f, "repo": repo_id, "scan": scan_id, "step": step} for f in findings])
    conn.execute("update findings set status='fixed', fixed_at=now() "
                 "where repo_id=%s and step=%s and status='open' and last_scan < %s", (repo_id, step, scan_id))


def set_step(scan_id, step, status, seconds=None, error=None):
    db.run("""insert into scan_steps values (%s,%s,%s,%s,%s) on conflict (scan_id, step)
              do update set status=excluded.status, seconds=excluded.seconds, error=excluded.error""",
           scan_id, step, status, seconds, error)


def store_packages(conn, repo_id, packages, of_images=False):
    rows = [(repo_id, *(text(p.get(k), 300) for k in ("ecosystem", "name", "version", "purl")), p["scope"], p.get("dev"), p.get("used"),
             Jsonb(scrub(p.get("path") or [])), Jsonb(scrub(p.get("licences") or [])), text(p.get("file"), 1000), text(p.get("image"), 300))
            for p in packages[:50000] if p.get("scope") in ("direct", "transitive", "unknown")]
    conn.execute("delete from packages where repo_id=%s and (image<>'')=%s", (repo_id, of_images))
    with conn.cursor() as cur, cur.copy("copy packages (repo_id, ecosystem, name, version, purl, scope, dev, used, path, licences, file, image) from stdin") as copy:
        for r in rows:
            copy.write_row(r)


def store_blocks(conn, repo_id, blocks):
    conn.execute("delete from blocks where repo_id=%s", (repo_id,))
    with conn.cursor() as cur, cur.copy("copy blocks (repo_id, hash, file, line, name, lines) from stdin") as copy:
        for b in blocks[:10000]:
            copy.write_row((repo_id, text(b["hash"], 64), text(b["file"], 1000), int(b["line"]), text(b["name"], 200), int(b["lines"])))


def run_one(scan, step, options, source, stats, data=None):
    started, out = time.time(), sandbox.volume(f"gatecube-{uuid.uuid4().hex}")
    set_step(scan["id"], step, "running")
    try:
        result = sandbox.run_step(step, out, source, data=data, **options)
        with db.pool.connection() as conn:
            store(conn, scan["repo_id"], scan["id"], step, clean_findings(result.get("findings") or []))
            if "packages" in result:
                store_packages(conn, scan["repo_id"], result["packages"])
            if "blocks" in result:
                store_blocks(conn, scan["repo_id"], result["blocks"])
            for kind in ("sbom", "cbom"):
                if kind in result:
                    conn.execute("""insert into boms values (%s,%s,%s,%s) on conflict (repo_id, kind)
                                    do update set scan_id=excluded.scan_id, content=excluded.content""",
                                 (scan["repo_id"], kind, scan["id"], Jsonb(result[kind])))
        stats.update(scrub(result.get("stats") or {}))
        set_step(scan["id"], step, "done", time.time() - started)
        return True
    except Exception as exc:
        log.exception("scan %s step %s failed", scan["id"], step)
        set_step(scan["id"], step, "failed", time.time() - started, text(exc, 1500))
        return False
    finally:
        sandbox.remove_volume(out)


def check_packages(scan, repo):
    """Are the packages this project asks for real? Only names leave, and by default only those of public repositories."""
    if PACKAGE_CHECKS == "off" or repo["private"] and PACKAGE_CHECKS != "all":
        return True
    started = time.time()
    set_step(scan["id"], "registry", "running")
    try:
        wanted = db.rows("select ecosystem, name, min(file) file, bool_and(coalesce(dev, false)) dev from packages where repo_id=%s and image='' and scope='direct' and ecosystem=any(%s) "
                         "group by 1,2 order by 1,2 limit 500", repo["id"], list(registry.SYSTEMS))
        with httpx.Client(timeout=15) as client, ThreadPoolExecutor(8) as pool:
            facts = list(pool.map(lambda p: registry.lookup(client, p["ecosystem"], p["name"]), wanted))
        found, silent = [], sum(f is None for f in facts)
        for p, info in zip(wanted, facts):
            for rule, severity, title, why in registry.problems(p["ecosystem"], p["name"], info) if info else []:
                found.append({"category": "dependency", "rule": rule, "severity": severity, "file": p["file"], "title": title, "description": why, "key": p["name"],
                              "meta": {"package": p["name"], "version": "", "scope": "direct", "dev": p["dev"], "health": True, "references": []}})
        if wanted and silent == len(wanted):
            raise RuntimeError("deps.dev could not be reached")
        with db.pool.connection() as conn:
            store(conn, repo["id"], scan["id"], "registry", clean_findings(found))
        set_step(scan["id"], "registry", "done", time.time() - started)
        return True
    except Exception as exc:
        log.warning("package check failed: %s", exc)
        set_step(scan["id"], "registry", "failed", time.time() - started, text(exc, 500))
        return False


def custom_rules():
    out = []
    for r in db.rows("select id, name, body from rules where status='on'"):
        rule = read_rule(r["body"])
        out.append({**rule, "id": f"team-{r['id']}", "metadata": {"category": "maintainability", "confidence": "HIGH", **(rule.get("metadata") or {}), "title": r["name"]}})
    return out


def rule_job():
    """Draft and prove custom rules. Nothing is switched on here."""
    r = db.one("select * from rules where status in ('drafting','checking') order by id limit 1")
    if not r:
        return
    problem = ""
    try:
        for _ in range(3 if r["status"] == "drafting" else 1):
            if r["status"] == "drafting":
                d = ai.draft_rule(r["wish"], problem)
                r |= {"body": text(d["rule"], 20000), "extension": text(d["extension"], 6).lstrip(".").lower(), "bad": [text(x, 5000) for x in d["bad"][:6]], "good": [text(x, 5000) for x in d["good"][:6]]}
                if not db.one("select 1 x from rules where name=%s", text(d["name"], 150)):
                    db.run("update rules set name=%s where id=%s", text(d["name"], 150), r["id"])
                db.run("update rules set body=%s, extension=%s, bad=%s, good=%s where id=%s", r["body"], r["extension"], Jsonb(r["bad"]), Jsonb(r["good"]), r["id"])
            try:
                rule = read_rule(r["body"])
                out = sandbox.volume(f"gatecube-{uuid.uuid4().hex}")
                try:
                    got = sandbox.run_step("rulecheck", out, memory="2g", timeout=120, data={"rule": {"severity": "WARNING", **rule, "id": "rule"}, "extension": r["extension"], "bad": r["bad"], "good": r["good"]})
                finally:
                    sandbox.remove_volume(out)
                wrong = [*got["errors"], *(f"Bad example {i + 1} was not found" for i in got["missed"]), *(f"Good example {i + 1} was reported" for i in got["wrong"])]
            except (ValueError, sandbox.StepError) as exc:
                wrong = [str(exc)[:600]]
            if not wrong:
                break
            problem = f"\n\nYour last rule was:\n{r['body']}\nIt failed on its own examples: {'; '.join(wrong)}. Repair it."
        db.run("update rules set status=%s, result=%s where id=%s", "failed" if wrong else "off", "; ".join(wrong)[:1500], r["id"])
    except Exception as exc:
        log.exception("rule %s failed", r["id"])
        db.run("update rules set status='failed', result=%s where id=%s", text(exc, 1500), r["id"])


def probe(step, source, data):
    out = sandbox.volume(f"gatecube-{uuid.uuid4().hex}")
    try:
        return sandbox.run_step(step, out, source, data=data, **STEPS[step])
    finally:
        sandbox.remove_volume(out)


def check_pull(p):
    """Scan both sides of a pull request and keep only the difference."""
    repo = db.one("select * from repos where id=%s", p["repo_id"])
    if repo["size_kb"] > MAX_REPO_MB * 1024:
        raise sandbox.StepError(f"Repository is larger than {MAX_REPO_MB} MB. Raise MAX_REPO_MB to scan it.")
    names = [f"gatecube-{uuid.uuid4().hex}" for _ in range(3)]
    old, new, out = map(sandbox.volume, names)
    info, rules, failed = {"name": repo["full_name"], "author": SBOM_AUTHOR}, custom_rules(), []
    try:
        for side, volume in (("base", old), ("head", new)):
            head = sandbox.run_step("clone", out, volume, network=True, source_writable=True, env=clone_env(repo), memory="2g",
                                    data={"pull": p["number"], "base_ref": p["base_ref"], "side": side})
        facts = sandbox.run_step("pull", out, new, memory="2g", timeout=300, data={"base": head["base"]})

        def both(step):
            try:
                return [probe(step, v, info | {"rules": rules if step == "sast" else []}) for v in (old, new)]
            except Exception as exc:
                log.warning("pull request %s step %s failed: %s", p["id"], step, exc)
                failed.append(step)
                return [{}, {}]
        with ThreadPoolExecutor(2) as pool:
            sides = dict(zip(STEPS, pool.map(both, STEPS)))
    finally:
        for n in names:
            sandbox.remove_volume(n)
    clean = lambda side: {f["fingerprint"]: f for s in sides.values() for f in clean_findings(s[side].get("findings") or [])}
    before, after = clean(0), clean(1)
    added = [f for k, f in after.items() if k not in before]
    key = lambda x: (x["ecosystem"], x["name"])
    known = {key(x) for x in sides["deps"][0].get("packages") or []}
    packages = list({key(x): x for x in sides["deps"][1].get("packages") or [] if key(x) not in known}.values())
    direct = [x for x in packages if x["scope"] == "direct"]
    if PACKAGE_CHECKS == "all" or PACKAGE_CHECKS == "public" and not repo["private"]:
        with httpx.Client(timeout=15) as client:
            for x in direct[:100]:
                facts_of = registry.lookup(client, x["ecosystem"], x["name"])
                added += clean_findings([{"category": "dependency", "rule": rule, "severity": level, "file": x["file"], "title": title, "description": why, "key": x["name"],
                                          "meta": {"package": x["name"]}} for rule, level, title, why in (registry.problems(x["ecosystem"], x["name"], facts_of) if facts_of else [])])
    wanted = DEFAULT | (db.get_setting("policy") or {})
    result = judge_pull(added, sum(bool(denied(x["licences"], wanted["deny"])) for x in packages if not x.get("dev")), bool(facts["ai_evidence"]), wanted, failed)
    result |= {k: facts[k] for k in ("risk", "ai_evidence", "contract_breaks", "source_files", "test_files", "commits")}
    result |= {"files": len(facts["files"]), "failed_steps": failed, "fixed": len(before.keys() - after.keys()), "added": len(added),
               "packages": [{k: x[k] for k in ("ecosystem", "name", "version", "scope", "licences")} for x in (direct + [x for x in packages if x["scope"] != "direct"])[:200]],
               "findings": [{k: f[k] for k in ("category", "rule", "severity", "file", "line", "title", "description")} | {"cwe": f["meta"].obj["cwe"], "snippet": f["meta"].obj.get("snippet")}
                            for f in sorted(added, key=lambda f: SEVERITIES.index(f["severity"]))[:200]]}
    if repo["ai"] and ai.ready() and facts["patch"]:
        try:
            result["intent"] = ai.intent(repo["id"], p["title"], p["body"], facts["patch"])
        except Exception as exc:  # advice only: the rest of the result stands without it
            log.warning("intent check failed: %s", exc)
    db.run("update pulls set status=%s, result=%s, head_sha=%s, error=null, finished_at=now() where id=%s", "partial" if failed else "done", Jsonb(scrub(result)), text(head["sha"], 64), p["id"])


FIXABLE = ("vulnerability", "iac", "crypto", "quality", "ai")


def write_fix(job):
    """Ask for a repair, apply it to a copy, and scan again. Nothing is sent to GitHub."""
    f = db.one("select * from findings where id=%s", job["finding_id"])
    repo = db.one("select * from repos where id=%s", f["repo_id"])
    source, out = (sandbox.volume(f"gatecube-{uuid.uuid4().hex}") for _ in range(2))
    try:
        head = sandbox.run_step("clone", out, source, network=True, source_writable=True, env=clone_env(repo), memory="2g")
        files = sandbox.run_step("snapshot", out, source, memory="2g", timeout=600)["files"]
        steps = sorted({"sast", f["step"]} & set(STEPS))
        info = {"name": repo["full_name"], "author": SBOM_AUTHOR, "rules": custom_rules()}
        tally = lambda: Counter((x["rule"], x["file"]) for s in steps for x in clean_findings(probe(s, source, info).get("findings") or []))
        review, problem, made = ai.Review(repo["id"], None, files), "", None
        before = tally()
        for _ in range(2):
            got = ai.write_fix(review, f, problem)
            if not got or not got["edits"]:
                raise ValueError("No repair was written. " + text((got or {}).get("explanation"), 1000))
            try:
                made = sandbox.run_step("apply", out, source, source_writable=True, memory="1g", timeout=120, data={"edits": got["edits"][:20]})
                break
            except sandbox.StepError as exc:
                problem = f"\n\nYour last edits could not be applied: {exc}"
        if not made:
            raise ValueError(problem.strip())
        after = tally()
    finally:
        sandbox.remove_volume(source)
        sandbox.remove_volume(out)
    place, worse = (f["rule"], f["file"]), [k for k in after if after[k] > before[k]]
    checks = [{"name": "The change applies cleanly", "ok": True},
              {"name": "The changed Python and JSON files are valid" + (": " + "; ".join(made["syntax_errors"]) if made["syntax_errors"] else ""), "ok": not made["syntax_errors"]},
              {"name": "The scan no longer reports this finding", "ok": after[place] < before[place]} if f["category"] != "ai" else
              {"name": "No rule can confirm that an AI finding is gone, so read the change closely", "ok": None},
              {"name": "The scan reports nothing new" + (": " + ", ".join(f"{r} in {p}" for r, p in worse[:3]) if worse else ""), "ok": not worse},
              {"name": "Your build and tests were not run: Gatecube never runs repository code", "ok": None}]
    db.run("update fixes set status='ready', explanation=%s, diff=%s, checks=%s, sha=%s, model=%s, cost=%s, finished_at=now() where id=%s",
           text(got["explanation"], 2000), text(made["diff"], 400_000), Jsonb(scrub(checks)), text(head["sha"], 64), ai.AI_MODEL, review.cost, job["id"])


def one_job(table, work):
    job = db.one(f"update {table} set status='running' where id=(select id from {table} where status='queued' order by id limit 1) returning *")
    if job:
        try:
            work(job)
        except Exception as exc:
            log.exception("%s %s failed", table, job["id"])
            db.run(f"update {table} set status='failed', error=%s, finished_at=now() where id=%s", text(exc, 1500), job["id"])


def rule_worker():
    """Small jobs somebody waits for: rules, repairs, pull requests."""
    for table in ("pulls", "fixes"):
        db.run(f"update {table} set status='queued' where status='running'")
    while not stop.wait(2):
        try:
            rule_job()
            one_job("fixes", write_fix)
            one_job("pulls", check_pull)
        except Exception:
            log.exception("rule worker failed")


MAX_IMAGES = 12


def image_result(ref):
    cached = db.one("select result from image_cache where ref=%s and at > now() - interval '20 hours'", ref)
    if cached:
        return cached["result"]
    out = sandbox.volume(f"gatecube-{uuid.uuid4().hex}")
    try:
        result = sandbox.run_step("image", out, network=True, db="ro", memory="3g", timeout=900, data={"ref": ref})
    finally:
        sandbox.remove_volume(out)
    db.run("insert into image_cache values (%s,%s) on conflict (ref) do update set result=excluded.result, at=now()", ref, Jsonb(result))
    return result


def scan_images(scan, found):
    """Images named in the repository. They are pulled by a container that never sees the repository."""
    started = time.time()
    set_step(scan["id"], "images", "running")
    findings, packages, rows, failed, scanned = [], [], [], 0, 0
    for i in sorted(found[:100], key=lambda i: not i.get("final")):
        ref, status, detail, info = text(i.get("ref"), 300), "done", None, {}
        if not i.get("public"):
            status, detail = "skipped", "Not on a public registry Gatecube knows"
        elif not i.get("final"):
            status, detail = "skipped", "Only used while building"
        elif scanned >= MAX_IMAGES:
            status, detail = "skipped", f"Only the first {MAX_IMAGES} images are scanned"
        else:
            scanned += 1
            try:
                result = image_result(ref)
                info = result["image"]
                findings += [{**f, "file": i["file"], "line": i.get("line")} for f in result["findings"]]
                packages += result["packages"]
            except Exception as exc:
                log.warning("image %s failed: %s", ref, exc)
                status, detail, failed = "failed", text(exc, 500), failed + 1
        rows.append((scan["repo_id"], ref, text(i.get("file"), 1000), i.get("line"), bool(i.get("final")), status, detail, Jsonb(scrub(info))))
    with db.pool.connection() as conn:
        if not failed:  # otherwise the missing image would look repaired
            store(conn, scan["repo_id"], scan["id"], "images", clean_findings(findings))
        store_packages(conn, scan["repo_id"], packages, of_images=True)
        conn.execute("delete from images where repo_id=%s", (scan["repo_id"],))
        with conn.cursor() as cur:
            cur.executemany("insert into images values (%s,%s,%s,%s,%s,%s,%s,%s) on conflict do nothing", rows)
    set_step(scan["id"], "images", "failed" if failed else "done", time.time() - started,
             f"{failed} of {scanned} images could not be read. See the Packages page of this repository." if failed else None)
    return not failed


def queue_review(repo_id, reason):
    return db.run("insert into ai_reviews (repo_id, reason, model) values (%s,%s,%s) on conflict do nothing", repo_id, reason, ai.AI_MODEL)


def ai_review(job):
    """One AI scan, from its own fresh copy of the repository."""
    repo = db.one("select * from repos where id=%s", job["repo_id"])
    source, out = (sandbox.volume(f"gatecube-{uuid.uuid4().hex}") for _ in range(2))
    try:
        head = sandbox.run_step("clone", out, source, network=True, source_writable=True, env=clone_env(repo), memory="2g")
        sha = text(head["sha"], 64)
        db.run("update ai_reviews set sha=%s, branch=%s where id=%s", sha, text(head["branch"], 200), job["id"])
        files = sandbox.run_step("snapshot", out, source, memory="2g", timeout=600)["files"]
    finally:
        sandbox.remove_volume(source)
        sandbox.remove_volume(out)
    known = [(f["file"], f["line"], c) for f in db.rows("select file, line, meta from findings where repo_id=%s and status<>'fixed' and category in ('vulnerability','iac','crypto')", repo["id"])
             for c in f["meta"].get("cwe") or []]

    def save(r):
        db.run("update ai_reviews set steps=%s, summary=%s, rejected=%s, cost=%s, tokens=%s, calls=%s where id=%s",
               Jsonb([{k: text(v, 600) for k, v in t.items()} for t in list(r.tasks)]), text(r.summary, 1500), Jsonb([scrub(x) for x in list(r.rejected)]), r.cost, r.tokens, r.calls, job["id"])

    review = ai.Review(repo["id"], job["id"], files, save=save, stopped=lambda: stop.is_set() or db.one("select status from ai_reviews where id=%s", job["id"])["status"] == "stopping")
    kept, numbers, notes = ai.examine(review, known)
    if stop.is_set():  # the service is closing down: start over next time instead of keeping half a review
        return
    findings = clean_findings([{**f, "meta": {**f["meta"], "sha": sha}} for f in ai.merge(ai.carry(repo["id"], files), kept)])
    with db.pool.connection() as conn:
        latest = conn.execute("select max(id) id from scans where repo_id=%s", (repo["id"],)).fetchone()["id"] or 0
        prints = [f["fingerprint"] for f in findings]
        # Two places can report the same scan number here, so "not seen again" is decided by name, not by number.
        store(conn, repo["id"], latest, "ai", findings)
        conn.execute("update findings set status='fixed', fixed_at=now() where repo_id=%s and step='ai' and status='open' and fingerprint<>all(%s)", (repo["id"], prints))
        conn.execute("update ai_reviews set status=%s, numbers=%s, fingerprints=%s, error=%s, finished_at=now() where id=%s",
                     ("partial" if notes else "done", Jsonb(numbers), Jsonb(prints), text("; ".join(notes), 1500) or None, job["id"]))


def reviewer():
    """AI scans run beside the other scans, one at a time: they mostly wait for the provider."""
    db.run("update ai_reviews set status='queued', started_at=null, steps='[]' where status in ('running','stopping')")
    while not stop.wait(3):
        try:
            job = db.one("""update ai_reviews set status='running', started_at=now(), model=%s where id=
                            (select id from ai_reviews where status='queued' order by id limit 1) returning *""", ai.AI_MODEL) if ai.ready() else None
            if not job:
                continue
            log.info("AI scan %s started", job["id"])
            try:
                ai_review(job)
            except Exception as exc:
                log.exception("AI scan %s failed", job["id"])
                db.run("update ai_reviews set status='failed', error=%s, finished_at=now() where id=%s", text(exc, 1500), job["id"])
        except Exception:
            log.exception("reviewer failed")


def clone_env(repo):
    env = {"CLONE_URL": f"https://github.com/{repo['full_name']}.git"}
    if repo["installation_id"]:
        env["GIT_TOKEN"] = github.installation_token(repo["installation_id"], repo["github_id"])
    return env


def scan_repo(scan):
    repo = db.one("select * from repos where id=%s", scan["repo_id"])
    if repo["size_kb"] > MAX_REPO_MB * 1024:
        raise sandbox.StepError(f"Repository is larger than {MAX_REPO_MB} MB. Raise MAX_REPO_MB to scan it.")
    env = clone_env(repo)
    source, out = (sandbox.volume(f"gatecube-{uuid.uuid4().hex}") for _ in range(2))
    try:
        started = time.time()
        set_step(scan["id"], "clone", "running")
        try:
            head = sandbox.run_step("clone", out, source, network=True, source_writable=True, env=env, memory="2g")
        except Exception as exc:
            set_step(scan["id"], "clone", "failed", time.time() - started, text(exc, 1500))
            raise
        set_step(scan["id"], "clone", "done", time.time() - started)
        db.run("update scans set sha=%s, branch=%s where id=%s", text(head["sha"], 64), text(head["branch"], 200), scan["id"])
        stats, rules = {}, custom_rules()
        with ThreadPoolExecutor(3) as pool:
            pictures = pool.submit(scan_images, scan, head.get("images") or [])
            ok = list(pool.map(lambda s: run_one(scan, s, STEPS[s], source, stats, {"name": repo["full_name"], "author": SBOM_AUTHOR, "rules": rules if s == "sast" else []}), STEPS))
            ok.append(pictures.result())
        check_packages(scan, repo)
    finally:
        sandbox.remove_volume(source)
        sandbox.remove_volume(out)
    if not any(ok):
        raise sandbox.StepError("Every scan step failed. See the scan log.")
    with db.pool.connection() as conn:
        conn.execute("update scans set status=%s, stats=%s, finished_at=now() where id=%s",
                     ("done" if all(ok) else "partial", Jsonb(stats), scan["id"]))
        regrade(conn, scan["repo_id"])
    if repo["ai"] and ai.ready() and not db.one("select 1 x from ai_reviews where repo_id=%s and sha=%s and model=%s and status in ('done','partial')",
                                                repo["id"], text(head["sha"], 64), ai.AI_MODEL):
        queue_review(repo["id"], "New commit")


def queue(repo_id, reason):
    return db.run("insert into scans (repo_id, reason) values (%s,%s) on conflict do nothing", repo_id, reason)


def update_databases(force=False):
    state = db.get_setting("databases") or {}
    last = db.get_setting("databases_tried") or 0
    age = time.time() - last
    # Retry a failed download after an hour; do not hammer the mirrors.
    if not force and state and (age < 3600 or (all(d["ok"] for d in state.values()) and age < DB_UPDATE_HOURS * 3600)):
        return
    log.info("updating vulnerability and malware databases")
    db.set_setting("databases_tried", int(time.time()))
    sandbox.client.volumes.create(sandbox.DB_VOLUME)
    out = sandbox.volume(f"gatecube-{uuid.uuid4().hex}")
    try:
        new = sandbox.run_step("update", out, network=True, db="rw", timeout=1800)["databases"]
    except Exception as exc:
        log.exception("database update failed")
        new = {"update": {"ok": False, "at": int(time.time()), "detail": text(exc, 500)}}
    finally:
        sandbox.remove_volume(out)
    # "good" is the last successful refresh, so the page can say how old the data is.
    for name, d in new.items():
        d["good"] = d["at"] if d["ok"] else (state.get(name) or {}).get("good")
    db.set_setting("databases", new)


def poll():
    """Sync the repository list, then queue scans for new repositories, new commits and stale results."""
    try:
        github.sync()
    except Exception as exc:
        log.exception("GitHub sync failed")
        db.set_setting("github_error", {"at": int(time.time()), "detail": text(exc, 300)})
    else:
        db.set_setting("github_error", None)
    for r in db.rows("""select r.*, s.sha, s.created_at scanned_at from repos r left join lateral
                        (select sha, created_at from scans where repo_id=r.id order by id desc limit 1) s on true
                        where enabled and connected"""):
        if not r["scanned_at"]:
            queue(r["id"], "First scan")
        elif time.time() - r["scanned_at"].timestamp() > RESCAN_HOURS * 3600:
            queue(r["id"], "Scheduled")
        elif r["installation_id"] and r["pushed_at"] and r["pushed_at"] > r["scanned_at"]:
            try:
                if github.head_sha(r) != r["sha"]:
                    queue(r["id"], "New commit")
            except httpx.HTTPError as exc:
                log.warning("could not read the latest commit of repo %s: %s", r["id"], exc)


    for r in db.rows("select * from repos where enabled and connected and installation_id is not null"):
        try:
            for p in github.open_pulls(r):
                if not p["draft"]:
                    db.queue_pull(r["id"], p)
        except httpx.HTTPError as exc:
            log.warning("could not read the pull requests of repo %s: %s", r["id"], exc)


def heartbeat():
    while not stop.wait(15):
        try:
            db.set_setting("worker", {"at": int(time.time())})
        except Exception:
            log.exception("heartbeat failed")


def poller():
    while not stop.is_set():
        try:
            poll()
        except Exception:
            log.exception("poll failed")
        # The API sets poll_now when someone connects GitHub or presses sync.
        for _ in range(POLL_MINUTES * 12):
            if stop.wait(5) or db.run("delete from settings where key='poll_now'"):
                break


def reclassify():
    """Findings stored before CWE and OWASP ids had one spelling."""
    with db.pool.connection() as c:
        for f in c.execute("select id, category, meta from findings where jsonb_typeof(meta->'owasp') is distinct from 'array' or exists "
                           "(select 1 from jsonb_array_elements_text(meta->'owasp') o where o !~ '^A[0-9]{2}:2025$') or exists "
                           "(select 1 from jsonb_array_elements_text(case when jsonb_typeof(meta->'cwe')='array' then meta->'cwe' else '[]' end) w where w !~ '^CWE-[0-9]+$')").fetchall():
            cwe, owasp = classify(f["category"], f["meta"].get("cwe"))
            c.execute("update findings set meta = meta || %s where id=%s", (Jsonb({"cwe": cwe, "owasp": owasp}), f["id"]))


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    db.init()
    sandbox.clean_up()
    db.run("update scans set status='queued', started_at=null where status='running'")
    reclassify()
    db.set_setting("ai", {"ready": ai.ready(), "model": ai.AI_MODEL, "host": httpx.URL(ai.AI_BASE_URL).host, "limit": ai.AI_MAX_USD})
    db.set_setting("worker", {"at": int(time.time())})
    threading.Thread(target=heartbeat, daemon=True).start()
    threading.Thread(target=poller, daemon=True).start()
    threading.Thread(target=reviewer, daemon=True).start()
    threading.Thread(target=rule_worker, daemon=True).start()
    while not stop.is_set():
        try:
            update_databases(force=bool(db.run("delete from settings where key='update_now'")))
            scan = db.one("""update scans set status='running', started_at=now() where id=
                             (select id from scans where status='queued' order by id for update skip locked limit 1)
                             returning *""")
        except Exception:
            log.exception("worker loop failed")
            stop.wait(10)
            continue
        if not scan:
            stop.wait(3)
            continue
        log.info("scan %s started", scan["id"])
        try:
            scan_repo(scan)
            log.info("scan %s finished", scan["id"])
        except Exception as exc:
            log.exception("scan %s failed", scan["id"])
            db.run("update scans set status='failed', error=%s, finished_at=now() where id=%s", text(exc, 1500), scan["id"])


if __name__ == "__main__":
    main()
