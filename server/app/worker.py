"""Runs scans one repository at a time, keeps databases fresh and watches GitHub for new commits."""
import hashlib
import logging
import signal
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import httpx
from psycopg.types.json import Jsonb

from . import ai, db, github, sandbox
from .config import DB_UPDATE_HOURS, MAX_REPO_MB, POLL_MINUTES, RESCAN_HOURS, SBOM_AUTHOR
from .grade import CATEGORIES, SEVERITIES, regrade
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


def ai_review(scan, repo, sha, source, stats):
    """Runs after the rules, so it does not repeat them. A failure here never fails the scan."""
    last = db.one("select s.sha, s.stats from scans s join scan_steps t on t.scan_id=s.id and t.step='ai' and t.status='done' "
                  "where s.repo_id=%s and s.id<%s order by s.id desc limit 1", repo["id"], scan["id"])
    if last and last["sha"] == sha and last["stats"].get("ai_model") == ai.AI_MODEL:
        stats.update({k: v for k, v in last["stats"].items() if k.startswith("ai_")})
        return
    started, out = time.time(), sandbox.volume(f"gatecube-{uuid.uuid4().hex}")
    set_step(scan["id"], "ai", "running")
    try:
        files = sandbox.run_step("snapshot", out, source, memory="2g", timeout=600)["files"]
        known = [(f["file"], f["line"], c) for f in db.rows("select file, line, meta from findings where repo_id=%s and status<>'fixed' and category in ('vulnerability','iac','crypto')", repo["id"])
                 for c in f["meta"].get("cwe") or []]
        kept, numbers, notes = ai.examine(ai.Review(repo["id"], scan["id"], files), known)
        with db.pool.connection() as conn:
            store(conn, repo["id"], scan["id"], "ai", clean_findings(ai.merge(ai.carry(repo["id"], files), kept)))
        stats.update(numbers, ai_model=ai.AI_MODEL)
        set_step(scan["id"], "ai", "failed" if notes else "done", time.time() - started, text("; ".join(dict.fromkeys(notes)), 1500) or None)
    except Exception as exc:
        log.exception("scan %s AI review failed", scan["id"])
        set_step(scan["id"], "ai", "failed", time.time() - started, text(exc, 1500))
    finally:
        sandbox.remove_volume(out)


def scan_repo(scan):
    repo = db.one("select * from repos where id=%s", scan["repo_id"])
    if repo["size_kb"] > MAX_REPO_MB * 1024:
        raise sandbox.StepError(f"Repository is larger than {MAX_REPO_MB} MB. Raise MAX_REPO_MB to scan it.")
    env = {"CLONE_URL": f"https://github.com/{repo['full_name']}.git"}
    if repo["installation_id"]:
        env["GIT_TOKEN"] = github.installation_token(repo["installation_id"], repo["github_id"])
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
        stats = {}
        with ThreadPoolExecutor(3) as pool:
            pictures = pool.submit(scan_images, scan, head.get("images") or [])
            ok = list(pool.map(lambda s: run_one(scan, s, STEPS[s], source, stats, {"name": repo["full_name"], "author": SBOM_AUTHOR}), STEPS))
            ok.append(pictures.result())
        if repo["ai"] and ai.ready():
            ai_review(scan, repo, text(head["sha"], 64), source, stats)
    finally:
        sandbox.remove_volume(source)
        sandbox.remove_volume(out)
    if not any(ok):
        raise sandbox.StepError("Every scan step failed. See the scan log.")
    with db.pool.connection() as conn:
        conn.execute("update scans set status=%s, stats=%s, finished_at=now() where id=%s",
                     ("done" if all(ok) else "partial", Jsonb(stats), scan["id"]))
        regrade(conn, scan["repo_id"])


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
