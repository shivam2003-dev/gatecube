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

from . import db, github, sandbox
from .config import DB_UPDATE_HOURS, MAX_REPO_MB, POLL_MINUTES, RESCAN_HOURS
from .grade import CATEGORIES, SEVERITIES, regrade

log = logging.getLogger("worker")
stop = threading.Event()

# A new scanner (for example an AI scan) is one more entry here plus a step in scanner/run.py.
STEPS = {
    "sast": {"memory": "4g", "cpus": 4, "timeout": 1800},
    "secrets": {"memory": "2g"},
    "deps": {"memory": "3g", "db": "ro"},
    "malware": {"memory": "3g", "db": "ro"},
    "stats": {"memory": "2g"},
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
        line = f.get("line")
        out.append({"fingerprint": hashlib.sha256(f"{base}\x1f{seen[base]}".encode()).hexdigest()[:32],
                    "category": f["category"], "rule": rule, "severity": f["severity"], "file": file,
                    "title": text(f.get("title"), 300), "description": text(f.get("description"), 4000),
                    "line": line if isinstance(line, int) and 0 < line < 2**31 else None,
                    "meta": Jsonb(scrub(f.get("meta") or {}))})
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


def run_one(scan, step, options, source, stats):
    started, out = time.time(), sandbox.volume(f"gatecube-{uuid.uuid4().hex}")
    set_step(scan["id"], step, "running")
    try:
        result = sandbox.run_step(step, out, source, **options)
        with db.pool.connection() as conn:
            store(conn, scan["repo_id"], scan["id"], step, clean_findings(result.get("findings") or []))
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
            ok = list(pool.map(lambda s: run_one(scan, s, STEPS[s], source, stats), STEPS))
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


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    db.init()
    sandbox.clean_up()
    db.run("update scans set status='queued', started_at=null where status='running'")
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
