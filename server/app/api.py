import hmac
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

import httpx
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import db, github
from .config import PUBLIC_URL, SECRET_KEY, need
from .grade import regrade

PASSWORD = need("ADMIN_PASSWORD")
HOST = httpx.URL(PUBLIC_URL).host


@asynccontextmanager
async def lifespan(_):
    db.init()
    yield
    db.pool.close()


app = FastAPI(title="Gatecube", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY, session_cookie="gatecube", same_site="lax",
                   https_only=PUBLIC_URL.startswith("https"), max_age=7 * 86400)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=[HOST, "localhost", "127.0.0.1"])


@app.middleware("http")
async def headers(request, call_next):
    r = await call_next(request)
    r.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://github.com")
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "same-origin"
    if request.url.path.startswith("/api"):
        r.headers["Cache-Control"] = "no-store"
    return r


@app.exception_handler(httpx.HTTPError)
async def github_down(_, exc):
    code = getattr(getattr(exc, "response", None), "status_code", None)
    text = {404: "GitHub cannot find that repository, or it is private.",
            403: "GitHub refused the request. The hourly limit may be used up; try again later."}
    return JSONResponse({"detail": text.get(code, "Could not reach GitHub. Try again.")}, 502)


def signed_in(request: Request):
    if not request.session.get("user"):
        raise HTTPException(401, "Sign in first")
    # Browsers cannot add this header from another site without a CORS preflight, which is never granted.
    if request.method != "GET" and request.headers.get("x-gatecube") != "1":
        raise HTTPException(403, "Missing request header")


public, api = APIRouter(prefix="/api"), APIRouter(prefix="/api", dependencies=[Depends(signed_in)])
failures = []


class Login(BaseModel):
    password: str = Field(max_length=500)


@public.get("/health")
def health():
    db.one("select 1")
    return {"ok": True}


@public.post("/login")
def login(body: Login, request: Request):
    now = time.time()
    failures[:] = [t for t in failures if t > now - 300]
    if len(failures) >= 10:
        raise HTTPException(429, "Too many wrong passwords. Wait five minutes.")
    if not hmac.compare_digest(body.password.encode(), PASSWORD.encode()):
        failures.append(now)
        raise HTTPException(401, "Wrong password. It is ADMIN_PASSWORD in the .env file.")
    request.session["user"] = "admin"
    return {"ok": True}


@api.post("/logout")
def logout(request: Request):
    request.session.clear()
    return {"ok": True}


# ---------- repositories ----------

REPOS = """
select r.id, r.full_name, r.private, r.default_branch, r.enabled, r.connected,
       d.grades, d.stats, d.sha, d.branch, d.finished_at,
       l.id scan_id, l.status scan_status, l.error scan_error, l.reason scan_reason, l.created_at scan_created,
       coalesce(c.counts, '{}') counts,
       (select count(*) from scan_steps where scan_id=l.id and status<>'running') steps_done
from repos r
left join lateral (select * from scans where repo_id=r.id and status in ('done','partial') order by id desc limit 1) d on true
left join lateral (select * from scans where repo_id=r.id order by id desc limit 1) l on true
left join lateral (select jsonb_object_agg(severity, n) counts from
   (select severity, count(*) n from findings where repo_id=r.id and status='open' group by 1) x) c on true
"""
RANK = """array_position(array['critical','high','medium','low'], severity)"""


@api.get("/overview")
def overview():
    return {
        "repos": db.rows(REPOS + " order by r.full_name"),
        "matrix": db.rows("select category, severity, count(*) n from findings where status='open' group by 1,2"),
        # One row per advisory and package, however many copies are installed.
        "first": db.rows(f"""select * from (select distinct on (f.repo_id, coalesce(f.rule || (f.meta->>'package'), f.id::text))
              f.id, f.repo_id, f.title, f.category, f.severity, f.file, f.meta, r.full_name
            from findings f join repos r on r.id=f.repo_id where f.status='open' and f.severity in ('critical','high')
            order by f.repo_id, coalesce(f.rule || (f.meta->>'package'), f.id::text), {RANK}, f.id) f
            order by (f.category='malware') desc, (f.category='secret' and f.severity='critical') desc,
              coalesce((f.meta->>'exploited')::bool, false) desc, {RANK},
              coalesce((f.meta->>'epss')::float, 0) desc, f.id limit 8"""),
        "fixed_30d": db.one("select count(*) n from findings where status='fixed' and fixed_at > now() - interval '30 days'")["n"],
        **system()}


@api.get("/system")
def system():
    app_ = db.get_setting("github_app")
    worker = db.get_setting("worker")
    return {"databases": db.get_setting("databases"), "worker_alive": bool(worker and time.time() - worker["at"] < 60),
            "github": app_ and {k: app_[k] for k in ("name", "slug", "url", "owner")},
            "github_sync": db.get_setting("github_sync"), "github_error": db.get_setting("github_error")}


@api.post("/system/update-databases")
def update_databases():
    db.set_setting("update_now", True)
    return {"ok": True}


class AddRepo(BaseModel):
    name: str = Field(max_length=300)


@api.post("/repos")
def add_repo(body: AddRepo):
    name = body.name.strip().removeprefix("https://github.com/").removesuffix("/").removesuffix(".git")
    if not github.FULL_NAME.fullmatch(name):
        raise HTTPException(422, "Use the form owner/repository")
    try:
        repo_id = github.add_public(name)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    db.run("insert into scans (repo_id, reason) values (%s,'First scan') on conflict do nothing", repo_id)
    return {"id": repo_id}


def repo_or_404(repo_id):
    repo = db.one(REPOS + " where r.id=%s", repo_id)
    if not repo:
        raise HTTPException(404, "Repository not found")
    return repo


@api.get("/repos/{repo_id}")
def repo_detail(repo_id: int):
    repo = repo_or_404(repo_id)
    repo["categories"] = db.rows("""select category, severity, count(*) n from findings
                                    where repo_id=%s and status='open' group by 1,2""", repo_id)
    repo["boms"] = [r["kind"] for r in db.rows("select kind from boms where repo_id=%s", repo_id)]
    repo["scans"] = db.rows("""select s.id, s.status, s.reason, s.sha, s.error, s.created_at, s.started_at, s.finished_at,
        coalesce((select jsonb_agg(to_jsonb(t) - 'scan_id' order by t.step) from scan_steps t where scan_id=s.id), '[]') steps
        from scans s where repo_id=%s order by id desc limit 10""", repo_id)
    return repo


class RepoPatch(BaseModel):
    enabled: bool


@api.patch("/repos/{repo_id}")
def patch_repo(repo_id: int, body: RepoPatch):
    db.run("update repos set enabled=%s where id=%s", body.enabled, repo_id)
    if not body.enabled:
        db.run("delete from scans where repo_id=%s and status='queued'", repo_id)
    return {"ok": True}


@api.post("/repos/{repo_id}/scan")
def scan(repo_id: int):
    if not repo_or_404(repo_id)["connected"]:
        raise HTTPException(409, "GitHub no longer gives access to this repository")
    if not db.run("insert into scans (repo_id, reason) values (%s,'Manual') on conflict do nothing", repo_id):
        raise HTTPException(409, "A scan is already queued or running")
    return {"ok": True}


@api.get("/repos/{repo_id}/{kind}")
def bom(repo_id: int, kind: Literal["sbom", "cbom"]):
    row = db.one("select content, full_name from boms join repos on repos.id=repo_id where repo_id=%s and kind=%s", repo_id, kind)
    if not row:
        raise HTTPException(404, "Not created yet. Run a scan first.")
    name = f"{row['full_name'].replace('/', '-')}.{kind}.cdx.json"
    return Response(json.dumps(row["content"], indent=2), media_type="application/vnd.cyclonedx+json",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


# ---------- findings ----------

@api.get("/findings")
def findings(repo: int | None = None, category: str | None = None, severity: str | None = None,
             status: Literal["open", "ignored", "fixed"] = "open", q: str = Query("", max_length=200),
             offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200)):
    where, args = ["f.status=%s"], [status]
    for column, value in (("f.repo_id", repo), ("f.category", category), ("f.severity", severity)):
        if value:
            where.append(f"{column}=%s")
            args.append(value)
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(f.title ilike %s or f.file ilike %s or f.rule ilike %s)")
        args += [like] * 3
    base = " from findings f join repos r on r.id=f.repo_id where " + " and ".join(where)
    return {"total": db.one("select count(*) n" + base, *args)["n"],
            "items": db.rows(f"""select f.*, r.full_name,
                (select sha from scans where id=f.last_scan) sha {base}
                order by {RANK}, coalesce((f.meta->>'exploited')::bool, false) desc,
                  coalesce((f.meta->>'epss')::float, 0) desc, f.id limit %s offset %s""", *args, limit, offset)}


class Triage(BaseModel):
    status: Literal["open", "ignored"]
    reason: str = Field("", max_length=500)


@api.patch("/findings/{finding_id}")
def triage(finding_id: int, body: Triage):
    if body.status == "ignored" and not body.reason.strip():
        raise HTTPException(422, "Give a reason")
    with db.pool.connection() as conn:
        row = conn.execute("update findings set status=%s, ignore_reason=%s where id=%s and status<>'fixed' returning repo_id",
                           (body.status, body.reason.strip() or None, finding_id)).fetchone()
        if not row:
            raise HTTPException(404, "Finding not found, or already fixed")
        regrade(conn, row["repo_id"])
    return {"ok": True}


# ---------- GitHub connection ----------

@api.post("/github/manifest")
def github_manifest(request: Request):
    state = request.session["github_state"] = secrets.token_urlsafe(24)
    return {"manifest": json.dumps(github.manifest()), "state": state}


@api.get("/github/callback")
def github_callback(request: Request, code: str = Query(max_length=200, pattern=r"^[A-Za-z0-9_-]+$"), state: str = ""):
    expected = request.session.pop("github_state", None)
    if not expected or not hmac.compare_digest(expected.encode(), state.encode()):
        raise HTTPException(400, "This link has expired. Start again from Settings.")
    slug = github.save_app(code)
    return RedirectResponse(f"https://github.com/apps/{slug}/installations/new", 303)


@api.get("/github/installed")
def github_installed():
    db.set_setting("poll_now", True)
    return RedirectResponse("/?connected=1", 303)


@api.post("/github/sync")
def github_sync():
    db.set_setting("poll_now", True)
    return {"ok": True}


@api.post("/github/disconnect")
def github_disconnect():
    db.run("delete from settings where key in ('github_app','github_sync','github_error')")
    db.run("update repos set connected=false where installation_id is not null")
    return {"ok": True}


app.include_router(public)
app.include_router(api)
WEB = Path(os.environ.get("WEB_DIR", "/web"))
if WEB.exists():
    app.mount("/", StaticFiles(directory=WEB, html=True))
