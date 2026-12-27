import hmac
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Literal

import httpx
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import db, github, measures, standards
from .config import PUBLIC_URL, SECRET_KEY, need
from .grade import average, regrade, releasability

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
        "first": group_rows(" from findings f join repos r on r.id=f.repo_id where f.status='open' and f.severity in ('critical','high') "
                            "and f.category<>'quality'", [], 0, 7),
        "fixed_30d": db.one("select count(*) n from findings where status='fixed' and fixed_at > now() - interval '30 days'")["n"],
        **system()}


@api.get("/system")
def system():
    app_ = db.get_setting("github_app")
    worker = db.get_setting("worker")
    running = db.one("""select r.id, r.full_name, (select count(*) from scan_steps where scan_id=s.id and status<>'running') steps_done
                        from scans s join repos r on r.id=s.repo_id where s.status='running' limit 1""")
    ai = db.get_setting("ai") or {"ready": False}
    ai |= db.one("select coalesce(sum(cost), 0) spent, count(*) calls from ai_calls where at > now() - interval '30 days'")
    return {"ai": ai, "running": running, "waiting": db.one("select count(*) n from scans where status='queued'")["n"],
            "critical": db.one("select count(*) n from findings where status='open' and severity='critical'")["n"],
            "databases": db.get_setting("databases"), "worker_alive": bool(worker and time.time() - worker["at"] < 60),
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
    aspects = {r["aspect"]: r["n"] for r in db.rows("""select meta->>'aspect' aspect, count(*) n from findings
        where repo_id=%s and status='open' and category='quality' group by 1""", repo_id)}
    repo["measures"] = measures.judge(repo["stats"], repo["grades"], aspects, {})
    repo["images"] = db.rows("""select i.*, (select jsonb_object_agg(severity, n) from (select severity, count(*) n from findings
        where repo_id=i.repo_id and category='image' and status='open' and meta->>'image'=i.ref group by 1) x) counts,
        (select count(*) from findings where repo_id=i.repo_id and category='image' and status='open' and meta->>'image'=i.ref
         and jsonb_array_length(meta->'fixed')>0) fixable from images i where repo_id=%s order by status, ref""", repo_id)
    repo["boms"] = [r["kind"] for r in db.rows("select kind from boms where repo_id=%s", repo_id)]
    repo["scans"] = db.rows("""select s.id, s.status, s.reason, s.sha, s.error, s.created_at, s.started_at, s.finished_at,
        coalesce((select jsonb_agg(to_jsonb(t) - 'scan_id' order by t.step) from scan_steps t where scan_id=s.id), '[]') steps
        from scans s where repo_id=%s order by id desc limit 10""", repo_id)
    return repo


class RepoPatch(BaseModel):
    enabled: bool | None = None
    ai: bool | None = None


@api.patch("/repos/{repo_id}")
def patch_repo(repo_id: int, body: RepoPatch):
    db.run("update repos set enabled=coalesce(%s, enabled), ai=coalesce(%s, ai) where id=%s", body.enabled, body.ai, repo_id)
    if body.enabled is False:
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


# ---------- packages ----------

@api.get("/packages")
def packages(repo: int | None = None, scope: Literal["direct", "transitive", "unknown", "image"] | None = None, q: str = Query("", max_length=200),
             vulnerable: bool = False, licence: str = Query("", max_length=200), offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200)):
    """Every package in every repository: "where do we use this?" is one search."""
    where, args = ["true"], []
    if repo:
        where.append("p.repo_id=%s")
        args.append(repo)
    if scope:
        where.append("p.image<>''" if scope == "image" else "p.image='' and p.scope=%s")
        args += [] if scope == "image" else [scope]
    if q:
        where.append("strpos(lower(p.name || '@' || p.version), lower(%s)) > 0")
        args.append(q)
    if licence:
        where.append("p.licences @> to_jsonb(%s::text)")
        args.append(licence)
    risk = """left join lateral (select count(*) n, min(array_position(array['critical','high','medium','low'], severity)) worst from findings f
              where f.repo_id=p.repo_id and f.status='open' and f.meta->>'version'=p.version and
                ((p.image='' and f.category='dependency' and (f.meta->>'package'=p.name or p.name like '%%:' || (f.meta->>'package')))
                 or (p.image<>'' and f.category='image' and f.meta->>'image'=p.image and f.meta->>'package'=p.name))) v on true"""
    if vulnerable:
        where.append("v.n>0")
    # One image can hold the same package many times, once for each program built with it.
    each = """(select distinct on (repo_id, ecosystem, name, version, image) *, count(*) over (partition by repo_id, ecosystem, name, version, image) places
               from packages order by repo_id, ecosystem, name, version, image, (scope='direct') desc, (scope='transitive') desc, file)"""
    base = f" from {each} p join repos r on r.id=p.repo_id {risk} where " + " and ".join(where)
    return {"total": db.one("select count(*) n" + base, *args)["n"],
            "items": db.rows(f"""select p.*, r.full_name, v.n vulnerabilities, (array['critical','high','medium','low'])[v.worst] worst {base}
                order by v.worst nulls last, (p.scope='direct') desc, lower(p.name), p.version, r.full_name limit %s offset %s""", *args, limit, offset)}


@api.get("/duplicates")
def shared_functions(limit: int = Query(100, ge=1, le=500)):
    """The same function in more than one repository."""
    return db.rows("""select max(b.name) name, max(b.lines) lines, count(distinct repo_id) repos,
          (array_agg(jsonb_build_object('repo_id', repo_id, 'full_name', r.full_name, 'file', b.file, 'line', b.line)))[1:10] places
        from blocks b join repos r on r.id=b.repo_id group by hash having count(distinct repo_id)>1
        order by count(distinct repo_id)*max(b.lines) desc limit %s""", limit)


# ---------- portfolios ----------

class Portfolio(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = Field("", max_length=500)
    parent_id: int | None = None
    pattern: str = Field("", max_length=500)
    repos: list[int] = Field([], max_length=2000)


def members(portfolios, repos, picked):
    """{portfolio id: repository ids}, including those of the portfolios below it."""
    own, below = {}, {}
    for p in portfolios:
        globs = [g.strip().lower() for g in (p["pattern"] or "").split(",") if g.strip()]
        own[p["id"]] = {r["id"] for r in repos if any(fnmatchcase(r["full_name"].lower(), g) for g in globs)} if globs else picked.get(p["id"], set())
        below.setdefault(p["parent_id"], []).append(p["id"])

    def collect(i, seen):
        return own[i].union(*(collect(c, seen | {c}) for c in below.get(i, []) if c not in seen))
    return {p["id"]: collect(p["id"], {p["id"]}) for p in portfolios}


def rate(repos):
    """Ratings are averages, so the count of repositories at D or E is always next to them."""
    graded = [r["grades"] for r in repos if r["grades"]]
    out = {"releasability": {"letter": releasability([(r["grades"] or {}).get("gate") for r in repos]), "bad": sum((r["grades"] or {}).get("gate") == "failed" for r in repos)}}
    for face in ("code", "supply", "quality"):
        letters = [g["faces"][face] for g in graded]
        out[face] = {"letter": average(letters), "bad": sum(l in ("D", "E") for l in letters)}
    return out


def portfolio_data():
    repos = db.rows("""select r.id, r.full_name, d.grades, d.finished_at, coalesce((d.stats->>'code')::int, 0) code from repos r left join lateral
        (select * from scans where repo_id=r.id and status in ('done','partial') order by id desc limit 1) d on true where r.connected order by r.full_name""")
    picked = {}
    for r in db.rows("select * from portfolio_repos"):
        picked.setdefault(r["portfolio_id"], set()).add(r["repo_id"])
    rows = db.rows("select id, name, description, parent_id, pattern from portfolios order by lower(name)")
    return rows, repos, members(rows, repos, picked)


@api.get("/portfolios")
def portfolios():
    rows, repos, inside = portfolio_data()
    for p in rows:
        mine = [r for r in repos if r["id"] in inside[p["id"]]]
        p.update(repos=len(mine), scanned=sum(bool(r["grades"]) for r in mine), code=sum(r["code"] for r in mine), ratings=rate(mine))
    return rows


@api.get("/portfolios/{portfolio_id}")
def portfolio(portfolio_id: int):
    rows, repos, inside = portfolio_data()
    p = next((p for p in rows if p["id"] == portfolio_id), None)
    if not p:
        raise HTTPException(404, "Portfolio not found")
    ids = sorted(inside[portfolio_id])
    mine = [r for r in repos if r["id"] in inside[portfolio_id]]
    counts = {}
    for r in db.rows("select repo_id, severity, count(*) n from findings where repo_id=any(%s) and status='open' group by 1,2", ids):
        counts.setdefault(r["repo_id"], {})[r["severity"]] = r["n"]
    # Where each repository stood at the end of each of the last 12 weeks, for the repositories in the portfolio today.
    history = {}
    for r in db.rows("""select w.day, r.id, s.grades from generate_series(now() - interval '11 weeks', now(), interval '1 week') w(day)
            cross join unnest(%s::bigint[]) r(id) join lateral (select grades from scans where repo_id=r.id and grades is not null
              and finished_at <= w.day order by id desc limit 1) s on true order by w.day""", ids):
        history.setdefault(r["day"], []).append(r)
    p.update(ratings=rate(mine), code=sum(r["code"] for r in mine),
             repos=[{**r, "counts": counts.get(r["id"], {})} for r in mine],
             children=[{"id": c["id"], "name": c["name"], "repos": len(inside[c["id"]]), "ratings": rate([r for r in repos if r["id"] in inside[c["id"]]])}
                       for c in rows if c["parent_id"] == portfolio_id],
             history=[{"day": day, "scanned": len(rs), **{k: v["letter"] for k, v in rate(rs).items()}} for day, rs in history.items()])
    return p


def save_portfolio(portfolio_id, body):
    with db.pool.connection() as conn:
        parent, seen = body.parent_id, set()
        while parent:
            if parent == portfolio_id or parent in seen:
                raise HTTPException(422, "A portfolio cannot be inside itself")
            seen.add(parent)
            row = conn.execute("select parent_id from portfolios where id=%s", (parent,)).fetchone()
            if not row:
                raise HTTPException(422, "The portfolio above this one does not exist")
            parent = row["parent_id"]
        values = (body.name.strip(), body.description.strip(), body.parent_id, body.pattern.strip() or None)
        try:
            if portfolio_id:
                row = conn.execute("update portfolios set name=%s, description=%s, parent_id=%s, pattern=%s where id=%s returning id", (*values, portfolio_id)).fetchone()
            else:
                row = conn.execute("insert into portfolios (name, description, parent_id, pattern) values (%s,%s,%s,%s) returning id", values).fetchone()
        except UniqueViolation:
            raise HTTPException(409, "There is already a portfolio with this name")
        if not row:
            raise HTTPException(404, "Portfolio not found")
        conn.execute("delete from portfolio_repos where portfolio_id=%s", (row["id"],))
        if not values[3]:
            conn.execute("insert into portfolio_repos select %s, id from repos where id=any(%s)", (row["id"], body.repos))
    return {"id": row["id"]}


@api.post("/portfolios")
def create_portfolio(body: Portfolio):
    return save_portfolio(None, body)


@api.put("/portfolios/{portfolio_id}")
def change_portfolio(portfolio_id: int, body: Portfolio):
    return save_portfolio(portfolio_id, body)


@api.delete("/portfolios/{portfolio_id}")
def delete_portfolio(portfolio_id: int):
    if not db.run("delete from portfolios where id=%s", portfolio_id):
        raise HTTPException(404, "Portfolio not found")
    return {"ok": True}


# ---------- findings ----------

# Things one change repairs belong together: every advisory of a package, everything in an image, every hit of a rule.
GROUP = """case f.category when 'dependency' then 'dependency:' || coalesce(f.meta->>'package', f.rule)
  when 'image' then 'image:' || coalesce(f.meta->>'image', '') else f.category || ':' || f.rule end"""


def filters(repo: int | None = None, category: str | None = None, severity: str | None = None,
            status: Literal["open", "ignored", "fixed"] = "open", q: str = Query("", max_length=200), group: str = Query("", max_length=600),
            cwe: str = Query("", pattern=r"^(CWE-\d+)?$"), owasp: str = Query("", pattern=r"^(A\d\d:2025)?$"), fixable: bool = False):
    where, args = ["f.status=%s"], [status]
    for column, value in (("f.repo_id", repo), ("f.category", category), ("f.severity", severity), (GROUP, group)):
        if value:
            where.append(f"{column}=%s")
            args.append(value)
    for key, value in (("cwe", cwe), ("owasp", owasp)):
        if value:
            where.append(f"f.meta->'{key}' @> to_jsonb(%s::text)")
            args.append(value)
    if fixable:
        where.append("coalesce(jsonb_array_length(f.meta->'fixed'), 0) > 0")
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(f.title ilike %s or f.file ilike %s or f.rule ilike %s)")
        args += [like] * 3
    return " from findings f join repos r on r.id=f.repo_id where " + " and ".join(where), args


@api.get("/findings")
def findings(chosen=Depends(filters), offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200)):
    base, args = chosen
    items = db.rows(f"""select f.*, r.full_name, (select sha from scans where id=f.last_scan) sha {base}
                order by {RANK}, coalesce((f.meta->>'exploited')::bool, false) desc,
                  coalesce((f.meta->>'epss')::float, 0) desc, f.id limit %s offset %s""", *args, limit, offset)
    names = {o["id"]: o["name"] for o in standards.OWASP}
    for f in items:
        f["weaknesses"] = [{"id": c, "name": standards.CWE.get(int(c[4:]), "")} for c in f["meta"].get("cwe") or [] if c.startswith("CWE-")]
        f["owasp"] = [{"id": o, "name": names[o]} for o in f["meta"].get("owasp") or [] if o in names]
    return {"total": db.one("select count(*) n" + base, *args)["n"], "items": items}


def group_rows(base, args, offset, limit):
    counts = ", ".join(f"count(*) filter (where severity='{s}') {s}" for s in ("critical", "high", "medium", "low"))
    rows = db.rows(f"""with g as (select {GROUP} key, min(f.category) category, count(*) n, {counts}, count(distinct f.repo_id) repos,
          min(r.full_name) full_name, min(f.repo_id) repo_id, count(distinct f.file) files, mode() within group (order by f.title) title,
          count(distinct f.title) titles, min(f.rule) rule,
          min(f.file) file, min(f.meta->>'package') package, min(f.meta->>'image') image, min({RANK}) worst,
          bool_or(coalesce((f.meta->>'exploited')::bool, false)) exploited, max(coalesce((f.meta->>'epss')::float, 0)) epss,
          count(*) filter (where jsonb_array_length(f.meta->'fixed')>0) fixable, mode() within group (order by f.meta->'cwe'->>0) cwe,
          mode() within group (order by f.meta->>'scope') scope {base} group by 1)
        select *, count(*) over() total, (sum(n) over())::int findings from g
        order by (category='malware') desc, (category='secret' and critical>0) desc, worst, exploited desc, critical desc, high desc, n desc, key
        limit %s offset %s""", *args, limit, offset)
    for g in rows:
        if g["titles"] > 1:
            g["title"] = standards.rule_name(g["rule"]) or g["title"]
        g["cwe_name"] = standards.CWE.get(int(g["cwe"][4:])) if g["cwe"] else None
    return rows


@api.get("/findings/groups")
def finding_groups(chosen=Depends(filters), offset: int = Query(0, ge=0), limit: int = Query(30, ge=1, le=100)):
    rows = group_rows(*chosen, offset, limit)
    return {"total": rows[0]["total"] if rows else 0, "findings": rows[0]["findings"] if rows else 0, "items": rows}


@api.get("/standards")
def by_standard(repo: int | None = None):
    """Open findings by OWASP Top 10:2025 category and by CWE."""
    only, args = ("and repo_id=%s", [repo]) if repo else ("", [])
    count = lambda key: db.rows(f"""select v key, severity, count(*) n from findings, jsonb_array_elements_text(case when jsonb_typeof(meta->'{key}')='array'
        then meta->'{key}' else '[]' end) v where status='open' {only} group by 1,2""", *args)
    owasp, cwe = {}, {}
    for r in count("owasp"):
        owasp.setdefault(r["key"], {})[r["severity"]] = r["n"]
    for r in count("cwe"):
        cwe.setdefault(int(r["key"][4:]), {})[r["severity"]] = r["n"]
    row = lambda i: {"id": f"CWE-{i}", "name": standards.CWE.get(i, "Unknown weakness"), "counts": cwe.get(i, {}), "rank": standards.TOP25.index(i) + 1 if i in standards.TOP25 else None}
    return {"owasp": [{"id": o["id"], "name": o["name"], "counts": owasp.get(o["id"], {})} for o in standards.OWASP],
            "top25": [row(i) for i in standards.TOP25],
            "cwe": sorted((row(i) for i in cwe), key=lambda r: [-r["counts"].get(s, 0) for s in ("critical", "high", "medium", "low")])[:100]}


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
