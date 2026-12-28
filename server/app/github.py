"""GitHub App connection. Read-only: contents, metadata and pull requests."""
import base64
import hashlib
import re
import time

import httpx
import jwt
from cryptography.fernet import Fernet

from . import db
from .config import PUBLIC_URL, SECRET_KEY

API = "https://api.github.com"
FULL_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}")
_box = Fernet(base64.urlsafe_b64encode(hashlib.sha256(f"github-app:{SECRET_KEY}".encode()).digest()))
_tokens = {}


def manifest():
    return {"name": f"Gatecube {hashlib.sha256(SECRET_KEY.encode()).hexdigest()[:6]}", "url": PUBLIC_URL,
            "redirect_url": f"{PUBLIC_URL}/api/github/callback", "setup_url": f"{PUBLIC_URL}/api/github/installed",
            "setup_on_update": True, "public": False,
            "default_permissions": {"contents": "read", "metadata": "read", "pull_requests": "read"}, "default_events": []}


def request(method, path, token=None, **kw):
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "gatecube"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = httpx.request(method, API + path, headers=headers, timeout=30, **kw)
    r.raise_for_status()
    return r.json() if r.content else None


def save_app(code):
    app = request("POST", f"/app-manifests/{code}/conversions")
    db.set_setting("github_app", {"id": app["id"], "slug": app["slug"], "name": app["name"], "url": app["html_url"],
                                  "owner": app["owner"]["login"], "pem": _box.encrypt(app["pem"].encode()).decode()})
    return app["slug"]


def app_jwt():
    app = db.get_setting("github_app")
    if not app:
        return None
    now = int(time.time())
    return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": str(app["id"])},
                      _box.decrypt(app["pem"].encode()).decode(), algorithm="RS256")


def installation_token(installation_id, repo_github_id=None):
    """With a repo id, the token can read that one repository only."""
    body = {"permissions": {"contents": "read", "metadata": "read", "pull_requests": "read"}}
    if repo_github_id:
        body["repository_ids"] = [repo_github_id]
    key = (installation_id, repo_github_id)
    if key in _tokens and _tokens[key][1] > time.time():
        return _tokens[key][0]
    token = request("POST", f"/app/installations/{installation_id}/access_tokens", app_jwt(), json=body)["token"]
    _tokens[key] = (token, time.time() + 1800)
    return token


def paged(path, token, key=None):
    page = 1
    while True:
        data = request("GET", path, token, params={"per_page": 100, "page": page})
        items = data[key] if key else data
        yield from items
        if len(items) < 100:
            return
        page += 1


def sync():
    """Refresh the repository list from every installation. Returns the number of repositories."""
    token = app_jwt()
    if not token:
        return 0
    seen = []
    for inst in list(paged("/app/installations", token)):
        if inst.get("suspended_at"):
            continue
        for r in paged("/installation/repositories", installation_token(inst["id"]), "repositories"):
            seen.append(r["id"])
            # A repository added by name earlier, or renamed on GitHub, keeps its row and history.
            db.run("""update repos set github_id=%s where full_name=%s and github_id is null""", r["id"], r["full_name"])
            db.run("""insert into repos (github_id, full_name, private, default_branch, installation_id, size_kb, pushed_at, enabled)
                      values (%s,%s,%s,%s,%s,%s,%s,%s)
                      on conflict (github_id) do update set full_name=excluded.full_name, private=excluded.private,
                        default_branch=excluded.default_branch, installation_id=excluded.installation_id,
                        size_kb=excluded.size_kb, pushed_at=excluded.pushed_at, connected=true""",
                   r["id"], r["full_name"], r["private"], r["default_branch"], inst["id"], r["size"], r["pushed_at"],
                   not r["archived"])
    db.run("update repos set connected=false where installation_id is not null and not (github_id = any(%s))", seen)
    db.set_setting("github_sync", {"at": int(time.time()), "repos": len(seen)})
    return len(seen)


def head_sha(repo):
    token = installation_token(repo["installation_id"]) if repo["installation_id"] else None
    return request("GET", f"/repos/{repo['full_name']}/commits/{repo['default_branch']}", token)["sha"]


def open_pulls(repo):
    """The newest 50 open pull requests."""
    token = installation_token(repo["installation_id"]) if repo["installation_id"] else None
    return [{"number": p["number"], "title": p["title"][:300], "body": (p["body"] or "")[:8000], "author": p["user"]["login"] if p["user"] else "", "draft": p["draft"],
             "base_ref": p["base"]["ref"], "head_sha": p["head"]["sha"], "updated_at": p["updated_at"]}
            for p in request("GET", f"/repos/{repo['full_name']}/pulls", token, params={"state": "open", "per_page": 50})]


def add_public(full_name):
    r = request("GET", f"/repos/{full_name}")
    if r["private"]:
        raise ValueError("Private repositories need the GitHub connection")
    return db.one("""insert into repos (github_id, full_name, default_branch, size_kb, pushed_at) values (%s,%s,%s,%s,%s)
                     on conflict (github_id) do update set full_name=excluded.full_name returning id""",
                  r["id"], r["full_name"], r["default_branch"], r["size"], r["pushed_at"])["id"]
