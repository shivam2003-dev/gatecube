"""Is this package real, how old is it, and does its name imitate a well-known one?

AI assistants invent package names, and attackers register them. Answers come from deps.dev, which only learns the name.
"""
import datetime
import urllib.parse

import httpx
from psycopg.types.json import Jsonb

from . import db

SYSTEMS = {"npm": "npm", "PyPI": "pypi", "Go": "go", "Maven": "maven", "crates.io": "cargo", "Cargo": "cargo", "NuGet": "nuget", "RubyGems": "rubygems"}
YOUNG = 30  # days
KNOWN = {
    "npm": "react lodash express axios chalk commander moment webpack typescript eslint jest vue next dotenv uuid prettier jquery mongoose redux socket.io cors body-parser classnames async debug bluebird underscore request rxjs passport jsonwebtoken bcrypt winston mocha sequelize puppeteer playwright tailwindcss vite esbuild zod openai cross-env nodemon ws node-fetch".split(),
    "PyPI": "requests numpy pandas flask django scipy matplotlib boto3 urllib3 pyyaml cryptography setuptools pillow sqlalchemy pytest click jinja2 fastapi pydantic tensorflow torch scikit-learn beautifulsoup4 selenium openai transformers httpx celery redis psycopg2 paramiko colorama tqdm rich uvicorn aiohttp python-dateutil langchain".split(),
}


def near(a, b):
    """One typing mistake apart: a changed, missing, extra or swapped letter."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    return a[i + 1:] == b[i + 1:] or a[i:] == b[i + 1:] or a[i + 1:] == b[i:] or (a[i + 2:] == b[i + 2:] and a[i:i + 2] == b[i:i + 2][::-1])


def read(client, ecosystem, name):
    r = client.get(f"https://api.deps.dev/v3/systems/{SYSTEMS[ecosystem]}/packages/{urllib.parse.quote(name, safe='')}")
    if r.status_code == 404:
        return {"exists": False}
    r.raise_for_status()
    versions = r.json().get("versions") or []
    dates = sorted(v["publishedAt"] for v in versions if v.get("publishedAt"))
    default = next((v for v in versions if v.get("isDefault")), None) or {}
    return {"exists": True, "first": dates[0] if dates else None, "last": dates[-1] if dates else None, "versions": len(versions),
            "latest": (default.get("versionKey") or {}).get("version"), "deprecated": bool(default.get("isDeprecated")), "why": (default.get("deprecatedReason") or "")[:300]}


def lookup(client, ecosystem, name):
    """Facts about a package, or None when the registry cannot be asked. Kept for a day."""
    if ecosystem not in SYSTEMS or not name or len(name) > 300:
        return None
    row = db.one("select info from package_info where ecosystem=%s and name=%s and at > now() - interval '1 day'", ecosystem, name)
    if row:
        return row["info"]
    try:
        info = read(client, ecosystem, name)
    except (httpx.HTTPError, ValueError, KeyError):
        return None
    db.run("insert into package_info (ecosystem, name, info) values (%s,%s,%s) on conflict (ecosystem, name) do update set info=excluded.info, at=now()", ecosystem, name, Jsonb(info))
    return info


def problems(ecosystem, name, info):
    """[(rule, severity, title, description)] for one package."""
    if not info["exists"]:
        return [("package-not-found", "medium", f"{name} is not in the public registry",
                 f"No package called {name} exists there. Either it is internal, and then somebody else could register the name and be installed instead, or it was made up, which AI assistants often do. "
                 "If it is internal, use a scope or a registry setting that reserves the name. If not, remove it.")]
    out, first = [], info.get("first")
    age = (datetime.datetime.now(datetime.UTC) - datetime.datetime.fromisoformat(first.replace("Z", "+00:00"))).days if first else None
    twin = next((k for k in KNOWN.get(ecosystem, []) if near(name.lower(), k)), None)
    if twin and (age is None or age < 365) and name.lower() not in KNOWN[ecosystem]:
        out.append(("package-lookalike", "high", f"{name} looks like {twin}, but is a different package", f"The name is one letter away from {twin} and first appeared {age} days ago. Check that this is the package you meant."))
    elif age is not None and age < YOUNG:
        out.append(("package-new", "medium", f"{name} first appeared {age} days ago", "Very new packages are how made-up names and lookalikes reach a project. Check who publishes it before you rely on it."))
    if info.get("deprecated"):
        out.append(("package-deprecated", "low", f"{name} is no longer maintained", info.get("why") or "Its publisher marked it as deprecated. Plan a replacement."))
    return out
