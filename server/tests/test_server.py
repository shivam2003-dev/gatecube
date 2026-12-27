"""Needs an empty Postgres database in DATABASE_URL."""
import os

import pytest

from app import db, github, worker
from app.grade import grade, regrade

F = {"category": "secret", "rule": "r", "severity": "critical", "file": "a", "line": 3, "title": "t", "key": "k"}


def test_grades():
    clean = grade({}, 1000)
    assert clean["gate"] == "passed" and clean["faces"] == {"code": "A", "supply": "A", "quality": "A"}
    assert grade({("secret", "high"): 1}, 1000)["gate"] == "failed"
    assert grade({("dependency", "high"): 1}, 1000)["faces"]["supply"] == "D"


def test_failed_step_is_never_a_pass():
    g = grade({}, 1000, ["deps"])
    assert g["gate"] == "unknown" and g["faces"]["supply"] is None and g["faces"]["code"] == "A"
    assert grade({("dependency", "critical"): 1}, 1000, ["sast"])["gate"] == "failed"


def test_untrusted_findings_are_bounded():
    bad = [{"category": "x", "severity": "high"}, {**F, "title": "a\x00" * 1000, "line": "7", "meta": {"k": ["z" * 9999]}}]
    [f] = worker.clean_findings(bad)
    assert len(f["title"]) == 300 and "\x00" not in f["title"] and f["line"] is None and len(f["meta"].obj["k"][0]) == 2000


def test_fingerprint_survives_moved_lines():
    a, b = worker.clean_findings([F])[0], worker.clean_findings([{**F, "line": 99}])[0]
    assert a["fingerprint"] == b["fingerprint"]
    assert len({f["fingerprint"] for f in worker.clean_findings([F, F])}) == 2


@pytest.mark.parametrize("name,ok", [("a/b", 1), ("a-b/c.d_e", 1), ("a/..", 0), ("a/b/c", 0), ("--x/b", 0), ("a/b;ls", 0)])
def test_repo_names(name, ok):
    assert bool(github.FULL_NAME.fullmatch(name)) == bool(ok)


@pytest.fixture(scope="module")
def client():
    from fastapi.testclient import TestClient

    from app.api import app
    with TestClient(app, base_url="http://localhost", headers={"x-gatecube": "1"}) as c:
        yield c


def test_api_needs_sign_in(client):
    from app.api import api
    for route in api.routes:
        for method in route.methods:
            path = route.path.replace("{repo_id}", "1").replace("{finding_id}", "1").replace("{kind}", "sbom")
            assert client.request(method, path).status_code == 401, path


def test_lifecycle(client):
    repo = db.one("insert into repos (full_name) values ('a/b') returning id")["id"]

    def scan(findings, step="secrets"):
        sid = db.one("insert into scans (repo_id, reason, status) values (%s,'t','done') returning id", repo)["id"]
        with db.pool.connection() as c:
            worker.store(c, repo, sid, step, worker.clean_findings(findings))
            regrade(c, repo)

    status = lambda: [r["status"] for r in db.rows("select status from findings order by id")]
    scan([F])
    assert status() == ["open"]
    scan([], step="deps")  # another step finding nothing must not close it
    assert status() == ["open"]
    scan([])
    assert status() == ["fixed"]
    scan([F])
    assert status() == ["open"]

    assert client.post("/api/login", json={"password": "wrong"}).status_code == 401
    assert client.post("/api/login", json={"password": os.environ["ADMIN_PASSWORD"]}).status_code == 200
    assert client.get("/api/overview").json()["repos"][0]["grades"]["gate"] == "failed"
    fid = client.get("/api/findings?q=a").json()["items"][0]["id"]
    assert client.patch(f"/api/findings/{fid}", json={"status": "ignored"}).status_code == 422
    assert client.patch(f"/api/findings/{fid}", json={"status": "ignored", "reason": "test key"}).status_code == 200
    assert client.get("/api/overview").json()["repos"][0]["grades"]["gate"] == "passed"
    scan([F])
    assert status() == ["ignored"]  # a rescan keeps the decision
    assert client.post("/api/logout", headers={"x-gatecube": "0"}).status_code == 403
    assert client.get("/api/github/callback?code=abc&state=forged").status_code == 400
    assert worker.queue(repo, "t") == 1 and worker.queue(repo, "t") == 0
