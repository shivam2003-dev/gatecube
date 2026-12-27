"""Needs an empty Postgres database in DATABASE_URL."""
import json
import os
import time

import pytest

from app import ai, db, github, worker
from app.grade import average, grade, regrade, releasability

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


def test_quality_letter_is_the_weaker_half():
    assert grade({}, 1000, reliability=["high"])["faces"]["quality"] == "D"
    g = grade({}, 1000, debt=0.15 * 30 * 1000)
    assert g["parts"] == {"reliability": "A", "maintainability": "C"} and g["faces"]["quality"] == "C"
    assert grade({}, 1000, ["stats"])["faces"]["quality"] is None


def test_portfolio_ratings_follow_published_rules():
    assert average("BC") == "C" and average("AAB") == "A" and average([None]) is None and average("EEEEE") == "E"
    assert releasability(["passed"] * 4 + ["failed"]) == "B" and releasability(["passed", None]) == "C" and releasability(["failed"]) == "E"


def test_api_needs_sign_in(client):
    from app.api import api
    for route in api.routes:
        for method in route.methods:
            path = route.path.replace("{repo_id}", "1").replace("{finding_id}", "1").replace("{kind}", "sbom").replace("{portfolio_id}", "1")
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


def test_portfolios_and_packages(client):
    client.post("/api/login", json={"password": os.environ["ADMIN_PASSWORD"]})
    ids = {}
    for name, gate in (("p/one", "passed"), ("p/two", "failed"), ("q/three", "passed")):
        ids[name] = db.one("insert into repos (full_name) values (%s) returning id", name)["id"]
        db.run("insert into scans (repo_id, reason, status, grades, finished_at) values (%s,'t','done',%s,now())", ids[name],
               db.Jsonb({"gate": gate, "faces": {"code": "E" if gate == "failed" else "A", "supply": "A", "quality": None}}))
    make = lambda **b: client.post("/api/portfolios", json=b)
    top = make(name="All", pattern="").json()["id"]
    low = make(name="P", pattern="P/*", parent_id=top).json()["id"]
    make(name="Q", repos=[ids["q/three"]], parent_id=top)
    assert make(name="All").status_code == 409
    assert client.put(f"/api/portfolios/{top}", json={"name": "All", "parent_id": low}).status_code == 422
    p = client.get(f"/api/portfolios/{top}").json()
    assert len(p["repos"]) == 3 and p["ratings"]["code"] == {"letter": "B", "bad": 1} and p["ratings"]["releasability"]["letter"] == "B"
    assert p["ratings"]["quality"]["letter"] is None and len(p["children"]) == 2 and p["history"][-1]["scanned"] == 3
    assert client.delete(f"/api/portfolios/{low}").status_code == 200 and len(client.get("/api/portfolios").json()) == 2

    pkg = {"ecosystem": "npm", "name": "left", "version": "1", "scope": "transitive", "path": ["a@1"], "licences": ["MIT"]}
    with db.pool.connection() as c:
        worker.store_packages(c, ids["p/one"], [pkg, {**pkg, "name": "right", "scope": "direct"}])
        worker.store_packages(c, ids["p/one"], [{**pkg, "name": "libc6", "image": "docker.io/library/x:1"}], of_images=True)
        worker.store(c, ids["p/one"], 1, "deps", worker.clean_findings([{**F, "category": "dependency", "meta": {"package": "left", "version": "1"}}]))
    get = lambda q: [i["name"] for i in client.get("/api/packages?" + q).json()["items"]]
    assert get("") == ["left", "right", "libc6"] and get("vulnerable=true") == ["left"] and get("scope=image") == ["libc6"]
    assert get("licence=MIT&q=RIGHT") == ["right"] and client.get("/api/packages").json()["items"][0]["worst"] == "critical"
    with db.pool.connection() as c:
        for r in ("p/one", "p/two"):
            worker.store_blocks(c, ids[r], [{"hash": "h", "file": "a.py", "line": 1, "name": "f", "lines": 9}])
    assert client.get("/api/duplicates").json()[0]["repos"] == 2


def test_unfixable_image_problems_do_not_block(client):
    repo = db.one("insert into repos (full_name) values ('i/i') returning id")["id"]
    sid = db.one("insert into scans (repo_id, reason, status) values (%s,'t','done') returning id", repo)["id"]
    def gate(fixed):
        with db.pool.connection() as c:
            worker.store(c, repo, sid, "images", worker.clean_findings([{**F, "category": "image", "meta": {"fixed": fixed}}]))
            regrade(c, repo)
        return db.one("select grades from scans where id=%s", sid)["grades"]["gate"]
    assert gate([]) == "passed" and gate(["2"]) == "failed"


def test_groups_and_standards(client):
    client.post("/api/login", json={"password": os.environ["ADMIN_PASSWORD"]})
    repo = db.one("insert into repos (full_name) values ('g/g') returning id")["id"]
    dep = lambda rule, name, sev: {**F, "category": "dependency", "rule": rule, "severity": sev, "key": rule, "meta": {"package": name, "version": "1", "fixed": ["2"]}}
    sql = lambda file: {**F, "category": "vulnerability", "rule": "sqli", "severity": "high", "file": file, "meta": {"cwe": ["CWE-89: SQL Injection"]}}
    with db.pool.connection() as c:
        worker.store(c, repo, 1, "x", worker.clean_findings([dep("C1", "a", "low"), dep("C2", "a", "critical"), dep("C3", "b", "medium"), sql("1"), sql("2")]))
    got = client.get(f"/api/findings/groups?repo={repo}").json()
    assert got["total"] == 3 and got["findings"] == 5
    assert [(g["key"], g["n"], g["critical"]) for g in got["items"]] == [("dependency:a", 2, 1), ("vulnerability:sqli", 2, 0), ("dependency:b", 1, 0)]
    assert client.get(f"/api/findings?repo={repo}&group=dependency:a").json()["total"] == 2
    s = client.get(f"/api/standards?repo={repo}").json()
    assert {o["id"]: o["counts"] for o in s["owasp"] if o["counts"]} == {"A03:2025": {"critical": 1, "low": 1, "medium": 1}, "A05:2025": {"high": 2}}
    assert next(t for t in s["top25"] if t["id"] == "CWE-89")["counts"] == {"high": 2}
    assert client.get(f"/api/findings?repo={repo}&owasp=A05:2025").json()["total"] == 2 and client.get("/api/findings?cwe=x").status_code == 422


def test_old_findings_are_reclassified():
    repo = db.one("insert into repos (full_name) values ('old/old') returning id")["id"]
    with db.pool.connection() as c:
        worker.store(c, repo, 1, "x", worker.clean_findings([{**F, "category": "vulnerability", "rule": "r"}]))
    db.run("""update findings set meta='{"cwe": ["CWE-95: Eval Injection"], "owasp": ["A03:2021 - Injection"]}' where repo_id=%s""", repo)
    worker.reclassify()
    assert db.one("select meta from findings where repo_id=%s", repo)["meta"] == {"cwe": ["CWE-95"], "owasp": ["A05:2025"]}


CODE = "app.get('/invoice/:id', (req, res) => {\n  const invoice = db.find(req.params.id);\n  res.json(invoice);\n});\n"


def answer(name, args):
    return {"choices": [{"message": {"role": "assistant", "tool_calls": [{"id": "1", "function": {"name": name, "arguments": json.dumps(args)}}]}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15, "cost": 0.001}}


def review(real=True, quote="const invoice = db.find(req.params.id);"):
    def send(body):
        last = body["tools"][-1]["function"]["name"]
        if last == "submit_plan":
            return answer(last, {"summary": "Shop", "tasks": [{"title": "Ownership", "question": "Is the owner checked?", "files": ["a.js"]}]})
        if last == "submit_findings":
            return answer(last, {"findings": [{"title": "Any user can read any invoice", "cwe": "CWE-639", "severity": "high", "file": "a.js", "line": 40, "quote": quote, "attack": "Change the id", "fix": "Check the owner"}]})
        return answer(last, {"real": real, "reason": "No check", "severity": "medium"})
    repo = db.one("insert into repos (full_name) values (%s) returning id", f"ai/{time.time_ns()}")["id"]
    return repo, ai.Review(repo, 1, {"a.js": CODE}, send)


def test_ai_keeps_only_proven_findings():
    repo, r = review()
    kept, numbers, notes = ai.examine(r)
    assert [(f["line"], f["severity"], f["category"]) for f in kept] == [(2, "medium", "ai")] and not notes
    assert numbers["ai_calls"] == 3 and round(numbers["ai_cost"], 3) == 0.003
    assert db.one("select count(*) n from ai_calls where repo_id=%s", repo)["n"] == 3
    assert ai.examine(review(real=False)[1])[0] == []
    assert ai.examine(review(quote="const invoice = db.findAll(req.query);")[1])[0] == []  # the quote is not in the file
    assert ai.examine(review()[1], [("a.js", 3, "CWE-639")])[0] == []  # a rule already reported it
    with db.pool.connection() as c:
        worker.store(c, repo, 1, "ai", worker.clean_findings(kept))
    moved = {"a.js": "// new line\n" + CODE}
    assert [f["line"] for f in ai.carry(repo, moved)] == [3] and ai.carry(repo, {"a.js": "gone"}) == []
    assert len(ai.merge(ai.carry(repo, moved), kept)) == 1
    assert grade({("ai", "critical"): 3}, 100)["gate"] == "passed"


def test_ai_stops_at_the_limit_and_reads_only_the_snapshot(monkeypatch):
    r = review()[1]
    assert "no such file" in r.use("read_file", {"path": "../../etc/passwd"}) and "2: " in r.use("read_file", {"path": "a.js"})
    monkeypatch.setattr(ai, "AI_MAX_USD", 0.001)
    kept, _, notes = ai.examine(r)
    assert kept == [] and "spending limit" in notes[0]
