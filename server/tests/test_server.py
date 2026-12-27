"""Needs an empty Postgres database in DATABASE_URL."""
import json
import os
import time

import pytest

from app import ai, db, github, policy, registry, reports, worker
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
            return answer(last, {"findings": [{"title": "Any user can read any invoice", "cwe": "CWE-639", "severity": "high", "file": "a.js", "line": 40, "quote": quote, "description": "d", "impact": "i", "fixed_code": "",
                "path": [{"file": "a.js", "line": 1, "what": "id enters"}, {"file": "nope.js", "line": 1, "what": "x"}], "attack": "Change the id", "fix": "Check the owner"}]})
        return answer(last, {"real": real, "reason": "No check", "severity": "medium"})
    repo = db.one("insert into repos (full_name) values (%s) returning id", f"ai/{time.time_ns()}")["id"]
    return repo, ai.Review(repo, 1, {"a.js": CODE}, send)


def test_ai_keeps_only_proven_findings():
    repo, r = review()
    kept, numbers, notes = ai.examine(r)
    assert [(f["line"], f["severity"], f["category"]) for f in kept] == [(2, "medium", "ai")] and not notes
    assert numbers == {"tasks": 1, "claims": 1, "checked": 1, "kept": 1} and r.calls == 3 and round(r.cost, 3) == 0.003
    assert [p["file"] for p in kept[0]["meta"]["path"]] == ["a.js"] and [t["status"] for t in r.tasks] == ["done"] * 3
    assert db.one("select count(*) n from ai_calls where repo_id=%s", repo)["n"] == 3
    no = review(real=False)[1]
    assert ai.examine(no)[0] == [] and no.rejected[0]["reason"] == "No check"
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


def test_ai_scans_through_the_api(client, monkeypatch):
    client.post("/api/login", json={"password": os.environ["ADMIN_PASSWORD"]})
    h = {"x-gatecube": "1"}
    repo = db.one("insert into repos (full_name) values ('scan/ai') returning id")["id"]
    db.set_setting("ai", {"ready": True, "model": "m"})
    first = client.post("/api/ai/reviews", json={"repo_id": repo}, headers=h).json()["id"]
    assert client.post("/api/ai/reviews", json={"repo_id": repo}, headers=h).status_code == 409
    monkeypatch.setattr(worker.sandbox, "volume", lambda n: n), monkeypatch.setattr(worker.sandbox, "remove_volume", lambda n: None)
    monkeypatch.setattr(worker.sandbox, "run_step", lambda step, *a, **k: {"sha": "abc", "branch": "main"} if step == "clone" else {"files": {"a.js": CODE}})
    real = ai.Review
    send = review()[1].send
    monkeypatch.setattr(ai, "Review", lambda *a, **k: real(*a, send=send, **k))
    worker.ai_review(db.one("select * from ai_reviews where id=%s", first))
    got = client.get(f"/api/ai/reviews/{first}").json()
    assert got["status"] == "done" and got["counts"] == {"medium": 1} and got["finished"] == got["total"] == 3
    assert got["findings"][0]["weaknesses"][0]["id"] == "CWE-639" and got["findings"][0]["sha"] == "abc"


def test_same_cause_is_joined():
    r = review()[1]
    r.send = lambda body: answer("submit_groups", {"groups": [[1, 0], [7, 2], [2]]})
    found = [{"title": t, "cwe": "CWE-352", "file": "a", "line": 1, "fix": "", "severity": s} for t, s in (("a", "high"), ("b", "low"), ("c", "low"))]
    got = ai.together(r, found)
    assert [f["title"] for f in got] == ["b", "c"] and got[0]["severity"] == "high" and got[0]["also"][0]["title"] == "a"


def test_tokens_mcp_coverage_and_policy(client):
    client.post("/api/login", json={"password": os.environ["ADMIN_PASSWORD"]})
    repo = db.one("insert into repos (full_name) values ('mcp/one') returning id")["id"]
    db.run("insert into scans (repo_id, reason, status, stats, finished_at) values (%s,'t','done','{\"code\": 100}',now())", repo)
    with db.pool.connection() as c:
        regrade(c, repo)
    read = client.post("/api/tokens", json={"name": "agent"}).json()["token"]
    write = client.post("/api/tokens", json={"name": "build", "write": True}).json()["token"]
    assert read not in str(client.get("/api/tokens").json())
    client.post("/api/logout")
    auth = lambda t: {"Authorization": f"Bearer {t}"}
    assert client.get("/api/gate?repo=mcp/one").status_code == 401 and client.get("/api/gate?repo=mcp/one", headers=auth("gc_x")).status_code == 401
    assert client.get("/api/gate?repo=MCP/one", headers=auth(read)).json()["gate"] == "passed"
    for path in ("/api/tokens", "/api/system", "/api/policy"):
        assert client.get(path, headers=auth(write)).status_code == 403
    assert client.patch(f"/api/repos/{repo}", json={"enabled": False}, headers=auth(write)).status_code == 403
    lcov = "SF:a.py\nDA:1,1\nDA:2,0\nDA:3,4\nDA:4,1\nend_of_record\n"
    assert client.post("/api/coverage?repo=mcp/one", content=lcov, headers=auth(read)).status_code == 403
    assert client.post("/api/coverage?repo=mcp/one", content=lcov, headers=auth(write)).json()["pct"] == 75
    ask = lambda method, params=None: client.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}, headers=auth(read)).json()
    assert ask("initialize", {"protocolVersion": "2025-06-18"})["result"]["protocolVersion"] == "2025-06-18"
    assert len(ask("tools/list")["result"]["tools"]) == 6
    assert json.loads(ask("tools/call", {"name": "quality_gate", "arguments": {"repository": "mcp/one"}})["result"]["content"][0]["text"])["gate"] == "passed"
    assert ask("tools/call", {"name": "start_scan", "arguments": {"repository": "mcp/one"}})["result"]["isError"]
    assert ask("nope")["error"]["code"] == -32601
    assert client.post("/api/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=auth(read)).status_code == 202
    client.post("/api/login", json={"password": os.environ["ADMIN_PASSWORD"]})
    db.run("insert into packages (repo_id, ecosystem, name, version, scope, licences) values (%s,'npm','x','1','direct','[\"GPL-3.0-only\"]')", repo)
    client.put("/api/policy", json={"scope": "new", "coverage": 80, "deny": ["GPL-*"]})
    failing = [c["name"] for c in client.get("/api/gate?repo=mcp/one").json()["failing"]]
    assert len(failing) == 2 and "licence" in failing[0] and "80%" in failing[1]
    client.put("/api/policy", json={})
    assert client.get("/api/gate?repo=mcp/one").json()["gate"] == "passed"
    assert client.get(f"/api/repos/{repo}/sarif").json()["version"] == "2.1.0" and len(client.get("/api/trend").json()["weeks"]) == 12


def test_gate_on_new_findings():
    old = {("vulnerability", "critical"): 2}
    assert grade(old, 100)["gate"] == "failed"
    assert grade(old, 100, gated={})["gate"] == "passed" and grade(old, 100, gated={})["faces"]["code"] == "E"
    assert grade(old, 100, gated={("vulnerability", "high"): 1})["gate"] == "failed"
    assert grade({("secret", "high"): 1}, 100, gated={})["gate"] == "failed"


def test_licences_reports_and_names():
    assert policy.denied(["MIT OR GPL-3.0-only", "GPL-2.0-only AND MIT", "MIT"], ["gpl-*"]) == ["GPL-2.0-only AND MIT"]
    assert reports.coverage('<coverage><packages><package><classes><class><lines><line number="1" hits="2"/><line number="2" hits="0"/></lines></class></classes></package></packages></coverage>') == (1, 2)
    assert reports.coverage('<report name="x"><counter type="LINE" missed="1" covered="3"/></report>') == (3, 4)
    with pytest.raises(ValueError):
        reports.coverage('<!DOCTYPE a [<!ENTITY x "y">]><coverage/>')
    assert registry.near("reqeusts", "requests") and registry.near("lodas", "lodash") and not registry.near("react", "react") and not registry.near("express", "next")
    assert registry.problems("npm", "zz", {"exists": False})[0][0] == "package-not-found"
    young = {"exists": True, "first": time.strftime("%Y-%m-%dT00:00:00Z"), "deprecated": False}
    assert [registry.problems("npm", n, young)[0][0] for n in ("expresss", "zz")] == ["package-lookalike", "package-new"]


def test_custom_rules(client, monkeypatch):
    client.post("/api/login", json={"password": os.environ["ADMIN_PASSWORD"]})
    rule = {"name": "No print", "body": "languages: [python]\nmessage: Use the logger\npattern: print(...)", "extension": "py", "bad": ["print(1)"], "good": ["log(1)"]}
    assert client.post("/api/rules", json={**rule, "body": "just text"}).status_code == 422
    assert policy.read_rule("rules:\n  - languages: [python]\n    message: x\n    pattern: y")["pattern"] == "y"
    n = client.post("/api/rules", json=rule).json()["id"]
    assert client.post(f"/api/rules/{n}/switch", json={"on": True}).status_code == 409
    monkeypatch.setattr(worker.sandbox, "volume", lambda n: n), monkeypatch.setattr(worker.sandbox, "remove_volume", lambda n: None)
    monkeypatch.setattr(worker.sandbox, "run_step", lambda *a, **k: {"errors": [], "missed": [], "wrong": []})
    worker.rule_job()
    assert client.post(f"/api/rules/{n}/switch", json={"on": True}).json()["ok"] and worker.custom_rules()[0]["metadata"]["title"] == "No print"


def test_pull_request_gate():
    f = lambda c, s, rule="x": {"category": c, "severity": s, "rule": rule}
    base = policy.DEFAULT
    assert policy.judge_pull([f("quality", "high"), f("vulnerability", "medium")], 0, False, base, [])["gate"] == "passed"
    assert policy.judge_pull([f("vulnerability", "high")], 0, False, base, [])["gate"] == "failed"
    assert policy.judge_pull([f("dependency", "medium", "package-not-found")], 0, False, base, [])["gate"] == "failed"
    assert policy.judge_pull([f("vulnerability", "medium")], 0, True, base | {"strict_ai": True}, [])["gate"] == "failed"
    assert policy.judge_pull([], 0, False, base, ["sast"])["gate"] == "unknown"


def test_pull_request_keeps_the_difference(client, monkeypatch):
    client.post("/api/login", json={"password": os.environ["ADMIN_PASSWORD"]})
    repo = db.one("insert into repos (full_name) values ('pull/one') returning id")["id"]
    found = {"number": 7, "title": "Add x", "body": "", "author": "a", "draft": False, "base_ref": "main", "head_sha": "h", "updated_at": ""}
    monkeypatch.setattr(github, "open_pulls", lambda r: [found])
    n = client.post("/api/pulls", json={"repo": "pull/one", "number": 7}).json()["id"]
    assert client.get("/api/gate?repo=pull/one&pull=7").json()["gate"] == "pending"
    one = lambda rule: {"category": "vulnerability", "rule": rule, "severity": "high", "file": "a.py", "line": 3, "title": rule, "description": "", "key": rule, "meta": {}}
    where = {}
    def step(name, out, source=None, data=None, **k):
        if name == "clone":
            where[source] = data["side"]
            return {"sha": "h", "base": "b"}
        if name == "pull":
            return {"risk": {"level": "low", "reasons": []}, "ai_evidence": [], "contract_breaks": [], "source_files": 1, "test_files": 0, "commits": 1, "files": ["a.py"], "patch": ""}
        return {"findings": [one("old"), one("gone")] if where[source] == "base" else [one("old"), one("new")]} if name == "sast" else {}
    monkeypatch.setattr(worker.sandbox, "volume", lambda n: n), monkeypatch.setattr(worker.sandbox, "remove_volume", lambda n: None), monkeypatch.setattr(worker.sandbox, "run_step", step)
    worker.one_job("pulls", worker.check_pull)
    got = client.get(f"/api/pulls/{n}").json()
    assert got["status"] == "done" and [f["title"] for f in got["result"]["findings"]] == ["new"] and got["result"]["fixed"] == 1
    assert client.get("/api/gate?repo=pull/one&pull=7").json()["gate"] == "failed"
    assert not db.queue_pull(repo, found) and db.queue_pull(repo, found | {"head_sha": "i"})
    db.run("delete from pulls")


def test_verified_fix(client, monkeypatch):
    repo = db.one("insert into repos (full_name) values ('fix/one') returning id")["id"]
    raw = {"category": "vulnerability", "rule": "r1", "severity": "high", "file": "a.py", "line": 1, "title": "t", "description": "", "key": "k", "meta": {}}
    with db.pool.connection() as c:
        worker.store(c, repo, 0, "sast", worker.clean_findings([raw]))
    n = db.one("select id from findings where repo_id=%s", repo)["id"]
    state = {"fixed": False}
    def step(name, *a, **k):
        if name == "apply":
            state["fixed"] = True
            return {"diff": "- a", "syntax_errors": []}
        return {"clone": {"sha": "s"}, "snapshot": {"files": {"a.py": "a"}}, "sast": {"findings": [] if state["fixed"] else [raw]}}[name]
    monkeypatch.setattr(worker.sandbox, "volume", lambda n: n), monkeypatch.setattr(worker.sandbox, "remove_volume", lambda n: None), monkeypatch.setattr(worker.sandbox, "run_step", step)
    monkeypatch.setattr(ai, "write_fix", lambda *a: {"explanation": "e", "edits": [{"path": "a.py", "old": "a", "new": "b"}]})
    db.run("insert into fixes (finding_id) values (%s)", n)
    worker.one_job("fixes", worker.write_fix)
    fix = db.one("select * from fixes where finding_id=%s", n)
    assert fix["status"] == "ready" and [c["ok"] for c in fix["checks"]] == [True, True, True, True, None]


def test_mutation_reports():
    assert reports.mutation('{"files": {"a.js": {"mutants": [{"status": "Killed"}, {"status": "Survived"}, {"status": "Ignored"}]}}}') == (1, 2)
    assert reports.mutation('<mutations><mutation status="KILLED"/><mutation status="NO_COVERAGE"/></mutations>') == (1, 2)
    with pytest.raises(ValueError):
        reports.mutation("[]")


def test_ai_calls_without_a_scan(client):
    r = ai.Review(None, None, {}, send=lambda body: {"choices": [{"message": {"tool_calls": [{"id": "1", "function": {"name": "submit_intent", "arguments": json.dumps(
        {"summary": "s", "verdict": "matches", "missing": [], "extra": [], "look_at": []})}}]}}], "usage": {"cost": 0.1}})
    assert r.talk("x", "y", ai.INTENT, turns=2)["verdict"] == "matches" and r.cost == 0.1
