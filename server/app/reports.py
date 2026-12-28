"""Formats other tools speak: SARIF out, test coverage in."""
import json
import re
import xml.etree.ElementTree as ET

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}


def sarif(findings, sha):
    rules, results = {}, []
    for f in findings:
        rules.setdefault(f["rule"], {"id": f["rule"], "name": f["rule"], "shortDescription": {"text": f["title"]},
                                     "properties": {"security-severity": SCORE[f["severity"]], "tags": [f["category"], *(f["meta"].get("cwe") or [])]}})
        r = {"ruleId": f["rule"], "level": LEVEL[f["severity"]], "message": {"text": f"{f['title']}\n\n{f['description']}".strip()},
             "partialFingerprints": {"gatecube/v1": f["fingerprint"]}}
        if f["file"]:
            r["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f["file"]}, "region": {"startLine": f["line"] or 1}}}]
        results.append(r)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Gatecube", "informationUri": "https://github.com/shivam2003-dev/gatecube", "rules": list(rules.values())}},
                      "results": results, "properties": {"commit": sha}}]}


def coverage(body):
    """(lines that ran, lines that can run) from an LCOV, Cobertura or JaCoCo report."""
    if body.lstrip().startswith("<"):
        if "<!ENTITY" in body:
            raise ValueError("The report defines XML entities, which are not accepted")
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise ValueError(f"The report is not valid XML: {exc}") from None
        if root.tag == "coverage":
            lines = [int(l.get("hits") or 0) for c in root.iter("class") for l in c.findall("lines/line")]
            return sum(h > 0 for h in lines), len(lines)
        if root.tag == "report":
            for c in root.findall("counter"):
                if c.get("type") == "LINE":
                    hit, missed = int(c.get("covered")), int(c.get("missed"))
                    return hit, hit + missed
        raise ValueError("This XML is not a Cobertura or JaCoCo report")
    hits = {}
    file = ""
    for line in body.splitlines():
        if line.startswith("SF:"):
            file = line[3:]
        elif m := re.match(r"DA:(\d+),(\d+)", line):
            key = (file, m[1])
            hits[key] = max(hits.get(key, 0), int(m[2]))
    return sum(h > 0 for h in hits.values()), len(hits)


def mutation(body):
    """(injected bugs the tests caught, all injected bugs) from a Stryker JSON or PIT XML report."""
    caught = ("KILLED", "TIMEOUT", "TIMED_OUT", "MEMORY_ERROR")
    counted = caught + ("SURVIVED", "NOCOVERAGE", "NO_COVERAGE")
    try:
        if body.lstrip().startswith("<"):
            if "<!ENTITY" in body:
                raise ValueError("The report defines XML entities, which are not accepted")
            states = [m.get("status") or "" for m in ET.fromstring(body).iter("mutation")]
        else:
            states = [m["status"] for f in json.loads(body)["files"].values() for m in f["mutants"]]
    except (ET.ParseError, KeyError, TypeError, AttributeError, json.JSONDecodeError):
        raise ValueError("This is not a Stryker JSON or PIT XML report") from None
    states = [s.upper() for s in states]
    return sum(s in caught for s in states), sum(s in counted for s in states)
