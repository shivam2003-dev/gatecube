"""CWE names, the OWASP Top 10:2025 with its official CWE mapping, and the CWE Top 25 of 2025."""
import json
import re
from pathlib import Path

DATA = json.loads((Path(__file__).parent / "standards.json").read_text())
CWE = {int(k): v for k, v in DATA["cwe"].items()}
# The official names are long. These are the ones people use.
CWE |= {20: "Improper Input Validation", 22: "Path Traversal", 77: "Command Injection", 78: "OS Command Injection", 79: "Cross-site Scripting (XSS)", 89: "SQL Injection",
        90: "LDAP Injection", 94: "Code Injection", 95: "Eval Injection", 113: "HTTP Response Splitting", 117: "Log Injection", 120: "Buffer Overflow", 352: "Cross-Site Request Forgery (CSRF)",
        601: "Open Redirect", 611: "XML External Entity (XXE)", 639: "Insecure Direct Object Reference (IDOR)", 643: "XPath Injection", 918: "Server-Side Request Forgery (SSRF)",
        943: "NoSQL Injection", 1321: "Prototype Pollution", 1333: "Slow Regular Expression (ReDoS)"}
OWASP, TOP25 = DATA["owasp"], DATA["top25"]
# When a scanner names no weakness, the kind of finding still says which one it is.
DEFAULT = {"secret": [798], "dependency": [1395], "image": [1395], "malware": [506], "crypto": [327]}
SUPPLY = {"dependency", "image", "malware"}


def classify(category, cwe):
    """Returns (["CWE-89"], ["A05:2025"]) from whatever a scanner wrote."""
    ids = [int(m[1]) for c in cwe or [] if (m := re.search(r"(\d+)", str(c)))] or ([] if category == "quality" else DEFAULT.get(category, []))
    ids = list(dict.fromkeys(ids))
    if category in SUPPLY:
        groups = ["A03:2025"]
    elif category == "quality":
        groups = []
    else:
        groups = [o["id"] for o in OWASP if set(ids) & set(o["cwes"])]
    return [f"CWE-{i}" for i in ids], groups


# Names for rules whose findings each carry their own title, such as "parse() is hard to follow".
NAMES = {
    "complex-function": "Functions that are hard to follow", "duplicated-block": "Code copied in more than one place",
    "test-without-assertion": "Tests that check nothing", "large-file": "Files that are too long", "private-key": "Private keys",
    "import-cycle": "Files that import each other in a circle", "cppcheck.uninitvar": "Variables used before they get a value",
    "cppcheck.nullPointerOutOfMemory": "Null pointer used when memory runs out", "cppcheck.nullPointerRedundantCheck": "Pointer checked for null too late or for nothing",
    "cppcheck.uninitMemberVar": "Class members that never get a first value", "cppcheck.memleak": "Memory that is never freed"}


def rule_name(rule):
    if rule in NAMES:
        return NAMES[rule]
    if rule.startswith("ai.CWE-"):
        return CWE.get(int(rule[7:]))
    if rule.startswith("cppcheck."):
        if rule.startswith("cppcheck.invalidPrintfArgType"):
            return "Format string does not match its argument"
        words = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", rule.split(".")[1].split("_")[0]).lower()
        return words[:1].upper() + words[1:]
    return None
