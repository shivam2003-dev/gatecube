"""Checks that need a tool made for one language: C and C++ (Cppcheck), shell (ShellCheck)."""
import json
import os
import re
import subprocess
import xml.etree.ElementTree as ET

from quality import generated, read, walk

C_EXT = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".ino"}
# Weaknesses that let an attacker corrupt or read memory, or run something. Others are reliability problems.
MEMORY = {"119", "120", "121", "122", "123", "124", "125", "126", "127", "131", "134", "190", "415", "416", "457", "476", "562", "590", "787", "788", "825", "908"}
QUIET = {"checkersReport", "missingInclude", "missingIncludeSystem", "unusedFunction", "unmatchedSuppression", "toomanyconfigs",
         "normalCheckLevelMaxBranches", "noValidConfiguration", "unknownMacro", "syntaxError", "preprocessorErrorDirective", "internalAstError", "cppcheckError"}


def rel(path, root):
    return os.path.relpath(path, root) if path else ""


LOOP = re.compile(r"\b(?:[A-Z][A-Z0-9_]{3,}|\w*(?:[Ff]or_?[Ee]ach|FOREACH)\w*)\s*\(([^;{]*)")


def set_by_macro(path, line, message):
    """True when a macro whose header is not here is given the variable, as in HASH_ITER(hh, list, item, next)."""
    names = {re.split(r"\W", v.strip())[0] for v in message.partition(":")[2].split(",")} - {""}
    before = "\n".join(read(path).splitlines()[max(0, line - 80):line])
    return any(names & set(re.findall(r"\w+", m[1])) for m in LOOP.finditer(before))


def cppcheck(root, files):
    with open("/tmp/c-files", "w") as fh:
        fh.write("\n".join(f for f in files if "\n" not in f))
    p = subprocess.run(["cppcheck", "--xml", "--quiet", "--enable=warning,performance,portability", "--max-configs=3", "-j", "3",
                        "--template=gcc", "--file-list=/tmp/c-files"], capture_output=True, text=True, errors="replace", timeout=1500)
    if p.returncode:
        raise RuntimeError(f"cppcheck exited with {p.returncode}: {(p.stdout or p.stderr)[-500:]}")
    out, unread = [], 0
    for e in ET.fromstring(p.stderr).iter("error"):
        where = e.find("location")
        if e.get("id") in QUIET or where is None:
            unread += e.get("id") in ("syntaxError", "unknownMacro")
            continue
        if e.get("id") in ("uninitvar", "legacyUninitvar", "uninitStructMember") and where.get("file") and \
                set_by_macro(where.get("file"), int(where.get("line") or 1), e.get("msg") or ""):
            continue
        cwe, level = e.get("cwe"), e.get("severity")
        security = level in ("error", "warning") and cwe in MEMORY
        unsure = e.get("inconclusive") == "true"
        out.append({"category": "vulnerability" if security else "quality", "rule": f"cppcheck.{e.get('id')}",
                    "severity": "low" if unsure or level in ("performance", "portability") else "high" if level == "error" else "medium",
                    "file": rel(where.get("file"), root), "line": int(where.get("line") or 1) or 1,
                    "title": e.get("msg")[:200], "description": e.get("verbose") or "", "key": e.get("msg")[:200],
                    "meta": {"cwe": [f"CWE-{cwe}"] if cwe else [], "confidence": "low" if unsure else "medium",
                             "aspect": "reliability" if level in ("error", "warning") else "efficiency", "effort": 20}})
    # Two other checks repeat what this one already said about the same line.
    newer = {(f["file"], f["line"]) for f in out if f["rule"] == "cppcheck.uninitvar"}
    return [f for f in out if f["rule"] not in ("cppcheck.legacyUninitvar", "cppcheck.uninitStructMember") or (f["file"], f["line"]) not in newer], unread


def shellcheck(root, files):
    out = []
    for i in range(0, len(files), 100):
        p = subprocess.run(["shellcheck", "--norc", "--format=json", "--severity=warning", "--", *files[i:i + 100]],
                           capture_output=True, text=True, errors="replace", timeout=300)
        if p.returncode not in (0, 1, 2):
            raise RuntimeError(f"shellcheck exited with {p.returncode}: {p.stderr[-500:]}")
        for r in json.loads(p.stdout or "[]"):
            if r["code"] in (1071, 2148, 2034, 2154):  # not a shell script, no first line, variables used by other scripts
                continue
            out.append({"category": "quality", "rule": f"shellcheck.SC{r['code']}", "severity": "medium" if r["level"] == "error" else "low",
                        "file": rel(r["file"], root), "line": r["line"], "title": r["message"][:200], "description": r["message"],
                        "key": r["message"][:200], "meta": {"aspect": "reliability", "effort": 5, "references": [f"https://www.shellcheck.net/wiki/SC{r['code']}"]}})
    return out


def run(root):
    c, shell, skipped = [], [], 0
    for path, name in walk(root):
        ext = os.path.splitext(name)[1].lower()
        if ext in C_EXT:
            if generated(name, read(path)[:600]):
                skipped += 1
            else:
                c.append(path)
        elif ext in (".sh", ".bash", ".ksh") or not ext and read(path)[:40].startswith(("#!/bin/sh", "#!/bin/bash", "#!/usr/bin/env bash", "#!/usr/bin/env sh")):
            shell.append(path)
    findings, unread = cppcheck(root, c) if c else ([], 0)
    return {"findings": findings + (shellcheck(root, shell) if shell else []),
            "stats": {"c_files": len(c), "c_files_unread": unread, "shell_files": len(shell)}}
