"""Dependency tree: what a project asks for itself, what comes in through that, and what cannot be known."""
import base64
import json
import os
import re
import tomllib
import xml.etree.ElementTree as ET
from collections import defaultdict, deque
from urllib.parse import unquote

from quality import read, walk

# Syft package type -> name used by OSV and deps.dev.
ECOSYSTEM = {"npm": "npm", "python": "PyPI", "gem": "RubyGems", "go-module": "Go", "rust-crate": "crates.io", "dotnet": "NuGet",
             "java-archive": "Maven", "php-composer": "Packagist", "dart-pub": "Pub", "conan": "ConanCenter", "swift": "SwiftURL",
             "pod": "CocoaPods", "hex": "Hex", "github-action": "GitHub Actions"}
REQ = re.compile(r"^\s*([A-Za-z0-9][\w.-]*)", re.M)
# manifest -> lockfiles that resolve it, and what to do when none is there
LOCKS = {"npm": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lock"),
         "Cargo.toml": ("Cargo.lock",), "Gemfile": ("Gemfile.lock",), "composer.json": ("composer.lock",), "pubspec.yaml": ("pubspec.lock",),
         "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock", "pylock.toml"), "Pipfile": ("Pipfile.lock",),
         "build.gradle": ("gradle.lockfile",), "build.gradle.kts": ("gradle.lockfile",), "pom.xml": (), "conanfile.txt": ("conan.lock",),
         "csproj": ("packages.lock.json",)}


def norm(eco, name):
    if eco == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if eco in ("NuGet", "Packagist", "npm") else name


def xml(path):
    text = read(path).lstrip("\ufeff")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return None
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    for e in root.iter():
        e.tag = str(e.tag).rpartition("}")[2]
    return root


def manifests(root):
    """Returns ({(ecosystem, name): is development only}, NuGet packages with exact versions, manifests without a lockfile)."""
    direct, nuget, open_ends, central, projects, files = {}, [], [], {}, [], defaultdict(set)

    def add(eco, names, dev=False):
        for n in names:
            key = (eco, norm(eco, str(n)))
            direct[key] = direct.get(key, True) and dev

    found = [(p, r, os.path.basename(r)) for p, r in walk(root)]
    for _, r, base in found:
        files[os.path.dirname(r)].add(base)

    def locked(rel, locks):
        here = os.path.dirname(rel)
        while True:
            if files[here] & set(locks):
                return True
            if not here:
                return False
            here = os.path.dirname(here)

    for path, rel, base in found:
        try:
            kind = base
            if base == "package.json":
                doc, kind = json.loads(read(path)), "npm"
                add("npm", {**(doc.get("dependencies") or {}), **(doc.get("optionalDependencies") or {})})
                add("npm", doc.get("devDependencies") or {}, True)
                if not (doc.get("dependencies") or doc.get("devDependencies")):
                    continue
            elif re.fullmatch(r"requirements[\w.-]*\.txt", base):
                text = read(path)
                add("PyPI", REQ.findall(text), bool(re.search("dev|test", base)))
                open_ends.append(rel)  # pip freeze output and hand-written lists look alike
                continue
            elif base == "pyproject.toml":
                doc = tomllib.loads(read(path))
                project, poetry = doc.get("project") or {}, (doc.get("tool") or {}).get("poetry") or {}
                deps = [m[1] for d in project.get("dependencies") or [] if (m := REQ.match(d))] + list(poetry.get("dependencies") or {})
                add("PyPI", [d for d in deps if d != "python"])
                if not deps:
                    continue
            elif base == "go.mod":
                add("Go", [m[1] for l in read(path).splitlines() if "// indirect" not in l and (m := re.match(r"\s*(?:require\s+)?([\w.-]+\.[\w.-]+/\S+)\s+v", l))])
                continue
            elif base == "Cargo.toml":
                doc = tomllib.loads(read(path))
                add("crates.io", doc.get("dependencies") or {})
                add("crates.io", {**(doc.get("dev-dependencies") or {}), **(doc.get("build-dependencies") or {})}, True)
            elif base == "Gemfile":
                add("RubyGems", re.findall(r"^\s*gem\s+['\"]([^'\"]+)", read(path), re.M))
            elif base == "composer.json":
                doc = json.loads(read(path))
                add("Packagist", [n for n in doc.get("require") or {} if "/" in n])
                add("Packagist", doc.get("require-dev") or {}, True)
            elif base == "pubspec.yaml":
                import yaml
                doc = yaml.safe_load(read(path)) or {}
                add("Pub", doc.get("dependencies") or {})
                add("Pub", doc.get("dev_dependencies") or {}, True)
            elif base == "pom.xml":
                doc = xml(path)
                if doc is None:
                    continue
                for d in doc.findall("dependencies/dependency"):
                    add("Maven", [f"{d.findtext('groupId', '').strip()}:{d.findtext('artifactId', '').strip()}"], d.findtext("scope") == "test")
            elif base in ("build.gradle", "build.gradle.kts"):
                hits = re.findall(r"^\s*(\w+)\s*\(?\s*['\"]([\w.-]+:[\w.-]+)", read(path), re.M)
                for conf, name in hits:
                    add("Maven", [name], conf.lower().startswith("test"))
                if not hits:
                    continue
            elif base == "Directory.Packages.props":
                doc = xml(path)
                for e in doc.iter("PackageVersion") if doc is not None else []:
                    central[(e.get("Include") or "").lower()] = e.get("Version")
                continue
            elif base == "packages.config" or base.endswith((".csproj", ".fsproj", ".vbproj")):
                projects.append((path, rel))
                continue
            elif base not in LOCKS:
                continue
        except Exception:
            open_ends.append(rel)  # an unreadable manifest is an unknown, not an empty one
            continue
        if not locked(rel, LOCKS[kind]):
            open_ends.append(rel)

    for path, rel in projects:
        doc = xml(path)
        if doc is None:
            open_ends.append(rel)
            continue
        refs = [(e.get("id"), e.get("version"), e.get("developmentDependency") == "true") for e in doc.iter("package")]
        refs += [(e.get("Include"), e.get("VersionOverride") or e.get("Version") or e.findtext("Version") or central.get((e.get("Include") or "").lower()),
                  (e.get("PrivateAssets") or e.findtext("PrivateAssets") or "").lower() == "all") for e in doc.iter("PackageReference")]
        for name, version, dev in refs:
            if not name:
                continue
            add("NuGet", [name], dev)
            exact = re.fullmatch(r"\[?(\d[\w.+-]*)\]?", (version or "").strip())
            if exact:
                nuget.append({"name": name, "version": exact[1], "file": rel})
        # packages.config lists everything that was installed. A PackageReference lists only what was asked for.
        if refs and not rel.endswith("packages.config") and not locked(rel, LOCKS["csproj"]):
            open_ends.append(rel)
    return direct, nuget, sorted(set(open_ends))


def add_nuget(doc, nuget):
    """Syft reads built .NET projects and lockfiles. This adds versions written in project files."""
    have = {(a["name"].lower(), a["version"]) for a in doc["artifacts"] if a["type"] == "dotnet"}
    for p in nuget:
        key = (p["name"].lower(), p["version"])
        if key in have:
            continue
        have.add(key)
        doc["artifacts"].append({
            "id": f"nuget{len(have):011x}", "name": p["name"], "version": p["version"], "type": "dotnet", "foundBy": "gatecube-project-file",
            "locations": [{"path": "/" + p["file"], "accessPath": "/" + p["file"], "annotations": {"evidence": "primary"}}],
            "licenses": [], "language": "dotnet", "cpes": [], "purl": f"pkg:nuget/{p['name']}@{p['version']}"})


def full_name(a):
    if a["type"] == "java-archive":
        m = re.match(r"pkg:maven/([^/]+)/([^@?]+)", a.get("purl") or "")
        if m:
            return f"{unquote(m[1])}:{unquote(m[2])}"
    return a["name"]


def tree(doc, direct):
    """{artifact id: {scope, dev, path}}. path is the shortest chain from a package the project asks for."""
    arts = {a["id"]: a for a in doc["artifacts"]}
    needs = defaultdict(list)
    for r in doc.get("artifactRelationships") or []:
        if r["type"] == "dependency-of" and r["parent"] in arts and r["child"] in arts:
            needs[r["child"]].append(r["parent"])
    key = {i: (ECOSYSTEM.get(a["type"]), norm(ECOSYSTEM.get(a["type"]), full_name(a))) for i, a in arts.items()}
    known = {eco for eco, _ in direct}
    out = {}
    # Production roots first, so a package used by both is not called development only.
    for dev in (False, True):
        queue = deque()
        for i in arts:
            if direct.get(key[i]) is dev and i not in out:
                out[i] = {"scope": "direct", "dev": dev, "path": []}
                queue.append(i)
        while queue:
            i = queue.popleft()
            for n in needs[i]:
                if n not in out and key[n] not in direct:
                    out[n] = {"scope": "transitive", "dev": dev, "path": [*out[i]["path"], f"{full_name(arts[i])}@{arts[i]['version']}"]}
                    queue.append(n)
    for i, a in arts.items():
        if i not in out:
            eco = key[i][0]
            scope = "direct" if a["type"] == "github-action" else "transitive" if eco in known else "unknown"
            out[i] = {"scope": scope, "dev": None, "path": []}
    return out, needs


def finish(bom, doc, places, needs, open_ends, project, author):
    """Add to the CycloneDX file what the tools leave out: the project's own edges, scope, hashes and stated gaps."""
    arts = {a["id"]: a for a in doc["artifacts"]}
    ref = {}
    for c in bom.get("components") or []:
        m = re.search(r"package-id=(\w+)", c.get("bom-ref", ""))
        if not m or m[1] not in arts:
            continue
        a, p = arts[m[1]], places[m[1]]
        ref[m[1]] = c["bom-ref"]
        c.setdefault("properties", []).append({"name": "gatecube:relationship", "value": p["scope"]})
        if p["path"]:
            c["properties"].append({"name": "gatecube:path", "value": " > ".join(p["path"])})
        if p["dev"]:
            c["scope"] = "excluded"
        integrity = re.match(r"(sha\d+)-([A-Za-z0-9+/=]+)$", str((a.get("metadata") or {}).get("integrity") or "") if isinstance(a.get("metadata"), dict) else "")
        if integrity and not c.get("hashes"):
            c["hashes"] = [{"alg": integrity[1].replace("sha", "SHA-"), "content": base64.b64decode(integrity[2]).hex()}]
    me = {"bom-ref": "project", "type": "application", "name": project["name"], "version": project["sha"]}
    meta = bom.setdefault("metadata", {})
    meta.update(component=me, authors=[{"name": author}], lifecycles=[{"phase": "pre-build"}])
    edges = {d["ref"]: set(d.get("dependsOn") or []) for d in bom.get("dependencies") or []}
    for i, ns in needs.items():
        if i in ref:
            edges.setdefault(ref[i], set()).update(ref[n] for n in ns if n in ref)
    edges["project"] = {ref[i] for i, p in places.items() if p["scope"] == "direct" and i in ref}
    bom["dependencies"] = [{"ref": r, "dependsOn": sorted(d)} for r, d in edges.items()]
    bom["compositions"] = [{"aggregate": "incomplete" if open_ends else "complete", "assemblies": ["project"], "dependencies": ["project"]}]
    if open_ends:
        meta.setdefault("properties", []).extend({"name": "gatecube:unresolved-manifest", "value": f} for f in open_ends[:200])
    return bom


def quality(bom):
    """Share of packages that carry each component field of the 2026 joint guidance on SBOM minimum elements."""
    parts = [c for c in bom.get("components") or [] if c.get("type") != "file"]
    linked = {r for d in bom["dependencies"] for r in d["dependsOn"]}
    tests = {"name": lambda c: c.get("name"), "version": lambda c: c.get("version"), "identifier": lambda c: c.get("purl") or c.get("cpe"),
             "licence": lambda c: c.get("licenses"), "hash": lambda c: c.get("hashes"),
             "producer": lambda c: c.get("supplier") or c.get("publisher") or c.get("author") or c.get("authors") or c.get("manufacturer"),
             "relationship": lambda c: c.get("bom-ref") in linked}
    return {k: sum(bool(t(c)) for c in parts) for k, t in tests.items()}, len(parts)
