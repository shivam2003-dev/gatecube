"""Merge the Semgrep rules repository into one file per top-level folder.

The engine validates every rule file separately, so 1800 small files cost minutes per scan.
"""
import collections
import json
import pathlib
import re
import sys

import yaml

src, dst, own = map(pathlib.Path, sys.argv[1:4])
Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
merged = collections.defaultdict(dict)
for path in sorted([*src.rglob("*.yaml"), *src.rglob("*.yml")]):
    rel = path.relative_to(src)
    # Secrets are covered by gitleaks; hidden folders hold CI config; root files are templates.
    if any(p.startswith(".") for p in rel.parts) or "secrets" in rel.parts or ".test." in path.name or len(rel.parts) < 2:
        continue
    try:
        doc = yaml.load(path.read_text(), Loader)
    except Exception:
        continue
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        continue
    folder = ".".join(re.sub(r"[^A-Za-z0-9_-]", "-", p) for p in rel.parts[:-1])
    for rule in doc["rules"]:
        # Flags every version range in package.json. The dependency scan reads real versions from lockfiles.
        if rule["id"] == "package-dependencies-check":
            continue
        if rule.get("mode") == "taint":
            options = rule.setdefault("options", {})
            options.pop("interfile", None)  # older name of the same option; both together are an error
            options["taint_interfile"] = True
        rule["id"] = f"{folder}.{rule['id']}"
        merged[rel.parts[0]][rule["id"]] = rule
for path in sorted(own.glob("*.yaml")):
    for rule in yaml.load(path.read_text(), Loader)["rules"]:
        rule.pop("examples")  # used by the tests
        rule["id"] = f"gatecube.{path.stem}.{rule['id']}"
        merged["gatecube"][rule["id"]] = rule
dst.mkdir(parents=True)
for name, rules in merged.items():
    (dst / f"{name}.yaml").write_text(json.dumps({"rules": list(rules.values())}, default=str))
count = sum(map(len, merged.values()))
print(f"kept {count} rules in {len(merged)} files")
if count < 1000:
    sys.exit("too few rules: the repository layout probably changed")
