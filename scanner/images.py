"""Container images a repository runs on, and what is inside them."""
import os
import re

from quality import read, walk

# Only public registries. A repository must not be able to make the scanner call an address inside your network.
REGISTRIES = {"docker.io", "ghcr.io", "quay.io", "mcr.microsoft.com", "gcr.io", "registry.k8s.io", "public.ecr.aws", "registry.gitlab.com",
              "docker.elastic.co", "registry.access.redhat.com", "cgr.dev", "nvcr.io"}
FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.I)
ARG = re.compile(r"^\s*ARG\s+(\w+)=[\"']?([^\"'\s]+)", re.I)
IMAGE = re.compile(r"^\s*(?:-\s*)?image:\s*[\"']?([\w./:@-]+)[\"']?\s*(?:#.*)?$")
REF = re.compile(r"[a-z0-9][a-z0-9._/-]*(:\d+/[a-z0-9._/-]+)?(:[\w][\w.-]{0,127})?(@sha256:[0-9a-f]{64})?")


def normal(ref):
    """Full reference with registry, or None when it is not a plain image name on a public registry."""
    if not REF.fullmatch(ref):
        return None
    first, _, rest = ref.partition("/")
    if not rest or not ("." in first or ":" in first or first == "localhost"):
        first, rest = "docker.io", ref if "/" in ref else f"library/{ref}"
    if "@" not in rest and ":" not in rest.rsplit("/", 1)[-1]:
        rest += ":latest"
    return f"{first}/{rest}" if first in REGISTRIES else None


def dockerfile(text):
    """Yield (reference, line, whether it ends up in the final image)."""
    args, stages, bases, last = {}, {}, [], None
    for n, line in enumerate(text.splitlines(), 1):
        if m := ARG.match(line):
            args.setdefault(m[1], m[2])
        elif m := FROM.match(line):
            ref = re.sub(r"\$\{(\w+)(?::-([^}]*))?\}|\$(\w+)", lambda v: args.get(v[1] or v[3]) or v[2] or "$", m[1])
            last = stages.get(ref.lower())
            if last is None:
                bases.append((ref, n))
                last = len(bases) - 1
            if m[2]:
                stages[m[2].lower()] = last
    for i, (ref, n) in enumerate(bases):
        yield ref, n, i == last


def find(root):
    """{full reference: {file, line, final}} for every image the repository names."""
    out = {}

    def add(ref, file, line, final):
        if ref == "scratch" or "$" in ref:
            return
        full = normal(ref)
        seen = out.get(full or ref)
        if not seen or (final and not seen["final"]):
            out[full or ref] = {"ref": full or ref, "file": file, "line": line, "final": final, "public": bool(full)}

    for path, name in walk(root):
        base = os.path.basename(name).lower()
        if base.startswith("dockerfile") or base.startswith("containerfile") or base.endswith(".dockerfile"):
            for ref, line, final in dockerfile(read(path)):
                add(ref, name, line, final)
        elif base.endswith((".yml", ".yaml")) and not name.startswith(".github/"):
            text = read(path)
            # Build systems also have an "image" key, for example the name of a build machine.
            if not re.search(r"^(services|apiVersion|containers):", text, re.M):
                continue
            for n, line in enumerate(text.splitlines(), 1):
                if m := IMAGE.match(line):
                    add(m[1], name, n, True)
    return list(out.values())[:100]
