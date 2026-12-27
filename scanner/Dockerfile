FROM python:3.13-slim-trixie

ARG TARGETARCH
ARG SYFT_VERSION=1.58.0
ARG GRYPE_VERSION=0.124.0
ARG GITLEAKS_VERSION=8.30.1
ARG RULES_COMMIT=bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl cloc clamav clamav-freshclam \
 && rm -rf /var/lib/apt/lists/*

# Every binary is pinned to a version and checked against its published SHA-256.
RUN set -eu; \
  case "$TARGETARCH" in \
    arm64) gl=arm64; \
      syft_sha=3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2; \
      grype_sha=aa47fcf12b17facbb55c7d620ce2eb819e2bc4a2fd3f1b5a67c416532cb5f145; \
      gl_sha=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 ;; \
    amd64) gl=x64; \
      syft_sha=8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8; \
      grype_sha=eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe; \
      gl_sha=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;; \
    *) echo "unsupported architecture $TARGETARCH"; exit 1 ;; \
  esac; \
  get() { curl -fsSL --retry 3 -o /tmp/t.tgz "$1"; echo "$2  /tmp/t.tgz" | sha256sum -c -; tar -xzf /tmp/t.tgz -C /usr/local/bin "$3"; rm /tmp/t.tgz; }; \
  get "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_${TARGETARCH}.tar.gz" "$syft_sha" syft; \
  get "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_${TARGETARCH}.tar.gz" "$grype_sha" grype; \
  get "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gl}.tar.gz" "$gl_sha" gitleaks

RUN pip install --no-cache-dir semgrep==1.190.0 lizard==1.26.2 cryptography==51.0.1 pyyaml

COPY prune_rules.py /opt/prune_rules.py
RUN git init -q /tmp/rules && cd /tmp/rules \
 && git fetch -q --depth 1 https://github.com/semgrep/semgrep-rules "$RULES_COMMIT" && git checkout -q FETCH_HEAD \
 && python /opt/prune_rules.py /tmp/rules /opt/rules && rm -rf /tmp/rules

COPY gitleaks.toml run.py crypto.py quality.py /opt/gatecube/

# /src and /out are owned by the scan user so fresh volumes inherit that ownership.
RUN useradd -u 10001 -m scan && mkdir -p /src /out /db && chown 10001:10001 /src /out /db
USER 10001
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONSAFEPATH=1 PYTHONPATH=/opt/gatecube
WORKDIR /tmp
ENTRYPOINT ["python", "/opt/gatecube/run.py"]
