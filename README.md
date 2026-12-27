# Gatecube

Self-hosted code security and quality for every repository in your GitHub account. Connect GitHub once. Gatecube
scans each repository in throwaway containers, scans again when commits arrive, and shows each repository as a cube:
the top is code security, the left is supply chain, the right is code quality.

## Start

You need Docker with about 10 GB of free disk and 8 GB of memory.

```sh
./setup.sh
```

Open http://localhost:8090 and sign in with `ADMIN_PASSWORD` from `.env`. The first start downloads the vulnerability and
malware databases, which takes a few minutes. Then go to **Settings** and choose **Connect GitHub**. GitHub asks you to
create a read-only app that belongs to you, and to choose the repositories it can read.

## What it checks

| Check | Tool |
|---|---|
| Code vulnerabilities, infrastructure config, best practices | Semgrep CE with the public Semgrep rules |
| Secrets in the current code and in git history | Gitleaks |
| Vulnerable dependencies, with fixed versions, EPSS and known exploitation | Syft and Grype |
| Known malicious packages | OpenSSF malicious packages, through OSV |
| Malware in files, suspicious install scripts | ClamAV and built-in patterns |
| Complexity, duplication, size, languages, activity | Lizard, cloc and built-in code |
| SBOM (CycloneDX) | Syft |
| CBOM (CycloneDX 1.6): algorithms, protocols, certificates | Built-in patterns |

The quality gate fails on malware, critical or high secrets, and critical code, config or dependency findings. If a
check fails to run, the gate says "not decided" instead of passing.

## How a scan is isolated

- Every step runs in its own container: no network, read-only file system, no Linux capabilities, not root, with
  memory, CPU, process and time limits. Only the clone and database update steps have a network.
- Nothing from a repository is executed or installed, and scanner settings inside a repository are ignored, so a
  repository cannot switch off its own checks.
- The clone step gets a GitHub token that can read one repository and expires within an hour.
- Secret values never leave the scan container. Gatecube stores a mask and a hash.
- Containers share the host kernel. For stronger isolation install gVisor and set `SCAN_RUNTIME=runsc`.

## Know before you deploy

- **The worker holds the Docker socket**, which equals root on the Docker host. Run Gatecube on a host of its own.
- It listens on localhost only and has one shared password. Put a TLS proxy with your own sign-in in front to share it,
  and set `PUBLIC_URL`.
- The GitHub app's private key is encrypted with `SECRET_KEY`. If you lose the key, connect GitHub again.
- Code snippets around findings are stored in Postgres. Protect its volume like source code.

## Limits

- One repository is scanned at a time. New commits are found by checking GitHub every 10 minutes, without webhooks.
- Only the default branch is scanned. Pull requests are not checked yet.
- Folders named `test` or `tests` are left out of the code rules. Secrets and dependencies are still checked there.
- Semgrep CE does not follow data across files, and has no Apex or Elixir support. The CBOM reports algorithms named in code, not proof that they run.
- Test coverage is not measured.

See [ROADMAP.md](ROADMAP.md) for what comes next.

## Development

```sh
docker compose --profile build build && docker compose up -d
cd web && npm install && npm run dev   # http://localhost:8091 with hot reload
./test.sh                              # all checks, in parallel
```

`server/` holds the API and the worker, `scanner/` the image that runs each step, `web/` the interface.

## Licence

Gatecube is licensed under [Apache-2.0](LICENSE). The scanner image downloads third-party tools and rules at build time,
under their own licences. The Semgrep rules use the Semgrep Rules License, which allows internal use but restricts
redistribution and use in competing services, so do not publish the built scanner image without checking it first.
