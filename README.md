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
| Code vulnerabilities, with data followed across functions and files | Opengrep with the public Semgrep rules, and 57 rules of our own |
| C, C++ and shell defects | Cppcheck and ShellCheck |
| Secrets in the current code and in git history | Gitleaks |
| Vulnerable dependencies, with fixed versions, EPSS and known exploitation | Syft and Grype |
| Container images named in Dockerfiles, compose and Kubernetes files: system packages, language packages, end of support | Syft and Grype |
| Known malicious packages | OpenSSF malicious packages, through OSV |
| Malware in files, suspicious install scripts | ClamAV and built-in patterns |
| Maintainability, reliability, tests, hotspots, files that change together, bus factor | Lizard, cloc and built-in code |
| SBOM (CycloneDX) with direct and transitive packages and the path that brings each one in | Syft and built-in code |
| CBOM (CycloneDX 1.6): algorithms, protocols, certificates | Built-in patterns |
| Flaws that rules cannot describe, such as a missing ownership check (optional) | An AI model you choose |

Findings are grouped by the change that repairs them: every advisory of one package, everything in one image, every hit
of one rule. Each carries its CWE, and security findings carry their OWASP Top 10:2025 category. **Portfolios** group repositories by team or
product and rate each group.

### Languages

| Depth | Languages |
|---|---|
| Security rules, and complexity for each function | C, C++, C#, Dart, Go, Java, JavaScript, Kotlin, PHP, PL/SQL, Python, Ruby, Rust, Scala, Swift, TypeScript |
| Security rules | CSS, Docker, HTML, JSON, PowerShell, Shell, Terraform, XML, YAML |
| Size only | About 300 more, through cloc |

How many rules a language has differs a lot. Python, JavaScript, TypeScript and Java have more than a hundred, Swift, Dart and PL/SQL fewer than ten.

### AI scans

Off until you set `OPENROUTER_KEY` and `AI_MODEL` in `.env`. Start one on the **AI scan** tab of a repository. The model plans the review, looks for
flaws one question at a time, and a second independent pass tries to disprove each one. A finding is kept only if the code it
quotes is really in the file, and the page shows what was ruled out and why. It can also write a repair, which Gatecube applies
to a copy and scans again. AI findings are advice: they never change a rating or the gate.

- It sends source code to the provider, with known secrets masked. Through OpenRouter, Gatecube asks for providers that do not keep the data.
- For a model on your own machine, set `AI_BASE_URL` to any service with the OpenAI chat completions format.
- `AI_MAX_USD` caps one scan. Every request is logged with its purpose, size and cost, without its content.

### Pull requests, policy and agents

- **Pull requests** are judged only by what they add: findings, secrets, packages that do not exist, licences.
- **Policy** sets the gate: all findings or only new ones, coverage, denied licences, and your own rules in plain words.
- **Coding agents** connect over MCP and can check a package before they add it. **Builds** read the gate and send coverage.

The full manual is in [`docs/`](docs/index.md), and the running product serves it at `/docs/`. It includes
[what code quality means](docs/know/code-quality.md) and [where it is going](docs/know/future.md).

The quality gate fails on malware, critical or high secrets, critical code, config or dependency findings, and critical image findings that have a fix. If a
check fails to run, the gate says "not decided" instead of passing.

## How a scan is isolated

- Every step runs in its own container: no network, read-only file system, no Linux capabilities, not root, with
  memory, CPU, process and time limits. Only the clone, image and database update
  steps have a network, and the image step never sees your code.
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
- Minified scripts, and scripts over 200 KB, are left out of the code rules. If following data across files takes more than
  7 minutes, the scan falls back to one file at a time.
- Images are read from public registries only.
- The CBOM reports algorithms named in code, not proof that they run.
- Some Linux system packages are matched by version against general advisories, so an image can show a problem its maker already repaired.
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
Cppcheck, ShellCheck and ClamAV are GPL programs that Gatecube runs as separate programs. CWE names come from MITRE. The OWASP Top 10
mapping comes from OWASP under CC BY-SA 4.0.
