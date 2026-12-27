# Roadmap

Items marked **Built** or **Partly** exist today. Everything else is planned.

## Why

AI made writing code cheap, so review is the bottleneck. A code quality tool now has to check whether a change
can be trusted, including code nobody fully read, as well as whether the code is clean.

## Ground rules

- **Rules block, AI advises.** The gate rests only on deterministic checks, because the same code must always give the
  same result. AI explains, triages and suggests fixes. It never decides the gate.
- **Low noise beats more findings.** Judge the tool by review load removed at a flat incident rate, not by issue count.

## First: start here

| Feature | What it means |
|---|---|
| Gate on new code | Block only on issues a pull request introduces, so old debt does not drown developers. |
| Checks for typical AI mistakes | Packages or APIs that do not exist, brand-new or typo-lookalike packages (slopsquatting), logic rewritten instead of reused, swallowed exceptions, missing auth checks, outdated crypto. **Partly:** swallowed exceptions, routes without auth and outdated crypto are built. |
| Feedback inside the coding agent | MCP server, CLI and hooks, so an agent scans and fixes its own code before a pull request exists. IDE plugin after that. |
| Noise control | Rank by reachability and exploitability, remove duplicates, learn from dismissed findings. **Partly:** duplicates are merged, exploited vulnerabilities are ranked first, findings can be ignored with a reason. |

## Next

| Feature | What it means |
|---|---|
| Test quality, not only coverage | Mutation testing on changed code, and checks for tests that assert nothing. **Partly:** the second is built for 7 languages. |
| Whole-repository context | Cross-file and cross-service data flow, breaking contract changes, duplicated logic across repositories. **Partly:** data flow across files, and an API for functions copied between repositories. |
| Taint analysis | **Built** for the languages Opengrep can follow. |
| Licence policy | Block licences the organization does not allow. **Partly:** licences are listed in the SBOM. |
| Plain-language custom rules | "Controllers never call the database directly", enforced without writing a parser plugin. |
| Verified auto-fix | Offer a fix only after build, tests and a rescan pass. A person approves the merge. |
| AI vulnerability scan | **Built.** Plans, hunts, checks the quoted code and tries to disprove each finding. Advice only. |

## Later

| Feature | What it means |
|---|---|
| Intent check | Does the pull request do what the ticket asked, and nothing extra? |
| Risk-based review | Auth, crypto and payment changes get strict human review. Docs changes pass quickly. |
| AI provenance | Record which code was AI-assisted and who approved it, from commit or agent metadata. Guessing from code style is unreliable. Apply a stricter gate to it. |
| Safety of the tool's own AI | Choice of model, self-hosted or no-retention options, protection against prompt injection from code comments, audit log of every AI change. **Partly:** built for the AI review. |
| Outcome metrics | Escaped defects, code churn, duplication trend, fix time and false-positive rate. |

## Evidence

Most feature claims behind this list come from vendor blogs (Sonar, Qodo, Mend), so treat them as marketing.
The package hallucination figures come from academic research: across 576,000 samples from 16 models, about one in five
suggested dependencies did not exist, and 43% of the invented names came back on repeated prompts. These figures were
supplied with the feature request and have not been checked against the paper.
