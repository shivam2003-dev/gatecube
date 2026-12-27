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
| Gate on new code | **Built.** Pull requests are judged only by what they add, and the repository gate can look at recent findings only. Your build blocks the merge, because Gatecube has no write access. |
| Checks for typical AI mistakes | **Built:** packages that do not exist, are days old or imitate a name, copied functions, swallowed exceptions, routes without auth, outdated crypto. Missing: calls to functions that do not exist. |
| Feedback inside the coding agent | **Partly:** MCP server and SARIF export are built. Missing: a scan of uncommitted code, IDE plugin. |
| Noise control | Rank by reachability and exploitability, remove duplicates, learn from dismissed findings. **Partly:** duplicates are merged, exploited vulnerabilities are ranked first, findings can be ignored with a reason. |

## Next

| Feature | What it means |
|---|---|
| Test quality, not only coverage | **Partly:** tests that assert nothing are reported, coverage and mutation reports are accepted. Missing: injecting the bugs ourselves, which means running untrusted code. |
| Whole-repository context | **Partly:** data flow across files, breaking OpenAPI changes, functions copied between repositories. Missing: data flow between services. |
| Taint analysis | **Built** for the languages Opengrep can follow. |
| Licence policy | **Built.** |
| Plain-language custom rules | **Built.** AI drafts the rule, it must pass its own examples, a person switches it on, and it then runs without AI. |
| Verified auto-fix | **Partly:** AI writes a patch, it is applied to a copy and scanned again. Missing: running build and tests, opening the pull request. |
| AI vulnerability scan | **Built.** Plans, hunts, checks the quoted code, tries to disprove each finding, and shows what it ruled out. Advice only. |

## Later

| Feature | What it means |
|---|---|
| Intent check | **Partly:** AI compares a pull request with its own title and description. Missing: the ticket. |
| Risk-based review | **Partly:** each pull request gets a risk from the areas it touches. Missing: asking for reviewers. |
| AI provenance | **Partly:** read from commit trailers and authors, with an optional stricter gate. Missing: who approved it. |
| Safety of the tool's own AI | Choice of model, self-hosted or no-retention options, protection against prompt injection from code comments, audit log of every AI change. **Partly:** built for the AI review. |
| Outcome metrics | **Partly:** new and repaired findings each week, repair time, dismissed share, churn. Missing: escaped defects. |
| Notice new problems | Send a message when a new critical finding or an exploited vulnerability appears. |
| Users and roles | Single sign-on, teams, and who may ignore a finding. |

## Evidence

See [Where code quality is going](docs/know/future.md), which marks each figure as checked at the source or only reported.
