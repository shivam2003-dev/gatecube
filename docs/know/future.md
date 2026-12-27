# Where code quality is going

Researched in December 2026. **Checked** means we read the source. **Reported** means the figure comes from a summary or a
vendor and was not confirmed at the source.

## Writing got cheap, trusting did not

| What is seen | Status |
|---|---|
| Between 2023 and 2026, copied code rose by 81%, hidden errors by 47%, and links to existing methods fell by 35%, across 623 million changes | Reported, [GitClear](https://www.gitclear.com/the_ai_code_quality_maintainability_gap), which sells code analysis |
| Pull requests written with AI had about 1.7 times more issues, in 470 pull requests | Reported, CodeRabbit, which sells reviews, [through a paper](https://arxiv.org/pdf/2608.20446) |
| 19.6% of the packages suggested by 16 coding models did not exist | Checked, [USENIX ;login:](https://www.usenix.org/publications/loginonline/we-have-package-you-comprehensive-analysis-package-hallucinations-code) |

The pattern is the same in all three: AI writes something new where a person would have reused something. So the question
moves from "is this line correct?" to "should this code exist, and who understands it?"

## Seven shifts, and what we built

**1. From the whole repository to the change.** Nobody repairs ten years of debt to merge one line.
*Built:* [pull requests](../use/pull-requests.md) are judged only by what they add.

**2. From a report to the coding agent.** The cheapest moment to repair code is while it is being written.
*Built:* an [MCP server](../use/agents.md) that agents ask before they add a package or finish.

**3. From "AI found a bug" to "here is why it holds".** Models report flaws that do not exist, so the proof matters
more than the claim. *Built:* [AI scans](../use/ai-scans.md) check each quote and try to disprove each finding.

**4. From coverage to tests that notice.** AI writes many tests that raise coverage and check little. Injecting bugs shows
the difference. At Meta, [engineers accepted 73% of the tests](https://arxiv.org/abs/2501.12862) that AI wrote to catch injected
bugs (checked). *Built:* tests without assertions are reported, and mutation reports are shown.
*Not built:* Gatecube does not inject bugs itself.

**5. From known vulnerabilities to the whole supply chain.** Is the package real, who brought it in, is it used, may we use
it? *Built:* [packages](../use/packages.md) answers all four.

**6. From one gate to one that fits the risk.** A change to payments needs a person. A typo in the manual does not.
*Built:* risk by area, and a stricter gate for changes that name an AI tool.

**7. From good practice to law.** Since 11 September 2026, makers of products with digital elements in the EU must
[warn within 24 hours](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting) of learning that a vulnerability is being
exploited, report in full within 72 hours, and send a final report within 14 days of a repair being available (checked).
You cannot do that without knowing what is in your products. *Built:* search every repository for a package, SBOM, and
marks for exploited vulnerabilities. *Not built:* filing the report.

## Our position

- **The gate stays deterministic.** A gate that changes its mind on the same code cannot be trusted or appealed.
- **AI writes, a person merges.** A repair comes with a second scan, never with a push.
- **Say what is not known.** A failed check, an unpinned version or an unread file is shown, not hidden.
- **Fewer findings, better ones.** Watch how many findings people dismiss, and repair the rule.

## Still open

- Proof by running: showing that a flaw is real by attacking a running copy. Hard to do safely with unknown code.
- Following data between services, not only between files.
- Knowing whether a team still understands its own code. The bus factor counts authors, and an author who accepted AI code
  may not know it.
