# What code quality means

Code has quality when people can **change it safely**: understand it, change it, and notice quickly when a change is
wrong. Style is a small part of that.

## Why it matters

A 2022 study of 39 commercial code bases found that low-quality code had
[15 times more defects, and issues in it took 124% more development time](https://arxiv.org/abs/2203.04374). Read it with care:
the quality score came from CodeScene, a product its authors work on, and a link between two things does not prove
that one causes the other.

## Six questions, and what Gatecube measures

| Question | Measures | Good |
|---|---|---|
| **Can I understand it?** | Cognitive complexity, functions over 15, comments | Average under 5, no function over 15 |
| **Can I change it in one place?** | Copied lines, functions copied between repositories, technical debt | Under 3% copied, debt up to 5% |
| **Do the parts stay apart?** | Import circles, files over 1,000 lines, files that always change together | None |
| **Does it survive bad days?** | Swallowed errors, leaks, races, undefined behaviour | No open finding |
| **Would we notice a mistake?** | Tests without assertions, test code per line, coverage, injected bugs caught | 80% covered, 80% of injected bugs caught |
| **Does more than one person know it?** | Bus factor, files with one author, code removed soon after it was written | Bus factor of three or more |

The **Quality** tab of each repository shows these with the reason and the target. Most targets are common practice, not
laws of nature. If a measure has no agreed limit, the page says so.

## Where to start

Do not repair everything. Complex code that nobody touches costs nothing today. Start with **hotspots**: files that are
both complex and often changed. The Quality tab lists them.

## Measures that mislead

| Measure | Problem |
|---|---|
| Coverage | Shows that a line ran, not that a result was checked. At Meta, [277 of 571 useful generated tests](https://arxiv.org/html/2501.12862v1) would have been thrown away if only line coverage had counted |
| Number of findings | Grows with the number of rules. Compare a repository with its own past |
| Average of anything | Hides the one function nobody dares to touch |
| Any number used as a target | People improve the number. Use several, and talk about them |

## What a company needs on top

- One policy for every repository, with exceptions that have a reason
- A gate on new code, so old debt does not block work
- Ratings by team and product, with a history
- Evidence for customers and regulators: SBOM, licences, known vulnerabilities, time to repair
- Results where people work: the pull request, the build, the coding agent
