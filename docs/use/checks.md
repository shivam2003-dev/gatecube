# What it checks

| Check | How | Page |
|---|---|---|
| Code vulnerabilities, followed across functions and files | Opengrep with the public Semgrep rules and 57 rules of our own | Findings |
| Flaws no rule describes | An AI model you choose, optional | [AI scans](ai-scans.md) |
| C, C++ and shell defects | Cppcheck, ShellCheck | Findings |
| Secrets in the code and its whole history | Gitleaks | Findings |
| Known vulnerabilities in packages | Syft, Grype | [Packages](packages.md) |
| Packages that do not exist, are days old, or imitate another name | deps.dev | [Packages](packages.md#is-this-package-real) |
| Container images: system packages, language packages, end of support | Syft, Grype | Packages |
| Known malicious packages | OpenSSF malicious packages, through OSV | Findings |
| Malware and suspicious install scripts | ClamAV, built-in patterns | Findings |
| Infrastructure files | Terraform, Docker, Kubernetes and workflow rules | Findings |
| Cryptography in use | Built-in patterns, exported as CBOM | Packages |
| Maintainability, reliability, tests, architecture, people | Lizard, cloc, built-in code | [Quality](../know/code-quality.md) |

## How findings are organised

One group is one repair: every advisory of one package, everything in one image, every hit of one rule. Each finding
has its CWE. Security findings also have their OWASP Top 10:2025 category, listed on the **Standards** page.

A finding keeps its identity when lines move, so an ignored finding stays ignored. Ignoring needs a reason. A finding
that a later scan no longer reports becomes fixed by itself.

## Languages

| Depth | Languages |
|---|---|
| Security rules, and complexity for each function | C, C++, C#, Dart, Go, Java, JavaScript, Kotlin, PHP, PL/SQL, Python, Ruby, Rust, Scala, Swift, TypeScript |
| Security rules | CSS, Docker, HTML, JSON, PowerShell, Shell, Terraform, XML, YAML |
| Size only | About 300 more |

The number of rules differs a lot. Python, JavaScript, TypeScript and Java have more than a hundred. Swift, Dart and
PL/SQL have fewer than ten, so few findings there say little.

## Ratings

| Letter | Security and supply chain | Maintainability |
|---|---|---|
| A | No open finding | Technical debt up to 5% |
| B to E | Set by the worst open finding | Up to 10%, 20%, 50%, and above |

Technical debt compares the time needed to repair maintainability findings with the time it took to write the code,
at 30 minutes a line. SonarQube uses the same default and the same steps
([metric definitions](https://docs.sonarsource.com/sonarqube-server/user-guide/code-metrics/metrics-definition/)).
