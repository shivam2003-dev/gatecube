# Gate, licences and your own rules

Everything on the **Policy** page is deterministic.

## Quality gate

Malware and secrets always block. For the rest you choose:

- **Every critical finding, old or new.** The default. Right for a small or healthy code base.
- **Only critical and high findings from the last N days.** Right when you start with a lot of old debt. Findings from
  the very first scan count as old.

You can also require test coverage. Gatecube never runs your code, so your build
[sends the report](agents.md#send-test-results). A repository without a report then fails, because an unknown is not a pass.

## Licences

List what you do not allow, for example `GPL-*, AGPL-*`. A package offered as `MIT OR GPL-3.0-only` is fine, because you
may choose MIT. `MIT AND GPL-2.0-only` is not. Development packages do not count.

The page lists every licence in use. Packages that state no licence are counted, not blocked. This helps you find
questions for a lawyer. It is not legal advice.

## Code written with AI

When commits name an AI tool, a pull request may be asked to add no medium findings either. This relies on people and
tools being honest in commit messages.

## Your own rules

Write down what your team agreed on, for example "Express routes must not build SQL with template strings".

1. AI drafts a rule and three examples of each kind: code it must report and code it must not.
2. The rule runs on its examples in a sandbox. If one is wrong, the draft goes back, at most three times.
3. You read it and switch it on. From then on it runs in every scan without AI.

You can also write the rule yourself in [Semgrep format](https://semgrep.dev/docs/writing-rules/rule-syntax). It has to
pass its own examples before you can switch it on.
