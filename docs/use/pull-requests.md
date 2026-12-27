# Pull requests

Gatecube scans both sides of a pull request and reports the difference. Old problems never block a new change.

With GitHub connected, open pull requests are checked by themselves, drafts excepted. For any other repository, go to
**Pull requests** and choose one.

## The gate for a change

A pull request does not pass when it adds:

- malware, or a critical or high secret
- a critical or high security finding, in code, configuration or packages
- a package that does not exist, is less than 30 days old, or has a name one letter away from a well-known one
- a package with a [licence you do not allow](policy.md#licences)

You can ask for more from [changes written with AI](policy.md#code-written-with-ai).

## What a reviewer should know

These facts help a person decide where to look. They do not affect the gate.

| Fact | Where it comes from |
|---|---|
| Risk | The files touched: access control, cryptography, payments, deployment, database, dependencies |
| Source changed, no test changed | File names |
| API changes that break callers | OpenAPI files on both sides |
| AI helped to write this | Commit trailers and authors only. Code style is never used as a guess |
| Does it do what it says? | AI compares the change with its title and description. Only for repositories with AI scans switched on |

## Block the merge

Gatecube has read access only, so it does not post to GitHub. Your build asks for the result, and you make that build a
required check. See [Coding agents and builds](agents.md#stop-a-merge).
