# AI scans

A rule can see that a query is built from text. It cannot see that `/invoices/42` never checks who owns invoice 42.
An AI scan reads the code like a security reviewer and looks for that second kind.

## Start one

Open a repository, go to its **AI scan** tab and press **Send code and scan**. The tab shows each step while it runs. You
can stop at any time and keep what is finished.

!!! warning "Your code leaves your machine"
    The files the model reads are sent to the AI provider. Known secrets and long random strings are masked first, but
    masking is not perfect. For code that must not leave, point `AI_BASE_URL` at a model you run yourself.

## How it works

1. **Plan.** The model reads the program and writes precise questions, such as "can a user read another user's
   allocations?"
2. **Look for flaws.** Each question is examined on its own. A claim must quote the code. If the quote is not in the
   file, the claim is thrown away.
3. **Try to disprove.** A second, independent pass reads the same path and looks for the check that stops the attack.
4. **Tidy up.** Claims with one cause become one finding.

**Ruled out** lists every claim that did not survive, and why. Read it when you wonder whether something was missed.

This order follows research on AI bug reports: treat each one as a hypothesis to check, not as a result
([ACL 2026 findings](https://aclanthology.org/2026.findings-acl.928.pdf)). The idea of a staged scan comes from
[OpenHack](https://github.com/openhackai/openhack). Gatecube shares no code with it.

## Read a finding

Each report has the weakness, its impact, the quoted code, the path from the attacker's input to the harm, the attack,
the repair, and the reason the second review agreed. **Copy for agent** gives a coding agent the same report, and tells it
to check the claim before it changes anything.

## Repairs

Open findings in code and configuration have a **Write a repair** button, for rules as well as AI. Gatecube then:

1. asks the model for the smallest change,
2. applies it to a copy of the repository, and refuses it unless every edit matches exactly one place,
3. scans the copy again, and shows whether the finding is gone and whether anything new appeared.

You get a patch to apply yourself. Nothing is written to GitHub. Gatecube does not run your build or tests, so do that
before you merge.

## Cost

Every request is logged with its purpose, tokens and cost, but not its content. `AI_MAX_USD` caps one scan. As an example,
one scan of a 4,800-line Node.js app with a small model took 24 steps and cost $0.05. Large repositories cost more, so try
a small one first.

## What it does not prove

A scan without findings does not prove the code is safe. Two scans of the same code can differ. That is why AI findings
never change a rating or the gate.
