# Security model

Repositories are treated as hostile. Gatecube never installs dependencies, builds, or runs repository code.

## Scans

Each step runs in its own container that is deleted afterwards: no root, no capabilities, a read-only system, limited
memory and processes. Only cloning and downloads have a network. The GitHub token is short-lived, can read one
repository, and is never stored in the clone.

!!! warning "The worker controls Docker"
    It uses the Docker socket to create these containers, which amounts to root on the host. Run Gatecube on a machine you
    trust. For stronger isolation set `SCAN_RUNTIME` to a runtime such as gVisor.

## GitHub

The app you create can read code, metadata and pull requests. It cannot write. That is why Gatecube gives you patches instead
of opening pull requests, and why your build has to ask for the gate.

## AI

- Text in a repository can try to give the model orders. The model can only read files of that one snapshot, search them, and
  hand in a form. It cannot run commands, reach a network or change anything.
- Its answers are checked: quotes must exist, edits must match one place, and results are shown as text.
- Through OpenRouter, Gatecube asks for providers that do not keep data.
- A coding agent that reads findings also reads text from repositories. Tool results say so, but the agent has to respect it.

## Access

There is one administrator password, and tokens for agents and builds. Tokens are stored as hashes. There are no separate
users or roles yet. By default the page listens only on your own machine. Put it behind a proxy with TLS and your own
sign-in before others use it.

## Report a problem

Open an issue on GitHub that asks for a private contact. Do not describe the problem in it.
