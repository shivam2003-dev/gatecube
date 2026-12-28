# Gatecube

Gatecube scans every repository in your GitHub account for security and quality problems, on your own machine. Each
repository becomes a cube: the top is code security, the left is supply chain, the right is code quality.

## Start

You need Docker, 8 GB of memory and about 10 GB of free disk.

```sh
git clone https://github.com/shivam2003-dev/gatecube.git
cd gatecube
./setup.sh
```

1. Open <http://localhost:8090> and sign in with `ADMIN_PASSWORD` from the `.env` file.
2. Wait a few minutes: the first start downloads the vulnerability and malware databases.
3. Go to **Settings** and choose **Connect GitHub**. GitHub asks you to create an app that belongs to you, and which
   repositories it can read. The app cannot change anything.

To try it without connecting an account, enter any public repository under **Settings, Public repository**.

## What to look at first

| Page | Question it answers |
|---|---|
| Overview | Which repositories need attention, and what to fix first? |
| Repository, AI scan | Which flaws would only a person reading the code notice? |
| Pull requests | Does this change make things worse? |
| Repository, Quality | Is this code easy to change safely? |
| Policy | What must be true before we trust code? |

The source is on [GitHub](https://github.com/shivam2003-dev/gatecube), under the Apache 2.0 licence.

## Two principles

**Rules block, AI advises.** The gate uses only checks that give the same answer for the same code. AI finds, explains
and repairs, but never decides.

**An unknown is not a pass.** If a check could not run, the gate says "not decided". If versions are not pinned, the
project gets a finding that says it was not fully checked.
