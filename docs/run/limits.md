# Limits

What Gatecube does not do today:

- **Only github.com.** No GitLab, Bitbucket or GitHub Enterprise Server.
- **One administrator.** No users, roles or single sign-on.
- **Nothing is written to GitHub.** No comments, checks or pull requests.
- **No code is run.** Coverage and mutation results come from your build. Repairs are scanned again, not tested.
- **Data is followed between files, not between services.** A few very large repositories fall back to single files. The scan
  log says so.
- **Default branch and pull requests only.** Other branches are not scanned.
- **Minified files are left out** of code rules, because they are build results.
- **"Used" is a hint.** It means the code imports the package, not that the weak function can be reached.
- **Lookalike names** are compared with about 80 well-known npm and PyPI packages.
- **Authorship is estimated from git.** Squashed commits and shared accounts make it less exact.

See the [roadmap](https://github.com/shivam2003-dev/gatecube/blob/main/ROADMAP.md) for what is planned.
