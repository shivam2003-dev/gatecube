# Packages, SBOM and CBOM

## Direct and through others

Most packages come in through another package. For each one Gatecube shows the path that brings it in, whether your code
imports it, and whether it is only for development. Repair the first name on the path: that is the one in your project
file.

Vulnerabilities are ordered by real danger: listed by CISA as used in attacks, then severity, then the
[EPSS](https://www.first.org/epss/) chance of an attack in the next 30 days.

!!! note "Pin your versions"
    Without a lockfile the exact versions are unknown. Gatecube then adds a finding that says the project was not fully
    checked, instead of showing a clean result.

## Is this package real?

AI assistants invent package names, and attackers register the names. In one study,
[19.6% of the packages that 16 coding models suggested did not exist](https://www.usenix.org/publications/loginonline/we-have-package-you-comprehensive-analysis-package-hallucinations-code),
and about 45% of the invented names came back when the same question was asked again. A name that comes back is worth
registering.

For each direct package Gatecube asks [deps.dev](https://deps.dev): does it exist, when did it first appear, is it
deprecated, and is its name one letter away from a well-known package?

Only the package name is sent. `PACKAGE_CHECKS=public` limits this to public repositories, because the names of internal
packages can be sensitive. Use `all` to include private ones and `off` to switch it off.

## Container images

Images named in Dockerfiles, compose files and Kubernetes files are pulled and scanned: system packages, language packages,
and whether the system still gets updates. Images whose name is only known at build time cannot be checked.

## SBOM

Each repository has a CycloneDX SBOM with direct and transitive packages. The repository page shows how complete it is,
field by field, against the 2026 joint guidance on minimum elements. The file is not signed.

## CBOM

The CBOM lists algorithms, protocols and certificates in CycloneDX 1.6. Use it to find what has to change before quantum
computers can break it, such as RSA and elliptic curves.
