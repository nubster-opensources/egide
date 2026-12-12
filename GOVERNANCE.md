# Governance

This page describes who maintains Egide and how decisions are made.

## Sponsor

Egide is an open source project sponsored by [Nubster](https://nubster.com).
The sponsor funds the maintainers' time and the project infrastructure. The
code is and stays dual licensed under MIT and Apache 2.0
([ADR 0001](docs/adr/0001-relicense-from-bsl-to-mit-or-apache-2.0.md)).

## Roles

- **Users** run Egide and report what works and what does not.
- **Contributors** propose changes through issues and pull requests. Anyone
  can contribute: see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Maintainers** review and merge pull requests, triage issues, manage
  milestones and cut releases. They are the members of the
  `nubster-opensources/maintainers` team, listed as code owners in
  [CODEOWNERS](CODEOWNERS).

A contributor becomes a maintainer after a sustained record of quality
contributions and reviews, on the proposal of an existing maintainer.

## How decisions are made

- **Day-to-day changes** are decided in the pull request. A change is merged
  once a maintainer approves it and the CI passes.
- **Significant changes** (a new engine, a storage format, a public API break,
  a new dependency on the security path) start with an issue. Once agreed, the
  decision is recorded as an [architecture decision record](docs/adr/README.md).
- **The roadmap** is decided by the maintainers, in the open, through the
  milestones and the [roadmap page](docs/explanation/roadmap.md). Anyone can
  argue for a priority in an issue.
- When consensus cannot be reached, the maintainers decide. The reasoning is
  written in the issue or the ADR.

## Security decisions

- A change that touches cryptography, authentication, authorization, seal and
  unseal, or storage integrity needs a maintainer review focused on safety
  before merge.
- No safety property is traded against delivery time. A release waits for its
  exit criteria, as stated in the roadmap.
- Vulnerabilities are handled privately, following [SECURITY.md](SECURITY.md),
  and disclosed once a fix is available.

## Releases

Maintainers cut releases from `main` by pushing a version tag, which triggers
the release workflow. Versioning follows [Semantic Versioning](docs/SEMVER_POLICY.md),
and the process is described in [RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md).

## Changes to this document

This document changes through a pull request approved by the maintainers.
