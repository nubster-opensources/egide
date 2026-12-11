# Contributing to Egide

Thank you for your interest in Egide. This page explains how to propose a
change and what a change needs before it can be merged.

Egide is a security product. The bar for a merged change is correspondingly
high: tests first, no shortcut on safety, and documentation that never claims
more than the code does.

## Code of Conduct

Everyone taking part in this project follows the
[Nubster open source Code of Conduct](https://github.com/nubster-opensources/.github/blob/main/CODE_OF_CONDUCT.md).
Report unacceptable behaviour to conduct@nubster.com.

## Security vulnerabilities

**Never open a public issue for a vulnerability.** Follow
[SECURITY.md](SECURITY.md) and report it privately to security@nubster.com.

## Where to start

- Read the [roadmap](docs/explanation/roadmap.md): it explains the release
  order and why safety work comes before new features.
- Pick an issue from the current milestone. Issues labelled
  `good first issue` are small and well scoped.
- For anything larger than a bug fix, open an issue first and agree on the
  approach before writing code. Durable design decisions are recorded as
  [architecture decision records](docs/adr/README.md).
- Features that are designed but not implemented live in
  [docs/design](docs/design/README.md). They are proposals, not commitments.

## Development setup

### Prerequisites

- Rust 1.94 or later (the MSRV, see the [MSRV policy](docs/MSRV_POLICY.md)).
  The pinned toolchain in `rust-toolchain.toml` is installed automatically by
  `rustup`.
- `protoc`, the Protocol Buffers compiler (`protobuf-compiler` on Debian and
  Ubuntu), required to build the gRPC API.
- Docker, for the PostgreSQL storage tests: they start a disposable database
  with testcontainers. Without Docker, exclude that crate with
  `--exclude egide-storage-postgres`.

### Build and test

```bash
cargo build -p egide-server -p egide-cli   # the integration tests run these binaries
cargo test --all-features
```

## Before you open a pull request

Run the same checks as the CI, in this order:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --all-features
cargo deny check advisories bans licenses sources
```

A pull request is ready when:

- the tests were written first and fail without the change (bug fixes include
  a regression test);
- Clippy passes with the workspace lints (`all` and `pedantic` denied);
- every public item has an English doc comment;
- `CHANGELOG.md` has an entry under `[Unreleased]`;
- the documentation describes only what the code does. A feature status change
  goes into `docs/status.toml` and the README capability table together;
  `cargo test -p egide-docs-tests` checks that they agree, along with the
  announced version, relative links and design-page banners.

## Branches and commits

Work on a short-lived branch from `main`, named after its intent:
`feature/<slug>`, `fix/<slug>`, `docs/<slug>`, `chore/<slug>` or
`refactor/<slug>`. Changes reach `main` only through a reviewed pull request.

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/):

```text
type(scope): description

Why the change is needed, in a few lines.
```

Types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `ci`.

Examples:

- `fix(seal): reject malformed unseal shares instead of panicking`
- `test(secrets): cover concurrent writes to the same path`
- `docs: document the bootstrap trust boundary`

## Code rules

- `unsafe` code is forbidden by the workspace lints.
- No `unwrap()` or `expect()` outside tests: return a typed error
  (`thiserror`).
- Identifiers in English, without abbreviations other than standard ones
  (`id`, `url`, `io`).

### Security rules

- Never log, print or put in an error message a secret, a key, a token or an
  unseal share.
- Zeroize sensitive data as soon as it is no longer needed (`zeroize`).
- Compare secrets in constant time (`subtle`).
- Validate every input at the API boundary.
- A safety property is never traded for convenience, cost or speed. If a
  change weakens one, say so explicitly in the pull request.

## Governance

How decisions are made and who maintains the project is described in
[GOVERNANCE.md](GOVERNANCE.md).

## License

Egide is dual licensed under the MIT and Apache 2.0 licenses. Unless you
explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

## Questions

Open an issue in the tracker, or reach the maintainers through it.
