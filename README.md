# Egide

[![CI](https://github.com/nubster-opensources/egide/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nubster-opensources/egide/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/badge/MSRV-1.94-blue.svg)](./docs/MSRV_POLICY.md)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Status](https://img.shields.io/badge/status-alpha-yellow)](#status)
[![Made with Rust](https://img.shields.io/badge/made%20with-Rust-orange?logo=rust)](https://www.rust-lang.org/)

> A self-hosted secrets manager in Rust: encrypted key/value store and Transit
> encryption service. KMS and PKI are planned, not yet implemented.

Egide is sponsored by [Nubster](https://nubster.com).

## Status

Alpha. The workspace is at `0.1.0`, which has known critical security findings: read the [known limitations](SECURITY.md#known-limitations) before deploying it anywhere. The next release, `0.2.0`, makes the defaults safe. See the [roadmap](docs/explanation/roadmap.md) for the full plan and the meaning of each status.

| Capability | Status |
| --- | --- |
| Crypto core (AES-256-GCM, HKDF, CSPRNG, zeroization) | alpha (0.1.0) |
| Encrypted SQLite storage at rest | alpha (0.1.0) |
| Secrets engine (versioned key/value, hierarchical paths, soft delete) | alpha (0.1.0) |
| Transit engine (named keys, encrypt, decrypt, rewrap, datakey, key rotation) over the API | alpha (0.1.0) |
| Seal/unseal with Shamir secret sharing | alpha (0.1.0) |
| REST API and gRPC API | alpha (0.1.0) |
| Root token and native service tokens | alpha (0.1.0) |
| CLI tool (operator and secrets commands) | alpha (0.1.0) |
| Safe bootstrap, transport and listener defaults | planned 0.2.0 |
| PostgreSQL backend (crate exists, not selectable by the server) | partial, planned 0.5.0 |
| Path-based policies, token TTL and revocation, AppRole auth | planned 0.3.0 |
| Append-only HMAC-signed audit log | planned 0.4.0 |
| Backup and restore, metrics and traces, signed artifacts | planned 0.5.0 |
| KMS engine and Transit sign, verify, hash and HMAC | planned 0.6.0 |
| Production-ready single node | planned 1.0.0 |
| High availability | planned 1.1.0 |
| PKI engine (internal certificate authority) | unscheduled |

The `egide-kms` and `egide-pki` crates exist in the workspace as placeholders (error types only); their engines are not implemented yet.

## Quick start

### Using Docker

```bash
docker run -d --name egide \
  -p 127.0.0.1:8200:8200 \
  -v egide-data:/var/lib/egide \
  nubster/egide:latest
```

Egide starts sealed. Initialize and unseal it with the CLI below, or directly against the REST API (`POST /v1/sys/init` with `Authorization: Bearer egb_...`, `POST /v1/sys/unseal`). The bootstrap token is written to `<data_dir>/bootstrap-token` (`/var/lib/egide/bootstrap-token` in the image); see the [bootstrap trust boundary](docs/security/model.md#bootstrap-trust-boundary).

> **Initialize before you expose.** Initialization requires a single-use bootstrap token, but traffic is still cleartext until encrypted transport ships, so keep the safe order as defense in depth. The command above publishes the port on the loopback interface only. Initialize and unseal from the host first, then expose Egide through a TLS-terminating reverse proxy. See the [bootstrap trust boundary](docs/security/model.md#bootstrap-trust-boundary).

### Using the CLI

```bash
# Initialize and unseal (the bootstrap token is in the server data directory)
docker exec egide egide operator init --bootstrap-token-file /var/lib/egide/bootstrap-token
egide operator unseal

# Store a secret
egide secrets put myapp/database password=s3cr3t

# Retrieve a secret
egide secrets get myapp/database
```

The CLI currently covers operator and secrets commands. The Transit engine is
available through the REST and gRPC APIs:

```bash
# Encrypt data through the Transit engine (base64-encoded plaintext)
curl -s -X POST http://localhost:8200/v1/transit/encrypt/my-key \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"plaintext": "'"$(echo -n "sensitive data" | base64)"'"}'
```

> Dev mode is a development convenience for contributors running a debug build locally (`EGIDE_UNSAFE_DEV_MODE=1 cargo run -p egide-server -- --dev`). It stores the master key in cleartext, requires that explicit opt-in even in a debug build, and is refused categorically by release builds, including this published Docker image. Never run dev mode in production. See the [production checklist](docs/deployment/production-checklist.md).

### Service token provisioning

Egide issues native service tokens (`egst_<id>.<secret>`) for machine-to-machine authentication. All API calls require `Authorization: Bearer <token>`.

The provisioning flow is:

1. **Initialize** the server and collect the root token and Shamir shares.
2. **Unseal** the server by submitting at least `threshold` shares to `POST /v1/sys/unseal`.
3. **Create a service token** using the root token:

```bash
curl -s -X POST http://localhost:8200/v1/auth/service-tokens \
  -H "Authorization: Bearer <root-token>" \
  -H "Content-Type: application/json" \
  -d '{"service_name": "my-service"}' \
  | jq .
# Returns: { "token_id": "...", "token": "egst_..." }
```

4. **Inject the token** into the consuming service as an environment variable or secret. The service then calls any `/v1/secrets/*` endpoint with `Authorization: Bearer egst_...`.

Service tokens can read and write secrets but cannot manage other tokens or perform operator actions such as sealing the server. Only the root token can create, list, or revoke service tokens.

## Why Egide?

- **One server, one sealed store.** Secrets and Transit share a single sealed store and one auth model today. KMS and PKI are planned on the same foundation, instead of four disjoint tools.
- **Keys never leave the server.** Applications call Transit to encrypt and decrypt. The key material stays inside Egide, sealed at rest. Sign and verify operations are planned with the KMS engine.
- **Sealed by default.** The master key is split with Shamir secret sharing. A fresh or restarted server is sealed and serves nothing until a quorum of operators unseals it.
- **Self-hostable.** Run it on your own infrastructure. An append-only, signed audit log is planned for 0.4.0.
- **No lock-in.** Plain REST and gRPC APIs, hierarchical paths. TLS is terminated at your reverse proxy today (server-side TLS is planned), and YAML policies are planned. Nothing proprietary to adopt on the client side.

## What Egide is not

- **Not a general-purpose secret store for end users.** Egide is designed for infrastructure and application secrets, not password managers.
- **Not a managed service.** There is no hosted Egide; you run and operate it yourself.
- **Not a complete IAM solution.** It handles authentication tokens (YAML policies are planned) but does not replace a full identity provider.

## Workspace

| Crate | Role |
| --- | --- |
| `egide-crypto` | Cryptographic primitives: AES-256-GCM, HKDF-SHA256, OS CSPRNG, memory zeroization |
| `egide-seal` | Master key protection, Shamir secret sharing, seal and unseal |
| `egide-secrets` | Key/value secrets engine: versioning, hierarchical paths, soft delete |
| `egide-kms` | Placeholder for the KMS engine (planned 0.6.0): named keys, sign, verify |
| `egide-transit` | Transit engine: encryption as a service, rewrap, datakey generation |
| `egide-pki` | Placeholder for the PKI engine (unscheduled): internal certificate authority |
| `egide-storage` | Storage backend abstraction (async trait) |
| `egide-storage-sqlite` | SQLite storage backend |
| `egide-storage-postgres` | PostgreSQL storage backend (not selectable by the server yet) |
| `egide-auth` | Authentication framework (root and service tokens; policies planned) |
| `egide-api` | REST and gRPC API layer |
| `egide-server` | Server daemon: configuration, wiring, bootstrap |
| `egide-cli` | `egide` command-line client |

## Documentation

- [Documentation index](docs/README.md)
- [Quick start](docs/getting-started/quick-start.md)
- [Architecture overview](docs/architecture/overview.md)
- [API reference](docs/api/overview.md)
- [Deployment guide](docs/deployment/overview.md)
- [Security model](docs/security/model.md)
- [MSRV policy](docs/MSRV_POLICY.md)
- [Semver policy](docs/SEMVER_POLICY.md)

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first for the workflow and conventions, and [GOVERNANCE.md](GOVERNANCE.md) for how decisions are made. For vulnerability reports, see [SECURITY.md](SECURITY.md).

Stability and versioning are documented in [`docs/SEMVER_POLICY.md`](./docs/SEMVER_POLICY.md) and [`docs/MSRV_POLICY.md`](./docs/MSRV_POLICY.md).

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall
be dual-licensed as above, without any additional terms or conditions.

Copyright (c) Nubster.
