# Roadmap

> **Vision**: a self-hosted secrets manager and encryption service, secure by
> default, simple to operate, and honest about what it guarantees.

This page is the single source of truth for the planned releases of Egide. Each
release maps to a milestone in the issue tracker, and the milestone is where the
detailed work lives. When this page and a milestone disagree, the milestone is
being updated: open an issue.

For the detailed threat model and guarantees, see the
[security model](../security/model.md).

## How this roadmap is ordered

Egide is a security product, so the sequence follows one rule: **make what is
already shipped safe before shipping more surface.**

1. Fix the shipped surface first (0.2.x).
2. Then control who can do what (0.3.0), and prove what happened (0.4.0).
3. Then make a single node operable and recoverable (0.5.0).
4. Only then widen the cryptographic surface (0.6.0).
5. Declare 1.0 on a single node, after an external review.
6. Clustering comes after 1.0. PKI waits for proven demand.

Nothing on this page is a delivery date. A release ships when its exit criteria
are met, not before.

## Feature status

Every capability carries one of these statuses, here and in the README:

| Status | Meaning |
| --- | --- |
| **alpha** | Implemented and released. Usable for evaluation. Known security findings may be open: read the [known limitations](../../SECURITY.md#known-limitations). |
| **partial** | Code exists in the workspace but is not usable end to end (for example a crate the server cannot select yet). |
| **planned** | Not implemented. Scheduled in the release named next to it. |
| **unscheduled** | Not implemented and deliberately not scheduled. |

No capability is production-ready today. **Production-ready** is the status
1.0.0 grants, release by release, once the qualification gate below passes.

## Releases at a glance

| Version | Theme | Status |
| --- | --- | --- |
| 0.1.0 | Foundation: crypto core, secrets, Transit, seal and unseal, REST and gRPC, SQLite | released 2026-07-10 |
| [0.2.0](https://github.com/nubster-opensources/egide/milestone/2) | Secure by default | next |
| [0.2.1](https://github.com/nubster-opensources/egide/milestone/11) | Security patch follow-up | planned |
| [0.2.2](https://github.com/nubster-opensources/egide/milestone/7) | Correctness and storage parity | planned |
| [0.3.0](https://github.com/nubster-opensources/egide/milestone/3) | Identity and default-deny authorization | planned |
| [0.4.0](https://github.com/nubster-opensources/egide/milestone/8) | Tamper-evident audit and administration | planned |
| [0.5.0](https://github.com/nubster-opensources/egide/milestone/4) | Single-node operational readiness | planned |
| [0.6.0](https://github.com/nubster-opensources/egide/milestone/5) | Transit and KMS consolidation | planned |
| [1.0.0](https://github.com/nubster-opensources/egide/milestone/6) | Production-ready single node | planned |
| [1.1.0](https://github.com/nubster-opensources/egide/milestone/9) | High availability and clustering | planned |
| [PKI](https://github.com/nubster-opensources/egide/milestone/10) | Internal certificate authority | unscheduled |

## Design principles

1. **Security first.** Secure by default. No trade of safety against cost or time.
2. **Honesty.** A control that is not implemented is never described as one.
3. **Simplicity.** Easy to understand, easy to operate.
4. **No lock-in.** Plain REST and gRPC, hierarchical paths, YAML policies.
5. **Memory safety.** Rust, no `unsafe`, zeroization of sensitive data.

---

## 0.1.0 - Foundation (released)

What shipped, with its real status:

| Capability | Status |
| --- | --- |
| Crypto core: AES-256-GCM, HKDF-SHA256, OS CSPRNG, zeroization | alpha |
| Encrypted SQLite storage at rest | alpha |
| Secrets engine: versioned key/value, hierarchical paths, soft delete, prefix listing | alpha |
| Transit engine: named keys, encrypt, decrypt, rewrap, datakey, key rotation | alpha |
| Seal and unseal with Shamir secret sharing | alpha |
| REST and gRPC APIs | alpha |
| Root token and native service tokens | alpha |
| CLI: operator and secrets commands | alpha |
| PostgreSQL backend crate (the server cannot select it yet, see 0.5.0) | partial |
| `egide-kms` and `egide-pki` crates (error types only) | partial |

0.1.0 has known critical findings, the most severe being that a remote caller
can initialize a fresh instance before its operator. Until 0.2.0 ships, follow
the [bootstrap trust boundary](../security/model.md#bootstrap-trust-boundary).

---

## 0.2.0 - Secure by default (next)

**Goal**: a default deployment that a remote unauthenticated caller cannot
claim, poison or deny.

- Publish the fixes merged after 0.1.0: Transit algorithm binding, atomic
  storage writes, `LIKE` escaping, per-generation HKDF salt (see the
  [changelog](../../CHANGELOG.md)).
- Explicit bootstrap credential: initialization no longer belongs to the first
  caller, it requires a single-use bootstrap token
  ([#104](https://github.com/nubster-opensources/egide/issues/104), fix on the
  development branch, unreleased).
- Unseal shares can no longer be poisoned by an unauthenticated caller
  ([#107](https://github.com/nubster-opensources/egide/issues/107)).
- Encrypted transport and safe listener defaults
  ([#135](https://github.com/nubster-opensources/egide/issues/135)).

This release contains source breaks (`TransitError` is `#[non_exhaustive]`), so
it is a minor release, not a patch.

**Exit criteria**

- An integration test races an unauthorized caller against the legitimate
  bootstrap and only the legitimate path succeeds, on REST and gRPC.
- A default deployment does not accept cleartext traffic from another host.

## 0.2.1 - Security patch follow-up

**Goal**: no critical or high severity finding left open on the shipped surface.

- Atomic seal transitions and unseal activation, transactional initialization.
- Integrity of root and service-token records against storage tampering.
- Bounded authentication work, private data-directory permissions.
- Secrets kept out of process arguments, logs, errors and swap.
- Truthful readiness and health status.

**Exit criteria**: every finding in the milestone is fixed with a regression
test, or explicitly accepted with a documented rationale.

## 0.2.2 - Correctness and storage parity

**Goal**: identical, tested behaviour on SQLite and PostgreSQL.

- `(key, version)` uniqueness and defined version semantics after a delete.
- Consistent prefix matching and `LIKE` escaping on both backends.
- Stable client errors for invalid paths, no process aborts on clock skew.

**Exit criteria**: the storage contract suite passes unchanged on both backends.

## 0.3.0 - Identity and default-deny authorization

**Goal**: least privilege. Nothing is reachable without an explicit grant.

- One model for principals, tokens and accessors, with TTL, renewal and
  revocation.
- Root token rotation and recovery ceremonies.
- Versioned YAML policies, path-scoped, explicit deny, default deny, enforced
  on REST, gRPC and listings.
- AppRole for machine-to-machine authentication.
- Versioned schema migrations from 0.2 to 0.3.
- Freshness protection against a whole-database rollback.
- Request size limits, timeouts and rate limits.
- One error format for every endpoint (RFC 9457 problem details).

Human authentication is not part of this release: it will be designed
separately, on top of OIDC.

**Exit criteria**: an authorization matrix covering every endpoint and every
credential type runs in CI on both transports.

## 0.4.0 - Tamper-evident audit and administration

**Goal**: prove what happened, without leaking what was protected.

- Security event schema with mandatory redaction.
- Append-only HMAC chain with offline verification.
- Failure policy: an operation that cannot be audited is refused.
- REST, gRPC and CLI administration of tokens, policies and AppRole.
- A published gRPC client crate for Transit.

**Exit criteria**: an altered or truncated audit log fails offline
verification, and every security-relevant operation appears in it.

## 0.5.0 - Single-node operational readiness

**Goal**: a single node that can be installed, upgraded, backed up, restored and
observed safely.

- PostgreSQL selectable at server startup.
- Encrypted backup and restore, with disaster-recovery drills.
- Prometheus metrics and OpenTelemetry traces, with no secret or identifier
  leakage.
- Signed and attested container images and binaries, with SBOMs.
- Fuzzing, fault injection, crash recovery and soak tests.
- Hardened container and systemd profiles, an operator runbook.

**Exit criteria**: install, upgrade, backup, restore and rollback rejection run
automatically on every release candidate, against SQLite and PostgreSQL.

## 0.6.0 - Transit and KMS consolidation

**Goal**: one key lifecycle for every cryptographic operation.

- One key model and policy model shared by Transit and KMS.
- Asymmetric keys (Ed25519, ECDSA P-256), sign and verify.
- Hash and HMAC endpoints, batch operations.
- Typed client crates for the consolidated API.

Convergent encryption is not committed: it needs its own threat-model decision
first.

**Exit criteria**: standard test vectors pass for every algorithm, and key
compromise recovery is documented and tested.

## 1.0.0 - Production-ready single node

**Goal**: a release an operator can trust in production, on one node.

High availability is deliberately not required for 1.0.

**Exit criteria**

- No open critical or high severity finding.
- Stable REST and gRPC APIs with a written deprecation policy.
- Supported upgrade path from every published schema.
- Published SLOs, load, soak, disk-full and restart tests.
- Signed artifacts, provenance and SBOM, with documented verification.
- Independent architecture and cryptography review and penetration test, with
  remediation published.

From 1.0.0, breaking API changes only happen in major versions.

## After 1.0

### 1.1.0 - High availability and clustering

Consensus, membership, encrypted replication, cluster mTLS, failover, and seal
and key-custody ceremonies across nodes.

### Unscheduled

These items are not scheduled. Each one needs evidence of demand and its own
design record and threat model before it gets a release:

- PKI: internal certificate authority. A CA is a different security and
  interoperability surface, and integrating an established CA may serve users
  better ([#167](https://github.com/nubster-opensources/egide/issues/167)).
- Dynamic secrets (database credential rotation).
- OIDC and LDAP authentication for human users.
- HSM and cloud KMS as seal providers.
- Multi-tenant namespaces.
- Web administration UI.

## How to influence the roadmap

- Ask for a feature or argue a priority in an issue.
- Pick an issue from a milestone: the ones labelled `good first issue` are a
  good start. Read [CONTRIBUTING.md](../../CONTRIBUTING.md) first.
- Report vulnerabilities privately, following [SECURITY.md](../../SECURITY.md).

---

## Reference: path structure

Secrets are organised as a hierarchy:

```text
/{environment}/{application}/{secret}
```

Examples:

```text
/prod/workspace/database-url
/prod/workspace/jwt-secret
/dev/workspace/database-url
/staging/api-gateway/payment-key
```

## Reference: policy format (planned for 0.3.0)

Policies are defined in YAML for simplicity and tooling compatibility. This
format is a design preview: the policy engine ships in 0.3.0 and the final
format may change.

```yaml
# policy-name.yaml
name: developer
description: Development environment access for developers

rules:
  # Full access to the dev environment
  - path: /dev/*
    capabilities: [read, write, delete, list]

  # Read-only access to staging
  - path: /staging/*
    capabilities: [read, list]

  # Explicit deny for production
  - path: /prod/*
    deny: true
```

### Capabilities

| Capability | Description |
| --- | --- |
| `read` | Read secret value |
| `write` | Create or update secret |
| `delete` | Delete secret |
| `list` | List secrets at path |

### Path patterns

| Pattern | Matches |
| --- | --- |
| `/prod/app/db` | Exact path only |
| `/prod/app/*` | All secrets under `/prod/app/` |
| `/prod/*/db` | `/prod/app/db`, `/prod/api/db`, and so on |
| `/*` | Everything (use with caution) |

### Evaluation order

1. Explicit `deny: true` rules are evaluated first.
2. If any deny matches, access is denied.
3. Allow rules are evaluated next.
4. If any allow matches, access is granted.
5. Default: deny (implicit).
