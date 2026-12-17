# Security Model

This document describes Egide's security architecture and threat model.

## Overview

Egide is designed with defense-in-depth principles:

1. **Encryption at rest**: All data is encrypted before storage (implemented)
2. **Encryption in transit**: TLS terminated at a reverse proxy in front of Egide; server-side TLS is planned, not implemented yet
3. **Access control**: bearer-token authentication with root-only gating for administrative operations (implemented); path-based policies are planned
4. **Audit logging**: planned for 0.4.0, not implemented yet
5. **Seal/Unseal**: Master key protection (implemented)

## Threat Model

### In Scope

| Threat | Mitigation |
|--------|------------|
| Unauthorized access | Authentication + root-only authorization (path-based policies planned) |
| Data theft at rest | AES-256-GCM encryption |
| Data theft in transit | TLS at the reverse proxy (server-side TLS planned) |
| Privilege escalation | Root/non-root separation today; least privilege policies planned |
| Insider threats | Separation of duties on unseal shares; audit logging planned for 0.4.0 |
| Key compromise | Key rotation, versioning |

### Out of Scope

| Threat | Reason |
|--------|--------|
| Physical access to server | Requires physical security |
| Compromise of all unseal key holders | Requires organizational security |
| Side-channel attacks | Requires specialized hardware |
| Zero-day in crypto libraries | Requires upstream fixes |

## Encryption Architecture

### Key Hierarchy

```text
                    ┌─────────────────────┐
                    │    Master Key       │
                    │  (Shamir protected) │
                    └──────────┬──────────┘
                               │
              ┌────────────────┼────────────────┐
              │                │                │
     ┌────────▼────────┐ ┌─────▼─────┐ ┌───────▼───────┐
     │ Data Encryption │ │ Key       │ │ Token         │
     │ Key (DEK)       │ │ Encryption│ │ Encryption    │
     └────────┬────────┘ │ Key (KEK) │ │ Key           │
              │          └───────────┘ └───────────────┘
              │
     ┌────────▼────────┐
     │ Encrypted Data  │
     │ (secrets, keys) │
     └─────────────────┘
```

### Master Key Protection

The master key is protected using Shamir's Secret Sharing:

- **Split**: Key divided into N shares
- **Threshold**: K shares required to reconstruct
- **Distribution**: Each share given to different custodian

Example (5 shares, 3 threshold):

- Any 3 of 5 key holders can unseal
- Compromise of 2 shares reveals nothing
- No single person can unseal alone

### Encryption Algorithms

| Purpose | Algorithm |
|---------|-----------|
| Data encryption | AES-256-GCM (the only algorithm Transit implements) |
| Datakey wrapping | AES-256-GCM (under the transit key) |
| Signatures | Planned with the KMS engine (0.6.0): Ed25519, ECDSA, RSA-PSS |
| Key derivation | HKDF-SHA256 |
| Token hashing | Argon2id (root token hash at rest) |
| Random generation | OS CSPRNG |

## Seal/Unseal Mechanism

### Sealed State

When sealed:

- Master key not in memory
- All data inaccessible
- Only system endpoints respond (health, status, init, unseal); secrets and transit return `503`
- No read/write operations possible

### Unseal Process

1. Administrator provides unseal key share
2. Share validated and stored temporarily
3. When threshold reached, master key reconstructed
4. Master key loaded into memory
5. Data becomes accessible

### Security Properties

- Master key only in memory when unsealed
- Unseal keys never stored on server
- Memory cleared on seal

## Bootstrap Trust Boundary

A fresh instance has no credentials yet, so initialization is gated by a
single-use **bootstrap token** (`egb_` followed by 64 lowercase hex characters).
`POST /v1/sys/init` and its gRPC equivalent refuse any caller that does not
present it as `Authorization: Bearer egb_...`: a missing or wrong token gets
`401` (`UNAUTHENTICATED`) with `bootstrap token required`. The token is consumed
by a successful initialization; a failed initialization keeps it valid.

How the token reaches the operator:

- By default, an uninitialized server writes a fresh token to
  `<data_dir>/bootstrap-token` on every start (mode `0600` on Unix) and logs only
  the path, never the token. After a restart before initialization, the previous
  token is invalid: read the file again. On Windows the file inherits the ACL of
  the data directory, and its hardening is tracked in
  [issue #137](https://github.com/nubster-opensources/egide/issues/137).
- With `EGIDE_BOOTSTRAP_TOKEN_FILE` (`--bootstrap-token-file`), the operator
  supplies the file (Kubernetes `Secret`, secret manager). The server never
  modifies it and refuses to start if its content is invalid or if it points at
  the data directory's own `bootstrap-token` file. `egide operator bootstrap-token`
  prints a fresh token for that purpose.
- On an initialized instance the variable is ignored and any leftover token file
  is deleted. Dev mode creates no token file.

What the token protects against: a remote caller racing the legitimate operator
to initialize a fresh instance and receiving the root token and every unseal
share.

What it does not protect against:

- Anyone who can read the data directory can read the generated token. File
  permissions on the data directory remain part of the trust boundary.
- Traffic is still cleartext until encrypted transport ships
  ([issue #135](https://github.com/nubster-opensources/egide/issues/135)): an
  observer on the network path can read the token, and the root token and unseal
  shares in the init response.

`egide-server` binds to `0.0.0.0` by default, and the container image must
listen on all container interfaces to be reachable at all. As defense in depth,
keep the safe exposure order:

1. Start the server reachable from the local host only: publish the container
   port on the loopback interface (`-p 127.0.0.1:8200:8200`), or set
   `EGIDE_BIND_ADDRESS=127.0.0.1:8200` and `EGIDE_GRPC_BIND=127.0.0.1:8201` on a
   host installation. On Kubernetes, keep the pod behind a default-deny
   `NetworkPolicy` and initialize through `kubectl port-forward`.
2. Initialize and unseal from that host.
3. Only then expose Egide to its clients, through a TLS-terminating reverse
   proxy.

Unseal is unchanged by this control: an unauthenticated caller can still submit
bad unseal shares until
[issue #107](https://github.com/nubster-opensources/egide/issues/107) is fixed.

## Access Control

Today, authorization is a binary root/non-root distinction: administrative operations (init, seal, transit key management, service token management) require the root token; secrets and transit data operations are open to any authenticated token (root or service token).

### Policy-Based Authorization

> **Status: planned, not implemented yet.** Path-based, least-privilege policies (path patterns, capabilities, explicit deny) do not exist today; see [Authentication](../concepts/authentication.md#policies). The principles below describe the target model:

- Default deny: No access without explicit policy
- Specific paths: Grant access to specific resources only
- Time-limited tokens: Short TTLs for temporary access

## Authentication Security

### Token Security

- Tokens are cryptographically random
- Service tokens can be revoked immediately (`DELETE /v1/auth/service-tokens/{token_id}`)
- The service token identifier (`token_id`) acts as a non-sensitive reference for listing and revocation without exposing the token
- Token TTLs at creation time are planned, not implemented yet

### AppRole Security

> **Status: planned for 0.3.0, not implemented yet.** Role ID / Secret ID credentials, TTL and use limits, and CIDR binding describe the target design.

### mTLS Security

> **Status: planned, not implemented yet.** Certificate-based mutual authentication is not available today.

## Audit Logging

> **Status: planned for 0.4.0, not implemented yet.** An append-only, HMAC-signed audit log recording every request (timestamp, identity, path, method, status, with sensitive data redacted) is on the roadmap. Today, `tracing` request logs on stderr are the only operational log output; they are not tamper-evident.

## Network Security

### TLS Configuration

Egide does not terminate TLS itself (server-side TLS is planned, not implemented yet); apply these settings at the reverse proxy or load balancer in front of it:

- TLS 1.3 only (or TLS 1.2 minimum)
- Strong cipher suites
- Certificate validation
- HSTS headers

### Network Isolation

- Deploy in private network
- Use firewall rules
- Limit exposure to trusted networks
- Consider service mesh for internal traffic

## Operational Security

### Key Ceremony

For production initialization:

1. **Prepare**: Secure room, multiple witnesses
2. **Initialize**: Generate unseal keys
3. **Distribute**: Give each key to different custodian
4. **Verify**: Test unseal process
5. **Document**: Record process (not keys!)

### Rotation Practices

| Component | Frequency |
|-----------|-----------|
| TLS certificates (at the reverse proxy) | 90 days |
| Encryption keys | 90-365 days |
| Unseal keys | Annually or on compromise |
| Access tokens | As short as practical |

### Incident Response

On suspected compromise:

1. **Seal** Egide immediately
2. **Revoke** potentially compromised tokens
3. **Rotate** affected keys
4. **Audit** logs for unauthorized access
5. **Investigate** root cause
6. **Unseal** after securing

## Security Recommendations

### Do

- Terminate TLS in front of Egide in production
- Rotate keys regularly
- Revoke service tokens that are no longer needed
- Monitor server logs
- Test disaster recovery
- Keep Egide updated

### Don't

- Run in dev mode in production
- Store unseal keys digitally
- Use root token for normal operations
- Expose Egide to public internet
- Ignore server logs
- Skip key rotation

Release builds, including the published Docker image, refuse dev mode by design: there is no way to run dev mode in production, even by mistake. See the [production checklist](../deployment/production-checklist.md).

## Next Steps

- [Compliance](compliance.md): Regulatory compliance
- [Production Deployment](../guides/production.md): Production setup
