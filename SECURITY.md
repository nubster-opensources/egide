# Security Policy

## Reporting a Vulnerability

We take security seriously at Nubster. If you discover a security vulnerability in Egide, please report it responsibly.

### How to Report

**DO NOT** open a public GitHub issue for security vulnerabilities.

Instead, please email us at: **<security@nubster.com>**

Include:

- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Any suggested fixes (optional)

### What to Expect

- **Acknowledgment**: Within 48 hours
- **Initial Assessment**: Within 7 days
- **Resolution Timeline**: Depends on severity (critical: ASAP, high: 30 days, medium: 90 days)

### Scope

The following are in scope:

- `egide-server` binary
- `egide-cli` tool
- All `egide-*` crates
- Official Docker images
- Official documentation (if it leads to security issues)

Out of scope:

- Third-party integrations
- Social engineering attacks
- Physical security

## Security Best Practices

When deploying Egide:

1. **Never run in dev mode in production** (release builds, including the published Docker image, refuse dev mode by design)
2. **Initialize before you expose the instance**: initialization requires a single-use bootstrap token, but traffic is still cleartext until encrypted transport ships, so keep a fresh instance reachable from the local host only until it is initialized and unsealed (defense in depth)
3. **Terminate TLS in front of Egide**: the server does not terminate TLS itself yet
4. **Keep the root token for administration only** and give each consuming service its own service token
5. **Store unseal shares offline, with separate custodians**
6. **Keep Egide updated**
7. **Back up the data directory regularly**

## Known Limitations

Egide is alpha software. The following controls are not implemented yet, so do
not rely on them:

- the bootstrap token is readable by anyone who can read the data directory, and travels in cleartext until encrypted transport ships;
- no server-side TLS: transport encryption depends on your reverse proxy;
- no path-based policies: any valid service token can read and write every secret;
- no tamper-evident audit log: request logs on stderr are the only trace.

See the [security model](docs/security/model.md) and the
[roadmap](docs/explanation/roadmap.md) for the planned work.

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |

## Security Advisories

Security advisories will be published through GitHub Security Advisories on the [Egide repository](https://github.com/nubster-opensources/egide/security/advisories).

## Bug Bounty

We do not currently have a formal bug bounty program. However, we recognize and thank security researchers who responsibly disclose vulnerabilities.
