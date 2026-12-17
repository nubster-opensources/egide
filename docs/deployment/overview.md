# Deployment Overview

This guide covers the different ways to deploy Egide.

## Deployment Options

| Option | Best For | Complexity |
|--------|----------|------------|
| [Docker](#docker) | Quick start, development | ⭐ |
| [Docker Compose](#docker-compose) | Small production | ⭐⭐ |
| [Kubernetes](#kubernetes) | Existing clusters, single replica | ⭐⭐⭐ |
| [Binary](#binary) | Bare metal, built from source | ⭐⭐ |

## Docker

The fastest way to get started.

```bash
docker run -d \
  --name egide \
  -p 127.0.0.1:8200:8200 \
  -v egide-data:/var/lib/egide \
  nubster/egide:latest
```

The container starts sealed by design (release builds refuse dev mode); initialize and unseal it as shown in the [Quick Start](../getting-started/quick-start.md).

> **Initialize before you expose.** Whatever the deployment method, initialization requires a single-use bootstrap token, but traffic is still cleartext until encrypted transport ships: keep a fresh instance reachable from the local host only until it is initialized and unsealed. See the [bootstrap trust boundary](../security/model.md#bootstrap-trust-boundary).

**Use case:** Development, testing, evaluation.

➡️ [Docker Deployment Guide](./docker.md)

## Docker Compose

Production-ready with PostgreSQL.

```yaml
services:
  egide:
    image: nubster/egide:latest
    ports:
      - "127.0.0.1:8200:8200"
    environment:
      - EGIDE_DATA_DIR=/var/lib/egide
    volumes:
      - egide_data:/var/lib/egide
```

**Use case:** Small to medium production deployments.

> PostgreSQL as a shared backend for multi-instance deployments is planned, not implemented yet; `egide-server` always uses its bundled SQLite backend today (see [Configuration](../getting-started/configuration.md#storage-backend)).

➡️ [Docker Compose Guide](./docker-compose.md)

## Kubernetes

A single replica with plain manifests, a persistent volume and a default-deny `NetworkPolicy`. There is no Helm chart and no multi-replica setup yet: see the [target deployment](../design/kubernetes.md).

**Use case:** teams that already run their workloads on Kubernetes.

➡️ [Kubernetes Deployment Guide](./kubernetes.md)

## Binary

Build from source and run under systemd. No prebuilt binaries are published yet.

```bash
cargo build --release -p egide-server -p egide-cli --locked
sudo install -m 0755 target/release/egide-server target/release/egide /usr/local/bin/
```

**Use case:** Bare metal servers, air-gapped environments.

➡️ [Binary Installation Guide](./binary.md)

## Architecture Decision

### Single Node vs. Cluster

Egide runs as a single node today. Clustering and high availability are planned for 1.1.0, after the single-node 1.0.0 (see the [roadmap](../explanation/roadmap.md) and the [high availability design](../design/high-availability.md)). Plan for availability with backups and a tested restore procedure, not with replicas.

### Storage Backend

| Backend | Use Case |
|---------|----------|
| SQLite | Only backend `egide-server` runs today, single instance |
| PostgreSQL | Planned: production, clustering (crate exists, not wired into the server yet) |

## System Requirements

### Minimum (Development)

- CPU: 1 core
- RAM: 128 MB
- Disk: 100 MB

### Recommended (Production)

- CPU: 2+ cores
- RAM: 512 MB - 2 GB
- Disk: 10 GB+ (depends on data volume)
- Network: Low latency to storage backend

### Operating Systems

| OS | Support |
|----|---------|
| Linux (x86_64) | ✅ Recommended |
| macOS (x86_64, ARM64) | ✅ Supported |
| Windows (x86_64) | ✅ Supported |

## Next Steps

1. Choose your deployment method
2. Follow the specific guide
3. [Initialize and unseal](../getting-started/quick-start.md)
4. [Configure authentication](../concepts/authentication.md)
5. [Set up backups](../guides/backup.md)

## Related

- [Production Checklist](./production-checklist.md)
- [High Availability](../design/high-availability.md) (design proposal, not implemented)
- [Backup & Recovery](../guides/backup.md)
