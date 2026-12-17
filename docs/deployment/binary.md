# Binary Installation

Install Egide as a system service on a Linux host.

## Build from Source

Egide publishes no prebuilt binaries yet: the server crate is not published to crates.io and releases carry no binary archives. Signed release artifacts are planned for 0.5.0 (see the [roadmap](../explanation/roadmap.md)). Build both binaries from source.

Prerequisites: Rust 1.94 or later, `protoc` (the Protocol Buffers compiler, `protobuf-compiler` on Debian and Ubuntu), and Git.

```bash
git clone https://github.com/nubster-opensources/egide.git
cd egide
git checkout v0.1.0   # build a tagged release, not main
cargo build --release -p egide-server -p egide-cli --locked

sudo install -m 0755 target/release/egide-server target/release/egide /usr/local/bin/
egide-server --version
egide --version
```

## Directory Structure

Create the data directory:

```bash
sudo mkdir -p /var/lib/egide
```

## Configuration

Egide has no configuration file; it is configured through CLI flags or environment variables only (see [Configuration](../getting-started/configuration.md)).

## Systemd Service

> **Initialize before you expose.** The unit below binds Egide to the loopback interface, because traffic is still cleartext until encrypted transport ships, so keep the safe exposure order as defense in depth even though initialization requires a bootstrap token. Initialize and unseal from this host, then publish Egide through a TLS-terminating reverse proxy on the same host. See the [bootstrap trust boundary](../security/model.md#bootstrap-trust-boundary).

### /etc/systemd/system/egide.service

```ini
[Unit]
Description=Egide Secrets Manager
Documentation=https://egide.nubster.com/docs
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=egide
Group=egide
Environment=EGIDE_DATA_DIR=/var/lib/egide
Environment=EGIDE_BIND_ADDRESS=127.0.0.1:8200
Environment=EGIDE_GRPC_BIND=127.0.0.1:8201
Environment=RUST_LOG=info
ExecStart=/usr/local/bin/egide-server
ExecReload=/bin/kill -HUP $MAINPID
KillSignal=SIGTERM
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
LimitMEMLOCK=infinity

# Security hardening
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/egide
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

### Enable and Start

```bash
# Create user
sudo useradd --system --home /var/lib/egide --shell /bin/false egide

# Set permissions
sudo chown -R egide:egide /var/lib/egide

# Enable service
sudo systemctl daemon-reload
sudo systemctl enable egide
sudo systemctl start egide

# Check status
sudo systemctl status egide
```

## Initialize and Unseal

### Initialize

Initialization requires the single-use bootstrap token. Without `EGIDE_BOOTSTRAP_TOKEN_FILE`, the server writes a fresh token to `<data_dir>/bootstrap-token` on every start until the instance is initialized (mode `0600` on Unix; on Windows the file inherits the ACL of the data directory, see [issue #137](https://github.com/nubster-opensources/egide/issues/137)). Read the file again after a restart. To supply your own token instead, set `EGIDE_BOOTSTRAP_TOKEN_FILE` to a file containing `egb_` followed by 64 lowercase hex characters (`egide operator bootstrap-token` prints one, or use `echo "egb_$(openssl rand -hex 32)"`).

```bash
egide operator init --bootstrap-token-file <data_dir>/bootstrap-token
# or: cat <data_dir>/bootstrap-token | egide operator init

# Output:
# Unseal Keys (hex):
#   Key 1: xxxx
#   Key 2: xxxx
#   Key 3: xxxx
#   Key 4: xxxx
#   Key 5: xxxx
#
# Unseal Keys (base64):
#   Key 1: xxxx
#   ...
#
# Root Token: xxxxx
#
# IMPORTANT: Save these keys securely!
```

### Unseal

```bash
# Requires 3 of 5 keys by default
egide operator unseal
# Enter key 1

egide operator unseal
# Enter key 2

egide operator unseal
# Enter key 3

# Server is now unsealed
```

Unseal is a manual, quorum-based operation on purpose. Do not script it with the shares stored on the same host: anyone who reads that script can unseal the server, which defeats the Shamir split. Auto-unseal through an external key provider is unscheduled.

## TLS

> **Status: planned, not implemented yet.** `egide-server` does not terminate TLS itself; it binds to a plain HTTP address (`--bind` / `EGIDE_BIND_ADDRESS`). Terminate TLS with a reverse proxy (nginx, Caddy, Traefik) placed in front of it, using certificates from a trusted CA or your internal PKI:

```bash
# Generate CA and server certificate for the reverse proxy
openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -key ca.key \
  -sha256 -days 3650 -out ca.crt \
  -subj "/CN=Egide CA"

openssl genrsa -out tls.key 2048
openssl req -new -key tls.key \
  -out tls.csr \
  -subj "/CN=egide.example.com"

openssl x509 -req -in tls.csr \
  -CA ca.crt -CAkey ca.key \
  -CAcreateserial -out tls.crt \
  -days 365 -sha256

sudo chmod 600 tls.key
```

## PostgreSQL Setup

> **Status: planned, not implemented yet.** `egide-server` always uses its bundled SQLite backend today; there is no flag or environment variable to point it at PostgreSQL, even though the `egide-storage-postgres` crate exists in the workspace. See [Configuration](../getting-started/configuration.md#storage-backend).

## Firewall

### Allow Port

Egide listens on the loopback interface (see the unit above). Open only the port of the TLS-terminating reverse proxy, never 8200 or 8201:

```bash
# UFW (Ubuntu)
sudo ufw allow 443/tcp

# firewalld (RHEL/CentOS)
sudo firewall-cmd --permanent --add-service=https
sudo firewall-cmd --reload
```

## Log Management

Egide logs to stderr via `tracing`, filtered by `RUST_LOG` (default `info,egide=debug`). Under systemd, stderr is captured by journald automatically. Stdout carries a single startup line, `EGIDE_LISTEN_ADDR=<ip>:<port>`, the actual bound listen address, useful when the port is ephemeral:

```bash
sudo journalctl -u egide -f
```

Configure journald's own retention (`SystemMaxUse=` in `/etc/systemd/journald.conf`) if you need to cap disk usage; Egide does not write its own log files.

## Backup

### SQLite Backup

The data directory holds one SQLite file per internal engine (for example `system.db`, `transit.db`, and one file per secrets tenant). Back up the whole directory:

```bash
# Stop service (recommended)
sudo systemctl stop egide

# Backup the data directory
cp -r /var/lib/egide /backup/egide-$(date +%Y%m%d)

# Restart
sudo systemctl start egide
```

## Upgrade

Read the upgrade notes of the target version in the [changelog](../../CHANGELOG.md) first: some upgrades cannot be rolled back.

```bash
# Build the new version
git -C egide fetch --tags
git -C egide checkout <new-tag>
cargo build --manifest-path egide/Cargo.toml --release -p egide-server -p egide-cli --locked

# Stop service
sudo systemctl stop egide

# Backup current binaries
sudo mv /usr/local/bin/egide-server /usr/local/bin/egide-server.bak
sudo mv /usr/local/bin/egide /usr/local/bin/egide.bak

# Install new version
sudo install -m 0755 egide/target/release/egide-server egide/target/release/egide /usr/local/bin/

# Start service
sudo systemctl start egide

# Unseal
egide operator unseal
```

## Troubleshooting

### Service Won't Start

```bash
# Check logs
sudo journalctl -u egide -f

# Check permissions
ls -la /var/lib/egide
```

### Permission Denied

```bash
sudo chown -R egide:egide /var/lib/egide
```

### Port Already in Use

```bash
# Find process using port
sudo lsof -i :8200

# Stop the other process, or change EGIDE_BIND_ADDRESS in the unit
```

## Next Steps

- [Production Checklist](./production-checklist.md)
- [Backup & Recovery](../guides/backup.md)
- [High Availability](../design/high-availability.md) (design proposal, not implemented)
