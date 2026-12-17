# Installation

This guide covers the different ways to install Egide.

## Requirements

- **Operating System**: Linux (recommended), macOS, or Windows
- **Architecture**: x86_64 (AMD64)
- **Memory**: Minimum 128 MB, recommended 512 MB
- **Disk**: Minimum 100 MB for binaries

## Docker (Recommended)

The easiest way to run Egide is using Docker:

```bash
docker run -d \
  --name egide \
  -p 127.0.0.1:8200:8200 \
  -v egide-data:/var/lib/egide \
  nubster/egide:latest
```

The published image is a release build. It always starts sealed and refuses dev mode by design: initialize and unseal it with the CLI or the REST API (see the [Quick Start](quick-start.md)).

> **Initialize before you expose.** The examples on this page publish the port on the loopback interface only, because traffic is still cleartext until encrypted transport ships and initialization requires a bootstrap token. Initialize and unseal from the host before exposing Egide to other machines. See the [bootstrap trust boundary](../security/model.md#bootstrap-trust-boundary).

## Docker Compose

Create a `docker-compose.yml`:

```yaml
services:
  egide:
    image: nubster/egide:latest
    ports:
      - "127.0.0.1:8200:8200"
    volumes:
      - egide-data:/var/lib/egide
    environment:
      - EGIDE_DATA_DIR=/var/lib/egide
    restart: unless-stopped

volumes:
  egide-data:
```

Then run:

```bash
docker compose up -d
```

## Build from Source

Egide publishes no prebuilt binaries yet. Signed release artifacts are planned for 0.5.0.

### Prerequisites

- Rust 1.94 or later
- `protoc`, the Protocol Buffers compiler (`protobuf-compiler` on Debian and Ubuntu)
- Git

### Build

```bash
git clone https://github.com/nubster-opensources/egide.git
cd egide
git checkout v0.1.0   # build a tagged release, not main
cargo build --release -p egide-server -p egide-cli --locked
```

Binaries will be available in `target/release/`:
- `egide-server`: the server binary
- `egide`: the CLI tool

### Install

```bash
sudo cp target/release/egide-server /usr/local/bin/
sudo cp target/release/egide /usr/local/bin/
```

### Development Mode

For local development against a debug build (not the published Docker image, which is always a release build), dev mode auto-unseals with the master key stored in cleartext. It requires an explicit opt-in and is refused entirely in release builds:

```bash
EGIDE_UNSAFE_DEV_MODE=1 cargo run -p egide-server -- --dev
```

Never set `EGIDE_UNSAFE_DEV_MODE` outside local development.

## Next Steps

- [Quick Start](quick-start.md): Initialize and start using Egide
- [Configuration](configuration.md): Configure Egide for your environment
