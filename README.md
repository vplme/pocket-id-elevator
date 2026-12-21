# <img src="design/elevate.svg" width="40" alt=""> Pocket ID Elevator

Pocket ID Elevator grants temporary admin access and group membership in Pocket ID v3. Each role can require approvals and a separate passkey. Users verify their identity with Pocket ID before activating access. A worker checks for expired grants every minute and revokes access when it can reach Pocket ID.

## Try it locally with Docker Compose

This isolated demo starts Pocket ID 3.2.0, Elevator and Caddy on `127.0.0.1:8443`. Use a recent Docker Compose plugin, Chrome and a POSIX shell. Run from the repository root.

```sh
docker compose up -d --build --wait
demo/open.sh daily
```

The launcher opens a one-time Pocket ID sign-in in a dedicated Chrome profile. Sign in, register a **demo** passkey, then open [Elevator](https://elevator.localhost:8443) in that same profile. Choose **Pocket ID Admin**, enter a reason and verify with Pocket ID. Check the change in [Pocket ID](https://id.localhost:8443), then click **End now** in Elevator.

For demos created before SQLx migration tracking was introduced, follow the reset instructions in the [demo guide](DEMO.md) before starting. See that guide for approvals, credentials and cleanup. Keep the demo local and separate from real directories.

## Install with Docker Compose

Use this setup for an existing Pocket ID v3 instance. The repository's own `compose.yaml` starts the local demo.

**Use a disposable staging instance first.** On startup and every minute, the worker demotes every admin outside the permanent list who lacks a current eligible grant. It also runs after grant changes. It never restores permanent admins. If any listed account is missing, disabled or no longer an admin, reconciliation stops, including expiry. Investigate health failures immediately.

1. Follow [INSTALL.md](INSTALL.md) to prepare `policy.yaml` and register both clients **before starting Elevator**.
2. In a separate deployment directory, put `policy.yaml` alongside the two files below.
3. Configure a TLS reverse proxy on the same host to forward `https://elevator.example.org` to `http://127.0.0.1:8080`. Follow the [proxy and monitoring checklist](INSTALL.md#4-prepare-the-host-and-proxy).

### compose.yaml

The published image targets Linux AMD64. Replace `latest` with a [release version](RELEASES.md) to pin upgrades.

```yaml
services:
  elevator:
    image: ghcr.io/vplme/pocket-id-elevator:latest
    restart: unless-stopped
    env_file:
      - ./elevator.env
    environment:
      INTERNAL_BIND: "0.0.0.0:9090"
    ports:
      - "127.0.0.1:8080:8080"
      - "127.0.0.1:9090:9090"
    volumes:
      - elevator-data:/data
      - ./policy.yaml:/config/policy.yaml:ro

volumes:
  elevator-data:
```

### elevator.env

Replace both example origins and all four credentials. Omit trailing slashes. Keep this file out of Git and restrict access to the deployment account. You can also supply the values through your secret manager.

```dotenv
ISSUER=https://id.example.org
ORIGIN=https://elevator.example.org
CLIENT_ID='replace-with-elevator-client-id'
CLIENT_SECRET='replace-with-elevator-client-secret'
SERVICE_ID='replace-with-service-client-id'
SERVICE_SECRET='replace-with-service-client-secret'
```

### Start and verify

Run these commands from the deployment directory.

```sh
chmod 600 elevator.env
docker compose config --quiet
docker compose up -d
docker compose ps
curl -fsS http://127.0.0.1:9090/health
```

If the health check fails, inspect `docker compose logs elevator`. Complete the [staging checks](INSTALL.md#5-verify-in-staging) before rollout. See [INSTALL.md](INSTALL.md#configuration-reference) for all settings and alternatives to Compose.

Run `pocket-id-elevator --help` for server commands or `elevate --help` for browser request options. Both accept `--version` without configuration.

## Documentation

- [Terminal client](USAGE.md)
- [Approvals, separate passkeys and group roles](INSTALL.md#role-configuration)
- [SQLite upgrades and backups](INSTALL.md#sqlite-upgrades-and-backups)
- [Verification and monitoring](INSTALL.md#verification-and-limits)
- [Architecture and expiry guarantees](ARCHITECTURE.md)
- [Contributing and testing](CONTRIBUTING.md)
- [Releases](RELEASES.md)
