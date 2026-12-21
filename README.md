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

## Install with Pocket ID v3

**Use a disposable staging instance first.** On startup and every minute, the worker demotes every admin outside the permanent list who lacks a current eligible grant. It also runs after grant changes. It never restores permanent admins. If any listed account is missing, disabled or no longer an admin, reconciliation stops, including expiry. Investigate health failures immediately.

Keep a working break-glass admin on a hardware key. Follow the [installation guide](INSTALL.md) to configure the [policy](policy.example.yaml), register the browser and service clients, and run Elevator behind a TLS reverse proxy using Docker or Cargo.

Run `pocket-id-elevator --help` for server commands or `elevate --help` for browser request options. Both accept `--version` without configuration.

## Documentation

- [Terminal client](USAGE.md)
- [Approvals, separate passkeys and group roles](INSTALL.md#role-configuration)
- [SQLite upgrades and backups](INSTALL.md#sqlite-upgrades-and-backups)
- [Verification and monitoring](INSTALL.md#verification-and-limits)
- [Architecture and expiry guarantees](ARCHITECTURE.md)
- [Contributing and testing](CONTRIBUTING.md)
- [Releases](RELEASES.md)
