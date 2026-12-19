# <img src="design/elevate.svg" width="40" alt=""> Pocket ID Elevator

A single-instance Rust service for temporary Pocket ID v3 admin access. It uses server-rendered forms, a server-side session and SQLite. The admin role and named Pocket ID group roles each support optional approvals and separate WebAuthn passkeys.

**Use a disposable staging instance first.** On startup and every minute, the worker demotes every admin outside the permanent list who lacks a current eligible grant. It also runs after grant changes. It never restores permanent admins. If any listed account is missing, disabled or no longer an admin, reconciliation stops, including expiry. Investigate health failures immediately.

## Try it locally with Docker Compose

This isolated demo starts Pocket ID 3.2.0, Elevator and Caddy on `127.0.0.1:8443`. Use a recent Docker Compose plugin, Chrome and a POSIX shell. Run from the repository root.

```sh
docker compose up -d --build --wait
demo/open.sh daily
```

The launcher opens a one-time Pocket ID sign-in in a dedicated Chrome profile. Sign in, register a **demo** passkey, then open [Elevator](https://elevator.localhost:8443) in that same profile. Choose **pocket-id-admin**, enter a reason and verify with Pocket ID. Check the change in [Pocket ID](https://id.localhost:8443), then click **End now** in Elevator.

To try approval, choose **library** and enroll a separate Elevator passkey. Submit a request. Run `demo/open.sh rootuser` in another terminal for the permanent admin's separate Chrome profile. Sign in, register the Pocket ID passkey, open Elevator, choose **library**, enroll a separate Elevator passkey and approve. Return to the daily profile, refresh and activate. The demo manages the `librarians` group. It doesn't include a downstream application.

- The launcher verifies Caddy's current certificates inside Docker and passes their public key fingerprints to the dedicated browser profile. It doesn't change your computer's trust store. Ordinary browser profiles will warn about the demo CA. Use `CHROME=/path/to/chromium demo/open.sh daily` to select another executable. Close the demo profile before relaunching after certificate rotation.
- On subsequent visits, use the same profile and passkey. The launcher generates a new one-time sign-in link on each run. Treat links as credentials. Anyone with local Docker access can sign in as either demo user.
- The demo generates its secrets automatically. Data and credentials persist in project-specific Docker volumes. Edit [demo/policy.yaml.in](demo/policy.yaml.in) to experiment, then run `docker compose down` and start again. Leave the root placeholder intact. Seeding runs once and preserves changes to directory membership.
- Stop with `docker compose down`. To **erase all demo data**, including the CA, accounts, passkeys in the server database and audit history, use `docker compose down -v`. Browser profiles in `~/.cache/pocket-id-elevator-demo/` and any credentials saved by the OS are separate.
- Keep this setup local. It enables a bootstrap API key and a demo admin. Do not expose it or connect it to a real directory.

### Test the running stack

```sh
docker compose run --rm smoke
```

The Docker-only smoke test checks app icons, client logos, readiness, the HTTPS trust chain, OIDC discovery and login redirects for both roles. For a full browser test on macOS or Linux, install Python 3, Node.js and Chrome.

```sh
npm install --no-save --package-lock=false playwright-core@1.66.1
python3 demo/browser.py
```

This creates a temporary user, exercises passkey sign-in, promotion, End now and panic in headless Chrome, then deletes the test user. Audit records remain. Allow about 90 seconds. The tests below using `test-pocket-id.py` run against their own disposable instance.

## Setup for an existing Pocket ID instance

1. Keep a working break-glass admin on a hardware key. Copy [policy.example.yaml](policy.example.yaml) to `policy.yaml`. List **all** permanent admins by canonical user UUID. Eligibility is the union of user IDs and Pocket ID group names. Choose a default of 15, 30 or 60 minutes within the maximum. Set a whole-second freshness limit of 1–300 seconds. Protect policy changes with review and restart after changes.
2. Create a confidential OIDC client with authorization code flow, PKCE, **Requires re-authentication** and the exact callback `https://elevator.example.org/callback`. Require passkey authentication in Pocket ID. The app checks signed ID tokens, nonce and fresh `auth_time`, which alone cannot identify the authentication method. Ensure OIDC subjects equal Pocket ID user IDs. Keep clocks synchronized.
3. Create a separate client credentials client acting as itself. Pocket ID v3.2.0 requires Users Read (`users:read`), Users Write (`users:write`) and Admin access (`admin-access:write`). Verify user listing including groups, admin PATCH and DELETE of user sessions in staging. Check any 403 required scopes before adding permissions. Treat the service credential as full administrative access. See the [Pocket ID API guide](https://pocket-id.org/docs/api) and [endpoint reference](https://pocket-id.org/docs/api/endpoints).
4. Inject the following environment variables from deployment configuration and a secret manager. Keep secrets outside git and the image.

| Variable | Value |
|---|---|
| ISSUER | Pocket ID HTTPS origin without trailing slash |
| ORIGIN | Elevator HTTPS origin without trailing slash |
| CLIENT_ID, CLIENT_SECRET | Interactive client |
| SERVICE_ID, SERVICE_SECRET | Service client |
| POLICY | Defaults to policy.yaml locally |
| DATABASE_URL | Defaults to sqlite://elevator.db?mode=rwc locally |
| BIND | Defaults to 127.0.0.1:8080 locally |

Run `cargo run --locked` behind a TLS reverse proxy. Alternatively build with `docker build -t pocket-id-elevator .` and run with the six required variables exported.

```sh
docker run -d --name elevator --restart unless-stopped \
  -p 127.0.0.1:8080:8080 -v elevator-data:/data \
  -v "$PWD/policy.yaml:/config/policy.yaml:ro" \
  -e ISSUER -e ORIGIN -e CLIENT_ID -e CLIENT_SECRET \
  -e SERVICE_ID -e SERVICE_SECRET pocket-id-elevator
```

For a matching Pocket ID client logo, upload [Elevate PNG](design/icons/elevate-512.png) to the client in Pocket ID. The demo sets this logo automatically for both clients when missing.

Use one replica, persistent SQLite storage writable by UID 65532 and consistent backups. Restoring an old database can restore revoked grants. Review grants before restarting. Restrict admin API reachability to trusted systems. Disable callback query logging at the proxy. Rate-limit by source at the proxy in addition to the application-wide limits. Keep port 9090 private on loopback. Monitor /health and /metrics there and independently alert on unexpected long-lived admins.

## Verification and limits

Run `cargo test --locked` and `cargo clippy --locked --all-targets -- -D warnings`. The mock API test binds loopback.

In staging, sign in, request 15 minutes with a reason, verify a new passkey challenge, and confirm the admin flag from another session. Test End now, restart across expiry, remove eligibility, and test emergency sign-out on a disposable account. Verify other sessions and grants are revoked. Check audit events as a permanent admin. Other accounts see only their own history.

Elevator sets the `__Host-elevator` session cookie with `Secure`, `HttpOnly` and `SameSite=Lax`. This lets the browser send the cookie on Pocket ID's top-level GET redirect to `/callback`, even across sites. After sign-in or step-up, Elevator validates the session-bound OIDC flow and returns directly to the selected role. A callback can complete a pending action only after the state, PKCE, ID token, nonce, authentication freshness and identity checks pass.

External links can open an authenticated dashboard or prefill a draft. They cannot submit a request. Keep dashboard actions on CSRF-protected POST routes and review new GET handlers for unintended changes to access.

Sessions are held in memory and disappear on restart. Grant times are UTC. The dashboard shows recorded grants, which may temporarily differ from Pocket ID. Expiry is enforced on the next successful reconciliation. Downtime or API failures extend actual access. Failed emergency session revocation needs manual follow-up. Demotion cannot undo actions taken while elevated or remove credentials created during that window.

### Request access from a terminal

Install the client on your workstation with `cargo install --locked --path . --bin elevate`. The client needs only the public elevator origin and your browser.

```sh
export ELEVATOR_URL=https://elevator.example.org
elevate 30m "Rotate client secret"
elevate --role library 3h "Update catalog"
```

The CLI opens a draft for review in your default browser. Complete authentication and any approvals there. A successful command means the browser opened. It does not confirm access. To print a link instead, place `--print-url` before the other arguments.

The reason travels in the URL fragment. The launcher clears the fragment before sign-in and keeps the draft in tab session storage for up to five minutes of validity. Reasons can appear in shell history and printed links, and are recorded in the audit log after submission. Never include secrets. Browser handoff requires JavaScript and session storage.

Run `python3 test-pocket-id.py` with Docker and port 19411 available for an isolated Pocket ID v3.2.0 test. It provisions disposable accounts and a service client, tests discovery, group eligibility, promotion, simulated expiry, permanent admin protection and the session deletion response, then stops the container. It bypasses interactive login and does not create a browser session.

### Browser integration

Install Google Chrome, Node.js and `playwright-core` (tested with 1.66.1). Run the following in a disposable development environment.

```sh
npm install --no-save --package-lock=false playwright-core@1.66.1
BROWSER_TEST=1 python3 test-pocket-id.py
```

The test uses localhost ports 19411 and 19412 and a fresh Chrome profile with a virtual authenticator. It enrolls a passkey, signs in, verifies access in the existing Pocket ID session before and after elevation and End now, waits 65 seconds between elevations, then checks emergency sign-out. Only the test fixture permits HTTP loopback origins. Production still requires HTTPS.

### Independent overdue-admin check

Run `pocket-id-elevator check-admins` every minute on a separate host or scheduler. Alert on nonzero exit **and missed runs**. This command only reads Pocket ID. Give it the same read-only policy and ISSUER, a separate client with only Users Read via MONITOR_ID and MONITOR_SECRET, and its own persistent MONITOR_DATABASE_URL (for example `sqlite:///data/observations.db?mode=rwc`). It needs no web or elevator service credentials. Do not share the elevator database.

The first successful observation starts the clock. Each successful poll clears users who are no longer temporary admins. When a user has been observed as admin for longer than the configured maximum, the command logs their ID and exits unsuccessfully until cleared. Missing permanent admins and API failures also fail the check. Activity between polls is invisible, so adjacent grants can trigger an alert and pre-existing access can take a full maximum duration to detect.

### Optional approval

Uncomment the approval block in policy.example.yaml. Approvers can be selected by groups or user IDs. Quorum must be reachable without the requester. The documented single-approver exception allows the sole approver to elevate with step-up alone. Restrict changes to approver membership accordingly.

The dashboard lists outstanding requests for eligible reviewers. Refresh to see changes. Each decision requires fresh authentication using the role’s step-up method. A rejection closes the request. To change the reason or duration, cancel and resubmit. The requester activates an approved request with another fresh check before the original timeout. The grant clock starts on activation. Current membership is checked again when counting votes.

### Separate passkeys

Set the role's `step_up.method` to `separate-passkey` and restart. Use a dedicated HTTPS hostname distinct from Pocket ID. The hostname is the WebAuthn relying party ID. Changing it requires re-enrollment. Use a modern browser with WebAuthn JSON conversion support. Pocket ID still authenticates dashboard sessions. The separate key verifies requests, votes and activation.

Eligible users and reviewers should enroll immediately after signing in. The first registration trusts the fresh Pocket ID session. Anyone controlling that sign-in could enroll first. Additional registrations and removals require a current key. Add security key requests a cross-platform authenticator, without hardware attestation. Regular passkeys may sync across devices. The last credential cannot be removed through the UI.

To reset a user, include this top-level entry with their UUID and a current UTC timestamp, then restart.

```yaml
passkey_resets:
  - user: "22222222-2222-4222-8222-222222222222"
    requested: 2026-12-18T10:00:00Z
```

Future entries and entries 24 hours old or older are ignored. SQLite records applied user/timestamp pairs. Under separate-passkey policy a reset also revokes the user's current grant and cancels open requests they submitted or voted on. Remove completed entries in the next policy review. Back up the database securely.

Run `BROWSER_TEST=v2 python3 test-pocket-id.py` for two-user browser integration with virtual authenticators. The loopback fixture uses two ports on localhost. Use separate hostnames in deployment.

Changes to the role or permanent admin list close pending and approved requests on restart. Submit a new request under the revised rules. Restarting with identical policy preserves open requests until their deadline.

### Group roles and v3 upgrades

Back up SQLite before the first v3 start. The automatic migration assigns older grants and requests to `pocket-id-admin`. Keep that role and the permanent admin list configured. Adding roles changes the policy and closes open approval requests. Restore the backup before rolling back to v2.

1. Create a dedicated empty target group in Pocket ID. Avoid LDAP-managed groups. Give the service client Groups Read and Groups Write (`groups:read` and `groups:write`) in addition to its existing scopes.
2. Uncomment the `library` example under `roles`, customize group names and restart. Use a distinct target for each role. No target may also be an eligibility or approval group, even for another role. Group names use the Pocket ID name field. Role keys accept letters, digits, dots, underscores and hyphens.
3. Choose a role in the dashboard. Each role has independent eligibility, approval and step-up rules. Group durations include the default and maximum in whole minutes, plus 15, 30 and 60 minutes where allowed. End now affects the selected role. Emergency sign-out ends all roles.

The elevator owns **all membership** of each managed group. On first adoption it refuses nonempty targets. SQLite records the Pocket ID group ID so restarts can resume active grants. Reconciliation removes manual additions. Removing a role or changing its target clears the old managed group and revokes its grants at startup. Keep the old group and service permissions available until cleanup succeeds. Missing groups, renamed targets, missing permissions or invalid policy can prevent startup. Check health and access directly after every change.

**Downstream logout is application-specific.** Removing membership changes Pocket ID. An app that caches claims may continue granting access until its next token refresh or sign-in. Use short sessions and verify that each downstream app rechecks membership. The independent admin monitor only checks the Pocket ID admin flag.
