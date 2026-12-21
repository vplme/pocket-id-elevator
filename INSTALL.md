# Install Pocket ID Elevator

These steps use the English labels in Pocket ID v3.2.0. Replace `https://elevator.example.org` everywhere with your public Elevator origin. Start with a disposable Pocket ID instance.

## 1. Prepare the access policy

**Use a disposable staging instance first.** On startup and every minute, the worker demotes every admin outside the permanent list who lacks a current eligible grant. It also runs after grant changes. It never restores permanent admins. If any listed account is missing, disabled or no longer an admin, reconciliation stops, including expiry. Investigate health failures immediately.

- Test a break-glass admin account with a hardware key.
- Copy [policy.example.yaml](policy.example.yaml) to `policy.yaml` in your deployment directory.
- Replace the placeholder under `permanent_admins` with the canonical user UUID of each permanent admin, including the break-glass account.
- For each role, set `eligible.users` or `eligible.groups` to match your directory. A match in either list grants eligibility.
- Set `duration.default` to `15m`, `30m` or `60m`, within `duration.max`.
- Set `step_up.max_age` to a whole number of seconds from 1 to 300. The example uses `5m` (300 seconds).
- Optionally set `display_name`. It defaults to the role key. Changing it preserves URLs and pending approvals.
- Review policy changes before applying them. Restart Elevator after changes.

## 2. Create the sign-in client

In Pocket ID, open **Clients** and select **Add client**. Elevator uses the OIDC authorization code flow.

- **Name** — `Elevator`
- **Client type** — **Confidential**
- **Callback URL** — `https://elevator.example.org/callback` (exact match, no wildcard)

After creating the client, check its settings.

- **PKCE** — enable.
- **Requires re-authentication** — enable.
- **Launch URL** — `https://elevator.example.org`
- **Client ID** — copy to `CLIENT_ID`.
- **Client secret** — copy to `CLIENT_SECRET`. If none was generated, select **Generate a client secret**.
- Leave Pocket ID admin API permissions unassigned.

Elevator requests the `openid` and `profile` scopes. It uses the `profile` scope's `picture` claim for the account avatar and shows the username initial without it.

Require passkey authentication in Pocket ID. Verify that each OIDC subject matches the user's Pocket ID UUID.

## 3. Create the service client

Select **Clients → Add client** again. Elevator uses this separate OAuth 2.0 client for the client credentials grant. **Protect its secret like a full admin credential.**

- **Name** — `Elevator Service`
- **Client type** — **Confidential**
- **Callback URL** — if required, use `https://elevator.example.org/unused` as in the demo. This client never signs users in.
- **Client ID** — copy to `SERVICE_ID`.
- **Client secret** — copy to `SERVICE_SECRET`. If needed, select **Generate a client secret**.

Under **APIs → Pocket ID**, choose **As itself**. Leave **On behalf of people** empty. Grant these permissions only to the service client.

- **Users → Read** (`users:read`)
- **Users → Write** (`users:write`)
- **Admin access** (`admin-access:write`)

Optionally upload the [Elevate logo](design/icons/elevate-512.png) to both clients.

## 4. Prepare the host and proxy

- Keep the Pocket ID and Elevator clocks synchronized.
- Run one replica with persistent SQLite storage writable by UID 65532. Ensure that UID can read `policy.yaml`.
- Restrict admin API access to trusted systems. Isolate the container network from untrusted peers.
- Terminate HTTPS at the reverse proxy. Forward only the application port (8080).
- Disable query string logging for `/callback`.
- Rate-limit requests by source at the proxy. Elevator also limits starts to 60 per client and 600 overall per minute, separately for login and actions.
- Keep port 9090 on host loopback. Monitor `/health` and `/metrics` and independently alert on unexpected long-lived admins.
- Plan [consistent backups](#sqlite-upgrades-and-backups). Restoring an old database can restore revoked grants. Review grants before restarting.

[Configure and start Elevator with Docker Compose](README.md#install-with-docker-compose).

## 5. Verify in staging

- Open Elevator from Pocket ID and confirm that sign-in requires a passkey.
- Verify that the service can list users with their groups.
- Activate a temporary admin grant for an eligible test user. Confirm the admin change in Pocket ID.
- Let the grant expire. Verify demotion and session deletion.
- Confirm that the break-glass account retains admin access.
- If an API request returns 403, check the required scopes before adding permissions. See the [Pocket ID API guide](https://pocket-id.org/docs/api) and [endpoint reference](https://pocket-id.org/docs/api/endpoints).

## Configuration reference

Keep secrets outside Git and the image. The container sets `BIND`, `POLICY` and `DATABASE_URL` for the ports and mounts in the Compose example.

| Variable | Value |
|---|---|
| ISSUER | Pocket ID HTTPS origin without trailing slash |
| ORIGIN | Elevator HTTPS origin without trailing slash |
| CLIENT_ID, CLIENT_SECRET | OIDC sign-in client (Elevator) |
| SERVICE_ID, SERVICE_SECRET | OAuth 2.0 service client (Elevator Service) |
| POLICY | Defaults to policy.yaml locally |
| DATABASE_URL | Defaults to sqlite://elevator.db?mode=rwc locally |
| BIND | Defaults to 127.0.0.1:8080 locally |
| INTERNAL_BIND | Health and metrics listener, defaults to 127.0.0.1:9090. Never expose beyond the host. |
| TRUSTED_CLIENT_IP_HEADER | Optional, e.g. X-Forwarded-For. Set only behind a trusted proxy that overwrites this header and prevents direct access. The last address is used. Missing or invalid values default to the TCP peer, as does leaving this unset. |

## Run without Compose

Run `cargo run --locked` behind a TLS reverse proxy. Alternatively use a released image, `ghcr.io/vplme/pocket-id-elevator:X.Y.Z` (see [Releases](RELEASES.md)), or build with `docker build -t pocket-id-elevator .`, and run with the six required variables exported. `pocket-id-elevator --version` and `elevate --version` print the release version, or the `Cargo.toml` version for local builds.

```sh
docker run -d --name elevator --restart unless-stopped \
  -e INTERNAL_BIND=0.0.0.0:9090 -p 127.0.0.1:9090:9090 \
  -p 127.0.0.1:8080:8080 -v elevator-data:/data \
  -v "$PWD/policy.yaml:/config/policy.yaml:ro" \
  -e ISSUER -e ORIGIN -e CLIENT_ID -e CLIENT_SECRET \
  -e SERVICE_ID -e SERVICE_SECRET pocket-id-elevator
```

## SQLite upgrades and backups

Before upgrading, stop Elevator and take a consistent snapshot. For example, from the database directory run `sqlite3 elevator.db ".backup 'elevator-before-upgrade.db'"` with a fresh destination name. Keep the backup outside the live volume and protect it like the database. Allow free space for table copies and the transaction journal.

Startup applies pending SQLx migrations, one transaction per migration, and validates previously applied migration checksums. Databases created with the former custom migration runner are not supported; recreate disposable demo installations with a fresh database. Do not delete a database that contains real grants, passkeys or audit history. If a migration fails, inspect a copy before correcting data. To roll back, stop Elevator and restore the matching pre-upgrade backup into a clean directory. Check `PRAGMA integrity_check` for `ok` and `PRAGMA foreign_key_check` for no rows. Review grants, requests and passkeys against changes since the backup before restarting.

Audit and grant history have no automatic retention limit. Monitor volume usage and define a retention period for your deployment. Keep invalidation and applied reset records when archiving history.

## Verification and limits

In staging, sign in, request 15 minutes with a reason, verify a new passkey challenge, and confirm the admin flag from another session. Test End now, restart across expiry, remove eligibility, and test emergency sign-out on a disposable account. Verify other sessions and grants are revoked. Check audit events as a permanent admin. Other accounts see only their own history.

**Expiry depends on successful [reconciliation](ARCHITECTURE.md#reconciliation-and-expiry).** Downtime or API failures can extend access. Inconsistent directory reads interrupt reconciliation until a successful retry. If emergency sign-out reports failure, revoke sessions directly in Pocket ID. Elevator records the failure and ends its own sessions.

### Independent overdue-admin check

Run `pocket-id-elevator check-admins` every minute on a separate host or scheduler. Alert on nonzero exit **and missed runs**. This command only reads Pocket ID. Give it the same read-only policy and ISSUER, a separate client with only Users Read via MONITOR_ID and MONITOR_SECRET, and its own persistent MONITOR_DATABASE_URL (for example `sqlite:///data/observations.db?mode=rwc`). It needs no web or elevator service credentials. Do not share the elevator database.

See [Independent monitoring](ARCHITECTURE.md#independent-monitoring) for how the check measures elapsed time and when it can miss changes.

## Role configuration

### Optional approval

Uncomment the approval block in policy.example.yaml. Only eligible users, role approvers and permanent admins see effective policy details. Approvers can be selected by groups or user IDs. Quorum must be reachable without the requester. If too few other approvers are available, Elevator refuses the request and logs affected role and user IDs at startup. Startup still requires enough total approvers for quorum.

Dashboard directory data may lag by five seconds. Refresh the dashboard to see outstanding requests and decisions. To change the reason or duration, cancel and resubmit. Activate approved requests before the original timeout. See [From request to grant](ARCHITECTURE.md#from-request-to-grant) for voting and activation rules.

### Separate passkeys

Set the role's `step_up.method` to `separate-passkey` and restart. Use a dedicated HTTPS hostname distinct from Pocket ID. The hostname is the WebAuthn relying party ID. Changing it requires re-enrollment. Use a modern browser with WebAuthn JSON conversion support. Pocket ID still authenticates dashboard sessions. The separate key verifies requests, votes and activation.

Eligible users and reviewers should enroll immediately after signing in. Anyone controlling that session could register a key before the intended user. Additional registrations and removals require a current key. Add security key requests a cross-platform authenticator, without hardware attestation. Regular passkeys may sync across devices. The last credential cannot be removed through the UI.

To reset a user, include this top-level entry with their UUID and a current UTC timestamp, then restart.

```yaml
passkey_resets:
  - user: "22222222-2222-4222-8222-222222222222"
    requested: 2026-12-18T10:00:00Z
```

Future entries and entries 24 hours old or older are ignored. SQLite records applied user/timestamp pairs. Under separate-passkey policy a reset also revokes the user's current grant and cancels open requests they submitted or voted on. Remove completed entries in the next policy review. Back up the database securely.

Changes to the role or permanent admin list close pending and approved requests on restart. Submit a new request under the revised rules. Restarting with identical policy preserves open requests until their deadline.

### Group roles

Keep the permanent admin list configured. Adding roles changes the policy and closes open approval requests.

1. Create a dedicated empty target group in Pocket ID. Avoid LDAP-managed groups. Give the service client Groups Read and Groups Write (`groups:read` and `groups:write`) in addition to its existing scopes.
2. Uncomment the `library` example under `roles`, customize group names and restart. Use a distinct target for each role. No target may also be an eligibility or approval group, even for another role. Group names use the Pocket ID name field. Role keys accept letters, digits, dots, underscores and hyphens.
3. Choose a role in the dashboard. Each role has independent eligibility, approval and step-up rules. Group durations include the default and maximum in whole minutes, plus 15, 30 and 60 minutes where allowed. End now cancels access and in-flight requests only for the selected role. Emergency sign-out ends all roles.

The elevator owns **all membership** of each managed group. On first adoption it refuses nonempty targets. It removes manual additions. Renaming a role key revokes its grants and keeps the group under management. Removing a role or changing its target clears the old managed group and revokes its grants at startup. Keep the old group and service permissions available until cleanup succeeds. Missing groups, renamed targets, missing permissions or invalid policy can prevent startup. Check health and access directly after every change.

**Downstream logout is application-specific.** Removing membership changes Pocket ID. An app that caches claims may continue granting access until its next token refresh or sign-in. Use short sessions and verify that each downstream app rechecks membership. The independent admin monitor only checks the Pocket ID admin flag.
