# Pocket ID Elevator architecture

Elevator runs as a single Rust process. Axum serves HTML forms rendered with Askama. A Tokio worker applies grants to Pocket ID. Both use the same SQLite database and share a lock that serializes grant changes and reconciliation. Run one replica because the lock is local to the process.

## Sign-in and step-up

Elevator uses two Pocket ID clients. In the demo, **Elevator** (`elevator-web`) signs users in through OpenID Connect. **Elevator Service** (`elevator-service`) acts as itself to read the directory, change admin rights, manage groups and revoke sessions. This lets the worker remove expired privileges even after the user signs out.

The service uses the [OAuth 2.0 client credentials grant](https://pocket-id.org/docs/api#use-oauth-for-a-service). It authenticates to `POST {ISSUER}/api/oidc/token` with HTTP Basic using `SERVICE_ID` and `SERVICE_SECRET`, requesting `grant_type=client_credentials` and `resource={ISSUER}/api`. It sends the resulting short-lived bearer token to `{ISSUER}/api/admin/` endpoints. The service caches tokens until 30 seconds before expiry when a lifetime is supplied. The secret and token stay on the server. Only the demo setup and test scripts use the static bootstrap API key.

Login and action starts use separate per-IP and global minute counters. End now, panic and logout bypass both limits.

The browser holds a `__Host-elevator` session cookie with `Secure`, `HttpOnly` and `SameSite=Lax`. Lax lets the browser send the cookie on Pocket ID’s top-level GET redirect to `/callback`, even across sites. The server keeps sessions and pending authentication flows in memory. Restarting clears them.

The callback checks session-bound state, exchanges the code using PKCE, and validates the signed ID token, nonce and `auth_time`. A pending action also requires the same user who started it. The browser then returns to the selected role. Freshness alone cannot identify the sign-in method, so the interactive client must require passkey re-authentication.

Roles can instead require a separate WebAuthn passkey for requests, votes and activation. Pocket ID still authenticates the dashboard session. First enrollment trusts a fresh sign-in. Later additions and removals require an existing separate passkey. The last key can only be removed by a policy reset.

## From request to grant

1. The dashboard limits policy details to eligible users, approvers and permanent admins. It reads the selected role’s policy and current directory membership. The optional `display_name` is excluded from serialized approval rules. URLs, grants and audit records use the role key. External links can open the dashboard or prefill a draft. Dashboard actions require a CSRF-protected POST.
2. The CLI puts the role, duration and reason in a URL fragment. The launcher clears the fragment before sign-in and keeps the draft in tab session storage. The dashboard accepts drafts for five minutes. The user reviews and submits the form.
3. After step-up, Elevator checks eligibility and duration. Without approval, the request becomes a grant immediately. With approval, insufficient quorum excluding the requester blocks the request but does not stop reconciliation when total quorum is reachable.
4. Otherwise, each vote covers the stored role, duration and reason. Only distinct eligible reviewers other than the requester count. A rejection closes the request. After quorum, the requester must verify again before the original deadline. The grant clock starts on activation.

SQLite persists requests, votes, grants, audit events, passkey records, applied resets and managed group IDs. Grant times are UTC. On restart, changes to the role configuration or permanent admin list close pending and approved requests. Identical rules preserve them until their deadline.

SQLite stores the latest emergency sign-out and passkey reset times per user and the latest End now time per user and role. Each cutoff commits with the corresponding audit event. Removing audit history cannot reopen an invalidated flow.

The service and independent monitor each use a pool of up to four SQLite connections with foreign keys enabled, full synchronization and a five-second busy timeout. They preserve the database journal mode. Only the service runs schema migrations. SQLx embeds the numbered SQL files in `migrations/` at build time, applies pending migrations in order, and records their versions and checksums in `_sqlx_migrations`. Each migration is transactional. Never edit an applied migration; add a new numbered file instead.

Audit rows have an integer ID for insertion order, an event category and an optional role. Migrated history retains its original messages under the `legacy` category. The dashboard reads the latest 100 events across all users for permanent admins and limits other users to their own events.

## Reconciliation and expiry

Directory reads request 100 users per page sorted by username. Changing totals, missing intermediate pages, duplicate IDs and incomplete counts abort the scan before grant changes. Offset pagination cannot guarantee a snapshot during concurrent edits.

The worker compares active, eligible grants with Pocket ID at startup, every minute and after grant changes. The dashboard shows both recorded grants and observed access because they can differ between runs.

- **Admin rights.** The worker changes `isAdmin` for users outside the permanent list. It never restores permanent admins. If a listed account is missing, disabled or no longer an admin, reconciliation stops for all roles.
- **Group roles.** Elevator adopts only empty, dedicated groups and tracks their Pocket ID IDs across restarts. It replaces membership with the current grantees, removing manual additions. Renaming a key retires its grants and syncs the same group under the new key. Active grant retirements commit with individual policy revocation events. Expired grants retain normal expiry handling. Retiring a role or changing its target clears the old group and revokes its grants at startup.
- **Revocation.** End now affects the selected role. Emergency sign-out ends all of the user’s roles and separately requests session revocation from Pocket ID. Demotion cannot undo actions taken or credentials created while elevated.

Expiry takes effect on the next successful reconciliation. Downtime, failed startup checks or API errors can extend actual access. Downstream apps may retain cached group claims until they refresh tokens or require another sign-in.

## Independent monitoring

The read-only `check-admins` command uses separate credentials and its own database. It records when it first observes each temporary admin and clears that observation when a successful poll no longer finds the user elevated. It logs overdue user IDs and exits unsuccessfully when observed access exceeds the admin role’s maximum. Missing permanent admins and API failures also fail the check.

The monitor cannot see changes between polls. Adjacent grants can trigger an alert, and pre-existing access can take a full maximum duration to detect. It checks only the admin flag. An external scheduler must alert on failures and missed runs.

See [Installation](INSTALL.md) for deployment and configuration and [Contributing](CONTRIBUTING.md) for testing.

Sign-in requests the `profile` scope and keeps the ID token's standard `picture` claim in the session for the account avatar. The browser loads it directly, and the content security policy allows images only from Elevator and the issuer. The username initial shows if the claim is missing or the picture cannot load.

Dashboard directory data can lag by five seconds. Authorization and reconciliation read the directory directly.
