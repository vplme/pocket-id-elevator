# Try it locally with Docker Compose

This isolated demo starts Pocket ID 3.2.0, Elevator and Caddy on `127.0.0.1:8443`. Use a recent Docker Compose plugin, Chrome and a POSIX shell. Run from the repository root.

```sh
docker compose up -d --build --wait
demo/open.sh daily
```

The demo registers two clients in Pocket ID. **Elevator** (`elevator-web`) handles browser sign-in and links to [Elevator](https://elevator.localhost:8443) from Pocket ID. **Elevator Service** (`elevator-service`) uses the OAuth 2.0 client credentials grant to call the Pocket ID API. Only the service client receives admin API permissions.

If your disposable demo predates SQLx migration tracking, reset it first with `docker compose down -v`, then run the startup command above. This erases all demo server data, including accounts, keys, grants and audit history. Do not use this command on a real installation.

When upgrading an existing demo with SQLx migration tracking, the seed script replaces the original `interactive` and `elevator` registrations and their secrets. It preserves accounts, passkeys and group memberships.

The launcher opens a one-time Pocket ID sign-in in a dedicated Chrome profile. Sign in, register a **demo** passkey, then open [Elevator](https://elevator.localhost:8443) in that same profile. Choose **Pocket ID Admin**, enter a reason and verify with Pocket ID. Check the change in [Pocket ID](https://id.localhost:8443), then click **End now** in Elevator.

To try approval, choose **library** and enroll a separate Elevator passkey. Submit a request. Run `demo/open.sh rootuser` in another terminal for the permanent admin's separate Chrome profile. Sign in, register the Pocket ID passkey, open Elevator, choose **library**, enroll a separate Elevator passkey and approve. Return to the daily profile, refresh and activate. The demo manages the `librarians` group. It doesn't include a downstream application.

- The launcher verifies Caddy's current certificates inside Docker and passes their public key fingerprints to the dedicated browser profile. It doesn't change your computer's trust store. Ordinary browser profiles will warn about the demo CA. Use `CHROME=/path/to/chromium demo/open.sh daily` to select another executable. Close the demo profile before relaunching after certificate rotation.
- On subsequent visits, use the same profile and passkey. The launcher generates a new one-time sign-in link on each run. Treat links as credentials. Anyone with local Docker access can sign in as either demo user.
- The demo generates its secrets automatically. Data and credentials persist in project-specific Docker volumes. Edit [demo/policy.yaml.in](demo/policy.yaml.in) to experiment, then run `docker compose down` and start again. Leave the root placeholder intact. Seeding runs once and preserves changes to directory membership.
- Stop with `docker compose down`. To **erase all demo data**, including the CA, accounts, passkeys in the server database and audit history, use `docker compose down -v`. Browser profiles in `~/.cache/pocket-id-elevator-demo/` and any credentials saved by the OS are separate.
- Keep this setup local. It enables a bootstrap API key and a demo admin. Do not expose it or connect it to a real directory.

See [Contributing](CONTRIBUTING.md#test-the-running-stack) for smoke and browser tests.
