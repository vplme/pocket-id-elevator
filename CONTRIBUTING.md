# Contributing

## Local checks

Use disposable Pocket ID instances for all tests. Run `cargo fmt --check` before committing.

Run `cargo test --locked` and `cargo clippy --locked --all-targets -- -D warnings`. The mock API test binds loopback.

## Test the running stack

```sh
docker compose run --rm smoke
```

The Docker-only smoke test checks app icons, client logos, readiness, the HTTPS trust chain, OIDC discovery and login redirects for both roles. For a full browser test on macOS or Linux, install Python 3, Node.js and Chrome.

```sh
npm install --no-save --package-lock=false playwright-core@1.66.1
python3 demo/browser.py
```

This creates a temporary user, exercises passkey sign-in, promotion, End now and panic in headless Chrome, then deletes the test user. Audit records remain. Allow about 90 seconds. The integration tests using `test-pocket-id.py` run against their own disposable instance.

## API integration

Run `python3 test-pocket-id.py` with Docker and port 19411 available for an isolated Pocket ID v3.2.0 test. It provisions disposable accounts and a service client, tests discovery, group eligibility, promotion, simulated expiry, permanent admin protection and the session deletion response, then stops the container. It bypasses interactive login and does not create a browser session.

## Browser integration

Install Google Chrome, Node.js and `playwright-core` (tested with 1.66.1). Run the following in a disposable development environment.

```sh
npm install --no-save --package-lock=false playwright-core@1.66.1
BROWSER_TEST=1 python3 test-pocket-id.py
```

The test uses localhost ports 19411 and 19412 and a fresh Chrome profile with a virtual authenticator. It enrolls a passkey, signs in, verifies access in the existing Pocket ID session before and after elevation and End now, waits 65 seconds between elevations, then checks emergency sign-out. Only the test fixture permits HTTP loopback origins. Production still requires HTTPS.

Run `BROWSER_TEST=v2 python3 test-pocket-id.py` for two-user browser integration with virtual authenticators. The loopback fixture uses two ports on localhost. Use separate hostnames in deployment.

## Commits and pull requests

Every commit and PR title must follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/). Repository admins can push directly to `main`. Everyone else uses squash-merged PRs. CI checks the PR title, which becomes the commit subject. The PR description becomes the commit body. Check each subject with `scripts/release.sh check-title "<subject>"`.

See [Releases](RELEASES.md) for how commit subjects affect versioning.
