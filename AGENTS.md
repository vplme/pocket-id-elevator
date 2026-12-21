# AGENTS.md

- Keep the implementation small, server-rendered and easy to audit.
- Preserve fresh authentication, approval rules, automatic expiry and break-glass access.
- Test against disposable Pocket ID instances, never production.
- Run `cargo fmt --check`, `cargo clippy` and `cargo test` before committing.
- Use Conventional Commits for every commit on every branch and for every PR title. Keep commits small and focused.
- Update README.md for configuration or behavior changes and ARCHITECTURE.md for design changes.

## Pull requests and releases

Repository admins can push directly to `main`. Everyone else must use a PR. Never force-push or delete `main`.

Validate each subject with `scripts/release.sh check-title "<subject>"`. CI checks PR titles only. Squash merges use the PR title and description as the commit subject and body. For direct pushes, each commit on `main` contributes separately to the nightly release.

- `feat:` new behaviour users notice (minor), `fix:` / `perf:` / `revert:` (patch).
- `!` before the colon for a breaking change (`feat!:`), such as a removed or renamed setting or policy field, a changed API, or a SQLite migration that cannot be undone.
- `docs:`, `test:`, `ci:`, `build:`, `chore:`, `refactor:` release nothing.

The version and notes come from git-cliff (`cliff.toml`) through `scripts/release.sh`. See the Releases section of the README.
