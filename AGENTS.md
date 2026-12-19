# AGENTS.md

- Keep the implementation small, server-rendered and easy to audit.
- Preserve fresh authentication, approval rules, automatic expiry and break-glass access.
- Test against disposable Pocket ID instances, never production.
- Run `cargo fmt --check`, `cargo clippy` and `cargo test` before committing.
- Make small, focused commits with descriptive messages.
- Update README.md for configuration or behavior changes and ARCHITECTURE.md for design changes.

## Pull requests and releases

PRs are squash-merged: the **PR title** becomes the commit's subject on `main` and decides the next nightly release, so it must be a Conventional Commits subject; the `PR title` workflow rejects anything else. The PR description becomes the commit's body, so the reasoning that should survive in `git log` goes there; branch commits are free-form and do not reach `main`.

- `feat:` new behaviour users notice (minor), `fix:` / `perf:` (patch).
- `!` before the colon for a breaking change (`feat!:`), such as a removed or renamed setting or policy field, a changed API, or a SQLite migration that cannot be undone.
- `docs:`, `test:`, `ci:`, `build:`, `chore:`, `refactor:` release nothing.

The version and notes come from git-cliff (`cliff.toml`) through `scripts/release.sh`; see the Releases section of the README.
