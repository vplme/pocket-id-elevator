# AGENTS.md

- Keep the implementation small, server-rendered and easy to audit.
- Preserve fresh authentication, approval rules, automatic expiry and break-glass access.
- Test against disposable Pocket ID instances, never production.
- Run `cargo fmt --check`, `cargo clippy` and `cargo test` before committing.
- Make small, focused commits with descriptive messages.
- Update README.md for configuration or behavior changes and ARCHITECTURE.md for design changes.
