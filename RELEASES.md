# Releases

Releases are cut automatically from `main`, at most once a night (03:17 UTC), when a commit since the last release calls for one. A release runs CI on that commit, pushes the `linux/amd64` image `ghcr.io/vplme/pocket-id-elevator` tagged `X.Y.Z`, `X.Y` and `latest`, and creates a GitHub release with notes grouped into breaking changes, features and fixes, written by [git-cliff](https://git-cliff.org) (`cliff.toml`). The release version is passed into the build as `APP_VERSION` (`build.rs`); `Cargo.toml` is not bumped.

See [Contributing](CONTRIBUTING.md#commits-and-pull-requests) for commit and PR title requirements.

The release job reads commits on `main`. A `BREAKING CHANGE:` line in a commit body also counts as a breaking change.

| Commit subject | Release |
| --- | --- |
| `feat: …`, `feat(scope): …` | minor (0.4.0 → 0.5.0) |
| `fix: …`, `perf: …`, `revert: …` | patch (0.4.0 → 0.4.1) |
| `feat!: …` (any type with `!`) | major; minor while the version is 0.x |
| `docs:`, `test:`, `ci:`, `build:`, `chore:`, `refactor:`, `style:` | none on its own |

`scripts/release.sh next` prints what the next release would be (needs git-cliff, e.g. `pipx install git-cliff`). To release sooner or force a bump, run the **Release** workflow by hand; pushing a `vX.Y.Z` tag also releases that tag. Before any `vX.Y.Z` tag exists, the first run releases `initial_tag` from `cliff.toml` (v0.1.0, matching `Cargo.toml`).
