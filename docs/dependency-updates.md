# Dependency updates

## Dependabot

`.github/dependabot.yml` opens **one grouped pull request a week** (`minor-and-patch`) for minor and patch updates of the workspace's cargo dependencies, prefixed `chore(deps)` and labelled `dependencies`. It runs the CI matrix once per week instead of once per crate.

Semver-major bumps are **ignored** by Dependabot, because they're the ones that can raise the MSRV or need code changes. The GitHub Actions ecosystem is configured separately and is unaffected, so it stays compatible with pinning actions to commit SHAs.

## Major versions, by hand

Review majors deliberately, about once a quarter:

1. Bump the requirement in `Cargo.toml` (`[workspace.dependencies]` for shared crates).
2. Run `cargo update -p <crate>` and commit the updated `Cargo.lock`.
3. Check the declared MSRV (`rust-version = "1.74"`):

   ```bash
   cargo +1.74 check --locked --workspace
   ```

   This is the `MSRV (1.74)` CI job. If the new major needs a newer Rust, raise `rust-version` in the same pull request and say so in its description.
4. Run the full suite: `cargo test --locked --workspace`.

## `--locked` in CI

Every cargo command in `ci.yml` passes `--locked`. A `Cargo.toml` change without the matching `Cargo.lock` fails the **Cargo.lock is up to date** step, which says how to fix it, instead of CI silently resolving new versions and leaving the committed lockfile stale. To fix it locally:

```bash
cargo update --workspace   # or any cargo build, without --locked
git add Cargo.lock
```

## Fixture crates

The crates under `test-contracts/` are excluded from the workspace and keep no lockfile (see `.gitignore`). They pin `soroban-sdk` exactly (`soroban-sdk = "=22.0.0"`), so they all build against the same SDK version without a lockfile.
