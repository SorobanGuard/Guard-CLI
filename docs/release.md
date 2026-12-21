# Release process

Use this checklist when publishing Soroban Guard crates to crates.io.

## Prerequisites

- Confirm the workspace builds and tests pass locally or in CI.
- Confirm `CHANGELOG.md` has an entry for the version being released.
- Confirm you are authenticated to crates.io with `cargo login`.

## Windows packages: Scoop and winget (#1178)

Pushing the `v<version>` tag runs [`.github/workflows/release-windows.yml`](../.github/workflows/release-windows.yml). It:

1. builds `soroban-guard.exe` for `x86_64-pc-windows-msvc` and runs `--version` as a smoke test;
2. uploads `soroban-guard-v<version>-x86_64-pc-windows-msvc.zip` and its `.sha256` to the GitHub release, creating the release if it doesn't exist yet;
3. renders the Scoop and winget manifests for that zip with `packaging/render-windows-manifests.py` and keeps them as the `windows-package-manifests` workflow artifact;
4. submits the winget manifests to `microsoft/winget-pkgs` with `wingetcreate`, but only when the `WINGET_TOKEN` repository secret is set. That secret is a classic personal access token with `public_repo`. Microsoft's validation bot then reviews the submission.

To rerun it for an existing tag, use "Run workflow" with the tag as input.

**Scoop.** [`packaging/scoop/soroban-guard.json`](../packaging/scoop/soroban-guard.json) has `checkver` and `autoupdate`, so a Scoop bucket picks up new releases from the `.sha256` file on its own. To publish it, copy the rendered manifest into a `scoop-bucket` repository, or open a PR to a community bucket with it.

**Checking a render locally:**

```bash
python3 packaging/render-windows-manifests.py v0.2.0 \
  https://github.com/SorobanGuard/Guard-CLI/releases/download/v0.2.0/soroban-guard-v0.2.0-x86_64-pc-windows-msvc.zip \
  <sha256> /tmp/manifests
```

## Steps

1. Bump the version in the root workspace `Cargo.toml` under `[workspace.package]`.
2. Update `CHANGELOG.md`: rename `Unreleased` to the release version and date, then add a new empty `Unreleased` section.
3. Publish crates in dependency order:

   ```bash
   cargo publish -p soroban-guard-checks
   cargo publish -p soroban-guard-analyzer
   cargo publish -p soroban-guard-cli
   ```

4. Tag the release in git:

   ```bash
   git tag v<version>
   git push upstream v<version>
   ```

5. Create a GitHub release from the tag and include the changelog notes.

Publish order matters because `soroban-guard-analyzer` depends on `soroban-guard-checks`, and `soroban-guard-cli` depends on both library crates.
