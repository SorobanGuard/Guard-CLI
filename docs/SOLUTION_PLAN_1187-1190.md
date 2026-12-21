# Solution plan: issues #1187, #1188, #1189, #1190

Plan only. No source, test, workflow or doc files other than this one change in this PR. Findings are from reading the repo at the current `main`; nothing was built or run.

## #1187 CLI tests for `completions`, `version` and `list-checks`

**Where it stands.** `crates/cli/src/main.rs` defines `ListChecks { json }`, `Completions { shell }` (a `clap_complete::Shell`) and `Version`. `crates/cli/tests/` has `argument_validation.rs`, `cli_failures.rs`, `fixture_scans.rs`, `golden_output.rs` and `init_output.rs`, none of which call these three. The tests already use a `run(&[..])` helper built on `env!("CARGO_BIN_EXE_soroban-guard")` with `NO_COLOR=1`, which can be reused.

**Steps.** Add `crates/cli/tests/subcommands.rs` (new file, same helper):
1. `completions`: loop over `bash zsh fish powershell elvish`; assert exit 0, non-empty stdout, and that stdout contains `soroban-guard` and `scan`. An unknown shell asserts exit code 2 and stderr containing clap's "possible values".
2. `version`: assert stdout has a line `<package name> <semver>` and a `target: ` line, and that the first line agrees with `--version`. Check the exact package name in `Cargo.toml` first: the code prints `CARGO_PKG_NAME`, and the issue says `soroban-guard-cli`.
3. `list-checks`: plain output has one `name | severity | description` row per check; `--json` parses with `serde_json`, its count equals `default_checks().len()` (expose it from the checks crate or count the table rows), names are unique, and each name works with `explain <name>` (exit 0).

**Risk.** Binary-name or package-name mismatches. Low otherwise; tests only.

## #1188 Compile fixtures against pinned and latest `soroban-sdk`

**Where it stands.** `.github/workflows/ci.yml` has one `fixture-check` job. It finds every `test-contracts/*/Cargo.toml` and runs `cargo check` through `xargs -P 4`. Every fixture pins `soroban-sdk = "22.0.0"`. There is no matrix.

**Steps.**
1. Turn `fixture-check` into a matrix on `sdk: [pinned, latest]`, keeping `-P 4` inside each leg so both run in parallel.
2. For `latest`, copy `test-contracts` and `examples/all-findings` into `$RUNNER_TEMP`, then rewrite `soroban-sdk = "22.0.0"` to `"*"` with a small script (`sed` is enough because the line is uniform). Run `cargo check` there so the checked-in manifests are never changed.
3. Mark the `latest` leg `continue-on-error: true`. Collect each failing crate name and write them to `$GITHUB_STEP_SUMMARY`.
4. Use a separate `shared-key` for the cache so the two SDK versions do not overwrite each other.
5. Add a "Bumping the pinned soroban-sdk version" section to `CONTRIBUTING.md`: change the version in all fixtures with one command, run the fixture check locally, then update the pin.

**Risk.** A newer SDK may need a newer Rust toolchain. That's the point of the leg, but the summary should show the compiler error, not only the crate name.

## #1189 Generate `docs/cli-reference.md` from the clap definitions

**Where it stands.** No `xtask` crate exists (a `cargo xtask` alias is not set up). `README.md` and `docs/configuration.md` list flags by hand. The README already says `--help` is the authoritative reference and has a hand-written exit-code table (0, 1, 2).

**Steps.**
1. Expose the clap `Command` tree from the CLI crate (`pub fn command() -> clap::Command`, or via `Cli::command()` from a lib target; `crates/cli/src/lib.rs` already exists).
2. Add an `xtask` workspace member plus `.cargo/config.toml` alias `xtask = "run --package xtask --"`.
3. `cargo xtask docs` renders the tree into `docs/cli-reference.md` using `clap-markdown`, or a small renderer if its output is too noisy. Append a hand-written "Exit codes" section, kept in a separate source file so regenerating never overwrites it.
4. `cargo xtask docs --check` regenerates in memory and exits non-zero on any difference, naming the command to run to fix it.
5. Add the check to `ci.yml`. Replace the duplicated flag lists in the README with a link to the generated file.

**Tests.** A unit test that removing a flag changes the rendered output, and a CI run showing the check fails when `docs/cli-reference.md` is stale.

**Risk.** Rendering must be deterministic (sorted, no timestamps, no absolute paths) or the check will flap.

## #1190 `docs/glossary.md`

**Where it stands.** There is no glossary. `docs/` has `architecture.md`, `checks.md`, `configuration.md`, `false-positives.md`, `integrations.md`, `json-schema.md`, `release.md` and others. The README "Stellar / Soroban Context" table (four rows) is where the issue asks for links.

**Steps.**
1. Write `docs/glossary.md`: an alphabetical list, one to three sentences per term plus one official link (Stellar docs, the Soroban SDK docs or the SEP). Terms: archival, auth tree (invocation authorization), `#[contractimpl]`, instance / persistent / temporary storage, `require_auth`, `require_auth_for_args`, SAC (Stellar Asset Contract), SEP-41, TTL. Add any other term that `docs/checks.md` uses without defining.
2. Link each term at its first mention in `docs/checks.md`, and link from the README table.
3. Keep it to definitions. Vulnerability write-ups stay with the pitfalls guide (#1011).
4. Verify each URL resolves before merge; a link-check job is out of scope here.

## Order
#1187 and #1190 are independent and small. #1188 is CI only. #1189 touches the CLI crate, the workspace and CI, so do it last and in its own PR. #1189 changes README content, so land #1190 first to avoid conflicts in the same README table.

## Not verified
Nothing was built or run. Whether `default_checks()` is reachable from an integration test, and the exact package name printed by `version`, still need checking before coding.
