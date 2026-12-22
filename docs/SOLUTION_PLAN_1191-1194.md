# Solution plan: issues #1191, #1192, #1193, #1194

Plan only. No source, test, workflow or config files change in this PR. Findings come from reading the repo at commit 418f39e (the same commit this fork is at); nothing was built or run.

## #1193 `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`, `.editorconfig`

**Where it stands.** None of the four files exist. Root `Cargo.toml` has `edition = "2021"` and `rust-version = "1.74"`. CI (`.github/workflows/ci.yml`) uses `dtolnay/rust-toolchain@stable` for the main job and `dtolnay/rust-toolchain@1.74` for a separate `msrv` job. `CONTRIBUTING.md` tells contributors to run `cargo fmt --all`.

**Two things the issue does not account for.**
1. **The MSRV job would stop testing 1.74.** `rustup` reads `rust-toolchain.toml` from the checkout and it overrides the default toolchain. With `channel = "stable"` in that file, `cargo check --workspace` in the `msrv` job would run on stable even though 1.74 is installed, so the job would pass without checking anything. Fix in the same PR: in that job set `RUSTUP_TOOLCHAIN: "1.74"` (or run `cargo +1.74 check`) and add a step that prints `rustc --version` so a regression is visible.
2. **`channel = "stable"` does not make results reproducible.** "stable" moves every six weeks, which is the drift behind #623 and #624. A pinned version (for example `1.85.0`) would fix that but needs a periodic bump. Decide which one the maintainers want; the plan recommends pinning plus a Dependabot/Renovate bump.

**Steps.**
1. `rust-toolchain.toml`: `[toolchain] channel = ...`, `components = ["rustfmt", "clippy"]`.
2. `rustfmt.toml`: `edition = "2021"`. The repo has no rustfmt options today, so this should not change any formatting; confirm with `cargo fmt --all -- --check` before and after.
3. `clippy.toml`: `msrv = "1.74"`. Clippy also reads `rust-version` from `Cargo.toml`, so this may duplicate it and can drift. Either skip the file or add a comment pointing at `Cargo.toml`. I have not verified how the 1.74-era clippy treats it.
4. `.editorconfig`: UTF-8, LF, final newline, 4 spaces for Rust, 2 for YAML, TOML and Markdown. Pair it with a `.gitattributes` (`* text=auto eol=lf`) decision, because Windows checkouts convert line endings and the Windows CI leg exists.
5. Add a short "Toolchain and editor setup" section to `CONTRIBUTING.md`.

**Checks.** Run CI on a branch and confirm that the MSRV job's printed `rustc` version is 1.74.

## #1194 `justfile` mirroring CI

**Where it stands.** `ci.yml` has: `ci` (matrix `ubuntu-latest` and `windows-latest`: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo build --workspace --release`), `msrv`, and `fixture-check` (a bash `find ... | xargs -P 4 cargo check` loop over `test-contracts`, then `cargo check` on `examples/all-findings`). No `justfile` or `Makefile`.

**Steps.**
1. Root `justfile` with `set shell := ["bash", "-euo", "pipefail", "-c"]` (needed so the recipes also run on the Windows runner, which has Git Bash).
2. Recipes: `fmt` (fix) and `fmt-check`, `lint`, `test`, `build`, `fixtures`, `examples`, `ci` (fmt-check, lint, test, build, in CI order), `scan *ARGS` (`cargo run -p soroban-guard-cli -- scan {{ARGS}}`; confirm the package name in `crates/cli/Cargo.toml`).
3. `fixtures` copies the existing `xargs -P 4` loop as is, with `CARGO_TARGET_DIR` as a variable so CI can keep its cache path.
4. Change `ci.yml` to install `just` (`taiki-e/install-action`) and call `just fmt-check`, `just lint` and so on in place of the inline commands, and `just fixtures` and `just examples` in `fixture-check`. The acceptance criteria ask for `just` in at least `fixtures`; using it everywhere is what stops the two from diverging.
5. Document in `CONTRIBUTING.md`: install `just`, run `just ci` before opening a PR.

**Risk.** Calling `just` from the Windows CI leg adds a tool install. If that is a concern, use `just` on Linux only and leave Windows inline; note that in the PR.

## #1192 `FindingBuilder`

**Where it stands.** `Finding` (in `crates/checks/src/lib.rs`) has 8 fields, not the 11 the issue says: `check_name`, `severity`, `file_path`, `line`, `function_name`, `description`, `rule_url` and `suggestion` (the last two skipped in JSON when `None`). There are 36 `rule_url: Some(` literals under `crates/checks/src`. The `Check` trait is `name(&self)` plus `run(&self, &File, &str)`. Doc examples in `lib.rs` also build `Finding` literals, and the CLI and analyzer tests construct them too.

**Steps.**
1. Add `Finding::builder(check_name, severity)` and, for checks that have `self`, a `Check`-aware helper that fills `check_name`. Required: `description` (return `Result` or panic in `build()` if missing). Defaults: `file_path = String::new()`, `function_name = String::new()`.
2. **Derive the URL carefully.** `rule_url` is `…/checks.md#<anchor>`. If the anchor is not always the check name, a derived URL would change output (issue #425 was about anchors). Before any migration, write a test that compares every check's current `rule_url` with what the builder would produce, and keep an explicit table for the exceptions.
3. Take `line` from a `Span`. Whether `proc-macro2`'s `span-locations` feature is enabled for the line lookup needs checking in `Cargo.toml`.
4. Migrate at least five checks in the first PR, one file each, and keep the golden JSON in `crates/cli/tests/golden` byte-identical.
5. Future fields (`column`, `confidence`, `rule_id`): adding a public field breaks every struct literal outside the crate. Decide on `#[non_exhaustive]` plus the builder as the only constructor, and update the tests and doc examples that use literals.

**Tests.** Builder unit tests (defaults, required description, URL derivation), the URL-equality test, the golden tests, and `cargo clippy -- -D warnings`.

## #1191 Split `crates/analyzer/src/lib.rs`

**Where it stands.** The file is 2,099 lines. About 818 are non-test code and about 1,280 are three inline test modules: `tests` (from line 819), `suppression_tests` (1558) and `dedup_tests` (1814). The public items are `ScanError`, `CheckPanic`, `CheckPanicReport`, `is_ignored_path`, `FileScanResult`, `scan_directory`, `scan_directory_with_checks` and `scan_files`.

**A problem to settle first.** `file_label` appears three times (lines 309, 713, 732) and `path_to_report_string` twice (706, 725) in the same file, with no `#[cfg]` attribute visible above them. Duplicate definitions in one module do not compile, so either they are cfg-gated in a way I did not see or the file as it stands is broken. Run `cargo build` on the base first. If the duplicates are real, resolve them in a separate small PR, because a "pure move" cannot include a decision about which copy wins.

**Steps (each its own commit, run `cargo test` between them).**
1. `glob.rs`: `compile_globs`, `glob_hit`.
2. `dedup.rs`: `dedup_findings`, `suppress_redundant_division_finding`, with `dedup_tests`.
3. `suppress.rs`: `Suppressions`, `parse_allow_checks`, `next_substantive_line`, `parse_suppressions`, `is_suppressed`, `FnSpan`, `build_fn_spans`, with `suppression_tests`.
4. `walk.rs`: `classify_rust_path`, `collect_rust_paths`, `canonicalize_root`, `is_ignored_path`, `has_generated_file_header`, `warn_skipping_unreadable`.
5. `scan.rs`: `run_checks_for_file`, `FileScanResult`, `scan_directory`, `scan_directory_with_checks`, `scan_files`, `collect_scan_results`, `scan_error_path`, `file_label`, `path_to_report_string`, with the remaining part of `tests`.
6. `lib.rs` keeps the error and panic types and `pub use` lines, which should land well under 300 lines.

**Checks.** `cargo public-api` (or `cargo semver-checks`) before and after shows no change; all tests pass; benchmark numbers unchanged within noise. Test names in `cargo test` output will change because the module paths change, which is expected.

**Risk.** This is the file with the most merge conflicts. Announce a short freeze on `crates/analyzer/src/lib.rs`, land the steps quickly, and rebase open PRs afterwards.

## Order
1. #1193 first, so every later PR runs on a known toolchain (and fix the MSRV job in the same PR).
2. #1194 next, so the new recipes exist for everything after it.
3. #1192 (checks crate) and #1191 (analyzer crate) touch different crates and can run in parallel. Do #1191's duplicate-definition check before anything else.

## Not verified
Nothing was built or run. The duplicate definitions in `analyzer/src/lib.rs`, the clippy MSRV behaviour and the line-number source for the builder all need checking.
