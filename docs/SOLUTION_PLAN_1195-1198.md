# Solution plan: issues #1195, #1196, #1197, #1198

Plan only. No source, test, workflow or template files change in this PR. Findings are from reading the repo at the current `main`; nothing was built or run.

## #1195 `docs/performance.md`

**Where it stands.** `crates/analyzer/benches/scan_benchmarks.rs` has four Criterion benchmarks, but they measure less than their names say:
- `whole_tree_scan_medium_contract` and `visitor_fan_out_35_checks` both call `analyze_source` on one fixture (`counter`), so they are the same measurement under two names. Neither scans a tree.
- `per_check_parsing_overhead` only times `syn::parse_file`. It does not time any check.
- `whole_tree_scan_large_contract` uses a generated 50-function source.

So the three data points the issue asks for are not available today: one small contract (partly), the 68-directory fixture tree (no), and a 100-crate synthetic tree (no).

**Steps.**
1. Add the two missing benchmarks first: a scan of `test-contracts/` through `scan_directory`, and a generated 100-crate tree under a temp dir. Rename or drop the duplicate benchmark. This is a small code change and belongs in its own PR before the doc.
2. Run them on one stated machine (CPU, cores, RAM, OS, Rust version, commit) with `cargo bench -p <analyzer crate>`. Record the command next to every number so it can be reproduced.
3. Measure memory with `/usr/bin/time -v` (peak RSS) on the same inputs and report it as a single row.
4. Write `docs/performance.md`: how to run the benchmarks, the results table, scaling guidance and tuning tips (scope with `--include` and `--exclude`, keep `target/` out of the scan, use `--changed-files` or `--diff-base` on PRs). Describe `RAYON_NUM_THREADS` as the current knob and mention `--jobs` only if it has shipped.
5. Link it from `README.md` and `docs/integrations.md`.

**Before writing the tips.** Confirm which of `--include`, `--exclude`, `--changed-files`, `--diff-base`, `--jobs` and `--stats` exist in `crates/cli/src/main.rs`. I did not verify this, and the doc must not describe flags that do not exist (the same mistake that caused earlier docs issues).

**Risk.** Numbers drift between machines; state the machine and treat the figures as indicative.

## #1196 YAML issue forms

**Where it stands.** `.github/ISSUE_TEMPLATE/` holds `bug_report.md` and `feature_request.md` (free-form Markdown with HTML comments) and no `config.yml`. The bug template asks for file, code and acceptance criteria but not the version, OS or command.

**Steps.**
1. Replace `bug_report.md` with `bug_report.yml`: required fields for `soroban-guard version` output, install method (dropdown), OS (dropdown), exact command, a Rust code block for the contract (`render: rust`, `required: true`; GitHub rejects an empty required field), expected output, actual output, and a required "I searched existing issues" checkbox. Labels: `bug`.
2. Replace `feature_request.md` with `feature_request.yml` (problem, proposal, alternatives; label `enhancement`).
3. Add `config.yml` with `blank_issues_enabled: false` and `contact_links` to Discussions and `SECURITY.md`. The issue says this overlaps #880's `config.yml`, so land one of them first and rebase the other.
4. Delete the two `.md` templates in the same PR so both do not appear in the chooser.

**Checks.** Validate the YAML with `yamllint`, and open the "new issue" page on a fork to see the forms render. The labels `bug` and `enhancement` must already exist or the forms will not apply them.

## #1197 Discover fixture pairs automatically

**Where it stands.** `crates/cli/tests/fixture_scans.rs` has an `assert_fixture_pair(base, expected_check)` helper and 27 calls to it, for example `("admin", "unprotected-admin")`. `test-contracts/` has 68 directories. By the `*-safe` / `*-vulnerable` rule that is 33 complete pairs, so about 6 are not covered, and two more directories are literally named `safe` and `vulnerable`, which do not follow the naming rule at all. (The issue says 34 pairs and 7 uncovered; recount before relying on either figure.) There is no `fixtures.toml`.

**Steps.**
1. Add `test-contracts/fixtures.toml` mapping each base name to its expected check, for example `admin = "unprotected-admin"`. A single file is easier to review than 66 first-line comments in `lib.rs`.
2. Write a test that lists `test-contracts/` and fails, naming the directory, when: a `*-vulnerable` has no `*-safe` sibling (or the reverse); a base has no `fixtures.toml` entry; or a `fixtures.toml` entry has no directory.
3. For each base it runs the existing `assert_fixture_pair` logic: the vulnerable fixture yields at least one finding of that check and the safe one yields none of it. Keep the helper and its no-panic assertions, and call it from the loop.
4. Decide what to do with the two oddly named directories (`safe`, `vulnerable`): rename them to fit the rule, or list them as explicit exceptions in the file with a reason.
5. Remove the 27 hand-written calls that the loop now covers. Keep any test that makes extra assertions.
6. Look up the expected check for each of the ~6 uncovered pairs by reading the fixture and `docs/checks.md`; do not guess from the directory name.

**Risk.** A fixture that intentionally triggers a different check than its name suggests will need an explicit mapping, which is what the file is for.

## #1198 Mermaid diagrams in `docs/architecture.md`

**Where it stands.** `docs/architecture.md` has headings "Data flow", "Key types" and "Extension points" and no Mermaid blocks (a repo search found none). The six-step data flow in the doc leaves out config discovery, include/exclude and generated-file filtering, suppression, dedup, and where `check_panics` and `files_skipped` are produced, all of which the issue lists.

**Steps.**
1. Before drawing, read `main.rs` and `scan_directory_with_checks` and write down the real order. Do not draw from the issue's list alone.
2. Add a `sequenceDiagram` with participants CLI, config, analyzer, checks and formatter, covering config discovery, path walk, filtering, `syn` parse, running checks under `rayon`, suppression, dedup, sort, format and exit code. Mark where `check_panics` and `files_skipped` are created.
3. Add a `flowchart` of the crate dependency graph (`cli → analyzer → checks`, plus `cli → checks` for shared result types, as the prose already says).
4. Update the prose "Data flow" list so the text and the diagram agree.

**Checks.** Paste both blocks into a branch preview or the Mermaid live editor to confirm they render. GitHub renders `mermaid` fences natively.

## Order
- #1198 and #1196 are independent and small.
- #1197 first needs the recount of pairs; it also changes the test file that #1187's new tests sit next to, so avoid editing the same file in both PRs.
- #1195 starts with a benchmark code PR, then the doc.

## Not verified
Nothing was built or run. The fixture counts, the CLI flag list for #1195 and the exact scan order for #1198 all need checking against the code before work starts.
