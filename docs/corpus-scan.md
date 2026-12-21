# Corpus scan: false-positive drift on real contracts

The regression fixtures under `test-contracts/` are written to trigger checks, so they rarely look like real code. The **Corpus scan** workflow (`.github/workflows/corpus-scan.yml`) also runs `soroban-guard` every Monday, and on demand, over **real third-party Soroban repositories**. It compares the number of findings per (repository, check, severity) with a committed baseline.

- **Pinned list:** `.github/corpus/repos.json` lists each repository's URL, a full 40-character commit SHA and its licence. The scan checks out exactly that commit with a shallow fetch.
- **Baseline:** `.github/corpus/baseline.json` holds the finding counts for those commits. **Only counts are committed.** No source code, file names or finding text from the scanned repositories goes into this repository, so their licences (Apache-2.0, MIT) are respected.
- **On drift:** the run uploads `corpus-report.md` and `corpus-counts.json` as the `corpus-drift` artifact, then opens or refreshes one issue titled *Corpus scan: false-positive drift*. A rise in a count may be a new false positive. A drop may be a lost true positive.
- **Never gates PRs.** The workflow has no `pull_request` trigger. It has `issues: write` only to manage the tracking issue.

## Running it locally

```bash
cargo build --release --locked -p soroban-guard-cli
node .github/scripts/corpus-scan.mjs --bin target/release/soroban-guard
```

Checkouts, the report and the counts go to a temporary directory; pass `--work <dir>` to choose one.

## Updating the baseline or the list

Changing what's scanned, or accepting a change in counts, is a reviewed change:

1. Edit `.github/corpus/repos.json` if needed: add a repository or move a pinned commit, with its licence.
2. Regenerate the baseline with the same binary CI would build from that PR:

   ```bash
   node .github/scripts/corpus-scan.mjs --bin target/release/soroban-guard --update
   ```

3. Commit both files and explain the count changes in the PR. For example: "`missing-require-auth` −7 on soroban-examples: the new auth-helper recognition (#1234) fixed those false positives."

A PR that changes a check's behaviour on purpose should regenerate the baseline in the same PR, so the next weekly run doesn't report it as drift.
