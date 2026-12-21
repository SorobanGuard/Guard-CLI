# Installing on Windows, choosing what to scan, and debugging a scan

## Windows without Rust

Each release ships a prebuilt `x86_64-pc-windows-msvc` zip. Install it with a package manager:

```powershell
winget install SorobanGuard.SorobanGuard
# or, with Scoop, from a bucket carrying packaging/scoop/soroban-guard.json:
scoop install soroban-guard
```

See [docs/release.md](release.md#windows-packages-scoop-and-winget-1178) for how the manifests are published.

## Choosing what to scan

```bash
soroban-guard scan --manifest-path contracts/token/Cargo.toml   # the crate's lib/bin sources only
soroban-guard scan --manifest-path Cargo.toml -p token          # one workspace member
soroban-guard scan --manifest-path Cargo.toml                   # virtual workspace: every member that depends on soroban-sdk
soroban-guard scan --manifest-path Cargo.toml --expand          # scan `cargo expand` output (macro-generated code)
```

- `--manifest-path` uses `cargo metadata`. Tests, benches, build scripts and nested crates are not scanned. Without cargo on `PATH`, single-package manifests still work.
- `--expand` needs [`cargo-expand`](https://github.com/dtolnay/cargo-expand) and a crate that compiles. Findings point at `<package>.expanded.rs`, and their line numbers refer to the expanded code. If `cargo expand` is missing, the command exits with code 2.

## Debugging a scan

```bash
SOROBAN_GUARD_LOG=debug soroban-guard scan .     # or: soroban-guard scan . --log-level debug
```

- Diagnostics go to stderr only, so `--json`, `--sarif` and `--markdown` output on stdout stays valid.
- `debug` logs config discovery, the include and exclude globs, each file skipped (with the reason), each file parsed, and any check that panics.
- `trace` also logs each check's run time and raw finding count on every file.
