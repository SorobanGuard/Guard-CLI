//! `scan --expand` (issue #1177): scan `cargo expand` output so code generated
//! by `macro_rules!` and proc-macros is analysed too.
//!
//! Strictly opt-in: expansion needs a compiling crate, the nightly-backed
//! `cargo expand` subcommand and possibly network access. The expanded source
//! is written to `<temp>/soroban-guard-expand-<pid>/<package>.expanded.rs` and
//! scanned as a single file, so findings carry that file name and line numbers
//! refer to the expanded code, not the original sources.

use soroban_guard_analyzer::gdebug;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Name used in findings, e.g. `token.expanded.rs`.
pub fn expanded_file_name(package: &str) -> String {
    format!("{}.expanded.rs", package.replace(['/', '\\'], "_"))
}

/// Check that `cargo expand` is installed; the error tells the user how to get it.
pub fn ensure_available() -> Result<(), String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    match Command::new(cargo).args(["expand", "--version"]).output() {
        Ok(out) if out.status.success() => Ok(()),
        _ => Err(
            "--expand needs `cargo expand`, which is not installed. Install it with `cargo install cargo-expand` (it also needs a nightly toolchain), or run the scan without --expand."
                .to_string(),
        ),
    }
}

/// Run `cargo expand` for `manifest` (and `package`, when given) and write the
/// result to a fresh temp directory. Returns the path of the expanded file.
pub fn expand(manifest: &Path, package: Option<&str>, label: &str) -> Result<PathBuf, String> {
    ensure_available()?;
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.args(["expand", "--lib", "--color", "never", "--manifest-path"])
        .arg(manifest);
    if let Some(p) = package {
        cmd.args(["--package", p]);
    }
    gdebug!("expand", "running {:?}", cmd);
    let output = cmd
        .output()
        .map_err(|e| format!("could not run cargo expand: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let tail: Vec<&str> = stderr.lines().rev().take(15).collect();
        return Err(format!(
            "cargo expand failed for `{}` (the crate must compile):\n{}",
            manifest.display(),
            tail.into_iter().rev().collect::<Vec<_>>().join("\n")
        ));
    }
    let dir = std::env::temp_dir().join(format!("soroban-guard-expand-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = dir.join(expanded_file_name(label));
    std::fs::write(&path, &output.stdout)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    gdebug!(
        "expand",
        "wrote {} bytes to {}",
        output.stdout.len(),
        path.display()
    );
    Ok(path)
}

/// The manifest to expand: `--manifest-path` when given, else `<path>/Cargo.toml`.
pub fn manifest_for(manifest_path: Option<&Path>, scan_path: &Path) -> Result<PathBuf, String> {
    if let Some(m) = manifest_path {
        return Ok(m.to_path_buf());
    }
    let candidate = if scan_path.is_dir() {
        scan_path.join("Cargo.toml")
    } else {
        scan_path
            .parent()
            .unwrap_or(Path::new("."))
            .join("Cargo.toml")
    };
    if candidate.is_file() {
        Ok(candidate)
    } else {
        Err(format!(
            "--expand needs a crate: no Cargo.toml at {}. Pass --manifest-path.",
            candidate.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expanded_file_names_are_flat() {
        assert_eq!(expanded_file_name("token"), "token.expanded.rs");
        assert_eq!(expanded_file_name("a/b"), "a_b.expanded.rs");
    }

    #[test]
    fn manifest_for_prefers_the_flag_and_errors_without_a_crate() {
        let flag = Path::new("x/Cargo.toml");
        assert_eq!(manifest_for(Some(flag), Path::new(".")).unwrap(), flag);
        assert!(manifest_for(None, Path::new("/definitely/not/here")).is_err());
    }
}
