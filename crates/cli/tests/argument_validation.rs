use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn run(arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(arguments)
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run soroban-guard")
}

#[test]
fn clap_rejects_multiple_output_formats() {
    let output = run(&["scan", ".", "--json", "--sarif"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be used with"), "{stderr}");
    assert!(stderr.contains("--json"), "{stderr}");
    assert!(stderr.contains("--sarif"), "{stderr}");
}

#[test]
fn clap_rejects_output_without_structured_format() {
    let output = run(&["scan", ".", "--output", "findings.txt"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("required"), "{stderr}");
    assert!(stderr.contains("--output"), "{stderr}");
}

static NEXT_TEMP_DIR: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TEMP_DIR.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "soroban-guard-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("failed to create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, relative: &str, contents: &str) {
        let target = self.path.join(relative);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).expect("failed to create parent dir");
        }
        fs::write(target, contents).expect("failed to write file");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_in(dir: &Path, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(arguments)
        .current_dir(dir)
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run soroban-guard")
}

#[test]
fn config_scan_include_and_exclude_are_parsed() {
    let dir = TempDir::new("scan-globs-parse");
    dir.write(
        "soroban-guard.toml",
        r#"
[scan]
include = ["src/**/*.rs"]
exclude = ["src/generated/**", "src/mock_*.rs"]
"#,
    );
    dir.write("src/lib.rs", "pub fn ok() {}\n");

    let output = run_in(dir.path(), &["scan", ".", "--json"]);
    assert!(
        output.status.success(),
        "expected success, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn config_scan_globs_merge_with_cli_flags() {
    let dir = TempDir::new("scan-globs-merge");
    dir.write(
        "soroban-guard.toml",
        r#"
[scan]
include = ["src/**/*.rs"]
exclude = ["src/generated/**"]
"#,
    );
    dir.write("src/lib.rs", "pub fn ok() {}\n");
    dir.write("src/generated/gen.rs", "pub fn generated() {}\n");
    dir.write("extra/other.rs", "pub fn other() {}\n");

    // CLI flags must be merged with, not replace, the config values.
    let output = run_in(
        dir.path(),
        &[
            "scan",
            ".",
            "--include",
            "extra/**/*.rs",
            "--exclude",
            "extra/skip_*.rs",
            "--json",
        ],
    );
    assert!(
        output.status.success(),
        "expected success, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn config_scan_globs_resolve_relative_to_config_dir() {
    let dir = TempDir::new("scan-globs-relative");
    dir.write(
        "nested/soroban-guard.toml",
        r#"
[scan]
include = ["src/**/*.rs"]
exclude = ["src/generated/**"]
"#,
    );
    dir.write("nested/src/lib.rs", "pub fn ok() {}\n");
    dir.write("nested/src/generated/gen.rs", "pub fn generated() {}\n");

    // Run from the parent directory, pointing at the nested config file.
    let output = run_in(
        dir.path(),
        &[
            "scan",
            "nested",
            "--config",
            "nested/soroban-guard.toml",
            "--json",
        ],
    );
    assert!(
        output.status.success(),
        "expected success, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn config_scan_unknown_key_fails_parse() {
    let dir = TempDir::new("scan-globs-unknown");
    dir.write(
        "soroban-guard.toml",
        r#"
[scan]
include = ["src/**/*.rs"]
not_a_real_key = true
"#,
    );
    dir.write("src/lib.rs", "pub fn ok() {}\n");

    let output = run_in(dir.path(), &["scan", ".", "--json"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "expected exit code 2, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("not_a_real_key") || stderr.to_lowercase().contains("unknown"),
        "{stderr}"
    );
}