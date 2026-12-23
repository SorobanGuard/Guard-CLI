use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temporary_directory(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "soroban-guard-{label}-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn nonexistent_scan_path_exits_two_with_clear_message() {
    let root = temporary_directory("missing-path");
    let missing = root.join("does-not-exist");
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(["scan", missing.to_str().unwrap()])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains(&missing.display().to_string()));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn config_path_is_used_when_scan_argument_is_absent() {
    let root = temporary_directory("config-path");
    std::fs::create_dir_all(root.join("contract/src")).unwrap();
    std::fs::write(root.join("contract/src/lib.rs"), "pub fn harmless() {}\n").unwrap();
    std::fs::write(root.join("soroban-guard.toml"), "[scan]\npath = \"contract\"\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .arg("scan")
        .current_dir(&root)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn explicit_config_flag_loads_given_file() {
    let root = temporary_directory("explicit-config");
    std::fs::create_dir_all(root.join("contract/src")).unwrap();
    std::fs::write(root.join("contract/src/lib.rs"), "pub fn harmless() {}\n").unwrap();
    let config = root.join("shared-policy.toml");
    std::fs::write(&config, "[scan]\npath = \"contract\"\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(["scan", "--config", config.to_str().unwrap()])
        .current_dir(&root)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn missing_explicit_config_exits_two() {
    let root = temporary_directory("missing-config");
    std::fs::create_dir_all(root.join("contract/src")).unwrap();
    std::fs::write(root.join("contract/src/lib.rs"), "pub fn harmless() {}\n").unwrap();
    let missing = root.join("absent.toml");
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(["scan", "--config", missing.to_str().unwrap()])
        .current_dir(&root)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains(&missing.display().to_string()));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn malformed_explicit_config_exits_two() {
    let root = temporary_directory("malformed-config");
    std::fs::create_dir_all(root.join("contract/src")).unwrap();
    std::fs::write(root.join("contract/src/lib.rs"), "pub fn harmless() {}\n").unwrap();
    let config = root.join("broken.toml");
    std::fs::write(&config, "[scan\npath = \"contract\"\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(["scan", "--config", config.to_str().unwrap()])
        .current_dir(&root)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn no_config_flag_disables_discovery() {
    let root = temporary_directory("no-config");
    std::fs::create_dir_all(root.join("contract/src")).unwrap();
    std::fs::write(root.join("contract/src/lib.rs"), "pub fn harmless() {}\n").unwrap();
    // A malformed discovered config would be a hard error if discovery ran.
    std::fs::write(root.join("soroban-guard.toml"), "[scan\npath = \"contract\"\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(["scan", "--no-config", "contract"])
        .current_dir(&root)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
    std::fs::remove_dir_all(root).unwrap();
}

// ── per-severity limit gate (issue #1261) ────────────────────────────────────

/// Write the `test-contracts/vulnerable` fixture (1 High + 1 Medium finding)
/// into a fresh temp crate so each test owns its own directory and config.
fn vulnerable_crate(label: &str) -> PathBuf {
    let root = temporary_directory(label);
    std::fs::create_dir_all(root.join("contract/src")).unwrap();
    std::fs::write(
        root.join("contract/src/lib.rs"),
        include_str!("../../../test-contracts/vulnerable/src/lib.rs"),
    )
    .unwrap();
    root
}

fn run_scan(root: &PathBuf, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(args)
        .current_dir(root)
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

#[test]
fn a_count_equal_to_its_limit_passes() {
    let root = vulnerable_crate("limit-at");
    // The fixture has exactly one High and one Medium finding.
    let output = run_scan(
        &root,
        &["scan", "contract", "--max-high", "1", "--max-medium", "1"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "a count equal to the limit must pass; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_count_above_its_limit_fails_and_says_why() {
    let root = vulnerable_crate("limit-above");
    let output = run_scan(&root, &["scan", "contract", "--max-medium", "0"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed: 1 medium finding (limit 0)"),
        "stderr should explain the limit failure, got: {stderr}"
    );
    std::fs::remove_dir_all(root).unwrap();
}

/// `--quiet` suppresses the report while the run passes, but the reason for a
/// failure must still be printed.
#[test]
fn quiet_still_prints_the_limit_failure_reason() {
    let root = vulnerable_crate("limit-quiet");
    let output = run_scan(&root, &["scan", "contract", "--max-high", "0", "--quiet"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed: 1 high finding (limit 0)"),
        "--quiet must not hide the failure reason, got: {stderr}"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_limit_flag_overrides_the_config_limit() {
    let root = vulnerable_crate("limit-override");
    std::fs::write(
        root.join("soroban-guard.toml"),
        "[scan.limits]\nhigh = 5\nmedium = 5\n",
    )
    .unwrap();

    // Config alone: one High and one Medium finding are under both limits.
    let config_only = run_scan(&root, &["scan", "contract"]);
    assert_eq!(
        config_only.status.code(),
        Some(0),
        "config limits should pass; stderr: {}",
        String::from_utf8_lossy(&config_only.stderr)
    );

    // The flag for the same severity wins over the config value.
    let overridden = run_scan(&root, &["scan", "contract", "--max-high", "0"]);
    assert_eq!(overridden.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&overridden.stderr);
    assert!(
        stderr.contains("failed: 1 high finding (limit 0)"),
        "the --max-high flag must override the config limit, got: {stderr}"
    );
    std::fs::remove_dir_all(root).unwrap();
}
