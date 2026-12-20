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

#[test]
fn scanning_two_crates_merges_findings_into_one_report() {
    let root = temporary_directory("two-crates");
    for crate_name in ["alpha", "beta"] {
        std::fs::create_dir_all(root.join(crate_name).join("src")).unwrap();
        std::fs::write(
            root.join(crate_name).join("src/lib.rs"),
            "pub fn harmless() {}\n",
        )
        .unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(["scan", "alpha", "beta", "--format", "json"])
        .current_dir(&root)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(report.is_object(), "expected a single merged JSON report: {stdout}");
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn overlapping_scan_paths_dedupe_findings() {
    let root = temporary_directory("overlapping-paths");
    std::fs::create_dir_all(root.join("contracts/alpha/src")).unwrap();
    std::fs::write(
        root.join("contracts/alpha/src/lib.rs"),
        "pub fn harmless() {}\n",
    )
    .unwrap();
    let single = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(["scan", "contracts/alpha", "--format", "json"])
        .current_dir(&root)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(
        single.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&single.stderr)
    );
    let overlapping = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(["scan", "contracts", "contracts/alpha", "--format", "json"])
        .current_dir(&root)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(
        overlapping.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&overlapping.stderr)
    );
    let single_report: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&single.stdout)).unwrap();
    let overlapping_report: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&overlapping.stdout)).unwrap();
    assert_eq!(
        single_report, overlapping_report,
        "overlapping paths must not duplicate findings"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn missing_path_among_several_exits_two_naming_the_path() {
    let root = temporary_directory("missing-among-several");
    std::fs::create_dir_all(root.join("alpha/src")).unwrap();
    std::fs::write(root.join("alpha/src/lib.rs"), "pub fn harmless() {}\n").unwrap();
    let missing = root.join("beta");
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(["scan", "alpha", missing.to_str().unwrap()])
        .current_dir(&root)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains(&missing.display().to_string()));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn multiple_report_flags_write_all_outputs_from_one_scan() {
    let root = temporary_directory("multi-report");
    std::fs::create_dir_all(root.join("contract/src")).unwrap();
    std::fs::write(root.join("contract/src/lib.rs"), "pub fn harmless() {}\n").unwrap();
    let sarif = root.join("results.sarif");
    let markdown = root.join("comment.md");
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args([
            "scan",
            "contract",
            "--report",
            &format!("sarif={}", sarif.display()),
            "--report",
            &format!("markdown={}", markdown.display()),
            "--report",
            "json=-",
        ])
        .current_dir(&root)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(sarif.exists(), "sarif report was not written");
    assert!(markdown.exists(), "markdown report was not written");
    let sarif_contents = std::fs::read_to_string(&sarif).unwrap();
    assert!(sarif_contents.contains("$schema"), "unexpected sarif: {sarif_contents}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(report.is_object(), "expected json report on stdout: {stdout}");
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn unwritable_report_path_fails_before_scanning() {
    let root = temporary_directory("unwritable-report");
    std::fs::create_dir_all(root.join("contract/src")).unwrap();
    std::fs::write(root.join("contract/src/lib.rs"), "pub fn harmless() {}\n").unwrap();
    let unwritable = root.join("no-such-dir").join("results.sarif");
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args([
            "scan",
            "contract",
            "--report",
            &format!("sarif={}", unwritable.display()),
        ])
        .current_dir(&root)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(&unwritable.display().to_string()),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::remove_dir_all(root).unwrap();
}
