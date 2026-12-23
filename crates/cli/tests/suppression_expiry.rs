use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_source() -> (PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "soroban-guard-expiry-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let source = root.join("lib.rs");
    (root, source)
}

fn scan(root: &PathBuf, source: &PathBuf, epoch: &str, extra: &[&str]) -> Output {
    std::fs::write(
        source,
        "#[contract]\npub struct C;\n#[contractimpl]\nimpl C {\n    // soroban-guard: allow(large-loop) until=\"2027-06-30\"\n    pub fn process() { loop {} }\n}\n",
    )
    .unwrap();
    Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(["scan", root.to_str().unwrap(), "--json"])
        .args(extra)
        .env("SOURCE_DATE_EPOCH", epoch)
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run soroban-guard")
}

#[test]
fn source_date_epoch_controls_suppression_expiry_and_expiring_warnings() {
    let (root, source) = temp_source();

    for (epoch, expected_findings) in [
        ("1798761600", 0), // 2027-01-01
        ("1814356800", 0), // 2027-06-30
        ("1814400000", 1), // 2027-07-01
    ] {
        let output = scan(&root, &source, epoch, &[]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            report["findings"].as_array().unwrap().len(),
            expected_findings
        );
        if expected_findings == 1 {
            assert_eq!(report["findings"][0]["suppression_expired"], true);
            assert_eq!(
                report["findings"][0]["suppression_note"],
                "expired suppression until=2027-06-30"
            );
            assert_eq!(
                report["findings"][0]["fingerprint"].as_str().unwrap().len(),
                16
            );
        }
    }

    let warning = scan(&root, &source, "1798761600", &["--warn-expiring", "200"]);
    assert!(
        String::from_utf8_lossy(&warning.stderr).contains("expires on 2027-06-30"),
        "expected soon-to-expire warning, got: {}",
        String::from_utf8_lossy(&warning.stderr)
    );

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn invalid_expiry_warns_and_does_not_hide_the_finding() {
    let (root, source) = temp_source();
    std::fs::write(
        &source,
        "#[contract]\npub struct C;\n#[contractimpl]\nimpl C {\n    // soroban-guard: allow(large-loop) until=\"2027-02-29\"\n    pub fn process() { loop {} }\n}\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .args(["scan", root.to_str().unwrap(), "--json"])
        .env("SOURCE_DATE_EPOCH", "1814400000")
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run soroban-guard");
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid suppression date"));
    std::fs::remove_dir_all(root).unwrap();
}
