//! Golden-file tests for the machine-readable scan outputs (Issue #608).
//!
//! `scan test-contracts/vulnerable` is run through the real binary in each
//! structured format and compared byte-for-byte with `tests/golden/`. Path
//! separators and line endings are normalised so the files match on every OS.

use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn normalise(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\\', "/")
}

fn scan_vulnerable(format_flag: &str) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .current_dir(workspace_root())
        .args(["scan", "test-contracts/vulnerable", format_flag])
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run soroban-guard");
    // Exit code 1 is expected: the fixture has High findings.
    assert_eq!(
        output.status.code(),
        Some(1),
        "unexpected exit status; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    normalise(&String::from_utf8(output.stdout).expect("stdout is UTF-8"))
}

fn assert_matches_golden(format_flag: &str, golden_file: &str) {
    let golden_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(golden_file);
    let expected = normalise(
        &std::fs::read_to_string(&golden_path)
            .unwrap_or_else(|e| panic!("reading {}: {e}", golden_path.display())),
    );
    let actual = scan_vulnerable(format_flag);
    assert!(
        actual == expected,
        "`scan test-contracts/vulnerable {format_flag}` no longer matches {}.\n\
         If the change is intended, update the golden file.\n--- expected\n{expected}\n--- actual\n{actual}",
        golden_path.display()
    );
}

#[test]
fn json_output_matches_golden() {
    assert_matches_golden("--json", "scan-vulnerable.json");
}

#[test]
fn sarif_output_matches_golden() {
    assert_matches_golden("--sarif", "scan-vulnerable.sarif");
}

#[test]
fn markdown_output_matches_golden() {
    assert_matches_golden("--markdown", "scan-vulnerable.md");
}

/// Issue #1169: skipped files and parse errors must surface as SARIF
/// `toolExecutionNotifications` instead of being silently dropped.
#[test]
fn sarif_reports_skipped_and_unparsable_files() {
    let tmp = std::env::temp_dir().join(format!(
        "soroban-guard-sarif-notifications-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("creating temp tree");

    // A generated file that the scanner skips.
    std::fs::write(
        tmp.join("generated.rs"),
        "// @generated\npub fn generated() {}\n",
    )
    .expect("writing generated file");
    // A file that cannot be parsed.
    std::fs::write(tmp.join("broken.rs"), "pub fn broken( { let = ;\n")
        .expect("writing unparsable file");

    let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .current_dir(workspace_root())
        .args(["scan", tmp.to_str().expect("temp path is UTF-8"), "--sarif"])
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run soroban-guard");

    let stdout = normalise(&String::from_utf8(output.stdout).expect("stdout is UTF-8"));
    let _ = std::fs::remove_dir_all(&tmp);

    let sarif: serde_json::Value =
        serde_json::from_str(&stdout).expect("SARIF output is valid JSON");
    let invocation = &sarif["runs"][0]["invocations"][0];

    assert_eq!(
        invocation["executionSuccessful"], false,
        "a parse error must mark the invocation as unsuccessful:\n{stdout}"
    );

    let notifications = invocation["toolExecutionNotifications"]
        .as_array()
        .unwrap_or_else(|| panic!("missing toolExecutionNotifications:\n{stdout}"));

    let find = |level: &str, uri_suffix: &str| {
        notifications.iter().find(|n| {
            n["level"] == level
                && n["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                    .as_str()
                    .is_some_and(|uri| uri.ends_with(uri_suffix))
        })
    };

    let parse_error = find("error", "broken.rs").unwrap_or_else(|| {
        panic!("expected an `error` notification for broken.rs:\n{stdout}")
    });
    assert!(
        parse_error["message"]["text"]
            .as_str()
            .is_some_and(|t| !t.is_empty()),
        "parse error notification must carry a message:\n{stdout}"
    );

    let skipped = find("note", "generated.rs").unwrap_or_else(|| {
        panic!("expected a `note` notification for generated.rs:\n{stdout}")
    });
    assert!(
        skipped["message"]["text"]
            .as_str()
            .is_some_and(|t| !t.is_empty()),
        "skipped-file notification must carry a message:\n{stdout}"
    );
}
