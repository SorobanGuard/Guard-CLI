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

#[test]
fn sarif_rules_carry_code_scanning_properties() {
    let sarif = scan_vulnerable("--sarif");
    let doc: serde_json::Value = serde_json::from_str(&sarif).expect("valid SARIF JSON");
    let rules = doc["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules array");
    assert!(!rules.is_empty(), "expected at least one SARIF rule");

    for rule in rules {
        let id = rule["id"].as_str().expect("rule id");
        let props = rule["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("rule {id} is missing properties"));

        let severity = props
            .get("security-severity")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("rule {id} is missing properties.security-severity"));
        let score: f64 = severity
            .parse()
            .unwrap_or_else(|_| panic!("rule {id} has non-numeric security-severity {severity}"));
        assert!(
            (0.0..=10.0).contains(&score),
            "rule {id} security-severity {score} out of range"
        );

        let tags = props
            .get("tags")
            .and_then(|v| v.as_array())
            .unwrap_or_else(|| panic!("rule {id} is missing properties.tags"));
        let tags: Vec<&str> = tags.iter().filter_map(|t| t.as_str()).collect();
        assert!(tags.contains(&"security"), "rule {id} tags missing 'security'");
        assert!(tags.contains(&"soroban"), "rule {id} tags missing 'soroban'");

        let help = rule["help"]
            .as_object()
            .unwrap_or_else(|| panic!("rule {id} is missing help"));
        assert!(
            help.get("text").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()),
            "rule {id} help.text is empty"
        );
        assert!(
            help.get("markdown").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()),
            "rule {id} help.markdown is empty"
        );
    }
}

#[test]
fn ndjson_output_is_one_object_per_finding_plus_summary() {
    let ndjson = scan_vulnerable("--ndjson");
    let lines: Vec<&str> = ndjson.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(lines.len() >= 2, "expected findings plus a summary line");

    let mut parsed = Vec::with_capacity(lines.len());
    for (idx, line) in lines.iter().enumerate() {
        let value: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("line {} is not valid JSON: {e}\n{line}", idx + 1));
        assert!(value.is_object(), "line {} is not a JSON object", idx + 1);
        parsed.push(value);
    }

    let summary = parsed.last().expect("summary line");
    assert_eq!(
        summary["type"].as_str(),
        Some("summary"),
        "final NDJSON line must be the summary object"
    );
    assert!(summary["summary"].is_object(), "summary line missing `summary`");
    assert!(summary["tool"].is_object(), "summary line missing `tool`");

    let findings = &parsed[..parsed.len() - 1];
    assert!(!findings.is_empty(), "expected at least one finding line");
    for finding in findings {
        assert_ne!(
            finding["type"].as_str(),
            Some("summary"),
            "summary object must only appear as the final line"
        );
        assert!(finding["rule_id"].is_string(), "finding line missing rule_id");
    }

    // Deterministic ordering: two runs must produce identical output.
    assert_eq!(ndjson, scan_vulnerable("--ndjson"));
}

#[test]
fn ndjson_findings_match_json_findings() {
    let json = scan_vulnerable("--json");
    let doc: serde_json::Value = serde_json::from_str(&json).expect("valid JSON output");
    let json_findings = doc["findings"].as_array().expect("findings array");

    let ndjson = scan_vulnerable("--ndjson");
    let lines: Vec<&str> = ndjson.lines().filter(|l| !l.trim().is_empty()).collect();
    let ndjson_findings: Vec<serde_json::Value> = lines[..lines.len() - 1]
        .iter()
        .map(|l| serde_json::from_str(l).expect("valid NDJSON finding"))
        .collect();

    assert_eq!(
        ndjson_findings.len(),
        json_findings.len(),
        "NDJSON and JSON must report the same number of findings"
    );
    assert_eq!(&ndjson_findings, json_findings);
}

#[test]
fn ndjson_is_mutually_exclusive_with_other_structured_formats() {
    for other in ["--json", "--sarif", "--markdown"] {
        let output = Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
            .current_dir(workspace_root())
            .args(["scan", "test-contracts/vulnerable", "--ndjson", other])
            .env("NO_COLOR", "1")
            .output()
            .expect("failed to run soroban-guard");
        assert!(
            !output.status.success(),
            "`--ndjson {other}` should be rejected"
        );
    }
}
