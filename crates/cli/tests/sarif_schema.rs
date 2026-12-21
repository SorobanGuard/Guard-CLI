//! `scan --sarif` output must be valid SARIF 2.1.0 (#1185).
//!
//! The output is checked against the official OASIS schema vendored in
//! `tests/schemas/sarif-2.1.0.json`, so an invalid property or wrong type fails
//! here instead of at GitHub's SARIF upload.

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use support::json_schema;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sarif_schema() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/schemas/sarif-2.1.0.json");
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("read schema"))
        .expect("schema is JSON");
    json_schema::assert_supported(&schema);
    schema
}

fn scan_sarif(dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .current_dir(workspace_root())
        .arg("scan")
        .arg(dir)
        .arg("--sarif")
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run soroban-guard")
}

fn assert_valid_sarif(stdout: &[u8], what: &str) -> Value {
    let doc: Value = serde_json::from_slice(stdout)
        .unwrap_or_else(|e| panic!("{what}: stdout is not JSON ({e})"));
    let errors = json_schema::validate(&sarif_schema(), &doc);
    assert!(
        errors.is_empty(),
        "{what}: output is not valid SARIF 2.1.0:\n  {}",
        errors.join("\n  ")
    );
    doc
}

#[test]
fn vulnerable_fixture_produces_valid_sarif() {
    let out = scan_sarif(Path::new("test-contracts/vulnerable"));
    assert_eq!(out.status.code(), Some(1), "High findings exit 1");
    let doc = assert_valid_sarif(&out.stdout, "test-contracts/vulnerable");
    let results = doc["runs"][0]["results"].as_array().expect("results array");
    assert!(!results.is_empty(), "the vulnerable fixture has findings");
}

#[test]
fn clean_fixture_produces_valid_sarif_with_no_results() {
    let out = scan_sarif(Path::new("test-contracts/arithmetic-safe"));
    assert_eq!(out.status.code(), Some(0));
    let doc = assert_valid_sarif(&out.stdout, "test-contracts/arithmetic-safe");
    assert_eq!(doc["runs"][0]["results"], Value::Array(vec![]));
}

#[test]
fn a_tree_with_a_parse_error_never_emits_invalid_sarif() {
    let dir = support::TempDir::new("sarif-parse-error");
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::copy(
        workspace_root().join("test-contracts/arithmetic-safe/src/lib.rs"),
        dir.path().join("src/good.rs"),
    )
    .unwrap();
    std::fs::write(dir.path().join("src/lib.rs"), "fn broken( {\n").unwrap();

    let out = scan_sarif(dir.path());
    assert_eq!(out.status.code(), Some(2), "a parse error exits 2");
    assert!(String::from_utf8_lossy(&out.stderr).contains("Failed to parse"));
    // Today nothing is written to stdout on a parse error. If that changes (for
    // example by reporting the error as a SARIF notification), whatever is
    // written must still be valid SARIF.
    if !out.stdout.iter().all(u8::is_ascii_whitespace) {
        assert_valid_sarif(&out.stdout, "parse-error tree");
    }
}

#[test]
fn removing_a_required_property_is_caught() {
    let out = scan_sarif(Path::new("test-contracts/vulnerable"));
    let mut doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let schema = sarif_schema();
    assert!(json_schema::validate(&schema, &doc).is_empty());

    doc["runs"][0]["tool"]["driver"]
        .as_object_mut()
        .expect("driver object")
        .remove("name");
    let errors = json_schema::validate(&schema, &doc);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("/runs/0/tool/driver") && e.contains("\"name\"")),
        "expected a missing-name error, got {errors:?}"
    );
}

#[test]
fn wrong_types_and_unknown_properties_are_caught() {
    let out = scan_sarif(Path::new("test-contracts/vulnerable"));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let schema = sarif_schema();

    let mut bad_level = doc.clone();
    bad_level["runs"][0]["results"][0]["level"] = Value::from("critical");
    assert!(
        !json_schema::validate(&schema, &bad_level).is_empty(),
        "level must be an enum value"
    );

    let mut bad_line = doc.clone();
    bad_line["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] =
        Value::from(0);
    assert!(
        !json_schema::validate(&schema, &bad_line).is_empty(),
        "startLine is at least 1"
    );

    let mut extra = doc;
    extra["runs"][0]["tool"]["driver"]["notASarifProperty"] = Value::from(true);
    assert!(
        !json_schema::validate(&schema, &extra).is_empty(),
        "driver has no extra properties"
    );
}
