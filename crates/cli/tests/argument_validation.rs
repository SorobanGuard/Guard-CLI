use std::process::Command;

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

#[test]
fn clap_rejects_null_without_files_from() {
    let output = run(&["scan", ".", "--null"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--null"), "{stderr}");
    assert!(stderr.contains("--files-from"), "{stderr}");
}

#[test]
fn files_from_missing_file_exits_with_code_2() {
    let output = run(&["scan", "--files-from", "definitely-missing-file-list.txt"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("definitely-missing-file-list.txt"),
        "{stderr}"
    );
}

#[test]
fn clap_rejects_ndjson_with_json() {
    let output = run(&["scan", ".", "--ndjson", "--json"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be used with"), "{stderr}");
    assert!(stderr.contains("--ndjson"), "{stderr}");
    assert!(stderr.contains("--json"), "{stderr}");
}

#[test]
fn clap_rejects_ndjson_with_sarif() {
    let output = run(&["scan", ".", "--ndjson", "--sarif"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be used with"), "{stderr}");
    assert!(stderr.contains("--ndjson"), "{stderr}");
    assert!(stderr.contains("--sarif"), "{stderr}");
}

#[test]
fn clap_rejects_ndjson_with_output() {
    let output = run(&["scan", ".", "--ndjson", "--output", "findings.ndjson"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be used with"), "{stderr}");
    assert!(stderr.contains("--ndjson"), "{stderr}");
    assert!(stderr.contains("--output"), "{stderr}");
}

#[test]
fn unknown_check_option_is_rejected_and_names_check() {
    let dir = std::env::temp_dir().join(format!(
        "soroban-guard-unknown-check-option-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("failed to create temp dir");
    let config_path = dir.join("soroban-guard.toml");
    std::fs::write(
        &config_path,
        "[checks.large-loop]\nnot_a_real_option = 64\n",
    )
    .expect("failed to write config");

    let output = run(&[
        "scan",
        ".",
        "--config",
        config_path.to_str().expect("config path is not UTF-8"),
    ]);
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("large-loop"), "{stderr}");
    assert!(stderr.contains("not_a_real_option"), "{stderr}");
}