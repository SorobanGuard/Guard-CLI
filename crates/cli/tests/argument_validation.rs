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
fn clap_accepts_multiple_positional_paths() {
    let output = run(&["scan", "contracts/a", "contracts/b"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("unexpected argument"),
        "multiple paths should be accepted: {stderr}"
    );
    assert_ne!(
        output.status.code(),
        Some(2),
        "multiple paths should not be a usage error: {stderr}"
    );
}

#[test]
fn clap_accepts_repeatable_report_flag() {
    let output = run(&[
        "scan",
        ".",
        "--report",
        "sarif=results.sarif",
        "--report",
        "markdown=comment.md",
        "--report",
        "json=-",
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("cannot be used multiple times"),
        "--report should be repeatable: {stderr}"
    );
    assert_ne!(
        output.status.code(),
        Some(2),
        "--report should not be a usage error: {stderr}"
    );
}

#[test]
fn clap_rejects_multiple_reports_to_stdout() {
    let output = run(&[
        "scan",
        ".",
        "--report",
        "json=-",
        "--report",
        "markdown=-",
    ]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("stdout") || stderr.contains("'-'") || stderr.contains("at most one"),
        "{stderr}"
    );
}

#[test]
fn clap_rejects_invalid_report_format() {
    let output = run(&["scan", ".", "--report", "xml=results.xml"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("xml") || stderr.contains("invalid value"),
        "{stderr}"
    );
}

#[test]
fn clap_rejects_report_without_equals() {
    let output = run(&["scan", ".", "--report", "sarif"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("FORMAT=FILE") || stderr.contains("invalid value") || stderr.contains("="),
        "{stderr}"
    );
}