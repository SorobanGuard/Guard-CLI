use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
        .current_dir(workspace_root())
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run soroban-guard")
}

#[test]
fn default_markdown_limit_fits_test_contracts_under_github_comment_limit() {
    let output = run(&["scan", "test-contracts", "--markdown"]);
    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");

    assert!(
        stdout.chars().count() <= 65_000,
        "markdown report is {} chars, expected <= 65000",
        stdout.chars().count()
    );
    assert!(stdout.contains("## Soroban Guard Findings"));
    assert!(stdout.contains("finding(s):"));
}

#[test]
fn markdown_limit_zero_disables_truncation() {
    let output = run(&[
        "scan",
        "test-contracts",
        "--markdown",
        "--markdown-limit",
        "0",
    ]);
    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");

    assert!(stdout.chars().count() > 65_000);
    assert!(stdout.contains("| Description | Suggestion |"));
    assert!(!stdout.contains("left out"));
}

#[test]
fn max_findings_help_states_pretty_only() {
    let output = run(&["scan", "--help"]);
    let stdout = String::from_utf8(output.stdout).expect("help is UTF-8");
    assert!(
        stdout.contains("pretty output") && stdout.contains("does not affect"),
        "help should explain --max-findings applies to pretty output only:\n{stdout}"
    );
}
