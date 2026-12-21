//! `cargo xtask` — maintenance tasks for Guard-CLI.
//!
//! ```text
//! cargo xtask new-check <kebab-name> [--severity high|medium|low] [--root <repo>]
//! ```

use std::path::PathBuf;
use std::process::ExitCode;

use xtask::new_check::{self, NewCheck};

const USAGE: &str = "\
usage: cargo xtask new-check <kebab-name> [--severity high|medium|low] [--root <repo>]

Scaffolds a new check: crates/checks/src/<name>.rs with a Check skeleton and a
unit-test stub, its registration in crates/checks/src/lib.rs, a CHECK_METADATA
row in crates/cli/src/main.rs, test-contracts/<name>-safe and -vulnerable
fixture crates, a docs/checks.md section and an assert_fixture_pair test in
crates/cli/tests/fixture_scans.rs. Refuses to overwrite anything.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("new-check") => {}
        Some("-h" | "--help") | None => {
            println!("{USAGE}");
            return Ok(());
        }
        Some(other) => return Err(format!("unknown task `{other}`\n\n{USAGE}")),
    }

    let mut name = None;
    let mut severity = "medium".to_string();
    let mut root = default_root();
    let mut rest = args[1..].iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--severity" => severity = rest.next().ok_or("--severity needs a value")?.clone(),
            "--root" => root = PathBuf::from(rest.next().ok_or("--root needs a value")?),
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            flag if flag.starts_with('-') => return Err(format!("unknown option `{flag}`")),
            value if name.is_none() => name = Some(value.to_string()),
            value => return Err(format!("unexpected argument `{value}`")),
        }
    }
    let name = name.ok_or_else(|| format!("missing <kebab-name>\n\n{USAGE}"))?;

    let spec = NewCheck::new(&name, &severity)?;
    let changed = new_check::generate(&root, &spec)?;
    println!("Scaffolded `{}` ({}):", spec.kebab, spec.severity);
    for path in &changed {
        println!("  {path}");
    }
    println!(
        "\nNext: implement the detection in crates/checks/src/{}.rs, fill in the fixtures and \
         docs section, then remove the #[ignore] from `{}_fixtures` in fixture_scans.rs.",
        spec.snake, spec.snake
    );
    Ok(())
}

/// The repository root: the parent of this crate's directory.
fn default_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives in a subdirectory of the repository")
        .to_path_buf()
}
