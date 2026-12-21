//! End-to-end tests for `scan --watch` (#1186): the initial scan, debounced
//! re-scans, ignored `target/` and `.git/` paths, structured output and
//! shutdown on Ctrl-C.
//!
//! Windows is skipped: ReadDirectoryChangesW delivers events in a different
//! pattern and there is no SIGINT to send. Tracked in #1186.

mod support;

use std::fs;
use std::path::Path;

use support::watch::WatchProcess;
use support::TempDir;

/// A minimal crate with one High finding (copied from `test-contracts/vulnerable`).
fn temp_crate() -> TempDir {
    let dir = TempDir::new("watch");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-contracts/vulnerable");
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::copy(fixture.join("Cargo.toml"), dir.path().join("Cargo.toml")).unwrap();
    fs::copy(fixture.join("src/lib.rs"), dir.path().join("src/lib.rs")).unwrap();
    dir
}

fn append(path: &Path, text: &str) {
    let mut contents = fs::read_to_string(path).unwrap_or_default();
    contents.push_str(text);
    fs::write(path, contents).unwrap();
}

#[test]
#[cfg_attr(windows, ignore = "watch events differ on Windows (#1186)")]
fn initial_scan_runs_before_any_change() {
    let dir = temp_crate();
    let watch = WatchProcess::start(dir.path(), &[]);
    let out = watch.stdout();
    assert!(
        out.contains("missing-require-auth"),
        "initial findings missing:\n{out}"
    );
    assert!(
        !out.contains('\u{1b}'),
        "--no-color output has ANSI escapes:\n{out}"
    );
    assert_eq!(watch.rescans(), 0, "nothing changed yet");
}

#[test]
#[cfg_attr(windows, ignore = "watch events differ on Windows (#1186)")]
fn a_burst_of_writes_to_one_file_triggers_exactly_one_rescan() {
    let dir = temp_crate();
    let watch = WatchProcess::start(dir.path(), &[]);
    let lib = dir.path().join("src/lib.rs");
    for i in 0..5 {
        append(&lib, &format!("\n// edit {i}\n"));
    }
    assert_eq!(
        watch.rescans_after_settling(1),
        1,
        "expected one debounced re-scan; stderr:\n{}",
        watch.stderr()
    );
}

#[test]
#[cfg_attr(windows, ignore = "watch events differ on Windows (#1186)")]
fn separate_changes_each_trigger_a_rescan() {
    let dir = temp_crate();
    let watch = WatchProcess::start(dir.path(), &[]);
    let lib = dir.path().join("src/lib.rs");
    append(&lib, "\n// first\n");
    assert_eq!(watch.rescans_after_settling(1), 1);
    fs::write(dir.path().join("src/extra.rs"), "pub fn extra() {}\n").unwrap();
    assert_eq!(
        watch.rescans_after_settling(2),
        2,
        "stderr:\n{}",
        watch.stderr()
    );
}

#[test]
#[cfg_attr(windows, ignore = "watch events differ on Windows (#1186)")]
fn writes_under_target_and_git_and_non_rust_files_are_ignored() {
    let dir = temp_crate();
    let watch = WatchProcess::start(dir.path(), &[]);

    fs::create_dir_all(dir.path().join("target/debug/build")).unwrap();
    fs::write(dir.path().join("target/debug/build/out.rs"), "fn x() {}\n").unwrap();
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    fs::write(dir.path().join(".git/hook.rs"), "fn y() {}\n").unwrap();
    fs::write(dir.path().join("notes.md"), "not rust\n").unwrap();
    assert_eq!(
        watch.rescans_after_settling(0),
        0,
        "ignored paths caused a re-scan; stderr:\n{}",
        watch.stderr()
    );

    // The watcher is still alive: a real change is picked up.
    append(&dir.path().join("src/lib.rs"), "\n// real change\n");
    assert_eq!(watch.rescans_after_settling(1), 1);
}

#[test]
#[cfg_attr(windows, ignore = "watch events differ on Windows (#1186)")]
fn json_watch_prints_one_clean_document_per_run() {
    let dir = temp_crate();
    let watch = WatchProcess::start(dir.path(), &["--json"]);
    append(&dir.path().join("src/lib.rs"), "\n// change\n");
    assert_eq!(watch.rescans_after_settling(1), 1);

    let out = watch.stdout();
    assert!(
        !out.contains('\u{1b}'),
        "ANSI escapes in --json stdout (#483):\n{out}"
    );
    let docs: Vec<serde_json::Value> = serde_json::Deserializer::from_str(&out)
        .into_iter()
        .collect::<Result<_, _>>()
        .unwrap_or_else(|e| panic!("stdout is not a stream of JSON documents ({e}):\n{out}"));
    assert_eq!(docs.len(), 2, "initial scan + one re-scan:\n{out}");
}

#[test]
#[cfg(unix)]
fn sigint_stops_the_watcher_without_leaving_files_behind() {
    let dir = temp_crate();
    let before = list(dir.path());
    let watch = WatchProcess::start(dir.path(), &[]);
    let status = watch.interrupt();

    use std::os::unix::process::ExitStatusExt;
    // No handler is installed, so Ctrl-C terminates the process by SIGINT.
    assert!(
        status.signal() == Some(2) || status.code() == Some(0) || status.code() == Some(130),
        "unexpected exit status {status:?}"
    );
    assert_eq!(
        list(dir.path()),
        before,
        "the watcher left files in the scanned tree"
    );
}

fn list(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap().map_while(Result::ok) {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p.clone());
            }
            out.push(p.strip_prefix(dir).unwrap().to_string_lossy().into_owned());
        }
    }
    out.sort();
    out
}
