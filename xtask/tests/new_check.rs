//! `cargo xtask new-check` end to end: scaffold a check in a temporary copy of
//! the repository, then check that the result compiles and that a second run
//! is refused without touching anything.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use xtask::new_check::{
    add_docs_section, add_fixture_test, add_metadata, generate, register_in_lib, NewCheck,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Copies what the generator and `cargo check -p soroban-guard-checks` need.
fn copy_repo(to: &Path) {
    let root = repo_root();
    for file in ["Cargo.toml", "Cargo.lock", "README.md"] {
        fs::copy(root.join(file), to.join(file)).unwrap();
    }
    for dir in ["crates", "docs", "test-contracts", "examples"] {
        copy_dir(&root.join(dir), &to.join(dir));
    }
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name == "target" {
            continue;
        }
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&path, &to.join(&name));
        } else {
            fs::copy(&path, to.join(&name)).unwrap();
        }
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("guard-xtask-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn names_are_derived_and_validated() {
    let spec = NewCheck::new("unbounded-thing2", "HIGH").unwrap();
    assert_eq!(spec.snake, "unbounded_thing2");
    assert_eq!(spec.type_name, "UnboundedThing2Check");
    assert_eq!(spec.severity, "high");
    assert!(spec
        .rule_url()
        .ends_with("docs/checks.md#unbounded-thing2-high"));

    for bad in [
        "",
        "Upper",
        "under_score",
        "-lead",
        "trail-",
        "double--hyphen",
        "9lives",
    ] {
        assert!(
            NewCheck::new(bad, "low").is_err(),
            "{bad:?} should be rejected"
        );
    }
    assert!(NewCheck::new("ok-name", "critical").is_err());
}

#[test]
fn edits_insert_at_the_registration_points() {
    let spec = NewCheck::new("demo-thing", "low").unwrap();
    let lib = "pub mod admin;\npub mod util;\n\npub use admin::AdminCheck;\n\nuse serde::Serialize;\n\nfn all_checks_base() -> Vec<X> {\n    vec![\n        Box::new(AdminCheck),\n    ]\n}\n";
    let out = register_in_lib(lib, &spec).unwrap();
    assert!(out.contains("pub mod admin;\npub mod demo_thing;\npub mod util;"));
    assert!(out.contains("pub use admin::AdminCheck;\npub use demo_thing::DemoThingCheck;\n"));
    assert!(out.contains("        Box::new(AdminCheck),\n        Box::new(DemoThingCheck),\n    ]"));

    let main = "const CHECK_METADATA: &[CheckMeta] = &[\n    CheckMeta { name: \"a\" },\n];\n";
    let out = add_metadata(main, &spec).unwrap();
    assert!(out.contains("name: \"demo-thing\",\n        severity: \"low\","));
    assert!(out.trim_end().ends_with("},\n];"));

    assert!(add_docs_section("# Checks\n", &spec).contains("## `demo-thing` (Low)"));
    assert!(add_fixture_test("fn x() {}\n", &spec)
        .contains("assert_fixture_pair(\"demo-thing\", \"demo-thing\");"));
}

#[test]
fn scaffolds_a_compiling_check_and_refuses_to_overwrite() {
    let root = temp_dir("scaffold");
    copy_repo(&root);
    let spec = NewCheck::new("xtask-demo-check", "medium").unwrap();

    let changed = generate(&root, &spec).expect("scaffolding should succeed");
    assert_eq!(changed.len(), 9, "{changed:#?}");
    for path in [
        "crates/checks/src/xtask_demo_check.rs",
        "test-contracts/xtask-demo-check-safe/Cargo.toml",
        "test-contracts/xtask-demo-check-safe/src/lib.rs",
        "test-contracts/xtask-demo-check-vulnerable/Cargo.toml",
        "test-contracts/xtask-demo-check-vulnerable/src/lib.rs",
    ] {
        assert!(root.join(path).is_file(), "{path} was not created");
    }
    let lib = fs::read_to_string(root.join("crates/checks/src/lib.rs")).unwrap();
    assert!(lib.contains("pub mod xtask_demo_check;"));
    assert!(lib.contains("pub use xtask_demo_check::XtaskDemoCheckCheck;"));
    assert!(lib.contains("Box::new(XtaskDemoCheckCheck),"));
    let main = fs::read_to_string(root.join("crates/cli/src/main.rs")).unwrap();
    assert!(main.contains("name: \"xtask-demo-check\""));
    let docs = fs::read_to_string(root.join("docs/checks.md")).unwrap();
    assert!(docs.contains("## `xtask-demo-check` (Medium)"));
    let scans = fs::read_to_string(root.join("crates/cli/tests/fixture_scans.rs")).unwrap();
    assert!(scans.contains("fn xtask_demo_check_fixtures()"));

    // The checks crate, with the new module registered, still builds and its
    // scaffolded unit tests compile.
    let target = repo_root().join("target/xtask-scaffold-check");
    let status = Command::new(env!("CARGO"))
        .args([
            "check",
            "--offline",
            "-p",
            "soroban-guard-checks",
            "--tests",
        ])
        .current_dir(&root)
        .env("CARGO_TARGET_DIR", &target)
        .status()
        .expect("run cargo check");
    assert!(status.success(), "the scaffolded check doesn't compile");

    // A second run is refused and changes nothing.
    let before = fs::read_to_string(root.join("crates/checks/src/lib.rs")).unwrap();
    let err = generate(&root, &spec).unwrap_err();
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(
        fs::read_to_string(root.join("crates/checks/src/lib.rs")).unwrap(),
        before
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_name_already_registered_is_refused_before_writing() {
    let root = temp_dir("refuse");
    copy_repo(&root);
    // `unprotected-upgrade` exists: its metadata row and docs section are there,
    // even though no `unprotected_upgrade_check.rs`-style file would clash.
    let err = generate(
        &root,
        &NewCheck::new("unprotected-upgrade", "high").unwrap(),
    )
    .unwrap_err();
    assert!(err.contains("already"), "{err}");
    assert!(!root
        .join("test-contracts/unprotected-upgrade-safe")
        .exists());
    let _ = fs::remove_dir_all(&root);
}
