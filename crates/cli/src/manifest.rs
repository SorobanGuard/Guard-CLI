//! `scan --manifest-path <Cargo.toml> [-p <package>]` (issue #1176).
//!
//! Resolves which source directories belong to a crate, the way other cargo
//! tools address a crate, so nested crates and generated output next to it are
//! not scanned by accident.
//!
//! Uses `cargo metadata --no-deps --format-version 1` when cargo is available.
//! Without cargo, a single (non-workspace) package is still supported by reading
//! `Cargo.toml` directly: its `src/` directory, or the directories of explicit
//! `[lib] path` / `[[bin]] path` entries.

use serde_json::Value;
use soroban_guard_analyzer::gdebug;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// What to scan for a manifest: a root directory plus include globs (relative
/// to that root) selecting each package's source directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestScan {
    pub root: PathBuf,
    pub includes: Vec<String>,
    pub packages: Vec<String>,
}

/// One package as far as scanning is concerned.
#[derive(Debug, Clone)]
struct Package {
    name: String,
    manifest: PathBuf,
    source_dirs: Vec<PathBuf>,
    depends_on_soroban_sdk: bool,
}

/// Resolve `manifest_path` (and optionally one `package`) into a scan plan.
pub fn resolve(manifest_path: &Path, package: Option<&str>) -> Result<ManifestScan, String> {
    if !manifest_path.is_file() {
        return Err(format!(
            "manifest `{}` does not exist",
            manifest_path.display()
        ));
    }
    let manifest_path = manifest_path
        .canonicalize()
        .map_err(|e| format!("cannot read `{}`: {e}", manifest_path.display()))?;

    let (packages, is_workspace) = match cargo_metadata(&manifest_path) {
        Ok(found) => found,
        Err(cargo_err) => {
            gdebug!(
                "manifest",
                "cargo metadata unavailable ({cargo_err}); reading Cargo.toml directly"
            );
            (vec![parse_single_package(&manifest_path)?], false)
        }
    };

    let selected: Vec<&Package> = if let Some(name) = package {
        let found: Vec<&Package> = packages.iter().filter(|p| p.name == name).collect();
        if found.is_empty() {
            let names: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();
            return Err(format!(
                "package `{name}` is not in this workspace. Available: {}",
                names.join(", ")
            ));
        }
        found
    } else if let Some(own) = packages.iter().find(|p| p.manifest == manifest_path) {
        // The manifest is a package (possibly also a workspace root): scan it.
        vec![own]
    } else if is_workspace {
        // A virtual workspace: every member that depends on soroban-sdk.
        let contracts: Vec<&Package> = packages
            .iter()
            .filter(|p| p.depends_on_soroban_sdk)
            .collect();
        if contracts.is_empty() {
            return Err(
                "no workspace member depends on soroban-sdk; pick one with -p/--package"
                    .to_string(),
            );
        }
        contracts
    } else {
        packages.iter().collect()
    };

    let root = manifest_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let mut includes = BTreeSet::new();
    for pkg in &selected {
        for dir in &pkg.source_dirs {
            let rel = dir.strip_prefix(&root).map_err(|_| {
                format!(
                    "package `{}` has sources outside `{}`: {}",
                    pkg.name,
                    root.display(),
                    dir.display()
                )
            })?;
            let rel = rel.to_string_lossy().replace('\\', "/");
            includes.insert(if rel.is_empty() {
                "**/*.rs".to_string()
            } else {
                format!("{rel}/**/*.rs")
            });
        }
    }
    let packages: Vec<String> = selected.iter().map(|p| p.name.clone()).collect();
    gdebug!(
        "manifest",
        "scanning {} with includes {:?}",
        packages.join(", "),
        includes
    );
    Ok(ManifestScan {
        root,
        includes: includes.into_iter().collect(),
        packages,
    })
}

fn cargo_metadata(manifest: &Path) -> Result<(Vec<Package>, bool), String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(manifest)
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    let json: Value = serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
    parse_metadata(&json)
}

/// Parse `cargo metadata` output. Returns the packages and whether the
/// workspace has more than one member.
fn parse_metadata(json: &Value) -> Result<(Vec<Package>, bool), String> {
    let packages = json["packages"]
        .as_array()
        .ok_or("cargo metadata: no packages")?;
    let mut out = Vec::new();
    for pkg in packages {
        let name = pkg["name"].as_str().unwrap_or_default().to_string();
        let manifest = PathBuf::from(pkg["manifest_path"].as_str().unwrap_or_default());
        let manifest = manifest.canonicalize().unwrap_or(manifest);
        let mut dirs = BTreeSet::new();
        for target in pkg["targets"].as_array().into_iter().flatten() {
            let kinds: Vec<&str> = target["kind"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            // Contract code: library and binary targets, not tests/benches/build scripts.
            if !kinds
                .iter()
                .any(|k| matches!(*k, "lib" | "cdylib" | "rlib" | "staticlib" | "bin"))
            {
                continue;
            }
            if let Some(src) = target["src_path"].as_str() {
                let src = PathBuf::from(src);
                let src = src.canonicalize().unwrap_or(src);
                if let Some(dir) = src.parent() {
                    dirs.insert(dir.to_path_buf());
                }
            }
        }
        let depends_on_soroban_sdk = pkg["dependencies"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|d| d["name"].as_str() == Some("soroban-sdk"));
        out.push(Package {
            name,
            manifest,
            source_dirs: dedupe_nested(dirs),
            depends_on_soroban_sdk,
        });
    }
    let members = json["workspace_members"]
        .as_array()
        .map_or(out.len(), Vec::len);
    Ok((out, members > 1))
}

/// Drop directories already covered by a parent in the set (e.g. `src/bin` under `src`).
fn dedupe_nested(dirs: BTreeSet<PathBuf>) -> Vec<PathBuf> {
    let mut kept: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        if !kept.iter().any(|k| dir.starts_with(k)) {
            kept.push(dir);
        }
    }
    kept
}

/// Fallback without cargo: one package, read from `Cargo.toml`.
fn parse_single_package(manifest: &Path) -> Result<Package, String> {
    let text = std::fs::read_to_string(manifest)
        .map_err(|e| format!("cannot read `{}`: {e}", manifest.display()))?;
    let doc: toml::Value =
        toml::from_str(&text).map_err(|e| format!("cannot parse `{}`: {e}", manifest.display()))?;
    let pkg = doc.get("package").ok_or_else(|| {
        format!(
            "`{}` is a workspace manifest; scanning workspaces needs cargo on PATH",
            manifest.display()
        )
    })?;
    let name = pkg
        .get("name")
        .and_then(toml::Value::as_str)
        .unwrap_or("package")
        .to_string();
    let dir = manifest.parent().unwrap_or(Path::new("."));
    let mut dirs = BTreeSet::new();
    let explicit = doc
        .get("lib")
        .into_iter()
        .chain(
            doc.get("bin")
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten(),
        )
        .filter_map(|t| t.get("path").and_then(toml::Value::as_str));
    for path in explicit {
        if let Some(parent) = dir.join(path).parent() {
            dirs.insert(parent.to_path_buf());
        }
    }
    if dirs.is_empty() || dir.join("src").is_dir() {
        dirs.insert(dir.join("src"));
    }
    let depends_on_soroban_sdk = doc
        .get("dependencies")
        .and_then(|d| d.get("soroban-sdk"))
        .is_some();
    Ok(Package {
        name,
        manifest: manifest.to_path_buf(),
        source_dirs: dedupe_nested(dirs),
        depends_on_soroban_sdk,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A fresh directory under the system temp dir, removed on drop.
    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let n = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p =
                std::env::temp_dir().join(format!("sg-manifest-{tag}-{}-{n}", std::process::id()));
            fs::create_dir_all(&p).unwrap();
            TempDir(p.canonicalize().unwrap())
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn single_package_scans_only_its_src_directory() {
        let dir = TempDir::new("a");
        let root = dir.0.clone();
        write(&root.join("Cargo.toml"), "[package]\nname = \"token\"\nversion = \"0.1.0\"\n[dependencies]\nsoroban-sdk = \"22\"\n");
        write(&root.join("src/lib.rs"), "");
        write(
            &root.join("nested/Cargo.toml"),
            "[package]\nname = \"other\"\n",
        );
        let pkg = parse_single_package(&root.join("Cargo.toml")).unwrap();
        assert_eq!(pkg.name, "token");
        assert_eq!(pkg.source_dirs, vec![root.join("src")]);
        assert!(pkg.depends_on_soroban_sdk);
    }

    #[test]
    fn explicit_lib_path_is_used() {
        let dir = TempDir::new("b");
        let root = dir.0.clone();
        write(
            &root.join("Cargo.toml"),
            "[package]\nname = \"c\"\n[lib]\npath = \"contract/lib.rs\"\n",
        );
        write(&root.join("contract/lib.rs"), "");
        let pkg = parse_single_package(&root.join("Cargo.toml")).unwrap();
        assert_eq!(pkg.source_dirs, vec![root.join("contract")]);
    }

    #[test]
    fn workspace_metadata_selects_soroban_members() {
        let json = serde_json::json!({
            "packages": [
                {"name": "token", "manifest_path": "/ws/contracts/token/Cargo.toml",
                 "targets": [{"kind": ["cdylib"], "src_path": "/ws/contracts/token/src/lib.rs"},
                             {"kind": ["test"], "src_path": "/ws/contracts/token/tests/it.rs"}],
                 "dependencies": [{"name": "soroban-sdk"}]},
                {"name": "xtask", "manifest_path": "/ws/xtask/Cargo.toml",
                 "targets": [{"kind": ["bin"], "src_path": "/ws/xtask/src/main.rs"}],
                 "dependencies": []}
            ],
            "workspace_members": ["token", "xtask"]
        });
        let (pkgs, is_ws) = parse_metadata(&json).unwrap();
        assert!(is_ws);
        assert_eq!(
            pkgs[0].source_dirs,
            vec![PathBuf::from("/ws/contracts/token/src")]
        );
        assert!(pkgs[0].depends_on_soroban_sdk);
        assert!(!pkgs[1].depends_on_soroban_sdk);
    }

    #[test]
    fn missing_manifest_is_an_error() {
        assert!(resolve(Path::new("/definitely/not/Cargo.toml"), None).is_err());
    }
}
