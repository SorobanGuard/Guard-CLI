//! `soroban-guard.toml` configuration file support.

use serde::Deserialize;
use std::path::{Path, PathBuf};

/// Top-level config file structure.
///
/// `deny_unknown_fields` turns a typo'd or misplaced key (e.g. `[check]`
/// instead of `[checks]`) into the same malformed-config error as invalid
/// TOML, instead of silently parsing and doing nothing.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GuardConfig {
    pub scan: ScanConfig,
    pub checks: ChecksConfig,
    pub rules: RulesConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanConfig {
    /// Default scan path (overridden by the CLI positional argument).
    pub path: Option<String>,
    /// Severity threshold for the `--fail-on` exit gate ("high" | "medium" | "low").
    ///
    /// Equivalent to the `--fail-on` flag (the flag wins if both are set): the
    /// process exits `1` when a finding at or above this severity is present.
    /// This does **not** filter findings out of the printed output.
    pub min_severity: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChecksConfig {
    /// Check names to skip.
    pub disabled: Vec<String>,
    pub sensitive_names: SensitiveNamesConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SensitiveNamesConfig {
    /// Extra function names added to the built-in `SENSITIVE_NAMES` list.
    pub extra: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RulesConfig {
    /// User-defined rules forbidding specific calls or paths.
    pub forbid: Vec<ForbidRule>,
}

/// A single `[[rules.forbid]]` entry.
///
/// Deliberately tiny: a rule matches either a method name (optionally
/// narrowed by receiver text) or a path prefix, optionally restricted to a
/// set of file globs. Anything richer belongs in a real check.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ForbidRule {
    /// Rule identifier; reported as `custom/<id>`.
    pub id: String,
    /// Severity: "high" | "medium" | "low".
    pub severity: String,
    /// Method name to forbid (mutually exclusive with `path`).
    pub method: Option<String>,
    /// Path prefix to forbid (mutually exclusive with `method`).
    pub path: Option<String>,
    /// Human-readable message attached to each finding.
    pub message: String,
    /// Optional globs restricting which files the rule applies to.
    pub paths: Vec<String>,
    /// Optional receiver text the method call must be made on.
    pub receiver: Option<String>,
}

impl ForbidRule {
    /// The check name this rule reports under: `custom/<id>`.
    pub fn check_name(&self) -> String {
        format!("custom/{}", self.id)
    }
}

/// Validate the user-defined forbid rules, returning an error string (for
/// exit-2 reporting) on the first problem found.
pub fn validate_forbid_rules(rules: &[ForbidRule]) -> Result<(), String> {
    let mut seen: Vec<&str> = Vec::with_capacity(rules.len());
    for (idx, rule) in rules.iter().enumerate() {
        let label = if rule.id.trim().is_empty() {
            format!("rules.forbid[{idx}]")
        } else {
            format!("rules.forbid[{idx}] (id = {:?})", rule.id)
        };

        if rule.id.trim().is_empty() {
            return Err(format!("{label}: `id` must not be empty"));
        }
        if seen.contains(&rule.id.as_str()) {
            return Err(format!("{label}: duplicate rule id {:?}", rule.id));
        }
        seen.push(rule.id.as_str());

        match rule.severity.as_str() {
            "high" | "medium" | "low" => {}
            other => {
                return Err(format!(
                    "{label}: `severity` must be one of \"high\", \"medium\", \"low\" (got {other:?})"
                ));
            }
        }

        let has_method = rule.method.as_deref().is_some_and(|m| !m.trim().is_empty());
        let has_path = rule.path.as_deref().is_some_and(|p| !p.trim().is_empty());
        if rule.method.is_some() && !has_method {
            return Err(format!("{label}: `method` must not be empty"));
        }
        if rule.path.is_some() && !has_path {
            return Err(format!("{label}: `path` must not be empty"));
        }
        match (has_method, has_path) {
            (true, true) => {
                return Err(format!(
                    "{label}: specify exactly one of `method` or `path`, not both"
                ));
            }
            (false, false) => {
                return Err(format!("{label}: must specify one of `method` or `path`"));
            }
            _ => {}
        }

        if rule.message.trim().is_empty() {
            return Err(format!("{label}: `message` must not be empty"));
        }

        for pattern in &rule.paths {
            if pattern.trim().is_empty() {
                return Err(format!("{label}: `paths` entries must not be empty"));
            }
            if let Err(e) = glob::Pattern::new(pattern) {
                return Err(format!("{label}: invalid glob pattern {pattern:?}: {e}"));
            }
        }
    }
    Ok(())
}

/// Search upward from `scan_path` for the nearest `soroban-guard.toml`.
///
/// `scan_path` may be a file (single-file scans are supported) or a
/// directory; when it's a file, the search starts at its parent directory.
/// The search climbs through parent directories, checking each for
/// `soroban-guard.toml`, and stops — without finding one — at the
/// filesystem root or at the first directory that itself contains `.git`
/// (the project root; a config above it belongs to a different project and
/// must not be picked up by a scan inside this one).
///
/// Returns `None` when no config file is found before either stopping
/// condition is reached.
pub fn find_config_path(scan_path: &Path) -> Option<PathBuf> {
    let mut dir = if scan_path.is_file() {
        scan_path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    } else {
        scan_path.to_path_buf()
    };

    loop {
        let candidate = dir.join("soroban-guard.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
        // `.git` may be a directory (a normal checkout) or a file (a
        // worktree/submodule's gitdir pointer) — `.exists()` covers both,
        // `.is_dir()` alone would miss the file case.
        if dir.join(".git").exists() {
            return None;
        }
        dir = dir.parent()?.to_path_buf();
    }
}

/// Load and parse the nearest `soroban-guard.toml` found by searching
/// upward from `scan_path` (see [`find_config_path`]).
///
/// Returns `(None, None)` when no config file exists anywhere up the tree.
/// Returns an error string (for exit-2 reporting) when a config file is
/// found but is malformed. On success, the second element of the tuple is
/// the path of the config file that was used — `None` only when no config
/// was found at all — so a caller can report it (e.g. under `--verbose`).
pub fn load(scan_path: &Path) -> Result<(Option<GuardConfig>, Option<PathBuf>), String> {
    let Some(config_path) = find_config_path(scan_path) else {
        return Ok((None, None));
    };
    load_from_path(&config_path)
}

/// Load and parse exactly the given config file, skipping discovery.
///
/// Used for the explicit `--config <PATH>` flag. A missing or malformed
/// file is a hard error (for exit-2 reporting) — never silently ignored.
pub fn load_from_path(config_path: &Path) -> Result<(Option<GuardConfig>, Option<PathBuf>), String> {
    let raw = std::fs::read_to_string(config_path)
        .map_err(|e| format!("could not read {}: {e}", config_path.display()))?;
    let cfg: GuardConfig = toml::from_str(&raw)
        .map_err(|e| format!("{}: {e}", config_path.display()))?;
    validate_forbid_rules(&cfg.rules.forbid)
        .map_err(|e| format!("{}: {e}", config_path.display()))?;
    Ok((Some(cfg), Some(config_path.to_path_buf())))
}

/// Resolve the config to use, honoring the CLI flags.
///
/// Precedence: an explicit `--config <PATH>` wins and skips discovery;
/// `--no-config` disables discovery entirely (returns `(None, None)`);
/// otherwise the nearest `soroban-guard.toml` is discovered by walking up
/// from `scan_path` (see [`find_config_path`]).
pub fn resolve(
    scan_path: &Path,
    explicit: Option<&Path>,
    no_config: bool,
) -> Result<(Option<GuardConfig>, Option<PathBuf>), String> {
    if let Some(path) = explicit {
        return load_from_path(path);
    }
    if no_config {
        return Ok((None, None));
    }
    load(scan_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// A fresh, empty temp directory this test owns exclusively — never
    /// under any real project's tree, so `.git`/`soroban-guard.toml`
    /// belonging to *this* repo's own checkout can't leak into a result.
    fn temp_root(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "soroban-guard-config-{label}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn finds_config_in_the_scan_directory() {
        let root = temp_root("scandir");
        fs::write(root.join("soroban-guard.toml"), "[scan]\n").unwrap();

        assert_eq!(find_config_path(&root), Some(root.join("soroban-guard.toml")));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn finds_config_in_a_parent_directory() {
        let root = temp_root("parent");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("soroban-guard.toml"), "[scan]\n").unwrap();

        assert_eq!(
            find_config_path(&root.join("src")),
            Some(root.join("soroban-guard.toml"))
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn none_found_stops_at_a_git_root_without_erroring() {
        let root = temp_root("gitstop");
        fs::create_dir_all(root.join("repo/src")).unwrap();
        fs::create_dir_all(root.join("repo/.git")).unwrap();
        // No soroban-guard.toml anywhere under `repo/`.

        assert_eq!(find_config_path(&root.join("repo/src")), None);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn does_not_search_above_a_git_root_even_if_a_config_exists_there() {
        let root = temp_root("gitboundary");
        fs::create_dir_all(root.join("repo/src")).unwrap();
        fs::create_dir_all(root.join("repo/.git")).unwrap();
        // A config exists *above* the repo root — must not be picked up by
        // a scan inside `repo/`, since that would apply an unrelated
        // project's settings.
        fs::write(root.join("soroban-guard.toml"), "[scan]\n").unwrap();

        assert_eq!(find_config_path(&root.join("repo/src")), None);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn works_when_scan_path_is_a_file() {
        let root = temp_root("singlefile");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("soroban-guard.toml"), "[scan]\n").unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn f() {}").unwrap();

        assert_eq!(
            find_config_path(&root.join("src/lib.rs")),
            Some(root.join("soroban-guard.toml"))
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn load_returns_the_config_and_the_path_it_came_from() {
        let root = temp_root("load-ok");
        fs::write(
            root.join("soroban-guard.toml"),
            "[scan]\nmin_severity = \"medium\"\n",
        )
        .unwrap();

        let (cfg, path) = load(&root).unwrap();
        assert_eq!(cfg.unwrap().scan.min_severity.as_deref(), Some("medium"));
        assert_eq!(path, Some(root.join("soroban-guard.toml")));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn load_returns_none_none_when_nothing_is_found() {
        let root = temp_root("load-none");
        fs::create_dir_all(root.join(".git")).unwrap();

        let (cfg, path) = load(&root).unwrap();
        assert!(cfg.is_none());
        assert!(path.is_none());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn load_reports_a_malformed_config_as_an_error() {
        let root = temp_root("load-bad");
        fs::write(root.join("soroban-guard.toml"), "not valid toml [[[").unwrap();

        let err = load(&root).unwrap_err();
        assert!(err.contains("soroban-guard.toml"), "{err}");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn load_from_path_uses_exactly_the_given_file() {
        let root = temp_root("explicit");
        fs::create_dir_all(root.join("src")).unwrap();
        // A discovered config that must be ignored in favor of the explicit one.
        fs::write(root.join("soroban-guard.toml"), "[scan]\nmin_severity = \"low\"\n").unwrap();
        let explicit = root.join("shared-policy.toml");
        fs::write(&explicit, "[scan]\nmin_severity = \"high\"\n").unwrap();

        let (cfg, path) = resolve(&root.join("src"), Some(&explicit), false).unwrap();
        assert_eq!(cfg.unwrap().scan.min_severity.as_deref(), Some("high"));
        assert_eq!(path, Some(explicit));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn resolve_reports_a_missing_explicit_config_as_an_error() {
        let root = temp_root("explicit-missing");
        let missing = root.join("nope.toml");

        let err = resolve(&root, Some(&missing), false).unwrap_err();
        assert!(err.contains("nope.toml"), "{err}");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn resolve_reports_a_malformed_explicit_config_as_an_error() {
        let root = temp_root("explicit-bad");
        let bad = root.join("bad.toml");
        fs::write(&bad, "not valid toml [[[").unwrap();

        let err = resolve(&root, Some(&bad), false).unwrap_err();
        assert!(err.contains("bad.toml"), "{err}");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn resolve_with_no_config_skips_discovery() {
        let root = temp_root("no-config");
        fs::write(root.join("soroban-guard.toml"), "[scan]\n").unwrap();

        let (cfg, path) = resolve(&root, None, true).unwrap();
        assert!(cfg.is_none());
        assert!(path.is_none());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unknown_top_level_table_is_rejected() {
        let root = temp_root("unknown-table");
        fs::write(root.join("soroban-guard.toml"), "[check]\n").unwrap();

        let err = load(&root).unwrap_err();
        assert!(err.contains("soroban-guard.toml"), "{err}");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn parses_forbid_rules() {
        let root = temp_root("forbid-ok");
        fs::write(
            root.join("soroban-guard.toml"),
            r#"
[[rules.forbid]]
id = "no-prng"
severity = "high"
method = "prng"
message = "env.prng() is banned in this repo"
paths = ["src/lottery.rs", "src/**/*.rs"]
receiver = "env"

[[rules.forbid]]
id = "no-hashmap"
severity = "low"
path = "std::collections::HashMap"
message = "use BTreeMap instead"
"#,
        )
        .unwrap();

        let (cfg, _) = load(&root).unwrap();
        let rules = cfg.unwrap().rules.forbid;
        assert_eq!(rules.len(), 2);

        assert_eq!(rules[0].id, "no-prng");
        assert_eq!(rules[0].check_name(), "custom/no-prng");
        assert_eq!(rules[0].severity, "high");
        assert_eq!(rules[0].method.as_deref(), Some("prng"));
        assert!(rules[0].path.is_none());
        assert_eq!(rules[0].receiver.as_deref(), Some("env"));
        assert_eq!(rules[0].paths, vec!["src/lottery.rs", "src/**/*.rs"]);

        assert_eq!(rules[1].id, "no-hashmap");
        assert_eq!(rules[1].path.as_deref(), Some("std::collections::HashMap"));
        assert!(rules[1].method.is_none());
        assert!(rules[1].paths.is_empty());
        assert!(rules[1].receiver.is_none());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn forbid_rules_default_to_empty() {
        let root = temp_root("forbid-empty");
        fs::write(root.join("soroban-guard.toml"), "[scan]\n").unwrap();

        let (cfg, _) = load(&root).unwrap();
        assert!(cfg.unwrap().rules.forbid.is_empty());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn forbid_rule_validation_rejects_bad_rules() {
        let base = ForbidRule {
            id: "r".to_string(),
            severity: "high".to_string(),
            method: Some("prng".to_string()),
            path: None,
            message: "banned".to_string(),
            paths: Vec::new(),
            receiver: None,
        };
        assert!(validate_forbid_rules(&[base.clone()]).is_ok());

        let mut empty_id = base.clone();
        empty_id.id = "  ".to_string();
        assert!(validate_forbid_rules(&[empty_id]).unwrap_err().contains("id"));

        let mut bad_sev = base.clone();
        bad_sev.severity = "critical".to_string();
        assert!(validate_forbid_rules(&[bad_sev]).unwrap_err().contains("severity"));

        let mut both = base.clone();
        both.path = Some("src/lib.rs".to_string());
        assert!(validate_forbid_rules(&[both]).unwrap_err().contains("exactly one"));

        let mut neither = base.clone();
        neither.method = None;
        assert!(validate_forbid_rules(&[neither]).unwrap_err().contains("must specify one"));

        let mut empty_message = base.clone();
        empty_message.message = "".to_string();
        assert!(validate_forbid_rules(&[empty_message]).unwrap_err().contains("message"));

        let dup = validate_forbid_rules(&[base.clone(), base.clone()]).unwrap_err();
        assert!(dup.contains("duplicate"), "{dup}");
    }

    #[test]
    fn forbid_rule_validation_rejects_invalid_globs() {
        let rule = ForbidRule {
            id: "r".to_string(),
            severity: "medium".to_string(),
            method: Some("prng".to_string()),
            path: None,
            message: "banned".to_string(),
            paths: vec!["src/[unclosed.rs".to_string()],
            receiver: None,
        };
        let err = validate_forbid_rules(&[rule]).unwrap_err();
        assert!(err.contains("invalid glob"), "{err}");
    }

    #[test]
    fn load_reports_an_invalid_forbid_rule_as_an_error() {
        let root = temp_root("forbid-bad");
        fs::write(
            root.join("soroban-guard.toml"),
            r#"
[[rules.forbid]]
id = "no-prng"
severity = "urgent"
method = "prng"
message = "banned"
"#,
        )
        .unwrap();

        let err = load(&root).unwrap_err();
        assert!(err.contains("soroban-guard.toml"), "{err}");
        assert!(err.contains("severity"), "{err}");

        fs::remove_dir_all(root).unwrap();
    }
}
