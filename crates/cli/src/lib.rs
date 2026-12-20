pub mod baseline;
pub mod config;

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// Output formats supported by `--report <FORMAT>=<FILE>` and the single-format flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReportFormat {
    Json,
    Sarif,
    Markdown,
    Pretty,
}

impl ReportFormat {
    /// Parse a format name as accepted by `--report <FORMAT>=<FILE>`.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            "markdown" | "md" => Ok(Self::Markdown),
            "pretty" | "text" => Ok(Self::Pretty),
            other => Err(format!(
                "unknown report format '{other}' (expected one of: json, sarif, markdown, pretty)"
            )),
        }
    }

    /// Canonical name of the format.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Sarif => "sarif",
            Self::Markdown => "markdown",
            Self::Pretty => "pretty",
        }
    }
}

impl fmt::Display for ReportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single `--report <FORMAT>=<FILE>` destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportTarget {
    pub format: ReportFormat,
    /// Destination path, or `None` when the target is stdout (`-`).
    pub path: Option<PathBuf>,
}

impl ReportTarget {
    /// Parse a `FORMAT=FILE` specification. `-` as the file means stdout.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let (format, file) = spec.split_once('=').ok_or_else(|| {
            format!("invalid report specification '{spec}' (expected FORMAT=FILE)")
        })?;
        let format = ReportFormat::parse(format)?;
        let file = file.trim();
        if file.is_empty() {
            return Err(format!(
                "invalid report specification '{spec}': missing output file"
            ));
        }
        let path = if file == "-" {
            None
        } else {
            Some(PathBuf::from(file))
        };
        Ok(Self { format, path })
    }

    /// Whether this target writes to stdout.
    pub fn is_stdout(&self) -> bool {
        self.path.is_none()
    }
}

/// Parse and validate a list of `--report` specifications.
///
/// At most one target may write to stdout.
pub fn parse_report_targets<I, S>(specs: I) -> Result<Vec<ReportTarget>, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut targets = Vec::new();
    for spec in specs {
        targets.push(ReportTarget::parse(spec.as_ref())?);
    }
    validate_report_targets(&targets)?;
    Ok(targets)
}

/// Validate a set of report targets: at most one stdout target.
pub fn validate_report_targets(targets: &[ReportTarget]) -> Result<(), String> {
    let stdout_count = targets.iter().filter(|t| t.is_stdout()).count();
    if stdout_count > 1 {
        return Err(
            "at most one --report target may write to stdout ('-')".to_string(),
        );
    }
    Ok(())
}

/// Normalize a path lexically (without touching the filesystem) by removing
/// `.` components and resolving `..` where possible.
pub fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Compute the deepest common ancestor directory of the given paths.
///
/// Returns `None` when the list is empty. When only one path is given, its
/// parent directory is returned (or the path itself if it has no parent).
pub fn common_ancestor(paths: &[PathBuf]) -> Option<PathBuf> {
    let mut iter = paths.iter();
    let first = iter.next()?;
    let first_norm = normalize_path(first);
    let mut common: Vec<Component<'_>> = first_norm.components().collect();
    // For a single file path, prefer its parent directory as the base.
    if paths.len() == 1 && first_norm.is_file_like() {
        common.pop();
    }
    for path in iter {
        let norm = normalize_path(path);
        let comps: Vec<Component<'_>> = norm.components().collect();
        let shared = common
            .iter()
            .zip(comps.iter())
            .take_while(|(a, b)| a == b)
            .count();
        common.truncate(shared);
        if common.is_empty() {
            break;
        }
    }
    let mut result = PathBuf::new();
    for component in common {
        result.push(component.as_os_str());
    }
    if result.as_os_str().is_empty() {
        result.push(".");
    }
    Some(result)
}

/// Deduplicate paths while preserving their first-seen order.
pub fn dedupe_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for path in paths {
        let key = normalize_path(path);
        if seen.insert(key) {
            out.push(path.clone());
        }
    }
    out
}

/// Merge and deduplicate findings from several scans, preserving order.
///
/// Findings are considered duplicates when their `key` values match.
pub fn merge_dedup<T, K, F>(items: impl IntoIterator<Item = T>, mut key: F) -> Vec<T>
where
    K: Ord,
    F: FnMut(&T) -> K,
{
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(key(&item)) {
            out.push(item);
        }
    }
    out
}

/// Small helper trait used by [`common_ancestor`] to decide whether a path
/// looks like a file (has an extension) rather than a directory.
trait IsFileLike {
    fn is_file_like(&self) -> bool;
}

impl IsFileLike for Path {
    fn is_file_like(&self) -> bool {
        self.extension().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_report_formats() {
        assert_eq!(ReportFormat::parse("json").unwrap(), ReportFormat::Json);
        assert_eq!(ReportFormat::parse("SARIF").unwrap(), ReportFormat::Sarif);
        assert_eq!(
            ReportFormat::parse("markdown").unwrap(),
            ReportFormat::Markdown
        );
        assert_eq!(ReportFormat::parse("pretty").unwrap(), ReportFormat::Pretty);
        assert!(ReportFormat::parse("xml").is_err());
    }

    #[test]
    fn parses_report_targets() {
        let target = ReportTarget::parse("sarif=results.sarif").unwrap();
        assert_eq!(target.format, ReportFormat::Sarif);
        assert_eq!(target.path, Some(PathBuf::from("results.sarif")));
        assert!(!target.is_stdout());

        let stdout = ReportTarget::parse("json=-").unwrap();
        assert_eq!(stdout.format, ReportFormat::Json);
        assert!(stdout.is_stdout());

        assert!(ReportTarget::parse("json").is_err());
        assert!(ReportTarget::parse("json=").is_err());
    }

    #[test]
    fn rejects_multiple_stdout_targets() {
        let err = parse_report_targets(["json=-", "markdown=-"]).unwrap_err();
        assert!(err.contains("stdout"));
        assert!(parse_report_targets(["json=-", "markdown=comment.md"]).is_ok());
    }

    #[test]
    fn computes_common_ancestor() {
        let paths = vec![
            PathBuf::from("contracts/a/src/lib.rs"),
            PathBuf::from("contracts/b/src/lib.rs"),
        ];
        assert_eq!(
            common_ancestor(&paths),
            Some(PathBuf::from("contracts"))
        );
        assert_eq!(
            common_ancestor(&[PathBuf::from("contracts/a")]),
            Some(PathBuf::from("contracts/a"))
        );
        assert_eq!(common_ancestor(&[]), None);
    }

    #[test]
    fn dedupes_paths_preserving_order() {
        let paths = vec![
            PathBuf::from("contracts/a"),
            PathBuf::from("./contracts/a"),
            PathBuf::from("contracts/b"),
        ];
        assert_eq!(
            dedupe_paths(&paths),
            vec![PathBuf::from("contracts/a"), PathBuf::from("contracts/b")]
        );
    }

    #[test]
    fn merges_and_dedupes_findings() {
        let merged = merge_dedup(vec![1, 2, 2, 3, 1], |n| *n);
        assert_eq!(merged, vec![1, 2, 3]);
    }
}