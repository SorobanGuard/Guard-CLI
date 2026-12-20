//! Walk Rust sources, parse with `syn`, and run registered checks.
//!
//! Each [`Check`](soroban_guard_checks::Check) runs independently on the same parsed file;
//! findings are concatenated with no shared mutable state between checks.

use rayon::prelude::*;
use serde::Serialize;
use soroban_guard_checks::util::contractimpl_functions_with_type_excluding_test;
use soroban_guard_checks::{default_checks, Check, Finding};
use std::collections::HashSet;
use std::io::BufRead;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use syn::spanned::Spanned;
use thiserror::Error;
use walkdir::WalkDir;

/// The source line range of one `#[contractimpl]` method, paired with its enclosing type's
/// name — used to scope function-level suppressions to the specific `impl` block they were
/// written above, instead of matching any same-named method anywhere in the file.
struct FnSpan {
    impl_type: String,
    function_name: String,
    start_line: usize,
    end_line: usize,
}

fn build_fn_spans(file: &syn::File) -> Vec<FnSpan> {
    contractimpl_functions_with_type_excluding_test(file)
        .into_iter()
        .map(|(impl_type, method)| FnSpan {
            impl_type,
            function_name: method.sig.ident.to_string(),
            start_line: method.sig.ident.span().start().line,
            end_line: method.block.span().end().line,
        })
        .collect()
}

#[derive(Error, Debug)]
pub enum ScanError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("cannot read scan path {path}: {source}")]
    ScanRoot {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("Permission denied reading {path}")]
    PermissionDenied { path: PathBuf },
    #[error("IO error reading {path}: {source}")]
    IoRead {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("Failed to parse {path}: {message}")]
    Parse { path: PathBuf, message: String },
    #[error("Check `{check}` panicked on {path}: {message}")]
    CheckPanic {
        check: String,
        path: PathBuf,
        message: String,
    },
    #[error("Invalid glob pattern `{pattern}`: {reason}")]
    InvalidGlobPattern { pattern: String, reason: String },
    /// A WalkDir traversal error (e.g. permission-denied on a subdirectory).
    /// The scan is incomplete and must not be treated as clean.
    #[error("Directory traversal error at {path}: {reason}")]
    Traversal { path: PathBuf, reason: String },
    /// Every per-file error collected from a scan (in path order) instead of aborting
    /// on the first one, so a crate with several broken files gets one fix-and-rerun
    /// cycle instead of one per file.
    #[error("{} files failed to scan", .0.len())]
    Multiple(Vec<ScanError>),
}

/// The panic payload recovered from a [`Check`] that aborted mid-scan, in
/// serializable form so it can be surfaced to CI consumers via `--json`/`--sarif`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckPanic {
    /// Name of the check that panicked.
    pub check: String,
    /// Path of the file being analyzed when the check panicked.
    pub path: PathBuf,
    /// The recovered panic message (or a placeholder when it was not a string).
    pub message: String,
}

/// Only [`ScanError::CheckPanic`] carries a check name and a panic message, so it is
/// the only variant that converts. Any other error is handed back unchanged instead
/// of being dressed up as an "unknown" panic with an empty path, which would make a
/// parse or IO failure look like a bug in a check.
impl<'a> TryFrom<&'a ScanError> for CheckPanic {
    type Error = &'a ScanError;

    fn try_from(err: &'a ScanError) -> Result<Self, Self::Error> {
        match err {
            ScanError::CheckPanic {
                check,
                path,
                message,
            } => Ok(CheckPanic {
                check: check.clone(),
                path: path.clone(),
                message: message.clone(),
            }),
            other => Err(other),
        }
    }
}

/// Information about check panics encountered during a scan, alongside the findings.
///
/// A degraded scan (one or more checks panicked) is distinguishable from a clean one
/// by [`CheckPanicReport::is_degraded`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckPanicReport {
    /// Every check that panicked during the scan.
    pub panics: Vec<CheckPanic>,
}

impl CheckPanicReport {
    /// Whether any check panicked while the scan ran.
    pub fn is_degraded(&self) -> bool {
        !self.panics.is_empty()
    }

    /// Number of checks that panicked during the scan.
    pub fn len(&self) -> usize {
        self.panics.len()
    }

    /// Whether the report carries no panics.
    pub fn is_empty(&self) -> bool {
        self.panics.is_empty()
    }

    /// Build a report from the `check_panics` a scan returns. A
    /// [`ScanError::Multiple`] is searched recursively.
    ///
    /// Any variant other than [`ScanError::CheckPanic`] is a real scan failure, not
    /// a panic, so it is returned as the error rather than dropped: an empty report
    /// would claim "not degraded" about a scan that never finished.
    pub fn from_errors<'a, I>(errors: I) -> Result<Self, &'a ScanError>
    where
        I: IntoIterator<Item = &'a ScanError>,
    {
        fn collect<'a>(
            err: &'a ScanError,
            panics: &mut Vec<CheckPanic>,
        ) -> Result<(), &'a ScanError> {
            if let ScanError::Multiple(inner) = err {
                return inner.iter().try_for_each(|e| collect(e, panics));
            }
            panics.push(CheckPanic::try_from(err)?);
            Ok(())
        }

        let mut panics = Vec::new();
        for err in errors {
            collect(err, &mut panics)?;
        }
        Ok(CheckPanicReport { panics })
    }
}

#[derive(Default)]
struct Suppressions {
    line_checks: HashSet<(usize, String)>,
    /// Keyed on `(impl_type, function_name, check_name)` so a suppression above one
    /// `#[contractimpl]` method doesn't also silence a same-named method on a different type.
    function_checks: HashSet<(String, String, String)>,
}

fn has_generated_file_header(path: &Path) -> Result<bool, std::io::Error> {
    let file = std::fs::File::open(path)?;
    let mut reader = std::io::BufReader::new(file);
    let mut line = String::new();

    for _ in 0..5 {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with("// @generated")
            || trimmed.starts_with("// Code generated")
            || trimmed.starts_with("// DO NOT EDIT")
        {
            return Ok(true);
        }
    }

    Ok(false)
}

/// Parses `// soroban-guard: allow(a, b)`. Whitespace is optional after `//` and on
/// either side of `:` (`//soroban-guard:allow(x)` and `//  soroban-guard : allow(x)` are
/// accepted); `///` and `//!` doc comments are not suppressions.
fn parse_allow_checks(line: &str) -> Option<Vec<String>> {
    let rest = line.trim_start().strip_prefix("//")?.trim_start();
    let rest = rest.strip_prefix("soroban-guard")?.trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix("allow(")?;
    let (inside, _) = rest.split_once(')')?;
    let checks: Vec<String> = inside
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    (!checks.is_empty()).then_some(checks)
}

/// Index of the first line at or after `from` that carries actual code, skipping the
/// lines rustfmt and normal documentation routinely insert between a suppression
/// comment and the item it applies to: blank lines, `//` / `///` / `//!` comments, and
/// `#[...]` / `#![...]` attribute lines.
fn next_substantive_line(lines: &[&str], from: usize) -> Option<usize> {
    (from..lines.len()).find(|&i| {
        let t = lines[i].trim_start();
        !(t.is_empty() || t.starts_with("//") || t.starts_with("#[") || t.starts_with("#!["))
    })
}

fn parse_suppressions(source: &str, fn_spans: &[FnSpan]) -> Suppressions {
    let lines: Vec<&str> = source.lines().collect();
    let mut suppressions = Suppressions::default();

    for (idx, line) in lines.iter().enumerate() {
        let Some(checks) = parse_allow_checks(line) else {
            continue;
        };
        let Some(target_idx) = next_substantive_line(&lines, idx + 1) else {
            continue;
        };
        let target_line_number = target_idx + 1;
        // Resolve the target from the parsed `#[contractimpl]` spans, keyed on the line
        // the method starts on - never by scanning the raw text for `"fn "`, which also
        // matches comments, string literals, and type positions.
        if let Some(span) = fn_spans.iter().find(|s| s.start_line == target_line_number) {
            for check in checks {
                suppressions.function_checks.insert((
                    span.impl_type.clone(),
                    span.function_name.clone(),
                    check,
                ));
            }
        } else {
            for check in checks {
                suppressions.line_checks.insert((target_line_number, check));
            }
        }
    }

    suppressions
}

fn is_suppressed(finding: &Finding, suppressions: &Suppressions, fn_spans: &[FnSpan]) -> bool {
    if suppressions
        .line_checks
        .contains(&(finding.line, finding.check_name.clone()))
    {
        return true;
    }
    let impl_type = fn_spans
        .iter()
        .find(|s| {
            // When a check leaves function_name empty (e.g. unchecked-divisor,
            // symbol-key-collision, mutable-global-state), fall back to line-range
            // containment so a function-scoped suppression above the enclosing method
            // still silences the finding.
            (finding.function_name.is_empty() || s.function_name == finding.function_name)
                && s.start_line <= finding.line
                && finding.line <= s.end_line
        })
        .map(|s| s.impl_type.clone())
        .unwrap_or_default();

    // When the finding has an empty function_name (some checks intentionally omit it),
    // look up the suppression using the actual function name from the span so the
    // function_checks key matches what parse_suppressions inserted.
    let lookup_fn_name = if finding.function_name.is_empty() {
        fn_spans
            .iter()
            .find(|s| {
                s.impl_type == impl_type
                    && s.start_line <= finding.line
                    && finding.line <= s.end_line
            })
            .map(|s| s.function_name.as_str())
            .unwrap_or("")
    } else {
        finding.function_name.as_str()
    };

    suppressions.function_checks.contains(&(
        impl_type,
        lookup_fn_name.to_string(),
        finding.check_name.clone(),
    ))
}

/// The path relative to `root` shown in findings: the bare file name when `root`
/// itself is a single file, otherwise the path stripped of the `root` prefix.
/// Shared by every scan entry point so the copies of this logic can't drift (issue #630).
fn file_label(path: &Path, root: &Path) -> String {
    if root.is_file() {
        path.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string()
    } else {
        path.strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string()
    }
}

/// Drop only findings that are identical in everything a reader would use to tell
/// them apart. Keying on `(file, line, check_name)` alone collapsed distinct
/// same-line findings from checks that legitimately report more than once per line
/// (e.g. one `unchecked-arithmetic` hit per operator).
fn dedup_findings(findings: &mut Vec<Finding>) {
    let mut seen = HashSet::new();
    findings.retain(|f| {
        seen.insert((
            f.file_path.clone(),
            f.line,
            f.check_name.clone(),
            f.function_name.clone(),
            f.description.clone(),
            f.severity,
        ))
    });
}

/// Drop the medium-severity `integer-division-truncation` finding when the same
/// file/line/function already has a high-severity `unchecked-divisor` finding.
/// Both checks fire on the exact same non-literal `a / b` expression, so reporting
/// both is redundant signal for one underlying division.
fn suppress_redundant_division_finding(findings: &mut Vec<Finding>) {
    let divisor_hits: HashSet<(String, usize, String)> = findings
        .iter()
        .filter(|f| f.check_name == "unchecked-divisor")
        .map(|f| (f.file_path.clone(), f.line, f.function_name.clone()))
        .collect();
    findings.retain(|f| {
        f.check_name != "integer-division-truncation"
            || !divisor_hits.contains(&(f.file_path.clone(), f.line, f.function_name.clone()))
    });
}

/// Canonicalize a scan root, naming the path in the error instead of the bare
/// `io::Error` that `Path::canonicalize` alone would surface (issue #628).
fn canonicalize_root(root: &Path) -> Result<PathBuf, ScanError> {
    root.canonicalize().map_err(|source| ScanError::ScanRoot {
        path: root.to_path_buf(),
        source,
    })
}

/// Whether `path` should be skipped by the scanner (and, via this same helper, by the
/// CLI's watch-mode event filter): any component named `target` or `.git`.
///
/// Shared so the watcher can't drift from the scanner's own skip-list and re-trigger
/// on build artifacts under `target/` (issue #627).
pub fn is_ignored_path(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c.as_os_str().to_str(), Some("target" | ".git")))
}

/// The path relative to `root` shown in findings: the bare file name when `root`

/// Path used to sort a [`ScanError`] for deterministic multi-error reporting (#629).
fn scan_error_path(err: &ScanError) -> PathBuf {
    match err {
        ScanError::ScanRoot { path, .. }
        | ScanError::PermissionDenied { path }
        | ScanError::IoRead { path, .. }
        | ScanError::Parse { path, .. }
        | ScanError::CheckPanic { path, .. }
        | ScanError::Traversal { path, .. } => path.clone(),
        ScanError::Io(_) | ScanError::InvalidGlobPattern { .. } | ScanError::Multiple(_) => {
            PathBuf::new()
        }
    }
}

/// Collect the per-file results of a parallel scan. When every file succeeded,
/// returns the values in whatever order rayon produced them (callers sort as
/// needed). When one or more files failed, every error is collected — not just
/// the first one rayon happened to observe — sorted by path so the report is
/// deterministic across runs, and returned together as `ScanError::Multiple`
/// (issue #629).
fn collect_scan_results<T>(results: Vec<Result<T, ScanError>>) -> Result<Vec<T>, ScanError> {
    let mut oks = Vec::with_capacity(results.len());
    let mut errs = Vec::new();
    for result in results {
        match result {
            Ok(value) => oks.push(value),
            Err(err) => errs.push(err),
        }
    }
    if errs.is_empty() {
        Ok(oks)
    } else {
        errs.sort_by(|a, b| scan_error_path(a).cmp(&scan_error_path(b)));
        Err(ScanError::Multiple(errs))
    }
}

/// Compile a list of glob source strings into `glob::Pattern`s, surfacing the first
/// invalid pattern as `ScanError::InvalidGlobPattern`. Shared by the exclude and
/// include filters so `--include`/`--exclude` stay behaviourally identical.
fn compile_globs(patterns: &[String]) -> Result<Vec<glob::Pattern>, ScanError> {
    let mut compiled = Vec::with_capacity(patterns.len());
    for p in patterns {
        match glob::Pattern::new(p) {
            Ok(pattern) => compiled.push(pattern),
            Err(e) => {
                return Err(ScanError::InvalidGlobPattern {
                    pattern: p.clone(),
                    reason: e.to_string(),
                })
            }
        }
    }
    Ok(compiled)
}

/// Result of applying the shared source-file filter to one candidate path.
enum PathVerdict {
    /// A `.rs` file that passed every filter and should be scanned.
    Scan,
    /// A `.rs` file omitted because it carries a generated-file header.
    GeneratedSkip,
    /// Not a `.rs` file, or excluded by an exclude/include glob.
    Reject,
}

fn glob_hit(patterns: &[glob::Pattern], label: &Path, path: &Path) -> bool {
    patterns
        .iter()
        .any(|p| p.matches_path(label) || p.matches_path(path))
}

/// The single filter every scan entry point applies to a candidate source file:
/// `.rs` extension, exclude globs, include globs (when non-empty), then the
/// generated-file header check. `label` is the path relative to the scan root.
fn classify_rust_path(
    path: &Path,
    label: &Path,
    exclude_patterns: &[glob::Pattern],
    include_patterns: &[glob::Pattern],
) -> Result<PathVerdict, ScanError> {
    if path.extension().and_then(|e| e.to_str()) != Some("rs") {
        return Ok(PathVerdict::Reject);
    }
    if glob_hit(exclude_patterns, label, path) {
        return Ok(PathVerdict::Reject);
    }
    if !include_patterns.is_empty() && !glob_hit(include_patterns, label, path) {
        return Ok(PathVerdict::Reject);
    }
    if has_generated_file_header(path)? {
        return Ok(PathVerdict::GeneratedSkip);
    }
    Ok(PathVerdict::Scan)
}

/// Collect `.rs` paths under `root`, applying exclude/include glob filters and skipping
/// files that carry a generated-file header. Returns `(paths, files_skipped)` where
/// `files_skipped` is the count of files omitted due to the generated-file header.
fn collect_rust_paths(
    root: &Path,
    excludes: &[String],
    includes: &[String],
) -> Result<(Vec<PathBuf>, usize), ScanError> {
    let exclude_patterns = compile_globs(excludes)?;
    let include_patterns = compile_globs(includes)?;

    if root.is_file() {
        return Ok((vec![root.to_path_buf()], 0));
    }

    let mut files_skipped = 0;
    let mut paths = Vec::new();
    for entry in WalkDir::new(root).follow_links(false).into_iter() {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                // Surface traversal errors (permission-denied on a directory,
                // vanished path, symlink loop, etc.) as a hard failure.  A
                // deploy-gating tool must not present an incomplete scan as clean.
                let path = e
                    .path()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| root.to_path_buf());
                return Err(ScanError::Traversal {
                    path,
                    reason: e.to_string(),
                });
            }
        };
        let path = entry.path();
        let file_type = entry.file_type();
        // WalkDir reports the link's own type when follow_links(false) is used.
        // Follow only the final metadata check for file symlinks so linked Rust
        // sources are scanned without recursively traversing linked directories.
        if !file_type.is_file() && !(file_type.is_symlink() && path.is_file()) {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        if is_ignored_path(path) {
            continue;
        }
        let label = path.strip_prefix(root).unwrap_or(path);
        match classify_rust_path(path, label, &exclude_patterns, &include_patterns) {
            Ok(PathVerdict::Scan) => paths.push(path.to_path_buf()),
            Ok(PathVerdict::GeneratedSkip) => files_skipped += 1,
            Ok(PathVerdict::Reject) => {}
            // An unreadable file must not abort the whole scan (a `0600` file in a shared
            // checkout, a broken symlink, a race with WalkDir's listing). Warn naming the
            // path and skip it, matching the warn-and-continue precedent for check panics.
            Err(e) => {
                warn_skipping_unreadable(path, e);
                continue;
            }
        }
    }

    Ok((paths, files_skipped))
}

/// Report a file that could not be classified (unreadable, vanished, a broken
/// symlink) and let the caller skip it. Shared by [`collect_rust_paths`] and
/// [`scan_files`] so both treat one bad file the same way: warn, don't abort.
fn warn_skipping_unreadable(path: &Path, e: ScanError) {
    let err = match &e {
        ScanError::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied => {
            ScanError::PermissionDenied {
                path: path.to_path_buf(),
            }
        }
        _ => e,
    };
    eprintln!("warning: {err}, skipping file");
}

fn run_checks_for_file(
    path: &Path,
    root: &Path,
    checks: &[Box<dyn Check + Send + Sync>],
) -> Result<(Vec<Finding>, Vec<ScanError>), ScanError> {
    let content = std::fs::read_to_string(path).map_err(|e| ScanError::IoRead {
        path: path.to_path_buf(),
        source: e,
    })?;
    let syn_file = syn::parse_file(&content).map_err(|e| ScanError::Parse {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let file_label = file_label(path, root);
    let fn_spans = build_fn_spans(&syn_file);
    let suppressions = parse_suppressions(&content, &fn_spans);

    let mut findings: Vec<Finding> = Vec::new();
    let mut check_panics: Vec<ScanError> = Vec::new();
    for check in checks {
        let check_name = check.name().to_string();
        match catch_unwind(AssertUnwindSafe(|| check.run(&syn_file, &content))) {
            Ok(mut hits) => {
                for finding in &mut hits {
                    finding.file_path.clone_from(&file_label);
                }
                findings.extend(
                    hits.into_iter()
                        .filter(|finding| !is_suppressed(finding, &suppressions, &fn_spans)),
                );
            }
            Err(payload) => {
                let message = if let Some(msg) = payload.downcast_ref::<&str>() {
                    msg.to_string()
                } else if let Some(msg) = payload.downcast_ref::<String>() {
                    msg.clone()
                } else {
                    "panic payload was not a string".to_string()
                };
                check_panics.push(ScanError::CheckPanic {
                    check: check_name,
                    path: path.to_path_buf(),
                    message,
                });
            }
        }
    }

    findings.sort_by_key(|f| f.line);
    suppress_redundant_division_finding(&mut findings);
    dedup_findings(&mut findings);
    Ok((findings, check_panics))
}

/// Findings for a single source file.
#[derive(Debug, Clone)]
pub struct FileScanResult {
    pub file_path: String,
    pub findings: Vec<Finding>,
}

/// A file that was deliberately not scanned, with the reason why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedFile {
    /// Path of the skipped file, relative to the scan root (or the bare file name
    /// when the root is itself a file), with `/` separators.
    pub path: String,
    /// Human-readable reason the file was skipped.
    pub reason: String,
}

/// A file that could not be parsed, so none of its checks ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParseFailure {
    /// Path of the unparsable file, relative to the scan root (or the bare file name
    /// when the root is itself a file), with `/` separators.
    pub path: String,
    /// The parser's error message.
    pub message: String,
}

/// Everything a scan observed besides findings: files that were skipped, files that
/// failed to parse, and checks that panicked. Used by report formats (SARIF) to
/// surface a partial scan instead of presenting it as a clean one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanDiagnostics {
    /// Files omitted because they carry a generated-file header.
    pub skipped: Vec<SkippedFile>,
    /// Files that failed to parse.
    pub parse_failures: Vec<ParseFailure>,
    /// Checks that panicked while running.
    pub check_panics: Vec<CheckPanic>,
}

impl ScanDiagnostics {
    /// Whether the scan was incomplete in any way.
    pub fn is_degraded(&self) -> bool {
        !self.skipped.is_empty() || !self.parse_failures.is_empty() || !self.check_panics.is_empty()
    }
}

/// The outcome of a scan: findings plus the diagnostics needed to tell a partial
/// scan from a clean one.
#[derive(Debug, Clone, Default)]
pub struct ScanOutcome {
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub diagnostics: ScanDiagnostics,
}

/// The outcome of a scan that groups findings per source file.
#[derive(Debug, Clone, Default)]
pub struct FileScanOutcome {
    pub results: Vec<FileScanResult>,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub diagnostics: ScanDiagnostics,
}

/// The reason recorded for a generated-file skip.
const GENERATED_SKIP_REASON: &str = "file carries a generated-file header";

/// Split a `ScanError` (possibly a `ScanError::Multiple`) into the parse failures and
/// check panics it carries, labelling paths relative to `root`. Any other variant is
/// returned as an error, since it is a real scan failure rather than a diagnostic.
fn split_scan_errors(
    err: &ScanError,
    root: &Path,
) -> Result<(Vec<ParseFailure>, Vec<CheckPanic>), &ScanError> {
    fn collect<'a>(
        err: &'a ScanError,
        root: &Path,
        parse_failures: &mut Vec<ParseFailure>,
        check_panics: &mut Vec<CheckPanic>,
    ) -> Result<(), &'a ScanError> {
        match err {
            ScanError::Multiple(inner) => {
                inner
                    .iter()
                    .try_for_each(|e| collect(e, root, parse_failures, check_panics))
            }
            ScanError::Parse { path, message } => {
                parse_failures.push(ParseFailure {
                    path: file_label(path, root),
                    message: message.clone(),
                });
                Ok(())
            }
            ScanError::CheckPanic {
                check,
                path,
                message,
            } => {
                check_panics.push(CheckPanic {
                    check: check.clone(),
                    path: PathBuf::from(file_label(path, root)),
                    message: message.clone(),
                });
                Ok(())
            }
            other => Err(other),
        }
    }

    let mut parse_failures = Vec::new();
    let mut check_panics = Vec::new();
    collect(err, root, &mut parse_failures, &mut check_panics)?;
    Ok((parse_failures, check_panics))
}

/// Sort diagnostics deterministically so reports don't depend on rayon's scheduling.
fn sort_diagnostics(diagnostics: &mut ScanDiagnostics) {
    diagnostics.skipped.sort_by(|a, b| a.path.cmp(&b.path));
    diagnostics
        .parse_failures
        .sort_by(|a, b| a.path.cmp(&b.path));
    diagnostics.check_panics.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.check.cmp(&b.check))
            .then_with(|| a.message.cmp(&b.message))
    });
}

/// Collect the paths of generated files skipped under `root`, in walk order.
fn collect_generated_skips(
    root: &Path,
    excludes: &[String],
    includes: &[String],
) -> Result<Vec<SkippedFile>, ScanError> {
    let exclude_patterns = compile_globs(excludes)?;
    let include_patterns = compile_globs(includes)?;
    if root.is_file() {
        return Ok(Vec::new());
    }
    let mut skipped = Vec::new();
    for entry in WalkDir::new(root).follow_links(false).into_iter() {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let file_type = entry.file_type();
        if !file_type.is_file() && !(file_type.is_symlink() && path.is_file()) {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        if is_ignored_path(path) {
            continue;
        }
        let label = path.strip_prefix(root).unwrap_or(path);
        if let Ok(PathVerdict::GeneratedSkip) =
            classify_rust_path(path, label, &exclude_patterns, &include_patterns)
        {
            skipped.push(SkippedFile {
                path: file_label(path, root),
                reason: GENERATED_SKIP_REASON.to_string(),
            });
        }
    }
    Ok(skipped)
}

/// Recursively scan `.rs` files under `root` and aggregate findings from every default check.
///
/// `root` may be a directory **or a single `.rs` file**. When a file path is given it is scanned
/// directly without any directory walk.
///
/// `excludes` are glob patterns (e.g. `vendor/**`, `**/generated/*.rs`) matched against each
/// file's path relative to `root`; matching files are skipped entirely.
///
/// `includes` are glob patterns; when non-empty only files matching at least one pattern are
/// scanned. When `includes` is empty all `.rs` files (minus excludes and generated-file
/// headers) are scanned.
///
/// Returns `(findings, files_scanned, files_skipped, check_panics)` where `files_skipped`
/// counts files omitted because they carry a generated-file header, and `check_panics`
/// lists every check that panicked during the scan (see [`CheckPanicReport`]).
pub fn scan_directory(
    root: &Path,
    excludes: &[String],
    includes: &[String],
) -> Result<(Vec<Finding>, usize, usize, Vec<ScanError>), ScanError> {
    let root = canonicalize_root(root)?;
    let checks = default_checks();
    let (paths, files_skipped) = collect_rust_paths(&root, excludes, includes)?;
    let files_scanned = paths.len();

    let (collected, panics): (Vec<Vec<Finding>>, Vec<Vec<ScanError>>) = collect_scan_results(
        paths
            .par_iter()
            .map(|path| run_checks_for_file(path, &root, &checks))
            .collect(),
    )?
    .into_iter()
    .unzip();

    let mut findings: Vec<Finding> = collected.into_iter().flatten().collect();
    let check_panics: Vec<ScanError> = panics.into_iter().flatten().collect();

    findings.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line.cmp(&b.line))
    });
    dedup_findings(&mut findings);
    Ok((findings, files_scanned, files_skipped, check_panics))
}

/// Like [`scan_directory`], but returns a [`ScanOutcome`] that also carries the
/// diagnostics (skipped generated files, parse failures, check panics) needed to
/// report a partial scan. The error/exit-code behaviour is unchanged: a parse
/// failure still returns `Err`, and the diagnostics are only available on success.
pub fn scan_directory_with_diagnostics(
    root: &Path,
    excludes: &[String],
    includes: &[String],
) -> Result<ScanOutcome, ScanError> {
    let root = canonicalize_root(root)?;
    let checks = default_checks();
    let (paths, files_skipped) = collect_rust_paths(&root, excludes, includes)?;
    let files_scanned = paths.len();

    let (collected, panics): (Vec<Vec<Finding>>, Vec<Vec<ScanError>>) = collect_scan_results(
        paths
            .par_iter()
            .map(|path| run_checks_for_file(path, &root, &checks))
            .collect(),
    )?
    .into_iter()
    .unzip();

    let mut findings: Vec<Finding> = collected.into_iter().flatten().collect();
    let check_panics: Vec<ScanError> = panics.into_iter().flatten().collect();

    findings.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line.cmp(&b.line))
    });
    dedup_findings(&mut findings);

    let mut diagnostics = ScanDiagnostics {
        skipped: collect_generated_skips(&root, excludes, includes)?,
        parse_failures: Vec::new(),
        check_panics: Vec::new(),
    };
    for err in &check_panics {
        let (mut parse_failures, mut panics) = split_scan_errors(err, &root)?;
        diagnostics.parse_failures.append(&mut parse_failures);
        diagnostics.check_panics.append(&mut panics);
    }
    sort_diagnostics(&mut diagnostics);

    Ok(ScanOutcome {
        findings,
        files_scanned,
        files_skipped,
        diagnostics,
    })
}

/// Like [`scan_directory_with_checks`], but returns a [`FileScanOutcome`] that also
/// carries the diagnostics (skipped generated files, parse failures, check panics).
pub fn scan_directory_with_checks_and_diagnostics(
    root: &Path,
    excludes: &[String],
    includes: &[String],
    checks: &[Box<dyn Check + Send + Sync>],
) -> Result<FileScanOutcome, ScanError> {
    let root = canonicalize_root(root)?;
    let (paths, files_skipped) = collect_rust_paths(&root, excludes, includes)?;
    let files_scanned = paths.len();

    let per_file = paths
        .par_iter()
        .map(|path| {
            let (findings, check_panics) = run_checks_for_file(path, &root, checks)?;
            let file_label = file_label(path, &root);
            Ok((
                FileScanResult {
                    file_path: file_label,
                    findings,
                },
                check_panics,
            ))
        })
        .collect::<Result<Vec<_>, ScanError>>()?;

    let mut results: Vec<FileScanResult> = per_file.iter().map(|(r, _)| r.clone()).collect();
    results.sort_by(|a, b| a.file_path.cmp(&b.file_path));

    let check_panics: Vec<ScanError> = per_file
        .into_iter()
        .flat_map(|(_, panics)| panics)
        .collect();

    let mut diagnostics = ScanDiagnostics {
        skipped: collect_generated_skips(&root, excludes, includes)?,
        parse_failures: Vec::new(),
        check_panics: Vec::new(),
    };
    for err in &check_panics {
        let (mut parse_failures, mut panics) = split_scan_errors(err, &root)?;
        diagnostics.parse_failures.append(&mut parse_failures);
        diagnostics.check_panics.append(&mut panics);
    }
    sort_diagnostics(&mut diagnostics);

    Ok(FileScanOutcome {
        results,
        files_scanned,
        files_skipped,
        diagnostics,
    })
}

/// Like [`scan_directory`] but runs `checks` instead of [`default_checks`].
///
/// Returns `(results, files_scanned, files_skipped, check_panics)` where each element of
/// `results` groups findings by source file, `files_skipped` counts files omitted due to
/// generated-file headers, and `check_panics` lists every check that panicked during the
/// scan (see [`CheckPanicReport`]).
pub fn scan_directory_with_checks(
    root: &Path,
    excludes: &[String],
    includes: &[String],
    checks: &[Box<dyn Check + Send + Sync>],
) -> Result<(Vec<FileScanResult>, usize, usize, Vec<ScanError>), ScanError> {
    let root = canonicalize_root(root)?;
    let (paths, files_skipped) = collect_rust_paths(&root, excludes, includes)?;
    let files_scanned = paths.len();

    let per_file = paths
        .par_iter()
        .map(|path| {
            let (findings, check_panics) = run_checks_for_file(path, &root, checks)?;
            let file_label = file_label(path, &root);
            Ok((
                FileScanResult {
                    file_path: file_label,
                    findings,
                },
                check_panics,
            ))
        })
        .collect::<Result<Vec<_>, ScanError>>()?;

    let mut results: Vec<FileScanResult> = per_file.iter().map(|(r, _)| r.clone()).collect();
    results.sort_by(|a, b| a.file_path.cmp(&b.file_path));

    let check_panics: Vec<ScanError> = per_file
        .into_iter()
        .flat_map(|(_, panics)| panics)
        .collect();

    Ok((results, files_scanned, files_skipped, check_panics))
}

/// Report-friendly path: lossy UTF-8 with `/` separators on every platform.
fn path_to_report_string(path: &Path) -> String {
    path.to_string_lossy()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

/// Label a finding's file relative to the scan root (or by file name when the
/// root is itself a file).
fn file_label(path: &Path, root: &Path) -> String {
    if root.is_file() {
        path.file_name()
            .map(Path::new)
            .map(path_to_report_string)
            .unwrap_or_default()
    } else {
        path_to_report_string(path.strip_prefix(root).unwrap_or(path))
    }
}

/// Report-friendly path: lossy UTF-8 with `/` separators on every platform.
fn path_to_report_string(path: &Path) -> String {
    path.to_string_lossy()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

/// Label a finding's file relative to the scan root (or by file name when the
/// root is itself a file).
fn file_label(path: &Path, root: &Path) -> String {
    if root.is_file() {
        path.file_name()
            .map(Path::new)
            .map(path_to_report_string)
            .unwrap_or_default()
    } else {
        path_to_report_string(path.strip_prefix(root).unwrap_or(path))
    }
}

/// Scan an explicit list of `.rs` file paths and aggregate findings from every default check.
///
/// Applies the same per-file filter as [`scan_directory`] via [`classify_rust_path`]:
/// non-`.rs` paths and paths matching an exclude glob (or, when `includes` is non-empty,
/// not matching any include glob) are dropped; files carrying a generated-file header are
/// counted in `files_skipped` and not scanned. Findings are deduplicated before returning.
///
/// `root` is used to compute the relative label matched against the globs and shown in
/// findings. The one difference from [`scan_directory`] is that this does not walk a
/// directory: only the paths passed in are considered. As in [`scan_directory`], a path
/// that cannot be read is reported on stderr and skipped rather than failing the call.
///
/// Paths with a `target` or `.git` component below `root` are skipped, the same
/// skip-list [`scan_directory`]'s walk applies (see [`is_ignored_path`]).
///
/// Returns `(findings, files_scanned, files_skipped, check_panics)` where `check_panics`
/// lists every check that panicked during the scan (see [`CheckPanicReport`]).
///
/// This is library API for callers that already have a file list (a pre-commit hook
/// scanning staged files, an editor integration). The `soroban-guard` CLI does not call
/// it; it goes through [`scan_directory_with_checks`]. `tests/scan_files_api.rs`
/// exercises it through the public interface.
pub fn scan_files(
    paths: &[PathBuf],
    root: &Path,
    excludes: &[String],
    includes: &[String],
) -> Result<(Vec<Finding>, usize, usize, Vec<ScanError>), ScanError> {
    let root = canonicalize_root(root)?;
    let exclude_patterns = compile_globs(excludes)?;
    let include_patterns = compile_globs(includes)?;

    let mut selected = Vec::new();
    let mut files_skipped = 0;
    for path in paths {
        // Match the directory walk: build output and VCS internals are never scanned.
        if is_ignored_path(path.strip_prefix(&root).unwrap_or(path)) {
            continue;
        }
        let path_canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let label = path_canon.strip_prefix(&root).unwrap_or(&path_canon);
        match classify_rust_path(&path_canon, label, &exclude_patterns, &include_patterns) {
            Ok(PathVerdict::Scan) => selected.push(path_canon),
            Ok(PathVerdict::GeneratedSkip) => files_skipped += 1,
            Ok(PathVerdict::Reject) => {}
            // Same as `scan_directory`: one unreadable path in the list is
            // skipped with a warning instead of failing the whole batch.
            Err(e) => warn_skipping_unreadable(&path_canon, e),
        }
    }

    let files_scanned = selected.len();
    let checks = default_checks();

    let (collected, panics): (Vec<Vec<Finding>>, Vec<Vec<ScanError>>) = collect_scan_results(
        selected
            .par_iter()
            .map(|path| run_checks_for_file(path, &root, &checks))
            .collect(),
    )?
    .into_iter()
    .unzip();

    let mut findings: Vec<Finding> = collected.into_iter().flatten().collect();
    let check_panics: Vec<ScanError> = panics.into_iter().flatten().collect();

    findings.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line.cmp(&b.line))
    });
    dedup_findings(&mut findings);

    Ok((findings, files_scanned, files_skipped, check_panics))
}

/// Like [`scan_files`], but returns a [`ScanOutcome`] that also carries the
/// diagnostics (skipped generated files, parse failures, check panics).
pub fn scan_files_with_diagnostics(
    paths: &[PathBuf],
    root: &Path,
    excludes: &[String],
    includes: &[String],
) -> Result<ScanOutcome, ScanError> {
    let root = canonicalize_root(root)?;
    let exclude_patterns = compile_globs(excludes)?;
    let include_patterns = compile_globs(includes)?;

    let mut selected = Vec::new();
    let mut skipped = Vec::new();
    for path in paths {
        if is_ignored_path(path.strip_prefix(&root).unwrap_or(path)) {
            continue;
        }
        let path_canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let label = path_canon.strip_prefix(&root).unwrap_or(&path_canon);
        match classify_rust_path(&path_canon, label, &exclude_patterns, &include_patterns) {
            Ok(PathVerdict::Scan) => selected.push(path_canon),
            Ok(PathVerdict::GeneratedSkip) => skipped.push(SkippedFile {
                path: file_label(&path_canon, &root),
                reason: GENERATED_SKIP_REASON.to_string(),
            }),
            Ok(PathVerdict::Reject) => {}
            Err(e) => warn_skipping_unreadable(&path_canon, e),
        }
    }

    let files_skipped = skipped.len();
    let files_scanned = selected.len();
    let checks = default_checks();

    let (collected, panics): (Vec<Vec<Finding>>, Vec<Vec<ScanError>>) = collect_scan_results(
        selected
            .par_iter()
            .map(|path| run_checks_for_file(path, &root, &checks))
            .collect(),
    )?
    .into_iter()
    .unzip();

    let mut findings: Vec<Finding> = collected.into_iter().flatten().collect();
    let check_panics: Vec<ScanError> = panics.into_iter().flatten().collect();

    findings.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line.cmp(&b.line))
    });
    dedup_findings(&mut findings);

    let mut diagnostics = ScanDiagnostics {
        skipped,
        parse_failures: Vec::new(),
        check_panics: Vec::new(),
    };
    for err in &check_panics {
        let (mut parse_failures, mut panics) = split_scan_errors(err, &root)?;
        diagnostics.parse_failures.append(&mut parse_failures);
        diagnostics.check_panics.append(&mut panics);
    }
    sort_diagnostics(&mut diagnostics);

    Ok(ScanOutcome {
        findings,
        files_scanned,
        files_skipped,
        diagnostics,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn scan_single_rs_file_directly() {
        let dir = std::env::temp_dir().join(format!(
            "soroban-guard-singlefile-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("lib.rs");
        fs::write(&file_path, "pub fn f() {}").unwrap();

        let (_, files_scanned, files_skipped, check_panics) =
            scan_directory(&file_path, &[], &[]).unwrap();
        assert_eq!(files_scanned, 1);
        assert_eq!(files_skipped, 0);
        assert!(check_panics.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn is_ignored_path_skips_target_and_git_components() {
        assert!(is_ignored_path(Path::new("crate/target/debug/build.rs")));
        assert!(is_ignored_path(Path::new(".git/hooks/pre-commit.rs")));
        assert!(!is_ignored_path(Path::new("crate/src/lib.rs")));
    }

    #[cfg(unix)]
    #[test]
    fn scan_directory_includes_symlinked_rust_files() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "soroban-guard-symlink-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("shared")).unwrap();
        fs::create_dir_all(root.join("contract/src")).unwrap();
        fs::write(root.join("shared/token.rs"), "pub fn shared_source() {}\n").unwrap();
        symlink(
            root.join("shared/token.rs"),
            root.join("contract/src/token.rs"),
        )
        .unwrap();

        let (_, files_scanned, files_skipped, check_panics) =
            scan_directory(&root.join("contract"), &[], &[]).unwrap();
        assert_eq!(files_scanned, 1);
        assert_eq!(files_skipped, 0);
        assert!(check_panics.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scan_directory_names_the_path_on_a_missing_root() {
        let missing = std::env::temp_dir().join(format!(
            "soroban-guard-missing-root-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let err = scan_directory(&missing, &[], &[]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(&missing.display().to_string()),
            "expected the scan path in the error, got: {msg}"
        );
    }

    #[test]
    fn scan_error_check_panic_format() {
        let err = ScanError::CheckPanic {
            check: "example-check".to_string(),
            path: PathBuf::from("src/lib.rs"),
            message: "unexpected AST shape".to_string(),
        };

        assert_eq!(
            err.to_string(),
            "Check `example-check` panicked on src/lib.rs: unexpected AST shape"
        );
    }

    // Regression guard for #531: `collect_rust_paths` must actually push discovered
    // `.rs` files onto `paths`, so `scan_directory` / `scan_files` report a non-zero
    // `files_scanned` for a directory that contains source. The assertions below are
    // deliberately left unchanged.
    #[test]
    fn reports_scanned_rust_file_count_after_filters() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-analyzer-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("target")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn included() {}").unwrap();
        fs::write(root.join("src/excluded.rs"), "pub fn excluded() {}").unwrap();
        fs::write(root.join("target/generated.rs"), "pub fn generated() {}").unwrap();
        fs::write(root.join("README.md"), "not Rust").unwrap();

        let (_, files_scanned, files_skipped, _) =
            scan_directory(&root, &["src/excluded.rs".to_string()], &[]).unwrap();

        assert_eq!(files_scanned, 1);
        assert_eq!(files_skipped, 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn include_filter_limits_scanned_files() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-include-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn a() {}").unwrap();
        fs::write(root.join("src/other.rs"), "pub fn b() {}").unwrap();

        let (_, files_scanned, files_skipped, _) =
            scan_directory(&root, &[], &["src/lib.rs".to_string()]).unwrap();

        assert_eq!(files_scanned, 1);
        assert_eq!(files_skipped, 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn skips_generated_files_with_header() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-generated-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "// @generated\npub fn generated() {}\n",
        )
        .unwrap();

        let (_, files_scanned, files_skipped, _) = scan_directory(&root, &[], &[]).unwrap();

        assert_eq!(files_scanned, 0);
        assert_eq!(files_skipped, 1);
        fs::remove_dir_all(root).unwrap();
    }

    // #576 regression guard: `collect_rust_paths` had an unconditional
    // `paths.push(...)` after the verdict `match`, so every `Scan` file was
    // pushed twice, every `Reject` file (an exclude/include mismatch) was
    // pushed anyway, and every `GeneratedSkip` file was pushed anyway too.
    // The four tests below call `collect_rust_paths` directly so a
    // regression shows up on the raw path list, not just on aggregate
    // counts that could look right by coincidence.

    #[test]
    fn collect_rust_paths_has_no_duplicates() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-collect-nodup-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn f() {}").unwrap();

        let (paths, files_skipped) = collect_rust_paths(&root, &[], &[]).unwrap();

        assert_eq!(
            paths.len(),
            1,
            "a Scan-verdict file must appear exactly once, not once per push site"
        );
        assert_eq!(files_skipped, 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn collect_rust_paths_exclude_glob_removes_the_matching_file() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-collect-exclude-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/keep.rs"), "pub fn keep() {}").unwrap();
        fs::write(root.join("src/drop.rs"), "pub fn drop_me() {}").unwrap();

        let (paths, _) = collect_rust_paths(&root, &["src/drop.rs".to_string()], &[]).unwrap();

        assert_eq!(paths, vec![root.join("src/keep.rs")]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn collect_rust_paths_include_glob_restricts_to_the_matching_file() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-collect-include-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/a.rs"), "pub fn a() {}").unwrap();
        fs::write(root.join("src/b.rs"), "pub fn b() {}").unwrap();

        let (paths, _) = collect_rust_paths(&root, &[], &["src/a.rs".to_string()]).unwrap();

        assert_eq!(paths, vec![root.join("src/a.rs")]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn collect_rust_paths_skips_a_generated_file_and_does_not_return_it() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-collect-generated-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "// @generated\npub fn generated() {}\n",
        )
        .unwrap();

        let (paths, files_skipped) = collect_rust_paths(&root, &[], &[]).unwrap();

        assert!(
            paths.is_empty(),
            "a GeneratedSkip file must not appear in the returned path list"
        );
        assert_eq!(files_skipped, 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scan_files_returns_findings_for_explicit_paths() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-scan-files-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        let included = root.join("src/lib.rs");
        let excluded = root.join("src/other.rs");
        fs::write(&included, "pub fn a() {}").unwrap();
        fs::write(&excluded, "pub fn b() {}").unwrap();

        let (_, files_scanned, files_skipped, _) =
            scan_files(&[included.clone(), excluded.clone()], &root, &[], &[]).unwrap();
        assert_eq!(files_scanned, 2);
        assert_eq!(files_skipped, 0);

        // Exclude one file via glob
        let (_, files_scanned, _, _) =
            scan_files(&[excluded], &root, &["src/other.rs".to_string()], &[]).unwrap();
        assert_eq!(files_scanned, 0);

        // includes now compose the same way as scan_directory
        let (_, files_scanned, _, _) =
            scan_files(&[included], &root, &[], &["src/other*.rs".to_string()]).unwrap();
        assert_eq!(files_scanned, 0);

        fs::remove_dir_all(root).unwrap();
    }

    /// One unreadable `.rs` file must not abort the scan: findings for the readable
    /// files are still returned. Unix-only (relies on POSIX mode bits); skipped when
    /// running as root, where the mode bits do not deny access.
    /// Issue #720: `scan_files` must skip an unreadable path like
    /// `scan_directory` does, not fail the whole batch.
    #[cfg(unix)]
    #[test]
    fn scan_files_skips_unreadable_file_instead_of_aborting() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "soroban-guard-scanfiles-unreadable-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();

        let readable = root.join("src/readable.rs");
        fs::write(
            &readable,
            "#[contract]\npub struct C;\n#[contractimpl]\nimpl C {\n    pub fn bump(env: Env) {\n        env.storage().instance().set(&1u32, &2u32);\n    }\n}\n",
        )
        .unwrap();

        let unreadable = root.join("src/unreadable.rs");
        fs::write(&unreadable, "pub fn secret() {}").unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

        // Running as root can still read it; the scenario does not exist then.
        if fs::read_to_string(&unreadable).is_ok() {
            let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));
            fs::remove_dir_all(&root).unwrap();
            return;
        }

        let result = scan_files(&[unreadable.clone(), readable], &root, &[], &[]);
        let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));
        fs::remove_dir_all(&root).unwrap();

        let (findings, files_scanned, _, check_panics) =
            result.expect("one unreadable path must not abort scan_files");
        assert_eq!(
            files_scanned, 1,
            "the readable file should still be scanned"
        );
        assert!(check_panics.is_empty());
        assert!(
            findings
                .iter()
                .any(|f| f.check_name == "missing-require-auth"),
            "expected a finding from the readable file, got {findings:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_file_does_not_abort_scan() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "soroban-guard-unreadable-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();

        let readable = root.join("src/readable.rs");
        fs::write(
            &readable,
            "#[contract]\npub struct C;\n#[contractimpl]\nimpl C {\n    pub fn bump(env: Env) {\n        env.storage().instance().set(&1u32, &2u32);\n    }\n}\n",
        )
        .unwrap();

        let unreadable = root.join("src/unreadable.rs");
        fs::write(&unreadable, "pub fn secret() {}").unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

        // If the process can still read the file (running as root), the scenario
        // under test does not exist; skip rather than assert a false negative.
        if fs::read_to_string(&unreadable).is_ok() {
            let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));
            fs::remove_dir_all(&root).unwrap();
            return;
        }

        let (findings, files_scanned, _, check_panics) = scan_directory(&root, &[], &[]).unwrap();
        assert_eq!(
            files_scanned, 1,
            "the readable file should still be scanned"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.check_name == "missing-require-auth"),
            "expected a finding from the readable file, got {findings:?}"
        );

        let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scan_files_matches_scan_directory_findings_and_filters_generated() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-scan-files-parity-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        let vulnerable = root.join("src/lib.rs");
        let generated = root.join("src/generated.rs");
        fs::write(
            &vulnerable,
            "#[contract]\npub struct C;\n#[contractimpl]\nimpl C {\n    pub fn bump(env: Env) {\n        env.storage().instance().set(&1u32, &2u32);\n    }\n}\n",
        )
        .unwrap();
        fs::write(
            &generated,
            "// @generated\n#[contractimpl]\nimpl G {\n    pub fn go(env: Env) { env.storage().instance().set(&1u32, &2u32); }\n}\n",
        )
        .unwrap();

        let (dir_findings, _, dir_skipped, _) = scan_directory(&root, &[], &[]).unwrap();
        let (file_findings, files_scanned, file_skipped, _) =
            scan_files(&[vulnerable, generated], &root, &[], &[]).unwrap();

        assert_eq!(files_scanned, 1, "the generated file must not be scanned");
        assert_eq!(file_skipped, 1);
        assert_eq!(file_skipped, dir_skipped);

        let names = |fs: &[Finding]| {
            let mut v: Vec<(String, usize)> =
                fs.iter().map(|f| (f.check_name.clone(), f.line)).collect();
            v.sort();
            v
        };
        assert!(
            !file_findings.is_empty(),
            "expected findings from the readable file"
        );
        assert_eq!(names(&file_findings), names(&dir_findings));
    }

    /// An unreadable **subdirectory** must cause the scan to fail with
    /// `ScanError::Traversal` — not silently succeed with a clean result.
    ///
    /// This is the fix for #484: `filter_map(Result::ok)` used to drop the WalkDir
    /// traversal error, leaving the subtree silently unscanned while the exit code
    /// remained 0.
    ///
    /// Unix-only (relies on POSIX mode bits); skipped when running as root.
    #[cfg(unix)]
    #[test]
    fn unreadable_subdirectory_is_not_silently_skipped() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "soroban-guard-unreadable-dir-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("src/private")).unwrap();

        // A readable file at the top level.
        fs::write(root.join("src/lib.rs"), "pub fn f() {}").unwrap();
        // A file inside the unreadable subdirectory.
        fs::write(root.join("src/private/secret.rs"), "pub fn secret() {}").unwrap();

        // Remove read+execute permission from the subdirectory so WalkDir cannot
        // list its contents.
        fs::set_permissions(root.join("src/private"), fs::Permissions::from_mode(0o000)).unwrap();

        // If the process can still read the dir (running as root), the scenario
        // under test does not apply; skip gracefully.
        if root.join("src/private").read_dir().is_ok() {
            let _ =
                fs::set_permissions(root.join("src/private"), fs::Permissions::from_mode(0o755));
            fs::remove_dir_all(&root).unwrap();
            return;
        }

        let result = scan_directory(&root, &[], &[]);

        // Restore permissions before any assertion so the temp dir can be cleaned up.
        let _ = fs::set_permissions(root.join("src/private"), fs::Permissions::from_mode(0o755));
        fs::remove_dir_all(&root).unwrap();

        assert!(
            result.is_err(),
            "scan_directory must return Err when a subdirectory is unreadable, \
             not silently succeed — got Ok"
        );
        let err = result.unwrap_err();
        assert!(
            matches!(err, ScanError::Traversal { .. }),
            "expected ScanError::Traversal, got: {err}"
        );
        assert!(
            err.to_string().contains("traversal") || err.to_string().contains("private"),
            "error message should mention the path or 'traversal', got: {err}"
        );
    }

    /// A directory with two unparseable files must report both `ScanError::Parse`
    /// errors, in path order, on every run (issue #629) instead of just whichever
    /// one rayon happened to surface first.
    #[test]
    fn reports_every_unparseable_file_in_path_order() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-multi-parse-error-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/a_broken.rs"), "pub fn a( {{{").unwrap();
        fs::write(root.join("src/b_broken.rs"), "pub fn b( }}}").unwrap();
        fs::write(root.join("src/ok.rs"), "pub fn f() {}").unwrap();

        for _ in 0..3 {
            let err = scan_directory(&root, &[], &[]).unwrap_err();
            match err {
                ScanError::Multiple(errs) => {
                    assert_eq!(errs.len(), 2, "expected both broken files reported");
                    let paths: Vec<PathBuf> = errs.iter().map(scan_error_path).collect();
                    assert!(
                        paths.windows(2).all(|w| w[0] <= w[1]),
                        "not sorted: {paths:?}"
                    );
                    assert!(paths
                        .iter()
                        .any(|p| p.to_string_lossy().ends_with("a_broken.rs")));
                    assert!(paths
                        .iter()
                        .any(|p| p.to_string_lossy().ends_with("b_broken.rs")));
                }
                other => panic!("expected ScanError::Multiple, got {other:?}"),
            }
        }

        fs::remove_dir_all(root).unwrap();
    }

    /// Issue #1169: a tree with one unparsable file and one generated file must
    /// surface the generated file as a skipped diagnostic, and the parse failure
    /// must remain a hard error (exit-code behaviour unchanged).
    #[test]
    fn diagnostics_report_generated_skip_and_parse_failure() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-diagnostics-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/ok.rs"), "pub fn f() {}\n").unwrap();
        fs::write(
            root.join("src/generated.rs"),
            "// @generated\npub fn generated() {}\n",
        )
        .unwrap();

        // Clean tree: the generated file is reported as skipped.
        let outcome = scan_directory_with_diagnostics(&root, &[], &[]).unwrap();
        assert_eq!(outcome.files_scanned, 1);
        assert_eq!(outcome.files_skipped, 1);
        assert_eq!(outcome.diagnostics.skipped.len(), 1);
        assert_eq!(outcome.diagnostics.skipped[0].path, "src/generated.rs");
        assert!(outcome.diagnostics.parse_failures.is_empty());
        assert!(outcome.diagnostics.check_panics.is_empty());
        assert!(outcome.diagnostics.is_degraded());

        // Add an unparsable file: the scan still fails with the parse error.
        fs::write(root.join("src/broken.rs"), "pub fn broken( {{{").unwrap();
        let err = scan_directory_with_diagnostics(&root, &[], &[]).unwrap_err();
        let (parse_failures, panics) = split_scan_errors(&err, &root).unwrap();
        assert_eq!(parse_failures.len(), 1);
        assert_eq!(parse_failures[0].path, "src/broken.rs");
        assert!(panics.is_empty());

        fs::remove_dir_all(root).unwrap();
    }

    /// Issue #1169: check panics are surfaced as diagnostics alongside findings.
    #[test]
    fn diagnostics_report_check_panics() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-diagnostics-panic-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn f() {}\n").unwrap();

        let checks: Vec<Box<dyn soroban_guard_checks::Check + Send + Sync>> =
            vec![Box::new(PanickingCheck), Box::new(OkCheck)];
        let outcome =
            scan_directory_with_checks_and_diagnostics(&root, &[], &[], &checks).unwrap();

        assert_eq!(outcome.diagnostics.check_panics.len(), 1);
        assert_eq!(outcome.diagnostics.check_panics[0].check, "panic-check");
        assert_eq!(
            outcome.diagnostics.check_panics[0].path,
            PathBuf::from("src/lib.rs")
        );
        assert!(outcome.diagnostics.is_degraded());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scan_directory_rejects_invalid_exclude_glob() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-invalid-glob-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn f() {}").unwrap();

        let result = scan_directory(&root, &["src/[foo.rs".to_string()], &[]);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Invalid glob pattern") || err_msg.contains("src/[foo.rs"));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scan_directory_rejects_invalid_include_glob() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-invalid-include-glob-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn f() {}").unwrap();

        let result = scan_directory(&root, &[], &["src/[invalid.rs".to_string()]);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Invalid glob pattern") || err_msg.contains("src/[invalid.rs"));

        fs::remove_dir_all(root).unwrap();
    }

    /// A check that panics unconditionally when it runs.
    struct PanickingCheck;
    impl soroban_guard_checks::Check for PanickingCheck {
        fn name(&self) -> &str {
            "panic-check"
        }
        fn run(&self, _file: &syn::File, _src: &str) -> Vec<Finding> {
            panic!("boom from panic-check");
        }
    }

    /// A check that never panics and always returns one finding.
    struct OkCheck;
    impl soroban_guard_checks::Check for OkCheck {
        fn name(&self) -> &str {
            "ok-check"
        }
        fn run(&self, _file: &syn::File, _src: &str) -> Vec<Finding> {
            vec![Finding {
                check_name: "ok-check".into(),
                severity: soroban_guard_checks::Severity::Low,
                file_path: String::new(),
                line: 1,
                function_name: "f".into(),
                description: "ok".into(),
                rule_url: None,
                suggestion: None,
            }]
        }
    }

    /// A panicking check must not abort the scan, but must be reported to the caller
    /// alongside the findings instead of being swallowed (issue #410).
    #[test]
    fn panicking_check_is_reported_not_swallowed() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-panic-propagation-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn f() {}").unwrap();

        let checks: Vec<Box<dyn soroban_guard_checks::Check + Send + Sync>> =
            vec![Box::new(PanickingCheck), Box::new(OkCheck)];
        let (results, _, _, check_panics) =
            scan_directory_with_checks(&root, &[], &[], &checks).unwrap();

        let total: usize = results.iter().map(|r| r.findings.len()).sum();
        assert_eq!(total, 1, "the non-panicking check's finding must survive");

        assert_eq!(
            check_panics.len(),
            1,
            "the panic must be returned to the caller"
        );
        match &check_panics[0] {
            ScanError::CheckPanic {
                check,
                path,
                message,
            } => {
                assert_eq!(check, "panic-check");
                assert!(path.to_string_lossy().ends_with("src/lib.rs"));
                assert!(message.contains("boom from panic-check"), "got {message}");
            }
            other => panic!("expected CheckPanic, got {other:?}"),
        }

        let report = CheckPanicReport::from_errors(&check_panics).unwrap();
        assert!(report.is_degraded());
        assert_eq!(report.panics[0].check, "panic-check");

        fs::remove_dir_all(root).unwrap();
    }

    /// Issue #722: a non-panic error must not turn into a fake "unknown" panic.
    #[test]
    fn check_panic_try_from_rejects_non_panic_errors() {
        let parse = ScanError::Parse {
            path: PathBuf::from("src/broken.rs"),
            message: "expected `;`".to_string(),
        };
        let err = CheckPanic::try_from(&parse).unwrap_err();
        assert!(matches!(err, ScanError::Parse { .. }));

        let panic = ScanError::CheckPanic {
            check: "panic-check".to_string(),
            path: PathBuf::from("src/lib.rs"),
            message: "boom".to_string(),
        };
        assert_eq!(
            CheckPanic::try_from(&panic).unwrap(),
            CheckPanic {
                check: "panic-check".to_string(),
                path: PathBuf::from("src/lib.rs"),
                message: "boom".to_string(),
            }
        );
    }

    /// Issue #722: a report must not say "not degraded" about an error it can't represent.
    #[test]
    fn check_panic_report_from_errors_surfaces_non_panic_errors() {
        let check_panic = || ScanError::CheckPanic {
            check: "panic-check".to_string(),
            path: PathBuf::from("src/lib.rs"),
            message: "boom".to_string(),
        };
        let panic = check_panic();
        let nested = ScanError::Multiple(vec![check_panic()]);
        let report = CheckPanicReport::from_errors([&panic, &nested]).unwrap();
        assert_eq!(report.len(), 2);
        assert!(report.is_degraded());

        let mixed = ScanError::Multiple(vec![
            check_panic(),
            ScanError::IoRead {
                path: PathBuf::from("src/gone.rs"),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            },
        ]);
        let err = CheckPanicReport::from_errors([&mixed]).unwrap_err();
        assert!(matches!(err, ScanError::IoRead { .. }));

        let empty = CheckPanicReport::from_errors(std::iter::empty()).unwrap();
        assert!(!empty.is_degraded());
    }
}

#[cfg(test)]
mod suppression_tests {
    use super::*;

    #[test]
    fn suppression_comment_whitespace_variants_are_accepted() {
        let expected = Some(vec!["missing-require-auth".to_string()]);
        for line in [
            "// soroban-guard: allow(missing-require-auth)",
            "//soroban-guard: allow(missing-require-auth)",
            "// soroban-guard:allow(missing-require-auth)",
            "//  soroban-guard: allow(missing-require-auth)",
            "// soroban-guard : allow(missing-require-auth)",
            "//\tsoroban-guard:\tallow(missing-require-auth)",
            "    // soroban-guard: allow(missing-require-auth)",
        ] {
            assert_eq!(parse_allow_checks(line), expected, "line: {line:?}");
        }
    }

    #[test]
    fn non_suppression_comments_are_rejected() {
        for line in [
            "/// soroban-guard: allow(missing-require-auth)",
            "//! soroban-guard: allow(missing-require-auth)",
            "// soroban-guard allow(missing-require-auth)",
            "// soroban-guard: allow ()",
            "// soroban-guardian: allow(missing-require-auth)",
            "let x = 1; // soroban-guard: allow(missing-require-auth)",
        ] {
            assert_eq!(parse_allow_checks(line), None, "line: {line:?}");
        }
    }

    #[test]
    fn compact_suppression_comment_silences_the_function() {
        let src = "\
#[contract]
pub struct C;
#[contractimpl]
impl C {
    //soroban-guard:allow(missing-require-auth)
    pub fn set_admin(env: Env, a: Address) { let _ = (env, a); }
}
";
        let s = suppressions_for(src);
        assert!(has_fn_suppression(&s, "set_admin", "missing-require-auth"));
    }

    fn suppressions_for(src: &str) -> Suppressions {
        let file = syn::parse_file(src).expect("fixture should parse");
        let fn_spans = build_fn_spans(&file);
        parse_suppressions(src, &fn_spans)
    }

    fn has_fn_suppression(s: &Suppressions, func: &str, check: &str) -> bool {
        let key = (String::from("C"), func.to_string(), check.to_string());
        s.function_checks.contains(&key)
    }

    #[test]
    fn suppression_binds_across_an_attribute_line() {
        let src = "\
#[contract]
pub struct C;
#[contractimpl]
impl C {
    // soroban-guard: allow(missing-require-auth)
    #[allow(dead_code)]
    pub fn set_admin(env: Env, a: Address) { let _ = (env, a); }
}
";
        let s = suppressions_for(src);
        assert!(has_fn_suppression(&s, "set_admin", "missing-require-auth"));
    }

    #[test]
    fn suppression_binds_across_a_blank_line() {
        let src = "\
#[contractimpl]
impl C {
    // soroban-guard: allow(unchecked-arithmetic)

    pub fn accrue(env: Env) { let _ = env; }
}
";
        let s = suppressions_for(src);
        assert!(has_fn_suppression(&s, "accrue", "unchecked-arithmetic"));
    }

    #[test]
    fn suppression_binds_across_a_doc_comment() {
        let src = "\
#[contractimpl]
impl C {
    // soroban-guard: allow(missing-event-emission)
    /// Updates the fee schedule.
    pub fn set_fee(env: Env, bps: u32) { let _ = (env, bps); }
}
";
        let s = suppressions_for(src);
        assert!(has_fn_suppression(&s, "set_fee", "missing-event-emission"));
    }

    #[test]
    fn suppression_directly_above_a_non_fn_statement_stays_line_level() {
        let src = "\
#[contractimpl]
impl C {
    pub fn go(env: Env) {
        // soroban-guard: allow(unchecked-arithmetic)
        let x = 1 + 2;
        let _ = (env, x);
    }
}
";
        let s = suppressions_for(src);
        // line 5 is `let x = 1 + 2;`
        assert!(s
            .line_checks
            .contains(&(5, "unchecked-arithmetic".to_string())));
        assert!(s.function_checks.is_empty());
    }

    #[test]
    fn fn_in_a_string_literal_registers_no_function_suppression() {
        let src = "\
#[contractimpl]
impl C {
    pub fn go(env: Env) {
        // soroban-guard: allow(hardcoded-address)
        let msg = \"call fn later\";
        let _ = (env, msg);
    }
}
";
        let s = suppressions_for(src);
        assert!(s.function_checks.is_empty());
        assert!(s
            .line_checks
            .contains(&(5, "hardcoded-address".to_string())));
    }

    #[test]
    fn fn_in_a_type_position_registers_no_function_suppression() {
        let src = "\
#[contractimpl]
impl C {
    pub fn go(env: Env) {
        // soroban-guard: allow(unchecked-arithmetic)
        let handler: fn(u32) -> u32 = double;
        let _ = (env, handler);
    }
}
";
        let s = suppressions_for(src);
        assert!(s.function_checks.is_empty());
        assert!(s
            .line_checks
            .contains(&(5, "unchecked-arithmetic".to_string())));
    }

    /// Regression test for #501: a function-scoped suppression above a method
    /// must silence that method's findings even when the check leaves function_name
    /// empty (e.g. unchecked-divisor, mutable-global-state, symbol-key-collision).
    #[test]
    fn function_scoped_suppression_silences_empty_function_name_findings() {
        let src = "\
#[contract]
pub struct C;
#[contractimpl]
impl C {
    // soroban-guard: allow(unchecked-divisor)
    pub fn divide(env: Env, a: u128, b: u128) -> u128 {
        let _ = env;
        a / b
    }
}
";
        let file = syn::parse_file(src).expect("fixture should parse");
        let fn_spans = build_fn_spans(&file);
        let suppressions = parse_suppressions(src, &fn_spans);

        // Simulate an unchecked-divisor finding with an empty function_name,
        // as some checks emit.
        let finding = Finding {
            check_name: "unchecked-divisor".to_string(),
            severity: soroban_guard_checks::Severity::High,
            file_path: String::new(),
            line: 8,
            function_name: String::new(),
            description: "divisor not validated".to_string(),
            rule_url: None,
            suggestion: None,
        };
        assert!(
            is_suppressed(&finding, &suppressions, &fn_spans),
            "function-scoped suppression should silence finding with empty function_name"
        );
    }

    /// End-to-end regression test for #533: a `// soroban-guard: allow(unchecked-divisor)`
    /// placed above a method must silence that method's `unchecked-divisor` findings when
    /// run through the full `scan_directory_with_checks` pipeline, not just the unit-level
    /// `is_suppressed` helper. `unchecked-divisor` is one of the checks that emits findings
    /// with an empty `function_name`, which is exactly the path that silently fails in
    /// `is_suppressed` if function-scoped suppression is not matched by span instead.
    #[test]
    fn end_to_end_suppression_silences_unchecked_divisor_with_empty_function_name() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let root = std::env::temp_dir().join(format!(
            "soroban-guard-suppress-e2e-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "\
#[contract]
pub struct C;
#[contractimpl]
impl C {
    // soroban-guard: allow(unchecked-divisor)
    pub fn divide(env: Env, a: u128, b: u128) -> u128 {
        let _ = env;
        a / b
    }
}
",
        )
        .unwrap();

        let checks: Vec<Box<dyn soroban_guard_checks::Check + Send + Sync>> =
            vec![Box::new(soroban_guard_checks::UncheckedDivisorCheck)];
        let (results, _, _, _) = scan_directory_with_checks(&root, &[], &[], &checks).unwrap();

        let divisor_findings: usize = results
            .iter()
            .flat_map(|r| r.findings.iter())
            .filter(|f| f.check_name == "unchecked-divisor")
            .count();
        assert_eq!(
            divisor_findings, 0,
            "expected the suppression comment to silence all unchecked-divisor findings"
        );

        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod dedup_tests {
    use super::*;
    use soroban_guard_checks::{Finding, Severity};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// A check that always returns two identical findings for every file it sees.
    struct DuplicatingCheck;
    impl soroban_guard_checks::Check for DuplicatingCheck {
        fn name(&self) -> &str {
            "dup-check"
        }
        fn run(&self, _file: &syn::File, _src: &str) -> Vec<Finding> {
            let f = Finding {
                check_name: "dup-check".into(),
                severity: Severity::Low,
                file_path: String::new(),
                line: 1,
                function_name: "f".into(),
                description: "duplicate".into(),
                rule_url: None,
                suggestion: None,
            };
            vec![f.clone(), f]
        }
    }

    #[test]
    fn deduplicates_findings_with_same_file_line_check() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-dedup-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn f() {}").unwrap();

        let checks: Vec<Box<dyn soroban_guard_checks::Check + Send + Sync>> =
            vec![Box::new(DuplicatingCheck)];
        let (results, _, _, _) = scan_directory_with_checks(&root, &[], &[], &checks).unwrap();

        let total: usize = results.iter().map(|r| r.findings.len()).sum();
        assert_eq!(total, 1, "expected 1 finding after dedup, got {}", total);

        fs::remove_dir_all(root).unwrap();
    }

    /// A check that returns two findings at different lines, intentionally reversed.
    struct ReversedCheck;
    impl soroban_guard_checks::Check for ReversedCheck {
        fn name(&self) -> &str {
            "reversed-check"
        }
        fn run(&self, _file: &syn::File, _src: &str) -> Vec<Finding> {
            vec![
                Finding {
                    check_name: "reversed-check".into(),
                    severity: Severity::Low,
                    file_path: String::new(),
                    line: 20,
                    function_name: "b".into(),
                    description: "second".into(),
                    rule_url: None,
                    suggestion: None,
                },
                Finding {
                    check_name: "reversed-check".into(),
                    severity: Severity::Low,
                    file_path: String::new(),
                    line: 5,
                    function_name: "a".into(),
                    description: "first".into(),
                    rule_url: None,
                    suggestion: None,
                },
            ]
        }
    }

    #[test]
    fn findings_sorted_by_file_path_then_line() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-sort-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        // Two files — rayon may process them in any order.
        fs::write(root.join("src/b_module.rs"), "pub fn b() {}").unwrap();
        fs::write(root.join("src/a_module.rs"), "pub fn a() {}").unwrap();

        let checks: Vec<Box<dyn soroban_guard_checks::Check + Send + Sync>> =
            vec![Box::new(ReversedCheck)];
        let (results, _, _, _) = scan_directory_with_checks(&root, &[], &[], &checks).unwrap();

        // Files must be in lexicographic order.
        let file_paths: Vec<&str> = results.iter().map(|r| r.file_path.as_str()).collect();
        assert!(
            file_paths.windows(2).all(|w| w[0] <= w[1]),
            "files not in sorted order: {:?}",
            file_paths
        );

        // Within each file, findings must be sorted by line.
        for r in &results {
            let lines: Vec<usize> = r.findings.iter().map(|f| f.line).collect();
            assert!(
                lines.windows(2).all(|w| w[0] <= w[1]),
                "findings in {} not sorted by line: {:?}",
                r.file_path,
                lines
            );
        }

        fs::remove_dir_all(root).unwrap();
    }

    /// A check that reports two findings at the same `(file, line, check_name)` that
    /// differ only in their description — the shape produced by per-operator checks
    /// like `unchecked-arithmetic` on a single source line.
    struct DistinctSameLineCheck;
    impl soroban_guard_checks::Check for DistinctSameLineCheck {
        fn name(&self) -> &str {
            "distinct-same-line"
        }
        fn run(&self, _file: &syn::File, _src: &str) -> Vec<Finding> {
            let base = Finding {
                check_name: "distinct-same-line".into(),
                severity: Severity::Medium,
                file_path: String::new(),
                line: 3,
                function_name: "f".into(),
                description: String::new(),
                rule_url: None,
                suggestion: None,
            };
            vec![
                Finding {
                    description: "addition may overflow".into(),
                    ..base.clone()
                },
                Finding {
                    description: "multiplication may overflow".into(),
                    ..base
                },
            ]
        }
    }

    #[test]
    fn keeps_distinct_findings_on_the_same_line() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-dedup-distinct-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn f() {}").unwrap();

        let checks: Vec<Box<dyn soroban_guard_checks::Check + Send + Sync>> =
            vec![Box::new(DistinctSameLineCheck)];
        let (results, _, _, _) = scan_directory_with_checks(&root, &[], &[], &checks).unwrap();

        let total: usize = results.iter().map(|r| r.findings.len()).sum();
        assert_eq!(
            total, 2,
            "distinct same-line findings must both survive dedup, got {total}"
        );

        fs::remove_dir_all(root).unwrap();
    }

    /// Regression test for a real `soroban-guard scan` run: `default_checks_with_config`
    /// must not register `auth-after-storage-write` twice, and `scan_directory_with_checks`
    /// (the function the CLI actually calls) must dedupe even if it somehow did.
    #[test]
    fn auth_after_storage_write_reports_exactly_once_via_scan_directory_with_checks() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-auth-dedup-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/lib.rs"),
            r#"
            #![no_std]
            use soroban_sdk::{contract, contractimpl, Env, Address};

            #[contract]
            pub struct C;

            #[contractimpl]
            impl C {
                pub fn f(env: Env, admin: Address, amount: i128) {
                    env.storage().persistent().set(&0u32, &amount);
                    admin.require_auth();
                }
            }
            "#,
        )
        .unwrap();

        let checks = soroban_guard_checks::default_checks_with_config(&[], &[]);
        let (results, _, _, _) = scan_directory_with_checks(&root, &[], &[], &checks).unwrap();

        let auth_after_write_count: usize = results
            .iter()
            .flat_map(|r| r.findings.iter())
            .filter(|f| f.check_name == "auth-after-storage-write")
            .count();
        assert_eq!(
            auth_after_write_count, 1,
            "expected exactly one auth-after-storage-write finding, got {auth_after_write_count}"
        );

        fs::remove_dir_all(root).unwrap();
    }

    /// Regression test for #620: when the divisor is validated to be non-zero before
    /// the division, `unchecked-divisor` should not fire, and
    /// `suppress_redundant_division_finding` must not suppress the unrelated
    /// `integer-division-truncation` finding on that same division.
    #[test]
    fn validated_divisor_still_reports_truncation() {
        let root = std::env::temp_dir().join(format!(
            "soroban-guard-division-validated-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/lib.rs"),
            r#"
            #![no_std]
            use soroban_sdk::{contract, contractimpl, Env};

            #[contract]
            pub struct C;

            #[contractimpl]
            impl C {
                pub fn share(_env: Env, total: i128, parts: i128) -> i128 {
                    if parts == 0 {
                        panic!("parts must not be zero");
                    }
                    total / parts
                }
            }
            "#,
        )
        .unwrap();

        let checks: Vec<Box<dyn soroban_guard_checks::Check + Send + Sync>> = vec![
            Box::new(soroban_guard_checks::UncheckedDivisorCheck),
            Box::new(soroban_guard_checks::IntegerDivisionTruncationCheck),
        ];
        let (results, _, _, _) = scan_directory_with_checks(&root, &[], &[], &checks).unwrap();
        let findings: Vec<_> = results.iter().flat_map(|r| r.findings.iter()).collect();

        assert!(
            findings
                .iter()
                .any(|f| f.check_name == "integer-division-truncation"),
            "expected integer-division-truncation on a validated-but-truncating division; findings: {findings:#?}"
        );

        fs::remove_dir_all(root).unwrap();
    }
}
