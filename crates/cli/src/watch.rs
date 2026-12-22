//! Finding comparison for `--watch` mode.
//!
//! Watch mode keeps the previous successful scan result in memory and reports
//! what changed after each re-scan. Findings are matched by the same stable
//! key used by [`crate::baseline`] (check, file, function and occurrence index)
//! so moved code is not reported as one fixed plus one new finding.

use std::collections::HashMap;

use soroban_guard_checks::{Finding, Severity};

use crate::baseline::{fingerprint_findings, Finding as BaselineFinding, FindingFingerprint};

/// Findings added, removed and retained between two scans.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchDiff {
    /// Findings present in the current scan but not the previous one.
    pub new: Vec<Finding>,
    /// Findings present in the previous scan but not the current one.
    pub fixed: Vec<Finding>,
    /// Number of findings present in both scans.
    pub unchanged_count: usize,
    /// Subset of unchanged findings whose line number changed.
    pub moved_count: usize,
}

impl WatchDiff {
    pub fn is_empty(&self) -> bool {
        self.new.is_empty() && self.fixed.is_empty()
    }
}

fn fingerprints(findings: &[Finding]) -> Vec<FindingFingerprint> {
    let stable: Vec<BaselineFinding> = findings
        .iter()
        .map(|f| BaselineFinding {
            check: f.check_name.clone(),
            file: f.file_path.clone(),
            function: f.function_name.clone(),
            description: f.description.clone(),
        })
        .collect();
    fingerprint_findings(&stable)
}

/// Compare two scans using multiset-aware stable fingerprints.
///
/// Duplicate findings are matched by occurrence index, so adding or removing
/// one copy of an otherwise identical finding is reported as one new or one
/// fixed finding rather than shifting everything after it.
pub fn diff_findings(previous: &[Finding], current: &[Finding]) -> WatchDiff {
    let previous_fingerprints = fingerprints(previous);
    let current_fingerprints = fingerprints(current);

    let mut previous_by_fingerprint: HashMap<FindingFingerprint, usize> =
        HashMap::with_capacity(previous_fingerprints.len());
    for (index, fingerprint) in previous_fingerprints.into_iter().enumerate() {
        previous_by_fingerprint.insert(fingerprint, index);
    }

    let mut matched = vec![false; previous.len()];
    let mut new = Vec::new();
    let mut unchanged_count = 0usize;
    let mut moved_count = 0usize;

    for (finding, fingerprint) in current.iter().zip(current_fingerprints) {
        match previous_by_fingerprint.get(&fingerprint).copied() {
            Some(index) if !matched[index] => {
                matched[index] = true;
                unchanged_count += 1;
                if previous[index].line != finding.line {
                    moved_count += 1;
                }
            }
            _ => new.push(finding.clone()),
        }
    }

    let fixed = previous
        .iter()
        .zip(matched)
        .filter_map(|(finding, was_matched)| (!was_matched).then(|| finding.clone()))
        .collect();

    WatchDiff {
        new,
        fixed,
        unchanged_count,
        moved_count,
    }
}

/// Remembers the last successful scan so a failed re-scan does not replace it.
#[derive(Debug, Default)]
pub struct WatchHistory {
    last_good: Option<Vec<Finding>>,
}

impl WatchHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a successful scan, returning the diff against the previous good
    /// scan. The first successful scan returns `None`.
    pub fn record_scan_success(&mut self, current: Vec<Finding>) -> Option<WatchDiff> {
        let diff = self
            .last_good
            .as_deref()
            .map(|previous| diff_findings(previous, &current));
        self.last_good = Some(current);
        diff
    }

    /// Record a failed scan (for example a parse error while a file is
    /// half-typed). The last good result is deliberately kept for the next
    /// comparison.
    pub fn record_scan_failure(&mut self) {}

    pub fn last_good(&self) -> Option<&[Finding]> {
        self.last_good.as_deref()
    }
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
    }
}

/// Render the stderr summary printed after each watch-mode re-scan.
pub fn format_watch_summary(timestamp: &str, diff: &WatchDiff) -> String {
    let mut out = format!(
        "[{}] {} new, {} fixed, {} unchanged",
        timestamp,
        diff.new.len(),
        diff.fixed.len(),
        diff.unchanged_count
    );
    for finding in &diff.new {
        out.push_str(&format!(
            "\n  + {:<7} {}:{}   {}",
            severity_label(finding.severity),
            finding.file_path,
            finding.line,
            finding.check_name
        ));
    }
    for finding in &diff.fixed {
        out.push_str(&format!(
            "\n  - {:<7} {}:{}   {}",
            severity_label(finding.severity),
            finding.file_path,
            finding.line,
            finding.check_name
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(check: &str, file: &str, function: &str, line: usize) -> Finding {
        Finding {
            check_name: check.to_string(),
            severity: Severity::Medium,
            file_path: file.to_string(),
            line,
            function_name: function.to_string(),
            description: "description".to_string(),
            rule_url: None,
            suggestion: None,
        }
    }

    #[test]
    fn detects_new_and_fixed_findings() {
        let previous = vec![finding("check-a", "src/lib.rs", "foo", 10)];
        let current = vec![
            finding("check-a", "src/lib.rs", "foo", 10),
            finding("check-b", "src/lib.rs", "bar", 20),
        ];

        let diff = diff_findings(&previous, &current);
        assert_eq!(diff.new.len(), 1);
        assert_eq!(diff.new[0].check_name, "check-b");
        assert!(diff.fixed.is_empty());
        assert_eq!(diff.unchanged_count, 1);

        let diff = diff_findings(&current, &previous);
        assert!(diff.new.is_empty());
        assert_eq!(diff.fixed.len(), 1);
        assert_eq!(diff.fixed[0].check_name, "check-b");
        assert_eq!(diff.unchanged_count, 1);
    }

    #[test]
    fn moved_finding_is_unchanged_not_fixed_and_new() {
        let previous = vec![finding("check-a", "src/lib.rs", "foo", 10)];
        let current = vec![finding("check-a", "src/lib.rs", "foo", 42)];

        let diff = diff_findings(&previous, &current);
        assert!(diff.new.is_empty());
        assert!(diff.fixed.is_empty());
        assert_eq!(diff.unchanged_count, 1);
        assert_eq!(diff.moved_count, 1);
    }

    #[test]
    fn duplicate_findings_are_matched_as_a_multiset() {
        let one = vec![finding("check-a", "src/lib.rs", "foo", 10)];
        let two = vec![
            finding("check-a", "src/lib.rs", "foo", 10),
            finding("check-a", "src/lib.rs", "foo", 10),
        ];

        let added = diff_findings(&one, &two);
        assert_eq!(added.new.len(), 1);
        assert!(added.fixed.is_empty());
        assert_eq!(added.unchanged_count, 1);

        let removed = diff_findings(&two, &one);
        assert!(removed.new.is_empty());
        assert_eq!(removed.fixed.len(), 1);
        assert_eq!(removed.unchanged_count, 1);
    }

    #[test]
    fn parse_error_between_good_scans_does_not_report_everything_as_new() {
        let findings = vec![
            finding("check-a", "src/lib.rs", "foo", 10),
            finding("check-b", "src/lib.rs", "bar", 20),
        ];

        let mut history = WatchHistory::new();
        assert!(history.record_scan_success(findings.clone()).is_none());

        history.record_scan_failure();

        let diff = history
            .record_scan_success(findings.clone())
            .expect("second good scan should be compared against the first");
        assert!(diff.new.is_empty());
        assert!(diff.fixed.is_empty());
        assert_eq!(diff.unchanged_count, 2);
        assert_eq!(history.last_good(), Some(findings.as_slice()));
    }

    #[test]
    fn summary_matches_expected_format() {
        let previous = vec![
            finding("panic-in-contract", "src/vault.rs", "withdraw", 61),
            finding("unchecked-arithmetic", "src/vault.rs", "deposit", 12),
            finding("missing-require-auth", "src/vault.rs", "withdraw", 50),
        ];
        let current = vec![
            finding("unchecked-arithmetic", "src/vault.rs", "deposit", 12),
            finding("missing-require-auth", "src/vault.rs", "withdraw", 50),
            finding("missing-require-auth", "src/vault.rs", "withdraw", 88),
        ];

        let diff = diff_findings(&previous, &current);
        let summary = format_watch_summary("12:04:31 UTC", &diff);
        let lines: Vec<&str> = summary.lines().collect();
        assert_eq!(lines[0], "[12:04:31 UTC] 1 new, 1 fixed, 2 unchanged");
        assert_eq!(
            lines[1],
            "  + MEDIUM  src/vault.rs:88   missing-require-auth"
        );
        assert_eq!(
            lines[2],
            "  - MEDIUM  src/vault.rs:61   panic-in-contract"
        );
    }
}
