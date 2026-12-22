pub mod baseline;
pub mod config;

use std::fs;
use std::path::Path;

/// Severity levels used to summarize a scan result for badge output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BadgeSeverity {
    None,
    Low,
    Medium,
    High,
}

/// Summary of a scan used to render a status badge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadgeSummary {
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub errored: bool,
}

impl BadgeSummary {
    pub fn new(high: usize, medium: usize, low: usize, errored: bool) -> Self {
        Self {
            high,
            medium,
            low,
            errored,
        }
    }

    /// Highest severity present in the scan, or `None` when clean.
    pub fn highest_severity(&self) -> BadgeSeverity {
        if self.high > 0 {
            BadgeSeverity::High
        } else if self.medium > 0 {
            BadgeSeverity::Medium
        } else if self.low > 0 {
            BadgeSeverity::Low
        } else {
            BadgeSeverity::None
        }
    }

    /// Badge message: highest severity with its count, `passing` when clean,
    /// or `error` when the scan itself failed.
    pub fn message(&self) -> String {
        if self.errored {
            return "error".to_string();
        }
        match self.highest_severity() {
            BadgeSeverity::High => format!("{} high", self.high),
            BadgeSeverity::Medium => format!("{} medium", self.medium),
            BadgeSeverity::Low => format!("{} low", self.low),
            BadgeSeverity::None => "passing".to_string(),
        }
    }

    /// Badge color: red/orange/yellow/green, or grey on scan error.
    pub fn color(&self) -> &'static str {
        if self.errored {
            return "grey";
        }
        match self.highest_severity() {
            BadgeSeverity::High => "red",
            BadgeSeverity::Medium => "orange",
            BadgeSeverity::Low => "yellow",
            BadgeSeverity::None => "green",
        }
    }
}

/// Write a status badge for a scan to `path`.
///
/// A `.svg` path writes a self-contained SVG badge (no network access);
/// any other path writes a shields.io endpoint JSON document.
pub fn write_badge(path: &Path, summary: &BadgeSummary) -> std::io::Result<()> {
    let is_svg = path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("svg"))
        .unwrap_or(false);

    let contents = if is_svg {
        render_svg_badge(summary)
    } else {
        render_endpoint_json(summary)
    };

    fs::write(path, contents)
}

fn render_endpoint_json(summary: &BadgeSummary) -> String {
    format!(
        "{{ \"schemaVersion\": 1, \"label\": \"soroban-guard\", \"message\": \"{}\", \"color\": \"{}\" }}\n",
        summary.message(),
        summary.color()
    )
}

fn render_svg_badge(summary: &BadgeSummary) -> String {
    let label = "soroban-guard";
    let message = summary.message();
    let color = summary.color();
    let label_width = 92;
    let message_width = 60;
    let total_width = label_width + message_width;

    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{total_width}\" height=\"20\" role=\"img\" aria-label=\"{label}: {message}\">\n  <title>{label}: {message}</title>\n  <rect width=\"{label_width}\" height=\"20\" fill=\"#555\"/>\n  <rect x=\"{label_width}\" width=\"{message_width}\" height=\"20\" fill=\"{color}\"/>\n  <g fill=\"#fff\" text-anchor=\"middle\" font-family=\"Verdana,Geneva,DejaVu Sans,sans-serif\" font-size=\"11\">\n    <text x=\"{label_x}\" y=\"14\">{label}</text>\n    <text x=\"{message_x}\" y=\"14\">{message}</text>\n  </g>\n</svg>\n",
        total_width = total_width,
        label = label,
        message = message,
        label_width = label_width,
        message_width = message_width,
        color = color,
        label_x = label_width / 2,
        message_x = label_width + message_width / 2,
    )
}

/// Maximum number of annotations a Bitbucket Code Insights report may hold.
pub const BITBUCKET_MAX_ANNOTATIONS: usize = 100;
/// Maximum number of annotations Bitbucket accepts per upload request.
pub const BITBUCKET_ANNOTATION_BATCH_SIZE: usize = 100;

/// A single finding to be reported to Bitbucket Code Insights.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitbucketFinding {
    pub path: String,
    pub line: usize,
    pub summary: String,
    pub details: String,
    pub severity: BadgeSeverity,
    pub link: Option<String>,
}

/// Bitbucket Code Insights annotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitbucketAnnotation {
    pub external_id: String,
    pub path: String,
    pub line: usize,
    pub summary: String,
    pub details: String,
    pub severity: &'static str,
    pub link: Option<String>,
}

/// Bitbucket Code Insights report metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitbucketReport {
    pub title: String,
    pub result: &'static str,
    pub details: String,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

/// Bitbucket Code Insights document: a report plus its annotations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitbucketOutput {
    pub report: BitbucketReport,
    pub annotations: Vec<BitbucketAnnotation>,
}

impl BitbucketOutput {
    /// Split annotations into batches respecting Bitbucket's per-request limit.
    pub fn annotation_batches(&self) -> Vec<&[BitbucketAnnotation]> {
        self.annotations
            .chunks(BITBUCKET_ANNOTATION_BATCH_SIZE)
            .collect()
    }
}

fn bitbucket_severity(severity: BadgeSeverity) -> &'static str {
    match severity {
        BadgeSeverity::High => "HIGH",
        BadgeSeverity::Medium => "MEDIUM",
        BadgeSeverity::Low => "LOW",
        BadgeSeverity::None => "LOW",
    }
}

fn bitbucket_external_id(finding: &BitbucketFinding) -> String {
    // Stable across unrelated line shifts: derived from path, summary and details.
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in finding
        .path
        .bytes()
        .chain(b"\0".iter().copied())
        .chain(finding.summary.bytes())
        .chain(b"\0".iter().copied())
        .chain(finding.details.bytes())
    {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("soroban-guard-{:016x}", hash)
}

/// Build a Bitbucket Code Insights document from scan findings.
///
/// `fail_on` is the highest severity that fails the scan; the report result is
/// `FAILED` when any finding meets or exceeds it. Annotations are capped at
/// [`BITBUCKET_MAX_ANNOTATIONS`], keeping the most severe findings, and the
/// report details state how many were omitted.
pub fn build_bitbucket_output(
    title: &str,
    findings: &[BitbucketFinding],
    fail_on: BadgeSeverity,
) -> BitbucketOutput {
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;
    for finding in findings {
        match finding.severity {
            BadgeSeverity::High => high += 1,
            BadgeSeverity::Medium => medium += 1,
            BadgeSeverity::Low | BadgeSeverity::None => low += 1,
        }
    }

    let failed = findings.iter().any(|f| f.severity >= fail_on && fail_on != BadgeSeverity::None);
    let result = if failed { "FAILED" } else { "PASSED" };

    let mut ordered: Vec<&BitbucketFinding> = findings.iter().collect();
    ordered.sort_by(|a, b| b.severity.cmp(&a.severity));

    let omitted = ordered.len().saturating_sub(BITBUCKET_MAX_ANNOTATIONS);
    let annotations: Vec<BitbucketAnnotation> = ordered
        .into_iter()
        .take(BITBUCKET_MAX_ANNOTATIONS)
        .map(|finding| BitbucketAnnotation {
            external_id: bitbucket_external_id(finding),
            path: finding.path.clone(),
            line: finding.line,
            summary: finding.summary.clone(),
            details: finding.details.clone(),
            severity: bitbucket_severity(finding.severity),
            link: finding.link.clone(),
        })
        .collect();

    let mut details = format!(
        "{} high, {} medium, {} low",
        high, medium, low
    );
    if omitted > 0 {
        details.push_str(&format!(
            "; {} annotation(s) omitted due to Bitbucket limit",
            omitted
        ));
    }

    BitbucketOutput {
        report: BitbucketReport {
            title: title.to_string(),
            result,
            details,
            high,
            medium,
            low,
        },
        annotations,
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Render a Bitbucket Code Insights document as JSON.
pub fn render_bitbucket_json(output: &BitbucketOutput) -> String {
    let mut json = String::new();
    json.push_str("{\n  \"report\": {\n");
    json.push_str(&format!(
        "    \"title\": \"{}\",\n",
        json_escape(&output.report.title)
    ));
    json.push_str(&format!(
        "    \"result\": \"{}\",\n",
        output.report.result
    ));
    json.push_str(&format!(
        "    \"details\": \"{}\",\n",
        json_escape(&output.report.details)
    ));
    json.push_str(&format!("    \"high\": {},\n", output.report.high));
    json.push_str(&format!("    \"medium\": {},\n", output.report.medium));
    json.push_str(&format!("    \"low\": {}\n", output.report.low));
    json.push_str("  },\n  \"annotations\": [");
    for (i, annotation) in output.annotations.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str("\n    {\n");
        json.push_str(&format!(
            "      \"external_id\": \"{}\",\n",
            json_escape(&annotation.external_id)
        ));
        json.push_str(&format!(
            "      \"path\": \"{}\",\n",
            json_escape(&annotation.path)
        ));
        json.push_str(&format!("      \"line\": {},\n", annotation.line));
        json.push_str(&format!(
            "      \"summary\": \"{}\",\n",
            json_escape(&annotation.summary)
        ));
        json.push_str(&format!(
            "      \"details\": \"{}\",\n",
            json_escape(&annotation.details)
        ));
        json.push_str(&format!(
            "      \"severity\": \"{}\",\n",
            annotation.severity
        ));
        match &annotation.link {
            Some(link) => json.push_str(&format!(
                "      \"link\": \"{}\"\n",
                json_escape(link)
            )),
            None => json.push_str("      \"link\": null\n"),
        }
        json.push_str("    }");
    }
    if !output.annotations.is_empty() {
        json.push_str("\n  ");
    }
    json.push_str("]\n}\n");
    json
}

/// Write a Bitbucket Code Insights document to `path`.
pub fn write_bitbucket_output(path: &Path, output: &BitbucketOutput) -> std::io::Result<()> {
    fs::write(path, render_bitbucket_json(output))
}

#[cfg(test)]
mod badge_tests {
    use super::*;

    #[test]
    fn clean_scan_is_passing_green() {
        let summary = BadgeSummary::new(0, 0, 0, false);
        assert_eq!(summary.message(), "passing");
        assert_eq!(summary.color(), "green");
    }

    #[test]
    fn low_severity_is_yellow() {
        let summary = BadgeSummary::new(0, 0, 3, false);
        assert_eq!(summary.message(), "3 low");
        assert_eq!(summary.color(), "yellow");
    }

    #[test]
    fn medium_severity_is_orange() {
        let summary = BadgeSummary::new(0, 2, 5, false);
        assert_eq!(summary.message(), "2 medium");
        assert_eq!(summary.color(), "orange");
    }

    #[test]
    fn high_severity_is_red() {
        let summary = BadgeSummary::new(2, 1, 4, false);
        assert_eq!(summary.message(), "2 high");
        assert_eq!(summary.color(), "red");
    }

    #[test]
    fn failed_scan_is_error_grey() {
        let summary = BadgeSummary::new(0, 0, 0, true);
        assert_eq!(summary.message(), "error");
        assert_eq!(summary.color(), "grey");
    }

    #[test]
    fn endpoint_json_has_expected_shape() {
        let summary = BadgeSummary::new(2, 0, 0, false);
        let json = render_endpoint_json(&summary);
        assert!(json.contains("\"schemaVersion\": 1"));
        assert!(json.contains("\"label\": \"soroban-guard\""));
        assert!(json.contains("\"message\": \"2 high\""));
        assert!(json.contains("\"color\": \"red\""));
    }

    #[test]
    fn svg_badge_is_self_contained() {
        let summary = BadgeSummary::new(0, 0, 0, false);
        let svg = render_svg_badge(&summary);
        assert!(svg.starts_with("<svg"));
        assert!(svg.contains("passing"));
        assert!(svg.contains("green"));
    }
}

#[cfg(test)]
mod bitbucket_tests {
    use super::*;

    fn finding(path: &str, line: usize, severity: BadgeSeverity) -> BitbucketFinding {
        BitbucketFinding {
            path: path.to_string(),
            line,
            summary: "issue".to_string(),
            details: "details".to_string(),
            severity,
            link: None,
        }
    }

    #[test]
    fn report_result_follows_fail_on() {
        let findings = vec![finding("src/lib.rs", 10, BadgeSeverity::Medium)];
        let passed = build_bitbucket_output("guard", &findings, BadgeSeverity::High);
        assert_eq!(passed.report.result, "PASSED");
        let failed = build_bitbucket_output("guard", &findings, BadgeSeverity::Medium);
        assert_eq!(failed.report.result, "FAILED");
    }

    #[test]
    fn annotation_limit_keeps_most_severe_and_reports_omitted() {
        let mut findings = Vec::new();
        for i in 0..(BITBUCKET_MAX_ANNOTATIONS + 5) {
            findings.push(finding("src/lib.rs", i + 1, BadgeSeverity::Low));
        }
        findings.push(finding("src/high.rs", 1, BadgeSeverity::High));
        let output = build_bitbucket_output("guard", &findings, BadgeSeverity::High);
        assert_eq!(output.annotations.len(), BITBUCKET_MAX_ANNOTATIONS);
        assert_eq!(output.annotations[0].severity, "HIGH");
        assert!(output.report.details.contains("6 annotation(s) omitted"));
    }

    #[test]
    fn external_id_is_stable_when_lines_shift() {
        let a = finding("src/lib.rs", 10, BadgeSeverity::High);
        let b = finding("src/lib.rs", 42, BadgeSeverity::High);
        assert_eq!(bitbucket_external_id(&a), bitbucket_external_id(&b));
    }

    #[test]
    fn annotations_are_batched() {
        let mut findings = Vec::new();
        for i in 0..(BITBUCKET_ANNOTATION_BATCH_SIZE + 3) {
            findings.push(finding("src/lib.rs", i + 1, BadgeSeverity::Low));
        }
        let output = build_bitbucket_output("guard", &findings, BadgeSeverity::High);
        let batches = output.annotation_batches();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].len(), BITBUCKET_ANNOTATION_BATCH_SIZE);
        assert_eq!(batches[1].len(), 3);
    }

    #[test]
    fn json_contains_report_and_annotations() {
        let findings = vec![finding("src/lib.rs", 10, BadgeSeverity::High)];
        let output = build_bitbucket_output("guard", &findings, BadgeSeverity::High);
        let json = render_bitbucket_json(&output);
        assert!(json.contains("\"report\""));
        assert!(json.contains("\"annotations\""));
        assert!(json.contains("\"severity\": \"HIGH\""));
        assert!(json.contains("\"external_id\""));
    }
}
