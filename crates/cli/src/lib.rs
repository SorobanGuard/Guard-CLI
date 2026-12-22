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
