//! `unused-contracterror-variant` check.
//!
//! Flags variants of `#[contracterror]` enums that are never referenced anywhere
//! in the crate (e.g. never returned via `Err(..)`, `panic_with_error!`, `return`,
//! or `?` conversions). Dead error variants usually indicate a validation that was
//! planned but never written, and they bloat the contract spec with codes that can
//! never occur.

use std::collections::{HashMap, HashSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};

use crate::check::{Check, CheckContext, Finding, Severity};

const CHECK_NAME: &str = "unused-contracterror-variant";
const RULE_URL: &str = "docs/checks.md#unused-contracterror-variant-low";

/// Check for `#[contracterror]` enum variants that are never used.
pub struct UnusedContracterrorVariant;

impl Check for UnusedContracterrorVariant {
    fn name(&self) -> &'static str {
        CHECK_NAME
    }

    fn severity(&self) -> Severity {
        Severity::Low
    }

    fn rule_url(&self) -> &'static str {
        RULE_URL
    }

    fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let mut findings = Vec::new();

        for file in &ctx.files {
            let syntax = match &file.syntax {
                Some(s) => s,
                None => continue,
            };

            // Collect `#[contracterror]` enums and their variants.
            let mut collector = ContractErrorCollector::default();
            collector.visit_file(syntax);

            if collector.enums.is_empty() {
                continue;
            }

            // Collect all `EnumName::Variant` path usages in the file.
            let mut usage = VariantUsageCollector::default();
            usage.visit_file(syntax);

            for (enum_name, variants) in &collector.enums {
                let used = usage.used.get(enum_name);
                for variant in variants {
                    let is_used = used.map(|set| set.contains(variant)).unwrap_or(false);
                    if !is_used {
                        findings.push(Finding {
                            check_name: CHECK_NAME.to_string(),
                            severity: Severity::Low,
                            message: format!(
                                "`{enum_name}::{variant}` is never used; the variant is unreachable"
                            ),
                            file: file.path.clone(),
                            line: variant_line(variant, &collector.variant_lines),
                            column: variant_column(variant, &collector.variant_lines),
                            suggestion: Some(format!(
                                "Remove `{variant}` from `{enum_name}` or wire it into validation \
                                 (e.g. return it via `Err(..)` or `panic_with_error!`)."
                            )),
                            rule_url: Some(RULE_URL.to_string()),
                        });
                    }
                }
            }
        }

        findings
    }
}

fn variant_line(
    variant: &str,
    lines: &HashMap<(String, String), (usize, usize)>,
) -> usize {
    lines
        .iter()
        .find(|((_, v), _)| v == variant)
        .map(|(_, (line, _))| *line)
        .unwrap_or(1)
}

fn variant_column(
    variant: &str,
    lines: &HashMap<(String, String), (usize, usize)>,
) -> usize {
    lines
        .iter()
        .find(|((_, v), _)| v == variant)
        .map(|(_, (_, col))| *col)
        .unwrap_or(1)
}

/// Collects variants of enums annotated with `#[contracterror]`.
#[derive(Default)]
struct ContractErrorCollector {
    /// Map of enum name -> list of variant identifiers.
    enums: HashMap<String, Vec<String>>,
    /// Map of (enum name, variant name) -> (line, column).
    variant_lines: HashMap<(String, String), (usize, usize)>,
}

impl ContractErrorCollector {
    fn has_skip_attr(attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(|attr| {
            let path = attr.path();
            // `#[allow(dead_code)]`
            if path.is_ident("allow") {
                if let syn::Meta::List(list) = &attr.meta {
                    let tokens = list.tokens.to_string();
                    if tokens.contains("dead_code") {
                        return true;
                    }
                }
            }
            // `#[doc(hidden)]`
            if path.is_ident("doc") {
                if let syn::Meta::List(list) = &attr.meta {
                    let tokens = list.tokens.to_string();
                    if tokens.contains("hidden") {
                        return true;
                    }
                }
            }
            false
        })
    }

    fn is_contracterror(attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(|attr| {
            let path = attr.path();
            path.is_ident("contracterror")
                || path
                    .segments
                    .last()
                    .map(|seg| seg.ident == "contracterror")
                    .unwrap_or(false)
        })
    }
}

impl<'ast> Visit<'ast> for ContractErrorCollector {
    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        if Self::is_contracterror(&node.attrs) && !Self::has_skip_attr(&node.attrs) {
            let enum_name = node.ident.to_string();
            let mut variants = Vec::new();
            for variant in &node.variants {
                let variant_name = variant.ident.to_string();
                let start = variant.ident.span().start();
                self.variant_lines.insert(
                    (enum_name.clone(), variant_name.clone()),
                    (start.line, start.column + 1),
                );
                variants.push(variant_name);
            }
            self.enums.insert(enum_name, variants);
        }
        visit::visit_item_enum(self, node);
    }
}

/// Collects `EnumName::Variant` path usages.
#[derive(Default)]
struct VariantUsageCollector {
    /// Map of enum name -> set of variant names used.
    used: HashMap<String, HashSet<String>>,
}

impl VariantUsageCollector {
    fn record_path(&mut self, path: &syn::Path) {
        let segments: Vec<_> = path.segments.iter().collect();
        if segments.len() >= 2 {
            let enum_name = segments[segments.len() - 2].ident.to_string();
            let variant_name = segments[segments.len() - 1].ident.to_string();
            self.used
                .entry(enum_name)
                .or_default()
                .insert(variant_name);
        }
    }
}

impl<'ast> Visit<'ast> for VariantUsageCollector {
    fn visit_path(&mut self, node: &'ast syn::Path) {
        self.record_path(node);
        visit::visit_path(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        self.record_path(&node.path);
        visit::visit_expr_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // Scan macro token streams for `Enum::Variant` patterns, e.g.
        // `panic_with_error!(env, Error::NotAuthorized)`.
        let tokens = node.tokens.to_string();
        self.scan_tokens_for_paths(&tokens);
        visit::visit_macro(self, node);
    }
}

impl VariantUsageCollector {
    fn scan_tokens_for_paths(&mut self, tokens: &str) {
        // Simple tokenizer: find identifiers separated by `::`.
        let mut chars = tokens.chars().peekable();
        let mut current = String::new();
        let mut segments: Vec<String> = Vec::new();

        let flush = |segments: &mut Vec<String>, used: &mut HashMap<String, HashSet<String>>| {
            if segments.len() >= 2 {
                let enum_name = segments[segments.len() - 2].clone();
                let variant_name = segments[segments.len() - 1].clone();
                used.entry(enum_name).or_default().insert(variant_name);
            }
            segments.clear();
        };

        while let Some(c) = chars.next() {
            if c.is_alphanumeric() || c == '_' {
                current.push(c);
            } else if c == ':' && chars.peek() == Some(&':') {
                chars.next();
                if !current.is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
            } else {
                if !current.is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
                flush(&mut segments, &mut self.used);
            }
        }
        if !current.is_empty() {
            segments.push(current);
        }
        flush(&mut segments, &mut self.used);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::{CheckContext, SourceFile};
    use std::path::PathBuf;

    fn run_check(source: &str) -> Vec<Finding> {
        let syntax = syn::parse_file(source).expect("valid Rust source");
        let file = SourceFile {
            path: PathBuf::from("test.rs"),
            content: source.to_string(),
            syntax: Some(syntax),
        };
        let ctx = CheckContext {
            files: vec![file],
            ..Default::default()
        };
        UnusedContracterrorVariant.run(&ctx)
    }

    #[test]
    fn reports_unused_variant() {
        let source = r#"
            #[contracterror]
            pub enum Error {
                NotAuthorized = 1,
                NotFound = 2,
            }

            pub fn do_thing() -> Result<(), Error> {
                Err(Error::NotAuthorized)
            }
        "#;
        let findings = run_check(source);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("NotFound"));
        assert_eq!(findings[0].check_name, CHECK_NAME);
        assert_eq!(findings[0].severity, Severity::Low);
        assert_eq!(findings[0].rule_url.as_deref(), Some(RULE_URL));
    }

    #[test]
    fn no_findings_when_all_variants_used() {
        let source = r#"
            #[contracterror]
            pub enum Error {
                NotAuthorized = 1,
                NotFound = 2,
            }

            pub fn a() -> Result<(), Error> {
                Err(Error::NotAuthorized)
            }

            pub fn b() -> Result<(), Error> {
                Err(Error::NotFound)
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty());
    }

    #[test]
    fn skips_allow_dead_code_enum() {
        let source = r#"
            #[contracterror]
            #[allow(dead_code)]
            pub enum Error {
                NotAuthorized = 1,
                NotFound = 2,
            }

            pub fn a() -> Result<(), Error> {
                Err(Error::NotAuthorized)
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty());
    }

    #[test]
    fn skips_doc_hidden_enum() {
        let source = r#"
            #[contracterror]
            #[doc(hidden)]
            pub enum Error {
                NotAuthorized = 1,
                NotFound = 2,
            }

            pub fn a() -> Result<(), Error> {
                Err(Error::NotAuthorized)
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_panic_with_error_usage() {
        let source = r#"
            #[contracterror]
            pub enum Error {
                NotAuthorized = 1,
                NotFound = 2,
            }

            pub fn a(env: Env) {
                panic_with_error!(&env, Error::NotAuthorized);
            }
        "#;
        let findings = run_check(source);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("NotFound"));
    }

    #[test]
    fn ignores_non_contracterror_enums() {
        let source = r#"
            pub enum Error {
                NotAuthorized = 1,
                NotFound = 2,
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty());
    }
}