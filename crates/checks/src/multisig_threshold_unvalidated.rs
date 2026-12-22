//! `multisig-threshold-unvalidated` check.
//!
//! Flags multisig/governance code that stores a threshold (or quorum /
//! required_signatures) without validating it, and signer loops that count
//! authorized signers without rejecting duplicates.

use crate::check::{Check, CheckContext, CheckMetadata, Finding, Severity};
use crate::syntax::{self, Expr, FnDecl, Stmt};

pub const CHECK_METADATA: CheckMetadata = CheckMetadata {
    id: "multisig-threshold-unvalidated",
    name: "Multisig threshold unvalidated",
    description: "Threshold and signer setters that accept unusable values",
    severity: Severity::High,
    rule_url: "https://github.com/example/soroban-lint/blob/main/docs/checks.md#multisig-threshold-unvalidated",
};

pub struct MultisigThresholdUnvalidated;

impl Check for MultisigThresholdUnvalidated {
    fn metadata(&self) -> &'static CheckMetadata {
        &CHECK_METADATA
    }

    fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in ctx.functions() {
            check_threshold_setter(func, &mut findings);
            check_signer_loop(func, &mut findings);
        }
        findings
    }
}

fn is_threshold_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("threshold")
        || lower.contains("quorum")
        || lower.contains("required_signatures")
}

fn check_threshold_setter(func: &FnDecl, findings: &mut Vec<Finding>) {
    let threshold_params: Vec<&str> = func
        .params
        .iter()
        .filter(|p| is_threshold_param(&p.name))
        .map(|p| p.name.as_str())
        .collect();
    if threshold_params.is_empty() {
        return;
    }

    let body = syntax::body_text(func);
    let stores_threshold = body.contains(".set(")
        && threshold_params.iter().any(|p| body.contains(p));
    if !stores_threshold {
        return;
    }

    let has_lower = threshold_params.iter().any(|p| {
        body.contains(&format!("{p} > 0"))
            || body.contains(&format!("{p} >= 1"))
            || body.contains(&format!("{p} == 0"))
            || body.contains(&format!("{p} < 1"))
    });
    let has_upper = threshold_params.iter().any(|p| {
        body.contains(&format!("{p} <="))
            || body.contains(&format!("{p} <"))
            || body.contains(&format!("{p} >"))
    });

    if !has_lower {
        findings.push(Finding {
            check_id: CHECK_METADATA.id,
            severity: Severity::High,
            message: format!(
                "threshold parameter stored without a lower bound (> 0) in `{}`",
                func.name
            ),
            span: func.span.clone(),
        });
    }
    if !has_upper {
        findings.push(Finding {
            check_id: CHECK_METADATA.id,
            severity: Severity::Medium,
            message: format!(
                "threshold parameter stored without an upper bound against signer count in `{}`",
                func.name
            ),
            span: func.span.clone(),
        });
    }
}

fn check_signer_loop(func: &FnDecl, findings: &mut Vec<Finding>) {
    let body = syntax::body_text(func);
    let loops_signers = body.contains("Vec<Address>") || body.contains("signers");
    let authorizes = body.contains("require_auth");
    let compares_threshold = body.contains("threshold")
        || body.contains("quorum")
        || body.contains("required_signatures");
    if !(loops_signers && authorizes && compares_threshold) {
        return;
    }

    let rejects_duplicates = body.contains("Map")
        || body.contains("contains_key")
        || body.contains("insert(")
        || body.contains("sort")
        || body.contains("dedup")
        || body.contains("windows(");
    if rejects_duplicates {
        return;
    }

    findings.push(Finding {
        check_id: CHECK_METADATA.id,
        severity: Severity::High,
        message: format!(
            "signer loop in `{}` counts authorized signers against a threshold without rejecting duplicates",
            func.name
        ),
        span: func.span.clone(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_on(src: &str) -> Vec<Finding> {
        let ctx = CheckContext::from_source(src);
        MultisigThresholdUnvalidated.run(&ctx)
    }

    #[test]
    fn flags_no_bounds() {
        let src = r#"
            pub fn set_threshold(env: Env, admin: Address, threshold: u32) {
                admin.require_auth();
                env.storage().instance().set(&DataKey::Threshold, &threshold);
            }
        "#;
        let findings = run_on(src);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| f.severity == Severity::High));
        assert!(findings.iter().any(|f| f.severity == Severity::Medium));
    }

    #[test]
    fn flags_missing_lower_bound() {
        let src = r#"
            pub fn set_threshold(env: Env, admin: Address, threshold: u32, signers: u32) {
                admin.require_auth();
                if threshold > signers { panic!(); }
                env.storage().instance().set(&DataKey::Threshold, &threshold);
            }
        "#;
        let findings = run_on(src);
        assert!(findings.iter().any(|f| f.message.contains("lower bound")));
    }

    #[test]
    fn flags_missing_upper_bound() {
        let src = r#"
            pub fn set_threshold(env: Env, admin: Address, threshold: u32) {
                admin.require_auth();
                if threshold == 0 { panic!(); }
                env.storage().instance().set(&DataKey::Threshold, &threshold);
            }
        "#;
        let findings = run_on(src);
        assert!(findings.iter().any(|f| f.message.contains("upper bound")));
    }

    #[test]
    fn accepts_both_bounds() {
        let src = r#"
            pub fn set_threshold(env: Env, admin: Address, threshold: u32, signers: u32) {
                admin.require_auth();
                if threshold == 0 { panic!(); }
                if threshold > signers { panic!(); }
                env.storage().instance().set(&DataKey::Threshold, &threshold);
            }
        "#;
        assert!(run_on(src).is_empty());
    }

    #[test]
    fn flags_duplicate_signers() {
        let src = r#"
            pub fn approve(env: Env, signers: Vec<Address>, threshold: u32) {
                let mut count = 0;
                for s in signers.iter() {
                    s.require_auth();
                    count += 1;
                }
                if count >= threshold { /* pass */ }
            }
        "#;
        let findings = run_on(src);
        assert!(findings.iter().any(|f| f.severity == Severity::High));
    }

    #[test]
    fn accepts_duplicate_rejection_via_map() {
        let src = r#"
            pub fn approve(env: Env, signers: Vec<Address>, threshold: u32) {
                let mut seen: Map<Address, bool> = Map::new(&env);
                let mut count = 0;
                for s in signers.iter() {
                    s.require_auth();
                    if seen.contains_key(s.clone()) { panic!(); }
                    seen.insert(s.clone(), true);
                    count += 1;
                }
                if count >= threshold { /* pass */ }
            }
        "#;
        assert!(run_on(src).is_empty());
    }

    #[test]
    fn accepts_duplicate_rejection_via_ordering() {
        let src = r#"
            pub fn approve(env: Env, signers: Vec<Address>, threshold: u32) {
                let mut count = 0;
                for s in signers.iter() {
                    s.require_auth();
                    count += 1;
                }
                signers.sort();
                signers.dedup();
                if count >= threshold { /* pass */ }
            }
        "#;
        assert!(run_on(src).is_empty());
    }
}
