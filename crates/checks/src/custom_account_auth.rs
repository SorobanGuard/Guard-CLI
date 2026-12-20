//! Check for custom account `__check_auth` implementations that do not verify signatures.

use crate::check::{Check, CheckContext, CheckResult, Severity};
use crate::finding::Finding;
use crate::utils::span_to_location;
use std::collections::{HashMap, HashSet};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};

/// Check name.
pub const CHECK_NAME: &str = "custom-account-check-auth-unverified";

/// Rule URL.
pub const RULE_URL: &str =
    "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#custom-account-check-auth-unverified-high";

/// Signature verification primitives.
const VERIFY_PRIMITIVES: &[&str] = &["ed25519_verify", "secp256k1_recover", "secp256r1_verify"];

/// The name of the auth check function.
const CHECK_AUTH_FN: &str = "__check_auth";

/// The name of the payload parameter.
const PAYLOAD_PARAM: &str = "signature_payload";

/// Check for custom account `__check_auth` implementations that accept every signature.
pub struct CustomAccountAuthCheck;

impl CustomAccountAuthCheck {
    /// Create a new check instance.
    pub fn new() -> Self {
        Self
    }
}

impl Default for CustomAccountAuthCheck {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for CustomAccountAuthCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn description(&self) -> &str {
        "Detects custom account `__check_auth` implementations that do not verify signatures"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn rule_url(&self) -> Option<&str> {
        Some(RULE_URL)
    }

    fn check(&self, ctx: &CheckContext) -> Vec<Finding> {
        let mut findings = Vec::new();

        for file in &ctx.files {
            let syntax = match &file.syntax {
                Some(s) => s,
                None => continue,
            };

            let summaries = build_verify_summaries(&syntax.items);

            for item in &syntax.items {
                let item_impl = match item {
                    syn::Item::Impl(item_impl) => item_impl,
                    _ => continue,
                };

                if !is_custom_account_impl(item_impl) {
                    continue;
                }

                let check_auth = match find_check_auth(item_impl) {
                    Some(f) => f,
                    None => continue,
                };

                let body = match &check_auth.block {
                    Some(b) => b,
                    None => continue,
                };

                let payload_param = find_payload_param(check_auth);

                let analysis = analyze_body(body, &summaries);

                let verifies = analysis.verifies_payload;

                if !verifies {
                    let span = check_auth.sig.ident.span();
                    let (line, column) = span_to_location(&file.content, span);
                    findings.push(Finding {
                        check_name: CHECK_NAME.to_string(),
                        severity: Severity::High,
                        message: format!(
                            "`{}` does not verify the signature payload; any signature is accepted",
                            CHECK_AUTH_FN
                        ),
                        file: file.path.clone(),
                        line,
                        column,
                        suggestion: Some(
                            "Call `env.crypto().ed25519_verify(...)`, `secp256k1_recover(...)`, or \
                             `secp256r1_verify(...)` with the `signature_payload` argument, or \
                             delegate to a helper that does."
                                .to_string(),
                        ),
                        rule_url: Some(RULE_URL.to_string()),
                    });
                }

                if let Some(param) = payload_param {
                    if !analysis.references_payload {
                        let span = param.span();
                        let (line, column) = span_to_location(&file.content, span);
                        findings.push(Finding {
                            check_name: CHECK_NAME.to_string(),
                            severity: Severity::High,
                            message: format!(
                                "`{}` parameter is never referenced in `{}`",
                                PAYLOAD_PARAM, CHECK_AUTH_FN
                            ),
                            file: file.path.clone(),
                            line,
                            column,
                            suggestion: Some(
                                "Use the `signature_payload` argument when verifying the signature."
                                    .to_string(),
                            ),
                            rule_url: Some(RULE_URL.to_string()),
                        });
                    }
                }
            }
        }

        findings
    }
}

/// Returns true if the impl block implements `CustomAccountInterface`.
fn is_custom_account_impl(item_impl: &syn::ItemImpl) -> bool {
    let path = match &item_impl.trait_ {
        Some((_, path, _)) => path,
        None => return false,
    };

    path.segments
        .last()
        .map(|seg| seg.ident == "CustomAccountInterface")
        .unwrap_or(false)
}

/// Find the `__check_auth` function in an impl block.
fn find_check_auth(item_impl: &syn::ItemImpl) -> Option<&syn::ImplItemFn> {
    for item in &item_impl.items {
        if let syn::ImplItem::Fn(f) = item {
            if f.sig.ident == CHECK_AUTH_FN {
                return Some(f);
            }
        }
    }
    None
}

/// Find the `signature_payload` parameter of the function, if present.
fn find_payload_param(func: &syn::ImplItemFn) -> Option<&syn::Pat> {
    for input in &func.sig.inputs {
        if let syn::FnArg::Typed(pat_type) = input {
            if let syn::Pat::Ident(pat_ident) = &*pat_type.pat {
                if pat_ident.ident == PAYLOAD_PARAM {
                    return Some(&pat_type.pat);
                }
            }
        }
    }
    None
}

/// Per-file summary of functions that verify the signature payload.
///
/// Maps function name -> whether the function (transitively) verifies the payload.
type VerifySummaries = HashMap<String, bool>;

/// Build a per-file summary of functions that verify the payload.
fn build_verify_summaries(items: &[syn::Item]) -> VerifySummaries {
    // Collect all free functions and their bodies.
    let mut functions: HashMap<String, &syn::Block> = HashMap::new();
    for item in items {
        if let syn::Item::Fn(item_fn) = item {
            functions.insert(item_fn.sig.ident.to_string(), &item_fn.block);
        }
    }

    // Also collect impl methods (by name) so helpers defined in impls are found.
    for item in items {
        if let syn::Item::Impl(item_impl) = item {
            for impl_item in &item_impl.items {
                if let syn::ImplItem::Fn(f) = impl_item {
                    functions
                        .entry(f.sig.ident.to_string())
                        .or_insert(&f.block);
                }
            }
        }
    }

    // Direct verification: functions whose body directly calls a verify primitive
    // with the payload.
    let mut direct: HashMap<String, bool> = HashMap::new();
    for (name, block) in &functions {
        let mut visitor = DirectVerifyVisitor::default();
        visitor.visit_block(block);
        direct.insert(name.clone(), visitor.verifies_payload);
    }

    // Transitive closure: a function verifies if it directly verifies or calls
    // a function that verifies.
    let mut summaries = direct.clone();
    let mut changed = true;
    while changed {
        changed = false;
        for (name, block) in &functions {
            if *summaries.get(name).unwrap_or(&false) {
                continue;
            }
            let mut visitor = CallVisitor::default();
            visitor.visit_block(block);
            for callee in &visitor.calls {
                if *summaries.get(callee).unwrap_or(&false) {
                    summaries.insert(name.clone(), true);
                    changed = true;
                    break;
                }
            }
        }
    }

    summaries
}

/// Analysis result for a `__check_auth` body.
struct BodyAnalysis {
    verifies_payload: bool,
    references_payload: bool,
}

/// Analyze the body of `__check_auth`.
fn analyze_body(body: &syn::Block, summaries: &VerifySummaries) -> BodyAnalysis {
    let mut direct = DirectVerifyVisitor::default();
    direct.visit_block(body);

    let mut calls = CallVisitor::default();
    calls.visit_block(body);

    let mut verifies_payload = direct.verifies_payload;
    if !verifies_payload {
        for callee in &calls.calls {
            if *summaries.get(callee).unwrap_or(&false) {
                verifies_payload = true;
                break;
            }
        }
    }

    let mut refs = PayloadRefVisitor::default();
    refs.visit_block(body);

    BodyAnalysis {
        verifies_payload,
        references_payload: refs.referenced || direct.verifies_payload,
    }
}

/// Visitor that detects direct calls to verification primitives with the payload.
#[derive(Default)]
struct DirectVerifyVisitor {
    verifies_payload: bool,
}

impl<'ast> Visit<'ast> for DirectVerifyVisitor {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            if let Some(seg) = path.path.segments.last() {
                let name = seg.ident.to_string();
                if VERIFY_PRIMITIVES.contains(&name.as_str()) {
                    // Check whether any argument references the payload.
                    let mut refs = PayloadRefVisitor::default();
                    for arg in &call.args {
                        refs.visit_expr(arg);
                    }
                    if refs.referenced {
                        self.verifies_payload = true;
                    }
                }
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let name = call.method.to_string();
        if VERIFY_PRIMITIVES.contains(&name.as_str()) {
            let mut refs = PayloadRefVisitor::default();
            for arg in &call.args {
                refs.visit_expr(arg);
            }
            if refs.referenced {
                self.verifies_payload = true;
            }
        }
        visit::visit_expr_method_call(self, call);
    }
}

/// Visitor that collects called function names.
#[derive(Default)]
struct CallVisitor {
    calls: HashSet<String>,
}

impl<'ast> Visit<'ast> for CallVisitor {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            if let Some(seg) = path.path.segments.last() {
                self.calls.insert(seg.ident.to_string());
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.calls.insert(call.method.to_string());
        visit::visit_expr_method_call(self, call);
    }
}

/// Visitor that detects references to the payload parameter.
#[derive(Default)]
struct PayloadRefVisitor {
    referenced: bool,
}

impl<'ast> Visit<'ast> for PayloadRefVisitor {
    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        if let Some(seg) = path.path.segments.last() {
            if seg.ident == PAYLOAD_PARAM {
                self.referenced = true;
            }
        }
        visit::visit_expr_path(self, path);
    }

    fn visit_pat_ident(&mut self, pat: &'ast syn::PatIdent) {
        if pat.ident == PAYLOAD_PARAM {
            self.referenced = true;
        }
        visit::visit_pat_ident(self, pat);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::CheckContext;
    use crate::source_file::SourceFile;

    fn run_check(source: &str) -> Vec<Finding> {
        let syntax = syn::parse_file(source).expect("valid rust");
        let file = SourceFile {
            path: "test.rs".to_string(),
            content: source.to_string(),
            syntax: Some(syntax),
        };
        let ctx = CheckContext {
            files: vec![file],
            ..Default::default()
        };
        CustomAccountAuthCheck::new().check(&ctx)
    }

    #[test]
    fn trivial_ok_body_is_flagged() {
        let source = r#"
            impl CustomAccountInterface for MyAccount {
                fn __check_auth(
                    env: Env,
                    signature_payload: Hash<32>,
                    signature: BytesN<64>,
                    context: Vec<Context>,
                ) -> Result<(), Error> {
                    Ok(())
                }
            }
        "#;
        let findings = run_check(source);
        assert!(
            findings.iter().any(|f| f.message.contains("does not verify")),
            "expected verification finding, got: {:?}",
            findings
        );
        assert!(
            findings
                .iter()
                .any(|f| f.message.contains("never referenced")),
            "expected payload-never-referenced finding, got: {:?}",
            findings
        );
    }

    #[test]
    fn direct_ed25519_verify_with_payload_passes() {
        let source = r#"
            impl CustomAccountInterface for MyAccount {
                fn __check_auth(
                    env: Env,
                    signature_payload: Hash<32>,
                    signature: BytesN<64>,
                    context: Vec<Context>,
                ) -> Result<(), Error> {
                    env.crypto().ed25519_verify(
                        &public_key,
                        &signature_payload.into(),
                        &signature,
                    );
                    Ok(())
                }
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty(), "expected no findings, got: {:?}", findings);
    }

    #[test]
    fn helper_delegation_passes() {
        let source = r#"
            fn verify_signature(
                env: &Env,
                signature_payload: &Bytes,
                signature: &BytesN<64>,
            ) {
                env.crypto().ed25519_verify(&public_key, signature_payload, signature);
            }

            impl CustomAccountInterface for MyAccount {
                fn __check_auth(
                    env: Env,
                    signature_payload: Hash<32>,
                    signature: BytesN<64>,
                    context: Vec<Context>,
                ) -> Result<(), Error> {
                    verify_signature(&env, &signature_payload.into(), &signature);
                    Ok(())
                }
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty(), "expected no findings, got: {:?}", findings);
    }

    #[test]
    fn payload_never_referenced_is_reported() {
        let source = r#"
            impl CustomAccountInterface for MyAccount {
                fn __check_auth(
                    env: Env,
                    signature_payload: Hash<32>,
                    signature: BytesN<64>,
                    context: Vec<Context>,
                ) -> Result<(), Error> {
                    env.crypto().ed25519_verify(&public_key, &[0u8; 32], &signature);
                    Ok(())
                }
            }
        "#;
        let findings = run_check(source);
        assert!(
            findings
                .iter()
                .any(|f| f.message.contains("never referenced")),
            "expected payload-never-referenced finding, got: {:?}",
            findings
        );
    }

    #[test]
    fn non_custom_account_impls_are_ignored() {
        let source = r#"
            impl SomeOtherTrait for MyAccount {
                fn __check_auth(
                    env: Env,
                    signature_payload: Hash<32>,
                    signature: BytesN<64>,
                    context: Vec<Context>,
                ) -> Result<(), Error> {
                    Ok(())
                }
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty(), "expected no findings, got: {:?}", findings);
    }
}