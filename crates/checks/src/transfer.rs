//! Token transfer functions that do not guard against `from == to`.
//!
//! Fee-on-transfer and rebasing token designs can be exploited when a transfer sender and
//! recipient are the same address. This heuristic flags `#[contractimpl]` methods whose
//! name contains "transfer" and whose body lacks an explicit sender-recipient comparison.

use crate::util::contractimpl_functions_excluding_test;
use crate::{Check, Finding, Severity};
use proc_macro2::TokenTree;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Expr, ExprBinary, File};

const CHECK_NAME: &str = "self-transfer";

/// Methods named like `transfer`, `transfer_from`, `safe_transfer`, etc. whose body does
/// **not** compare sender-like and recipient-like parameters (e.g., `from != to`).
pub struct SelfTransferCheck;

impl Check for SelfTransferCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let fn_name = method.sig.ident.to_string();
            if !is_transfer_like_name(&fn_name) {
                continue;
            }
            if body_has_sender_recipient_guard(&method.block) {
                continue;
            }
            let line = method.sig.fn_token.span().start().line;
            out.push(Finding {
                check_name: CHECK_NAME.to_string(),
                severity: Severity::Medium,
                file_path: String::new(),
                line,
                function_name: fn_name.clone(),
                description: format!(
                    "Method `{fn_name}` is named like a token transfer but does not appear \
                     to guard against `from == to`. In fee-on-transfer or rebasing designs, \
                     self-transfers can artificially inflate volume or extract fees."
                ),
                rule_url: Some(
                    "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#self-transfer-medium"
                        .to_string(),
                ),
                suggestion: Some(format!(
                    "Add a guard at the top of `{fn_name}`: \
                     `if from == to {{ return; }}` (or panic) to prevent self-transfers."
                )),
            });
        }
        out
    }
}

/// Ownership/admin handovers share the `transfer_` prefix but move no tokens and
/// have no `from`/`to` pair to compare.
const NON_TOKEN_TRANSFER_NAMES: &[&str] = &[
    "transfer_ownership",
    "transfer_admin",
    "transfer_admin_role",
    "transfer_authority",
    "transfer_role",
];

fn is_transfer_like_name(name: &str) -> bool {
    if NON_TOKEN_TRANSFER_NAMES.contains(&name) {
        return false;
    }
    name == "transfer"
        || name.starts_with("transfer_")
        || name.starts_with("safe_transfer")
        || name.ends_with("_transfer")
}

/// Returns true if the method body contains a comparison (`!=` or `==`) between identifiers
/// that look like a sender/from and a recipient/to.
fn body_has_sender_recipient_guard(block: &syn::Block) -> bool {
    let mut v = GuardScan::default();
    v.visit_block(block);
    v.found
}

#[derive(Default)]
struct GuardScan {
    found: bool,
    /// True while visiting the condition of an `if`/`while` or an argument of
    /// `assert!`/`require!`/`panic!` — i.e. a position that can actually gate execution.
    guard_ctx: bool,
}

const FROM_KEYS: &[&str] = &["from", "sender", "source", "spender"];
const TO_KEYS: &[&str] = &["to", "recipient", "dest", "destination"];

fn collect_idents(expr: &Expr) -> Vec<String> {
    let mut out = Vec::new();
    collect_idents_rec(expr, &mut out);
    out
}

fn collect_idents_rec(expr: &Expr, acc: &mut Vec<String>) {
    match expr {
        Expr::Path(p) => {
            if let Some(ident) = p.path.get_ident() {
                acc.push(ident.to_string());
            }
        }
        Expr::MethodCall(m) => {
            collect_idents_rec(&m.receiver, acc);
            acc.push(m.method.to_string());
        }
        // Field access (`tx.from`, `self.to`, ...): the field name itself is what carries
        // sender/recipient meaning, so collect it as well as walking into the base.
        Expr::Field(f) => {
            if let syn::Member::Named(name) = &f.member {
                acc.push(name.to_string());
            }
            collect_idents_rec(&f.base, acc);
        }
        Expr::Call(c) => collect_idents_rec(&c.func, acc),
        Expr::Paren(p) => collect_idents_rec(&p.expr, acc),
        Expr::Unary(u) => collect_idents_rec(&u.expr, acc),
        Expr::Reference(r) => collect_idents_rec(&r.expr, acc),
        _ => {}
    }
}

/// True if any collected identifier matches one of `keys`, either exactly or as an
/// underscore-delimited word (so `from_addr`/`tx.from`/`to_addr` match `from`/`to` while
/// unrelated identifiers like `token` do not).
fn idents_match_any(idents: &[String], keys: &[&str]) -> bool {
    idents.iter().any(|id| {
        let lower = id.to_lowercase();
        lower.split('_').any(|word| keys.contains(&word))
    })
}

/// Does the pair of expressions read like a sender/recipient comparison (in either order)?
fn is_sender_recipient_pair(left: &Expr, right: &Expr) -> bool {
    let left_idents = collect_idents(left);
    let right_idents = collect_idents(right);

    let left_is_from = idents_match_any(&left_idents, FROM_KEYS);
    let left_is_to = idents_match_any(&left_idents, TO_KEYS);
    let right_is_from = idents_match_any(&right_idents, FROM_KEYS);
    let right_is_to = idents_match_any(&right_idents, TO_KEYS);

    (left_is_from && right_is_to) || (left_is_to && right_is_from)
}

impl<'ast> Visit<'ast> for GuardScan {
    fn visit_expr_if(&mut self, i: &'ast syn::ExprIf) {
        let prev = self.guard_ctx;
        self.guard_ctx = true;
        self.visit_expr(&i.cond);
        self.guard_ctx = prev;
        self.visit_block(&i.then_branch);
        if let Some((_, els)) = &i.else_branch {
            self.visit_expr(els);
        }
    }

    fn visit_expr_while(&mut self, i: &'ast syn::ExprWhile) {
        let prev = self.guard_ctx;
        self.guard_ctx = true;
        self.visit_expr(&i.cond);
        self.guard_ctx = prev;
        self.visit_block(&i.body);
    }

    fn visit_macro(&mut self, i: &'ast syn::Macro) {
        let name = i
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if matches!(name.as_str(), "assert" | "require" | "panic") {
            if let Some(expr) = first_macro_arg(&i.tokens) {
                let prev = self.guard_ctx;
                self.guard_ctx = true;
                self.visit_expr(&expr);
                self.guard_ctx = prev;
            }
        }
        visit::visit_macro(self, i);
    }

    fn visit_expr_binary(&mut self, i: &'ast ExprBinary) {
        if self.found || !self.guard_ctx {
            return;
        }
        if matches!(i.op, BinOp::Ne(_) | BinOp::Eq(_))
            && is_sender_recipient_pair(&i.left, &i.right)
        {
            self.found = true;
            return;
        }
        visit::visit_expr_binary(self, i);
    }

    fn visit_expr_method_call(&mut self, i: &'ast syn::ExprMethodCall) {
        if self.found || !self.guard_ctx {
            return;
        }
        let method = i.method.to_string();
        if matches!(method.as_str(), "ne" | "eq") {
            if let Some(arg) = i.args.first() {
                if i.args.len() == 1 && is_sender_recipient_pair(&i.receiver, arg) {
                    self.found = true;
                    return;
                }
            }
        }
        visit::visit_expr_method_call(self, i);
    }
}

/// Extract the first argument of an `assert!`/`require!`/`panic!` macro (everything up to the
/// first top-level comma).
fn first_macro_arg(tokens: &proc_macro2::TokenStream) -> Option<Expr> {
    let mut collected = proc_macro2::TokenStream::new();
    for tt in tokens.clone() {
        match tt {
            TokenTree::Punct(p) if p.as_char() == ',' => break,
            other => collected.extend(std::iter::once(other)),
        }
    }
    if collected.is_empty() {
        return None;
    }
    syn::parse2::<Expr>(collected).ok()
}

// ---------------------------------------------------------------------------
// swap-without-slippage-limit
// ---------------------------------------------------------------------------

const SLIPPAGE_CHECK_NAME: &str = "swap-without-slippage-limit";

/// Swap and liquidity functions that accept no minimum-output (or slippage) limit, or
/// accept one but never compare or forward it.
pub struct SwapWithoutSlippageLimitCheck;

impl Check for SwapWithoutSlippageLimitCheck {
    fn name(&self) -> &str {
        SLIPPAGE_CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let fn_name = method.sig.ident.to_string();
            if !is_swap_like_name(&fn_name) {
                continue;
            }
            let limit_params: Vec<String> = method
                .sig
                .inputs
                .iter()
                .filter_map(|arg| match arg {
                    syn::FnArg::Typed(pat) => match &*pat.pat {
                        syn::Pat::Ident(ident) => Some(ident.ident.to_string()),
                        _ => None,
                    },
                    _ => None,
                })
                .filter(|name| is_limit_like_param(name))
                .collect();

            let line = method.sig.fn_token.span().start().line;
            if limit_params.is_empty() {
                out.push(Finding {
                    check_name: SLIPPAGE_CHECK_NAME.to_string(),
                    severity: Severity::Medium,
                    file_path: String::new(),
                    line,
                    function_name: fn_name.clone(),
                    description: format!(
                        "Function `{fn_name}` performs a swap or liquidity operation but \
                         takes no minimum-output/slippage limit parameter. Without one, the \
                         call executes at whatever price the pool has when it lands, making \
                         it vulnerable to sandwiching."
                    ),
                    rule_url: Some(
                        "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#swap-without-slippage-limit-medium"
                            .to_string(),
                    ),
                    suggestion: Some(format!(
                        "Add a `min_out` (or `min_amount_out`/`slippage_bps`) parameter to \
                         `{fn_name}` and enforce it before transferring tokens out."
                    )),
                });
                continue;
            }

            let mut scan = LimitUsageScan {
                limit_params: &limit_params,
                used: false,
            };
            scan.visit_block(&method.block);
            if !scan.used {
                out.push(Finding {
                    check_name: SLIPPAGE_CHECK_NAME.to_string(),
                    severity: Severity::Medium,
                    file_path: String::new(),
                    line,
                    function_name: fn_name.clone(),
                    description: format!(
                        "Function `{fn_name}` accepts a slippage limit parameter but never \
                         compares or forwards it, so the limit is not enforced."
                    ),
                    rule_url: Some(
                        "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#swap-without-slippage-limit-medium"
                            .to_string(),
                    ),
                    suggestion: Some(format!(
                        "Compare the limit parameter against the computed output in `{fn_name}` \
                         (e.g. `assert!(amount_out >= min_out)`) or forward it to the underlying \
                         swap call."
                    )),
                });
            }
        }
        out
    }
}

fn is_swap_like_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    if lower.starts_with("get_") || lower.starts_with("preview_") || lower.starts_with("quote") {
        return false;
    }
    lower.starts_with("swap")
        || lower.starts_with("exchange")
        || lower == "add_liquidity"
        || lower == "remove_liquidity"
        || lower == "withdraw_liquidity"
}

fn is_limit_like_param(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.starts_with("min_")
        || lower.ends_with("_min")
        || lower == "max_in"
        || lower.contains("limit")
        || lower.contains("slippage")
}

struct LimitUsageScan<'a> {
    limit_params: &'a [String],
    used: bool,
}

impl<'ast> Visit<'ast> for LimitUsageScan<'_> {
    fn visit_expr_binary(&mut self, i: &'ast ExprBinary) {
        if !self.used && is_comparison_op(&i.op) {
            let idents = collect_idents(&i.left);
            let mut right = collect_idents(&i.right);
            let mut all = idents;
            all.append(&mut right);
            if all.iter().any(|id| self.limit_params.contains(id)) {
                self.used = true;
                return;
            }
        }
        visit::visit_expr_binary(self, i);
    }

    fn visit_expr_method_call(&mut self, i: &'ast syn::ExprMethodCall) {
        if !self.used {
            let method = i.method.to_string();
            if matches!(method.as_str(), "lt" | "le" | "gt" | "ge" | "eq" | "ne") {
                let mut all = collect_idents(&i.receiver);
                for arg in &i.args {
                    all.extend(collect_idents(arg));
                }
                if all.iter().any(|id| self.limit_params.contains(id)) {
                    self.used = true;
                    return;
                }
            }
        }
        visit::visit_expr_method_call(self, i);
    }

    fn visit_expr_call(&mut self, i: &'ast syn::ExprCall) {
        if !self.used {
            for arg in &i.args {
                let idents = collect_idents(arg);
                if idents.iter().any(|id| self.limit_params.contains(id)) {
                    self.used = true;
                    return;
                }
            }
        }
        visit::visit_expr_call(self, i);
    }

    fn visit_macro(&mut self, i: &'ast syn::Macro) {
        if !self.used {
            let name = i
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default();
            if matches!(name.as_str(), "assert" | "require" | "panic") {
                if let Some(expr) = first_macro_arg(&i.tokens) {
                    let idents = collect_idents(&expr);
                    if idents.iter().any(|id| self.limit_params.contains(id)) {
                        self.used = true;
                        return;
                    }
                }
            }
        }
        visit::visit_macro(self, i);
    }
}

fn is_comparison_op(op: &BinOp) -> bool {
    matches!(
        op,
        BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_) | BinOp::Eq(_) | BinOp::Ne(_)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_check(src: &str) -> Vec<Finding> {
        let file = syn::parse_file(src).expect("parse");
        SwapWithoutSlippageLimitCheck.run(&file, src)
    }

    #[test]
    fn reports_missing_limit() {
        let src = r#"
            #[contractimpl]
            impl Pool {
                pub fn swap(env: Env, user: Address, amount_in: i128) -> i128 {
                    amount_in
                }
            }
        "#;
        let findings = run_check(src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].check_name, SLIPPAGE_CHECK_NAME);
    }

    #[test]
    fn reports_unused_limit() {
        let src = r#"
            #[contractimpl]
            impl Pool {
                pub fn swap(env: Env, user: Address, amount_in: i128, min_out: i128) -> i128 {
                    amount_in
                }
            }
        "#;
        let findings = run_check(src);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn accepts_compared_limit() {
        let src = r#"
            #[contractimpl]
            impl Pool {
                pub fn swap(env: Env, user: Address, amount_in: i128, min_out: i128) -> i128 {
                    let out = amount_in;
                    assert!(out >= min_out);
                    out
                }
            }
        "#;
        assert!(run_check(src).is_empty());
    }

    #[test]
    fn accepts_forwarded_limit() {
        let src = r#"
            #[contractimpl]
            impl Pool {
                pub fn swap(env: Env, user: Address, amount_in: i128, min_out: i128) -> i128 {
                    router.swap(amount_in, min_out)
                }
            }
        "#;
        assert!(run_check(src).is_empty());
    }

    #[test]
    fn ignores_quotes_and_getters() {
        let src = r#"
            #[contractimpl]
            impl Pool {
                pub fn get_swap_quote(env: Env, amount_in: i128) -> i128 { amount_in }
                pub fn preview_swap(env: Env, amount_in: i128) -> i128 { amount_in }
            }
        "#;
        assert!(run_check(src).is_empty());
    }
}
