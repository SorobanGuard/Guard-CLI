//! Share price manipulation check.
//!
//! Detects ERC-4626-style vault share minting that divides by total supply /
//! total assets without a first-depositor guard. When total supply is zero the
//! formula degenerates, and an attacker who deposits a tiny amount and then
//! donates tokens directly to the contract can round later depositors' shares
//! down to zero.

use crate::division;
use crate::unchecked_divisor;
use crate::Check;
use crate::CheckContext;
use crate::Finding;
use crate::Severity;
use std::collections::HashSet;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::BinOp;
use syn::Block;
use syn::Expr;
use syn::ExprBinary;
use syn::ExprCall;
use syn::ExprIf;
use syn::ExprMethodCall;
use syn::ExprPath;
use syn::FnArg;
use syn::ImplItem;
use syn::ItemImpl;
use syn::Pat;
use syn::Stmt;
use syn::Type;

/// Check name used in findings and configuration.
pub const CHECK_NAME: &str = "share-price-manipulation";

/// Rule URL for the documentation section.
pub const RULE_URL: &str = "docs/checks.md#share-price-manipulation-medium";

/// Storage key name fragments that indicate share/supply accounting.
const SHARE_KEY_FRAGMENTS: &[&str] = &["shares", "supply", "total"];

/// Identifiers that indicate a minimum-liquidity / dead-shares guard.
const MIN_LIQUIDITY_IDENTIFIERS: &[&str] = &[
    "MIN_LIQUIDITY",
    "DEAD_SHARES",
    "MINIMUM_LIQUIDITY",
    "MIN_SHARES",
    "LOCKED_SHARES",
    "VIRTUAL_SHARES",
    "VIRTUAL_ASSETS",
];

/// The share-price-manipulation check.
pub struct SharePriceManipulation;

impl Check for SharePriceManipulation {
    fn name(&self) -> &'static str {
        CHECK_NAME
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn check(&self, ctx: &CheckContext) -> Vec<Finding> {
        let mut findings = Vec::new();

        for item in &ctx.file.items {
            if let syn::Item::Impl(item_impl) = item {
                if !is_contract_impl(item_impl) {
                    continue;
                }
                check_contract_impl(item_impl, &mut findings);
            }
        }

        findings
    }
}

/// Returns true if the impl block is annotated with `#[contractimpl]`.
fn is_contract_impl(item_impl: &ItemImpl) -> bool {
    item_impl.attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .map(|seg| seg.ident == "contractimpl")
            .unwrap_or(false)
    })
}

/// Inspects every method in a `#[contractimpl]` block.
fn check_contract_impl(item_impl: &ItemImpl, findings: &mut Vec<Finding>) {
    for item in &item_impl.items {
        if let ImplItem::Fn(method) = item {
            check_method(&method.sig.ident.to_string(), &method.block, findings);
        }
    }
}

/// Checks a single contract method for the vulnerable pattern.
fn check_method(name: &str, block: &Block, findings: &mut Vec<Finding>) {
    // (a) Does the function write a shares/supply/total storage key?
    if !writes_share_key(block) {
        return;
    }

    // (c) Does the function have a zero-divisor guard or minimum-liquidity guard?
    if has_zero_guard(block) || has_min_liquidity_guard(block) {
        return;
    }

    // (b) Find a multiplication-then-division expression whose divisor is
    // derived from a storage read or a token `balance()` call.
    let storage_bindings = collect_storage_bindings(block);
    let balance_bindings = collect_balance_bindings(block);

    let mut visitor = MulDivVisitor {
        storage_bindings: &storage_bindings,
        balance_bindings: &balance_bindings,
        found: false,
    };
    visitor.visit_block(block);

    if visitor.found {
        findings.push(Finding {
            check_name: CHECK_NAME.to_string(),
            severity: Severity::Medium,
            confidence: crate::Confidence::Low,
            message: format!(
                "Function `{name}` mints shares by dividing by total supply/assets without a \
                 first-depositor guard; an attacker can manipulate the share price by donating \
                 tokens directly to the contract."
            ),
            suggestion: Some(
                "Mint a permanent minimum amount of shares on first deposit, use virtual \
                 offsets, and round in the pool's favour."
                    .to_string(),
            ),
            rule_url: Some(RULE_URL.to_string()),
            ..Default::default()
        });
    }
}

/// Returns true if the block writes a storage key whose name contains
/// `shares`, `supply`, or `total`.
fn writes_share_key(block: &Block) -> bool {
    let mut visitor = ShareKeyWriteVisitor { found: false };
    visitor.visit_block(block);
    visitor.found
}

struct ShareKeyWriteVisitor {
    found: bool,
}

impl<'ast> Visit<'ast> for ShareKeyWriteVisitor {
    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        if self.found {
            return;
        }
        let method = call.method.to_string();
        if method == "set" || method == "put" || method == "update" {
            if let Some(first) = call.args.first() {
                if expr_mentions_share_key(first) {
                    self.found = true;
                }
            }
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}

/// Returns true if the expression references an identifier or string literal
/// containing a share/supply/total fragment.
fn expr_mentions_share_key(expr: &Expr) -> bool {
    let mut visitor = ShareKeyMentionVisitor { found: false };
    visitor.visit_expr(expr);
    visitor.found
}

struct ShareKeyMentionVisitor {
    found: bool,
}

impl<'ast> Visit<'ast> for ShareKeyMentionVisitor {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        if self.found {
            return;
        }
        let lower = ident.to_string().to_lowercase();
        if SHARE_KEY_FRAGMENTS.iter().any(|frag| lower.contains(frag)) {
            self.found = true;
        }
    }

    fn visit_lit_str(&mut self, lit: &'ast syn::LitStr) {
        if self.found {
            return;
        }
        let lower = lit.value().to_lowercase();
        if SHARE_KEY_FRAGMENTS.iter().any(|frag| lower.contains(frag)) {
            self.found = true;
        }
    }
}

/// Returns true if the block contains an `if b == 0` or `b != 0` guard.
fn has_zero_guard(block: &Block) -> bool {
    let mut visitor = ZeroGuardVisitor { found: false };
    visitor.visit_block(block);
    visitor.found
}

struct ZeroGuardVisitor {
    found: bool,
}

impl<'ast> Visit<'ast> for ZeroGuardVisitor {
    fn visit_expr_if(&mut self, expr_if: &'ast ExprIf) {
        if self.found {
            return;
        }
        if is_zero_comparison(&expr_if.cond) {
            self.found = true;
        }
        syn::visit::visit_expr_if(self, expr_if);
    }
}

/// Returns true if the expression is a comparison against zero (`== 0` or `!= 0`).
fn is_zero_comparison(expr: &Expr) -> bool {
    if let Expr::Binary(ExprBinary { op, left, right, .. }) = expr {
        let is_eq = matches!(op, BinOp::Eq(_) | BinOp::Ne(_));
        if is_eq && (is_zero_literal(left) || is_zero_literal(right)) {
            return true;
        }
    }
    false
}

/// Returns true if the expression is the integer literal `0`.
fn is_zero_literal(expr: &Expr) -> bool {
    if let Expr::Lit(lit) = expr {
        if let syn::Lit::Int(int) = &lit.lit {
            return int.base10_digits() == "0";
        }
    }
    false
}

/// Returns true if the block references a minimum-liquidity / dead-shares
/// identifier or a small literal minimum share constant.
fn has_min_liquidity_guard(block: &Block) -> bool {
    let mut visitor = MinLiquidityVisitor { found: false };
    visitor.visit_block(block);
    visitor.found
}

struct MinLiquidityVisitor {
    found: bool,
}

impl<'ast> Visit<'ast> for MinLiquidityVisitor {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        if self.found {
            return;
        }
        let name = ident.to_string();
        if MIN_LIQUIDITY_IDENTIFIERS.iter().any(|id| name == *id) {
            self.found = true;
        }
    }
}

/// Collects local bindings derived from a storage `.get(...)` read.
fn collect_storage_bindings(block: &Block) -> HashSet<String> {
    let mut bindings = HashSet::new();
    for stmt in &block.stmts {
        if let Stmt::Local(local) = stmt {
            if let Some(init) = &local.init {
                if expr_is_storage_read(&init.expr) {
                    if let Pat::Ident(pat_ident) = &local.pat {
                        bindings.insert(pat_ident.ident.to_string());
                    }
                }
            }
        }
    }
    bindings
}

/// Returns true if the expression is a storage `.get(...)` read.
fn expr_is_storage_read(expr: &Expr) -> bool {
    if let Expr::MethodCall(call) = expr {
        if call.method == "get" {
            return true;
        }
    }
    false
}

/// Collects local bindings derived from a token `balance()` call.
fn collect_balance_bindings(block: &Block) -> HashSet<String> {
    let mut bindings = HashSet::new();
    for stmt in &block.stmts {
        if let Stmt::Local(local) = stmt {
            if let Some(init) = &local.init {
                if expr_is_balance_call(&init.expr) {
                    if let Pat::Ident(pat_ident) = &local.pat {
                        bindings.insert(pat_ident.ident.to_string());
                    }
                }
            }
        }
    }
    bindings
}

/// Returns true if the expression is a `balance()` call.
fn expr_is_balance_call(expr: &Expr) -> bool {
    if let Expr::MethodCall(call) = expr {
        if call.method == "balance" {
            return true;
        }
    }
    false
}

/// Visitor that looks for `x * a / b` where `b` is a storage/balance binding.
struct MulDivVisitor<'a> {
    storage_bindings: &'a HashSet<String>,
    balance_bindings: &'a HashSet<String>,
    found: bool,
}

impl<'a, 'ast> Visit<'ast> for MulDivVisitor<'a> {
    fn visit_expr_binary(&mut self, expr: &'ast ExprBinary) {
        if self.found {
            return;
        }
        if matches!(expr.op, BinOp::Div(_)) {
            // Check if the left side is a multiplication and the divisor is a
            // storage/balance binding.
            if let Expr::Binary(left_bin) = &*expr.left {
                if matches!(left_bin.op, BinOp::Mul(_)) {
                    if self.is_guarded_divisor(&expr.right) {
                        self.found = true;
                    }
                }
            }
        }
        syn::visit::visit_expr_binary(self, expr);
    }
}

impl<'a> MulDivVisitor<'a> {
    /// Returns true if the divisor expression is a local binding derived from
    /// a storage read or token `balance()` call.
    fn is_guarded_divisor(&self, expr: &Expr) -> bool {
        if let Expr::Path(ExprPath { path, .. }) = expr {
            if let Some(ident) = path.get_ident() {
                let name = ident.to_string();
                return self.storage_bindings.contains(&name)
                    || self.balance_bindings.contains(&name);
            }
        }
        false
    }
}

/// Helper to check whether a function argument is a `&Env` or `Env`.
#[allow(dead_code)]
fn is_env_arg(arg: &FnArg) -> bool {
    if let FnArg::Typed(pat_type) = arg {
        if let Type::Path(type_path) = &*pat_type.ty {
            if let Some(seg) = type_path.path.segments.last() {
                return seg.ident == "Env";
            }
        }
    }
    false
}

/// Helper to check whether an expression is a call to a function.
#[allow(dead_code)]
fn is_call(expr: &Expr) -> bool {
    matches!(expr, Expr::Call(ExprCall { .. }))
}

/// Re-exported helpers from sibling modules for reuse.
#[allow(dead_code)]
fn _reuse_helpers() {
    let _ = division::CHECK_NAME;
    let _ = unchecked_divisor::CHECK_NAME;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CheckContext;
    use syn::parse_file;

    fn run_check(source: &str) -> Vec<Finding> {
        let file = parse_file(source).expect("valid Rust source");
        let ctx = CheckContext {
            file,
            ..Default::default()
        };
        SharePriceManipulation.check(&ctx)
    }

    #[test]
    fn detects_vulnerable_share_minting() {
        let source = r#"
            #[contractimpl]
            impl Vault {
                pub fn deposit(env: Env, amount: i128) -> i128 {
                    let total_shares: i128 = env.storage().instance().get(&DataKey::TotalShares).unwrap_or(0);
                    let total_assets: i128 = env.storage().instance().get(&DataKey::TotalAssets).unwrap_or(0);
                    let shares = amount * total_shares / total_assets;
                    env.storage().instance().set(&DataKey::TotalShares, &(total_shares + shares));
                    shares
                }
            }
        "#;
        let findings = run_check(source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].check_name, CHECK_NAME);
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[0].confidence, crate::Confidence::Low);
        assert_eq!(findings[0].rule_url.as_deref(), Some(RULE_URL));
    }

    #[test]
    fn detects_balance_based_divisor() {
        let source = r#"
            #[contractimpl]
            impl Vault {
                pub fn deposit(env: Env, amount: i128) -> i128 {
                    let total_assets = token::Client::new(&env, &asset).balance(&env.current_contract_address());
                    let total_shares: i128 = env.storage().instance().get(&DataKey::TotalShares).unwrap_or(0);
                    let shares = amount * total_shares / total_assets;
                    env.storage().instance().set(&DataKey::TotalShares, &(total_shares + shares));
                    shares
                }
            }
        "#;
        let findings = run_check(source);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn ignores_zero_guarded_function() {
        let source = r#"
            #[contractimpl]
            impl Vault {
                pub fn deposit(env: Env, amount: i128) -> i128 {
                    let total_shares: i128 = env.storage().instance().get(&DataKey::TotalShares).unwrap_or(0);
                    let total_assets: i128 = env.storage().instance().get(&DataKey::TotalAssets).unwrap_or(0);
                    let shares = if total_assets == 0 {
                        amount
                    } else {
                        amount * total_shares / total_assets
                    };
                    env.storage().instance().set(&DataKey::TotalShares, &(total_shares + shares));
                    shares
                }
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_min_liquidity_guarded_function() {
        let source = r#"
            #[contractimpl]
            impl Vault {
                pub fn deposit(env: Env, amount: i128) -> i128 {
                    let total_shares: i128 = env.storage().instance().get(&DataKey::TotalShares).unwrap_or(0);
                    let total_assets: i128 = env.storage().instance().get(&DataKey::TotalAssets).unwrap_or(0);
                    let shares = amount * total_shares / total_assets;
                    let locked = MIN_LIQUIDITY;
                    env.storage().instance().set(&DataKey::TotalShares, &(total_shares + shares + locked));
                    shares
                }
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_non_vault_function() {
        let source = r#"
            #[contractimpl]
            impl Vault {
                pub fn swap(env: Env, amount: i128) -> i128 {
                    let reserve: i128 = env.storage().instance().get(&DataKey::Reserve).unwrap_or(0);
                    let out = amount * reserve / 1000;
                    env.storage().instance().set(&DataKey::Reserve, &(reserve + out));
                    out
                }
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_function_without_share_key_write() {
        let source = r#"
            #[contractimpl]
            impl Vault {
                pub fn quote(env: Env, amount: i128) -> i128 {
                    let total_shares: i128 = env.storage().instance().get(&DataKey::TotalShares).unwrap_or(0);
                    let total_assets: i128 = env.storage().instance().get(&DataKey::TotalAssets).unwrap_or(0);
                    amount * total_shares / total_assets
                }
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_non_contract_impl() {
        let source = r#"
            impl Vault {
                pub fn deposit(env: Env, amount: i128) -> i128 {
                    let total_shares: i128 = env.storage().instance().get(&DataKey::TotalShares).unwrap_or(0);
                    let total_assets: i128 = env.storage().instance().get(&DataKey::TotalAssets).unwrap_or(0);
                    let shares = amount * total_shares / total_assets;
                    env.storage().instance().set(&DataKey::TotalShares, &(total_shares + shares));
                    shares
                }
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty());
    }
}