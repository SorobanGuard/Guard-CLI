//! Token transfer functions that do not guard against `from == to`.
//!
//! Fee-on-transfer and rebasing token designs can be exploited when a transfer sender and
//! recipient are the same address. This heuristic flags `#[contractimpl]` methods whose
//! name contains "transfer" and whose body lacks an explicit sender-recipient comparison.
//!
//! Also flags `#[contractimpl]` methods that pay tokens out of the contract address to an
//! address parameter without recording any state change, so the payout can be repeated.
//!
//! Also flags deposit functions that transfer tokens into the contract and credit the
//! requested `amount` parameter instead of the amount actually received.

use crate::util::contractimpl_functions_excluding_test;
use crate::{Check, Finding, Severity};
use proc_macro2::TokenTree;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Expr, ExprBinary, File};

const CHECK_NAME: &str = "self-transfer";
const PAYOUT_CHECK_NAME: &str = "payout-without-state-update";
const DEPOSIT_CREDIT_CHECK_NAME: &str = "deposit-credits-requested-amount";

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

/// A `#[contractimpl]` method that transfers tokens *from* the contract address to an
/// address parameter and performs no storage write in the same function. Such a payout can
/// be repeated until the contract is drained.
pub struct PayoutWithoutStateUpdateCheck;

impl Check for PayoutWithoutStateUpdateCheck {
    fn name(&self) -> &str {
        PAYOUT_CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let fn_name = method.sig.ident.to_string();
            let mut scan = PayoutScan::default();
            scan.visit_block(&method.block);
            if !scan.pays_out_from_contract || scan.has_storage_write {
                continue;
            }
            if scan.has_admin_gate || scan.has_pay_in_or_burn {
                continue;
            }
            if scan.calls_same_file_writer(&fn_name, file) {
                continue;
            }
            let line = method.sig.fn_token.span().start().line;
            out.push(Finding {
                check_name: PAYOUT_CHECK_NAME.to_string(),
                severity: Severity::High,
                file_path: String::new(),
                line,
                function_name: fn_name.clone(),
                description: format!(
                    "Method `{fn_name}` transfers tokens out of the contract address but \
                     records no state change, so the payout can be repeated until the \
                     contract is drained."
                ),
                rule_url: Some(
                    "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#payout-without-state-update-high"
                        .to_string(),
                ),
                suggestion: Some(format!(
                    "Record the payout in storage inside `{fn_name}` (e.g. set a claimed \
                     flag or decrement a balance) before or after transferring."
                )),
            });
        }
        out
    }
}

/// A `#[contractimpl]` method that transfers tokens *into* the contract address and then
/// credits a storage value derived from the requested `amount` parameter, without measuring
/// the contract's token balance before and after the transfer. Fee-on-transfer tokens can
/// deliver less than requested, leaving the contract owing more than it holds.
pub struct DepositCreditsRequestedAmountCheck;

impl Check for DepositCreditsRequestedAmountCheck {
    fn name(&self) -> &str {
        DEPOSIT_CREDIT_CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let fn_name = method.sig.ident.to_string();
            let mut scan = DepositScan::default();
            scan.visit_block(&method.block);
            if !scan.transfers_into_contract || !scan.credits_amount_param {
                continue;
            }
            if scan.reads_contract_balance_before_and_after {
                continue;
            }
            if scan.token_is_constant {
                continue;
            }
            let severity = if scan.token_from_storage {
                Severity::Low
            } else {
                Severity::Medium
            };
            let line = method.sig.fn_token.span().start().line;
            out.push(Finding {
                check_name: DEPOSIT_CREDIT_CHECK_NAME.to_string(),
                severity,
                file_path: String::new(),
                line,
                function_name: fn_name.clone(),
                description: format!(
                    "Method `{fn_name}` transfers tokens into the contract and credits the \
                     requested `amount` parameter instead of the amount actually received. \
                     A fee-on-transfer token can deliver less than requested, leaving the \
                     contract owing more than it holds."
                ),
                rule_url: Some(
                    "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#deposit-credits-requested-amount-medium"
                        .to_string(),
                ),
                suggestion: Some(format!(
                    "Measure the contract's token balance before and after the transfer in \
                     `{fn_name}` and credit the difference instead of `amount`."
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

/// Scans a deposit function body for the `deposit-credits-requested-amount` heuristic.
#[derive(Default)]
struct DepositScan {
    transfers_into_contract: bool,
    credits_amount_param: bool,
    reads_contract_balance_before_and_after: bool,
    token_from_storage: bool,
    token_is_constant: bool,
    balance_reads: usize,
    saw_transfer: bool,
    balance_reads_before_transfer: usize,
    balance_reads_after_transfer: usize,
}

impl<'ast> Visit<'ast> for DepositScan {
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        if method == "transfer" || method == "transfer_from" {
            let args: Vec<&Expr> = node.args.iter().collect();
            let into_contract = args.iter().any(|a| expr_mentions_current_contract(a));
            if into_contract {
                self.transfers_into_contract = true;
                self.saw_transfer = true;
                if expr_is_storage_read(&node.receiver) {
                    self.token_from_storage = true;
                }
                if expr_is_constant(&node.receiver) {
                    self.token_is_constant = true;
                }
            }
        }
        if method == "balance" {
            let mentions_contract = node
                .args
                .iter()
                .any(|a| expr_mentions_current_contract(a));
            if mentions_contract {
                self.balance_reads += 1;
                if self.saw_transfer {
                    self.balance_reads_after_transfer += 1;
                } else {
                    self.balance_reads_before_transfer += 1;
                }
            }
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        if expr_is_storage_write(&node.left) && expr_mentions_amount(&node.right) {
            self.credits_amount_param = true;
        }
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(node.op, BinOp::AddAssign) {
            if expr_is_storage_write(&node.left) && expr_mentions_amount(&node.right) {
                self.credits_amount_param = true;
            }
        }
        visit::visit_expr_binary(self, node);
    }
}

impl DepositScan {
    fn finish(&mut self) {
        self.reads_contract_balance_before_and_after =
            self.balance_reads_before_transfer > 0 && self.balance_reads_after_transfer > 0;
    }
}

fn expr_mentions_current_contract(expr: &Expr) -> bool {
    let mut found = false;
    let mut stack: Vec<&Expr> = vec![expr];
    while let Some(e) = stack.pop() {
        match e {
            Expr::MethodCall(m) => {
                if m.method == "current_contract_address" {
                    found = true;
                }
                stack.push(&m.receiver);
                for a in &m.args {
                    stack.push(a);
                }
            }
            Expr::Call(c) => {
                for a in &c.args {
                    stack.push(a);
                }
                stack.push(&c.func);
            }
            Expr::Paren(p) => stack.push(&p.expr),
            Expr::Reference(r) => stack.push(&r.expr),
            Expr::Unary(u) => stack.push(&u.expr),
            Expr::Field(f) => stack.push(&f.base),
            _ => {}
        }
    }
    found
}

fn expr_mentions_amount(expr: &Expr) -> bool {
    let mut found = false;
    let mut stack: Vec<&Expr> = vec![expr];
    while let Some(e) = stack.pop() {
        match e {
            Expr::Path(p) => {
                if let Some(ident) = p.path.get_ident() {
                    if ident == "amount" {
                        found = true;
                    }
                }
            }
            Expr::MethodCall(m) => {
                stack.push(&m.receiver);
                for a in &m.args {
                    stack.push(a);
                }
            }
            Expr::Call(c) => {
                for a in &c.args {
                    stack.push(a);
                }
                stack.push(&c.func);
            }
            Expr::Binary(b) => {
                stack.push(&b.left);
                stack.push(&b.right);
            }
            Expr::Paren(p) => stack.push(&p.expr),
            Expr::Reference(r) => stack.push(&r.expr),
            Expr::Unary(u) => stack.push(&u.expr),
            Expr::Field(f) => stack.push(&f.base),
            _ => {}
        }
    }
    found
}

fn expr_is_storage_read(expr: &Expr) -> bool {
    let mut found = false;
    let mut stack: Vec<&Expr> = vec![expr];
    while let Some(e) = stack.pop() {
        match e {
            Expr::MethodCall(m) => {
                let name = m.method.to_string();
                if name == "get" || name == "has" {
                    found = true;
                }
                stack.push(&m.receiver);
                for a in &m.args {
                    stack.push(a);
                }
            }
            Expr::Call(c) => {
                for a in &c.args {
                    stack.push(a);
                }
                stack.push(&c.func);
            }
            Expr::Paren(p) => stack.push(&p.expr),
            Expr::Reference(r) => stack.push(&r.expr),
            Expr::Field(f) => stack.push(&f.base),
            _ => {}
        }
    }
    found
}

fn expr_is_storage_write(expr: &Expr) -> bool {
    let mut found = false;
    let mut stack: Vec<&Expr> = vec![expr];
    while let Some(e) = stack.pop() {
        match e {
            Expr::MethodCall(m) => {
                let name = m.method.to_string();
                if name == "set" || name == "update" || name == "extend_ttl" {
                    found = true;
                }
                stack.push(&m.receiver);
                for a in &m.args {
                    stack.push(a);
                }
            }
            Expr::Call(c) => {
                for a in &c.args {
                    stack.push(a);
                }
                stack.push(&c.func);
            }
            Expr::Paren(p) => stack.push(&p.expr),
            Expr::Reference(r) => stack.push(&r.expr),
            Expr::Field(f) => stack.push(&f.base),
            _ => {}
        }
    }
    found
}

fn expr_is_constant(expr: &Expr) -> bool {
    let mut found = false;
    let mut stack: Vec<&Expr> = vec![expr];
    while let Some(e) = stack.pop() {
        match e {
            Expr::Path(p) => {
                if let Some(ident) = p.path.get_ident() {
                    let name = ident.to_string();
                    if name.chars().all(|c| c.is_uppercase() || c == '_' || c.is_ascii_digit()) {
                        found = true;
                    }
                }
            }
            Expr::MethodCall(m) => {
                stack.push(&m.receiver);
                for a in &m.args {
                    stack.push(a);
                }
            }
            Expr::Call(c) => {
                for a in &c.args {
                    stack.push(a);
                }
                stack.push(&c.func);
            }
            Expr::Paren(p) => stack.push(&p.expr),
            Expr::Reference(r) => stack.push(&r.expr),
            Expr::Field(f) => stack.push(&f.base),
            _ => {}
        }
    }
    found
}

#[cfg(test)]
mod deposit_credits_requested_amount_tests {
    use super::*;
    use syn::parse_file;

    fn run_check(src: &str) -> Vec<Finding> {
        let file = parse_file(src).expect("parse");
        DepositCreditsRequestedAmountCheck.run(&file, src)
    }

    #[test]
    fn naive_deposit_is_flagged() {
        let src = r#"
            #[contractimpl]
            impl Vault {
                pub fn deposit(env: Env, user: Address, token: Address, amount: i128) {
                    token.transfer(&user, &env.current_contract_address(), &amount);
                    env.storage().persistent().set(&DataKey::Balance(user), &amount);
                }
            }
        "#;
        let findings = run_check(src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn before_after_balance_difference_is_not_flagged() {
        let src = r#"
            #[contractimpl]
            impl Vault {
                pub fn deposit(env: Env, user: Address, token: Address, amount: i128) {
                    let before = token.balance(&env.current_contract_address());
                    token.transfer(&user, &env.current_contract_address(), &amount);
                    let after = token.balance(&env.current_contract_address());
                    let received = after - before;
                    env.storage().persistent().set(&DataKey::Balance(user), &received);
                }
            }
        "#;
        assert!(run_check(src).is_empty());
    }

    #[test]
    fn stored_token_is_low_severity() {
        let src = r#"
            #[contractimpl]
            impl Vault {
                pub fn deposit(env: Env, user: Address, amount: i128) {
                    let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
                    token.transfer(&user, &env.current_contract_address(), &amount);
                    env.storage().persistent().set(&DataKey::Balance(user), &amount);
                }
            }
        "#;
        let findings = run_check(src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Low);
    }

    #[test]
    fn constant_token_is_not_flagged() {
        let src = r#"
            #[contractimpl]
            impl Vault {
                pub fn deposit(env: Env, user: Address, amount: i128) {
                    TOKEN.transfer(&user, &env.current_contract_address(), &amount);
                    env.storage().persistent().set(&DataKey::Balance(user), &amount);
                }
            }
        "#;
        assert!(run_check(src).is_empty());
    }
}
