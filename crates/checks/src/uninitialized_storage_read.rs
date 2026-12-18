//! Detects reads from persistent/instance storage where the return value is
//! recovered without a prior `has()` guard.
//!
//! Reading uninitialized storage in Soroban returns `None`. The severity of the
//! finding depends on the failure mode:
//!
//! * Trapping recovery (`.unwrap()` / `.expect(…)`) aborts the invocation and
//!   leaves state untouched — fail-safe, so it is reported as `Low` and merged
//!   into the guidance already given by `panic-in-contract`.
//! * Silent recovery (`.unwrap_or(0)`, `.unwrap_or_default()`,
//!   `.unwrap_or_else(…)`) proceeds with a made-up value. When that value feeds
//!   arithmetic, an auth check or a token transfer it is reported as `High`.

use crate::util::{contractimpl_functions_excluding_test, receiver_chain_contains_storage};
use crate::{Check, Finding, Severity};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, ExprMethodCall, File};

const CHECK_NAME: &str = "uninitialized-storage-read";

pub struct UninitializedStorageReadCheck;

impl Check for UninitializedStorageReadCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let fn_name = method.sig.ident.to_string();
            let mut v = StorageReadVisitor {
                fn_name,
                block: &method.block,
                out: &mut out,
            };
            v.visit_block(&method.block);
        }
        out
    }
}

/// Returns true when `expr` is a `.has(&key)` call on a storage receiver chain.
fn is_storage_has(expr: &Expr) -> bool {
    match expr {
        Expr::MethodCall(m) => m.method == "has" && receiver_chain_contains_storage(&m.receiver),
        _ => false,
    }
}

/// Returns `true` when the block contains a `.has(&key)` call on a storage
/// receiver where the key argument token-text matches `read_key_text` AND
/// the `.has()` call appears **before** the line of the unsafe read
/// (`read_line`).
fn block_has_storage_has_guard(block: &syn::Block, read_key_text: &str, read_line: usize) -> bool {
    let mut v = StorageHasGuardVisitor {
        read_key_text,
        read_line,
        found: false,
    };
    v.visit_block(block);
    v.found
}

struct StorageHasGuardVisitor<'a> {
    read_key_text: &'a str,
    read_line: usize,
    found: bool,
}

impl<'ast> Visit<'ast> for StorageHasGuardVisitor<'ast> {
    fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
        if self.found {
            return;
        }
        if i.method == "has" && receiver_chain_contains_storage(&i.receiver) {
            // The .has() call must appear before the unwrap site.
            let has_line = i.method.span().start().line;
            if has_line < self.read_line {
                // And the key argument must match the read key.
                if let Some(arg) = i.args.first() {
                    use quote::ToTokens;
                    let arg_text = arg.to_token_stream().to_string();
                    // Compare stripping whitespace for robustness (&KEY vs & KEY).
                    if arg_text.replace(' ', "") == self.read_key_text.replace(' ', "") {
                        self.found = true;
                        return;
                    }
                }
            }
        }
        visit::visit_expr_method_call(self, i);
    }
}

/// Returns true when the receiver chain contains `.storage()` followed by a
/// `.get(…)` call — i.e. this is a raw storage read that returns `Option<T>`.
/// Also returns the first argument (the key) as a token string when found.
fn is_storage_get(expr: &Expr) -> Option<String> {
    match expr {
        Expr::MethodCall(m) => {
            if (m.method == "get" || m.method == "get_unchecked")
                && receiver_chain_contains_storage(&m.receiver)
            {
                use quote::ToTokens;
                let key_text = m
                    .args
                    .first()
                    .map(|a| a.to_token_stream().to_string())
                    .unwrap_or_default();
                return Some(key_text);
            }
            is_storage_get(&m.receiver)
        }
        _ => None,
    }
}

/// Returns the argument expression passed to a `.has(…)` call, if any.
fn has_key_arg(expr: &Expr) -> Option<&Expr> {
    match expr {
        Expr::MethodCall(m) if m.method == "has" => m.args.first(),
        _ => None,
    }
}

/// Returns the argument expression passed to a `.get(…)`/`.get_unchecked(…)`
/// call, if any.
fn get_key_arg(expr: &Expr) -> Option<&Expr> {
    match expr {
        Expr::MethodCall(m) if m.method == "get" || m.method == "get_unchecked" => m.args.first(),
        _ => None,
    }
}

/// Returns true when the two key expressions refer to the same storage key.
///
/// This is a conservative syntactic comparison: identical token streams (e.g.
/// the same `&K` constant or the same `&key` identifier) are treated as the
/// same key. Anything else is treated as a different key so that a guard on an
/// unrelated key does not suppress the finding.
fn same_key(a: &Expr, b: &Expr) -> bool {
    let a = quote::quote!(#a).to_string();
    let b = quote::quote!(#b).to_string();
    a == b
}

/// Returns true when `block` contains a `.has(&key)` guard that dominates the
/// flagged read of `key` — i.e. a guard in a divergent (early-return) branch
/// that gates the read, rather than any `.has()` call anywhere in the function.
fn block_has_gating_has_guard(block: &syn::Block, key: &Expr) -> bool {
    let mut v = GatingHasGuardVisitor { key, found: false };
    v.visit_block(block);
    v.found
}

struct GatingHasGuardVisitor<'a> {
    key: &'a Expr,
    found: bool,
}

impl<'ast> Visit<'ast> for GatingHasGuardVisitor<'_> {
    fn visit_expr_if(&mut self, i: &'ast syn::ExprIf) {
        // A guard gates the read when the `if` condition is a `.has(&key)`
        // check on the same key and the branch diverges (returns/panics),
        // so control only reaches the read when the key is present.
        if let Expr::MethodCall(m) = &*i.cond {
            if is_storage_has(&i.cond) {
                if let Some(arg) = has_key_arg(&i.cond) {
                    if same_key(arg, self.key) && block_diverges(&i.then_branch) {
                        self.found = true;
                        return;
                    }
                }
            }
            // Also handle the negated form `if !has(&key) { return …; }`.
            if m.method == "has" {
                if let Some(arg) = has_key_arg(&i.cond) {
                    if same_key(arg, self.key) && block_diverges(&i.then_branch) {
                        self.found = true;
                        return;
                    }
                }
            }
        }
        if let Expr::Unary(u) = &*i.cond {
            if matches!(u.op, syn::UnOp::Not(_)) && is_storage_has(&u.expr) {
                if let Some(arg) = has_key_arg(&u.expr) {
                    if same_key(arg, self.key) && block_diverges(&i.then_branch) {
                        self.found = true;
                        return;
                    }
                }
            }
        }
        visit::visit_expr_if(self, i);
    }
}

/// Returns true when `block` always diverges (returns, panics, etc.) so that
/// reaching the end of the `if` branch is impossible.
fn block_diverges(block: &syn::Block) -> bool {
    let mut v = DivergesVisitor { found: false };
    v.visit_block(block);
    v.found
}

#[derive(Default)]
struct DivergesVisitor {
    found: bool,
}

impl<'ast> Visit<'ast> for DivergesVisitor {
    fn visit_expr_return(&mut self, _i: &'ast syn::ExprReturn) {
        self.found = true;
    }

    fn visit_macro(&mut self, i: &'ast syn::Macro) {
        if i.path.is_ident("panic")
            || i.path.is_ident("unreachable")
            || i.path.is_ident("todo")
            || i.path.is_ident("unimplemented")
        {
            self.found = true;
        }
        visit::visit_macro(self, i);
    }
}

/// The recovery strategy applied to a storage `get()` result.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Recovery {
    /// `.unwrap()` / `.expect(…)` — traps and aborts the invocation.
    Trapping,
    /// `.unwrap_or(…)` / `.unwrap_or_default()` / `.unwrap_or_else(…)` — silently
    /// substitutes a default value.
    SilentDefault,
}

/// Returns the recovery strategy of a method call, if it is one.
fn recovery_of(method: &str) -> Option<Recovery> {
    match method {
        "unwrap" | "expect" => Some(Recovery::Trapping),
        "unwrap_or" | "unwrap_or_default" | "unwrap_or_else" => Some(Recovery::SilentDefault),
        _ => None,
    }
}

/// Returns true when the expression flows into arithmetic, an auth check or a
/// token transfer — i.e. a made-up default value would be security relevant.
fn flows_into_sensitive_sink(expr: &Expr) -> bool {
    let mut v = SensitiveSinkVisitor { found: false };
    v.visit_expr(expr);
    v.found
}

struct SensitiveSinkVisitor {
    found: bool,
}

impl<'ast> Visit<'ast> for SensitiveSinkVisitor {
    fn visit_expr_binary(&mut self, i: &'ast syn::ExprBinary) {
        use syn::BinOp::*;
        if matches!(
            i.op,
            Add(_) | Sub(_) | Mul(_) | Div(_) | Rem(_) | AddAssign(_) | SubAssign(_)
                | MulAssign(_) | DivAssign(_) | RemAssign(_)
        ) {
            self.found = true;
            return;
        }
        visit::visit_expr_binary(self, i);
    }

    fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
        let method = i.method.to_string();
        let lower = method.to_ascii_lowercase();
        if lower.contains("transfer")
            || lower.contains("mint")
            || lower.contains("burn")
            || lower.contains("require_auth")
            || lower.contains("auth")
        {
            self.found = true;
            return;
        }
        visit::visit_expr_method_call(self, i);
    }

    fn visit_expr_call(&mut self, i: &'ast syn::ExprCall) {
        if let Expr::Path(p) = &*i.func {
            if let Some(seg) = p.path.segments.last() {
                let name = seg.ident.to_string().to_ascii_lowercase();
                if name.contains("require_auth")
                    || name.contains("transfer")
                    || name.contains("mint")
                    || name.contains("burn")
                {
                    self.found = true;
                    return;
                }
            }
        }
        visit::visit_expr_call(self, i);
    }
}

struct StorageReadVisitor<'a> {
    fn_name: String,
    block: &'a syn::Block,
    out: &'a mut Vec<Finding>,
}

impl Visit<'_> for StorageReadVisitor<'_> {
    fn visit_expr_method_call(&mut self, i: &ExprMethodCall) {
        let method = i.method.to_string();
        // Flag `.unwrap()` / `.expect(…)` / `.unwrap_or*(…)` chained directly
        // onto a storage `.get(…)` call.
        if let Some(recovery) = recovery_of(&method) {
            if let Some(key_text) = is_storage_get(&i.receiver) {
                let read_line = i.span().start().line;
                if !block_has_storage_has_guard(self.block, &key_text, read_line) {
                    let (severity, description, anchor, suggestion) = match recovery {
                        Recovery::Trapping => (
                            Severity::Low,
                            format!(
                                "`{}` reads from storage with `.get()` and immediately calls `.{method}()`. \
                                 If the key has never been written the contract panics and the invocation \
                                 aborts with no state change — fail-safe, but see `panic-in-contract` for \
                                 the availability impact of reachable panics.",
                                self.fn_name,
                            ),
                            "uninitialized-storage-read-low",
                            "Guard with `env.storage().<tier>().has(&key)` before reading, or use \
                             `.unwrap_or_default()` / `.unwrap_or(fallback)` when a default is safe. \
                             Trapping panics are covered by `panic-in-contract`."
                                .to_string(),
                        ),
                        Recovery::SilentDefault => {
                            let sensitive = flows_into_sensitive_sink(&i.receiver);
                            let severity = if sensitive {
                                Severity::High
                            } else {
                                Severity::Medium
                            };
                            (
                                severity,
                                format!(
                                    "`{}` reads from storage with `.get()` and silently substitutes a \
                                     default via `.{method}()`. If the key has never been written the \
                                     contract proceeds with a made-up value{}.",
                                    self.fn_name,
                                    if sensitive {
                                        " that feeds arithmetic, auth or a token transfer"
                                    } else {
                                        ""
                                    },
                                ),
                                "uninitialized-storage-read-high",
                                "Guard with `env.storage().<tier>().has(&key)` before reading, or \
                                 ensure the key is always initialized (e.g. in the constructor)."
                                    .to_string(),
                            )
                        }
                    };
                    self.out.push(Finding {
                        check_name: CHECK_NAME.to_string(),
                        severity,
                        file_path: String::new(),
                        line: read_line,
                        function_name: self.fn_name.clone(),
                        description,
                        rule_url: Some(format!(
                            "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#{anchor}"
                        )),
                        suggestion: Some(suggestion),
                    });
                }
            }
        }
        visit::visit_expr_method_call(self, i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Check;
    use syn::parse_file;

    #[test]
    fn flags_storage_get_unwrap() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, symbol_short, Env};
pub struct C;
const K: soroban_sdk::Symbol = symbol_short!("k");
#[contractimpl]
impl C {
    pub fn get_val(env: Env) -> u32 {
        env.storage().persistent().get(&K).unwrap()
    }
}
"#,
        )?;
        let hits = UninitializedStorageReadCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Low);
        assert_eq!(hits[0].check_name, CHECK_NAME);
        Ok(())
    }

    #[test]
    fn flags_storage_get_expect() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, symbol_short, Env};
pub struct C;
const K: soroban_sdk::Symbol = symbol_short!("k");
#[contractimpl]
impl C {
    pub fn get_val(env: Env) -> u32 {
        env.storage().instance().get(&K).expect("must exist")
    }
}
"#,
        )?;
        let hits = UninitializedStorageReadCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Low);
        Ok(())
    }

    #[test]
    fn flags_unwrap_or_default_in_arithmetic_as_high() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, symbol_short, Env};
pub struct C;
const K: soroban_sdk::Symbol = symbol_short!("k");
#[contractimpl]
impl C {
    pub fn get_val(env: Env) -> u32 {
        env.storage().persistent().get(&K).unwrap_or_default() + 1
    }
}
"#,
        )?;
        let hits = UninitializedStorageReadCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::High);
        Ok(())
    }

    #[test]
    fn flags_unwrap_or_in_arithmetic_as_high() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, symbol_short, Env};
pub struct C;
const K: soroban_sdk::Symbol = symbol_short!("k");
#[contractimpl]
impl C {
    pub fn get_val(env: Env) -> u32 {
        env.storage().temporary().get(&K).unwrap_or(0) + 1
    }
}
"#,
        )?;
        let hits = UninitializedStorageReadCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::High);
        Ok(())
    }

    #[test]
    fn flags_unwrap_or_default_in_token_transfer_as_high() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, symbol_short, Env};
pub struct C;
const K: soroban_sdk::Symbol = symbol_short!("k");
#[contractimpl]
impl C {
    pub fn get_val(env: Env) {
        let amount = env.storage().persistent().get(&K).unwrap_or_default();
        token.transfer(&env.current_contract_address(), &to, &amount);
    }
}
"#,
        )?;
        let hits = UninitializedStorageReadCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::High);
        Ok(())
    }

    /// A `.has(&K)` guard for the same key before the read should suppress.
    #[test]
    fn ignores_correct_has_guard_before_read() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, symbol_short, Env};
pub struct C;
const K: soroban_sdk::Symbol = symbol_short!("k");
#[contractimpl]
impl C {
    pub fn get_val(env: Env) -> u32 {
        if env.storage().persistent().has(&K) {
            env.storage().persistent().get(&K).unwrap()
        } else {
            0
        }
    }
}
"#,
        )?;
        let hits = UninitializedStorageReadCheck.run(&file, "");
        assert!(
            hits.is_empty(),
            "matching has() guard should suppress finding"
        );
        Ok(())
    }

    /// A `.has(&OTHER_KEY)` guard for a *different* key must NOT suppress the finding.
    #[test]
    fn flags_has_guard_for_wrong_key() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, symbol_short, Env};
pub struct C;
const ADMIN_KEY: soroban_sdk::Symbol = symbol_short!("admin");
const OTHER_KEY: soroban_sdk::Symbol = symbol_short!("other");
#[contractimpl]
impl C {
    pub fn get_admin(env: Env) -> u32 {
        if env.storage().instance().has(&OTHER_KEY) {
            // guard is for OTHER_KEY, not ADMIN_KEY — should still flag
        }
        env.storage().persistent().get(&ADMIN_KEY).unwrap()
    }
}
"#,
        )?;
        let hits = UninitializedStorageReadCheck.run(&file, "");
        assert_eq!(
            hits.len(),
            1,
            "wrong-key has() guard must not suppress the finding"
        );
        assert_eq!(hits[0].severity, Severity::Low);
        Ok(())
    }

    /// A `.has(&K)` guard that appears *after* the read must NOT suppress the finding.
    #[test]
    fn flags_has_guard_after_read() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, symbol_short, Env};
pub struct C;
const K: soroban_sdk::Symbol = symbol_short!("k");
#[contractimpl]
impl C {
    pub fn get_val(env: Env) -> u32 {
        let v = env.storage().persistent().get(&K).unwrap();
        // guard comes too late
        let _ = env.storage().persistent().has(&K);
        v
    }
}
"#,
        )?;
        let hits = UninitializedStorageReadCheck.run(&file, "");
        assert_eq!(
            hits.len(),
            1,
            "has() guard after the read must not suppress the finding"
        );
        assert_eq!(hits[0].severity, Severity::Low);
        Ok(())
    }
}
