//! Flags `env.invoke_contract(…)` / `env.invoke_contract_check(…)` calls whose return value is silently discarded.

use crate::util::contractimpl_functions_excluding_test;
use crate::{Check, Finding, Severity};
use std::collections::HashSet;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprMethodCall, File, Ident, Pat, Stmt};

const CHECK_NAME: &str = "unchecked-invoke-return";

pub struct UncheckedInvokeReturnCheck;

impl Check for UncheckedInvokeReturnCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let fn_name = method.sig.ident.to_string();
            let mut scan = InvokeReturnScan {
                fn_name,
                findings: Vec::new(),
                client_locals: collect_client_locals(&method.block),
            };
            scan.visit_block(&method.block);
            out.extend(scan.findings);
        }
        out
    }
}

struct InvokeReturnScan {
    fn_name: String,
    findings: Vec<Finding>,
    /// Names of locals known to hold a typed client (`*Client`).
    client_locals: HashSet<String>,
}

impl InvokeReturnScan {
    fn push_finding(&mut self, m: &ExprMethodCall) {
        self.findings.push(Finding {
            check_name: CHECK_NAME.to_string(),
            severity: Severity::Medium,
            file_path: String::new(),
            line: m.method.span().start().line,
            function_name: self.fn_name.clone(),
            description: format!(
                "Return value of `{}` in `{}` is discarded. \
                 A failure in the callee will be silently ignored, potentially \
                 leaving the contract in an inconsistent state.",
                m.method, self.fn_name
            ),
            rule_url: Some(
                "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#unchecked-invoke-return-medium"
                    .to_string(),
            ),
            suggestion: Some(
                "Bind the return value and handle or assert it."
                    .to_string(),
            ),
        });
    }

    fn is_flagged_call(&self, m: &ExprMethodCall) -> bool {
        is_invoke_contract(m) || self.is_client_try_call(m)
    }

    /// Returns `true` for `try_*` method calls on a typed client receiver.
    fn is_client_try_call(&self, m: &ExprMethodCall) -> bool {
        let method = m.method.to_string();
        if !method.starts_with("try_") {
            return false;
        }
        is_client_receiver(&m.receiver, &self.client_locals)
    }
}

impl<'ast> Visit<'ast> for InvokeReturnScan {
    fn visit_block(&mut self, block: &'ast Block) {
        for (i, stmt) in block.stmts.iter().enumerate() {
            match stmt {
                // Bare expression statement (semicolon present): `env.invoke_contract(...);`
                Stmt::Expr(Expr::MethodCall(m), Some(_)) => {
                    if self.is_flagged_call(m) {
                        self.push_finding(m);
                    }
                }
                // Local variable binding: `let _ = env.invoke_contract(...);`
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        if let Some(m) = extract_flagged_call(&init.expr, |m| {
                            self.is_flagged_call(m)
                        }) {
                            let pat = match &local.pat {
                                Pat::Type(pt) => &*pt.pat,
                                other => other,
                            };
                            let is_discarded = match pat {
                                Pat::Wild(_) => true,
                                Pat::Ident(pi) => {
                                    let name = pi.ident.to_string();
                                    name.starts_with('_')
                                        || !is_ident_used_in_stmts(&pi.ident, &block.stmts[i + 1..])
                                }
                                _ => false,
                            };
                            if is_discarded {
                                self.push_finding(m);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        visit::visit_block(self, block);
    }
}

fn is_invoke_contract(m: &ExprMethodCall) -> bool {
    m.method == "invoke_contract" || m.method == "invoke_contract_check"
}

fn extract_flagged_call<'e, F>(expr: &'e Expr, is_flagged: F) -> Option<&'e ExprMethodCall>
where
    F: Fn(&ExprMethodCall) -> bool + Copy,
{
    match expr {
        Expr::MethodCall(m) => {
            if is_flagged(m) {
                Some(m)
            } else {
                extract_flagged_call(&m.receiver, is_flagged)
            }
        }
        Expr::Paren(p) => extract_flagged_call(&p.expr, is_flagged),
        // A `?` on the invoke call already propagates a callee failure to the
        // caller — it is the opposite of silently ignoring it. Any discarded
        // binding here (e.g. `let _ = env.invoke_contract(...)?;`) only throws
        // away the `Ok` payload, which this check does not flag.
        Expr::Try(_) => None,
        _ => None,
    }
}

/// Returns `true` if `expr` is a typed-client expression: a `*Client::new(…)`
/// call, a path ending in `*Client`, or a local previously bound from one.
fn is_client_expr(expr: &Expr, client_locals: &HashSet<String>) -> bool {
    match expr {
        Expr::MethodCall(m) => {
            if m.method == "new" {
                return is_client_path(&m.receiver);
            }
            is_client_expr(&m.receiver, client_locals)
        }
        Expr::Call(c) => match &*c.func {
            Expr::Path(p) => is_client_path(&p.path),
            _ => false,
        },
        Expr::Path(p) => {
            if is_client_path(&p.path) {
                return true;
            }
            p.path
                .get_ident()
                .map(|id| client_locals.contains(&id.to_string()))
                .unwrap_or(false)
        }
        Expr::Paren(p) => is_client_expr(&p.expr, client_locals),
        Expr::Reference(r) => is_client_expr(&r.expr, client_locals),
        Expr::Try(t) => is_client_expr(&t.expr, client_locals),
        _ => false,
    }
}

fn is_client_receiver(expr: &Expr, client_locals: &HashSet<String>) -> bool {
    is_client_expr(expr, client_locals)
}

/// Returns `true` if the path's last segment is a `*Client` type/constructor.
fn is_client_path(path: &syn::Path) -> bool {
    path.segments
        .last()
        .map(|seg| seg.ident.to_string().ends_with("Client"))
        .unwrap_or(false)
}

/// Collects names of locals bound from typed-client expressions within `block`.
fn collect_client_locals(block: &Block) -> HashSet<String> {
    struct Collector {
        locals: HashSet<String>,
    }

    impl<'ast> Visit<'ast> for Collector {
        fn visit_local(&mut self, local: &'ast syn::Local) {
            if let Some(init) = &local.init {
                let pat = match &local.pat {
                    Pat::Type(pt) => &*pt.pat,
                    other => other,
                };
                if let Pat::Ident(pi) = pat {
                    if is_client_expr(&init.expr, &self.locals) {
                        self.locals.insert(pi.ident.to_string());
                    }
                }
            }
            visit::visit_local(self, local);
        }
    }

    let mut collector = Collector {
        locals: HashSet::new(),
    };
    collector.visit_block(block);
    collector.locals
}

struct IdentUsageVisitor<'a> {
    target: &'a Ident,
    used: bool,
}

impl<'ast, 'a> Visit<'ast> for IdentUsageVisitor<'a> {
    /// Only count actual *reads* (identifier appearing in expression position).
    /// Overriding `visit_expr_path` instead of `visit_ident` avoids counting
    /// `Pat::Ident` nodes (variable declarations / shadowing `let` bindings) as
    /// uses of the identifier.
    fn visit_expr_path(&mut self, expr: &'ast syn::ExprPath) {
        if expr.path.is_ident(self.target) {
            self.used = true;
        }
        visit::visit_expr_path(self, expr);
    }

    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        fn check_tokens(tokens: proc_macro2::TokenStream, target: &str) -> bool {
            for tt in tokens {
                match tt {
                    proc_macro2::TokenTree::Ident(id) => {
                        if id == target {
                            return true;
                        }
                    }
                    proc_macro2::TokenTree::Group(g) => {
                        if check_tokens(g.stream(), target) {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
            false
        }
        if check_tokens(m.tokens.clone(), &self.target.to_string()) {
            self.used = true;
        }
        visit::visit_macro(self, m);
    }
}

/// Returns `true` if `ident` is *read* (used in expression position) in `stmts`.
///
/// Stops scanning as soon as a shadowing `let <ident> = …` is encountered —
/// any subsequent use of the same name refers to the new binding, not the
/// original `invoke_contract` result.
fn is_ident_used_in_stmts(ident: &Ident, stmts: &[Stmt]) -> bool {
    for stmt in stmts {
        // Check for a shadowing re-declaration *before* visiting the statement
        // for reads.  A `let res = …` pattern rebinds `res`, so uses of `res`
        // after this point belong to the new binding.
        if let Stmt::Local(local) = stmt {
            let pat = match &local.pat {
                Pat::Type(pt) => &*pt.pat,
                other => other,
            };
            if let Pat::Ident(pi) = pat {
                if pi.ident == *ident {
                    // This statement re-declares the name.  The RHS initialiser
                    // of the shadowing let (if any) is still part of the *old*
                    // scope — check it for reads before stopping.
                    if let Some(init) = &local.init {
                        let mut visitor = IdentUsageVisitor {
                            target: ident,
                            used: false,
                        };
                        visitor.visit_expr(&init.expr);
                        if visitor.used {
                            return true;
                        }
                    }
                    // The name is now shadowed; don't look further.
                    return false;
                }
            }
        }

        let mut visitor = IdentUsageVisitor {
            target: ident,
            used: false,
        };
        visitor.visit_stmt(stmt);
        if visitor.used {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Check;
    use syn::parse_file;

    fn run(src: &str) -> Vec<Finding> {
        let file = parse_file(src).expect("parse");
        UncheckedInvokeReturnCheck.run(&file, src)
    }

    #[test]
    fn flags_bare_invoke_contract() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Symbol, Address};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, callee: Address) {
        env.invoke_contract::<()>(&callee, &Symbol::short("do"), ());
    }
}
"#);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Medium);
    }

    #[test]
    fn flags_let_underscore_invoke_contract() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Symbol, Address};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, callee: Address) {
        let _ = env.invoke_contract::<()>(&callee, &Symbol::short("do"), ());
    }
}
"#);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Medium);
    }

    #[test]
    fn flags_let_underscore_invoke_contract_check() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Symbol, Address};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, callee: Address) {
        let _ = env.invoke_contract_check::<()>(&callee, &Symbol::short("do"), ());
    }
}
"#);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn flags_let_unused_binding() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Symbol, Address};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, callee: Address) {
        let _result = env.invoke_contract::<()>(&callee, &Symbol::short("do"), ());
    }
}
"#);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn flags_unreferenced_binding() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Symbol, Address};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, callee: Address) {
        let res = env.invoke_contract::<i128>(&callee, &Symbol::short("do"), ());
    }
}
"#);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn passes_when_binding_is_used() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Symbol, Address};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, callee: Address) -> i128 {
        let res: i128 = env.invoke_contract(&callee, &Symbol::short("do"), ());
        res + 1
    }
}
"#);
        assert!(hits.is_empty());
    }

    #[test]
    fn passes_when_binding_is_checked_in_assert() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Symbol, Address};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, callee: Address) {
        let res: i128 = env.invoke_contract(&callee, &Symbol::short("do"), ());
        assert!(res > 0);
    }
}
"#);
        assert!(hits.is_empty());
    }

    #[test]
    fn passes_when_invoke_result_propagated_with_try_operator() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Symbol, Address};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, callee: Address) -> Result<(), soroban_sdk::Error> {
        let _ = env.invoke_contract::<()>(&callee, &Symbol::short("do"), ())?;
        Ok(())
    }
}
"#);
        assert!(hits.is_empty());
    }

    #[test]
    fn flags_let_underscore_with_type_invoke_contract() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Symbol, Address};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, callee: Address) {
        let _: () = env.invoke_contract::<()>(&callee, &Symbol::short("do"), ());
    }
}
"#);
        assert_eq!(hits.len(), 1);
    }

    /// Regression test for issue #694: a shadowing `let res = 5;` must NOT count
    /// as a "use" of the original invoke_contract result.  The original return value
    /// was never actually read — the binding was immediately shadowed — so the check
    /// must still produce a finding.
    #[test]
    fn flags_invoke_result_shadowed_without_use() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Symbol, Address};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, callee: Address) {
        let res: i128 = env.invoke_contract(&callee, &Symbol::short("do"), ());
        let res = 5i128;   // shadows without reading the invoke result
        let _ = res;
    }
}
"#);
        assert_eq!(hits.len(), 1, "shadowing let should not count as a use; got: {hits:#?}");
    }

    /// Shadowing where the RHS of the shadowing let *reads* the original binding
    /// — that IS a genuine use and must suppress the finding.
    #[test]
    fn passes_when_shadowing_rhs_reads_original_binding() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Symbol, Address};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, callee: Address) -> i128 {
        let res: i128 = env.invoke_contract(&callee, &Symbol::short("do"), ());
        let res = res + 1;  // RHS reads original `res` before shadowing
        res
    }
}
"#);
        assert!(hits.is_empty(), "RHS of shadowing let reads original binding — should pass; got: {hits:#?}");
    }

    #[test]
    fn flags_client_try_call_unused_binding() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, symbol_short, Env, Address};
pub mod token { soroban_sdk::contractclient!(pub struct Client); }
pub struct C;
#[contractimpl]
impl C {
    pub fn pay(env: Env, tok: Address, from: Address, to: Address, amount: i128) {
        let c = token::Client::new(&env, &tok);
        let r = c.try_transfer(&from, &to, &amount);
        env.events().publish((symbol_short!("pay"),), amount);
    }
}
"#);
        assert_eq!(hits.len(), 1, "unused try_* result should be flagged; got: {hits:#?}");
    }

    #[test]
    fn flags_client_try_call_bare_statement() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Address};
pub mod token { soroban_sdk::contractclient!(pub struct Client); }
pub struct C;
#[contractimpl]
impl C {
    pub fn pay(env: Env, tok: Address, from: Address, to: Address, amount: i128) {
        let c = token::Client::new(&env, &tok);
        c.try_transfer(&from, &to, &amount);
    }
}
"#);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn flags_client_try_call_let_underscore() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Address};
pub mod token { soroban_sdk::contractclient!(pub struct Client); }
pub struct C;
#[contractimpl]
impl C {
    pub fn pay(env: Env, tok: Address, from: Address, to: Address, amount: i128) {
        let c = token::Client::new(&env, &tok);
        let _ = c.try_transfer(&from, &to, &amount);
    }
}
"#);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn flags_client_try_call_shadowed_without_use() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Address};
pub mod token { soroban_sdk::contractclient!(pub struct Client); }
pub struct C;
#[contractimpl]
impl C {
    pub fn pay(env: Env, tok: Address, from: Address, to: Address, amount: i128) {
        let c = token::Client::new(&env, &tok);
        let r = c.try_transfer(&from, &to, &amount);
        let r = 5i128;
        let _ = r;
    }
}
"#);
        assert_eq!(hits.len(), 1, "shadowing let should not count as a use; got: {hits:#?}");
    }

    #[test]
    fn passes_client_try_call_matched() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, panic_with_error, Env, Address};
pub mod token { soroban_sdk::contractclient!(pub struct Client); }
pub struct C;
#[contractimpl]
impl C {
    pub fn pay(env: Env, tok: Address, from: Address, to: Address, amount: i128) {
        let c = token::Client::new(&env, &tok);
        let r = c.try_transfer(&from, &to, &amount);
        match r {
            Ok(Ok(_)) => {}
            _ => panic_with_error!(&env, Error::Failed),
        }
    }
}
"#);
        assert!(hits.is_empty(), "matched try_* result should pass; got: {hits:#?}");
    }

    #[test]
    fn passes_client_try_call_if_let() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Address};
pub mod token { soroban_sdk::contractclient!(pub struct Client); }
pub struct C;
#[contractimpl]
impl C {
    pub fn pay(env: Env, tok: Address, from: Address, to: Address, amount: i128) {
        let c = token::Client::new(&env, &tok);
        let r = c.try_transfer(&from, &to, &amount);
        if let Ok(Ok(_)) = r {
        }
    }
}
"#);
        assert!(hits.is_empty(), "if-let on try_* result should pass; got: {hits:#?}");
    }

    #[test]
    fn passes_client_try_call_propagated() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env, Address};
pub mod token { soroban_sdk::contractclient!(pub struct Client); }
pub struct C;
#[contractimpl]
impl C {
    pub fn pay(env: Env, tok: Address, from: Address, to: Address, amount: i128) -> Result<(), soroban_sdk::Error> {
        let c = token::Client::new(&env, &tok);
        let _ = c.try_transfer(&from, &to, &amount)?;
        Ok(())
    }
}
"#);
        assert!(hits.is_empty(), "propagated try_* result should pass; got: {hits:#?}");
    }

    #[test]
    fn passes_non_client_try_call() {
        let hits = run(r#"
use soroban_sdk::{contractimpl, Env};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env) {
        let r = some_helper().try_something();
    }
}
"#);
        assert!(hits.is_empty(), "non-client try_* call should pass; got: {hits:#?}");
    }
}
