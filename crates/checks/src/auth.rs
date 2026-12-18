//! Missing `env.require_auth()` before storage writes in `#[contractimpl]` methods.

use crate::util::{
    address_param_names, contractimpl_functions_excluding_test, env_param_name,
    is_storage_mutation_call, receiver_is_auth_gate, type_is_address,
};
use crate::{Check, Finding, Severity};
use std::collections::{HashMap, HashSet};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprMethodCall, File, FnArg, ImplItem, Item, Pat, Stmt};

const CHECK_NAME: &str = "missing-require-auth";

/// Flags `#[contractimpl]` methods that write via `env.storage()` without calling
/// `<env_param>.require_auth()` where `<env_param>` is the actual name of the `Env` parameter.
pub struct MissingRequireAuthCheck;

impl Check for MissingRequireAuthCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let env_param = env_param_name(&method.sig);
            let address_params = address_param_names(&method.sig);
            let mut scan = FuncBodyScan::new(env_param.as_deref(), address_params);
            scan.visit_block(&method.block);
            if !scan.storage_write || scan.env_require_auth || scan.auth_helper_called {
                continue;
            }
            let line = first_storage_write_line(&method.block)
                .unwrap_or_else(|| method.sig.ident.span().start().line);
            let fn_name = method.sig.ident.to_string();
            let env_name = env_param.as_deref().unwrap_or("env");
            out.push(Finding {
                check_name: CHECK_NAME.to_string(),
                severity: Severity::High,
                file_path: String::new(),
                line,
                function_name: fn_name.clone(),
                description: format!(
                    "Method `{fn_name}` writes to `{env_name}.storage()` but does not call \
                     `{env_name}.require_auth()`. Callers may mutate contract state without proving \
                     they are authorized."
                ),
                rule_url: Some(
                    "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#missing-require-auth-high"
                        .to_string(),
                ),
                suggestion: Some(format!(
                    "Add `{env_name}.require_auth();` as the first statement in the function body."
                )),
            });
        }
        out
    }
}

fn is_env_require_auth(
    m: &ExprMethodCall,
    env_name: &str,
    address_names: &[String],
    address_locals: &HashSet<String>,
) -> bool {
    if m.method != "require_auth" && m.method != "require_auth_for_args" {
        return false;
    }
    receiver_is_auth_gate(&m.receiver, env_name, address_names, address_locals)
}

fn is_auth_helper_method_call(
    m: &ExprMethodCall,
    env_name: &str,
    address_names: &[String],
    address_locals: &HashSet<String>,
) -> bool {
    let name = m.method.to_string();
    // Require an exact helper name (not merely a name fragment) so methods like
    // `check_authorization_table()` are not mistaken for an auth call.
    name == "assert_auth"
        || name == "check_auth"
        || (name.starts_with("require_auth")
            && !is_env_require_auth(m, env_name, address_names, address_locals)
            && !matches!(&*m.receiver, Expr::Path(_)))
}

/// Name bound by a `let` pattern whose (possibly annotated) type is `Address`.
fn address_local_binding(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Type(pt) => {
            if type_is_address(&pt.ty) {
                address_local_binding(&pt.pat)
            } else {
                None
            }
        }
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        _ => None,
    }
}

/// Name bound by any `let` pattern (regardless of type annotation).
fn local_binding_name(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Type(pt) => local_binding_name(&pt.pat),
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        _ => None,
    }
}

/// Whether a storage key expression mentions an admin-ish name
/// (`admin`, `owner`, `authority`).
pub fn key_is_admin_like(key: &Expr) -> bool {
    let mut names = Vec::new();
    collect_expr_names(key, &mut names);
    names.iter().any(|n| {
        let lower = n.to_ascii_lowercase();
        lower.contains("admin") || lower.contains("owner") || lower.contains("authority")
    })
}

fn collect_expr_names(expr: &Expr, out: &mut Vec<String>) {
    struct NameCollector<'a> {
        out: &'a mut Vec<String>,
    }
    impl<'ast, 'a> Visit<'ast> for NameCollector<'a> {
        fn visit_ident(&mut self, i: &'ast syn::Ident) {
            self.out.push(i.to_string());
        }
    }
    let mut c = NameCollector { out };
    c.visit_expr(expr);
}

/// Whether an expression is a storage `get` chain, e.g.
/// `env.storage().instance().get(&K::Admin)`.
pub fn expr_is_storage_get(expr: &Expr) -> bool {
    match expr {
        Expr::MethodCall(m) => {
            if m.method == "get" {
                // Walk the receiver chain looking for a `storage()` call.
                let mut cur: &Expr = &m.receiver;
                loop {
                    match cur {
                        Expr::MethodCall(inner) => {
                            if inner.method == "storage" {
                                return true;
                            }
                            cur = &inner.receiver;
                        }
                        Expr::Field(f) => cur = &f.base,
                        Expr::Paren(p) => cur = &p.expr,
                        _ => return false,
                    }
                }
            } else {
                expr_is_storage_get(&m.receiver)
            }
        }
        Expr::MethodCall(_) => false,
        Expr::Paren(p) => expr_is_storage_get(&p.expr),
        Expr::Try(t) => expr_is_storage_get(&t.expr),
        Expr::Await(a) => expr_is_storage_get(&a.base),
        Expr::Field(f) => expr_is_storage_get(&f.base),
        _ => false,
    }
}

/// If `expr` is a storage `get` chain, return the key expression passed to `get`.
pub fn storage_get_key(expr: &Expr) -> Option<&Expr> {
    match expr {
        Expr::MethodCall(m) if m.method == "get" => {
            let mut cur: &Expr = &m.receiver;
            let is_storage = loop {
                match cur {
                    Expr::MethodCall(inner) => {
                        if inner.method == "storage" {
                            break true;
                        }
                        cur = &inner.receiver;
                    }
                    Expr::Field(f) => cur = &f.base,
                    Expr::Paren(p) => cur = &p.expr,
                    _ => break false,
                }
            };
            if is_storage {
                m.args.first().map(|a| match a {
                    Expr::Reference(r) => &*r.expr,
                    other => other,
                })
            } else {
                None
            }
        }
        Expr::Paren(p) => storage_get_key(&p.expr),
        Expr::Try(t) => storage_get_key(&t.expr),
        Expr::Await(a) => storage_get_key(&a.base),
        Expr::Field(f) => storage_get_key(&f.base),
        _ => None,
    }
}

/// Whether `expr` is a call to a same-file helper function (by name).
fn expr_called_helper_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Call(c) => match &*c.func {
            Expr::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
            _ => None,
        },
        Expr::MethodCall(m) => Some(m.method.to_string()),
        Expr::Paren(p) => expr_called_helper_name(&p.expr),
        Expr::Try(t) => expr_called_helper_name(&t.expr),
        Expr::Await(a) => expr_called_helper_name(&a.base),
        _ => None,
    }
}

/// Whether a helper function name looks like an admin reader.
pub fn helper_name_is_admin_like(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "read_admin"
        || lower == "get_admin"
        || lower == "admin"
        || lower == "owner"
        || lower.contains("read_admin")
        || lower.contains("get_admin")
}

/// Summary of a same-file function: whether its body loads from storage.
#[derive(Default, Clone)]
pub struct FnSummary {
    pub loads_storage: bool,
}

/// Collect per-file function summaries (free functions and impl methods).
pub fn collect_fn_summaries(file: &File) -> HashMap<String, FnSummary> {
    let mut out = HashMap::new();
    for item in &file.items {
        match item {
            Item::Fn(f) => {
                let mut scan = StorageLoadScan { loads: false };
                scan.visit_block(&f.block);
                out.insert(f.sig.ident.to_string(), FnSummary { loads_storage: scan.loads });
            }
            Item::Impl(imp) => {
                for it in &imp.items {
                    if let ImplItem::Fn(f) = it {
                        let mut scan = StorageLoadScan { loads: false };
                        scan.visit_block(&f.block);
                        out.insert(
                            f.sig.ident.to_string(),
                            FnSummary { loads_storage: scan.loads },
                        );
                    }
                }
            }
            _ => {}
        }
    }
    out
}

struct StorageLoadScan {
    loads: bool,
}

impl<'ast> Visit<'ast> for StorageLoadScan {
    fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
        if i.method == "get" {
            let mut cur: &Expr = &i.receiver;
            loop {
                match cur {
                    Expr::MethodCall(inner) => {
                        if inner.method == "storage" {
                            self.loads = true;
                            break;
                        }
                        cur = &inner.receiver;
                    }
                    Expr::Field(f) => cur = &f.base,
                    Expr::Paren(p) => cur = &p.expr,
                    _ => break,
                }
            }
        }
        visit::visit_expr_method_call(self, i);
    }
}

/// Provenance of a local variable.
#[derive(Default, Clone, Debug)]
pub struct LocalProvenance {
    /// Initialised from a storage `get` chain.
    pub from_storage: bool,
    /// The storage key read looks admin-like.
    pub storage_admin: bool,
    /// Initialised from a helper that reads storage (or is admin-named).
    pub from_admin_helper: bool,
    /// Initialised from a function parameter.
    pub from_param: bool,
}

impl LocalProvenance {
    /// Whether this local should be treated as an admin variable.
    pub fn is_admin(&self) -> bool {
        self.storage_admin || self.from_admin_helper
    }
}

/// Scanner that tracks provenance of locals in a function body.
pub struct AuthScanner {
    pub env_name: String,
    pub address_names: Vec<String>,
    pub address_locals: HashSet<String>,
    pub locals: HashMap<String, LocalProvenance>,
    pub storage_write: bool,
    pub env_require_auth: bool,
    pub auth_helper_called: bool,
    /// Names of locals that had `require_auth()` called on them.
    pub authenticated_locals: HashSet<String>,
    /// Names of parameters that had `require_auth()` called on them.
    pub authenticated_params: HashSet<String>,
    /// Whether `env.require_auth()` was called.
    pub env_authenticated: bool,
    fn_summaries: HashMap<String, FnSummary>,
}

impl AuthScanner {
    pub fn new(
        env_name: Option<&str>,
        address_names: Vec<String>,
        fn_summaries: HashMap<String, FnSummary>,
    ) -> Self {
        let mut locals = HashMap::new();
        for p in &address_names {
            locals.insert(
                p.clone(),
                LocalProvenance {
                    from_param: true,
                    ..Default::default()
                },
            );
        }
        Self {
            env_name: env_name.unwrap_or("env").to_string(),
            address_names,
            address_locals: HashSet::new(),
            locals,
            storage_write: false,
            env_require_auth: false,
            auth_helper_called: false,
            authenticated_locals: HashSet::new(),
            authenticated_params: HashSet::new(),
            env_authenticated: false,
            fn_summaries,
        }
    }

    /// Whether a local has storage-admin provenance.
    pub fn local_is_storage_admin(&self, name: &str) -> bool {
        self.locals.get(name).map(|p| p.is_admin()).unwrap_or(false)
    }

    /// Whether an expression is an authenticated address (a local or parameter
    /// that has had `require_auth()` called on it).
    pub fn expr_is_authenticated(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Path(p) => {
                if let Some(ident) = p.path.get_ident() {
                    let n = ident.to_string();
                    self.authenticated_locals.contains(&n)
                        || self.authenticated_params.contains(&n)
                } else {
                    false
                }
            }
            Expr::Paren(p) => self.expr_is_authenticated(&p.expr),
            Expr::Reference(r) => self.expr_is_authenticated(&r.expr),
            _ => false,
        }
    }

    /// Whether a parameter name has been authenticated.
    pub fn param_is_authenticated(&self, name: &str) -> bool {
        self.authenticated_params.contains(name)
    }

    fn record_local(&mut self, name: String, init: &Expr) {
        let mut prov = LocalProvenance::default();
        if let Some(key) = storage_get_key(init) {
            prov.from_storage = true;
            prov.storage_admin = key_is_admin_like(key);
        } else if expr_is_storage_get(init) {
            prov.from_storage = true;
        }
        if let Some(helper) = expr_called_helper_name(init) {
            let helper_loads = self
                .fn_summaries
                .get(&helper)
                .map(|s| s.loads_storage)
                .unwrap_or(false);
            if helper_loads || helper_name_is_admin_like(&helper) {
                prov.from_admin_helper = true;
            }
        }
        self.locals.insert(name, prov);
    }
}

impl<'ast> Visit<'ast> for AuthScanner {
    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if let Stmt::Local(local) = stmt {
            if let (Some(name), Some(init)) = (local_binding_name(&local.pat), &local.init) {
                self.record_local(name.clone(), &init.expr);
                if address_local_binding(&local.pat).is_some() {
                    self.address_locals.insert(name);
                }
            }
        }
        visit::visit_stmt(self, stmt);
    }

    fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
        if is_storage_mutation_call(i) {
            self.storage_write = true;
        }
        if is_env_require_auth(i, &self.env_name, &self.address_names, &self.address_locals) {
            self.env_require_auth = true;
        }
        if is_auth_helper_method_call(i, &self.env_name, &self.address_names, &self.address_locals)
        {
            self.auth_helper_called = true;
        }
        if i.method == "require_auth" || i.method == "require_auth_for_args" {
            match &*i.receiver {
                Expr::Path(p) => {
                    if let Some(ident) = p.path.get_ident() {
                        let n = ident.to_string();
                        if n == self.env_name {
                            self.env_authenticated = true;
                        } else if self.address_names.contains(&n) {
                            self.authenticated_params.insert(n);
                        } else {
                            self.authenticated_locals.insert(n);
                        }
                    }
                }
                Expr::Paren(p) => {
                    if let Expr::Path(pp) = &*p.expr {
                        if let Some(ident) = pp.path.get_ident() {
                            let n = ident.to_string();
                            if n == self.env_name {
                                self.env_authenticated = true;
                            } else if self.address_names.contains(&n) {
                                self.authenticated_params.insert(n);
                            } else {
                                self.authenticated_locals.insert(n);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        visit::visit_expr_method_call(self, i);
    }
}

/// Collect parameter names of a function signature.
pub fn param_names(sig: &syn::Signature) -> Vec<String> {
    sig.inputs
        .iter()
        .filter_map(|arg| match arg {
            FnArg::Typed(pt) => match &*pt.pat {
                Pat::Ident(pi) => Some(pi.ident.to_string()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// Convenience: build an `AuthScanner` for a function body and run it.
pub fn scan_function(
    sig: &syn::Signature,
    block: &Block,
    fn_summaries: HashMap<String, FnSummary>,
) -> AuthScanner {
    let env_param = env_param_name(sig);
    let address_params = address_param_names(sig);
    let mut scanner = AuthScanner::new(env_param.as_deref(), address_params, fn_summaries);
    scanner.visit_block(block);
    scanner
}

struct FirstStorageWrite {
    line: Option<usize>,
}

impl<'ast> Visit<'ast> for FirstStorageWrite {
    fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
        if self.line.is_none() && is_storage_mutation_call(i) {
            self.line = Some(i.span().start().line);
        }
        visit::visit_expr_method_call(self, i);
    }
}

fn first_storage_write_line(block: &Block) -> Option<usize> {
    let mut v = FirstStorageWrite { line: None };
    v.visit_block(block);
    v.line
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Check;
    use syn::parse_file;

    fn run_on_src(src: &str) -> Result<Vec<Finding>, syn::Error> {
        let file = parse_file(src)?;
        Ok(MissingRequireAuthCheck.run(&file, src))
    }

    #[test]
    fn flags_persistent_set_without_env_require_auth() -> Result<(), syn::Error> {
        let hits = run_on_src(
            r#"
use soroban_sdk::{contractimpl, Env, Symbol};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn set_balance(env: Env, amount: i128) {
        env.storage().persistent().set(&Symbol::new(&env, "bal"), &amount);
    }
}
"#,
        )?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].function_name, "set_balance");
        assert_eq!(hits[0].severity, Severity::High);
        assert_eq!(hits[0].check_name, CHECK_NAME);
        Ok(())
    }

    #[test]
    fn passes_when_env_require_auth_present() -> Result<(), syn::Error> {
        let hits = run_on_src(
            r#"
use soroban_sdk::{contractimpl, Address, Env, Symbol};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn set_balance(env: Env, user: Address, amount: i128) {
        env.require_auth();
        env.storage().persistent().set(&Symbol::new(&env, "bal"), &amount);
    }
}
"#,
        )?;
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn passes_when_only_address_require_auth() -> Result<(), syn::Error> {
        let hits = run_on_src(
            r#"
use soroban_sdk::{contractimpl, Address, Env, Symbol};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn set_balance(env: Env, user: Address, amount: i128) {
        user.require_auth();
        env.storage().persistent().set(&Symbol::new(&env, "bal"), &amount);
    }
}
"#,
        )?;
        assert!(
            hits.is_empty(),
            "`user.require_auth()` should satisfy the check when user is an Address"
        );
        Ok(())
    }

    #[test]
    fn passes_when_from_address_require_auth() -> Result<(), syn::Error> {
        let hits = run_on_src(
            r#"
use soroban_sdk::{contractimpl, Address, Env, Symbol};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn set_balance(env: Env, user: Address, amount: i128) {
        let from: Address = user;
        from.require_auth();
        env.storage().persistent().set(&Symbol::new(&env, "bal"), &amount);
    }
}
"#,
        )?;
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn scanner_tracks_helper_based_admin() -> Result<(), syn::Error> {
        let src = r#"
use soroban_sdk::{contractimpl, Address, Env};

fn read_admin(env: &Env) -> Address {
    env.storage().instance().get(&DataKey::Admin).unwrap()
}

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn mint(env: Env, to: Address, amount: i128) {
        let admin = read_admin(&env);
        admin.require_auth();
        env.storage().persistent().set(&DataKey::Bal(to), &amount);
    }
}
"#;
        let file = parse_file(src)?;
        let summaries = collect_fn_summaries(&file);
        let mut found = false;
        for item in &file.items {
            if let Item::Impl(imp) = item {
                for it in &imp.items {
                    if let ImplItem::Fn(f) = it {
                        if f.sig.ident == "mint" {
                            let scanner = scan_function(&f.sig, &f.block, summaries.clone());
                            assert!(scanner.local_is_storage_admin("admin"));
                            assert!(scanner.expr_is_authenticated(&syn::parse_quote!(admin)));
                            found = true;
                        }
                    }
                }
            }
        }
        assert!(found);
        Ok(())
    }

    #[test]
    fn scanner_tracks_storage_loaded_local_with_arbitrary_name() -> Result<(), syn::Error> {
        let src = r#"
use soroban_sdk::{contractimpl, Address, Env};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn set_admin(env: Env, new_admin: Address) {
        let old: Address = env.storage().instance().get(&K::Admin).unwrap_or_else(|| panic!());
        old.require_auth();
        env.storage().instance().set(&K::Admin, &new_admin);
    }
}
"#;
        let file = parse_file(src)?;
        let summaries = collect_fn_summaries(&file);
        for item in &file.items {
            if let Item::Impl(imp) = item {
                for it in &imp.items {
                    if let ImplItem::Fn(f) = it {
                        if f.sig.ident == "set_admin" {
                            let scanner = scan_function(&f.sig, &f.block, summaries.clone());
                            assert!(scanner.local_is_storage_admin("old"));
                            assert!(scanner.expr_is_authenticated(&syn::parse_quote!(old)));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn scanner_does_not_treat_param_as_storage_admin() -> Result<(), syn::Error> {
        let src = r#"
use soroban_sdk::{contractimpl, Address, Env};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn grant_role(env: Env, a: Address, r: u32) {
        a.require_auth();
        env.storage().instance().set(&K::Role(a), &r);
    }
}
"#;
        let file = parse_file(src)?;
        let summaries = collect_fn_summaries(&file);
        for item in &file.items {
            if let Item::Impl(imp) = item {
                for it in &imp.items {
                    if let ImplItem::Fn(f) = it {
                        if f.sig.ident == "grant_role" {
                            let scanner = scan_function(&f.sig, &f.block, summaries.clone());
                            assert!(!scanner.local_is_storage_admin("a"));
                            assert!(scanner.param_is_authenticated("a"));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
