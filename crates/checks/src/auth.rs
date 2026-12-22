//! Missing `env.require_auth()` before storage writes in `#[contractimpl]` methods.

use crate::util::{
    address_param_names, contractimpl_functions_excluding_test, env_param_name,
    is_storage_mutation_call, receiver_is_auth_gate, type_is_address,
};
use crate::{Check, Finding, Severity};
use std::collections::HashSet;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprMethodCall, File, Pat, Stmt};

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

struct FuncBodyScan {
    env_name: String,
    address_names: Vec<String>,
    address_locals: HashSet<String>,
    storage_write: bool,
    env_require_auth: bool,
    auth_helper_called: bool,
}

impl FuncBodyScan {
    fn new(env_name: Option<&str>, address_names: Vec<String>) -> Self {
        Self {
            env_name: env_name.unwrap_or("env").to_string(),
            address_names,
            address_locals: HashSet::new(),
            storage_write: false,
            env_require_auth: false,
            auth_helper_called: false,
        }
    }
}

impl<'ast> Visit<'ast> for FuncBodyScan {
    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if let Stmt::Local(local) = stmt {
            if let (Some(name), Some(_init)) = (address_local_binding(&local.pat), &local.init) {
                self.address_locals.insert(name);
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
        visit::visit_expr_method_call(self, i);
    }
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

// ---------------------------------------------------------------------------
// `signature-key-from-caller`
// ---------------------------------------------------------------------------

const SIG_KEY_CHECK_NAME: &str = "signature-key-from-caller";

/// Flags signature verifications whose public key comes from a caller-supplied
/// parameter and is never tied to trusted state, plus `secp256k1_recover` calls
/// whose recovered key is never compared with anything.
pub struct SignatureKeyFromCallerCheck;

impl Check for SignatureKeyFromCallerCheck {
    fn name(&self) -> &str {
        SIG_KEY_CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let fn_name = method.sig.ident.to_string();
            // `__check_auth` is handled by #1158; skip to avoid double-reporting.
            if fn_name == "__check_auth" {
                continue;
            }
            let params: HashSet<String> = method
                .sig
                .inputs
                .iter()
                .filter_map(|arg| match arg {
                    syn::FnArg::Typed(pt) => match &*pt.pat {
                        Pat::Ident(pi) => Some(pi.ident.to_string()),
                        _ => None,
                    },
                    _ => None,
                })
                .collect();
            let mut scan = SigKeyScan {
                params,
                tied: HashSet::new(),
                verify_calls: Vec::new(),
                recover_calls: Vec::new(),
            };
            scan.visit_block(&method.block);
            for (line, key_expr) in scan.verify_calls {
                if let Some(key) = key_expr {
                    if scan.params.contains(&key) && !scan.tied.contains(&key) {
                        out.push(Finding {
                            check_name: SIG_KEY_CHECK_NAME.to_string(),
                            severity: Severity::High,
                            file_path: String::new(),
                            line,
                            function_name: fn_name.clone(),
                            description: format!(
                                "Method `{fn_name}` verifies a signature against public key `{key}`, \
                                 which is supplied by the caller and never tied to trusted state. \
                                 Anyone can sign with their own key and pass verification."
                            ),
                            rule_url: Some(
                                "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#signature-key-from-caller-high"
                                    .to_string(),
                            ),
                            suggestion: Some(format!(
                                "Compare `{key}` against a stored key, look it up in a stored signer \
                                 list, or use it as a storage key whose lookup result is checked."
                            )),
                        });
                    }
                }
            }
            for line in scan.recover_calls {
                out.push(Finding {
                    check_name: SIG_KEY_CHECK_NAME.to_string(),
                    severity: Severity::High,
                    file_path: String::new(),
                    line,
                    function_name: fn_name.clone(),
                    description: format!(
                        "Method `{fn_name}` calls `secp256k1_recover` but never compares the \
                         recovered public key with anything, so any signature is accepted."
                    ),
                    rule_url: Some(
                        "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#signature-key-from-caller-high"
                            .to_string(),
                    ),
                    suggestion: Some(
                        "Compare the recovered key against a stored key or look it up in a stored \
                         signer list before trusting the signature."
                            .to_string(),
                    ),
                });
            }
        }
        out
    }
}

struct SigKeyScan {
    params: HashSet<String>,
    tied: HashSet<String>,
    verify_calls: Vec<(usize, Option<String>)>,
    recover_calls: Vec<usize>,
}

impl SigKeyScan {
    fn mark_tied(&mut self, expr: &Expr) {
        if let Some(name) = expr_ident(expr) {
            self.tied.insert(name);
        }
    }
}

fn expr_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(p) if p.path.segments.len() == 1 => {
            Some(p.path.segments[0].ident.to_string())
        }
        Expr::Reference(r) => expr_ident(&r.expr),
        Expr::Paren(p) => expr_ident(&p.expr),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for SigKeyScan {
    fn visit_expr_binary(&mut self, i: &'ast syn::ExprBinary) {
        if matches!(
            i.op,
            syn::BinOp::Eq(_) | syn::BinOp::Ne(_) | syn::BinOp::BitXor(_)
        ) {
            self.mark_tied(&i.left);
            self.mark_tied(&i.right);
        }
        visit::visit_expr_binary(self, i);
    }

    fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
        let method = i.method.to_string();
        match method.as_str() {
            "ed25519_verify" | "secp256r1_verify" => {
                let key = i.args.first().and_then(expr_ident);
                self.verify_calls.push((i.span().start().line, key));
            }
            "secp256k1_recover" => {
                self.recover_calls.push(i.span().start().line);
            }
            "has" | "get" => {
                // A key used as a storage key in a lookup whose result is checked
                // is tied to trusted state.
                if let Some(key) = i.args.first().and_then(expr_ident) {
                    self.tied.insert(key);
                }
            }
            "contains" => {
                // Signer list membership check.
                for arg in &i.args {
                    self.mark_tied(arg);
                }
            }
            _ => {}
        }
        visit::visit_expr_method_call(self, i);
    }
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

    fn run_sig_key(src: &str) -> Result<Vec<Finding>, syn::Error> {
        let file = parse_file(src)?;
        Ok(SignatureKeyFromCallerCheck.run(&file, src))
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
    fn flags_raw_parameter_key() -> Result<(), syn::Error> {
        let hits = run_sig_key(
            r#"
use soroban_sdk::{contractimpl, Bytes, BytesN, Env};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn redeem(env: Env, pk: BytesN<32>, msg: Bytes, sig: BytesN<64>) {
        env.crypto().ed25519_verify(&pk, &msg, &sig);
    }
}
"#,
        )?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].check_name, SIG_KEY_CHECK_NAME);
        assert_eq!(hits[0].severity, Severity::High);
        Ok(())
    }

    #[test]
    fn passes_when_key_compared_with_stored() -> Result<(), syn::Error> {
        let hits = run_sig_key(
            r#"
use soroban_sdk::{contractimpl, Bytes, BytesN, Env};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn redeem(env: Env, pk: BytesN<32>, msg: Bytes, sig: BytesN<64>) {
        let stored: BytesN<32> = env.storage().persistent().get(&0u32).unwrap();
        assert_eq!(pk, stored);
        env.crypto().ed25519_verify(&pk, &msg, &sig);
    }
}
"#,
        )?;
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn passes_when_key_used_as_storage_lookup() -> Result<(), syn::Error> {
        let hits = run_sig_key(
            r#"
use soroban_sdk::{contractimpl, Bytes, BytesN, Env};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn redeem(env: Env, pk: BytesN<32>, msg: Bytes, sig: BytesN<64>) {
        let ok = env.storage().persistent().has(&pk);
        assert!(ok);
        env.crypto().ed25519_verify(&pk, &msg, &sig);
    }
}
"#,
        )?;
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn flags_unused_recovery_result() -> Result<(), syn::Error> {
        let hits = run_sig_key(
            r#"
use soroban_sdk::{contractimpl, Bytes, BytesN, Env};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn redeem(env: Env, msg: Bytes, sig: BytesN<64>, rec: u32) {
        env.crypto().secp256k1_recover(&msg, &sig, rec);
    }
}
"#,
        )?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].check_name, SIG_KEY_CHECK_NAME);
        Ok(())
    }
}
