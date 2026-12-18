use crate::util::{
    self, contractimpl_functions_excluding_test, env_param_name, pat_ident_name,
    receiver_chain_contains, receiver_chain_contains_storage,
};
use crate::{Check, Finding, Severity};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprMethodCall};

const CHECK_NAME: &str = "unprotected-token-mint";
const MINT_NAMES: &[&str] = &["mint", "burn", "burn_from", "issue", "redeem", "create_tokens"];
const BURN_NAMES: &[&str] = &["burn", "burn_from"];
const HOLDER_PARAM_NAMES: &[&str] = &["from", "owner", "holder"];
const ADMIN_HELPER_NAMES: &[&str] = &["read_admin", "get_admin", "admin", "owner"];

pub struct UnprotectedTokenMintCheck;

impl Check for UnprotectedTokenMintCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &syn::File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let name = method.sig.ident.to_string();
            if is_mint_name(&name) && matches!(method.vis, syn::Visibility::Public(_)) {
                let env_name = env_param_name(&method.sig).unwrap_or_else(|| "env".to_string());
                let address_names = util::address_param_names(&method.sig);
                let holder_names = if is_burn_name(&name) {
                    holder_param_names(&method.sig)
                } else {
                    Vec::new()
                };
                let admin_helpers = admin_helper_functions(file);
                let sensitive_line = first_storage_mutation_line(&method.block);
                let auth_line = first_valid_auth_line(
                    method,
                    &env_name,
                    &address_names,
                    &holder_names,
                    &admin_helpers,
                );

                let unprotected = match (sensitive_line, auth_line) {
                    (Some(sensitive), Some(auth)) => auth >= sensitive,
                    (Some(_), None) => true,
                    (None, _) => false,
                };

                if unprotected {
                    out.push(Finding {
                        check_name: CHECK_NAME.to_string(),
                        severity: Severity::High,
                        file_path: String::new(),
                        line: sensitive_line.unwrap_or_else(|| method.sig.fn_token.span().start().line),
                        function_name: name.clone(),
                        description: format!(
                            "Mint/burn method `{}` lacks valid require_auth protection before the sensitive operation",
                            name
                        ),
                        rule_url: Some(
                            "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#unprotected-token-mint-high"
                                .to_string(),
                        ),
                        suggestion: Some(
                            "Add env.require_auth() before the mint/burn operation to restrict it to authorized callers"
                                .to_string(),
                        ),
                    });
                }
            }
        }
        out
    }
}

fn is_mint_name(name: &str) -> bool {
    MINT_NAMES.contains(&name)
}

fn is_burn_name(name: &str) -> bool {
    BURN_NAMES.contains(&name)
}

fn holder_param_names(sig: &syn::Signature) -> Vec<String> {
    let mut out = Vec::new();
    for input in &sig.inputs {
        if let syn::FnArg::Typed(pat_type) = input {
            if let Some(name) = pat_ident_name(&pat_type.pat) {
                if HOLDER_PARAM_NAMES.contains(&name.to_lowercase().as_str()) {
                    out.push(name);
                }
            }
        }
    }
    out
}

/// Collects names of same-file functions that look like admin accessors: either their
/// name matches a known admin helper name, or their body loads from storage.
fn admin_helper_functions(file: &syn::File) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    for item in &file.items {
        if let syn::Item::Fn(func) = item {
            let name = func.sig.ident.to_string();
            let lower = name.to_lowercase();
            let name_matches = ADMIN_HELPER_NAMES
                .iter()
                .any(|h| lower == *h || lower.contains(h));
            let loads_storage = block_loads_from_storage(&func.block);
            if name_matches || loads_storage {
                out.insert(name);
            }
        }
    }
    out
}

fn block_loads_from_storage(block: &Block) -> bool {
    let mut v = StorageLoadVisitor::default();
    visit::visit_block(&mut v, block);
    v.found
}

#[derive(Default)]
struct StorageLoadVisitor {
    found: bool,
}

impl<'ast> Visit<'ast> for StorageLoadVisitor {
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if !self.found
            && node.method == "get"
            && receiver_chain_contains_storage(&node.receiver)
        {
            self.found = true;
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn first_storage_mutation_line(block: &Block) -> Option<usize> {
    let mut v = StorageMutationVisitor::default();
    visit::visit_block(&mut v, block);
    v.line
}

#[derive(Default)]
struct StorageMutationVisitor {
    line: Option<usize>,
}

impl<'ast> Visit<'ast> for StorageMutationVisitor {
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if self.line.is_none() {
            let name = node.method.to_string();
            if matches!(name.as_str(), "set" | "remove" | "extend_ttl" | "bump" | "append")
                && receiver_chain_contains_storage(&node.receiver)
            {
                self.line = Some(node.span().start().line);
            }
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn first_valid_auth_line(
    method: &syn::ImplItemFn,
    env_name: &str,
    address_names: &[String],
    holder_names: &[String],
    admin_helpers: &std::collections::HashSet<String>,
) -> Option<usize> {
    let mut scanner = AuthScanner::new(
        env_name.to_string(),
        address_names.to_vec(),
        holder_names.to_vec(),
        admin_helpers.clone(),
    );
    scanner.visit_block(&method.block);
    scanner.first_valid_auth_line
}

struct AuthScanner {
    env_name: String,
    address_names: Vec<String>,
    holder_names: Vec<String>,
    admin_helpers: std::collections::HashSet<String>,
    admin_vars: std::collections::HashSet<String>,
    first_valid_auth_line: Option<usize>,
}

impl AuthScanner {
    fn new(
        env_name: String,
        address_names: Vec<String>,
        holder_names: Vec<String>,
        admin_helpers: std::collections::HashSet<String>,
    ) -> Self {
        Self {
            env_name,
            address_names,
            holder_names,
            admin_helpers,
            admin_vars: std::collections::HashSet::new(),
            first_valid_auth_line: None,
        }
    }

    fn is_admin_initializer(&self, expr: &Expr) -> bool {
        if receiver_chain_contains_storage(expr) && receiver_chain_contains(expr, "get") {
            return true;
        }
        if let Expr::Call(call) = expr {
            if let Expr::Path(path) = &*call.func {
                if let Some(ident) = path.path.get_ident() {
                    if self.admin_helpers.contains(&ident.to_string()) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

impl<'ast> Visit<'ast> for AuthScanner {
    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        if let syn::Stmt::Local(local) = node {
            if let Some(init) = &local.init {
                if let Some(var_name) = pat_ident_name(&local.pat) {
                    let lower = var_name.to_lowercase();
                    let name_looks_admin =
                        lower.contains("admin") || lower.contains("authority");
                    if self.is_admin_initializer(&init.expr) && name_looks_admin {
                        self.admin_vars.insert(var_name);
                    }
                }
            }
        }
        visit::visit_stmt(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if self.first_valid_auth_line.is_none()
            && is_valid_auth_call(
                node,
                &self.env_name,
                &self.address_names,
                &self.holder_names,
                &self.admin_vars,
            )
        {
            self.first_valid_auth_line = Some(node.span().start().line);
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn is_valid_auth_call(
    method_call: &ExprMethodCall,
    env_name: &str,
    _address_names: &[String],
    holder_names: &[String],
    admin_vars: &std::collections::HashSet<String>,
) -> bool {
    if method_call.method != "require_auth" && method_call.method != "require_auth_for_args" {
        return false;
    }
    match &*method_call.receiver {
        Expr::Path(p) => {
            if p.path.is_ident(env_name) {
                return true;
            }
            if let Some(ident) = p.path.get_ident() {
                let name = ident.to_string();
                if admin_vars.contains(&name) {
                    return true;
                }
                if holder_names.contains(&name) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_file;

    #[test]
    fn flags_unprotected_mint() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn mint(env: Env, to: Address, amount: u128) {
        env.storage().instance().set(&symbol_short!("supply"), &amount);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UnprotectedTokenMintCheck;
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].function_name, "mint");
        assert_eq!(findings[0].line, 5);
        Ok(())
    }

    #[test]
    fn ignores_unrelated_require_auth_on_address() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn mint(env: Env, to: Address, amount: u128) {
        to.require_auth();
        env.storage().instance().set(&symbol_short!("supply"), &amount);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UnprotectedTokenMintCheck;
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        Ok(())
    }

    #[test]
    fn flags_auth_after_sensitive_operation() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn mint(env: Env, amount: u128) {
        env.storage().instance().set(&symbol_short!("supply"), &amount);
        env.require_auth();
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UnprotectedTokenMintCheck;
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        Ok(())
    }

    #[test]
    fn passes_when_env_require_auth_precedes_mint() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn mint(env: Env, to: Address, amount: u128) {
        env.require_auth();
        env.storage().instance().set(&symbol_short!("supply"), &amount);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UnprotectedTokenMintCheck;
        let findings = check.run(&file, src);
        assert!(findings.is_empty());
        Ok(())
    }

    #[test]
    fn passes_for_read_only_getter_total_minted() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn total_minted(env: Env) -> i128 {
        env.storage().instance().get(&symbol_short!("supply")).unwrap_or(0)
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UnprotectedTokenMintCheck;
        let findings = check.run(&file, src);
        assert!(findings.is_empty());
        Ok(())
    }

    #[test]
    fn passes_when_stored_admin_require_auth_precedes_mint() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn mint(env: Env, to: Address, amount: u128) {
        let admin: Address = env.storage().instance().get(&0).unwrap();
        admin.require_auth();
        env.storage().instance().set(&0, &amount);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UnprotectedTokenMintCheck;
        let findings = check.run(&file, src);
        assert!(findings.is_empty());
        Ok(())
    }

    #[test]
    fn passes_for_holder_authorised_burn() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn burn(env: Env, from: Address, amount: i128) {
        from.require_auth();
        env.storage().persistent().set(&0, &amount);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UnprotectedTokenMintCheck;
        let findings = check.run(&file, src);
        assert!(findings.is_empty());
        Ok(())
    }

    #[test]
    fn flags_unauthenticated_burn() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn burn(env: Env, from: Address, amount: i128) {
        env.storage().persistent().set(&0, &amount);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UnprotectedTokenMintCheck;
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].function_name, "burn");
        Ok(())
    }

    #[test]
    fn passes_when_admin_loaded_through_helper() -> Result<(), syn::Error> {
        let src = r#"
fn read_admin(env: &Env) -> Address {
    env.storage().instance().get(&0).unwrap()
}

#[contractimpl]
impl C {
    pub fn mint(env: Env, to: Address, amount: i128) {
        let admin = read_admin(&env);
        admin.require_auth();
        env.storage().instance().set(&0, &amount);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UnprotectedTokenMintCheck;
        let findings = check.run(&file, src);
        assert!(findings.is_empty());
        Ok(())
    }

    #[test]
    fn flags_when_helper_returns_unrelated_address() -> Result<(), syn::Error> {
        let src = r#"
fn read_recipient(env: &Env) -> Address {
    Address::generate(env)
}

#[contractimpl]
impl C {
    pub fn mint(env: Env, to: Address, amount: i128) {
        let admin = read_recipient(&env);
        admin.require_auth();
        env.storage().instance().set(&0, &amount);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UnprotectedTokenMintCheck;
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        Ok(())
    }

    #[test]
    fn ignores_methods_inside_cfg_test() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn mint(env: Env, to: Address, amount: u128) {
        env.storage().instance().set(&symbol_short!("supply"), &amount);
    }
}

#[cfg(test)]
mod tests {
    use soroban_sdk::{contractimpl, Env, Address};

    #[contractimpl]
    impl C {
        pub fn mint(env: Env, to: Address, amount: u128) {
            env.storage().instance().set(&symbol_short!("supply"), &amount);
        }
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UnprotectedTokenMintCheck;
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        Ok(())
    }
}
