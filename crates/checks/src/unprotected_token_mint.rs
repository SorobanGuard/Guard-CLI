use crate::util::{
    self, contractimpl_functions_excluding_test, env_param_name, pat_ident_name,
    receiver_chain_contains, receiver_chain_contains_storage,
};
use crate::{Check, Finding, Severity};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprMethodCall};

const CHECK_NAME: &str = "unprotected-token-mint";
const MINT_SEGMENTS: &[&str] = &["mint", "burn", "issue", "redeem"];
const MINT_EXACT_NAMES: &[&str] = &["create_tokens"];
const CLIENT_SINK_METHODS: &[&str] = &["mint", "burn", "clawback", "set_admin", "set_authorized"];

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
                let sensitive_line = first_storage_mutation_line(&method.block);
                let auth_line = first_valid_auth_line(method, &env_name, &address_names);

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
    if MINT_EXACT_NAMES.contains(&name) {
        return true;
    }
    name.split('_')
        .any(|segment| MINT_SEGMENTS.contains(&segment))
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
            let is_storage_mutation =
                matches!(name.as_str(), "set" | "remove" | "extend_ttl" | "bump" | "append")
                    && receiver_chain_contains_storage(&node.receiver);
            let is_client_sink = CLIENT_SINK_METHODS.contains(&name.as_str())
                && receiver_is_token_client(&node.receiver);
            if is_storage_mutation || is_client_sink {
                self.line = Some(node.span().start().line);
            }
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn receiver_is_token_client(receiver: &Expr) -> bool {
    let mut found = false;
    let mut v = ClientReceiverVisitor { found: &mut found };
    v.visit_expr(receiver);
    found
}

struct ClientReceiverVisitor<'a> {
    found: &'a mut bool,
}

impl<'ast> Visit<'ast> for ClientReceiverVisitor<'_> {
    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if *self.found {
            return;
        }
        let segments: Vec<String> = node
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if segments.iter().any(|s| s == "StellarAssetClient" || s == "Client")
            || segments.iter().any(|s| s.ends_with("Client"))
        {
            *self.found = true;
        }
        visit::visit_expr_path(self, node);
    }
}

fn first_valid_auth_line(
    method: &syn::ImplItemFn,
    env_name: &str,
    _address_names: &[String],
) -> Option<usize> {
    let mut scanner = AuthScanner::new(env_name.to_string(), _address_names.to_vec());
    scanner.visit_block(&method.block);
    scanner.first_valid_auth_line
}

struct AuthScanner {
    env_name: String,
    address_names: Vec<String>,
    admin_vars: std::collections::HashSet<String>,
    first_valid_auth_line: Option<usize>,
}

impl AuthScanner {
    fn new(env_name: String, address_names: Vec<String>) -> Self {
        Self {
            env_name,
            address_names,
            admin_vars: std::collections::HashSet::new(),
            first_valid_auth_line: None,
        }
    }
}

impl<'ast> Visit<'ast> for AuthScanner {
    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        if let syn::Stmt::Local(local) = node {
            if let Some(init) = &local.init {
                if receiver_chain_contains_storage(&init.expr)
                    && receiver_chain_contains(&init.expr, "get")
                {
                    if let Some(var_name) = pat_ident_name(&local.pat) {
                        if var_name.to_lowercase().contains("admin") || var_name.to_lowercase().contains("authority") {
                            self.admin_vars.insert(var_name);
                        }
                    }
                }
            }
        }
        visit::visit_stmt(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if self.first_valid_auth_line.is_none()
            && is_valid_auth_call(node, &self.env_name, &self.address_names, &self.admin_vars)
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
    fn flags_segment_based_mint_names() -> Result<(), syn::Error> {
        for fn_name in ["mint_to", "burn_from", "batch_mint", "admin_mint"] {
            let src = format!(
                r#"
#[contractimpl]
impl C {{
    pub fn {}(env: Env, to: Address, amount: i128) {{
        env.storage().persistent().set(&to, &amount);
    }}
}}
                "#,
                fn_name
            );
            let file = parse_file(&src)?;
            let check = UnprotectedTokenMintCheck;
            let findings = check.run(&file, &src);
            assert_eq!(findings.len(), 1, "expected finding for {}", fn_name);
            assert_eq!(findings[0].function_name, fn_name);
        }
        Ok(())
    }

    #[test]
    fn ignores_non_segment_mint_substrings() -> Result<(), syn::Error> {
        for fn_name in ["get_minted_total", "minter_count", "administer", "mintage"] {
            let src = format!(
                r#"
#[contractimpl]
impl C {{
    pub fn {}(env: Env, to: Address, amount: i128) {{
        env.storage().persistent().set(&to, &amount);
    }}
}}
                "#,
                fn_name
            );
            let file = parse_file(&src)?;
            let check = UnprotectedTokenMintCheck;
            let findings = check.run(&file, &src);
            assert!(findings.is_empty(), "unexpected finding for {}", fn_name);
        }
        Ok(())
    }

    #[test]
    fn flags_unprotected_sac_client_mint() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn mint_via_sac(env: Env, sac: Address, to: Address, amount: i128) {
        let c = token::StellarAssetClient::new(&env, &sac);
        c.mint(&to, &amount);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UnprotectedTokenMintCheck;
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].function_name, "mint_via_sac");
        Ok(())
    }

    #[test]
    fn passes_protected_sac_client_mint() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn mint_via_sac(env: Env, sac: Address, to: Address, amount: i128) {
        let admin: Address = env.storage().instance().get(&0).unwrap();
        admin.require_auth();
        let c = token::StellarAssetClient::new(&env, &sac);
        c.mint(&to, &amount);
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
