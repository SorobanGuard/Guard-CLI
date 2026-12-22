use crate::{Check, Finding, Severity};
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprMethodCall};


const CHECK_NAME: &str = "unchecked-token-amount";
const TRANSFER_METHODS: &[&str] = &["transfer", "transfer_from", "xfer", "mint"];

pub struct UncheckedTokenAmountCheck;

impl Check for UncheckedTokenAmountCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &syn::File, _source: &str) -> Vec<Finding> {
        let mut visitor = TokenAmountVisitor::default();
        visit::visit_file(&mut visitor, file);
        visitor.findings
    }
}

#[derive(Default)]
struct TokenAmountVisitor {
    findings: Vec<Finding>,
    current_block: Option<Box<Block>>,
    current_function: String,
}

impl<'ast> Visit<'ast> for TokenAmountVisitor {
    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let prev = std::mem::replace(&mut self.current_function, node.sig.ident.to_string());
        let prev_block = self.current_block.replace(Box::new(node.block.clone()));
        visit::visit_impl_item_fn(self, node);
        self.current_block = prev_block;
        self.current_function = prev;
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method_name = node.method.to_string();
        if let Some(amount_index) = amount_arg_index(&method_name) {
            if let Some(ref block) = self.current_block {
                let amount_ident = node
                    .args
                    .iter()
                    .nth(amount_index)
                    .and_then(extract_ident);
                let guarded = match amount_ident {
                    Some(ident) => has_amount_guard(block, &ident),
                    None => false,
                };
                if !guarded {
                    self.findings.push(Finding {
                        check_name: CHECK_NAME.to_string(),
                        severity: Severity::Medium,
                        file_path: String::new(),
                        line: node.method.span().start().line,
                        function_name: self.current_function.clone(),
                        description:
                            "Token transfer amount is not validated to be greater than zero"
                                .to_string(),
                        rule_url: Some(
                            "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#unchecked-token-amount-medium"
                                .to_string(),
                        ),
                        suggestion: Some(
                            "Validate amount > 0 before transfer call".to_string(),
                        ),
                    });
                }
            }
        }
        visit::visit_expr_method_call(self, node);
    }
}

/// Returns the positional index of the amount argument for a known token method,
/// or `None` if the method name is not an exact match.
fn amount_arg_index(method_name: &str) -> Option<usize> {
    match method_name {
        "transfer" => Some(2),
        "transfer_from" => Some(3),
        "xfer" => Some(2),
        "mint" => Some(1),
        _ => None,
    }
}

/// Extracts the identifier from an expression, unwrapping references and parens.
fn extract_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Reference(r) => extract_ident(&r.expr),
        Expr::Paren(p) => extract_ident(&p.expr),
        Expr::Path(p) => p.path.get_ident().map(|i| i.to_string()),
        _ => None,
    }
}

fn has_amount_guard(block: &Block, amount_ident: &str) -> bool {
    let mut visitor = AmountGuardVisitor {
        amount_ident: amount_ident.to_string(),
        found_guard: false,
    };
    visit::visit_block(&mut visitor, block);
    visitor.found_guard
}

struct AmountGuardVisitor {
    amount_ident: String,
    found_guard: bool,
}

impl<'ast> Visit<'ast> for AmountGuardVisitor {
    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if let Expr::Path(left) = &*node.left {
            if let Some(ident) = left.path.get_ident() {
                if ident == self.amount_ident
                    && matches!(
                        node.op,
                        syn::BinOp::Gt(_) | syn::BinOp::Ge(_) | syn::BinOp::Lt(_) | syn::BinOp::Le(_)
                    )
                {
                    self.found_guard = true;
                }
            }
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        let cond_text = format!("{:?}", node.cond);
        if cond_text.contains(&self.amount_ident) {
            self.found_guard = true;
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // Only treat assertion/requirement-style macros as guards.
        // Logging, event-emission, or other macros that happen to mention
        // the amount must NOT suppress the finding.
        let macro_name = node
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        let is_assert_like = matches!(
            macro_name.as_str(),
            "assert"
                | "assert_eq"
                | "assert_ne"
                | "require"
                | "ensure"
                | "panic_if"
                | "check"
        );
        if is_assert_like {
            use quote::ToTokens;
            let macro_text = node.tokens.to_token_stream().to_string();
            if macro_text.contains(&self.amount_ident) {
                self.found_guard = true;
            }
        }
        visit::visit_macro(self, node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_file;

    #[test]
    fn flags_unchecked_transfer() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn send_tokens(token: Address, to: Address, amount: u128) {
        let client = token::Client::new(&env, &token);
        client.transfer(&to, &amount);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UncheckedTokenAmountCheck;
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        Ok(())
    }

    #[test]
    fn does_not_flag_guarded_transfer() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn send_tokens(token: Address, to: Address, amount: u128) {
        if amount > 0 {
            let client = token::Client::new(&env, &token);
            client.transfer(&to, &amount);
        }
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UncheckedTokenAmountCheck;
        let findings = check.run(&file, src);
        assert!(findings.is_empty());
        Ok(())
    }

    /// A log macro that mentions "amount" must NOT suppress the finding.
    #[test]
    fn flags_transfer_with_only_log_macro_mentioning_amount() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn send_tokens(env: Env, token: Address, to: Address, amount: u128) {
        log!(&env, "amount sent: {}", amount);
        let client = token::Client::new(&env, &token);
        client.transfer(&to, &amount);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UncheckedTokenAmountCheck;
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1, "log! macro mentioning amount must not suppress finding");
        Ok(())
    }

    /// An assert! macro that references amount IS a guard and must suppress the finding.
    #[test]
    fn does_not_flag_transfer_guarded_by_assert_macro() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn send_tokens(env: Env, token: Address, to: Address, amount: u128) {
        assert!(amount > 0, "amount must be positive");
        let client = token::Client::new(&env, &token);
        client.transfer(&to, &amount);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UncheckedTokenAmountCheck;
        let findings = check.run(&file, src);
        assert!(findings.is_empty(), "assert!(amount > 0) should suppress finding");
        Ok(())
    }

    /// Guard on a differently-named amount parameter must suppress the finding.
    #[test]
    fn does_not_flag_guarded_transfer_with_custom_param_name() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn pay(env: Env, tok: Address, from: Address, to: Address, value: i128) {
        from.require_auth();
        if value <= 0 { panic!("bad value"); }
        let t = token::Client::new(&env, &tok);
        t.transfer(&from, &to, &value);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UncheckedTokenAmountCheck;
        let findings = check.run(&file, src);
        assert!(findings.is_empty(), "guard on `value` should suppress finding");
        Ok(())
    }

    /// A guard on a different variable must not silence the finding.
    #[test]
    fn flags_transfer_with_mismatched_guard() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn pay(env: Env, tok: Address, from: Address, to: Address, value: i128) {
        let other = 1i128;
        if other > 0 { }
        let t = token::Client::new(&env, &tok);
        t.transfer(&from, &to, &value);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UncheckedTokenAmountCheck;
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1, "guard on unrelated variable must not suppress finding");
        Ok(())
    }

    /// Methods merely containing "transfer" (e.g. transfer_ownership) must not be flagged.
    #[test]
    fn does_not_flag_transfer_ownership() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn change_owner(env: Env, vault: Address, owner: Address) {
        VaultClient::new(&env, &vault).transfer_ownership(&owner);
    }
}
        "#;
        let file = parse_file(src)?;
        let check = UncheckedTokenAmountCheck;
        let findings = check.run(&file, src);
        assert!(findings.is_empty(), "transfer_ownership must not be flagged");
        Ok(())
    }
}
