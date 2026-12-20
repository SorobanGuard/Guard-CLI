//! `hardcoded-token-decimals` check.
//!
//! Flags arithmetic that assumes a fixed number of decimals (e.g. `10_000_000`,
//! `10_i128.pow(7)`, `10i128.pow(18)`) for tokens the contract does not control.
//! SEP-41 tokens can declare any `decimals()`, so scaling with a hardcoded
//! factor breaks for 6- or 18-decimal tokens.

use crate::check::{Check, CheckContext, Finding, Severity};
use syn::visit::Visit;
use syn::{BinOp, Expr, ExprLit, ExprMethodCall, ItemFn, Lit};

/// Name of the check.
pub const NAME: &str = "hardcoded-token-decimals";

/// Check for hardcoded token decimal scaling in token-handling functions.
pub struct HardcodedTokenDecimalsCheck;

impl HardcodedTokenDecimalsCheck {
    /// Create a new instance of the check.
    pub fn new() -> Self {
        Self
    }
}

impl Default for HardcodedTokenDecimalsCheck {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for HardcodedTokenDecimalsCheck {
    fn name(&self) -> &str {
        NAME
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn description(&self) -> &str {
        "Arithmetic assumes a fixed number of token decimals for a token the contract does not control"
    }

    fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let mut findings = Vec::new();

        for item in &ctx.file.items {
            let syn::Item::Impl(item_impl) = item else {
                continue;
            };
            if !is_contract_impl(&item_impl.attrs) {
                continue;
            }
            for impl_item in &item_impl.items {
                let syn::ImplItem::Fn(method) = impl_item else {
                    continue;
                };
                if has_test_attr(&method.attrs) {
                    continue;
                }
                if let Some(finding) = analyze_function(&method.sig.ident.to_string(), &method.block) {
                    findings.push(finding);
                }
            }
        }

        // Also handle free functions annotated with `#[contractimpl]`-like
        // attributes, if any appear at module level.
        for item in &ctx.file.items {
            let syn::Item::Fn(func) = item else {
                continue;
            };
            if !is_contract_impl(&func.attrs) || has_test_attr(&func.attrs) {
                continue;
            }
            if let Some(finding) = analyze_function(&func.sig.ident.to_string(), &func.block) {
                findings.push(finding);
            }
        }

        findings
    }
}

fn is_contract_impl(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "contractimpl")
    })
}

fn has_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "test")
    })
}

fn analyze_function(name: &str, block: &syn::Block) -> Option<Finding> {
    let mut visitor = FunctionVisitor::default();
    visitor.visit_block(block);

    if !visitor.uses_token_client {
        return None;
    }
    if visitor.reads_decimals {
        return None;
    }
    if visitor.scale_literals.is_empty() {
        return None;
    }

    let literal = &visitor.scale_literals[0];
    Some(Finding {
        check: NAME.to_string(),
        severity: Severity::Medium,
        message: format!(
            "Function `{name}` scales token amounts with hardcoded decimal factor `{literal}` \
             but never reads `decimals()` from the token client. SEP-41 tokens can declare \
             any number of decimals; read `TokenClient::decimals()` and scale with it."
        ),
        file: None,
        line: None,
        column: None,
        suggestion: Some(
            "Read `TokenClient::decimals()` and compute the scale factor dynamically \
             (e.g. `10_i128.pow(decimals as u32)`) instead of hardcoding it."
                .to_string(),
        ),
    })
}

#[derive(Default)]
struct FunctionVisitor {
    uses_token_client: bool,
    reads_decimals: bool,
    scale_literals: Vec<String>,
    /// Names of local `const` bindings that resolve to a scale literal.
    scale_consts: Vec<String>,
    /// Whether we are currently inside a multiplication or division expression.
    in_mul_or_div: bool,
}

impl FunctionVisitor {
    fn is_scale_literal(&self, lit: &Lit) -> Option<String> {
        match lit {
            Lit::Int(int_lit) => {
                let value = int_lit.base10_parse::<u128>().ok()?;
                if is_scale_value(value) {
                    Some(int_lit.base10_digits().to_string())
                } else {
                    None
                }
            }
            Lit::Float(float_lit) => {
                let value = float_lit.base10_parse::<f64>().ok()?;
                if (value - 1e7).abs() < f64::EPSILON || (value - 1e18).abs() < f64::EPSILON {
                    Some(float_lit.base10_digits().to_string())
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

fn is_scale_value(value: u128) -> bool {
    // 10^7 (Stellar classic asset decimals) and 10^18 (common ERC-20 style).
    value == 10_000_000 || value == 1_000_000_000_000_000_000
}

impl<'ast> Visit<'ast> for FunctionVisitor {
    fn visit_expr(&mut self, expr: &'ast Expr) {
        match expr {
            Expr::Binary(bin) => {
                let is_mul_or_div = matches!(bin.op, BinOp::Mul(_) | BinOp::Div(_));
                let prev = self.in_mul_or_div;
                if is_mul_or_div {
                    self.in_mul_or_div = true;
                }
                syn::visit::visit_expr(self, expr);
                self.in_mul_or_div = prev;
            }
            Expr::Lit(lit_expr) => {
                if self.in_mul_or_div {
                    if let Some(text) = self.is_scale_literal(&lit_expr.lit) {
                        self.scale_literals.push(text);
                    }
                }
            }
            Expr::Path(path) => {
                if self.in_mul_or_div {
                    if let Some(ident) = path.path.get_ident() {
                        let name = ident.to_string();
                        if self.scale_consts.contains(&name) {
                            self.scale_literals.push(name);
                        }
                    }
                }
                syn::visit::visit_expr(self, expr);
            }
            Expr::MethodCall(method) => {
                self.visit_method_call(method);
            }
            Expr::Let(let_expr) => {
                // Track `const`-like bindings: `let scale = 10_000_000;`
                if let Some(init) = &let_expr.init {
                    if let Expr::Lit(lit_expr) = init.expr.as_ref() {
                        if let Some(text) = self.is_scale_literal(&lit_expr.lit) {
                            if let syn::Pat::Ident(pat_ident) = let_expr.pat.as_ref() {
                                let name = pat_ident.ident.to_string();
                                self.scale_consts.push(name);
                                // A const used later in mul/div will be recorded via Path.
                                let _ = text;
                            }
                        }
                    }
                }
                syn::visit::visit_expr(self, expr);
            }
            _ => syn::visit::visit_expr(self, expr),
        }
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        if let Expr::Lit(lit_expr) = item.expr.as_ref() {
            if self.is_scale_literal(&lit_expr.lit).is_some() {
                self.scale_consts.push(item.ident.to_string());
            }
        }
        syn::visit::visit_item_const(self, item);
    }

    fn visit_expr_method_call(&mut self, method: &'ast ExprMethodCall) {
        self.visit_method_call(method);
    }
}

impl FunctionVisitor {
    fn visit_method_call(&mut self, method: &ExprMethodCall) {
        let method_name = method.method.to_string();

        if method_name == "decimals" {
            self.reads_decimals = true;
        }

        // Detect `TokenClient::new(&env, &token)` style construction.
        if method_name == "new" {
            if let Expr::Path(path) = method.receiver.as_ref() {
                if let Some(seg) = path.path.segments.last() {
                    let ident = seg.ident.to_string();
                    if ident.contains("TokenClient") || ident.ends_with("Client") {
                        self.uses_token_client = true;
                    }
                }
            }
        }

        // Detect `token.transfer(...)`, `token.balance(...)`, etc. on a token client.
        if is_token_client_method(&method_name) {
            self.uses_token_client = true;
        }

        // Detect `10_i128.pow(7)` / `10i128.pow(18)`.
        if method_name == "pow" {
            if let Expr::Lit(lit_expr) = method.receiver.as_ref() {
                if let Lit::Int(int_lit) = &lit_expr.lit {
                    if int_lit.base10_parse::<u128>().ok() == Some(10) {
                        if let Some(arg) = method.args.first() {
                            if let Expr::Lit(arg_lit) = arg {
                                if let Lit::Int(exp_lit) = &arg_lit.lit {
                                    if let Ok(exp) = exp_lit.base10_parse::<u32>() {
                                        if exp == 7 || exp == 18 {
                                            if self.in_mul_or_div {
                                                self.scale_literals
                                                    .push(format!("10^{exp}"));
                                            } else {
                                                // `pow` itself is a scaling operation.
                                                self.scale_literals
                                                    .push(format!("10^{exp}"));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        syn::visit::visit_expr_method_call(self, method);
    }
}

fn is_token_client_method(name: &str) -> bool {
    matches!(
        name,
        "transfer"
            | "transfer_from"
            | "approve"
            | "allowance"
            | "balance"
            | "mint"
            | "burn"
            | "burn_from"
            | "decimals"
            | "name"
            | "symbol"
    )
}

/// Helper to allow `ItemFn` to be referenced without unused import warnings.
#[allow(dead_code)]
fn _unused(_: &ItemFn) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::CheckContext;

    fn run_check(source: &str) -> Vec<Finding> {
        let file = syn::parse_file(source).expect("valid Rust source");
        let ctx = CheckContext {
            file,
            path: None,
        };
        HardcodedTokenDecimalsCheck::new().run(&ctx)
    }

    #[test]
    fn flags_hardcoded_scale_with_token_client() {
        let source = r#"
            #[contractimpl]
            impl Contract {
                pub fn swap(env: Env, token: Address, amount: i128) -> i128 {
                    let client = TokenClient::new(&env, &token);
                    client.transfer(&env.current_contract_address(), &token, &(amount * 10_000_000));
                    amount * 10_000_000
                }
            }
        "#;
        let findings = run_check(source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].check, NAME);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn flags_pow_scale_with_token_client() {
        let source = r#"
            #[contractimpl]
            impl Contract {
                pub fn deposit(env: Env, token: Address, amount: i128) -> i128 {
                    let client = TokenClient::new(&env, &token);
                    let scaled = amount * 10_i128.pow(7);
                    client.transfer(&env.current_contract_address(), &token, &scaled);
                    scaled
                }
            }
        "#;
        let findings = run_check(source);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn flags_const_scale_with_token_client() {
        let source = r#"
            const SCALE: i128 = 10_000_000;

            #[contractimpl]
            impl Contract {
                pub fn deposit(env: Env, token: Address, amount: i128) -> i128 {
                    let client = TokenClient::new(&env, &token);
                    let scaled = amount * SCALE;
                    client.transfer(&env.current_contract_address(), &token, &scaled);
                    scaled
                }
            }
        "#;
        let findings = run_check(source);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn safe_when_decimals_is_read() {
        let source = r#"
            #[contractimpl]
            impl Contract {
                pub fn swap(env: Env, token: Address, amount: i128) -> i128 {
                    let client = TokenClient::new(&env, &token);
                    let decimals = client.decimals();
                    let scale = 10_i128.pow(decimals as u32);
                    let scaled = amount * scale;
                    client.transfer(&env.current_contract_address(), &token, &scaled);
                    scaled
                }
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_non_token_arithmetic() {
        let source = r#"
            #[contractimpl]
            impl Contract {
                pub fn compute(env: Env, x: i128) -> i128 {
                    x * 10_000_000
                }
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_test_functions() {
        let source = r#"
            #[contractimpl]
            impl Contract {
                #[test]
                fn test_swap(env: Env, token: Address, amount: i128) -> i128 {
                    let client = TokenClient::new(&env, &token);
                    client.transfer(&env.current_contract_address(), &token, &(amount * 10_000_000));
                    amount * 10_000_000
                }
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_scale_not_in_mul_or_div() {
        let source = r#"
            #[contractimpl]
            impl Contract {
                pub fn deposit(env: Env, token: Address, amount: i128) -> i128 {
                    let client = TokenClient::new(&env, &token);
                    let fee = 10_000_000;
                    client.transfer(&env.current_contract_address(), &token, &amount);
                    fee
                }
            }
        "#;
        let findings = run_check(source);
        assert!(findings.is_empty());
    }
}