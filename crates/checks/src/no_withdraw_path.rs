use crate::check::{Check, CheckContext, CheckMetadata, Confidence, Finding, Severity};
use crate::soroban::{ContractFunction, SorobanContract};
use crate::span::Span;
use syn::visit::Visit;

/// Whole-crate check: a contract that receives tokens but has no function that
/// can ever send them out.
///
/// Funds sent into a contract with no reachable outflow are locked permanently.
/// A typical cause is a refactor that removes `withdraw` / `claim` / `refund`,
/// or an escrow whose release function was never written.
pub struct NoWithdrawPathCheck;

impl NoWithdrawPathCheck {
    pub fn new() -> Self {
        Self
    }
}

impl Default for NoWithdrawPathCheck {
        fn default() -> Self {
            Self::new()
        }
}

impl Check for NoWithdrawPathCheck {
    fn metadata(&self) -> CheckMetadata {
        CheckMetadata {
            name: "no-withdraw-path",
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            description: "Contract receives tokens but has no function that can send them out",
            rule_url: Some("https://github.com/example/soroban-lint/blob/main/docs/checks.md#no-withdraw-path"),
        }
    }

    fn run(&self, ctx: &CheckContext) -> Vec<Finding> {
        let mut findings = Vec::new();

        for contract in ctx.contracts() {
            if let Some(finding) = check_contract(contract) {
                findings.push(finding);
            }
        }

        findings
    }
}

/// Analyze a single contract for token inflows without any outflow path.
fn check_contract(contract: &SorobanContract) -> Option<Finding> {
    let mut first_inflow: Option<(String, Span)> = None;
    let mut has_outflow = false;

    for func in contract.functions() {
        if func.is_test() {
            continue;
        }

        let analysis = analyze_function(func);

        if analysis.has_inflow && first_inflow.is_none() {
            first_inflow = Some((func.name().to_string(), func.span()));
        }

        if analysis.has_outflow {
            has_outflow = true;
        }
    }

    if has_outflow {
        return None;
    }

    let (name, span) = first_inflow?;

    Some(Finding {
        check: "no-withdraw-path",
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        message: format!(
            "Function `{}` transfers tokens into the contract, but no function in the contract can transfer tokens out; funds may be locked permanently",
            name
        ),
        span,
        rule_url: Some("https://github.com/example/soroban-lint/blob/main/docs/checks.md#no-withdraw-path"),
    })
}

#[derive(Default)]
struct FunctionAnalysis {
    has_inflow: bool,
    has_outflow: bool,
}

/// Walk a function body looking for token inflows and outflows.
fn analyze_function(func: &ContractFunction) -> FunctionAnalysis {
    let mut visitor = TokenFlowVisitor::default();
    visitor.visit_block(func.block());
    FunctionAnalysis {
        has_inflow: visitor.has_inflow,
        has_outflow: visitor.has_outflow,
    }
}

#[derive(Default)]
struct TokenFlowVisitor {
    has_inflow: bool,
    has_outflow: bool,
}

impl TokenFlowVisitor {
    /// Returns true if the expression refers to the current contract address.
    fn is_current_contract_address(expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::MethodCall(method) => {
                method.method == "current_contract_address"
            }
            syn::Expr::Reference(reference) => {
                Self::is_current_contract_address(&reference.expr)
            }
            syn::Expr::Paren(paren) => Self::is_current_contract_address(&paren.expr),
            syn::Expr::Group(group) => Self::is_current_contract_address(&group.expr),
            _ => false,
        }
    }

    /// Returns true if the expression is a call to `deployer()`.
    fn is_deployer_call(expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::MethodCall(method) => method.method == "deployer",
            syn::Expr::Call(call) => match &*call.func {
                syn::Expr::Path(path) => path
                    .path
                    .segments
                    .last()
                    .map(|seg| seg.ident == "deployer")
                    .unwrap_or(false),
                _ => false,
            },
            syn::Expr::Reference(reference) => Self::is_deployer_call(&reference.expr),
            syn::Expr::Paren(paren) => Self::is_deployer_call(&paren.expr),
            syn::Expr::Group(group) => Self::is_deployer_call(&group.expr),
            _ => false,
        }
    }

    /// Returns true if the expression is a call to a token `transfer`-like method.
    fn method_name(expr: &syn::Expr) -> Option<String> {
        match expr {
            syn::Expr::MethodCall(method) => Some(method.method.to_string()),
            syn::Expr::Call(call) => match &*call.func {
                syn::Expr::Path(path) => path
                    .path
                    .segments
                    .last()
                    .map(|seg| seg.ident.to_string()),
                _ => None,
            },
            _ => None,
        }
    }

    /// Extract the argument list of a call-like expression.
    fn call_args(expr: &syn::Expr) -> Option<Vec<&syn::Expr>> {
        match expr {
            syn::Expr::MethodCall(method) => Some(method.args.iter().collect()),
            syn::Expr::Call(call) => Some(call.args.iter().collect()),
            _ => None,
        }
    }

    fn inspect_call(&mut self, expr: &syn::Expr) {
        let Some(name) = Self::method_name(expr) else {
            return;
        };
        let Some(args) = Self::call_args(expr) else {
            return;
        };

        match name.as_str() {
            "transfer" => {
                // transfer(from, to, amount)
                if args.len() >= 2 {
                    let from = args[0];
                    let to = args[1];
                    if Self::is_current_contract_address(to) {
                        self.has_inflow = true;
                    }
                    if Self::is_current_contract_address(from) {
                        self.has_outflow = true;
                    }
                }
            }
            "transfer_from" => {
                // transfer_from(spender, from, to, amount)
                if args.len() >= 3 {
                    let to = args[2];
                    if Self::is_current_contract_address(to) {
                        self.has_inflow = true;
                    }
                }
            }
            "mint" | "burn" => {
                // SAC mint/burn-based redemption counts as an outflow path.
                self.has_outflow = true;
            }
            _ => {}
        }

        // `deployer()`-style payouts: a transfer whose recipient is `deployer()`.
        if name == "transfer" && args.len() >= 2 {
            if Self::is_deployer_call(args[1]) {
                self.has_outflow = true;
            }
        }
    }
}

impl<'ast> Visit<'ast> for TokenFlowVisitor {
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let expr = syn::Expr::MethodCall(node.clone());
        self.inspect_call(&expr);
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        let expr = syn::Expr::Call(node.clone());
        self.inspect_call(&expr);
        syn::visit::visit_expr_call(self, node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_contract(src: &str) -> SorobanContract {
        SorobanContract::parse(src).expect("contract should parse")
    }

    #[test]
    fn reports_inflow_without_outflow() {
        let src = r#"
            #[contractimpl]
            impl TokenReceiver {
                pub fn deposit(env: Env, token: Address, from: Address, amount: i128) {
                    let client = token::Client::new(&env, &token);
                    client.transfer(&from, &env.current_contract_address(), &amount);
                }
            }
        "#;
        let contract = make_contract(src);
        let finding = check_contract(&contract).expect("should report a finding");
        assert_eq!(finding.check, "no-withdraw-path");
        assert_eq!(finding.severity, Severity::Medium);
        assert_eq!(finding.confidence, Confidence::Medium);
        assert!(finding.message.contains("deposit"));
    }

    #[test]
    fn reports_transfer_from_inflow_without_outflow() {
        let src = r#"
            #[contractimpl]
            impl TokenReceiver {
                pub fn deposit(env: Env, token: Address, from: Address, amount: i128) {
                    let client = token::Client::new(&env, &token);
                    client.transfer_from(&env.current_contract_address(), &from, &env.current_contract_address(), &amount);
                }
            }
        "#;
        let contract = make_contract(src);
        assert!(check_contract(&contract).is_some());
    }

    #[test]
    fn safe_contract_with_withdraw_path() {
        let src = r#"
            #[contractimpl]
            impl Escrow {
                pub fn deposit(env: Env, token: Address, from: Address, amount: i128) {
                    let client = token::Client::new(&env, &token);
                    client.transfer(&from, &env.current_contract_address(), &amount);
                }

                pub fn withdraw(env: Env, token: Address, to: Address, amount: i128) {
                    let client = token::Client::new(&env, &token);
                    client.transfer(&env.current_contract_address(), &to, &amount);
                }
            }
        "#;
        let contract = make_contract(src);
        assert!(check_contract(&contract).is_none());
    }

    #[test]
    fn safe_contract_with_deployer_payout() {
        let src = r#"
            #[contractimpl]
            impl Escrow {
                pub fn deposit(env: Env, token: Address, from: Address, amount: i128) {
                    let client = token::Client::new(&env, &token);
                    client.transfer(&from, &env.current_contract_address(), &amount);
                }

                pub fn release(env: Env, token: Address, amount: i128) {
                    let client = token::Client::new(&env, &token);
                    client.transfer(&env.current_contract_address(), &Self::deployer(&env), &amount);
                }

                fn deployer(env: &Env) -> Address {
                    env.storage().instance().get(&DataKey::Deployer).unwrap()
                }
            }
        "#;
        let contract = make_contract(src);
        assert!(check_contract(&contract).is_none());
    }

    #[test]
    fn no_token_activity_is_not_reported() {
        let src = r#"
            #[contractimpl]
            impl Counter {
                pub fn increment(env: Env) -> u32 {
                    let mut count: u32 = env.storage().instance().get(&DataKey::Count).unwrap_or(0);
                    count += 1;
                    env.storage().instance().set(&DataKey::Count, &count);
                    count
                }
            }
        "#;
        let contract = make_contract(src);
        assert!(check_contract(&contract).is_none());
    }

    #[test]
    fn outflow_only_is_not_reported() {
        let src = r#"
            #[contractimpl]
            impl Faucet {
                pub fn send(env: Env, token: Address, to: Address, amount: i128) {
                    let client = token::Client::new(&env, &token);
                    client.transfer(&env.current_contract_address(), &to, &amount);
                }
            }
        "#;
        let contract = make_contract(src);
        assert!(check_contract(&contract).is_none());
    }

    #[test]
    fn reports_once_on_first_inflow_function() {
        let src = r#"
            #[contractimpl]
            impl TokenReceiver {
                pub fn deposit_one(env: Env, token: Address, from: Address, amount: i128) {
                    let client = token::Client::new(&env, &token);
                    client.transfer(&from, &env.current_contract_address(), &amount);
                }

                pub fn deposit_two(env: Env, token: Address, from: Address, amount: i128) {
                    let client = token::Client::new(&env, &token);
                    client.transfer(&from, &env.current_contract_address(), &amount);
                }
            }
        "#;
        let contract = make_contract(src);
        let finding = check_contract(&contract).expect("should report a finding");
        assert!(finding.message.contains("deposit_one"));
    }
}