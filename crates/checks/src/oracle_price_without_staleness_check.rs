//! Oracle price without staleness check.
//!
//! Detects cross-contract calls that read a price (or oracle/rate value) and
//! consume the result without validating the returned timestamp against
//! `env.ledger().timestamp()`.

use crate::check::{Check, CheckContext, Finding, Severity};
use crate::xc_input::{
    collect_cross_contract_taint, is_price_like_name, CrossContractTaint,
};
use syn::visit::Visit;
use syn::{Expr, ExprCall, ExprMethodCall, File, ImplItem, Item, ItemImpl, Stmt};

pub const CHECK_NAME: &str = "oracle-price-without-staleness-check";
pub const RULE_URL: &str =
    "docs/checks.md#oracle-price-without-staleness-check-medium";

pub struct OraclePriceWithoutStalenessCheck;

impl Check for OraclePriceWithoutStalenessCheck {
    fn name(&self) -> &'static str {
        CHECK_NAME
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn rule_url(&self) -> &'static str {
        RULE_URL
    }

    fn check(&self, ctx: &CheckContext) -> Vec<Finding> {
        let mut findings = Vec::new();

        for file in &ctx.files {
            findings.extend(check_file(file, ctx));
        }

        findings
    }
}

fn check_file(file: &File, ctx: &CheckContext) -> Vec<Finding> {
    let mut findings = Vec::new();

    for item in &file.items {
        if let Item::Impl(item_impl) = item {
            if !is_contract_impl(item_impl) {
                continue;
            }
            findings.extend(check_contract_impl(item_impl, ctx));
        }
    }

    findings
}

fn is_contract_impl(item_impl: &ItemImpl) -> bool {
    item_impl.attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .map(|seg| seg.ident == "contractimpl")
            .unwrap_or(false)
    })
}

fn check_contract_impl(item_impl: &ItemImpl, ctx: &CheckContext) -> Vec<Finding> {
    let mut findings = Vec::new();

    for impl_item in &item_impl.items {
        let ImplItem::Fn(func) = impl_item else {
            continue;
        };

        let taint = collect_cross_contract_taint(&func.block);
        if taint.is_empty() {
            continue;
        }

        let price_taint: Vec<&CrossContractTaint> = taint
            .iter()
            .filter(|t| is_price_like_taint(t))
            .collect();

        if price_taint.is_empty() {
            continue;
        }

        let mut usage = TimestampUsageVisitor::default();
        usage.visit_block(&func.block);

        if usage.reads_timestamp_field || usage.compares_ledger_timestamp {
            continue;
        }

        let func_name = func.sig.ident.to_string();
        let line = func.sig.ident.span().start().line;

        findings.push(Finding {
            check_name: CHECK_NAME.to_string(),
            severity: Severity::Medium,
            message: format!(
                "Function `{}` consumes an oracle price from a cross-contract call without \
                 validating its timestamp against `env.ledger().timestamp()`.",
                func_name
            ),
            file: ctx.current_file_path().to_string(),
            line,
            column: func.sig.ident.span().start().column,
            rule_url: RULE_URL.to_string(),
            suggestion: Some(
                "Validate the returned timestamp against `env.ledger().timestamp()` \
                 (e.g. reject prices older than an acceptable staleness window) before \
                 using the price."
                    .to_string(),
            ),
        });
    }

    findings
}

fn is_price_like_taint(taint: &CrossContractTaint) -> bool {
    is_price_like_name(&taint.callee)
        || is_price_like_name(&taint.method)
        || is_price_like_name(&taint.binding)
}

#[derive(Default)]
struct TimestampUsageVisitor {
    reads_timestamp_field: bool,
    compares_ledger_timestamp: bool,
}

impl<'ast> Visit<'ast> for TimestampUsageVisitor {
    fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
        if let syn::Member::Named(ident) = &node.member {
            if ident == "timestamp" {
                self.reads_timestamp_field = true;
            }
        }
        syn::visit::visit_expr_field(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if node.method == "timestamp" {
            self.compares_ledger_timestamp = true;
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(path) = node.func.as_ref() {
            if path
                .path
                .segments
                .last()
                .map(|seg| seg.ident == "timestamp")
                .unwrap_or(false)
            {
                self.compares_ledger_timestamp = true;
            }
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        syn::visit::visit_stmt(self, node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::{Check, CheckContext};
    use syn::parse_file;

    fn run_check(source: &str) -> Vec<Finding> {
        let file = parse_file(source).expect("valid rust source");
        let ctx = CheckContext::for_test("src/lib.rs", vec![file]);
        OraclePriceWithoutStalenessCheck.check(&ctx)
    }

    #[test]
    fn reports_stale_unchecked_price_usage() {
        let source = r#"
            use soroban_sdk::{contractimpl, symbol_short, Address, Env};

            pub struct Contract;

            #[contractimpl]
            impl Contract {
                pub fn borrow(env: Env, oracle: Address, amount: i128) -> i128 {
                    let price: i128 = env
                        .invoke_contract(&oracle, &symbol_short!("price"), &());
                    amount * price
                }
            }
        "#;

        let findings = run_check(source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].check_name, CHECK_NAME);
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[0].rule_url, RULE_URL);
    }

    #[test]
    fn reports_client_style_price_usage_without_timestamp() {
        let source = r#"
            use soroban_sdk::{contractimpl, Address, Env};

            pub struct Contract;

            #[contractimpl]
            impl Contract {
                pub fn liquidate(env: Env, oracle: Address) -> i128 {
                    let client = OracleClient::new(&env, &oracle);
                    let price = client.lastprice();
                    price
                }
            }
        "#;

        let findings = run_check(source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].check_name, CHECK_NAME);
    }

    #[test]
    fn allows_price_usage_with_timestamp_validation() {
        let source = r#"
            use soroban_sdk::{contractimpl, symbol_short, Address, Env};

            pub struct Contract;

            #[contractimpl]
            impl Contract {
                pub fn borrow(env: Env, oracle: Address, amount: i128) -> i128 {
                    let (price, timestamp): (i128, u64) = env
                        .invoke_contract(&oracle, &symbol_short!("price"), &());
                    let now = env.ledger().timestamp();
                    if now - timestamp > 60 {
                        panic!("stale price");
                    }
                    amount * price
                }
            }
        "#;

        let findings = run_check(source);
        assert!(findings.is_empty());
    }

    #[test]
    fn allows_price_usage_with_timestamp_field_read() {
        let source = r#"
            use soroban_sdk::{contractimpl, Address, Env};

            pub struct Contract;

            #[contractimpl]
            impl Contract {
                pub fn swap(env: Env, oracle: Address) -> i128 {
                    let data = OracleClient::new(&env, &oracle).lastprice();
                    let _ts = data.timestamp;
                    data.price
                }
            }
        "#;

        let findings = run_check(source);
        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_non_oracle_cross_contract_calls() {
        let source = r#"
            use soroban_sdk::{contractimpl, symbol_short, Address, Env};

            pub struct Contract;

            #[contractimpl]
            impl Contract {
                pub fn transfer(env: Env, token: Address, amount: i128) -> i128 {
                    let balance: i128 = env
                        .invoke_contract(&token, &symbol_short!("balance"), &());
                    balance + amount
                }
            }
        "#;

        let findings = run_check(source);
        assert!(findings.is_empty());
    }
}