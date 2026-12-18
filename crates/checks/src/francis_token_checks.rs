use crate::util::{contractimpl_functions_excluding_test, pat_ident_name, receiver_chain_contains_storage};
use crate::{Check, Finding, Severity};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{ExprMethodCall, File, FnArg};

fn finding(name: &str, severity: Severity, line: usize, function: &str, description: String, suggestion: &str) -> Finding {
    Finding { check_name: name.to_string(), severity, file_path: String::new(), line, function_name: function.to_string(), description, rule_url: Some(format!("https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#{name}")), suggestion: Some(suggestion.to_string()) }
}

pub struct TransferFromSpenderAuthCheck;
pub struct AllowanceDecrementCheck;
pub struct Sep41InterfaceMismatchCheck;
pub struct TtlExceedsNetworkMaxCheck;

impl Check for TransferFromSpenderAuthCheck {
    fn name(&self) -> &str { "transfer-from-missing-spender-auth" }
    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let name = method.sig.ident.to_string();
            if !matches!(name.as_str(), "transfer_from" | "burn_from" | "spend_allowance") { continue; }
            let spender = method.sig.inputs.iter().filter_map(|arg| match arg { FnArg::Typed(pat) => pat_ident_name(&pat.pat), _ => None }).find(|name| matches!(name.as_str(), "spender" | "operator" | "caller"));
            let Some(spender) = spender else { continue; };
            let mut scan = AuthNameScan { name: spender.clone(), found: false }; scan.visit_block(&method.block);
            if !scan.found { out.push(finding(self.name(), Severity::High, method.sig.fn_token.span().start().line, &name, format!("`{name}` does not authenticate the spender parameter `{spender}` before token state changes."), "Call `<spender>.require_auth()` before the first transfer or storage write.")); }
        }
        out
    }
}
struct AuthNameScan { name: String, found: bool }
impl<'ast> Visit<'ast> for AuthNameScan { fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) { if node.method == "require_auth" && format!("{:?}", node.receiver).contains(&self.name) { self.found = true; } visit::visit_expr_method_call(self, node); } }

impl Check for AllowanceDecrementCheck {
    fn name(&self) -> &str { "allowance-not-decremented" }
    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) { let name = method.sig.ident.to_string(); if !matches!(name.as_str(), "transfer_from" | "burn_from") { continue; } let mut scan = AllowanceScan::default(); scan.visit_block(&method.block); if scan.read && !scan.write { out.push(finding(self.name(), Severity::Medium, method.sig.fn_token.span().start().line, &name, "An allowance is read but no matching storage update or removal is visible after the transfer.".to_string(), "Persist the reduced allowance before returning from the transfer.")); } }
        out
    }
}
#[derive(Default)] struct AllowanceScan { read: bool, write: bool }
impl<'ast> Visit<'ast> for AllowanceScan { fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) { let text = format!("{:?}", node); if text.to_ascii_lowercase().contains("allowance") && node.method == "get" && receiver_chain_contains_storage(&node.receiver) { self.read = true; } if node.method == "set" || node.method == "remove" { self.write = true; } visit::visit_expr_method_call(self, node); } }

impl Check for Sep41InterfaceMismatchCheck {
    fn name(&self) -> &str { "sep41-interface-mismatch" }
    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let expected = [("balance", 2usize), ("transfer", 4), ("transfer_from", 5), ("approve", 5), ("allowance", 3), ("burn", 3), ("burn_from", 4), ("decimals", 1), ("name", 1), ("symbol", 1)];
        let methods = contractimpl_functions_excluding_test(file); let tokenish = expected.iter().filter(|(candidate, _)| methods.iter().any(|item| item.sig.ident == candidate)).count() >= 3; let mut out = Vec::new();
        if !tokenish { return out; }
        for method in methods { let name = method.sig.ident.to_string(); if let Some((_, count)) = expected.iter().find(|(candidate, _)| *candidate == name) { if method.sig.inputs.len() != *count { out.push(finding(self.name(), Severity::Low, method.sig.fn_token.span().start().line, &name, format!("SEP-41-shaped method `{name}` has {} parameters; expected {count}.", method.sig.inputs.len()), "Align the public signature with SEP-41 or document the intentional deviation.")); } } }
        out
    }
}

impl Check for TtlExceedsNetworkMaxCheck {
    fn name(&self) -> &str { "ttl-exceeds-network-max" }
    fn run(&self, file: &File, _source: &str) -> Vec<Finding> { let mut out = Vec::new(); for method in contractimpl_functions_excluding_test(file) { let mut scan = TtlScan { line: None }; scan.visit_block(&method.block); if let Some(line) = scan.line { out.push(finding(self.name(), Severity::Medium, line, &method.sig.ident.to_string(), "extend_ttl uses a literal above the documented network entry TTL limit.".to_string(), "Use a network-valid max_ttl_ledgers value or make the limit configurable.")); } } out }
}
struct TtlScan { line: Option<usize> }
impl<'ast> Visit<'ast> for TtlScan { fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) { if self.line.is_none() && node.method.to_string().starts_with("extend_ttl") && node.args.iter().any(|arg| { let text = format!("{:?}", arg); text.contains("u32::MAX") || text.contains("10000000") }) { self.line = Some(node.span().start().line); } visit::visit_expr_method_call(self, node); } }
