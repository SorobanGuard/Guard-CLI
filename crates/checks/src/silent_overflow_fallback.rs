use crate::util::contractimpl_functions_excluding_test;
use crate::{Check, Finding, Severity};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, ExprMethodCall, File};

const CHECK_NAME: &str = "silent-overflow-fallback";

pub struct SilentOverflowFallbackCheck;

impl Check for SilentOverflowFallbackCheck {
    fn name(&self) -> &str { CHECK_NAME }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let mut visitor = FallbackVisitor { function_name: method.sig.ident.to_string(), findings: &mut findings };
            visitor.visit_block(&method.block);
        }
        findings
    }
}

struct FallbackVisitor<'a> { function_name: String, findings: &'a mut Vec<Finding> }

impl<'ast> Visit<'ast> for FallbackVisitor<'_> {
    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if matches!(node.method.to_string().as_str(), "unwrap_or" | "unwrap_or_default" | "unwrap_or_else" | "ok") && is_checked_arithmetic(&node.receiver) {
            self.findings.push(Finding {
                check_name: CHECK_NAME.to_string(), severity: Severity::Medium, file_path: String::new(),
                line: node.span().start().line, function_name: self.function_name.clone(),
                description: "A checked arithmetic result is converted into a fallback value, which can silently continue after overflow.".to_string(),
                rule_url: Some("https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#silent-overflow-fallback-medium".to_string()),
                suggestion: Some("Return an overflow error or use a deliberately diverging failure path instead of continuing with a fallback value.".to_string()),
            });
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn is_checked_arithmetic(expr: &Expr) -> bool {
    matches!(expr, Expr::MethodCall(call) if call.method.to_string().starts_with("checked_"))
}
