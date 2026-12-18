use crate::util::contractimpl_functions_excluding_test;
use crate::{Check, Finding, Severity};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{ExprMethodCall, File, FnArg, Pat, Type};

fn finding(name: &str, severity: Severity, line: usize, function: &str, description: String, suggestion: &str) -> Finding {
    Finding { check_name: name.to_string(), severity, file_path: String::new(), line, function_name: function.to_string(), description, rule_url: Some(format!("https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#{name}")), suggestion: Some(suggestion.to_string()) }
}

pub struct AddressFromStringOnInputCheck;
pub struct EventMissingTopicNameCheck;

impl Check for AddressFromStringOnInputCheck {
    fn name(&self) -> &str { "address-from-string-on-input" }
    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let inputs: Vec<String> = method.sig.inputs.iter().filter_map(|arg| match arg { FnArg::Typed(typed) => { let is_text = matches!(&*typed.ty, Type::Path(path) if path.path.segments.last().is_some_and(|segment| matches!(segment.ident.to_string().as_str(), "String" | "Bytes"))) || matches!(&*typed.ty, Type::Reference(reference) if matches!(&*reference.elem, Type::Path(path) if path.path.segments.last().is_some_and(|segment| segment.ident == "str"))); if is_text { match &*typed.pat { Pat::Ident(pat) => Some(pat.ident.to_string()), _ => None } } else { None } }, _ => None }).collect();
            let mut scan = AddressParseScan { inputs, line: None }; scan.visit_block(&method.block);
            if let Some(line) = scan.line { out.push(finding(self.name(), Severity::Medium, line, &method.sig.ident.to_string(), "Address parsing is performed directly on caller-controlled text and can trap on malformed input.".to_string(), "Accept a typed `Address` parameter instead of parsing a caller-provided string.")); }
        }
        out
    }
}
struct AddressParseScan { inputs: Vec<String>, line: Option<usize> }
impl<'ast> Visit<'ast> for AddressParseScan { fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) { let text = format!("{:?}", node.func); let args = format!("{:?}", node.args); if (text.contains("from_string") || text.contains("from_str")) && self.inputs.iter().any(|input| args.contains(input)) { self.line = Some(node.span().start().line); } visit::visit_expr_call(self, node); } }

impl Check for EventMissingTopicNameCheck {
    fn name(&self) -> &str { "event-missing-topic-name" }
    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) { let mut scan = EventScan { line: None }; scan.visit_block(&method.block); if let Some(line) = scan.line { out.push(finding(self.name(), Severity::Low, line, &method.sig.ident.to_string(), "Event publication does not expose a leading symbolic topic name for indexers.".to_string(), "Publish a `Symbol` as the first topic or use a contract event type.")); } }
        out
    }
}
struct EventScan { line: Option<usize> }
impl<'ast> Visit<'ast> for EventScan { fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) { if self.line.is_none() && node.method == "publish" { let first = node.args.first().map(|arg| format!("{:?}", arg)).unwrap_or_default(); if first == "Tuple" || first == "Unit" || (!first.contains("symbol_short") && !first.contains("Symbol")) { self.line = Some(node.span().start().line); } } visit::visit_expr_method_call(self, node); } }
