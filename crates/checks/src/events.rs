//! Detection of state-changing functions (storage writes) without event emission.

use crate::util::{
    contractimpl_functions_excluding_test, receiver_chain_contains_events,
    receiver_chain_contains_storage,
};
use crate::{Check, Finding, Severity};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, ExprMethodCall, File};

const CHECK_NAME: &str = "missing-event-emission";

/// Flags functions that write to storage but don't emit any events.
pub struct MissingEventEmissionCheck;

impl Check for MissingEventEmissionCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let mut scan = FuncBodyScan::default();
            scan.visit_block(&method.block);
            if !scan.storage_write || scan.event_emitted {
                continue;
            }
            let line = first_storage_write_line(&method.block)
                .unwrap_or_else(|| method.sig.ident.span().start().line);
            let fn_name = method.sig.ident.to_string();
            let symbol = suggested_symbol_expr(&fn_name);
            out.push(Finding {
                check_name: CHECK_NAME.to_string(),
                severity: Severity::Medium,
                file_path: String::new(),
                line,
                function_name: fn_name.clone(),
                description: format!(
                    "Method `{fn_name}` writes to storage but does not emit an event. Consider using \
                     `env.events().publish(…)` to allow off-chain indexers to track contract activity."
                ),
                rule_url: Some(
                    "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#missing-event-emission-medium"
                        .to_string(),
                ),
                suggestion: Some(format!(
                    "Add `env.events().publish(({symbol}, …), &payload)` \
                     after the storage write so off-chain indexers can track this state change."
                )),
            });
        }
        out
    }
}

fn is_storage_mutation_call(m: &ExprMethodCall) -> bool {
    let name = m.method.to_string();
    if !matches!(
        name.as_str(),
        "set" | "remove" | "extend_ttl" | "bump" | "append"
    ) {
        return false;
    }
    receiver_chain_contains_storage(&m.receiver)
}

fn is_event_publish_call(m: &ExprMethodCall) -> bool {
    m.method == "publish" && receiver_chain_contains_events(&m.receiver)
}

#[derive(Default)]
struct FuncBodyScan {
    storage_write: bool,
    event_emitted: bool,
}

impl<'ast> Visit<'ast> for FuncBodyScan {
    fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
        if is_storage_mutation_call(i) {
            self.storage_write = true;
        }
        if is_event_publish_call(i) {
            self.event_emitted = true;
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

/// `symbol_short!` accepts at most 9 characters; `Symbol::new` at most 32.
fn suggested_symbol_expr(name: &str) -> String {
    match name.chars().count() {
        0..=9 => format!("symbol_short!(\"{name}\")"),
        10..=32 => format!("Symbol::new(&env, \"{name}\")"),
        _ => "<event_name>".to_string(),
    }
}

fn first_storage_write_line(block: &Block) -> Option<usize> {
    let mut v = FirstStorageWrite { line: None };
    v.visit_block(block);
    v.line
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Check;
    use syn::parse_file;

    #[test]
    fn flags_storage_write_without_event() {
        let src = r#"
use soroban_sdk::{contractimpl, Symbol, Env};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn set_balance(env: Env, amount: i128) {
        env.storage().instance().set(&Symbol::new(&env, "bal"), &amount);
    }
}
"#;
        let file = parse_file(src).unwrap();
        let findings = MissingEventEmissionCheck.run(&file, src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn passes_with_event() {
        let src = r#"
use soroban_sdk::{contractimpl, Symbol, Env};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn set_balance(env: Env, amount: i128) {
        env.storage().instance().set(&Symbol::new(&env, "bal"), &amount);
        env.events().publish((Symbol::new(&env, "update_balance"), amount));
    }
}
"#;
        let file = parse_file(src).unwrap();
        let findings = MissingEventEmissionCheck.run(&file, src);
        assert!(findings.is_empty());
    }

    fn suggestion_for(name: &str) -> String {
        let src = format!(
            "use soroban_sdk::{{contractimpl, Env}}; pub struct C; #[contractimpl] impl C {{ \
             pub fn {name}(env: Env) {{ env.storage().instance().set(&1u32, &1u32); }} }}"
        );
        let file = parse_file(&src).unwrap();
        MissingEventEmissionCheck.run(&file, &src)[0]
            .suggestion
            .clone()
            .unwrap()
    }

    #[test]
    fn symbol_suggestion_follows_length_limits() {
        let s9 = suggestion_for(&"a".repeat(9));
        assert!(s9.contains("symbol_short!(\"aaaaaaaaa\")"), "{s9}");
        let s10 = suggestion_for(&"b".repeat(10));
        assert!(s10.contains("Symbol::new(&env, \"bbbbbbbbbb\")"), "{s10}");
        assert!(!s10.contains("symbol_short!"), "{s10}");
        let name32 = "c".repeat(32);
        let s32 = suggestion_for(&name32);
        assert!(
            s32.contains(&format!("Symbol::new(&env, \"{name32}\")")),
            "{s32}"
        );
        assert!(!s32.contains("symbol_short!"), "{s32}");
        let s33 = suggestion_for(&"d".repeat(33));
        assert!(s33.contains("<event_name>"), "{s33}");
        assert!(
            !s33.contains("symbol_short!") && !s33.contains("Symbol::new"),
            "{s33}"
        );
    }
}
