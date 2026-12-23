//! Detection of colliding symbol keys (`symbol_short!("...")` / `Symbol::new`)
//! within the same impl block.
//!
//! A *collision* is one key string reached through two different sources: two
//! named constants bound to the same literal, a named constant and an inline
//! literal, or the same inline literal written in two different functions.
//! Reusing one source is not a collision: reading and then writing a slot with
//! the same `symbol_short!("key")` inside one function, or using the same
//! `const` key twice, refers to the same storage entry on purpose.
//!
//! Two unrelated `#[contractimpl]` blocks in the same file that happen to reuse
//! the same key name are **not** flagged — each impl block is checked in
//! isolation because different contracts have separate storage namespaces.

use crate::{Check, Finding, RelatedLocation, Severity};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{File, Lit, Macro};

const CHECK_NAME: &str = "symbol-key-collision";

/// One use of a key: (column, line, enclosing function for the report, source).
///
/// `source` identifies *where the key's value comes from*: `const NAME` for a
/// named constant, otherwise `fn NAME` (or `module level`) for an inline
/// literal. Occurrences that share a source are the same key on purpose.
type Occurrence = (usize, usize, String, String);
type KeyMap = std::collections::HashMap<String, Vec<Occurrence>>;

/// Detect duplicate `symbol_short!` / `Symbol::new` literals within the same
/// `impl` block.  Two independent `#[contractimpl]` blocks (different
/// contracts, different storage namespaces) reusing the same key name are **not**
/// flagged.
pub struct SymbolKeyCollisionCheck;

impl Check for SymbolKeyCollisionCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut str_consts = std::collections::HashMap::new();
        collect_str_consts(&file.items, &mut str_consts);

        // Visit each top-level impl block independently so that two unrelated
        // `#[contractimpl]` blocks (different contracts, different storage
        // namespaces) reusing the same key name do not produce a false positive.
        // Module-level `const` declarations (outside any impl) are still
        // checked as a single group.
        let mut module_level_keys: KeyMap = KeyMap::new();

        for item in &file.items {
            match item {
                syn::Item::Impl(impl_block) => {
                    // Each impl block gets its own key map.
                    let mut impl_keys: KeyMap = KeyMap::new();
                    let mut visitor = SymbolKeyVisitor {
                        symbol_keys: &mut impl_keys,
                        str_consts: &str_consts,
                        current_function: String::new(),
                    };
                    visitor.visit_item_impl(impl_block);
                    emit_findings(&impl_keys, &mut findings);
                }
                // Collect module-level symbol keys (const initialisers, free functions, etc.)
                other => {
                    let mut visitor = SymbolKeyVisitor {
                        symbol_keys: &mut module_level_keys,
                        str_consts: &str_consts,
                        current_function: String::new(),
                    };
                    visitor.visit_item(other);
                }
            }
        }
        emit_findings(&module_level_keys, &mut findings);

        findings
    }
}

fn emit_findings(symbol_keys: &KeyMap, findings: &mut Vec<Finding>) {
    for (key, positions) in symbol_keys {
        // Keep the first occurrence of each distinct source, in source order.
        // Repeats from the same source are the same key on purpose.
        let mut ordered: Vec<&Occurrence> = positions.iter().collect();
        ordered.sort_by_key(|(col, line, _, _)| (*line, *col));
        let mut seen_sources = std::collections::HashSet::new();
        let distinct: Vec<&Occurrence> = ordered
            .into_iter()
            .filter(|(_, _, _, source)| seen_sources.insert(source.as_str()))
            .collect();
        if distinct.len() > 1 {
            // The first distinct use is the key's established line; every later use
            // of the same value points back at it.
            let first_use_line = distinct[0].1;
            for (_pos, line, fn_name, _) in distinct.iter().skip(1) {
                let loc = if fn_name.is_empty() {
                    "module level".to_string()
                } else {
                    fn_name.clone()
                };
                findings.push(Finding {
                    check_name: CHECK_NAME.to_string(),
                    severity: Severity::Medium,
                    file_path: String::new(),
                    line: *line,
                    function_name: loc,
                    description: format!(
                        "Duplicate symbol key `{key}` already used on line {first_use_line}"
                    ),
                    rule_url: Some(
                        "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#symbol-key-collision-medium"
                            .to_string(),
                    ),
                    suggestion: Some(format!(
                        "Rename one of the duplicate `symbol_short!(\"{key}\")` / \
                         `Symbol::new(…, \"{key}\")` usages to a unique key to avoid \
                         accidental storage slot collisions."
                    )),
                    related: vec![RelatedLocation::new(
                        first_use_line,
                        format!("key `{key}` first used here"),
                    )],
                });
            }
        }
    }
}

struct SymbolKeyVisitor<'a> {
    symbol_keys: &'a mut KeyMap,
    /// `const NAME: &str = "..."` declarations, so `Symbol::new(env, NAME)` can be
    /// resolved to its literal key and compared against `symbol_short!` literals.
    str_consts: &'a std::collections::HashMap<String, String>,
    current_function: String,
}

/// Extract the value of a string-literal expression (`"foo"`).
fn str_lit_value(expr: &syn::Expr) -> Option<String> {
    if let syn::Expr::Lit(lit) = expr {
        if let Lit::Str(s) = &lit.lit {
            return Some(s.value());
        }
    }
    None
}

/// Collect `const NAME: &str = "..."` declarations (module level and nested modules).
fn collect_str_consts(items: &[syn::Item], out: &mut std::collections::HashMap<String, String>) {
    for item in items {
        match item {
            syn::Item::Const(c) => {
                if let Some(v) = str_lit_value(&c.expr) {
                    out.insert(c.ident.to_string(), v);
                }
            }
            syn::Item::Mod(m) => {
                if let Some((_, nested)) = &m.content {
                    collect_str_consts(nested, out);
                }
            }
            _ => {}
        }
    }
}

impl SymbolKeyVisitor<'_> {
    /// Source label for an inline literal at the current position.
    fn inline_source(&self) -> String {
        if self.current_function.starts_with("const ") {
            // `const NAME: Symbol = symbol_short!("...")` — the constant is the source.
            self.current_function.clone()
        } else if self.current_function.is_empty() {
            "module level".to_string()
        } else {
            format!("fn {}", self.current_function)
        }
    }
}

impl<'ast, 'a> Visit<'ast> for SymbolKeyVisitor<'a> {
    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let prev = std::mem::replace(&mut self.current_function, node.sig.ident.to_string());
        visit::visit_impl_item_fn(self, node);
        self.current_function = prev;
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        let prev = std::mem::replace(&mut self.current_function, format!("const {}", node.ident));
        visit::visit_item_const(self, node);
        self.current_function = prev;
    }

    fn visit_macro(&mut self, m: &'ast Macro) {
        if let Some(last_segment) = m.path.segments.last() {
            if last_segment.ident == "symbol_short" {
                let tokens = m.tokens.clone();
                if let Ok(Lit::Str(s)) = syn::parse2::<Lit>(tokens) {
                    let key = s.value();
                    let span = m.span().start();
                    let pos = span.column;
                    let line = span.line;
                    let source = self.inline_source();
                    self.symbol_keys.entry(key).or_default().push((
                        pos,
                        line,
                        self.current_function.clone(),
                        source,
                    ));
                }
            }
        }
        visit::visit_macro(self, m);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(p) = &*node.func {
            let segments: Vec<_> = p.path.segments.iter().collect();
            if segments.len() >= 2 {
                let last = segments[segments.len() - 1].ident.to_string();
                let prev = segments[segments.len() - 2].ident.to_string();
                if last == "new" && prev == "Symbol" {
                    let key = match node.args.iter().nth(1) {
                        Some(syn::Expr::Lit(expr_lit)) => match &expr_lit.lit {
                            Lit::Str(s) => Some((s.value(), self.inline_source())),
                            _ => None,
                        },
                        // A named `const` key — the idiomatic way to declare keys.
                        // The constant itself is the source, so using it twice is
                        // not a collision; a second constant with the same value is.
                        Some(syn::Expr::Path(p)) => p.path.get_ident().and_then(|id| {
                            let name = id.to_string();
                            self.str_consts
                                .get(&name)
                                .map(|v| (v.clone(), format!("const {name}")))
                        }),
                        _ => None,
                    };
                    if let Some((key, source)) = key {
                        let span = node.span().start();
                        self.symbol_keys.entry(key).or_default().push((
                            span.column,
                            span.line,
                            self.current_function.clone(),
                            source,
                        ));
                    }
                }
            }
        }
        visit::visit_expr_call(self, node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Check;
    use syn::parse_file;

    /// Issues #448 / #734: reading and later writing one entry with the same
    /// literal inside a function is required usage, not a collision.
    #[test]
    fn same_key_reused_within_one_function_is_not_a_collision() {
        let src = r#"
use soroban_sdk::{contractimpl, symbol_short, Env};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn bump(env: Env) {
        let n: u32 = env.storage().instance().get(&symbol_short!("count")).unwrap_or(0);
        env.storage().instance().set(&symbol_short!("count"), &(n + 1));
    }
}
"#;
        let file = parse_file(src).unwrap();
        let findings = SymbolKeyCollisionCheck.run(&file, src);
        assert!(
            findings.is_empty(),
            "reusing one key inside a function must not be flagged; got: {findings:#?}"
        );
    }

    /// Two *different* named constants bound to the same literal inside one impl
    /// block are the canonical collision #448 asks the check to keep.
    #[test]
    fn detects_two_named_constants_bound_to_the_same_literal() {
        let src = r#"
use soroban_sdk::{contractimpl, Symbol, Env};

const BALANCE: &str = "bal";
const BALLOT: &str = "bal";

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn foo(env: Env) {
        let a = Symbol::new(&env, BALANCE);
        let b = Symbol::new(&env, BALLOT);
        let _ = (a, b);
    }
}
"#;
        let file = parse_file(src).unwrap();
        let findings = SymbolKeyCollisionCheck.run(&file, src);
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[0].function_name, "foo");
        assert!(
            findings[0].description.contains("`bal`"),
            "{}",
            findings[0].description
        );
    }

    #[test]
    fn ignores_unique_symbol_keys() {
        let src = r#"
use soroban_sdk::{contractimpl, symbol_short, Symbol, Env};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn foo(env: Env) {
        let k1 = symbol_short!("key1");
        let k2 = symbol_short!("key2");
    }
}
"#;
        let file = parse_file(src).unwrap();
        let findings = SymbolKeyCollisionCheck.run(&file, src);
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_const_key_colliding_with_symbol_short_literal() {
        let src = r#"
use soroban_sdk::{contractimpl, symbol_short, Symbol, Env};

const BAL: &str = "bal";

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn foo(env: Env) {
        let a = symbol_short!("bal");
        let b = Symbol::new(&env, BAL);
    }
}
"#;
        let file = parse_file(src).unwrap();
        let findings = SymbolKeyCollisionCheck.run(&file, src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn detects_module_level_const_collisions() {
        // Compilable, idiomatic module-level `Symbol` constants using `symbol_short!` —
        // `Symbol::new(&env, "...")` cannot appear in a `const` initializer since `env` does
        // not exist at module scope, so this fixture no longer references an undefined `env`.
        let src = r#"
use soroban_sdk::{symbol_short, Symbol};

const BALANCE_KEY: Symbol = symbol_short!("bal");
const OLD_ADMIN_KEY: Symbol = symbol_short!("bal");
"#;
        let file = parse_file(src).unwrap();
        let findings = SymbolKeyCollisionCheck.run(&file, src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[0].function_name, "const OLD_ADMIN_KEY");
    }

    /// Issue #616 / #735: `Symbol::new(&env, CONST)` is resolved to the
    /// constant's value (the former "known gap" is closed). Using the *same*
    /// constant twice is one key on purpose, so it is not a collision.
    #[test]
    fn symbol_new_reusing_one_shared_const_is_not_a_collision() {
        let src = r#"
use soroban_sdk::{contractimpl, Symbol, Env};

const OLD_ADMIN_KEY: &str = "bal";

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn foo(env: Env) {
        let k1 = Symbol::new(&env, OLD_ADMIN_KEY);
        let k2 = Symbol::new(&env, OLD_ADMIN_KEY);
        let _ = (k1, k2);
    }
}
"#;
        let file = parse_file(src).unwrap();
        let findings = SymbolKeyCollisionCheck.run(&file, src);
        assert!(findings.is_empty(), "{findings:#?}");
    }

    /// Issue #616 / #735: the shared constant is resolved, so it collides with an
    /// inline literal of the same value in another function of the same impl.
    #[test]
    fn detects_symbol_new_collision_via_shared_const() {
        let src = r#"
use soroban_sdk::{contractimpl, symbol_short, Symbol, Env};

const OLD_ADMIN_KEY: &str = "bal";

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn balance(env: Env) {
        let k = symbol_short!("bal");
        let _ = k;
    }
    pub fn old_admin(env: Env) {
        let k = Symbol::new(&env, OLD_ADMIN_KEY);
        let _ = k;
    }
}
"#;
        let file = parse_file(src).unwrap();
        let findings = SymbolKeyCollisionCheck.run(&file, src);
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert_eq!(findings[0].function_name, "old_admin");
        assert_eq!(findings[0].line, 15);
        // Issue #1260: the wording names the line, not a column position, and the
        // first use of the key is attached as a related location.
        assert_eq!(
            findings[0].description,
            "Duplicate symbol key `bal` already used on line 11"
        );
        assert_eq!(findings[0].related.len(), 1, "{findings:#?}");
        assert_eq!(findings[0].related[0].line, 11);
        assert_eq!(findings[0].related[0].message, "key `bal` first used here");
    }

    /// Regression test for issue #695: two *unrelated* `#[contractimpl]` blocks in the same
    /// file that each independently use `symbol_short!("bal")` for their own contract's
    /// storage namespace should produce **no** finding — different contracts have different
    /// storage namespaces, so the same key name is not a collision.
    #[test]
    fn no_false_positive_for_unrelated_impl_blocks_sharing_key_name() {
        let src = r#"
use soroban_sdk::{contractimpl, symbol_short, Env};

pub struct ContractA;
pub struct ContractB;

#[contractimpl]
impl ContractA {
    pub fn get_balance(env: Env) -> i128 {
        env.storage().instance().get(&symbol_short!("bal")).unwrap_or(0)
    }
}

#[contractimpl]
impl ContractB {
    pub fn get_balance(env: Env) -> i128 {
        env.storage().instance().get(&symbol_short!("bal")).unwrap_or(0)
    }
}
"#;
        let file = parse_file(src).unwrap();
        let findings = SymbolKeyCollisionCheck.run(&file, src);
        assert!(
            findings.is_empty(),
            "two unrelated #[contractimpl] blocks reusing the same key name in separate \
             storage namespaces should not be flagged as a collision; got: {findings:#?}"
        );
    }

    /// Confirm that a *true* collision within a single impl block is still detected
    /// after the per-impl scoping change.
    #[test]
    fn still_detects_collision_within_single_impl_block() {
        let src = r#"
use soroban_sdk::{contractimpl, symbol_short, Env};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn foo(env: Env) {
        let _ = env.storage().instance().get::<_, i128>(&symbol_short!("bal")).unwrap_or(0);
    }
    pub fn bar(env: Env) {
        let _ = env.storage().instance().get::<_, i128>(&symbol_short!("bal")).unwrap_or(0);
    }
}
"#;
        let file = parse_file(src).unwrap();
        let findings = SymbolKeyCollisionCheck.run(&file, src);
        assert_eq!(
            findings.len(),
            1,
            "duplicate key within the same impl block should still be flagged; got: {findings:#?}"
        );
    }
}
