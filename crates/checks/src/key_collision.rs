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
//! Only symbols that reach the key argument of a storage call (directly, inside
//! a tuple key, or through a `let` / `const` binding) are recorded. Symbols used
//! only as event topics, `invoke_contract` function names, or plain values are
//! ignored.
//!
//! Two unrelated `#[contractimpl]` blocks in the same file that happen to reuse
//! the same key name are **not** flagged — each impl block is checked in
//! isolation because different contracts have separate storage namespaces.
//! The same applies to impl blocks nested inside inline `mod` blocks, at any
//! depth; `#[cfg(test)]` modules and modules named `test` / `tests` are skipped.

use crate::{Check, Finding, Severity};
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

        // Visit each impl block independently so that two unrelated
        // `#[contractimpl]` blocks (different contracts, different storage
        // namespaces) reusing the same key name do not produce a false positive.
        // Impl blocks nested inside inline `mod` blocks are handled the same
        // way, at any depth. Module-level `const` declarations (outside any
        // impl) are still checked as a single group.
        let mut module_level_keys: KeyMap = KeyMap::new();
        visit_items(&file.items, &str_consts, &mut module_level_keys, &mut findings);
        emit_findings(&module_level_keys, &mut findings);

        findings
    }
}

/// Walk a list of items, giving each `impl` block its own key map and recursing
/// into inline `mod` blocks. Test modules (`#[cfg(test)]`, `test`, `tests`) are
/// skipped, matching `util::contractimpl_functions_excluding_test`.
fn visit_items(
    items: &[syn::Item],
    str_consts: &std::collections::HashMap<String, String>,
    module_level_keys: &mut KeyMap,
    findings: &mut Vec<Finding>,
) {
    for item in items {
        match item {
            syn::Item::Impl(impl_block) => {
                // Each impl block gets its own key map.
                let mut impl_keys: KeyMap = KeyMap::new();
                let mut visitor = SymbolKeyVisitor {
                    symbol_keys: &mut impl_keys,
                    str_consts,
                    current_function: String::new(),
                    pending_symbols: std::collections::HashMap::new(),
                    pending_consts: std::collections::HashMap::new(),
                };
                visitor.visit_item_impl(impl_block);
                emit_findings(&impl_keys, findings);
            }
            syn::Item::Mod(m) => {
                if is_test_module(m) {
                    continue;
                }
                if let Some((_, nested)) = &m.content {
                    visit_items(nested, str_consts, module_level_keys, findings);
                }
            }
            // Collect module-level symbol keys (const initialisers, free functions, etc.)
            other => {
                let mut visitor = SymbolKeyVisitor {
                    symbol_keys: module_level_keys,
                    str_consts,
                    current_function: String::new(),
                    pending_symbols: std::collections::HashMap::new(),
                    pending_consts: std::collections::HashMap::new(),
                };
                visitor.visit_item(other);
            }
        }
    }
}

/// Whether an inline module is a test module: `#[cfg(test)]` or named `test` /
/// `tests`.
fn is_test_module(m: &syn::ItemMod) -> bool {
    let name = m.ident.to_string();
    if name == "test" || name == "tests" {
        return true;
    }
    m.attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let mut is_test = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("test") {
                is_test = true;
            }
            Ok(())
        });
        is_test
    })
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
            for (pos, line, fn_name, _) in distinct.iter().skip(1) {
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
                        "Duplicate symbol key `{}` found at position {}",
                        key, pos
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
                });
            }
        }
    }
}

/// A symbol literal discovered while visiting, held until we know whether it
/// reaches a storage key argument.
#[derive(Clone)]
struct PendingSymbol {
    key: String,
    col: usize,
    line: usize,
    source: String,
}

struct SymbolKeyVisitor<'a> {
    symbol_keys: &'a mut KeyMap,
    /// `const NAME: &str = "..."` declarations, so `Symbol::new(env, NAME)` can be
    /// resolved to its literal key and compared against `symbol_short!` literals.
    str_consts: &'a std::collections::HashMap<String, String>,
    current_function: String,
    /// Symbols seen in the current function, keyed by the local binding name
    /// (or a synthetic key for inline literals) so they can be flushed when a
    /// storage call consumes them.
    pending_symbols: std::collections::HashMap<String, PendingSymbol>,
    /// `let NAME = symbol_short!("...")` / `Symbol::new(...)` bindings, so a
    /// later storage call using `NAME` can resolve to the literal key.
    pending_consts: std::collections::HashMap<String, PendingSymbol>,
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

impl Symb

/* … truncated 9075 chars — edit only what you need near the top … */
