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
                        pending_symbols: std::collections::HashMap::new(),
                        pending_consts: std::collections::HashMap::new(),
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
                        pending_symbols: std::collections::HashMap::new(),
                        pending_consts: std::collections::HashMap::new(),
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

    /// Record a symbol literal as pending until a storage call consumes it.
    fn record_pending(&mut self, key: String, span: proc_macro2::Span) {
        let start = span.start();
        let pending = PendingSymbol {
            key,
            col: start.column,
            line: start.line,
            source: self.inline_source(),
        };
        let id = format!("__inline_{}_{}", start.line, start.column);
        self.pending_symbols.insert(id, pending);
    }

    /// Flush a pending symbol into the key map.
    fn flush_symbol(&mut self, pending: &PendingSymbol) {
        self.symbol_keys
            .entry(pending.key.clone())
            .or_default()
            .push((
                pending.col,
                pending.line,
                self.current_function.clone(),
                pending.source.clone(),
            ));
    }

    /// Resolve an expression used as a storage key argument, flushing any
    /// pending symbols it references (directly, inside a tuple, or via a
    /// `let` / `const` binding).
    fn resolve_key_expr(&mut self, expr: &syn::Expr) {
        match expr {
            syn::Expr::Tuple(tuple) => {
                for elem in &tuple.elems {
                    self.resolve_key_expr(elem);
                }
            }
            syn::Expr::Path(path) => {
                if let Some(ident) = path.path.get_ident() {
                    let name = ident.to_string();
                    if let Some(pending) = self.pending_consts.get(&name).cloned() {
                        self.flush_symbol(&pending);
                    } else if let Some(pending) = self.pending_symbols.get(&name).cloned() {
                        self.flush_symbol(&pending);
                    }
                }
            }
            syn::Expr::Macro(m) => {
                if let Some(last_segment) = m.mac.path.segments.last() {
                    if last_segment.ident == "symbol_short" {
                        if let Some(key) = parse_symbol_short(&m.mac) {
                            let start = m.mac.span().start();
                            let pending = PendingSymbol {
                                key,
                                col: start.column,
                                line: start.line,
                                source: self.inline_source(),
                            };
                            self.flush_symbol(&pending);
                        }
                    }
                }
            }
            syn::Expr::Call(call) => {
                if is_symbol_new_call(call) {
                    if let Some(key) = parse_symbol_new(call, self.str_consts) {
                        let start = call.span().start();
                        let pending = PendingSymbol {
                            key,
                            col: start.column,
                            line: start.line,
                            source: self.inline_source(),
                        };
                        self.flush_symbol(&pending);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Parse the string literal out of a `symbol_short!("...")` macro invocation.
fn parse_symbol_short(m: &Macro) -> Option<String> {
    let tokens = m.tokens.clone();
    let lit: Lit = syn::parse2(tokens).ok()?;
    if let Lit::Str(s) = lit {
        Some(s.value())
    } else {
        None
    }
}

/// Return true if the call is `Symbol::new(...)`.
fn is_symbol_new_call(call: &syn::ExprCall) -> bool {
    if let syn::Expr::Path(path) = &*call.func {
        let segments: Vec<String> = path
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        return segments.len() >= 2
            && segments[segments.len() - 2] == "Symbol"
            && segments[segments.len() - 1] == "new";
    }
    false
}

/// Parse the key argument out of a `Symbol::new(env, "key")` call.
fn parse_symbol_new(
    call: &syn::ExprCall,
    str_consts: &std::collections::HashMap<String, String>,
) -> Option<String> {
    let arg = call.args.iter().nth(1)?;
    if let Some(v) = str_lit_value(arg) {
        return Some(v);
    }
    if let syn::Expr::Path(path) = arg {
        if let Some(ident) = path.path.get_ident() {
            return str_consts.get(&ident.to_string()).cloned();
        }
    }
    None
}

/// Return true if the method name is a storage accessor that takes a key.
fn is_storage_method(name: &str) -> bool {
    matches!(
        name,
        "get" | "set" | "has" | "remove" | "try_get" | "try_set" | "try_has" | "try_remove"
    )
}

impl<'ast, 'a> Visit<'ast> for SymbolKeyVisitor<'a> {
    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let prev = std::mem::replace(&mut self.current_function, node.sig.ident.to_string());
        let prev_symbols = std::mem::take(&mut self.pending_symbols);
        let prev_consts = std::mem::take(&mut self.pending_consts);
        visit::visit_impl_item_fn(self, node);
        self.current_function = prev;
        self.pending_symbols = prev_symbols;
        self.pending_consts = prev_consts;
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        let prev = std::mem::replace(&mut self.current_function, format!("const {}", node.ident));
        visit::visit_item_const(self, node);
        self.current_function = prev;
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        // Track `let NAME = symbol_short!("...")` / `Symbol::new(...)` bindings so
        // a later storage call using `NAME` can resolve to the literal key.
        if let syn::Pat::Ident(pat_ident) = &node.pat {
            if let Some(init) = &node.init {
                if let Some(pending) = self.extract_symbol_expr(&init.expr) {
                    self.pending_consts
                        .insert(pat_ident.ident.to_string(), pending);
                }
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_macro(&mut self, m: &'ast Macro) {
        if let Some(last_segment) = m.path.segments.last() {
            if last_segment.ident == "symbol_short" {
                if let Some(key) = parse_symbol_short(m) {
                    self.record_pending(key, m.span());
                }
            }
        }
        visit::visit_macro(self, m);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if is_symbol_new_call(call) {
            if let Some(key) = parse_symbol_new(call, self.str_consts) {
                self.record_pending(key, call.span());
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        if is_storage_method(&method) {
            if let Some(key_arg) = call.args.first() {
                self.resolve_key_expr(key_arg);
            }
        }
        visit::visit_expr_method_call(self, call);
    }
}

impl SymbolKeyVisitor<'_> {
    /// Extract a pending symbol from an expression, if it is a symbol literal.
    fn extract_symbol_expr(&self, expr: &syn::Expr) -> Option<PendingSymbol> {
        match expr {
            syn::Expr::Macro(m) => {
                if let Some(last_segment) = m.mac.path.segments.last() {
                    if last_segment.ident == "symbol_short" {
                        if let Some(key) = parse_symbol_short(&m.mac) {
                            let start = m.mac.span().start();
                            return Some(PendingSymbol {
                                key,
                                col: start.column,
                                line: start.line,
                                source: self.inline_source(),
                            });
                        }
                    }
                }
                None
            }
            syn::Expr::Call(call) => {
                if is_symbol_new_call(call) {
                    if let Some(key) = parse_symbol_new(call, self.str_consts) {
                        let start = call.span().start();
                        return Some(PendingSymbol {
                            key,
                            col: start.column,
                            line: start.line,
                            source: self.inline_source(),
                        });
                    }
                }
                None
            }
            _ => None,
        }
    }
}
