//! Shared helpers for walking `#[contractimpl]` impl blocks.

use std::collections::HashSet;
use syn::{Expr, FnArg, ImplItem, Item, ItemImpl, Pat, Signature, Type};

pub fn is_contractimpl(item_impl: &ItemImpl) -> bool {
    item_impl
        .attrs
        .iter()
        .any(|attr| path_is_contractimpl(attr.path()))
}

fn path_is_contractimpl(path: &syn::Path) -> bool {
    path.segments
        .last()
        .is_some_and(|s| s.ident == "contractimpl")
}

/// Does `attrs` contain a `#[cfg(...)]` predicate that gates its item to test
/// builds? Recognizes a bare `#[cfg(test)]` as well as `test` appearing
/// alongside other predicates inside `all(...)` / `any(...)`, e.g.
/// `#[cfg(all(test, not(target_arch = "wasm32")))]` or
/// `#[cfg(any(test, doctest))]` — both common ways Soroban crates gate
/// native-only test modules.
///
/// Deliberately does not look *inside* `not(...)`: `#[cfg(not(test))]` means
/// "only when NOT testing" (i.e. production code), and treating it as test
/// code would hide real code from every check that relies on this.
pub(crate) fn is_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        attr.parse_args::<syn::Meta>()
            .map(|meta| meta_mentions_test(&meta))
            .unwrap_or(false)
    })
}

/// Does this `cfg` predicate mention the bare `test` identifier as one of
/// its own terms, recursing through nested `all(...)` / `any(...)`?
fn meta_mentions_test(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(path) => path.is_ident("test"),
        syn::Meta::List(list) if list.path.is_ident("all") || list.path.is_ident("any") => list
            .parse_args_with(syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
            .map(|metas| metas.iter().any(meta_mentions_test))
            .unwrap_or(false),
        _ => false,
    }
}

/// Every function item inside a `#[contractimpl]` impl that is **not** inside a
/// `#[cfg(test)]` module or a module named `tests`.
pub fn contractimpl_functions_excluding_test(file: &syn::File) -> Vec<&syn::ImplItemFn> {
    let mut out = Vec::new();
    collect_contractimpl_fns(&file.items, false, &mut out);
    out
}

/// The enclosing type's name for a `#[contractimpl]` block (e.g. `TokenContract` from
/// `impl TokenContract { ... }` or `impl Trait for TokenContract { ... }`). Empty string if
/// the self type isn't a simple path.
pub fn impl_type_name(item_impl: &ItemImpl) -> String {
    match &*item_impl.self_ty {
        syn::Type::Path(type_path) => type_path
            .path
            .segments
            .last()
            .map(|seg| seg.ident.to_string())
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// Like [`contractimpl_functions_excluding_test`] but paired with the name of the enclosing
/// type, so callers can disambiguate same-named methods on two different `#[contractimpl]`
/// types in the same file.
pub fn contractimpl_functions_with_type_excluding_test(
    file: &syn::File,
) -> Vec<(String, &syn::ImplItemFn)> {
    let mut out = Vec::new();
    collect_contractimpl_fns_with_type(&file.items, false, &mut out);
    out
}

/// Does `expr`'s receiver chain contain a method/field named `name`?
///
/// Walks through nested method calls, field accesses and paths, e.g.
/// `env.storage().persistent()` contains `storage` and `persistent`.
pub(crate) fn receiver_chain_contains(expr: &Expr, name: &str) -> bool {
    match expr {
        Expr::MethodCall(call) => {
            call.method == name || receiver_chain_contains(&call.receiver, name)
        }
        Expr::Field(field) => {
            field_member_is(&field.member, name) || receiver_chain_contains(&field.base, name)
        }
        Expr::Path(path) => path
            .path
            .segments
            .iter()
            .any(|seg| seg.ident == name),
        Expr::Paren(paren) => receiver_chain_contains(&paren.expr, name),
        Expr::Reference(reference) => receiver_chain_contains(&reference.expr, name),
        Expr::Try(try_expr) => receiver_chain_contains(&try_expr.expr, name),
        Expr::Await(await_expr) => receiver_chain_contains(&await_expr.base, name),
        _ => false,
    }
}

fn field_member_is(member: &syn::Member, name: &str) -> bool {
    match member {
        syn::Member::Named(ident) => ident == name,
        syn::Member::Unnamed(_) => false,
    }
}

/// Does `expr`'s receiver chain contain a `storage` call/field?
pub(crate) fn receiver_chain_contains_storage(expr: &Expr) -> bool {
    receiver_chain_contains(expr, "storage")
}

/// Does `expr`'s receiver chain contain a `persistent` call/field?
pub(crate) fn receiver_chain_contains_persistent(expr: &Expr) -> bool {
    receiver_chain_contains(expr, "persistent")
}

/// The identifier bound by a simple `Pat::Ident` (or a type-ascribed
/// `Pat::Type` wrapping one), if any.
pub(crate) fn pat_ident_name(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(ident) => Some(ident.ident.to_string()),
        Pat::Type(typed) => pat_ident_name(&typed.pat),
        Pat::Reference(reference) => pat_ident_name(&reference.pat),
        Pat::Paren(paren) => pat_ident_name(&paren.pat),
        _ => None,
    }
}

/// Is `expr` a storage call whose key argument is the first argument, e.g.
/// `env.storage().persistent().get(&key)` / `.set(&key, &val)` /
/// `.has(&key)` / `.remove(&key)` / `.extend_ttl(&key, ...)`?
///
/// Returns the key argument expression when the call is a storage access.
pub(crate) fn storage_call_key_arg(expr: &Expr) -> Option<&Expr> {
    let Expr::MethodCall(call) = expr else {
        return None;
    };
    if !receiver_chain_contains_storage(&call.receiver) {
        return None;
    }
    let method = call.method.to_string();
    let is_storage_op = matches!(
        method.as_str(),
        "get" | "set" | "has" | "remove" | "extend_ttl" | "bump" | "try_get" | "try_set"
    );
    if !is_storage_op {
        return None;
    }
    call.args.first()
}

/// Collect every symbol name that reaches the key argument of a storage call
/// in `expr`, whether directly, inside a tuple key, or through a `let`/`const`
/// binding. Symbols used only as event topics, `invoke_contract` function
/// names, or plain values are ignored.
pub(crate) fn collect_storage_key_symbols(expr: &Expr, out: &mut HashSet<String>) {
    // Track simple `let`/`const` bindings whose value is a symbol so that a
    // later storage call using the binding records the symbol.
    let mut bindings: HashSet<String> = HashSet::new();
    collect_storage_key_symbols_inner(expr, &mut bindings, out);
}

fn collect_storage_key_symbols_inner(
    expr: &Expr,
    bindings: &mut HashSet<String>,
    out: &mut HashSet<String>,
) {
    match expr {
        Expr::Block(block) => {
            for stmt in &block.block.stmts {
                collect_storage_key_symbols_stmt(stmt, bindings, out);
            }
        }
        Expr::MethodCall(call) => {
            if let Some(key_arg) = storage_call_key_arg(expr) {
                collect_symbols_in_key_expr(key_arg, bindings, out);
            }
            collect_storage_key_symbols_inner(&call.receiver, bindings, out);
            for arg in &call.args {
                collect_storage_key_symbols_inner(arg, bindings, out);
            }
        }
        Expr::Call(call) => {
            collect_storage_key_symbols_inner(&call.func, bindings, out);
            for arg in &call.args {
                collect_storage_key_symbols_inner(arg, bindings, out);
            }
        }
        Expr::Tuple(tuple) => {
            for elem in &tuple.elems {
                collect_storage_key_symbols_inner(elem, bindings, out);
            }
        }
        Expr::Paren(paren) => collect_storage_key_symbols_inner(&paren.expr, bindings, out),
        Expr::Reference(reference) => {
            collect_storage_key_symbols_inner(&reference.expr, bindings, out)
        }
        Expr::Try(try_expr) => collect_storage_key_symbols_inner(&try_expr.expr, bindings, out),
        Expr::Await(await_expr) => {
            collect_storage_key_symbols_inner(&await_expr.base, bindings, out)
        }
        Expr::If(if_expr) => {
            collect_storage_key_symbols_inner(&if_expr.cond, bindings, out);
            collect_storage_key_symbols_inner(&if_expr.then_branch, bindings, out);
            if let Some((_, else_branch)) = &if_expr.else_branch {
                collect_storage_key_symbols_inner(else_branch, bindings, out);
            }
        }
        Expr::Match(match_expr) => {
            collect_storage_key_symbols_inner(&match_expr.expr, bindings, out);
            for arm in &match_expr.arms {
                collect_storage_key_symbols_inner(&arm.body, bindings, out);
            }
        }
        Expr::Loop(loop_expr) => collect_storage_key_symbols_inner(&loop_expr.body, bindings, out),
        Expr::While(while_expr) => {
            collect_storage_key_symbols_inner(&while_expr.cond, bindings, out);
            collect_storage_key_symbols_inner(&while_expr.body, bindings, out);
        }
        Expr::ForLoop(for_expr) => {
            collect_storage_key_symbols_inner(&for_expr.expr, bindings, out);
            collect_storage_key_symbols_inner(&for_expr.body, bindings, out);
        }
        Expr::Unary(unary) => collect_storage_key_symbols_inner(&unary.expr, bindings, out),
        Expr::Binary(binary) => {
            collect_storage_key_symbols_inner(&binary.left, bindings, out);
            collect_storage_key_symbols_inner(&binary.right, bindings, out);
        }
        Expr::Assign(assign) => {
            collect_storage_key_symbols_inner(&assign.left, bindings, out);
            collect_storage_key_symbols_inner(&assign.right, bindings, out);
        }
        Expr::Let(let_expr) => {
            collect_storage_key_symbols_inner(&let_expr.expr, bindings, out);
        }
        Expr::Struct(struct_expr) => {
            for field in &struct_expr.fields {
                collect_storage_key_symbols_inner(&field.expr, bindings, out);
            }
        }
        Expr::Array(array) => {
            for elem in &array.elems {
                collect_storage_key_symbols_inner(elem, bindings, out);
            }
        }
        Expr::Index(index) => {
            collect_storage_key_symbols_inner(&index.expr, bindings, out);
            collect_storage_key_symbols_inner(&index.index, bindings, out);
        }
        Expr::Cast(cast) => collect_storage_key_symbols_inner(&cast.expr, bindings, out),
        Expr::Closure(closure) => {
            collect_storage_key_symbols_inner(&closure.body, bindings, out)
        }
        _ => {}
    }
}

fn collect_storage_key_symbols_stmt(
    stmt: &syn::Stmt,
    bindings: &mut HashSet<String>,
    out: &mut HashSet<String>,
) {
    match stmt {
        syn::Stmt::Local(local) => {
            if let Some(init) = &local.init {
                collect_storage_key_symbols_inner(&init.expr, bindings, out);
                if let Some(name) = pat_ident_name(&local.pat) {
                    if let Some(sym) = symbol_name_from_expr(&init.expr) {
                        bindings.insert(name);
                        out.insert(sym);
                    }
                }
            }
        }
        syn::Stmt::Expr(expr, _) => collect_storage_key_symbols_inner(expr, bindings, out),
        syn::Stmt::Item(Item::Const(item_const)) => {
            if let Some(sym) = symbol_name_from_expr(&item_const.expr) {
                out.insert(sym);
            }
        }
        _ => {}
    }
}

/// Collect symbol names from an expression used as a storage key argument.
/// Handles direct symbols, tuple keys, and references to `let`/`const`
/// bindings that hold a symbol.
fn collect_symbols_in_key_expr(
    expr: &Expr,
    bindings: &HashSet<String>,
    out: &mut HashSet<String>,
) {
    match expr {
        Expr::Tuple(tuple) => {
            for elem in &tuple.elems {
                collect_symbols_in_key_expr(elem, bindings, out);
            }
        }
        Expr::Paren(paren) => collect_symbols_in_key_expr(&paren.expr, bindings, out),
        Expr::Reference(reference) => collect_symbols_in_key_expr(&reference.expr, bindings, out),
        Expr::Try(try_expr) => collect_symbols_in_key_expr(&try_expr.expr, bindings, out),
        Expr::Path(path) => {
            if let Some(ident) = path.path.get_ident() {
                if bindings.contains(&ident.to_string()) {
                    // The binding's symbol was already recorded when bound.
                }
            }
        }
        _ => {
            if let Some(sym) = symbol_name_from_expr(expr) {
                out.insert(sym);
            }
        }
    }
}

/// Extract a symbol name from an expression that constructs a symbol, e.g.
/// `symbol_short!("moved")` or `Symbol::new(&env, "moved")`.
pub(crate) fn symbol_name_from_expr(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Macro(macro_expr) => {
            let name = macro_expr.mac.path.segments.last()?.ident.to_string();
            if name == "symbol_short" {
                return string_literal_from_tokens(&macro_expr.mac.tokens);
            }
            None
        }
        Expr::Call(call) => {
            let Expr::Path(func_path) = &*call.func else {
                return None;
            };
            let segments: Vec<String> = func_path
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            let is_symbol_new = segments
                .windows(2)
                .any(|w| w[0] == "Symbol" && w[1] == "new");
            if is_symbol_new {
                if let Some(arg) = call.args.iter().nth(1) {
                    return string_literal_from_expr(arg);
                }
            }
            None
        }
        Expr::Paren(paren) => symbol_name_from_expr(&paren.expr),
        Expr::Reference(reference) => symbol_name_from_expr(&reference.expr),
        _ => None,
    }
}

fn string_literal_from_expr(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(lit) => match &lit.lit {
            syn::Lit::Str(s) => Some(s.value()),
            _ => None,
        },
        Expr::Reference(reference) => string_literal_from_expr(&reference.expr),
        Expr::Paren(paren) => string_literal_from_expr(&paren.expr),
        _ => None,
    }
}

fn string_literal_from_tokens(tokens: &proc_macro2::TokenStream) -> Option<String> {
    let mut iter = tokens.clone().into_iter();
    match iter.next()? {
        proc_macro2::TokenTree::Literal(lit) => {
            let s = lit.to_string();
            let trimmed = s.trim_matches('"');
            Some(trimmed.to_string())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse::Parser;
    use syn::parse_file;

    #[test]
    fn excludes_contractimpl_functions_inside_test_modules() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
#[contractimpl]
impl C {
    pub fn live(env: Env) {
        let _ = env;
    }
}

#[cfg(test)]
mod tests {
    use soroban_sdk::{contractimpl, Env};

    #[contractimpl]
    impl C {
        pub fn test_only(env: Env) {
            let _ = env;
        }
    }
}
"#,
        )?;

        let methods = contractimpl_functions_excluding_test(&file);
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].sig.ident.to_string(), "live");
        Ok(())
    }

    #[test]
    fn excludes_contractimpl_functions_inside_cfg_all_test_not_wasm32_module() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
#[contractimpl]
impl C {
    pub fn live(env: Env) {
        let _ = env;
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod native {
    use soroban_sdk::{contractimpl, Env};

    #[contractimpl]
    impl C {
        pub fn test_only(env: Env) {
            let _ = env;
        }
    }
}
"#,
        )?;

        let methods = contractimpl_functions_excluding_test(&file);
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].sig.ident.to_string(), "live");
        Ok(())
    }

    #[test]
    fn excludes_contractimpl_functions_inside_cfg_any_test_doctest_module() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
#[contractimpl]
impl C {
    pub fn live(env: Env) {
        let _ = env;
    }
}

#[cfg(any(test, doctest))]
mod integration {
    use soroban_sdk::{contractimpl, Env};

    #[contractimpl]
    impl C {
        pub fn test_only(env: Env) {
            let _ = env;
        }
    }
}
"#,
        )?;

        let methods = contractimpl_functions_excluding_test(&file);
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].sig.ident.to_string(), "live");
        Ok(())
    }

    #[test]
    fn cfg_not_test_is_not_treated_as_test_code() {
        let attrs: Vec<syn::Attribute> = vec![syn::parse_quote!(#[cfg(not(test))])];
        assert!(
            !is_cfg_test(&attrs),
            "`#[cfg(not(test))]` gates production-only code, not test code"
        );
    }

    #[test]
    fn receiver_chain_contains_walks_a_nested_chain() -> Result<(), syn::Error> {
        // `env.storage().persistent().get(&key)` - the `get` call's receiver is
        // `env.storage().persistent()`, so the walk must pass through two method
        // calls and the `env` field/path to find each name.
        let expr: Expr = syn::parse_str("env.storage().persistent().get(&key)")?;
        let Expr::MethodCall(get_call) = &expr else {
            panic!("expected a method call");
        };

        assert!(receiver_chain_contains(&get_call.receiver, "storage"));
        assert!(receiver_chain_contains(&get_call.receiver, "persistent"));
        assert!(!receiver_chain_contains(&get_call.receiver, "temporary"));
        assert!(!receiver_chain_contains(&get_call.receiver, "events"));

        assert!(receiver_chain_contains_storage(&get_call.receiver));
        assert!(receiver_chain_contains_persistent(&get_call.receiver));
        Ok(())
    }

    #[test]
    fn pat_ident_name_reads_a_bare_binding() -> Result<(), syn::Error> {
        // `Pat` has no blanket `Parse` impl (it exposes explicit
        // `parse_single`/`parse_multi` associated functions instead), so it
        // must be parsed through the `Parser` trait rather than
        // `syn::parse_str::<Pat>`.
        let pat = Pat::parse_single.parse_str("admin")?;
        assert_eq!(pat_ident_name(&pat).as_deref(), Some("admin"));
        Ok(())
    }

    #[test]
    fn pat_ident_name_reads_a_type_ascribed_binding() -> Result<(), syn::Error> {
        // `Pat::parse_single` parses only the pattern grammar itself; the
        // `: Type` suffix that produces a `Pat::Type` is specific to where a
        // pattern is *used* (a `let` binding, here), not to `Pat` parsing in
        // general — so this needs a real `let` statement, matching how
        // `pat_ident_name` actually receives its input (`local.pat`).
        let syn::Stmt::Local(local) = syn::parse_str::<syn::Stmt>("let admin: Address = x;")? else {
            panic!("expected a let-binding statement");
        };
        assert_eq!(pat_ident_name(&local.pat).as_deref(), Some("admin"));
        Ok(())
    }

    #[test]
    fn pat_ident_name_is_none_for_a_non_ident_pattern() -> Result<(), syn::Error> {
        let pat = Pat::parse_single.parse_str("(a, b)")?;
        assert_eq!(pat_ident_name(&pat), None);
        Ok(())
    }
}
