//! Detects `static mut` items in Soroban contracts (mutable global state).

use crate::util::is_cfg_test;
use crate::{Check, Finding, Severity};
use syn::visit::{self, Visit};
use syn::{File, ItemFn, ItemImpl, ItemMod, ItemStatic, Stmt};

const CHECK_NAME: &str = "mutable-global-state";

pub struct MutableGlobalStateCheck;

impl Check for MutableGlobalStateCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut visitor = StaticVisitor { out: Vec::new() };
        visitor.visit_file(file);

        visitor
            .out
            .into_iter()
            .filter_map(|ItemStatic { mutability, ident, .. }| {
                if matches!(mutability, syn::StaticMutability::Mut(_)) {
                    return Some(Finding {
                        check_name: CHECK_NAME.to_string(),
                        severity: Severity::High,
                        file_path: String::new(),
                        line: ident.span().start().line,
                        function_name: String::new(),
                        description: format!(
                            "`static mut {ident}` introduces mutable global state. \
                             In Soroban, contract instances are stateless between \
                             invocations — `static mut` is unsafe and its value is \
                             not persisted on-chain."
                        ),
                        rule_url: Some(
                            "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#mutable-global-state-high"
                                .to_string(),
                        ),
                        suggestion: Some(
                            "Replace `static mut` with `env.storage().persistent()` or `env.storage().instance()` for on-chain state."
                                .to_string(),
                        ),
                    });
                }
                None
            })
            .collect()
    }
}

/// Collects every `ItemStatic` reachable in the file via a full `syn::visit`
/// walk, so it finds one nested arbitrarily deep — inside a block (even an
/// `unsafe {}` one), a free function, a trait impl, or a `#[contractimpl]`
/// method — rather than only the shapes a hand-rolled recursion anticipated.
/// `#[cfg(test)]`-gated modules (in the [`is_cfg_test`] sense, so
/// `#[cfg(all(test, ...))]` too) and modules named `tests`/`test` are pruned
/// from the walk entirely, so nothing inside them is visited.
struct StaticVisitor<'a> {
    out: Vec<&'a ItemStatic>,
}

impl<'a> Visit<'a> for StaticVisitor<'a> {
    fn visit_item_static(&mut self, i: &'a ItemStatic) {
        self.out.push(i);
        visit::visit_item_static(self, i);
    }

    fn visit_item_mod(&mut self, i: &'a ItemMod) {
        if is_cfg_test(&i.attrs) || i.ident == "tests" || i.ident == "test" {
            return; // prune: don't recurse into test modules at all.
        }
        visit::visit_item_mod(self, i);
    }
}

const UNSAFE_CHECK_NAME: &str = "unsafe-block-in-contract";

pub struct UnsafeBlockInContractCheck;

impl Check for UnsafeBlockInContractCheck {
    fn name(&self) -> &str {
        UNSAFE_CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut visitor = UnsafeVisitor {
            out: Vec::new(),
            fn_stack: Vec::new(),
        };
        visitor.visit_file(file);
        visitor.out
    }
}

/// Walks the whole file (pruning test modules) and reports `unsafe` blocks,
/// `unsafe fn`/`unsafe impl` items, and `#[no_mangle]`/`extern "C"` functions.
/// One finding is emitted per block/item, naming the enclosing function.
struct UnsafeVisitor<'a> {
    out: Vec<Finding>,
    fn_stack: Vec<String>,
}

impl<'a> UnsafeVisitor<'a> {
    fn enclosing_fn(&self) -> String {
        self.fn_stack.last().cloned().unwrap_or_default()
    }

    fn push_finding(&mut self, line: usize, description: String) {
        self.out.push(Finding {
            check_name: UNSAFE_CHECK_NAME.to_string(),
            severity: Severity::Medium,
            file_path: String::new(),
            line,
            function_name: self.enclosing_fn(),
            description,
            rule_url: Some(
                "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#unsafe-block-in-contract-medium"
                    .to_string(),
            ),
            suggestion: Some(
                "Remove the `unsafe` code, or add `#![forbid(unsafe_code)]` to the crate root."
                    .to_string(),
            ),
        });
    }
}

impl<'a> Visit<'a> for UnsafeVisitor<'a> {
    fn visit_item_mod(&mut self, i: &'a ItemMod) {
        if is_cfg_test(&i.attrs) || i.ident == "tests" || i.ident == "test" {
            return;
        }
        visit::visit_item_mod(self, i);
    }

    fn visit_item_fn(&mut self, i: &'a ItemFn) {
        let name = i.sig.ident.to_string();
        let line = i.sig.ident.span().start().line;
        let is_unsafe = i.sig.unsafety.is_some();
        let is_extern_c = i.sig.abi.as_ref().is_some_and(|abi| {
            abi.name
                .as_ref()
                .is_some_and(|n| n.value() == "C")
        });
        let is_no_mangle = i.attrs.iter().any(|a| a.path().is_ident("no_mangle"));

        self.fn_stack.push(name.clone());
        if is_unsafe {
            self.push_finding(
                line,
                format!("`unsafe fn {name}` bypasses Rust's safety guarantees in a contract crate."),
            );
        }
        if is_extern_c || is_no_mangle {
            self.push_finding(
                line,
                format!(
                    "`{name}` is exported via `extern \"C\"`/`#[no_mangle]`, adding an export the Soroban SDK does not know about."
                ),
            );
        }
        visit::visit_item_fn(self, i);
        self.fn_stack.pop();
    }

    fn visit_item_impl(&mut self, i: &'a ItemImpl) {
        if i.unsafety.is_some() {
            let line = i.impl_token.span.start().line;
            self.push_finding(
                line,
                "`unsafe impl` bypasses Rust's safety guarantees in a contract crate.".to_string(),
            );
        }
        visit::visit_item_impl(self, i);
    }

    fn visit_expr_unsafe(&mut self, i: &'a syn::ExprUnsafe) {
        // Skip blocks whose only content is a `static mut` access already
        // reported by `mutable-global-state`.
        let only_static_mut = i.block.stmts.iter().all(|stmt| match stmt {
            Stmt::Item(syn::Item::Static(s)) => {
                matches!(s.mutability, syn::StaticMutability::Mut(_))
            }
            _ => false,
        });
        if !only_static_mut {
            let line = i.unsafe_token.span.start().line;
            self.push_finding(
                line,
                "`unsafe { .. }` block bypasses Rust's safety guarantees in a contract crate."
                    .to_string(),
            );
        }
        visit::visit_expr_unsafe(self, i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_file;

    #[test]
    fn flags_static_mut() {
        let file = parse_file("static mut COUNT: u32 = 0;").unwrap();
        let hits = MutableGlobalStateCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::High);
        assert!(hits[0].description.contains("COUNT"));
    }

    #[test]
    fn ignores_immutable_static() {
        let file = parse_file("static COUNT: u32 = 0;").unwrap();
        let hits = MutableGlobalStateCheck.run(&file, "");
        assert!(hits.is_empty());
    }

    #[test]
    fn flags_static_mut_inside_contractimpl_method() {
        let src = r#"
#[contractimpl]
impl MyContract {
    pub fn risky(_env: Env) {
        static mut COUNTER: u32 = 0;
        unsafe { COUNTER += 1; }
    }
}
"#;
        let file = parse_file(src).unwrap();
        let hits = MutableGlobalStateCheck.run(&file, "");
        assert_eq!(hits.len(), 1, "should flag local static mut inside impl method");
        assert!(hits[0].description.contains("COUNTER"));
        assert_eq!(hits[0].severity, Severity::High);
    }

    #[test]
    fn ignores_static_mut_inside_cfg_test_module() {
        let src = r#"
#[cfg(test)]
mod tests {
    static mut COUNTER: u32 = 0;
}
"#;
        let file = parse_file(src).unwrap();
        let hits = MutableGlobalStateCheck.run(&file, "");
        assert!(hits.is_empty(), "should not flag static mut inside #[cfg(test)] module");
    }

    #[test]
    fn ignores_static_mut_inside_module_named_tests() {
        let src = r#"
mod tests {
    static mut COUNTER: u32 = 0;
}
"#;
        let file = parse_file(src).unwrap();
        let hits = MutableGlobalStateCheck.run(&file, "");
        assert!(hits.is_empty(), "should not flag static mut inside module named `tests`");
    }

    #[test]
    fn flags_static_mut_nested_inside_an_unsafe_block() {
        let src = r#"
pub fn tick(_env: Env) {
    unsafe {
        static mut N: u32 = 0;
        N += 1;
    }
}
"#;
        let file = parse_file(src).unwrap();
        let hits = MutableGlobalStateCheck.run(&file, "");
        assert_eq!(
            hits.len(),
            1,
            "should flag static mut nested inside an unsafe block"
        );
        assert!(hits[0].description.contains('N'));
    }

    #[test]
    fn flags_static_mut_inside_a_module_level_free_function() {
        let src = r#"
fn helper() {
    static mut CACHE: u64 = 0;
}
"#;
        let file = parse_file(src).unwrap();
        let hits = MutableGlobalStateCheck.run(&file, "");
        assert_eq!(
            hits.len(),
            1,
            "should flag static mut inside a module-level free function"
        );
        assert!(hits[0].description.contains("CACHE"));
    }

    #[test]
    fn ignores_static_mut_inside_cfg_all_test_not_wasm32_module() {
        let src = r#"
#[cfg(all(test, not(target_arch = "wasm32")))]
mod native {
    static mut COUNTER: u32 = 0;
}
"#;
        let file = parse_file(src).unwrap();
        let hits = MutableGlobalStateCheck.run(&file, "");
        assert!(
            hits.is_empty(),
            "should not flag static mut inside a #[cfg(all(test, ...))] module"
        );
    }

    #[test]
    fn flags_unsafe_block_in_helper() {
        let src = r#"
fn helper() {
    unsafe { core::ptr::read(0 as *const u8); }
}
"#;
        let file = parse_file(src).unwrap();
        let hits = UnsafeBlockInContractCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Medium);
        assert_eq!(hits[0].function_name, "helper");
    }

    #[test]
    fn flags_unsafe_fn() {
        let src = "unsafe fn danger() {}";
        let file = parse_file(src).unwrap();
        let hits = UnsafeBlockInContractCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert!(hits[0].description.contains("unsafe fn danger"));
    }

    #[test]
    fn flags_extern_c_export() {
        let src = r#"
#[no_mangle]
pub extern "C" fn export() {}
"#;
        let file = parse_file(src).unwrap();
        let hits = UnsafeBlockInContractCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert!(hits[0].description.contains("export"));
    }

    #[test]
    fn ignores_unsafe_in_test_module() {
        let src = r#"
#[cfg(test)]
mod tests {
    fn t() { unsafe { core::ptr::read(0 as *const u8); } }
}
"#;
        let file = parse_file(src).unwrap();
        let hits = UnsafeBlockInContractCheck.run(&file, "");
        assert!(hits.is_empty());
    }

    #[test]
    fn skips_unsafe_block_only_containing_static_mut() {
        let src = r#"
fn tick() {
    unsafe {
        static mut N: u32 = 0;
    }
}
"#;
        let file = parse_file(src).unwrap();
        let hits = UnsafeBlockInContractCheck.run(&file, "");
        assert!(hits.is_empty(), "static mut overlap should be left to mutable-global-state");
    }
}
