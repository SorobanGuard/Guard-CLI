use crate::util::contractimpl_functions_excluding_test;
use crate::{Check, Finding, Severity};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::Expr;

const CHECK_NAME: &str = "large-loop";

/// Default maximum number of iterations a loop may declare before it is
/// considered unbounded. `None` means any loop is flagged (the historical
/// behaviour).
pub const DEFAULT_MAX_ITERATIONS: Option<u64> = None;

/// Behavioural options for [`LargeLoopCheck`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LargeLoopOptions {
    /// Maximum acceptable iteration count for a loop. Loops whose bound is
    /// known (e.g. `for _ in 0..N`) and does not exceed this value are not
    /// flagged. `None` flags every loop.
    pub max_iterations: Option<u64>,
}

impl LargeLoopOptions {
    /// Parse options from a `[checks.large-loop]` table.
    pub fn from_value(value: &serde_json::Value) -> Result<Self, String> {
        let obj = value
            .as_object()
            .ok_or_else(|| "large-loop options must be a table".to_string())?;
        let mut options = Self::default();
        for (key, val) in obj {
            match key.as_str() {
                "max_iterations" => {
                    let n = val.as_u64().ok_or_else(|| {
                        "large-loop: `max_iterations` must be a non-negative integer".to_string()
                    })?;
                    options.max_iterations = Some(n);
                }
                other => {
                    return Err(format!("large-loop: unknown option `{other}`"));
                }
            }
        }
        Ok(options)
    }
}

pub struct LargeLoopCheck {
    options: LargeLoopOptions,
}

impl Default for LargeLoopCheck {
    fn default() -> Self {
        Self::new(LargeLoopOptions::default())
    }
}

impl LargeLoopCheck {
    pub fn new(options: LargeLoopOptions) -> Self {
        Self { options }
    }

    pub fn from_value(value: &serde_json::Value) -> Result<Self, String> {
        Ok(Self::new(LargeLoopOptions::from_value(value)?))
    }
}

impl Check for LargeLoopCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &syn::File, _source: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            if matches!(method.vis, syn::Visibility::Public(_)) {
                let mut loop_visitor = LoopFinder::default();
                visit::visit_block(&mut loop_visitor, &method.block);

                for (line, loop_type, bound) in loop_visitor.loops {
                    if let (Some(max), Some(bound)) = (self.options.max_iterations, bound) {
                        if bound <= max {
                            continue;
                        }
                    }
                    findings.push(Finding {
                        check_name: CHECK_NAME.to_string(),
                        severity: Severity::Medium,
                        file_path: String::new(),
                        line,
                        function_name: method.sig.ident.to_string(),
                        description: format!("Unbounded {} loop can exhaust compute budget", loop_type),
                        rule_url: Some(
                            "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#large-loop-medium"
                                .to_string(),
                        ),
                        suggestion: Some(
                            "Use bounded iteration or add explicit break conditions".to_string(),
                        ),
                    });
                }
            }
        }
        findings
    }
}

#[derive(Default)]
struct LoopFinder {
    loops: Vec<(usize, String, Option<u64>)>,
}

/// Extract a statically known iteration count from a `for` loop range
/// expression such as `0..N` or `0..=N`.
fn range_bound(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Range(range) => {
            let start = range.start.as_deref().and_then(int_literal)?;
            let end = range.end.as_deref().and_then(int_literal)?;
            if range.limits == syn::RangeLimits::Closed(Default::default()) {
                end.checked_sub(start)?.checked_add(1)
            } else {
                end.checked_sub(start)
            }
        }
        _ => None,
    }
}

fn int_literal(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(int),
            ..
        }) => int.base10_parse::<u64>().ok(),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for LoopFinder {
    fn visit_expr(&mut self, node: &'ast Expr) {
        match node {
            Expr::Loop(_) => {
                self.loops
                    .push((node.span().start().line, "loop".to_string(), None));
            }
            Expr::While(_) => {
                self.loops
                    .push((node.span().start().line, "while".to_string(), None));
            }
            Expr::ForLoop(for_loop) => {
                self.loops.push((
                    node.span().start().line,
                    "for".to_string(),
                    range_bound(&for_loop.expr),
                ));
            }
            _ => {}
        }
        visit::visit_expr(self, node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_file;

    #[test]
    fn flags_loop() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env) {
        loop {
            env.storage().instance().set(&symbol_short!("x"), &1);
        }
    }
}
        "#;
        let file = parse_file(src)?;
        let check = LargeLoopCheck;
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].check_name, "large-loop");
        assert_eq!(findings[0].function_name, "process");
        assert_eq!(findings[0].line, 5);
        Ok(())
    }

    #[test]
    fn flags_while() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env) {
        while true {
            let x = 1;
        }
    }
}
        "#;
        let file = parse_file(src)?;
        let check = LargeLoopCheck;
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].function_name, "process");
        assert_eq!(findings[0].line, 5);
        Ok(())
    }

    #[test]
    fn ignores_loops_inside_cfg_test() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env) {
        let _ = env;
    }
}

#[cfg(test)]
mod tests {
    use soroban_sdk::{contractimpl, Env};

    #[contractimpl]
    impl C {
        pub fn process(env: Env) {
            loop {
                env.storage().instance().set(&symbol_short!("x"), &1);
            }
        }
    }
}
        "#;
        let file = parse_file(src)?;
        let check = LargeLoopCheck;
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 0);
        Ok(())
    }

    #[test]
    fn configured_threshold_allows_small_bounded_loop() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env) {
        for i in 0..10 {
            let _ = i;
        }
    }
}
        "#;
        let file = parse_file(src)?;
        let check = LargeLoopCheck::new(LargeLoopOptions {
            max_iterations: Some(64),
        });
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 0);
        Ok(())
    }

    #[test]
    fn configured_threshold_flags_large_bounded_loop() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env) {
        for i in 0..100 {
            let _ = i;
        }
    }
}
        "#;
        let file = parse_file(src)?;
        let check = LargeLoopCheck::new(LargeLoopOptions {
            max_iterations: Some(64),
        });
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 5);
        Ok(())
    }

    #[test]
    fn configured_threshold_still_flags_unbounded_loops() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env) {
        loop {
            let x = 1;
        }
    }
}
        "#;
        let file = parse_file(src)?;
        let check = LargeLoopCheck::new(LargeLoopOptions {
            max_iterations: Some(64),
        });
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        Ok(())
    }

    #[test]
    fn parses_options_and_rejects_unknown_keys() {
        let value = serde_json::json!({ "max_iterations": 64 });
        let options = LargeLoopOptions::from_value(&value).expect("valid options");
        assert_eq!(options.max_iterations, Some(64));

        let bad = serde_json::json!({ "bogus": 1 });
        let err = LargeLoopOptions::from_value(&bad).expect_err("unknown key");
        assert!(err.contains("large-loop"));
        assert!(err.contains("bogus"));
    }
}
