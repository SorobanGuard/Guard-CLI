//! Unchecked `+`, `-`, `*`, and compound assignments in contract methods.

use crate::util::contractimpl_functions_excluding_test;
use crate::{Check, Finding, Severity};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Expr, ExprBinary, ExprMethodCall, File};

const CHECK_NAME: &str = "unchecked-arithmetic";
const MUL_DIV_CHECK_NAME: &str = "mul-div-intermediate-overflow";

/// Variable-name fragments that suggest index/counter math → downgrade to Low.
const INDEX_NAMES: &[&str] = &["idx", "index", "count", "len", "offset", "pos", "step"];
/// Single-char index variables (exact match).
const INDEX_CHARS: &[&str] = &["i", "j", "k", "n", "x", "y", "z"];
/// Variable-name fragments that suggest financial math → upgrade to High.
const FINANCIAL_NAMES: &[&str] = &[
    "amount", "balance", "fee", "price", "supply", "reward", "stake", "fund", "value", "total",
    "deposit", "discount",
];

/// Split an identifier into lowercase words on `_` and camelCase boundaries.
fn name_words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if (c == '_' || (c.is_uppercase() && prev_lower)) && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
        if c != '_' {
            current.extend(c.to_lowercase());
        }
        prev_lower = c.is_lowercase() || c.is_ascii_digit();
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn severity_for_operand_name(name: &str) -> Option<Severity> {
    let lower = name.to_lowercase();
    for &fin in FINANCIAL_NAMES {
        if lower.contains(fin) {
            return Some(Severity::High);
        }
    }
    // Match index fragments only at the start of a word (`idx`, `item_count`,
    // `posIndex`), so financial names like `deposit`/`discount` don't collide
    // with `pos`/`count` mid-word.
    if name_words(name)
        .iter()
        .any(|word| INDEX_NAMES.iter().any(|idx| word.starts_with(idx)))
    {
        return Some(Severity::Low);
    }
    if INDEX_CHARS.contains(&lower.as_str()) {
        return Some(Severity::Low);
    }
    None
}

/// Extract a name fragment from an operand for the severity heuristic. Handles bare
/// idents plus the common shapes of contract arithmetic: `self.balance` (field access),
/// `balances[i]` (index base), and `pool.reserve()` (method call).
fn operand_name(e: &Expr) -> Option<String> {
    match e {
        Expr::Path(p) => p.path.get_ident().map(|i| i.to_string()),
        Expr::Field(f) => match &f.member {
            syn::Member::Named(id) => Some(id.to_string()),
            syn::Member::Unnamed(_) => None,
        },
        Expr::Index(i) => operand_name(&i.expr),
        Expr::MethodCall(m) => Some(m.method.to_string()),
        Expr::Reference(r) => operand_name(&r.expr),
        Expr::Paren(p) => operand_name(&p.expr),
        _ => None,
    }
}

fn infer_severity(e: &ExprBinary) -> Severity {
    for operand in [&*e.left, &*e.right] {
        if let Some(name) = operand_name(operand) {
            if let Some(sev) = severity_for_operand_name(&name) {
                return sev;
            }
        }
    }
    Severity::Medium
}

/// Returns true if `block` contains any `checked_*` or `saturating_*` method call,
/// indicating the function already uses safe arithmetic and should not be flagged.
fn uses_safe_arithmetic(block: &syn::Block, binary_expr: &ExprBinary) -> bool {
    let mut v = SafeArithScan {
        binary_expr,
        found: false,
    };
    v.visit_block(block);
    v.found
}

struct SafeArithScan<'a> {
    binary_expr: &'a ExprBinary,
    found: bool,
}

impl<'ast> Visit<'ast> for SafeArithScan<'_> {
    fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
        if !self.found {
            let name = i.method.to_string();
            if name.starts_with("checked_") || name.starts_with("saturating_") {
                if let Some(arg) = i.args.first() {
                    let left = &*self.binary_expr.left;
                    let right = &*self.binary_expr.right;
                    let recv = &*i.receiver;
                    let operands_match =
                        (left == recv && right == arg) || (right == recv && left == arg);
                    // Only suppress when the `checked_*` call guards *this* expression, i.e.
                    // it sits at the same source location. An operand-equal `checked_*` on
                    // another line (e.g. an earlier discarded computation) is unrelated and
                    // must not silence a genuinely unchecked `a + b`.
                    let same_site = i.span().start().line == self.binary_expr.span().start().line;
                    if operands_match && same_site {
                        self.found = true;
                    }
                }
            }
        }
        visit::visit_expr_method_call(self, i);
    }
}

/// Flags wrapping integer arithmetic that is not expressed via checked/saturating APIs.
///
/// Heuristic: in `#[contractimpl]` methods, binary `+`, `-`, `*` (and `+=`, `-=`, `*=`) where
/// both operands are not compile-time literals. Functions inside `#[cfg(test)]` or `mod tests`
/// are excluded.
///
/// `/` and `%` are intentionally excluded from this check: division cannot overflow (except
/// `i*/i*::MIN / -1` which panics rather than wraps), and truncation/remainder concerns are
/// covered by the dedicated `integer-division-truncation` check instead.
pub struct UncheckedArithmeticCheck;

impl Check for UncheckedArithmeticCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let fn_name = method.sig.ident.to_string();
            let mut v = ArithVisitor {
                fn_name: fn_name.clone(),
                block: &method.block,
                out: &mut out,
            };
            v.visit_block(&method.block);
        }
        out
    }
}

fn is_literal_expr(expr: &Expr) -> bool {
    matches!(expr, Expr::Lit(_))
}

/// In syn 2, `a += b` is `ExprBinary` with `BinOp::AddAssign`, not a separate assign-op node.
fn is_unchecked_binary(e: &ExprBinary) -> bool {
    match &e.op {
        BinOp::Add(_) | BinOp::Sub(_) | BinOp::Mul(_) => {
            !(is_literal_expr(&e.left) && is_literal_expr(&e.right))
        }
        BinOp::AddAssign(_) | BinOp::SubAssign(_) | BinOp::MulAssign(_) => {
            !is_literal_expr(&e.right)
        }
        _ => false,
    }
}

struct ArithVisitor<'a> {
    fn_name: String,
    block: &'a syn::Block,
    out: &'a mut Vec<Finding>,
}

impl Visit<'_> for ArithVisitor<'_> {
    fn visit_expr_binary(&mut self, i: &ExprBinary) {
        if is_unchecked_binary(i) && !uses_safe_arithmetic(self.block, i) {
            let op = match &i.op {
                BinOp::Add(_) => "+",
                BinOp::Sub(_) => "-",
                BinOp::Mul(_) => "*",
                BinOp::AddAssign(_) => "+=",
                BinOp::SubAssign(_) => "-=",
                BinOp::MulAssign(_) => "*=",
                _ => "?",
            };
            let severity = infer_severity(i);
            self.out.push(Finding {
                check_name: CHECK_NAME.to_string(),
                severity,
                file_path: String::new(),
                line: i.span().start().line,
                function_name: self.fn_name.clone(),
                description: format!(
                    "Expression uses wrapping integer arithmetic (`{op}`) in `{}`. \
                     For asset amounts and balances prefer `checked_add`, `checked_sub`, \
                     `checked_mul`, or `saturating_*` to avoid silent overflow.",
                    self.fn_name
                ),
                rule_url: Some(
                    "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#unchecked-arithmetic"
                        .to_string()
                ),
            });
        }
        visit::visit_expr_binary(self, i);
    }
}

/// Flags `a * b / c` (and `a.checked_mul(b)?.checked_div(c)?`) where the intermediate
/// product can overflow a 128-bit integer even though the final quotient fits.
///
/// Only reports when both factors are runtime 128-bit values (neither a literal nor a
/// `const`), and skips operands that are widened first (`I256`/`U256`), named `mul_div`
/// helpers, or factors with a visible upper bound.
pub struct MulDivIntermediateOverflowCheck;

impl Check for MulDivIntermediateOverflowCheck {
    fn name(&self) -> &str {
        MUL_DIV_CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let fn_name = method.sig.ident.to_string();
            let mut v = MulDivVisitor {
                fn_name: fn_name.clone(),
                out: &mut out,
            };
            v.visit_block(&method.block);
        }
        out
    }
}

/// Returns true if the expression is a compile-time constant (literal or `const` path).
fn is_const_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(_) => true,
        Expr::Path(p) => p
            .path
            .get_ident()
            .map(|i| i.to_string().chars().all(|c| c.is_uppercase() || c == '_'))
            .unwrap_or(false),
        Expr::Paren(p) => is_const_expr(&p.expr),
        Expr::Reference(r) => is_const_expr(&r.expr),
        _ => false,
    }
}

/// Returns true if the expression is widened to a 256-bit type before the multiply.
fn is_widened(expr: &Expr) -> bool {
    match expr {
        Expr::MethodCall(m) => {
            let name = m.method.to_string();
            name == "into" || name == "try_into" || name == "from" || name == "widen"
        }
        Expr::Call(c) => match &c.func {
            Expr::Path(p) => p
                .path
                .segments
                .last()
                .map(|s| {
                    let n = s.ident.to_string();
                    n == "I256" || n == "U256" || n == "from" || n == "widen"
                })
                .unwrap_or(false),
            _ => false,
        },
        Expr::Paren(p) => is_widened(&p.expr),
        Expr::Reference(r) => is_widened(&r.expr),
        _ => false,
    }
}

/// Returns true if the expression is a named `mul_div`-style helper call.
fn is_mul_div_helper(expr: &Expr) -> bool {
    match expr {
        Expr::MethodCall(m) => {
            let n = m.method.to_string().to_lowercase();
            n.contains("mul_div") || n.contains("muldiv")
        }
        Expr::Call(c) => match &c.func {
            Expr::Path(p) => p
                .path
                .segments
                .last()
                .map(|s| {
                    let n = s.ident.to_string().to_lowercase();
                    n.contains("mul_div") || n.contains("muldiv")
                })
                .unwrap_or(false),
            _ => false,
        },
        Expr::Paren(p) => is_mul_div_helper(&p.expr),
        Expr::Reference(r) => is_mul_div_helper(&r.expr),
        _ => false,
    }
}

/// Returns true if the expression has a visible upper bound (e.g. `min(..)`, `clamp(..)`,
/// or a comparison guard).
fn has_visible_bound(expr: &Expr) -> bool {
    match expr {
        Expr::MethodCall(m) => {
            let n = m.method.to_string();
            n == "min" || n == "clamp" || n == "saturating_mul"
        }
        Expr::Call(c) => match &c.func {
            Expr::Path(p) => p
                .path
                .segments
                .last()
                .map(|s| {
                    let n = s.ident.to_string();
                    n == "min" || n == "clamp"
                })
                .unwrap_or(false),
            _ => false,
        },
        Expr::Paren(p) => has_visible_bound(&p.expr),
        Expr::Reference(r) => has_visible_bound(&r.expr),
        _ => false,
    }
}

/// Returns true if the expression is a 128-bit runtime value (not a literal/const, not widened).
fn is_runtime_128(expr: &Expr) -> bool {
    !is_const_expr(expr) && !is_widened(expr) && !has_visible_bound(expr)
}

fn mul_div_severity(a: &Expr, b: &Expr) -> Severity {
    for operand in [a, b] {
        if let Some(name) = operand_name(operand) {
            if let Some(sev) = severity_for_operand_name(&name) {
                if sev == Severity::High {
                    return Severity::Medium;
                }
            }
        }
    }
    Severity::Low
}

struct MulDivVisitor<'a> {
    fn_name: String,
    out: &'a mut Vec<Finding>,
}

impl MulDivVisitor<'_> {
    fn report(&mut self, line: usize, a: &Expr, b: &Expr) {
        let severity = mul_div_severity(a, b);
        self.out.push(Finding {
            check_name: MUL_DIV_CHECK_NAME.to_string(),
            severity,
            file_path: String::new(),
            line,
            function_name: self.fn_name.clone(),
            description: format!(
                "Multiplication followed by division in `{}` can overflow the 128-bit \
                 intermediate product even when the final result fits. Widen to `I256` \
                 for the intermediate product (e.g. `I256::from(a) * I256::from(b) / I256::from(c)`).",
                self.fn_name
            ),
            rule_url: Some(
                "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#mul-div-intermediate-overflow"
                    .to_string()
            ),
        });
    }
}

impl Visit<'_> for MulDivVisitor<'_> {
    fn visit_expr_binary(&mut self, i: &ExprBinary) {
        // Operator form: `(a * b) / c`.
        if let BinOp::Div(_) = &i.op {
            if let Expr::Binary(inner) = &*i.left {
                if let BinOp::Mul(_) = &inner.op {
                    if is_runtime_128(&inner.left) && is_runtime_128(&inner.right) {
                        self.report(i.span().start().line, &inner.left, &inner.right);
                    }
                }
            }
        }
        visit::visit_expr_binary(self, i);
    }

    fn visit_expr_method_call(&mut self, i: &ExprMethodCall) {
        // Checked form: `a.checked_mul(b)?.checked_div(c)?`.
        if i.method == "checked_div" {
            if let Expr::MethodCall(inner) = &*i.receiver {
                if inner.method == "checked_mul" {
                    if let Some(arg) = inner.args.first() {
                        if is_runtime_128(&inner.receiver) && is_runtime_128(arg) {
                            self.report(i.span().start().line, &inner.receiver, arg);
                        }
                    }
                }
            }
        }
        visit::visit_expr_method_call(self, i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_str;

    fn run_check(src: &str) -> Vec<Finding> {
        let file: File = parse_str(src).unwrap();
        MulDivIntermediateOverflowCheck.run(&file, src)
    }

    #[test]
    fn flags_operator_form() {
        let src = r#"
            #[contractimpl]
            impl Contract {
                pub fn f(amount: i128, price: i128, scale: i128) -> i128 {
                    amount * price / scale
                }
            }
        "#;
        let findings = run_check(src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].check_name, MUL_DIV_CHECK_NAME);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn flags_checked_form() {
        let src = r#"
            #[contractimpl]
            impl Contract {
                pub fn f(amount: i128, price: i128, scale: i128) -> i128 {
                    amount.checked_mul(price).unwrap().checked_div(scale).unwrap()
                }
            }
        "#;
        let findings = run_check(src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].check_name, MUL_DIV_CHECK_NAME);
    }

    #[test]
    fn ignores_i256_widened() {
        let src = r#"
            #[contractimpl]
            impl Contract {
                pub fn f(amount: i128, price: i128, scale: i128) -> i128 {
                    (I256::from(amount) * I256::from(price) / I256::from(scale)).try_into().unwrap()
                }
            }
        "#;
        assert!(run_check(src).is_empty());
    }

    #[test]
    fn ignores_constant_factor() {
        let src = r#"
            #[contractimpl]
            impl Contract {
                pub fn f(amount: i128, scale: i128) -> i128 {
                    amount * 100 / scale
                }
            }
        "#;
        assert!(run_check(src).is_empty());
    }

    #[test]
    fn ignores_bounded_factor() {
        let src = r#"
            #[contractimpl]
            impl Contract {
                pub fn f(amount: i128, price: i128, scale: i128) -> i128 {
                    amount.min(price) * price / scale
                }
            }
        "#;
        assert!(run_check(src).is_empty());
    }
}
