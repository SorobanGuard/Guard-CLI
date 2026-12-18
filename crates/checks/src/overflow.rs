//! Unchecked `+`, `-`, `*`, shifts, `pow`, and compound assignments in contract methods.

use crate::util::{block_diverges, contractimpl_functions_excluding_test};
use crate::{Check, Finding, Severity};
use std::collections::HashSet;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Expr, ExprBinary, ExprMethodCall, File};

const CHECK_NAME: &str = "unchecked-arithmetic";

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

fn infer_severity_exprs(left: &Expr, right: &Expr) -> Severity {
    for operand in [left, right] {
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

/// Collect names of `const` / `static` items and associated consts in the file.
fn collect_const_names(file: &File) -> HashSet<String> {
    let mut v = ConstNameCollector {
        names: HashSet::new(),
    };
    v.visit_file(file);
    v.names
}

struct ConstNameCollector {
    names: HashSet<String>,
}

impl<'ast> Visit<'ast> for ConstNameCollector {
    fn visit_item_const(&mut self, i: &'ast syn::ItemConst) {
        self.names.insert(i.ident.to_string());
        visit::visit_item_const(self, i);
    }

    fn visit_item_static(&mut self, i: &'ast syn::ItemStatic) {
        self.names.insert(i.ident.to_string());
        visit::visit_item_static(self, i);
    }

    fn visit_impl_item_const(&mut self, i: &'ast syn::ImplItemConst) {
        self.names.insert(i.ident.to_string());
        visit::visit_impl_item_const(self, i);
    }

    fn visit_trait_item_const(&mut self, i: &'ast syn::TraitItemConst) {
        self.names.insert(i.ident.to_string());
        visit::visit_trait_item_const(self, i);
    }
}

/// Flags wrapping integer arithmetic that is not expressed via checked/saturating APIs.
///
/// Heuristic: in `#[contractimpl]` methods, binary `+`, `-`, `*`, `<<`, `>>` (and `+=`, `-=`,
/// `*=`, `<<=`, `>>=`) and `.pow()` calls where operands are not compile-time constants
/// (literals or named `const`/`static` items). Functions inside `#[cfg(test)]` or `mod tests`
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
        let consts = collect_const_names(file);
        let mut out = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            let fn_name = method.sig.ident.to_string();
            let mut v = ArithVisitor {
                fn_name: fn_name.clone(),
                block: &method.block,
                consts: &consts,
                guards: Vec::new(),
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

/// True if `expr` is a compile-time constant: a literal, a named `const`/`static`, or
/// `Self::NAME` / `Type::NAME` where `NAME` is a known const.
fn is_const_expr(expr: &Expr, consts: &HashSet<String>) -> bool {
    match expr {
        Expr::Lit(_) => true,
        Expr::Paren(p) => is_const_expr(&p.expr, consts),
        Expr::Group(g) => is_const_expr(&g.expr, consts),
        Expr::Unary(u) => is_const_expr(&u.expr, consts),
        Expr::Path(p) => {
            if let Some(ident) = p.path.get_ident() {
                return consts.contains(&ident.to_string());
            }
            if let Some(last) = p.path.segments.last() {
                return consts.contains(&last.ident.to_string());
            }
            false
        }
        _ => false,
    }
}

/// In syn 2, `a += b` is `ExprBinary` with `BinOp::AddAssign`, not a separate assign-op node.
fn is_unchecked_binary(e: &ExprBinary, consts: &HashSet<String>) -> bool {
    match &e.op {
        BinOp::Add(_) | BinOp::Sub(_) | BinOp::Mul(_) => {
            !(is_const_expr(&e.left, consts) && is_const_expr(&e.right, consts))
        }
        BinOp::Shl(_) | BinOp::Shr(_) => !is_const_expr(&e.right, consts),
        BinOp::AddAssign(_)
        | BinOp::SubAssign(_)
        | BinOp::MulAssign(_)
        | BinOp::ShlAssign(_)
        | BinOp::ShrAssign(_) => !is_const_expr(&e.right, consts),
        _ => false,
    }
}

/// A dominating guard that proves `a - b` cannot underflow.
#[derive(Clone)]
struct SubGuard {
    /// The operand that is known to be `>=` the other.
    larger: Expr,
    /// The operand that is known to be `<=` the other.
    smaller: Expr,
}

fn expr_matches(a: &Expr, b: &Expr) -> bool {
    a == b
}

/// Extract a guard from a comparison expression `a < b` / `a <= b` / `b > a` / `b >= a`,
/// meaning `b >= a` (so `b - a` is safe).
fn guard_from_cmp(expr: &Expr) -> Option<SubGuard> {
    let expr = match expr {
        Expr::Paren(p) => &*p.expr,
        Expr::Group(g) => &*g.expr,
        other => other,
    };
    let bin = match expr {
        Expr::Binary(b) => b,
        _ => return None,
    };
    match &bin.op {
        BinOp::Lt(_) | BinOp::Le(_) => Some(SubGuard {
            larger: (*bin.right).clone(),
            smaller: (*bin.left).clone(),
        }),
        BinOp::Gt(_) | BinOp::Ge(_) => Some(SubGuard {
            larger: (*bin.left).clone(),
            smaller: (*bin.right).clone(),
        }),
        _ => None,
    }
}

/// True if `e` is a `require!` / `assert!` macro invocation whose condition is a guard.
fn macro_guard(e: &Expr) -> Option<SubGuard> {
    let mac = match e {
        Expr::Macro(m) => &m.mac,
        _ => return None,
    };
    let name = mac.path.segments.last()?.ident.to_string();
    if name != "require" && name != "assert" {
        return None;
    }
    let tokens = mac.tokens.to_string();
    // Parse the first comma-separated argument as an expression.
    let first = tokens.split(',').next()?.trim().to_string();
    let cond: Expr = syn::parse_str(&first).ok()?;
    guard_from_cmp(&cond)
}

struct ArithVisitor<'a> {
    fn_name: String,
    block: &'a syn::Block,
    consts: &'a HashSet<String>,
    guards: Vec<SubGuard>,
    out: &'a mut Vec<Finding>,
}

impl ArithVisitor<'_> {
    fn is_guarded_sub(&self, left: &Expr, right: &Expr) -> bool {
        self.guards
            .iter()
            .any(|g| expr_matches(&g.larger, left) && expr_matches(&g.smaller, right))
    }

    fn push_finding(&mut self, op: &str, severity: Severity, line: usize, suggestion: String) {
        self.out.push(Finding {
            check_name: CHECK_NAME.to_string(),
            severity,
            file_path: String::new(),
            line,
            function_name: self.fn_name.clone(),
            description: format!(
                "Expression uses wrapping integer arithmetic (`{op}`) in `{}`. \
                 For asset amounts and balances prefer `checked_add`, `checked_sub`, \
                 `checked_mul`, or `saturating_*` to avoid silent overflow.",
                self.fn_name
            ),
            rule_url: Some(
                "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#unchecked-arithmetic-high--medium--low"
                    .to_string(),
            ),
            suggestion: Some(suggestion),
        });
    }
}

impl Visit<'_> for ArithVisitor<'_> {
    fn visit_expr_if(&mut self, i: &syn::ExprIf) {
        // `if a < b { <diverges> }` guards the remainder of the enclosing block.
        if let Some(guard) = guard_from_cmp(&i.cond) {
            if block_diverges(&i.then_branch) {
                self.guards.push(guard);
                visit::visit_expr_if(self, i);
                self.guards.pop();
                return;
            }
        }
        // `if a >= b { ... a - b ... }` guards only inside the then-branch.
        if let Some(guard) = guard_from_cmp(&i.cond) {
            self.guards.push(guard);
            for stmt in &i.then_branch.stmts {
                self.visit_stmt(stmt);
            }
            self.guards.pop();
            if let Some((_, else_branch)) = &i.else_branch {
                self.visit_expr(else_branch);
            }
            return;
        }
        visit::visit_expr_if(self, i);
    }

    fn visit_expr_macro(&mut self, i: &syn::ExprMacro) {
        if let Some(guard) = macro_guard(&Expr::Macro(i.clone())) {
            self.guards.push(guard);
        }
        visit::visit_expr_macro(self, i);
    }

    fn visit_expr_binary(&mut self, i: &ExprBinary) {
        if is_unchecked_binary(i, self.consts) && !uses_safe_arithmetic(self.block, i) {
            let op = match &i.op {
                BinOp::Add(_) => "+",
                BinOp::Sub(_) => "-",
                BinOp::Mul(_) => "*",
                BinOp::Shl(_) => "<<",
                BinOp::Shr(_) => ">>",
                BinOp::AddAssign(_) => "+=",
                BinOp::SubAssign(_) => "-=",
                BinOp::MulAssign(_) => "*=",
                BinOp::ShlAssign(_) => "<<=",
                BinOp::ShrAssign(_) => ">>=",
                _ => "?",
            };
            let is_sub = matches!(&i.op, BinOp::Sub(_));
            if is_sub && self.is_guarded_sub(&i.left, &i.right) {
                visit::visit_expr_binary(self, i);
                return;
            }
            let severity = infer_severity(i);
            let suggestion = match &i.op {
                BinOp::Shl(_) | BinOp::Shr(_) | BinOp::ShlAssign(_) | BinOp::ShrAssign(_) => {
                    format!(
                        "Check the shift amount is less than the bit width before using `{op}`, \
                         or use `checked_shl`/`checked_shr`."
                    )
                }
                _ => format!(
                    "Replace `{op}` with `checked_add`/`checked_sub`/`checked_mul` and \
                     handle overflow explicitly, or use `saturating_add`/`saturating_sub` \
                     if saturating semantics are acceptable."
                ),
            };
            self.push_finding(op, severity, i.span().start().line, suggestion);
        }
        visit::visit_expr_binary(self, i);
    }

    fn visit_expr_method_call(&mut self, i: &ExprMethodCall) {
        let name = i.method.to_string();
        if name == "pow" && !uses_safe_arithmetic(self.block, &dummy_binary(i)) {
            let severity = infer_severity_exprs(&i.receiver, i.args.first().unwrap_or(&i.receiver));
            self.push_finding(
                "pow",
                severity,
                i.span().start().line,
                "Replace `.pow()` with `checked_pow` and handle overflow explicitly, or use \
                 `saturating_pow` if saturating semantics are acceptable."
                    .to_string(),
            );
        }
        visit::visit_expr_method_call(self, i);
    }
}

/// Build a synthetic `ExprBinary` for `uses_safe_arithmetic` when checking a method call.
fn dummy_binary(i: &ExprMethodCall) -> ExprBinary {
    let right = i
        .args
        .first()
        .cloned()
        .unwrap_or_else(|| (*i.receiver).clone());
    ExprBinary {
        attrs: Vec::new(),
        left: i.receiver.clone(),
        op: BinOp::Mul(Default::default()),
        right: Box::new(right),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn financial_names_with_index_substrings_stay_high() {
        use super::{severity_for_operand_name as sev, Severity};
        assert_eq!(sev("deposit"), Some(Severity::High));
        assert_eq!(sev("discount"), Some(Severity::High));
        assert_eq!(sev("user_deposit"), Some(Severity::High));
    }

    #[test]
    fn index_names_still_low() {
        use super::{severity_for_operand_name as sev, Severity};
        assert_eq!(sev("item_count"), Some(Severity::Low));
        assert_eq!(sev("posIndex"), Some(Severity::Low));
        assert_eq!(sev("counter"), Some(Severity::Low));
        assert_eq!(sev("i"), Some(Severity::Low));
    }

    use super::*;
    use crate::Check;
    use syn::parse_file;

    #[test]
    fn flags_add_of_parameters() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};

pub struct C;

#[contractimpl]
impl C {
    pub fn sum(env: Env, a: i128, b: i128) -> i128 {
        let _ = env;
        a + b
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Medium);
        Ok(())
    }

    #[test]
    fn ignores_literal_plus_literal() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};

pub struct C;

#[contractimpl]
impl C {
    pub fn f(env: Env) -> i128 {
        let _ = env;
        1 + 2
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn passes_with_checked_add() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};

pub struct C;

#[contractimpl]
impl C {
    pub fn sum(env: Env, a: i128, b: i128) -> Option<i128> {
        let _ = env;
        a.checked_add(b)
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn flags_add_assign() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};

pub struct C;

#[contractimpl]
impl C {
    pub fn acc(env: Env, mut x: i128, y: i128) {
        let _ = env;
        x += y;
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        Ok(())
    }

    #[test]
    fn ignores_add_assign_of_literal() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};

pub struct C;

#[contractimpl]
impl C {
    pub fn acc(env: Env, mut x: i128) {
        let _ = env;
        x += 1;
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn flags_add_assign_of_non_literal() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};

pub struct C;

#[contractimpl]
impl C {
    pub fn acc(env: Env, mut x: i128, y: i128) {
        let _ = env;
        x += y;
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        Ok(())
    }

    #[test]
    fn ignores_non_contractimpl() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::Env;

pub struct C;

impl C {
    pub fn sum(env: Env, a: i128, b: i128) -> i128 {
        let _ = env;
        a + b
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn financial_name_gets_high_severity() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};
pub struct C;
#[contractimpl]
impl C {
    pub fn transfer(env: Env, amount: i128, fee: i128) -> i128 {
        let _ = env;
        amount - fee
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::High);
        Ok(())
    }

    #[test]
    fn field_operand_gets_high_severity() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};
pub struct C;
#[contractimpl]
impl C {
    pub fn credit(env: Env, amount: i128) -> i128 {
        let _ = env;
        self.balance + amount
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::High);
        Ok(())
    }

    #[test]
    fn index_name_gets_low_severity() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};
pub struct C;
#[contractimpl]
impl C {
    pub fn next(env: Env, i: u32) -> u32 {
        let _ = env;
        i + 1
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Low);
        Ok(())
    }

    #[test]
    fn discarded_checked_add_does_not_suppress_later_unchecked_add() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, a: i128, b: i128) -> i128 {
        let _ = env;
        let _preview = a.checked_add(b);
        a + b
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        Ok(())
    }

    #[test]
    fn flags_unguarded_arithmetic_despite_guarded_arithmetic_in_same_function() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, a: i128, b: i128) -> i128 {
        let _ = env;
        let _ = a.checked_add(1);
        b + a
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Medium);
        Ok(())
    }

    #[test]
    fn ignores_const_times_literal() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};
const DAY: u32 = 17280;
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env) -> u32 {
        let _ = env;
        DAY * 30
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn flags_const_times_runtime() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};
const DAY: u32 = 17280;
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, k: u32) -> u32 {
        let _ = env;
        DAY * k
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        Ok(())
    }

    #[test]
    fn ignores_associated_const_plus_literal() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};
pub struct C;
impl C {
    const LIMIT: u32 = 10;
}
#[contractimpl]
impl C {
    pub fn f(env: Env) -> u32 {
        let _ = env;
        Self::LIMIT + 1
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn guarded_subtraction_not_flagged() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env, panic_with_error};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, bal: i128, amount: i128) -> i128 {
        let _ = env;
        if bal < amount { panic_with_error!(&env, Error::Insufficient); }
        bal - amount
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn swapped_operands_after_guard_still_flagged() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env, panic_with_error};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, bal: i128, amount: i128) -> i128 {
        let _ = env;
        if bal < amount { panic_with_error!(&env, Error::Insufficient); }
        amount - bal
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        Ok(())
    }

    #[test]
    fn flags_pow_and_shift() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};
pub struct C;
#[contractimpl]
impl C {
    pub fn f(env: Env, amount: i128, k: u32) -> i128 {
        let _ = env;
        let a = amount.pow(k);
        let b = amount << k;
        a + b
    }
}
"#,
        )?;
        let hits = UncheckedArithmeticCheck.run(&file, "");
        assert_eq!(hits.len(), 3);
        Ok(())
    }
}
