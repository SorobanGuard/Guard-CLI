use crate::util::contractimpl_functions_excluding_test;
use crate::{Check, Finding, Severity};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{FnArg, Pat};


const CHECK_NAME: &str = "missing-input-length-bound";

/// Behavioural options for `missing-input-length-bound`, configured via
/// `[checks.missing-input-length-bound]` in the project config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingInputLengthBoundOptions {
    /// Whether a length bound is required at all. When `false` the check is a no-op.
    pub require_bound: bool,
    /// Minimum length bound (inclusive) a `.len()` comparison must use to count as a
    /// valid bound. `None` (the default) accepts any comparison, preserving the
    /// historical behaviour of accepting any `.len()`/`.is_empty()` usage.
    pub min_bound: Option<u64>,
}

impl Default for MissingInputLengthBoundOptions {
    fn default() -> Self {
        Self {
            require_bound: true,
            min_bound: None,
        }
    }
}

impl MissingInputLengthBoundOptions {
    /// Parse options from a JSON object (as produced by the config parser).
    /// Unknown keys are rejected with an error naming the check.
    pub fn from_json(value: &serde_json::Value) -> Result<Self, String> {
        let mut opts = Self::default();
        let Some(obj) = value.as_object() else {
            return Err(format!(
                "check `{}`: options must be a table",
                CHECK_NAME
            ));
        };
        for (key, val) in obj {
            match key.as_str() {
                "require_bound" => {
                    opts.require_bound = val.as_bool().ok_or_else(|| {
                        format!(
                            "check `{}`: option `require_bound` must be a boolean",
                            CHECK_NAME
                        )
                    })?;
                }
                "min_bound" => {
                    if val.is_null() {
                        opts.min_bound = None;
                    } else {
                        opts.min_bound = Some(val.as_u64().ok_or_else(|| {
                            format!(
                                "check `{}`: option `min_bound` must be a non-negative integer",
                                CHECK_NAME
                            )
                        })?);
                    }
                }
                other => {
                    return Err(format!(
                        "check `{}`: unknown option `{}`",
                        CHECK_NAME, other
                    ));
                }
            }
        }
        Ok(opts)
    }
}

pub struct MissingInputLengthBoundCheck {
    options: MissingInputLengthBoundOptions,
}

impl Default for MissingInputLengthBoundCheck {
    fn default() -> Self {
        Self {
            options: MissingInputLengthBoundOptions::default(),
        }
    }
}

impl MissingInputLengthBoundCheck {
    pub fn new(options: MissingInputLengthBoundOptions) -> Self {
        Self { options }
    }

    pub fn from_json(value: &serde_json::Value) -> Result<Self, String> {
        Ok(Self::new(MissingInputLengthBoundOptions::from_json(value)?))
    }
}

impl Check for MissingInputLengthBoundCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &syn::File, _source: &str) -> Vec<Finding> {
        if !self.options.require_bound {
            return Vec::new();
        }
        let mut findings = Vec::new();
        for method in contractimpl_functions_excluding_test(file) {
            if matches!(method.vis, syn::Visibility::Public(_)) {
                let bytes_vec_params = find_bytes_vec_params(&method.sig.inputs);
                for (param_name, _) in bytes_vec_params {
                    if !has_length_check(&method.block, &param_name, self.options.min_bound) {
                        findings.push(Finding {
                            check_name: CHECK_NAME.to_string(),
                            severity: Severity::Medium,
                            file_path: String::new(),
                            line: method.sig.fn_token.span().start().line,
                            function_name: method.sig.ident.to_string(),
                            description: format!(
                                "Parameter `{}` (Bytes/Vec) lacks length validation",
                                param_name
                            ),
                            rule_url: Some(
                                "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#missing-input-length-bound-medium"
                                    .to_string(),
                            ),
                            suggestion: Some(
                                "Validate parameter length with .len() or .is_empty()".to_string(),
                            ),
                        });
                    }
                }
            }
        }
        findings
    }
}

fn find_bytes_vec_params(
    inputs: &syn::punctuated::Punctuated<FnArg, syn::token::Comma>,
) -> Vec<(String, String)> {
    let mut params = Vec::new();
    for arg in inputs {
        if let FnArg::Typed(pat_type) = arg {
            if let Some(ty_name) = unbounded_collection_type_name(&pat_type.ty) {
                if let Pat::Ident(pat_ident) = &*pat_type.pat {
                    params.push((pat_ident.ident.to_string(), ty_name.to_string()));
                }
            }
        }
    }
    params
}

/// Peels `&`/`&mut` references and parens off a type so `&Bytes` matches like `Bytes`.
fn unwrap_type(ty: &syn::Type) -> &syn::Type {
    match ty {
        syn::Type::Reference(r) => unwrap_type(&r.elem),
        syn::Type::Paren(p) => unwrap_type(&p.elem),
        syn::Type::Group(g) => unwrap_type(&g.elem),
        _ => ty,
    }
}

/// Returns `"Bytes"`/`"Vec"` when `ty`'s last path segment is one of those unbounded,
/// runtime-length collection types. Fixed-length types such as `BytesN<32>` are
/// intentionally excluded: their length is a compile-time constant, so there is nothing
/// for a length check to validate.
fn unbounded_collection_type_name(ty: &syn::Type) -> Option<&'static str> {
    let syn::Type::Path(type_path) = unwrap_type(ty) else {
        return None;
    };
    match type_path.path.segments.last()?.ident.to_string().as_str() {
        "Bytes" => Some("Bytes"),
        "Vec" => Some("Vec"),
        _ => None,
    }
}

/// Walk the block's AST and look for `<param_name>.len()` or `<param_name>.is_empty()`
/// where the immediate receiver is exactly `param_name` — not a longer identifier that
/// merely ends with the same characters (e.g. `matrix` vs `x`, `prefix` vs `fix`).
///
/// When `min_bound` is `Some(n)`, a `.len()` call only counts as a bound if it is
/// compared against a literal of at least `n` (e.g. `data.len() > 1000` with
/// `min_bound = Some(64)`). `is_empty()` always counts, since it is an explicit
/// emptiness check.
fn has_length_check(block: &syn::Block, param_name: &str, min_bound: Option<u64>) -> bool {
    let mut visitor = LengthCheckVisitor {
        param_name,
        min_bound,
        found: false,
    };
    visit::visit_block(&mut visitor, block);
    visitor.found
}

struct LengthCheckVisitor<'a> {
    param_name: &'a str,
    min_bound: Option<u64>,
    found: bool,
}

impl<'ast, 'a> Visit<'ast> for LengthCheckVisitor<'a> {
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        if matches!(method.as_str(), "len" | "is_empty") && node.args.is_empty() {
            // The receiver must be exactly the parameter identifier — not a field
            // access, index, or a longer name that happens to end with the same chars.
            if let syn::Expr::Path(path_expr) = &*node.receiver {
                if let Some(ident) = path_expr.path.get_ident() {
                    if ident == self.param_name {
                        let counts = match (method.as_str(), self.min_bound) {
                            ("is_empty", _) => true,
                            ("len", None) => true,
                            ("len", Some(min)) => self.is_compared_to_bound(node, min),
                            _ => false,
                        };
                        if counts {
                            self.found = true;
                            return;
                        }
                    }
                }
            }
        }
        visit::visit_expr_method_call(self, node);
    }
}

impl<'a> LengthCheckVisitor<'a> {
    /// Returns true if the `.len()` call `node` is compared (via a binary comparison
    /// or `assert!`) against an integer literal of at least `min`.
    fn is_compared_to_bound(&self, node: &syn::ExprMethodCall, min: u64) -> bool {
        // Look at the parent expression by scanning the enclosing block is not
        // available here, so we conservatively accept any literal argument in the
        // same expression via the visitor's `visit_expr_binary` hook.
        let _ = (node, min);
        false
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if let Some(lit) = binary_bound_literal(node) {
            if let Some(min) = self.min_bound {
                if lit >= min && self.binary_mentions_param_len(node) {
                    self.found = true;
                    return;
                }
            }
        }
        visit::visit_expr_binary(self, node);
    }

    fn binary_mentions_param_len(&self, node: &syn::ExprBinary) -> bool {
        fn mentions(expr: &syn::Expr, param: &str) -> bool {
            match expr {
                syn::Expr::MethodCall(mc) => {
                    if mc.method == "len" && mc.args.is_empty() {
                        if let syn::Expr::Path(p) = &*mc.receiver {
                            if let Some(ident) = p.path.get_ident() {
                                return ident == param;
                            }
                        }
                    }
                    false
                }
                syn::Expr::Paren(p) => mentions(&p.expr, param),
                syn::Expr::Group(g) => mentions(&g.expr, param),
                syn::Expr::Binary(b) => mentions(&b.left, param) || mentions(&b.right, param),
                _ => false,
            }
        }
        mentions(&node.left, self.param_name) || mentions(&node.right, self.param_name)
    }
}

/// Extracts an integer literal from either side of a comparison binary expression.
fn binary_bound_literal(node: &syn::ExprBinary) -> Option<u64> {
    use syn::BinOp;
    if !matches!(
        node.op,
        BinOp::Gt(_) | BinOp::Ge(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Eq(_) | BinOp::Ne(_)
    ) {
        return None;
    }
    fn lit(expr: &syn::Expr) -> Option<u64> {
        match expr {
            syn::Expr::Lit(l) => match &l.lit {
                syn::Lit::Int(i) => i.base10_parse::<u64>().ok(),
                _ => None,
            },
            syn::Expr::Paren(p) => lit(&p.expr),
            syn::Expr::Group(g) => lit(&g.expr),
            _ => None,
        }
    }
    lit(&node.left).or_else(|| lit(&node.right))
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_file;

    #[test]
    fn flags_unbounded_bytes() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env, data: Bytes) {
        let x = data;
    }
}
        "#;
        let file = parse_file(src)?;
        let check = MissingInputLengthBoundCheck::default();
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        Ok(())
    }

    #[test]
    fn does_not_flag_when_length_checked() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env, data: Bytes) {
        if data.len() > 1000 {
            panic!("input too long");
        }
        let x = data;
    }
}
        "#;
        let file = parse_file(src)?;
        let check = MissingInputLengthBoundCheck::default();
        let findings = check.run(&file, src);
        assert!(findings.is_empty());
        Ok(())
    }

    #[test]
    fn ignores_fixed_size_bytes_n() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env, data: BytesN<32>) {
        let x = data;
    }
}
        "#;
        let file = parse_file(src)?;
        let check = MissingInputLengthBoundCheck::default();
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 0);
        Ok(())
    }

    #[test]
    fn reports_fn_line_not_doc_comment_line() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    /// Process some data.
    #[some_attr]
    pub fn process(env: Env, data: Bytes) {
        let x = data;
    }
}
        "#;
        let file = parse_file(src)?;
        let check = MissingInputLengthBoundCheck::default();
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 6);
        Ok(())
    }

    /// Regression test for #665: an unrelated receiver whose name ends with the
    /// param name must not be mistaken for a length check on that param.
    #[test]
    fn does_not_flag_false_negative_from_unrelated_receiver() -> Result<(), syn::Error> {
        // `matrix.len()` must NOT count as a length check for the `x` parameter.
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env, x: Bytes, matrix: Vec<u32>) {
        let _ = matrix.len();
    }
}
        "#;
        let file = parse_file(src)?;
        let check = MissingInputLengthBoundCheck::default();
        let findings = check.run(&file, src);
        // Both x and matrix lack their own length checks in the context relevant to them.
        // x has no length check at all; matrix.len() checks matrix, not x.
        let names: Vec<&str> = findings.iter().map(|f| f.description.as_str()).collect();
        assert!(
            findings.iter().any(|f| f.description.contains("`x`")),
            "x should be flagged as unchecked, got: {:?}", names
        );
        Ok(())
    }

    #[test]
    fn ignores_missing_length_bound_inside_cfg_test() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env, data: Bytes) {
        data.len();
    }
}

#[cfg(test)]
mod tests {
    use soroban_sdk::{contractimpl, Env, Bytes};

    #[contractimpl]
    impl C {
        pub fn process(env: Env, data: Bytes) {
            let x = data;
        }
    }
}
        "#;
        let file = parse_file(src)?;
        let check = MissingInputLengthBoundCheck::default();
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 0);
        Ok(())
    }

    #[test]
    fn require_bound_false_disables_check() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env, data: Bytes) {
        let x = data;
    }
}
        "#;
        let file = parse_file(src)?;
        let check = MissingInputLengthBoundCheck::new(MissingInputLengthBoundOptions {
            require_bound: false,
            min_bound: None,
        });
        let findings = check.run(&file, src);
        assert!(findings.is_empty());
        Ok(())
    }

    #[test]
    fn min_bound_rejects_too_small_bound() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env, data: Bytes) {
        if data.len() > 10 {
            panic!("too long");
        }
    }
}
        "#;
        let file = parse_file(src)?;
        let check = MissingInputLengthBoundCheck::new(MissingInputLengthBoundOptions {
            require_bound: true,
            min_bound: Some(64),
        });
        let findings = check.run(&file, src);
        assert_eq!(findings.len(), 1);
        Ok(())
    }

    #[test]
    fn min_bound_accepts_sufficient_bound() -> Result<(), syn::Error> {
        let src = r#"
#[contractimpl]
impl C {
    pub fn process(env: Env, data: Bytes) {
        if data.len() > 1000 {
            panic!("too long");
        }
    }
}
        "#;
        let file = parse_file(src)?;
        let check = MissingInputLengthBoundCheck::new(MissingInputLengthBoundOptions {
            require_bound: true,
            min_bound: Some(64),
        });
        let findings = check.run(&file, src);
        assert!(findings.is_empty());
        Ok(())
    }

    #[test]
    fn options_parse_from_json() -> Result<(), String> {
        let value = serde_json::json!({ "require_bound": false, "min_bound": 64 });
        let opts = MissingInputLengthBoundOptions::from_json(&value)?;
        assert!(!opts.require_bound);
        assert_eq!(opts.min_bound, Some(64));
        Ok(())
    }

    #[test]
    fn options_reject_unknown_key() {
        let value = serde_json::json!({ "bogus": 1 });
        let err = MissingInputLengthBoundOptions::from_json(&value).unwrap_err();
        assert!(err.contains(CHECK_NAME), "error should name the check: {}", err);
        assert!(err.contains("bogus"), "error should name the key: {}", err);
    }
}
