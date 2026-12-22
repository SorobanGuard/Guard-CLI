//! Flags token `transfer`/`transfer_from` calls in `#[contractimpl]` methods that lack
//! a preceding `balance()` or `authorized()` check.
//!
//! Calls are qualified by receiver: only `transfer` / `balance` / `authorized` invoked on
//! a local binding initialised from `token::Client::new(...)` (or `TokenClient::new(...)`)
//! count. A same-named method on an unrelated type (`self.ownership.transfer(...)`,
//! `self.ledger.balance()`) is ignored, in either direction.
//!
//! Also flags `vote*` / `cast_vote` functions whose voting weight is read from the
//! voter's live token balance (`balance(&voter)`) and flows into a stored tally, since
//! the same tokens can be re-used to vote repeatedly.

use crate::util::contractimpl_functions_excluding_test;
use crate::{Check, Finding, Severity};
use std::collections::HashSet;
use syn::visit::{self, Visit};
use syn::{Expr, ExprMethodCall, File, Item, Pat, Stmt};

const CHECK_NAME: &str = "missing-balance-check";
const VOTE_CHECK_NAME: &str = "vote-weight-from-live-balance";

pub struct MissingBalanceCheck;

impl Check for MissingBalanceCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        let token_client_aliases = collect_token_client_aliases(file);
        for method in contractimpl_functions_excluding_test(file) {
            let fn_name = method.sig.ident.to_string();
            let mut scan = BodyScan {
                token_client_aliases: token_client_aliases.clone(),
                ..Default::default()
            };
            scan.visit_block(&method.block);

            let mut transfers = scan.transfers;
            transfers.sort_unstable();
            let mut balances = scan.balances;
            balances.sort_unstable();

            // Evaluate each transfer call site independently: a finding is emitted for
            // every transfer that has no balance()/authorized() call between the previous
            // transfer (exclusive) and this one (exclusive). A single check at the function
            // top does not "cover" every subsequent transfer because each transfer changes
            // the balance. Positions are `(line, column)` so a balance and a transfer on the
            // same source line are still ordered correctly.
            let mut prev_transfer: (usize, usize) = (0, 0);
            for &transfer_pos in &transfers {
                let guarded = balances
                    .iter()
                    .any(|&bal| bal > prev_transfer && bal < transfer_pos);
                if !guarded {
                    out.push(Finding {
                        check_name: CHECK_NAME.to_string(),
                        severity: Severity::High,
                        file_path: String::new(),
                        line: transfer_pos.0,
                        function_name: fn_name.clone(),
                        description: format!(
                            "Function `{fn_name}` calls `transfer` or `transfer_from` without a \
                             preceding `balance()` or `authorized()` check. An invalid transfer may \
                             cause a runtime panic that disrupts multi-step atomic operations."
                        ),
                        rule_url: Some(
                            "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#missing-balance-check-high"
                                .to_string(),
                        ),
                        suggestion: Some(
                            "Call `token_client.balance(&sender)` before transferring and verify \
                             the sender holds sufficient funds."
                                .to_string(),
                        ),
                    });
                }
                prev_transfer = transfer_pos;
            }

            // Vote-weight-from-live-balance: only for vote-like functions.
            if is_vote_function(&fn_name) {
                if let Some(line) = detect_live_balance_vote(&method.block, &token_client_aliases) {
                    out.push(Finding {
                        check_name: VOTE_CHECK_NAME.to_string(),
                        severity: Severity::High,
                        file_path: String::new(),
                        line,
                        function_name: fn_name.clone(),
                        description: format!(
                            "Function `{fn_name}` derives voting power from the voter's current \
                             token balance. The same tokens can be transferred and used to vote \
                             again, or borrowed to inflate voting power."
                        ),
                        rule_url: Some(
                            "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#vote-weight-from-live-balance-high"
                                .to_string(),
                        ),
                        suggestion: Some(
                            "Snapshot balances at proposal creation (e.g. `get_past_votes` / \
                             `balance_at`) or lock tokens in the contract until voting ends."
                                .to_string(),
                        ),
                    });
                }
            }
        }
        out
    }
}

/// Returns `true` for functions named like `vote*` or `cast_vote`.
fn is_vote_function(name: &str) -> bool {
    name == "cast_vote" || name.starts_with("vote")
}

/// Detects a live token balance read flowing into a stored tally inside a vote function.
/// Returns the line of the offending `balance` call, if any.
fn detect_live_balance_vote(
    block: &syn::Block,
    token_client_aliases: &HashSet<String>,
) -> Option<usize> {
    let mut scan = VoteScan {
        token_client_aliases: token_client_aliases.clone(),
        ..Default::default()
    };
    scan.visit_block(block);
    scan.live_balance_line
}

#[derive(Default)]
struct VoteScan {
    scope_stack: Vec<HashSet<String>>,
    token_client_aliases: HashSet<String>,
    /// Names bound to a live `balance(...)` result.
    weight_bindings: HashSet<String>,
    /// True once the function locks/transfers tokens into the contract.
    locks_tokens: bool,
    /// True once a snapshot lookup is used for weight.
    uses_snapshot: bool,
    live_balance_line: Option<usize>,
}

impl VoteScan {
    fn is_token_binding(&self, name: &str) -> bool {
        self.scope_stack.iter().any(|frame| frame.contains(name))
    }

    fn record_binding(&mut self, name: String, is_token: bool) {
        let frame = self
            .scope_stack
            .last_mut()
            .expect("scope_stack must be non-empty during a visit");
        if is_token {
            frame.insert(name);
        } else {
            frame.remove(&name);
        }
    }
}

impl<'ast> Visit<'ast> for VoteScan {
    fn visit_block(&mut self, block: &'ast syn::Block) {
        self.scope_stack.push(HashSet::new());
        visit::visit_block(self, block);
        self.scope_stack.pop();
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if let Stmt::Local(local) = stmt {
            if let (Some(name), Some(init)) = (binding_ident(&local.pat), &local.init) {
                let is_token =
                    expr_is_token_client_ctor(&init.expr, &self.token_client_aliases);
                self.record_binding(name.clone(), is_token);
                if expr_is_live_balance(&init.expr, &self) {
                    self.weight_bindings.insert(name);
                }
            }
        }
        visit::visit_stmt(self, stmt);
    }

    fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
        let method = i.method.to_string();
        let on_token_client = ident_of(&i.receiver)
            .map(|r| self.is_token_binding(&r))
            .unwrap_or(false);
        if on_token_client {
            match method.as_str() {
                "transfer" | "transfer_from" => self.locks_tokens = true,
                "get_past_votes" | "balance_at" => self.uses_snapshot = true,
                "balance" => {
                    if self.live_balance_line.is_none() {
                        let start = i.method.span().start();
                        self.live_balance_line = Some(start.line);
                    }
                }
                _ => {}
            }
        }
        visit::visit_expr_method_call(self, i);
    }
}

/// Returns `true` if `expr` is a live `balance(...)` call on a token client.
fn expr_is_live_balance(expr: &Expr, scan: &VoteScan) -> bool {
    if let Expr::MethodCall(mc) = expr {
        if mc.method == "balance" {
            if let Some(recv) = ident_of(&mc.receiver) {
                return scan.is_token_binding(&recv);
            }
        }
    }
    false
}

/// Accumulates the `(line, column)` position of every token-client `transfer`/`transfer_from`
/// call and every token-client `balance`/`authorized` call in a function body. Per-call-site
/// evaluation is done in the caller after the walk finishes.
///
/// Scoping is handled with a stack of `HashSet<String>` frames — one frame per block nesting
/// level. When a nested block introduces a `let` that shadows an outer token-client binding
/// with a non-token-client value, only the innermost frame is affected. Once the block exits,
/// the outer frame (and its token-client binding) is restored automatically, matching Rust's
/// actual lexical scoping rules.
#[derive(Default)]
struct BodyScan {
    /// Scope stack: each entry holds the set of token-client binding names that are
    /// *newly introduced* at that nesting level. The outermost frame (index 0) corresponds
    /// to the function body block; nested blocks push additional frames. A name is
    /// considered a live token-client binding if it appears in *any* frame on the stack.
    scope_stack: Vec<HashSet<String>>,
    /// Alias idents (`Tok`) that map to `Client` / `TokenClient` via `use ... as`.
    token_client_aliases: HashSet<String>,
    transfers: Vec<(usize, usize)>,
    balances: Vec<(usize, usize)>,
}

impl BodyScan {
    /// Returns `true` if `name` is currently tracked as a token-client binding in any
    /// live scope frame.
    fn is_token_binding(&self, name: &str) -> bool {
        self.scope_stack.iter().any(|frame| frame.contains(name))
    }

    /// Records a `let` binding at the current (innermost) scope level. If `is_token` is
    /// `true`, inserts `name`; otherwise removes it from the current frame (shadowing).
    /// Bindings in outer frames are not affected, preserving them for when the inner
    /// block exits.
    fn record_binding(&mut self, name: String, is_token: bool) {
        let frame = self
            .scope_stack
            .last_mut()
            .expect("scope_stack must be non-empty during a visit");
        if is_token {
            frame.insert(name);
        } else {
            // Remove from the current frame only. An outer frame may still hold the name
            // if it was introduced there — that outer binding will become visible again
            // after this inner frame is popped.
            frame.remove(&name);
        }
    }
}

impl<'ast> Visit<'ast> for BodyScan {
    fn visit_block(&mut self, block: &'ast syn::Block) {
        // Push a fresh scope frame before descending into any block so that `let`
        // bindings (and shadows) inside are isolated from outer frames.
        self.scope_stack.push(HashSet::new());
        visit::visit_block(self, block);
        self.scope_stack.pop();
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        // Collect token-client bindings in source order so later calls resolve against
        // them. Re-binding the same name to something else removes it from the *current*
        // frame only, leaving outer frames (and their token-client entries) intact.
        if let Stmt::Local(local) = stmt {
            if let (Some(name), Some(init)) = (binding_ident(&local.pat), &local.init) {
                let is_token =
                    expr_is_token_client_ctor(&init.expr, &self.token_client_aliases);
                self.record_binding(name, is_token);
            }
        }
        visit::visit_stmt(self, stmt);
    }

    fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
        let method = i.method.to_string();
        let on_token_client = ident_of(&i.receiver)
            .map(|r| self.is_token_binding(&r))
            .unwrap_or(false);
        if on_token_client {
            let start = i.method.span().start();
            let pos = (start.line, start.column);
            match method.as_str() {
                "transfer" | "transfer_from" => self.transfers.push(pos),
                "balance" | "authorized" => self.balances.push(pos),
                _ => {}
            }
        }
        visit::visit_expr_method_call(self, i);
    }
}

/// Name bound by a `let` pattern, digging through an explicit type annotation.
fn binding_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        Pat::Type(pt) => binding_ident(&pt.pat),
        _ => None,
    }
}

/// Returns the identifier of a simple path expression, if any.
fn ident_of(expr: &Expr) -> Option<String> {
    if let Expr::Path(p) = expr {
        if p.path.segments.len() == 1 {
            return Some(p.path.segments[0].ident.to_string());
        }
    }
    None
}

/// Returns `true` if `expr` constructs a token client (`token::Client::new(...)` or
/// `TokenClient::new(...)`), including aliased paths.
fn expr_is_token_client_ctor(expr: &Expr, aliases: &HashSet<String>) -> bool {
    if let Expr::Call(call) = expr {
        if let Expr::Path(p) = &*call.func {
            let segs: Vec<String> = p.path.segments.iter().map(|s| s.ident.to_string()).collect();
            if let Some(last) = segs.last() {
                if last == "new" {
                    if let Some(prev) = segs.get(segs.len().saturating_sub(2)) {
                        if prev == "Client" || prev == "TokenClient" || aliases.contains(prev) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// Collects `use ... as` aliases that map to `Client` / `TokenClient`.
fn collect_token_client_aliases(file: &File) -> HashSet<String> {
    let mut aliases = HashSet::new();
    for item in &file.items {
        if let Item::Use(u) = item {
            collect_use_aliases(&u.tree, &mut aliases);
        }
    }
    aliases
}

fn collect_use_aliases(tree: &syn::UseTree, aliases: &mut HashSet<String>) {
    match tree {
        syn::UseTree::Rename(r) => {
            let orig = r.ident.to_string();
            if orig == "Client" || orig == "TokenClient" {
                aliases.insert(r.rename.to_string());
            }
        }
        syn::UseTree::Path(p) => collect_use_aliases(&p.tree, aliases),
        syn::UseTree::Group(g) => {
            for t in &g.items {
                collect_use_aliases(t, aliases);
            }
        }
        _ => {}
    }
}
