//! Hardcoded Stellar address strings (`G...` or `C...`, 56 chars) baked into contract source.

use crate::{Check, Finding, Severity};
use syn::spanned::Spanned;
use syn::File;

const CHECK_NAME: &str = "hardcoded-address";
const KEY_LEN: usize = 56;

/// Stellar `StrKey` addresses are 56-char base32 strings starting with `G` (Ed25519 public keys)
/// or `C` (Soroban contract addresses). Hardcoding one bakes a fixed address into the contract,
/// which breaks if the account or contract is redeployed. Works on the raw source text rather
/// than the parsed AST.
pub struct HardcodedAddressCheck;

impl Check for HardcodedAddressCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &File, source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        let spans = function_spans(file);
        let test_ranges = test_only_line_ranges(file);
        // Iterate the source once: zip the raw lines with the comment-stripped
        // effective lines so we never re-walk the file per line.
        for (idx, (raw_line, line)) in source
            .lines()
            .zip(effective_lines(source).into_iter())
            .enumerate()
        {
            // Test-only code (a contract's own unit tests building a fake
            // Address, say) is skipped, as every other check skips it.
            if in_any_range(&test_ranges, idx + 1) {
                continue;
            }
            if raw_line.trim_start().starts_with("#[doc") {
                continue;
            }
            for key in find_candidate_keys(&line) {
                let line_no = idx + 1;
                out.push(Finding {
                    check_name: CHECK_NAME.to_string(),
                    severity: Severity::Medium,
                    file_path: String::new(),
                    line: line_no,
                    function_name: enclosing_function(&spans, line_no).to_string(),
                    description: format!(
                        "String literal `{key}` looks like a hardcoded Stellar public key. \
                         Pass addresses in as contract parameters or configuration instead of \
                         baking them into source."
                    ),
                    rule_url: Some(
                        "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#hardcoded-address-medium"
                            .to_string(),
                    ),
                    suggestion: Some(
                        "Accept the address as a contract parameter or read it from storage instead of hardcoding."
                            .to_string(),
                    ),
                });
            }
        }
        out
    }
}

/// Returns the enclosing `#[contractimpl]` method name for a given source line, or
/// `"module"` if the line falls outside any such method.
fn enclosing_function(spans: &[(usize, usize, String)], line: usize) -> &str {
    spans
        .iter()
        .find(|(start, end, _)| line >= *start && line <= *end)
        .map(|(_, _, name)| name.as_str())
        .unwrap_or("module")
}

/// 1-based, inclusive line ranges of test-only code: modules gated by
/// `#[cfg(test)]` or named `tests` / `test` (the same rule as
/// [`crate::util::contractimpl_functions_excluding_test`]), and any other item
/// carrying `#[cfg(test)]` or `#[test]`. Spans include the item's attributes.
fn test_only_line_ranges(file: &File) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    collect_test_ranges(&file.items, &mut out);
    out
}

fn collect_test_ranges(items: &[syn::Item], out: &mut Vec<(usize, usize)>) {
    for item in items {
        let attrs: &[syn::Attribute] = match item {
            syn::Item::Mod(m) => {
                if crate::util::is_cfg_test(&m.attrs) || m.ident == "tests" || m.ident == "test" {
                    out.push(line_range(item));
                } else if let Some((_, nested)) = &m.content {
                    collect_test_ranges(nested, out);
                }
                continue;
            }
            syn::Item::Fn(f) => &f.attrs,
            syn::Item::Impl(i) => &i.attrs,
            syn::Item::Const(c) => &c.attrs,
            syn::Item::Static(st) => &st.attrs,
            syn::Item::Struct(st) => &st.attrs,
            syn::Item::Enum(e) => &e.attrs,
            _ => continue,
        };
        if crate::util::is_cfg_test(attrs) || attrs.iter().any(|a| a.path().is_ident("test")) {
            out.push(line_range(item));
        }
    }
}

fn line_range(item: &syn::Item) -> (usize, usize) {
    let span = item.span();
    (span.start().line, span.end().line)
}

fn in_any_range(ranges: &[(usize, usize)], line: usize) -> bool {
    ranges
        .iter()
        .any(|(start, end)| line >= *start && line <= *end)
}

/// Line-range/name triples for every `#[contractimpl]` method in the file.
fn function_spans(file: &File) -> Vec<(usize, usize, String)> {
    crate::util::contractimpl_functions_excluding_test(file)
        .into_iter()
        .map(|m| {
            let start = m.span().start().line;
            let end = m.span().end().line;
            (start, end, m.sig.ident.to_string())
        })
        .collect()
}

/// Strips `//` and `/* ... */` comments from each line (block comments may span lines), so
/// keys that only appear in a comment aren't reported as real string literals.
///
/// The scanner is string-literal-aware: `//` or `/*` that appear inside a `"..."` string
/// are **not** treated as comment delimiters, avoiding false negatives on lines such as:
/// ```rust
/// let url = "https://api.example.com"; let admin = "GABC...(56 chars)";
/// ```
/// where the `//` inside the URL string would otherwise truncate the line and miss the address.
fn effective_lines(source: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(source.lines().count());
    let mut in_block_comment = false;
    for line in source.lines() {
        let mut effective = String::new();
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut i = 0;

        // Walk the line byte-by-byte so we can properly track string literals.
        'line: while i < len {
            if in_block_comment {
                // Inside a block comment – look for the closing `*/`.
                if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    in_block_comment = false;
                    i += 2;
                } else {
                    i += 1;
                }
            } else if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                // Line comment – everything from here to end of line is discarded.
                break 'line;
            } else if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                // Block comment opens – do not emit these two chars.
                in_block_comment = true;
                i += 2;
            } else if bytes[i] == b'"' {
                // Enter a string literal – copy it verbatim (including the delimiters)
                // so the address scanner can still find keys inside string literals,
                // while NOT treating `//` or `/*` inside the string as comment markers.
                effective.push('"');
                i += 1;
                loop {
                    if i >= len {
                        // Unterminated string – stop (handles raw-ish edge cases gracefully).
                        break;
                    }
                    if bytes[i] == b'\\' {
                        // Escaped character: copy both bytes and skip.
                        effective.push(bytes[i] as char);
                        i += 1;
                        if i < len {
                            effective.push(bytes[i] as char);
                            i += 1;
                        }
                    } else if bytes[i] == b'"' {
                        // Closing quote.
                        effective.push('"');
                        i += 1;
                        break;
                    } else {
                        effective.push(bytes[i] as char);
                        i += 1;
                    }
                }
            } else {
                effective.push(bytes[i] as char);
                i += 1;
            }
        }
        out.push(effective);
    }
    out
}

/// Finds candidate Stellar addresses (`G...` or `C...`, 56 chars) in a line.
fn find_candidate_keys(line: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        let b = bytes[i];
        if (b == b'G' || b == b'C') && i + KEY_LEN <= len {
            let candidate = &line[i..i + KEY_LEN];
            if candidate.bytes().all(|c| c.is_ascii_alphanumeric()) {
                // Ensure the candidate is not part of a longer alphanumeric run.
                let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                let after_ok = i + KEY_LEN == len || !bytes[i + KEY_LEN].is_ascii_alphanumeric();
                if before_ok && after_ok {
                    keys.push(candidate.to_string());
                    i += KEY_LEN;
                    continue;
                }
            }
        }
        i += 1;
    }
    keys
}
