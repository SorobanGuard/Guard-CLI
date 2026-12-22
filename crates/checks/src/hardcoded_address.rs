//! Hardcoded Stellar address strings (`G...` or `C...`, 56 chars) baked into contract source.
//! Also detects hardcoded Stellar secret seeds (`S...`, 56 chars) that pass StrKey validation.

use crate::{Check, Finding, Severity};
use syn::spanned::Spanned;
use syn::File;

const CHECK_NAME: &str = "hardcoded-address";
const SECRET_CHECK_NAME: &str = "hardcoded-secret-key";
const KEY_LEN: usize = 56;

/// Stellar `StrKey` addresses are 56-char base32 strings starting with `G` (Ed25519 public keys)
/// or `C` (Soroban contract addresses). Hardcoding one bakes a fixed address into the contract,
/// which breaks if the account or contract is redeployed. Works on the raw source text rather
/// than the parsed AST.
///
/// Also reports Stellar secret seeds (`S...`, 56 chars) that pass StrKey validation (version
/// byte and CRC16). Unlike most checks, secret seeds are reported even inside `#[cfg(test)]`
/// code and comments, since a leaked key is leaked regardless of where it appears.
pub struct HardcodedAddressCheck;

impl Check for HardcodedAddressCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &File, source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        let spans = function_spans(file);
        let test_ranges = test_only_line_ranges(file);
        for (idx, line) in effective_lines(source).into_iter().enumerate() {
            let line_no = idx + 1;
            let raw_line = source.lines().nth(idx).unwrap_or("");
            let in_test = in_any_range(&test_ranges, line_no);
            let is_doc = raw_line.trim_start().starts_with("#[doc");

            // Secret seeds are reported everywhere, including test code and comments.
            for seed in find_candidate_seeds(raw_line) {
                if is_valid_secret_seed(&seed) {
                    let masked = mask_secret(&seed);
                    out.push(Finding {
                        check_name: SECRET_CHECK_NAME.to_string(),
                        severity: Severity::High,
                        file_path: String::new(),
                        line: line_no,
                        function_name: enclosing_function(&spans, line_no).to_string(),
                        description: format!(
                            "String `{masked}` looks like a hardcoded Stellar secret seed. \
                             A leaked seed gives full control of the account."
                        ),
                        rule_url: Some(
                            "https://github.com/SorobanGuard/Guard-CLI/blob/main/docs/checks.md#hardcoded-secret-key-high"
                                .to_string(),
                        ),
                        suggestion: Some(
                            "Rotate the key immediately and remove it from source; deleting the line does not remove it from git history."
                                .to_string(),
                        ),
                    });
                }
            }

            // Test-only code (a contract's own unit tests building a fake
            // Address, say) is skipped, as every other check skips it.
            if in_test {
                continue;
            }
            if is_doc {
                continue;
            }
            for key in find_candidate_keys(&line) {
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

/// Finds candidate 56-char base32 strings starting with `G` or `C` in a line.
fn find_candidate_keys(line: &str) -> Vec<String> {
    find_candidates_with_prefix(line, &['G', 'C'])
}

/// Finds candidate 56-char base32 strings starting with `S` in a line.
fn find_candidate_seeds(line: &str) -> Vec<String> {
    find_candidates_with_prefix(line, &['S'])
}

fn find_candidates_with_prefix(line: &str, prefixes: &[char]) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if prefixes.contains(&c) {
            let start = i;
            let mut end = i;
            while end < bytes.len() && is_base32_char(bytes[end] as char) {
                end += 1;
            }
            if end - start == KEY_LEN {
                out.push(line[start..end].to_string());
            }
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

fn is_base32_char(c: char) -> bool {
    c.is_ascii_uppercase() || (c >= '2' && c <= '7')
}

/// Masks a secret seed, showing only the first and last four characters.
fn mask_secret(seed: &str) -> String {
    if seed.len() <= 8 {
        return "****".to_string();
    }
    format!("{}...{}", &seed[..4], &seed[seed.len() - 4..])
}

/// Validates a Stellar secret seed using StrKey: version byte `0x90` (18 << 3) and CRC16.
fn is_valid_secret_seed(seed: &str) -> bool {
    if seed.len() != KEY_LEN || !seed.starts_with('S') {
        return false;
    }
    let decoded = match base32_decode(seed) {
        Some(d) => d,
        None => return false,
    };
    if decoded.len() != 35 {
        return false;
    }
    // Version byte for secret seed is 18 << 3 = 144 (0x90).
    if decoded[0] != 0x90 {
        return false;
    }
    let payload = &decoded[..33];
    let checksum = &decoded[33..35];
    let crc = crc16_xmodem(payload);
    let expected = [(crc & 0xff) as u8, ((crc >> 8) & 0xff) as u8];
    checksum == expected
}

fn base32_decode(input: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for c in input.bytes() {
        let val = ALPHABET.iter().position(|&b| b == c)? as u32;
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_secret_seed() {
        let seed = "SAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let masked = mask_secret(seed);
        assert_eq!(masked, "SAAA...AAAA");
        assert!(!masked.contains(seed));
    }

    #[test]
    fn rejects_bad_checksum() {
        let seed = "SAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(!is_valid_secret_seed(seed));
    }
}
