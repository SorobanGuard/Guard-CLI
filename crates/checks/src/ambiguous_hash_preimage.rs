use crate::check::{Check, CheckContext, CheckMetadata, CheckResult, Severity};
use crate::registry::all_checks_base;
use soroban_sdk::xdr::ScSpecEntry;
use std::collections::{HashMap, HashSet};

pub const CHECK_METADATA: CheckMetadata = CheckMetadata {
    id: "ambiguous-hash-preimage",
    name: "Ambiguous hash preimage",
    description: "Hashing concatenated variable-length inputs without separators or length prefixes allows collisions.",
    severity: Severity::Medium,
    rule_url: "https://github.com/Handsoff/checks/blob/main/docs/checks.md#ambiguous-hash-preimage",
};

pub struct AmbiguousHashPreimage;

impl Check for AmbiguousHashPreimage {
    fn metadata(&self) -> &'static CheckMetadata {
        &CHECK_METADATA
    }

    fn run(&self, ctx: &CheckContext) -> Vec<CheckResult> {
        let mut results = Vec::new();

        for contract in &ctx.contracts {
            let mut variable_params: HashSet<String> = HashSet::new();
            for entry in &contract.spec {
                if let ScSpecEntry::FunctionV0(func) = entry {
                    for input in &func.inputs {
                        let name = input.name.to_string();
                        let is_variable = matches!(
                            input.type_.0,
                            soroban_sdk::xdr::ScSpecTypeDef::Bytes
                                | soroban_sdk::xdr::ScSpecTypeDef::String
                        );
                        if is_variable {
                            variable_params.insert(name);
                        }
                    }
                }
            }

            for func in &contract.functions {
                let mut bytes_vars: HashMap<String, Vec<String>> = HashMap::new();
                let mut reported = false;

                for stmt in &func.body {
                    // Track `let mut b = Bytes::new(&env);`
                    if let Some(var) = stmt.let_bytes_new() {
                        bytes_vars.insert(var, Vec::new());
                    }

                    // Track `b.append(&x)` / `b.extend_from_slice(&x)`
                    if let Some((target, arg)) = stmt.bytes_append_arg() {
                        if let Some(parts) = bytes_vars.get_mut(&target) {
                            parts.push(arg);
                        }
                    }

                    // Detect hash call on tracked Bytes
                    if let Some((hash_target, _)) = stmt.hash_call_arg() {
                        if let Some(parts) = bytes_vars.get(&hash_target) {
                            if has_adjacent_variable_parts(parts, &variable_params) {
                                results.push(CheckResult {
                                    check_id: CHECK_METADATA.id,
                                    severity: CHECK_METADATA.severity,
                                    message: format!(
                                        "Function `{}` hashes concatenated variable-length inputs without separators or length prefixes; use `(a, b).to_xdr(&env)` or length prefixes.",
                                        func.name
                                    ),
                                    location: func.location.clone(),
                                });
                                reported = true;
                                break;
                            }
                        }
                    }
                }

                let _ = reported;
            }
        }

        results
    }
}

fn has_adjacent_variable_parts(parts: &[String], variable_params: &HashSet<String>) -> bool {
    let mut prev_variable = false;
    for part in parts {
        let is_variable = variable_params.contains(part);
        if is_variable && prev_variable {
            return true;
        }
        prev_variable = is_variable;
    }
    false
}

pub fn register() {
    let _ = all_checks_base;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(names: &[&str]) -> HashSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn reports_two_adjacent_bytes() {
        let parts = vec!["name".to_string(), "symbol".to_string()];
        assert!(has_adjacent_variable_parts(&parts, &vars(&["name", "symbol"])));
    }

    #[test]
    fn does_not_report_bytes_plus_bytesn() {
        let parts = vec!["name".to_string(), "fixed".to_string()];
        assert!(!has_adjacent_variable_parts(&parts, &vars(&["name"])));
    }

    #[test]
    fn does_not_report_with_length_prefix() {
        let parts = vec![
            "len".to_string(),
            "name".to_string(),
            "len".to_string(),
            "symbol".to_string(),
        ];
        assert!(!has_adjacent_variable_parts(&parts, &vars(&["name", "symbol"])));
    }

    #[test]
    fn does_not_report_with_separator() {
        let parts = vec![
            "name".to_string(),
            "sep".to_string(),
            "symbol".to_string(),
        ];
        assert!(!has_adjacent_variable_parts(&parts, &vars(&["name", "symbol"])));
    }

    #[test]
    fn does_not_report_to_xdr() {
        // to_xdr serialises a whole tuple/struct; no append tracking applies.
        let parts: Vec<String> = Vec::new();
        assert!(!has_adjacent_variable_parts(&parts, &vars(&["name", "symbol"])));
    }
}
