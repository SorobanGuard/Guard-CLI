use crate::{Check, CheckMetadata, CheckResult, Severity};
use syn::visit::Visit;

pub const CHECK_METADATA: CheckMetadata = CheckMetadata {
    id: "missing-contract-metadata",
    name: "Missing contract metadata",
    description: "Contracts should include a `contractmeta!` entry so deployed WASM exposes version and description information.",
    severity: Severity::Low,
    rule_url: "https://github.com/CoinFabrik/scout-soroban/blob/main/docs/checks.md#missing-contract-metadata",
};

pub struct MissingContractMetadata;

impl Check for MissingContractMetadata {
    fn metadata(&self) -> &CheckMetadata {
        &CHECK_METADATA
    }

    fn check(&self, file: &syn::File) -> Vec<CheckResult> {
        let mut visitor = ContractVisitor::default();
        visitor.visit_file(file);

        if visitor.has_contractmeta {
            return Vec::new();
        }

        visitor
            .contract_lines
            .into_iter()
            .map(|line| CheckResult {
                line,
                message: "Contract is missing a `contractmeta!` entry. Add `contractmeta!(key = \"Version\", val = \"1.2.0\");` to expose version metadata in the compiled WASM.".to_string(),
            })
            .collect()
    }
}

#[derive(Default)]
struct ContractVisitor {
    has_contractmeta: bool,
    contract_lines: Vec<usize>,
}

impl<'ast> Visit<'ast> for ContractVisitor {
    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        if node.attrs.iter().any(is_contract_attr) {
            self.contract_lines.push(node.ident.span().start().line);
        }
        syn::visit::visit_item_struct(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if is_contractmeta_path(&node.path) {
            self.has_contractmeta = true;
        }
        syn::visit::visit_macro(self, node);
    }
}

fn is_contract_attr(attr: &syn::Attribute) -> bool {
    attr.path()
        .segments
        .last()
        .map(|segment| segment.ident == "contract")
        .unwrap_or(false)
}

fn is_contractmeta_path(path: &syn::Path) -> bool {
    path.segments
        .last()
        .map(|segment| segment.ident == "contractmeta")
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_source(source: &str) -> Vec<CheckResult> {
        let file = syn::parse_file(source).expect("valid Rust source");
        MissingContractMetadata.check(&file)
    }

    #[test]
    fn reports_missing_contractmeta() {
        let results = check_source(
            r#"
            #[contract]
            pub struct MyContract;
            "#,
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].line, 2);
        assert!(results[0].message.contains("contractmeta!"));
    }

    #[test]
    fn accepts_present_contractmeta() {
        let results = check_source(
            r#"
            contractmeta!(key = "Version", val = "1.2.0");

            #[contract]
            pub struct MyContract;
            "#,
        );
        assert!(results.is_empty());
    }

    #[test]
    fn accepts_fully_qualified_contractmeta() {
        let results = check_source(
            r#"
            soroban_sdk::contractmeta!(key = "Version", val = "1.2.0");

            #[contract]
            pub struct MyContract;
            "#,
        );
        assert!(results.is_empty());
    }

    #[test]
    fn reports_once_per_contract() {
        let results = check_source(
            r#"
            #[contract]
            pub struct FirstContract;

            #[contract]
            pub struct SecondContract;
            "#,
        );
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].line, 2);
        assert_eq!(results[1].line, 5);
    }
}
