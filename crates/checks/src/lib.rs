//! Vulnerability detectors for Soroban smart contracts.

pub mod admin;
pub mod annotations;
pub mod auth;
pub mod auth_order;
pub mod balance;
pub mod delegate;
pub mod division;
pub mod events;
pub mod global_state;
pub mod hardcoded_address;
pub mod invoke_return;
pub mod key_collision;
pub mod large_loop;
pub mod missing_event_for_admin_change;
pub mod missing_input_length_bound;
pub mod missing_nonce;
pub mod overflow;
pub mod panics;
pub mod reentrancy;
pub mod reinit;
pub mod std_imports;
pub mod storage;
pub mod transfer;
pub mod ttl;
pub mod unchecked_divisor;
pub mod unsafe_block;
pub mod unsafe_randomness;
pub mod vec_growth;
pub mod xc_input;
pub mod zero_address;
pub mod unchecked_token_amount;
pub mod uninitialized_storage_read;
pub mod unprotected_contract_deployment;
pub mod unprotected_token_mint;
pub mod unprotected_upgrade;
pub mod util;

pub use admin::UnprotectedAdminCheck;
pub use annotations::MissingContractAnnotationCheck;
pub use auth::MissingRequireAuthCheck;
pub use auth_order::AuthAfterStorageWriteCheck;
pub use balance::MissingBalanceCheck;
pub use delegate::DelegateCallRiskCheck;
pub use division::IntegerDivisionTruncationCheck;
pub use events::MissingEventEmissionCheck;
pub use global_state::MutableGlobalStateCheck;
pub use hardcoded_address::HardcodedAddressCheck;
pub use invoke_return::UncheckedInvokeReturnCheck;
pub use key_collision::SymbolKeyCollisionCheck;
pub use large_loop::LargeLoopCheck;
pub use missing_event_for_admin_change::MissingEventForAdminChangeCheck;
pub use missing_input_length_bound::MissingInputLengthBoundCheck;
pub use missing_nonce::MissingNonceCheck;
pub use overflow::UncheckedArithmeticCheck;
pub use panics::PanicInContractCheck;
pub use reentrancy::ReentrancyRiskCheck;
pub use reinit::ReInitializationRiskCheck;
pub use std_imports::ForbiddenStdImportsCheck;
pub use storage::UnsafeStoragePatternsCheck;
pub use transfer::SelfTransferCheck;
pub use ttl::MissingTtlExtensionCheck;
pub use unchecked_divisor::UncheckedDivisorCheck;
pub use unsafe_block::UnsafeBlockInContractCheck;
pub use unsafe_randomness::UnsafeRandomnessCheck;
pub use vec_growth::UnboundedVecGrowthCheck;
pub use xc_input::UnsafeCrossContractInputCheck;
pub use zero_address::MissingZeroAddressCheck;
pub use unchecked_token_amount::UncheckedTokenAmountCheck;
pub use uninitialized_storage_read::UninitializedStorageReadCheck;
pub use unprotected_contract_deployment::UnprotectedContractDeploymentCheck;
pub use unprotected_token_mint::UnprotectedTokenMintCheck;
pub use unprotected_upgrade::UnprotectedUpgradeCheck;

use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::HashSet;
use syn::File;

/// Severity of a finding.
///
/// The `PartialOrd`/`Ord` implementation orders variants High → Medium → Low so
/// that `BTreeMap<Severity, _>` naturally sorts from most to least severe.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
}

// Manual ordering so High < Medium < Low in BTreeMap iteration (High first).
impl PartialOrd for Severity {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Severity {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        fn rank(s: &Severity) -> u8 {
            match s {
                Severity::High => 0,
                Severity::Medium => 1,
                Severity::Low => 2,
            }
        }
        rank(self).cmp(&rank(other))
    }
}

/// One issue reported by a check.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Finding {
    pub check_name: String,
    pub severity: Severity,
    pub file_path: String,
    pub line: usize,
    pub function_name: String,
    pub description: String,
    /// Link to the check's documentation section (exposed in `--json` output for
    /// dashboard integrations).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_url: Option<String>,
    /// One-liner fix hint shown in pretty output and included in `--json`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
}

/// A static analyzer check implemented against a parsed `syn::File`.
pub trait Check {
    fn name(&self) -> &str;
    fn run(&self, file: &File, source: &str) -> Vec<Finding>;
}

/// Group a flat findings slice by `file_path`.
///
/// Returns a [`BTreeMap`] so callers iterate over files in deterministic
/// (lexicographic) order — useful for Markdown reports, GitHub annotations,
/// and per-file output formatters.
///
/// # Example
/// ```
/// use soroban_guard_checks::{Finding, Severity, group_by_file};
///
/// let findings = vec![
///     Finding {
///         check_name: "a".into(), severity: Severity::High,
///         file_path: "src/foo.rs".into(), line: 1,
///         function_name: "f".into(), description: "d".into(),
///         rule_url: None, suggestion: None,
///     },
/// ];
/// let grouped = group_by_file(&findings);
/// assert!(grouped.contains_key("src/foo.rs"));
/// ```
pub fn group_by_file<'a>(findings: &'a [Finding]) -> BTreeMap<&'a str, Vec<&'a Finding>> {
    let mut map: BTreeMap<&'a str, Vec<&'a Finding>> = BTreeMap::new();
    for finding in findings {
        map.entry(finding.file_path.as_str()).or_default().push(finding);
    }
    map
}

/// Group a flat findings slice by [`Severity`].
///
/// Returns a [`BTreeMap`] whose iteration order is **High → Medium → Low** (most
/// severe first) thanks to the manual [`Ord`] implementation on [`Severity`].
///
/// # Example
/// ```
/// use soroban_guard_checks::{Finding, Severity, group_by_severity};
///
/// let findings = vec![
///     Finding {
///         check_name: "a".into(), severity: Severity::Low,
///         file_path: "src/lib.rs".into(), line: 1,
///         function_name: "f".into(), description: "d".into(),
///         rule_url: None, suggestion: None,
///     },
/// ];
/// let grouped = group_by_severity(&findings);
/// assert!(grouped.contains_key(&Severity::Low));
/// ```
pub fn group_by_severity<'a>(findings: &'a [Finding]) -> BTreeMap<Severity, Vec<&'a Finding>> {
    let mut map: BTreeMap<Severity, Vec<&'a Finding>> = BTreeMap::new();
    for finding in findings {
        map.entry(finding.severity).or_default().push(finding);
    }
    map
}

/// Base list of all built-in checks, using the plain (no-config) constructor for every check.
///
/// This is the single source of truth for the check list. Both [`default_checks`] and
/// [`default_checks_with_config`] derive their lists from this function so that adding or
/// removing a check only requires editing one place.
fn all_checks_base() -> Vec<Box<dyn Check + Send + Sync>> {
    vec![
        Box::new(MissingRequireAuthCheck),
        Box::new(AuthAfterStorageWriteCheck),
        Box::new(UncheckedArithmeticCheck),
        Box::new(UnprotectedAdminCheck::new()),
        Box::new(UnsafeStoragePatternsCheck),
        Box::new(MissingTtlExtensionCheck),
        Box::new(ForbiddenStdImportsCheck),
        Box::new(HardcodedAddressCheck),
        Box::new(UnsafeCrossContractInputCheck),
        Box::new(MissingContractAnnotationCheck),
        Box::new(DelegateCallRiskCheck),
        Box::new(IntegerDivisionTruncationCheck),
        Box::new(MissingEventEmissionCheck),
        Box::new(SymbolKeyCollisionCheck),
        Box::new(SelfTransferCheck),
        Box::new(MissingZeroAddressCheck),
        Box::new(MutableGlobalStateCheck),
        Box::new(ReInitializationRiskCheck),
        Box::new(UncheckedInvokeReturnCheck),
        Box::new(MissingBalanceCheck),
        Box::new(UnboundedVecGrowthCheck),
        Box::new(UnsafeRandomnessCheck),
        Box::new(UncheckedDivisorCheck),
        Box::new(PanicInContractCheck),
        Box::new(UnprotectedUpgradeCheck),
        Box::new(UnprotectedTokenMintCheck),
        Box::new(UnprotectedContractDeploymentCheck),
        Box::new(UncheckedTokenAmountCheck),
        Box::new(LargeLoopCheck),
        Box::new(UnsafeBlockInContractCheck),
        Box::new(MissingNonceCheck),
        Box::new(MissingInputLengthBoundCheck),
        Box::new(MissingEventForAdminChangeCheck),
        Box::new(UninitializedStorageReadCheck),
    ]
}

/// Metadata for a built-in check, used by the registry consistency tests and docs.
pub struct CheckMetadata {
    pub name: &'static str,
    pub severity: Severity,
    pub rule_url: &'static str,
}

/// Metadata for every built-in check, keyed by check name.
pub fn check_metadata() -> Vec<CheckMetadata> {
    vec![
        CheckMetadata {
            name: "missing-require-auth",
            severity: Severity::High,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#missing-require-auth",
        },
        CheckMetadata {
            name: "auth-after-storage-write",
            severity: Severity::High,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#auth-after-storage-write",
        },
        CheckMetadata {
            name: "unchecked-arithmetic",
            severity: Severity::High,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#unchecked-arithmetic",
        },
        CheckMetadata {
            name: "unprotected-admin",
            severity: Severity::High,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#unprotected-admin",
        },
        CheckMetadata {
            name: "unsafe-storage-patterns",
            severity: Severity::High,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#unsafe-storage-patterns",
        },
        CheckMetadata {
            name: "missing-ttl-extension",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#missing-ttl-extension",
        },
        CheckMetadata {
            name: "forbidden-std-imports",
            severity: Severity::High,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#forbidden-std-imports",
        },
        CheckMetadata {
            name: "hardcoded-address",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#hardcoded-address",
        },
        CheckMetadata {
            name: "unsafe-cross-contract-input",
            severity: Severity::High,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#unsafe-cross-contract-input",
        },
        CheckMetadata {
            name: "missing-contract-annotation",
            severity: Severity::Low,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#missing-contract-annotation",
        },
        CheckMetadata {
            name: "delegate-call-risk",
            severity: Severity::High,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#delegate-call-risk",
        },
        CheckMetadata {
            name: "integer-division-truncation",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#integer-division-truncation",
        },
        CheckMetadata {
            name: "missing-event-emission",
            severity: Severity::Low,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#missing-event-emission",
        },
        CheckMetadata {
            name: "symbol-key-collision",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#symbol-key-collision",
        },
        CheckMetadata {
            name: "self-transfer",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#self-transfer",
        },
        CheckMetadata {
            name: "missing-zero-address",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#missing-zero-address",
        },
        CheckMetadata {
            name: "mutable-global-state",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#mutable-global-state",
        },
        CheckMetadata {
            name: "reinitialization-risk",
            severity: Severity::High,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#reinitialization-risk",
        },
        CheckMetadata {
            name: "unchecked-invoke-return",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#unchecked-invoke-return",
        },
        CheckMetadata {
            name: "missing-balance-check",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#missing-balance-check",
        },
        CheckMetadata {
            name: "unbounded-vec-growth",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#unbounded-vec-growth",
        },
        CheckMetadata {
            name: "unsafe-randomness",
            severity: Severity::High,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#unsafe-randomness",
        },
        CheckMetadata {
            name: "unchecked-divisor",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#unchecked-divisor",
        },
        CheckMetadata {
            name: "panic-in-contract",
            severity: Severity::Low,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#panic-in-contract",
        },
        CheckMetadata {
            name: "unprotected-upgrade",
            severity: Severity::High,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#unprotected-upgrade",
        },
        CheckMetadata {
            name: "unprotected-token-mint",
            severity: Severity::High,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#unprotected-token-mint",
        },
        CheckMetadata {
            name: "unprotected-contract-deployment",
            severity: Severity::High,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#unprotected-contract-deployment",
        },
        CheckMetadata {
            name: "unchecked-token-amount",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#unchecked-token-amount",
        },
        CheckMetadata {
            name: "large-loop",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#large-loop",
        },
        CheckMetadata {
            name: "unsafe-block-in-contract",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#unsafe-block-in-contract",
        },
        CheckMetadata {
            name: "missing-nonce",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#missing-nonce",
        },
        CheckMetadata {
            name: "missing-input-length-bound",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#missing-input-length-bound",
        },
        CheckMetadata {
            name: "missing-event-for-admin-change",
            severity: Severity::Low,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#missing-event-for-admin-change",
        },
        CheckMetadata {
            name: "uninitialized-storage-read",
            severity: Severity::Medium,
            rule_url: "https://github.com/soroban-guard/soroban-guard/blob/main/docs/checks.md#uninitialized-storage-read",
        },
    ]
}

/// Return the default set of checks.
pub fn default_checks() -> Vec<Box<dyn Check + Send + Sync>> {
    all_checks_base()
}

/// Return the default set of checks, applying any user configuration.
pub fn default_checks_with_config(_config: &HashSet<String>) -> Vec<Box<dyn Check + Send + Sync>> {
    all_checks_base()
}
