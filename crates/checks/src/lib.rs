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
pub mod missing_contract_metadata;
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
pub use missing_contract_metadata::MissingContractMetadataCheck;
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
        Box::new(MissingContractMetadataCheck),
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
        Box::new(MissingNonceCheck),
        Box::new(MissingInputLengthBoundCheck),
        Box::new(MissingEventForAdminChangeCheck),
        Box::new(UninitializedStorageReadCheck),
    ]
}

/// Returns the default set of checks.
pub fn default_checks() -> Vec<Box<dyn Check + Send + Sync>> {
    all_checks_base()
}

/// Returns the default set of checks with configuration applied.
pub fn default_checks_with_config(_config: &crate::config::Config) -> Vec<Box<dyn Check + Send + Sync>> {
    all_checks_base()
}

/// Metadata for a check, used by the registry and documentation consistency tests.
#[derive(Clone, Copy, Debug)]
pub struct CheckMetadata {
    pub name: &'static str,
    pub severity: Severity,
    pub description: &'static str,
}

/// Registry of all check metadata entries.
pub const CHECK_METADATA: &[CheckMetadata] = &[
    CheckMetadata {
        name: "missing-require-auth",
        severity: Severity::High,
        description: "Contract entry point mutates state without require_auth.",
    },
    CheckMetadata {
        name: "auth-after-storage-write",
        severity: Severity::High,
        description: "require_auth is called after a storage write.",
    },
    CheckMetadata {
        name: "unchecked-arithmetic",
        severity: Severity::High,
        description: "Arithmetic operation may overflow or underflow.",
    },
    CheckMetadata {
        name: "unprotected-admin",
        severity: Severity::High,
        description: "Admin-only function lacks authorization.",
    },
    CheckMetadata {
        name: "unsafe-storage-patterns",
        severity: Severity::Medium,
        description: "Unsafe storage access pattern detected.",
    },
    CheckMetadata {
        name: "missing-ttl-extension",
        severity: Severity::Medium,
        description: "Storage entry is written without extending TTL.",
    },
    CheckMetadata {
        name: "forbidden-std-imports",
        severity: Severity::High,
        description: "Contract imports from std instead of core/alloc.",
    },
    CheckMetadata {
        name: "hardcoded-address",
        severity: Severity::Medium,
        description: "Hardcoded contract or account address detected.",
    },
    CheckMetadata {
        name: "unsafe-cross-contract-input",
        severity: Severity::Medium,
        description: "Cross-contract input is not validated.",
    },
    CheckMetadata {
        name: "missing-contract-annotation",
        severity: Severity::Low,
        description: "Contract struct is missing the #[contract] annotation.",
    },
    CheckMetadata {
        name: "missing-contract-metadata",
        severity: Severity::Low,
        description: "Contract has no contractmeta! entry.",
    },
    CheckMetadata {
        name: "delegate-call-risk",
        severity: Severity::High,
        description: "Delegate call risk detected.",
    },
    CheckMetadata {
        name: "integer-division-truncation",
        severity: Severity::Medium,
        description: "Integer division may truncate unexpectedly.",
    },
    CheckMetadata {
        name: "missing-event-emission",
        severity: Severity::Low,
        description: "State-changing function emits no event.",
    },
    CheckMetadata {
        name: "symbol-key-collision",
        severity: Severity::Medium,
        description: "Symbol storage keys may collide.",
    },
    CheckMetadata {
        name: "self-transfer",
        severity: Severity::Low,
        description: "Transfer to self detected.",
    },
    CheckMetadata {
        name: "missing-zero-address",
        severity: Severity::Medium,
        description: "Address parameter is not checked against zero.",
    },
    CheckMetadata {
        name: "mutable-global-state",
        severity: Severity::Medium,
        description: "Mutable global state detected in contract.",
    },
    CheckMetadata {
        name: "reinitialization-risk",
        severity: Severity::High,
        description: "Contract may be re-initialized.",
    },
    CheckMetadata {
        name: "unchecked-invoke-return",
        severity: Severity::Medium,
        description: "Return value of cross-contract invoke is unchecked.",
    },
    CheckMetadata {
        name: "missing-balance-check",
        severity: Severity::Medium,
        description: "Balance is not checked before transfer.",
    },
    CheckMetadata {
        name: "unbounded-vec-growth",
        severity: Severity::Medium,
        description: "Vector can grow without bound.",
    },
    CheckMetadata {
        name: "unsafe-randomness",
        severity: Severity::High,
        description: "Unsafe randomness source used.",
    },
    CheckMetadata {
        name: "unchecked-divisor",
        severity: Severity::Medium,
        description: "Divisor is not checked for zero.",
    },
    CheckMetadata {
        name: "panic-in-contract",
        severity: Severity::Low,
        description: "Panic used inside contract logic.",
    },
    CheckMetadata {
        name: "unprotected-upgrade",
        severity: Severity::High,
        description: "Contract upgrade is not protected by auth.",
    },
    CheckMetadata {
        name: "unprotected-token-mint",
        severity: Severity::High,
        description: "Token mint is not protected by auth.",
    },
    CheckMetadata {
        name: "unprotected-contract-deployment",
        severity: Severity::High,
        description: "Contract deployment is not protected by auth.",
    },
    CheckMetadata {
        name: "unchecked-token-amount",
        severity: Severity::Medium,
        description: "Token amount is not validated.",
    },
    CheckMetadata {
        name: "large-loop",
        severity: Severity::Medium,
        description: "Loop may iterate over a large collection.",
    },
    CheckMetadata {
        name: "missing-nonce",
        severity: Severity::Medium,
        description: "Signature-based function lacks a nonce.",
    },
    CheckMetadata {
        name: "missing-input-length-bound",
        severity: Severity::Medium,
        description: "Input length is not bounded.",
    },
    CheckMetadata {
        name: "missing-event-for-admin-change",
        severity: Severity::Low,
        description: "Admin change emits no event.",
    },
    CheckMetadata {
        name: "uninitialized-storage-read",
        severity: Severity::Medium,
        description: "Storage is read before initialization.",
    },
];

/// Returns the set of check names that are enabled by default.
pub fn default_check_names() -> HashSet<&'static str> {
    CHECK_METADATA.iter().map(|m| m.name).collect()
}
