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

/// Stable rule ids, `(id, current check name)`.
///
/// **Allocation policy** (see CONTRIBUTING.md): append-only. A new check takes
/// the next free number; ids are never reused, renumbered or reassigned, even
/// when a check is renamed (the id keeps pointing at the renamed check) or
/// removed (its id is retired). Suppressions, `[checks] disabled`, baselines
/// and SARIF alert history can therefore rely on the id across renames.
pub const RULE_IDS: &[(&str, &str)] = &[
    ("SG001", "missing-require-auth"),
    ("SG002", "auth-after-storage-write"),
    ("SG003", "unchecked-arithmetic"),
    ("SG004", "unprotected-admin"),
    ("SG005", "unsafe-storage-patterns"),
    ("SG006", "missing-ttl-extension"),
    ("SG007", "forbidden-std-imports"),
    ("SG008", "hardcoded-address"),
    ("SG009", "unsafe-cross-contract-input"),
    ("SG010", "missing-contract-annotation"),
    ("SG011", "delegate-call-risk"),
    ("SG012", "integer-division-truncation"),
    ("SG013", "missing-event-emission"),
    ("SG014", "symbol-key-collision"),
    ("SG015", "self-transfer"),
    ("SG016", "missing-zero-address-check"),
    ("SG017", "mutable-global-state"),
    ("SG018", "re-initialization-risk"),
    ("SG019", "unchecked-invoke-return"),
    ("SG020", "missing-balance-check"),
    ("SG021", "unbounded-vec-growth"),
    ("SG022", "unsafe-randomness"),
    ("SG023", "unchecked-divisor"),
    ("SG024", "panic-in-contract"),
    ("SG025", "unprotected-upgrade"),
    ("SG026", "unprotected-token-mint"),
    ("SG027", "unprotected-contract-deployment"),
    ("SG028", "unchecked-token-amount"),
    ("SG029", "large-loop"),
    ("SG030", "missing-nonce"),
    ("SG031", "uninitialized-storage-read"),
    ("SG032", "reentrancy-risk"),
    ("SG033", "missing-event-for-admin-change"),
    ("SG034", "missing-input-length-bound"),
];

/// Stable rule id (`SG001`, ...) for a current check name.
pub fn rule_id_for(name: &str) -> Option<&'static str> {
    RULE_IDS.iter().find(|(_, n)| *n == name).map(|(id, _)| *id)
}

/// A static analyzer check implemented against a parsed `syn::File`.
pub trait Check {
    fn name(&self) -> &str;
    fn run(&self, file: &File, source: &str) -> Vec<Finding>;

    /// Stable short rule id (`SG001`, ...) from [`RULE_IDS`]. Custom checks not
    /// in the table return an empty string.
    fn id(&self) -> &'static str {
        rule_id_for(self.name()).unwrap_or("")
    }

    /// Former names of this check. They keep working everywhere a check is
    /// named (config, `--disable-check`, suppressions, `explain`) with a
    /// deprecation warning, so a rename is not a breaking change. See the
    /// removal policy in docs/configuration.md.
    fn aliases(&self) -> &'static [&'static str] {
        &[]
    }
}

/// How a user-supplied check reference resolved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedCheck {
    /// Current check name.
    pub name: String,
    /// Set when the reference was a deprecated alias.
    pub deprecated_alias: Option<String>,
}

/// Resolves a check reference given as a current name, a rule id (`SG001`,
/// case-insensitive) or a deprecated alias. Returns `None` for unknown
/// references.
pub fn resolve_check_reference(reference: &str) -> Option<ResolvedCheck> {
    let reference = reference.trim();
    let checks = all_checks_base();
    if let Some(check) = checks.iter().find(|c| c.name() == reference) {
        return Some(ResolvedCheck { name: check.name().to_string(), deprecated_alias: None });
    }
    if let Some(check) = checks.iter().find(|c| !c.id().is_empty() && c.id().eq_ignore_ascii_case(reference)) {
        return Some(ResolvedCheck { name: check.name().to_string(), deprecated_alias: None });
    }
    checks
        .iter()
        .find(|c| c.aliases().contains(&reference))
        .map(|c| ResolvedCheck {
            name: c.name().to_string(),
            deprecated_alias: Some(reference.to_string()),
        })
}

/// Like [`resolve_check_reference`], printing `warning: check name 'old' is
/// deprecated, use 'new'` to stderr the first time each alias is used in this
/// process. Unknown references are returned unchanged so callers keep their
/// own unknown-name handling.
pub fn canonical_check_name(reference: &str) -> String {
    match resolve_check_reference(reference) {
        Some(ResolvedCheck { name, deprecated_alias: Some(alias) }) => {
            warn_deprecated_alias_once(&alias, &name);
            name
        }
        Some(resolved) => resolved.name,
        None => reference.trim().to_string(),
    }
}

fn warn_deprecated_alias_once(alias: &str, name: &str) {
    use std::sync::{Mutex, OnceLock};
    static WARNED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let warned = WARNED.get_or_init(|| Mutex::new(HashSet::new()));
    if let Ok(mut set) = warned.lock() {
        if set.insert(alias.to_string()) {
            eprintln!("warning: check name '{alias}' is deprecated, use '{name}'");
        }
    }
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
        Box::new(MissingNonceCheck),
        Box::new(UninitializedStorageReadCheck),
        Box::new(ReentrancyRiskCheck),
        Box::new(MissingEventForAdminChangeCheck),
        Box::new(MissingInputLengthBoundCheck),
    ]
}

fn ensure_unique_check_names(checks: &[Box<dyn Check + Send + Sync>]) {
    let mut names = HashSet::new();
    for check in checks {
        let name = check.name();
        assert!(names.insert(name), "duplicate check name: {name}");
    }
    // Aliases must never shadow a current name or another alias, or a
    // reference could resolve to two checks.
    for check in checks {
        for alias in check.aliases() {
            assert!(names.insert(alias), "check alias collides with a name or alias: {alias}");
        }
    }
}

/// All checks executed by the analyzer (extend here as you add detectors).
///
/// Checks are **stateless and isolated**: implementations must not use shared
/// mutable static state or assume a particular invocation order. The analyzer
/// runs each check against the same parsed `syn::File` independently and
/// concatenates `Finding`s.
///
/// # Panics
///
/// Panics immediately if any two checks share the same [`Check::name`] string.
/// This catches copy-paste errors when adding a new detector before they can
/// cause silent finding collisions at runtime.
pub fn default_checks() -> Vec<Box<dyn Check + Send + Sync>> {
    let checks = all_checks_base();
    ensure_unique_check_names(&checks);
    checks
}

#[cfg(test)]
mod registry_tests {
    use super::{default_checks, default_checks_with_config};

    #[test]
    fn default_and_configured_check_lists_share_same_names() {
        let default_names: Vec<_> = default_checks().iter().map(|check| check.name().to_string()).collect();
        let configured_names: Vec<_> = default_checks_with_config(&[], &[])
            .iter()
            .map(|check| check.name().to_string())
            .collect();

        assert_eq!(default_names, configured_names);
    }

    #[test]
    fn every_default_check_has_a_unique_rule_id() {
        use super::RULE_IDS;
        use std::collections::HashSet;
        let checks = default_checks();
        let ids: Vec<_> = checks.iter().map(|c| c.id()).collect();
        assert!(ids.iter().all(|id| !id.is_empty()), "every check needs an id in RULE_IDS");
        assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len());
        let table_ids: HashSet<_> = RULE_IDS.iter().map(|(id, _)| *id).collect();
        assert_eq!(table_ids.len(), RULE_IDS.len(), "RULE_IDS has a duplicate id");
    }

    #[test]
    fn no_duplicate_check_names_in_default_lists() {
        use std::collections::HashSet;

        for names in [
            default_checks().iter().map(|c| c.name().to_string()).collect::<Vec<_>>(),
            default_checks_with_config(&[], &[]).iter().map(|c| c.name().to_string()).collect::<Vec<_>>(),
        ] {
            let unique: HashSet<_> = names.iter().cloned().collect();
            assert_eq!(names.len(), unique.len(), "duplicate check name found in {names:?}");
        }
    }
}

/// Like [`default_checks`] but applies config-file settings:
/// - `disabled`: check names to omit
/// - `extra_sensitive_names`: extra names added to `UnprotectedAdminCheck`
pub fn default_checks_with_config(
    disabled: &[String],
    extra_sensitive_names: &[String],
) -> Vec<Box<dyn Check + Send + Sync>> {
    let mut checks = all_checks_base();
    // `UnprotectedAdminCheck` is the only check whose construction is config-driven; swap the
    // plain instance from `all_checks_base()` for one built with the extra sensitive names.
    for check in checks.iter_mut() {
        if check.name() == UnprotectedAdminCheck::new().name() {
            *check = Box::new(UnprotectedAdminCheck::with_extra_names(extra_sensitive_names.to_vec()));
        }
    }
    checks.retain(|c| !disabled.contains(&c.name().to_string()));
    ensure_unique_check_names(&checks);
    checks
}

// Not `mod tests`: this file already has one `#[cfg(test)] mod tests` block
// above (testing `default_checks`/`default_checks_with_config`); a second
// module with the same name is a hard compile error (E0428), which was
// blocking `cargo test` for the entire crate regardless of which check's
// tests were requested.
#[cfg(test)]
mod finding_tests {
    use super::{default_checks, ensure_unique_check_names, Check, MissingRequireAuthCheck};
    use syn::parse_file;

    const VULNERABLE_FIXTURES: &[&str] = &[
        include_str!("../../../test-contracts/admin-event-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/admin-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/arithmetic-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/auth-order-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/balance-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/contract-annotation-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/contract-deployment-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/delegate-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/division-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/event-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/global-state-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/hardcoded-address-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/input-length-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/invoke-return-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/key-collision-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/large-loop-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/nonce-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/panic-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/reentrancy-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/reinit-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/self-transfer-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/std-imports-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/storage-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/token-amount-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/token-mint-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/ttl-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/unchecked-divisor-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/uninitialized-storage-read-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/unsafe-randomness-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/upgrade-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/vec-growth-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/xc-input-vulnerable/src/lib.rs"),
        include_str!("../../../test-contracts/zero-address-vulnerable/src/lib.rs"),
    ];

    #[test]
    fn findings_from_default_checks_have_rule_urls() {
        let checks = default_checks();

        for source in VULNERABLE_FIXTURES {
            let file = parse_file(source).expect("fixture should parse");
            for check in &checks {
                for finding in check.run(&file, source) {
                    assert!(
                        finding.rule_url.is_some(),
                        "check {} emitted a finding without rule_url",
                        finding.check_name
                    );
                }
            }
        }
    }

    #[test]
    #[should_panic(expected = "duplicate check name: missing-require-auth")]
    fn duplicate_check_names_panic() {
        let checks: Vec<Box<dyn Check + Send + Sync>> = vec![
            Box::new(MissingRequireAuthCheck),
            Box::new(MissingRequireAuthCheck),
        ];
        ensure_unique_check_names(&checks);
    }
}
