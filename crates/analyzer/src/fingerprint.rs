use std::collections::HashMap;

/// Stable identity of a finding, independent of its line or description.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct FindingFingerprint {
    pub check: String,
    pub file: String,
    pub function: String,
    pub occurrence: usize,
}

/// Assign an occurrence index to each repeated `(check, file, function)` tuple.
pub fn assign_fingerprints<'a, I>(findings: I) -> Vec<FindingFingerprint>
where
    I: IntoIterator<Item = (&'a str, &'a str, &'a str)>,
{
    let mut seen: HashMap<(String, String, String), usize> = HashMap::new();
    findings
        .into_iter()
        .map(|(check, file, function)| {
            let file = file.replace('\\', "/");
            let key = (check.to_owned(), file.clone(), function.to_owned());
            let occurrence = seen.entry(key).or_insert(0);
            let fingerprint = FindingFingerprint {
                check: check.to_owned(),
                file,
                function: function.to_owned(),
                occurrence: *occurrence,
            };
            *occurrence += 1;
            fingerprint
        })
        .collect()
}

/// Hash a fingerprint using the versioned, platform-independent FNV-1a 64-bit
/// algorithm. Each field is length-prefixed to make the encoding unambiguous.
pub fn stable_fingerprint(fingerprint: &FindingFingerprint) -> String {
    let mut hash = 0xcbf29ce484222325u64;
    let mut add = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x100000001b3);
        }
    };

    add(b"soroban-guard:fingerprint:v1\0");
    for field in [
        fingerprint.check.as_bytes(),
        fingerprint.file.as_bytes(),
        fingerprint.function.as_bytes(),
    ] {
        add(&(field.len() as u64).to_be_bytes());
        add(field);
    }
    add(&(fingerprint.occurrence as u64).to_be_bytes());
    format!("{hash:016x}")
}
