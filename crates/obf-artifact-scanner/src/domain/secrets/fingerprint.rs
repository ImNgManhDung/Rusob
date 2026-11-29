use crate::domain::glob_rules::normalize_rel_str;
use crate::model::secret::{BaselineEntry, SecretBaseline};
use sha2::{Digest, Sha256};

/// Formats a byte slice as lowercase hexadecimal.
pub(crate) fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Computes `SHA-256(salt || 0x00 || rule_id || 0x00 || norm_rel_path || 0x00 || raw_value)` as hex.
pub fn compute_baseline_fingerprint(
    salt: &str,
    rule_id: &str,
    rel_path: &str,
    raw_value: &str,
) -> String {
    let norm_rel = normalize_rel_str(rel_path);
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update([0u8]);
    hasher.update(rule_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(norm_rel.as_bytes());
    hasher.update([0u8]);
    hasher.update(raw_value.as_bytes());
    let digest = hasher.finalize();
    bytes_to_hex(&digest)
}

impl SecretBaseline {
    /// Adds a redacted salted fingerprint for `(rule_id, rel_path, raw_value)`.
    pub fn add_entry(&mut self, rule_id: &str, rel_path: &str, raw_value: &str) {
        let norm_rel = normalize_rel_str(rel_path);
        let fp = compute_baseline_fingerprint(&self.salt, rule_id, &norm_rel, raw_value);
        if !self.entries.iter().any(|e| {
            e.rule_id == rule_id
                && normalize_rel_str(&e.rel_path) == norm_rel
                && e.fingerprint == fp
        }) {
            self.entries.push(BaselineEntry {
                rule_id: rule_id.to_string(),
                rel_path: norm_rel,
                fingerprint: fp,
            });
        }
    }

    /// Returns `true` when `(rule_id, rel_path, raw_value)` matches an entry in this baseline.
    ///
    /// PEM private keys (`pem_private_key`) are never suppressed by baseline because only
    /// their header line is matched.
    pub fn matches(&self, rule_id: &str, rel_path: &str, raw_value: &str) -> bool {
        if rule_id == "pem_private_key" || self.salt.trim().is_empty() {
            return false;
        }
        let norm_rel = normalize_rel_str(rel_path);
        let fp = compute_baseline_fingerprint(&self.salt, rule_id, &norm_rel, raw_value);
        self.entries.iter().any(|e| {
            e.rule_id == rule_id
                && normalize_rel_str(&e.rel_path) == norm_rel
                && e.fingerprint == fp
        })
    }
}
