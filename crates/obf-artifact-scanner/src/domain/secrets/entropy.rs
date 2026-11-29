const MIN_GENERIC_SECRET_ENTROPY: f64 = 2.5;

/// Computes Shannon entropy (bits per byte) of `s`.
pub fn shannon_entropy(s: &str) -> f64 {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Returns `true` for long repetitive generic values (e.g. `aaaaaaaaaaaa`) with low entropy.
pub(crate) fn is_low_entropy_generic_value(val: &str) -> bool {
    val.len() >= 12 && shannon_entropy(val) < MIN_GENERIC_SECRET_ENTROPY
}
