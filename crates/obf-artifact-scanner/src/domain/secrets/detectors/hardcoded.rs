use crate::domain::secrets::detectors::is_placeholder_value;
use crate::domain::secrets::entropy::is_low_entropy_generic_value;

const SENSITIVE_CODE_SUFFIXES: &[&str] = &[
    "secret",
    "secrets",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "secret_key",
    "private_key",
    "auth_token",
    "api_token",
    "access_token",
    "refresh_token",
    "bearer_token",
    "client_secret",
    "signing_key",
    "encryption_key",
    "hmac_key",
    "jwt_secret",
    "master_key",
    "auth_key",
];

fn is_valid_hardcoded_secret_value(val: &str) -> bool {
    !(val.len() < 8
        || val.chars().any(char::is_whitespace)
        || val.contains("${")
        || val.contains("{{")
        || is_placeholder_value(val)
        || is_low_entropy_generic_value(val))
}

/// Detects all hardcoded secret assignments on `line` (including minified single-line JSON).
pub(crate) fn detect_hardcoded_secrets(line: &str, is_yaml: bool) -> Vec<(String, String)> {
    let mut found = Vec::new();

    // 1. Scan `=` assignments (e.g. `const API_KEY: &str = "..."`), bounded LHS window to avoid O(N^2) DoS.
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'=' {
            continue;
        }
        let prev = i.checked_sub(1).and_then(|j| bytes.get(j)).copied();
        let next = bytes.get(i + 1).copied();
        if matches!(prev, Some(b'=' | b'!' | b'<' | b'>')) || matches!(next, Some(b'=' | b'>')) {
            continue;
        }
        let mut lhs_start = i.saturating_sub(128);
        while lhs_start < i && !line.is_char_boundary(lhs_start) {
            lhs_start += 1;
        }
        let lhs = &line[lhs_start..i];
        let rhs = &line[i + 1..];
        if let Some(val) = extract_rhs_literal(rhs.trim_start()) {
            let ident = extract_trailing_ident(lhs)
                .filter(|k| is_sensitive_code_key(k))
                .or_else(|| {
                    split_last_single_colon(lhs).and_then(|(before_colon, _)| {
                        extract_trailing_ident(before_colon).filter(|k| is_sensitive_code_key(k))
                    })
                });
            if let Some(key) = ident {
                if is_valid_hardcoded_secret_value(&val) {
                    found.push((key, val));
                }
            }
        }
    }

    // 2. Scan all single `:` key-value pairs (handles YAML, minified JSON, and mixed lines).
    for (i, &b) in bytes.iter().enumerate() {
        if b != b':' {
            continue;
        }
        let prev = i.checked_sub(1).and_then(|j| bytes.get(j)).copied();
        let next = bytes.get(i + 1).copied();
        if prev == Some(b':') || next == Some(b':') || next == Some(b'/') {
            continue;
        }
        let mut lhs_start = i.saturating_sub(128);
        while lhs_start < i && !line.is_char_boundary(lhs_start) {
            lhs_start += 1;
        }
        let lhs = &line[lhs_start..i];
        let rhs_trim = line[i + 1..].trim_start();
        let val = extract_rhs_literal(rhs_trim).or_else(|| {
            if is_yaml {
                const MAX_YAML_UNQUOTED_SCAN_BYTES: usize = 512;
                let bounded_rhs = if rhs_trim.len() > MAX_YAML_UNQUOTED_SCAN_BYTES {
                    let mut end = MAX_YAML_UNQUOTED_SCAN_BYTES;
                    while end > 0 && !rhs_trim.is_char_boundary(end) {
                        end -= 1;
                    }
                    &rhs_trim[..end]
                } else {
                    rhs_trim
                };
                let unquoted = bounded_rhs.split('#').next().unwrap_or("").trim();
                (!unquoted.is_empty()
                    && !unquoted.starts_with(['{', '[', '<', '$', '&', '*'])
                    && !unquoted.contains(' '))
                .then(|| unquoted.to_string())
            } else {
                None
            }
        });
        if let (Some(ident), Some(val)) = (extract_trailing_ident(lhs), val) {
            if is_sensitive_code_key(&ident)
                && is_valid_hardcoded_secret_value(&val)
                && !found.iter().any(|(k, v)| k == &ident && v == &val)
            {
                found.push((ident, val));
            }
        }
    }

    found
}

fn split_last_single_colon(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    for i in (0..bytes.len()).rev() {
        if bytes[i] != b':' {
            continue;
        }
        let prev = i.checked_sub(1).and_then(|j| bytes.get(j)).copied();
        let next = bytes.get(i + 1).copied();
        if prev == Some(b':') || next == Some(b':') || next == Some(b'/') {
            continue;
        }
        return Some((&line[..i], &line[i + 1..]));
    }
    None
}

fn truncate_utf8_prefix(s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn bounded_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn extract_rhs_literal(rhs: &str) -> Option<String> {
    const MAX_CALLEE_SCAN_BYTES: usize = 128;
    let trimmed = rhs.trim_start();
    if let Some(val) = extract_leading_quoted_literal(trimmed) {
        return Some(val);
    }
    let search_window = bounded_utf8_prefix(trimmed, MAX_CALLEE_SCAN_BYTES);
    let paren_idx = search_window.find('(')?;
    let callee = trimmed[..paren_idx].trim();
    if !callee.is_empty()
        && callee
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.'))
    {
        return extract_leading_quoted_literal(trimmed[paren_idx + 1..].trim_start());
    }
    None
}

fn extract_leading_quoted_literal(s: &str) -> Option<String> {
    const MAX_LITERAL_SCAN_BYTES: usize = 512;
    const MAX_LITERAL_WINDOW_BYTES: usize = 4096;
    const MAX_RAW_HASHES: usize = 64;
    // Support Rust raw/byte/c-string prefixes: `r"..."`, `r#"..."#`, `b"..."`, `br#"..."#`, `c"..."`.
    let rest_raw = s
        .strip_prefix("br")
        .or_else(|| s.strip_prefix("cr"))
        .or_else(|| s.strip_prefix('r'));
    if let Some(after_r) = rest_raw {
        let hashes = after_r
            .bytes()
            .take(MAX_RAW_HASHES + 1)
            .take_while(|&b| b == b'#')
            .count();
        if hashes <= MAX_RAW_HASHES && after_r.as_bytes().get(hashes) == Some(&b'"') {
            let body = bounded_utf8_prefix(&after_r[hashes + 1..], MAX_LITERAL_WINDOW_BYTES);
            let end_pat = format!("\"{}", "#".repeat(hashes));
            if let Some(end_idx) = body.find(&end_pat) {
                return Some(truncate_utf8_prefix(
                    body[..end_idx].to_string(),
                    MAX_LITERAL_SCAN_BYTES,
                ));
            }
            return None;
        }
    }
    let s = s
        .strip_prefix("b\"")
        .map(|_| &s[1..])
        .or_else(|| s.strip_prefix("c\"").map(|_| &s[1..]))
        .unwrap_or(s);

    let quote = s.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &s[quote.len_utf8()..];
    let mut escaped = false;
    let mut out = String::new();
    let mut scanned_bytes = 0usize;
    for ch in rest.chars() {
        scanned_bytes += ch.len_utf8();
        if scanned_bytes > MAX_LITERAL_WINDOW_BYTES {
            return None;
        }
        if escaped {
            if out.len() + ch.len_utf8() <= MAX_LITERAL_SCAN_BYTES {
                out.push(ch);
            }
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return Some(out);
        }
        if out.len() + ch.len_utf8() <= MAX_LITERAL_SCAN_BYTES {
            out.push(ch);
        }
    }
    None
}

fn extract_trailing_ident(lhs: &str) -> Option<String> {
    let trimmed = lhs.trim_end();
    let stripped = trimmed
        .strip_suffix('"')
        .or_else(|| trimmed.strip_suffix('\''))
        .unwrap_or(trimmed);
    let token_start = stripped
        .char_indices()
        .rev()
        .find(|&(_, c)| !(c.is_ascii_alphanumeric() || c == '_'))
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(0);
    let ident = &stripped[token_start..];
    if ident.is_empty() {
        None
    } else {
        Some(ident.to_string())
    }
}

fn normalize_ident_to_snake(ident: &str) -> String {
    let chars: Vec<char> = ident.chars().collect();
    let mut out = String::with_capacity(ident.len() + 4);
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                let prev = chars[i - 1];
                let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
                if prev != '_'
                    && (prev.is_ascii_lowercase() || prev.is_ascii_digit() || next_is_lower)
                {
                    out.push('_');
                }
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

fn is_sensitive_code_key(ident: &str) -> bool {
    let lower = normalize_ident_to_snake(ident);
    SENSITIVE_CODE_SUFFIXES
        .iter()
        .any(|sfx| lower == *sfx || lower.ends_with(&format!("_{sfx}")))
}
