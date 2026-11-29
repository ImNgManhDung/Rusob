use crate::domain::secrets::detectors::is_placeholder_value;
use crate::domain::secrets::entropy::is_low_entropy_generic_value;

const SENSITIVE_ENV_KEYWORDS: &[&str] = &[
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "SECRET_KEY",
    "AUTH_KEY",
    "SIGNING_KEY",
    "ENCRYPTION_KEY",
    "CLIENT_SECRET",
    "JWT_SECRET",
    "HMAC_KEY",
    "MASTER_KEY",
    "TOKEN",
    "CREDENTIAL",
];

const NON_SECRET_KEY_SUFFIXES: &[&str] = &[
    "_FILE", "_PATH", "_DIR", "_ENV", "_NAME", "_HEADER", "_PUBLIC", "_LABEL", "_MSG", "_ERR",
    "_ERROR",
];

pub(crate) fn detect_env_credential(line: &str, is_template: bool) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let body = trimmed
        .strip_prefix("export ")
        .map(str::trim_start)
        .unwrap_or(trimmed);
    let (raw_key, raw_val) = body.split_once('=')?;
    let key = raw_key.trim();
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    if !is_sensitive_env_key(key) {
        return None;
    }
    let val = strip_env_value(raw_val);
    if val.len() < 4 || is_placeholder_value(val) || is_low_entropy_generic_value(val) {
        return None;
    }
    if is_template && looks_like_template_example(val) {
        return None;
    }
    Some((key.to_string(), val.to_string()))
}

fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if NON_SECRET_KEY_SUFFIXES
        .iter()
        .any(|sfx| upper.ends_with(sfx))
    {
        return false;
    }
    SENSITIVE_ENV_KEYWORDS.iter().any(|kw| upper.contains(kw))
        || upper == "PASS"
        || upper.ends_with("_PASS")
        || upper.starts_with("PASS_")
}

fn strip_env_value(raw_val: &str) -> &str {
    let trimmed = raw_val.trim();
    if let Some(inner) = trimmed.strip_prefix('"') {
        if let Some(end) = inner.find('"') {
            return &inner[..end];
        }
    }
    if let Some(inner) = trimmed.strip_prefix('\'') {
        if let Some(end) = inner.find('\'') {
            return &inner[..end];
        }
    }
    trimmed.split('#').next().unwrap_or("").trim()
}

fn looks_like_template_example(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "changeme" | "change_me" | "replace_me" | "example" | "dummy"
    ) || lower.starts_with("example_")
        || lower.starts_with("placeholder_")
        || lower.starts_with("dummy_")
}
