pub mod env;
pub mod hardcoded;
pub mod patterns;

pub(crate) struct RawSecretMatch {
    pub line: usize,
    pub rule_id: &'static str,
    pub summary: String,
    pub raw_value: String,
}

pub(crate) fn is_placeholder_value(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    if lower.is_empty()
        || (lower.starts_with("${") && lower.ends_with('}'))
        || (lower.starts_with("{{") && lower.ends_with("}}"))
        || (lower.starts_with('<') && lower.ends_with('>'))
    {
        return true;
    }
    if lower
        .chars()
        .all(|c| matches!(c, '*' | 'x' | '.' | '-' | '_'))
    {
        return true;
    }
    matches!(
        lower.as_str(),
        "placeholder"
            | "redacted"
            | "[redacted]"
            | "none"
            | "null"
            | "undefined"
            | "true"
            | "false"
            | "todo"
            | "fixme"
    ) || lower.starts_with("your_")
        || lower.starts_with("your-")
}
