use crate::domain::glob_rules::matching_glob_pattern;

fn is_raw_str_prefix_at(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'r') {
        return None;
    }
    let valid_start = match i.checked_sub(1).and_then(|p| bytes.get(p)) {
        None => true,
        Some(&b'b' | &b'c') => i == 1 || !is_ident_char(bytes[i - 2]),
        Some(&prev) => !is_ident_char(prev),
    };
    if !valid_start {
        return None;
    }
    let mut hashes = 0usize;
    let mut j = i + 1;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) == Some(&b'"') {
        Some(hashes)
    } else {
        None
    }
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_closing_single_quote(bytes: &[u8], start: usize) -> Option<usize> {
    let mut k = start;
    while k < bytes.len() {
        if bytes[k] == b'\\' {
            k = k.saturating_add(2);
            continue;
        }
        if bytes[k] == b'\'' {
            return Some(k);
        }
        k += 1;
    }
    None
}

/// Extracts only comment slices from a single line, ignoring delimiters inside string literals.
fn extract_comment_segments(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut segments = Vec::new();
    let mut i = 0usize;

    while i < len {
        if let Some(hashes) = is_raw_str_prefix_at(bytes, i) {
            i += 1 + hashes + 1;
            while i < len {
                if bytes[i] == b'"' {
                    let close_start = i + 1;
                    if bytes
                        .get(close_start..close_start + hashes)
                        .is_some_and(|s| s.iter().all(|&b| b == b'#'))
                    {
                        i = close_start + hashes;
                        break;
                    }
                }
                i += 1;
            }
            continue;
        }

        match bytes[i] {
            b'"' => {
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' {
                        i = i.saturating_add(2);
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            b'\'' => {
                if bytes.get(i + 1) == Some(&b'\\') {
                    if let Some(end) = find_closing_single_quote(bytes, i + 1) {
                        i = end + 1;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                // Check valid single-character literal `'x'` (one non-quote, non-backslash UTF-8 char).
                let char_lit_end = line[i + 1..].chars().next().and_then(|ch| {
                    if ch != '\'' && ch != '\\' && ch != '\n' && ch != '\r' {
                        let close = i + 1 + ch.len_utf8();
                        (bytes.get(close) == Some(&b'\'')).then_some(close + 1)
                    } else {
                        None
                    }
                });
                if let Some(end) = char_lit_end {
                    i = end;
                    continue;
                }
                let prev_is_ident = i
                    .checked_sub(1)
                    .and_then(|p| bytes.get(p))
                    .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_');
                let prev_non_ws_pos = bytes[..i].iter().rposition(|b| !b.is_ascii_whitespace());
                let prev_non_ws = prev_non_ws_pos.map(|p| bytes[p]);
                let prev_word_is_lifetime_kw = if let Some(end_w) = prev_non_ws_pos {
                    if is_ident_char(bytes[end_w]) {
                        let mut start_w = end_w;
                        while start_w > 0 && is_ident_char(bytes[start_w - 1]) {
                            start_w -= 1;
                        }
                        matches!(
                            &bytes[start_w..=end_w],
                            b"where" | b"break" | b"continue" | b"mut"
                        )
                    } else {
                        false
                    }
                } else {
                    false
                };
                let is_lifetime_prefix = !prev_is_ident
                    && (matches!(
                        prev_non_ws,
                        Some(b'&' | b'<' | b'+' | b',' | b':' | b'(' | b'[' | b'{' | b';')
                    ) || prev_word_is_lifetime_kw);
                if is_lifetime_prefix
                    && bytes
                        .get(i + 1)
                        .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
                {
                    let mut end_ident = i + 2;
                    while bytes.get(end_ident).is_some_and(|&b| is_ident_char(b)) {
                        end_ident += 1;
                    }
                    if bytes.get(end_ident) != Some(&b'\'') {
                        let encloses_comment = !matches!(prev_non_ws, Some(b'&' | b'<' | b'+'))
                            && find_closing_single_quote(bytes, i + 1).is_some_and(|close| {
                                close > end_ident
                                    && (line[end_ident..close].contains("//")
                                        || line[end_ident..close].contains("/*")
                                        || line[end_ident..close].contains('#')
                                        || line[end_ident..close].contains("--"))
                            });
                        if !encloses_comment {
                            // Rust lifetime/loop label annotation (e.g. `'a`, `'static`, `'outer`).
                            i = end_ident;
                            continue;
                        }
                    }
                }
                if prev_is_ident {
                    // Contraction/apostrophe inside text (e.g. `don't`) - don't scan ahead for `'`.
                    i += 1;
                    continue;
                }
                if let Some(end) = find_closing_single_quote(bytes, i + 1) {
                    i = end + 1;
                } else {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                segments.push(&line[i + 2..]);
                break;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                let inner_start = i + 2;
                if let Some(rel_end) = line[inner_start..].find("*/") {
                    segments.push(&line[inner_start..inner_start + rel_end]);
                    i = inner_start + rel_end + 2;
                } else {
                    segments.push(&line[inner_start..]);
                    break;
                }
            }
            b'#' => {
                let at_comment_start = i == 0 || bytes[i - 1].is_ascii_whitespace();
                let is_rust_attr = matches!(bytes.get(i + 1), Some(&b'[' | &b'!'));
                if at_comment_start && !is_rust_attr {
                    segments.push(&line[i + 1..]);
                    break;
                }
                i += 1;
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                let at_comment_start = i == 0 || bytes[i - 1].is_ascii_whitespace();
                let followed_by_ws = bytes.get(i + 2).is_none_or(|b| b.is_ascii_whitespace());
                if at_comment_start && followed_by_ws {
                    segments.push(&line[i + 2..]);
                    break;
                }
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }

    segments
}

fn has_directive_word_boundary_before(bytes: &[u8], abs: usize) -> bool {
    if abs == 0 {
        return true;
    }
    let prev = bytes[abs - 1];
    !(prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'-' | b':' | b'/'))
}

/// Extracts explicit rule IDs from `rusob:ignore <rule_id>[, <rule_id>...]` directives inside comments on a line.
///
/// Bare `rusob:ignore` without a rule_id and directives outside comments (e.g. string literals) are rejected.
pub(crate) fn parse_inline_ignore_rules(line: &str) -> Vec<String> {
    let needle = "rusob:ignore";
    let mut rules = Vec::new();
    for segment in extract_comment_segments(line) {
        let lower = segment.to_ascii_lowercase();
        let seg_bytes = segment.as_bytes();
        let mut start = 0usize;
        while let Some(pos) = lower[start..].find(needle) {
            let abs = start + pos;
            start = abs + needle.len();
            if !has_directive_word_boundary_before(seg_bytes, abs) {
                continue;
            }
            let after_needle = &segment[abs + needle.len()..];
            // Require at least one horizontal whitespace separator before the first rule ID.
            let rest_trimmed = after_needle.trim_start_matches([' ', '\t']);
            if rest_trimmed.len() == after_needle.len() {
                continue;
            }
            let mut rest = rest_trimmed;
            loop {
                let rule: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .collect();
                if rule.is_empty() {
                    break;
                }
                rules.push(rule.to_ascii_lowercase());
                rest = &rest[rule.len()..];
                let next = rest.trim_start_matches([' ', '\t']);
                if let Some(after_comma) = next.strip_prefix(',') {
                    rest = after_comma.trim_start_matches([' ', '\t']);
                } else {
                    break;
                }
            }
        }
    }
    rules
}

/// Returns `true` when `line` contains an inline ignore directive matching `rule_id`.
///
/// `pem_private_key` is forbidden from inline suppression.
pub(crate) fn is_inline_ignored(line: &str, rule_id: &str) -> bool {
    if rule_id == "pem_private_key" {
        return false;
    }
    let target = rule_id.to_ascii_lowercase();
    parse_inline_ignore_rules(line).iter().any(|r| r == &target)
}

pub(crate) fn matching_ignore_path_pattern(
    rel_path: &str,
    patterns: &[(String, glob::Pattern)],
) -> Option<String> {
    matching_glob_pattern(rel_path, patterns)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_multiple_comma_separated_inline_ignore_rules() {
        let line = "const X = \"secret\"; // rusob:ignore hardcoded_secret, aws_access_key";
        assert!(is_inline_ignored(line, "hardcoded_secret"));
        assert!(is_inline_ignored(line, "aws_access_key"));
        assert!(!is_inline_ignored(line, "database_dsn"));
    }

    #[test]
    fn test_inline_ignore_requires_comment_word_boundary_and_whitespace_separator() {
        // String literals (regular, single-quoted, raw, dotenv) must NEVER suppress findings.
        for bad in [
            "const API_KEY: &str = \"prod_key rusob:ignore hardcoded_secret\";",
            "const API_KEY: &str = \"prod_key_rusob:ignore:hardcoded_secret\";",
            "const API_KEY: &str = r#\"prod_key // rusob:ignore hardcoded_secret\"#;",
            "const API_KEY: &str = 'prod // rusob:ignore hardcoded_secret';",
            "api_key: 'prod # rusob:ignore hardcoded_secret'",
            "DB_PASSWORD=\"live_pw # rusob:ignore env_credential\"",
            "#[doc = \"secret // rusob:ignore hardcoded_secret\"]",
            "// foo_rusob:ignore hardcoded_secret",
            "// rusob:ignore:hardcoded_secret",
            "// rusob:ignore=hardcoded_secret",
        ] {
            assert!(
                parse_inline_ignore_rules(bad).is_empty(),
                "expected no rules for: {bad}"
            );
        }

        // Valid comments (even after Rust lifetimes) must work.
        assert_eq!(
            parse_inline_ignore_rules(
                "const K: &'static str = \"s\"; // rusob:ignore hardcoded_secret"
            ),
            vec!["hardcoded_secret"]
        );
        assert_eq!(
            parse_inline_ignore_rules(
                "fn f<'a, 'b>(_x: &'a str) -> &'b str { \"s\" } /* rusob:ignore api_token */"
            ),
            vec!["api_token"]
        );
        assert_eq!(
            parse_inline_ignore_rules("API_KEY=demo # rusob:ignore env_credential"),
            vec!["env_credential"]
        );
        assert_eq!(
            parse_inline_ignore_rules("secret = 'x' -- rusob:ignore hardcoded_secret"),
            vec!["hardcoded_secret"]
        );
        assert_eq!(
            parse_inline_ignore_rules(
                "fn f<'a, 'b>() where 'b: 'a { let s = \"don't\"; } // rusob:ignore hardcoded_secret"
            ),
            vec!["hardcoded_secret"]
        );
    }
}
