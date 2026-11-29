use crate::error::ScannerError;
use std::path::{Component, Path};

pub(crate) fn strict_glob_options() -> glob::MatchOptions {
    glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    }
}

/// Normalizes a relative path string to forward-slash separators with no leading `./`.
pub fn normalize_rel_str(rel_path: &str) -> String {
    let owned = rel_path.replace('\\', "/");
    let mut s = owned.as_str();
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped;
    }
    s.to_string()
}

/// Normalizes a relative filesystem path to forward-slash separators with no leading `./`.
pub fn normalize_rel_path(path: &Path) -> String {
    normalize_rel_str(&path.to_string_lossy())
}

/// Returns `true` if `rel` is a non-empty relative path with no `..`, root, or Windows prefix.
pub fn is_safe_relative_path(rel: &Path) -> bool {
    !rel.as_os_str().is_empty()
        && !rel.is_absolute()
        && !rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
}

/// Validates and compiles glob patterns (used for `public_allowlist` and `secret_ignore_paths`).
pub fn compile_allowlist(
    patterns: &[String],
) -> Result<Vec<(String, glob::Pattern)>, ScannerError> {
    patterns
        .iter()
        .map(|pat| {
            let norm = normalize_rel_str(pat);
            let compiled = glob::Pattern::new(&norm)
                .map_err(|e| ScannerError::Glob(pat.clone(), e.to_string()))?;
            Ok((norm, compiled))
        })
        .collect()
}

/// Returns `true` when `rel_path` matches at least one compiled allowlist pattern.
///
/// Uses `require_literal_separator: true` so `*` does not cross `/` (use `**` for recursive match).
pub fn is_allowlisted(rel_path: &str, patterns: &[(String, glob::Pattern)]) -> bool {
    let norm = normalize_rel_str(rel_path);
    let file_name = Path::new(&norm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let opts = strict_glob_options();

    patterns.iter().any(|(raw, pat)| {
        let raw_norm = normalize_rel_str(raw);
        pat.matches_with(&norm, opts)
            || (!raw_norm.contains('/')
                && !file_name.is_empty()
                && pat.matches_with(file_name, opts))
    })
}

pub(crate) fn is_explicitly_named_in_allowlist(
    rel_path: &str,
    patterns: &[(String, glob::Pattern)],
) -> bool {
    let norm = normalize_rel_str(rel_path);
    let file_name = Path::new(&norm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    patterns.iter().any(|(raw, _)| {
        let raw_norm = normalize_rel_str(raw);
        raw_norm == norm || (!raw_norm.contains('/') && raw_norm == file_name)
    })
}

/// Returns the first raw pattern matching `rel_path` with `require_literal_separator: true`.
pub fn matching_glob_pattern(
    rel_path: &str,
    patterns: &[(String, glob::Pattern)],
) -> Option<String> {
    let norm = normalize_rel_str(rel_path);
    let opts = strict_glob_options();
    for (raw, pat) in patterns {
        if pat.matches_with(&norm, opts) {
            return Some(raw.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_star_does_not_cross_slash_while_double_star_does() {
        let single = compile_allowlist(&["docs/*.md".to_string()]).unwrap();
        assert!(is_allowlisted("docs/guide.md", &single));
        assert!(!is_allowlisted("docs/private/secret.md", &single));

        let recursive = compile_allowlist(&["docs/**/*.md".to_string()]).unwrap();
        assert!(is_allowlisted("docs/guide.md", &recursive));
        assert!(is_allowlisted("docs/private/secret.md", &recursive));
    }

    #[test]
    fn test_invalid_allowlist_glob_returns_error() {
        let err = compile_allowlist(&["[unclosed".to_string()]).unwrap_err();
        assert!(matches!(err, ScannerError::Glob(_, _)));
    }

    #[test]
    fn test_normalize_rel_str_and_compile_allowlist_dot_slash_and_backslashes() {
        assert_eq!(normalize_rel_str("././docs\\guide.md"), "docs/guide.md");

        let patterns = compile_allowlist(&[
            "./docs/*.md".to_string(),
            "././README.md".to_string(),
            r"tests\fixtures\*.rs".to_string(),
        ])
        .unwrap();
        assert!(is_allowlisted("docs/guide.md", &patterns));
        assert!(is_allowlisted("./README.md", &patterns));
        assert!(is_allowlisted("nested/README.md", &patterns));
        assert!(is_allowlisted("tests/fixtures/sample.rs", &patterns));
    }
}
