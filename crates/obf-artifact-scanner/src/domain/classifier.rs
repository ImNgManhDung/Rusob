use crate::domain::glob_rules::{
    is_allowlisted, is_explicitly_named_in_allowlist, normalize_rel_str,
};
use crate::model::artifact::{ArtifactCategory, SensitivityLevel, TreeFilterPolicy};
use obf_config::ObfConfig;
use std::path::Path;

/// Returns `true` if `file_name` follows `.env*` naming conventions.
pub fn is_dotenv_file(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower == ".env"
        || lower.starts_with(".env.")
        || lower.starts_with(".env_")
        || Path::new(&lower).extension().and_then(|s| s.to_str()) == Some("env")
}

/// Returns `true` if `file_name` is an example/template `.env` file rather than live credentials.
pub fn is_dotenv_template(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    is_dotenv_file(&lower)
        && (lower.ends_with(".example")
            || lower.ends_with(".sample")
            || lower.ends_with(".template")
            || lower.ends_with(".dist"))
}

fn has_dir_component(rel_path: &str, target_dir: &str) -> bool {
    let mut parts = rel_path.split('/').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_some() && part == target_dir {
            return true;
        }
    }
    false
}

fn has_dir_suffix_ci(rel_path: &str, suffix_lower: &str) -> bool {
    let mut parts = rel_path.split('/').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_some() && part.to_ascii_lowercase().ends_with(suffix_lower) {
            return true;
        }
    }
    false
}

const DOC_TXT_STEMS: &[&str] = &[
    "readme",
    "changelog",
    "changes",
    "history",
    "notes",
    "todo",
    "install",
    "contributing",
    "security",
    "authors",
    "notice",
    "manual",
    "guide",
    "design",
    "spec",
    "architecture",
];

fn is_doc_txt_file(norm_lower: &str, file_lower: &str) -> bool {
    if has_dir_component(norm_lower, "docs") || has_dir_component(norm_lower, "doc") {
        return true;
    }
    let stem = file_lower.strip_suffix(".txt").unwrap_or(file_lower);
    DOC_TXT_STEMS.iter().any(|k| {
        stem == *k
            || stem.strip_prefix(k).is_some_and(|rest| {
                rest.starts_with('-') || rest.starts_with('_') || rest.starts_with('.')
            })
    })
}

/// Classifies a normalized project-relative path into an [`ArtifactCategory`].
pub fn classify_path(rel_path: &str) -> ArtifactCategory {
    let norm = normalize_rel_str(rel_path);
    let norm_lower = norm.to_ascii_lowercase();
    let path = Path::new(&norm);
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let file_lower = file_name.to_ascii_lowercase();
    let ext_lower = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if has_dir_component(&norm_lower, "tests") {
        return ArtifactCategory::TestAsset;
    }

    if matches!(ext_lower.as_str(), "pdb" | "dsym" | "dwp") || has_dir_suffix_ci(&norm, ".dsym") {
        return ArtifactCategory::DebugSymbol;
    }

    if matches!(
        file_lower.as_str(),
        "obf-mapping.json" | "obf-server-manifest.json" | "dist-manifest.json"
    ) || matches!(ext_lower.as_str(), "map" | "d")
    {
        return ArtifactCategory::BuildMetadata;
    }

    if matches!(
        ext_lower.as_str(),
        "sql" | "prisma" | "sqlite" | "sqlite3" | "db"
    ) || file_lower == "schema.prisma"
        || has_dir_component(&norm_lower, "migrations")
    {
        return ArtifactCategory::Database;
    }

    if matches!(ext_lower.as_str(), "proto" | "graphql" | "gql")
        || (matches!(ext_lower.as_str(), "json" | "yaml" | "yml")
            && (file_lower.contains("openapi")
                || file_lower.contains("swagger")
                || has_dir_component(&norm_lower, "openapi")))
    {
        return ArtifactCategory::ApiSchema;
    }

    if matches!(
        ext_lower.as_str(),
        "md" | "markdown" | "rst" | "adoc" | "pdf" | "docx"
    ) || (ext_lower == "txt" && is_doc_txt_file(&norm_lower, &file_lower))
        || file_lower.starts_with("license")
        || file_lower.starts_with("licence")
        || file_lower == "readme"
    {
        return ArtifactCategory::Documentation;
    }

    if is_dotenv_file(file_name)
        || matches!(
            ext_lower.as_str(),
            "toml" | "yaml" | "yml" | "json" | "ini" | "cfg" | "conf"
        )
    {
        return ArtifactCategory::Config;
    }

    if ext_lower == "rs" {
        return ArtifactCategory::RustSource;
    }

    // Strip-eligible non-Rust developer tooling/scripts (keep C/C++ build.rs FFI inputs as `Other`).
    if matches!(
        ext_lower.as_str(),
        "py" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "sh" | "bash" | "zsh" | "rb" | "go"
    ) {
        return ArtifactCategory::NonRustSource;
    }

    ArtifactCategory::Other
}

/// Returns `true` when `rel_path` matches the allowlist for its category
/// (`BuildMetadata` and `DebugSymbol` require explicit path/filename naming).
pub fn is_effectively_allowlisted(
    rel_path: &str,
    category: ArtifactCategory,
    patterns: &[(String, glob::Pattern)],
) -> bool {
    match category {
        ArtifactCategory::BuildMetadata | ArtifactCategory::DebugSymbol => {
            is_explicitly_named_in_allowlist(rel_path, patterns)
        }
        _ => is_allowlisted(rel_path, patterns),
    }
}

/// Computes the [`SensitivityLevel`] of an artifact given findings and allowlist status.
pub fn evaluate_sensitivity(
    rel_path: &str,
    category: ArtifactCategory,
    has_secrets: bool,
    allowlist: &[(String, glob::Pattern)],
) -> SensitivityLevel {
    let norm = normalize_rel_str(rel_path);
    let file_name = Path::new(&norm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if has_secrets || (is_dotenv_file(file_name) && !is_dotenv_template(file_name)) {
        return SensitivityLevel::Secret;
    }

    if is_effectively_allowlisted(&norm, category, allowlist) {
        SensitivityLevel::Public
    } else {
        SensitivityLevel::Internal
    }
}

fn matches_configured_private_manifest(
    norm_lower: &str,
    file_lower: &str,
    raw_cfg_path: &str,
) -> bool {
    let trimmed = raw_cfg_path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let norm_cfg = normalize_rel_str(trimmed);
    if !Path::new(trimmed).is_absolute() && norm_lower == norm_cfg.to_ascii_lowercase() {
        return true;
    }
    Path::new(&norm_cfg)
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .is_some_and(|name| !name.is_empty() && name == file_lower)
}

/// Returns `true` when `rel_path` matches a configured private mapping or server-split manifest path/filename.
pub fn is_configured_private_manifest(rel_path: &str, cfg: &ObfConfig) -> bool {
    let norm = normalize_rel_str(rel_path);
    let norm_lower = norm.to_ascii_lowercase();
    let file_lower = Path::new(&norm_lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches_configured_private_manifest(&norm_lower, file_lower, &cfg.mapping.output)
        || matches_configured_private_manifest(
            &norm_lower,
            file_lower,
            &cfg.server_split.manifest_output,
        )
}

/// Classifies a normalized project-relative path while treating configured private manifests as [`ArtifactCategory::BuildMetadata`].
pub fn classify_path_with_config(rel_path: &str, cfg: &ObfConfig) -> ArtifactCategory {
    if is_configured_private_manifest(rel_path, cfg) {
        return ArtifactCategory::BuildMetadata;
    }
    classify_path(rel_path)
}

/// Pure policy check deciding whether an artifact should be copied into the obfuscated workspace tree.
pub fn should_copy_to_obf_tree_with_policy(
    category: ArtifactCategory,
    sensitivity: SensitivityLevel,
    allowlisted: bool,
    policy: TreeFilterPolicy,
) -> bool {
    if sensitivity == SensitivityLevel::Secret && category != ArtifactCategory::RustSource {
        return false;
    }
    if category == ArtifactCategory::TestAsset && policy.strip_tests_in_output {
        return false;
    }
    if policy.strip_non_public_docs
        && !allowlisted
        && matches!(
            category,
            ArtifactCategory::Documentation
                | ArtifactCategory::NonRustSource
                | ArtifactCategory::Database
                | ArtifactCategory::BuildMetadata
                | ArtifactCategory::ApiSchema
                | ArtifactCategory::DebugSymbol
        )
    {
        return false;
    }
    true
}

/// Returns `true` when an artifact should be copied into the obfuscated workspace tree.
pub fn should_copy_to_obf_tree(
    category: ArtifactCategory,
    sensitivity: SensitivityLevel,
    allowlisted: bool,
    cfg: &ObfConfig,
) -> bool {
    should_copy_to_obf_tree_with_policy(
        category,
        sensitivity,
        allowlisted,
        TreeFilterPolicy::from(cfg),
    )
}

/// Returns `true` when a project source/asset file should be staged into `dist_dir`.
pub fn should_copy_to_dist(
    rel_path: &str,
    category: ArtifactCategory,
    sensitivity: SensitivityLevel,
    allowlist: &[(String, glob::Pattern)],
) -> bool {
    if sensitivity == SensitivityLevel::Secret || allowlist.is_empty() {
        return false;
    }
    is_effectively_allowlisted(rel_path, category, allowlist)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::glob_rules::compile_allowlist;
    use obf_config::LevelPreset;

    #[test]
    fn test_allowlist_path_vs_filename_matching() {
        let patterns =
            compile_allowlist(&["LICENSE".to_string(), "docs/public/*.md".to_string()]).unwrap();

        assert!(is_allowlisted("LICENSE", &patterns));
        assert!(is_allowlisted("sub/LICENSE", &patterns));
        assert!(is_allowlisted("docs/public/guide.md", &patterns));
        assert!(!is_allowlisted("docs/private/guide.md", &patterns));
        assert!(!is_allowlisted("docs/public/nested/guide.md", &patterns));
    }

    #[test]
    fn test_case_insensitive_tests_and_windows_dotenv_path() {
        assert_eq!(
            classify_path("Tests/integration.rs"),
            ArtifactCategory::TestAsset
        );
        let allow = compile_allowlist(&["**/*".to_string()]).unwrap();
        assert_eq!(
            evaluate_sensitivity("config\\.env", ArtifactCategory::Config, false, &allow),
            SensitivityLevel::Secret
        );
    }

    #[test]
    fn test_strip_flags_control_copy_to_obf_tree() {
        let low = ObfConfig::from_preset(LevelPreset::Low, Some(1));
        assert!(should_copy_to_obf_tree(
            ArtifactCategory::Documentation,
            SensitivityLevel::Internal,
            false,
            &low
        ));
        assert!(should_copy_to_obf_tree(
            ArtifactCategory::TestAsset,
            SensitivityLevel::Internal,
            false,
            &low
        ));
        // Secret non-Rust artifacts must never be copied to obf_tree even under Low preset or allowlist.
        assert!(!should_copy_to_obf_tree(
            ArtifactCategory::Config,
            SensitivityLevel::Secret,
            true,
            &low
        ));
        assert!(!should_copy_to_obf_tree(
            ArtifactCategory::Other,
            SensitivityLevel::Secret,
            true,
            &low
        ));
        assert!(!should_copy_to_obf_tree(
            ArtifactCategory::Documentation,
            SensitivityLevel::Secret,
            true,
            &low
        ));
        assert!(!should_copy_to_obf_tree(
            ArtifactCategory::Database,
            SensitivityLevel::Secret,
            true,
            &low
        ));
        assert!(should_copy_to_obf_tree(
            ArtifactCategory::RustSource,
            SensitivityLevel::Secret,
            false,
            &low
        ));

        let mut strict = ObfConfig::from_preset(LevelPreset::High, Some(1));
        strict.artifacts.strip_non_public_docs = true;
        strict.artifacts.strip_tests_in_output = true;
        assert!(!should_copy_to_obf_tree(
            ArtifactCategory::Documentation,
            SensitivityLevel::Internal,
            false,
            &strict
        ));
        assert!(should_copy_to_obf_tree(
            ArtifactCategory::Documentation,
            SensitivityLevel::Public,
            true,
            &strict
        ));
        assert!(!should_copy_to_obf_tree(
            ArtifactCategory::TestAsset,
            SensitivityLevel::Internal,
            false,
            &strict
        ));
        assert!(should_copy_to_obf_tree(
            ArtifactCategory::RustSource,
            SensitivityLevel::Internal,
            false,
            &strict
        ));
    }

    #[test]
    fn test_txt_doc_vs_runtime_data_classification() {
        assert_eq!(classify_path("README.txt"), ArtifactCategory::Documentation);
        assert_eq!(
            classify_path("docs/guide.txt"),
            ArtifactCategory::Documentation
        );
        assert_eq!(classify_path("data/words.txt"), ArtifactCategory::Other);
    }

    #[test]
    fn test_sqlite_db_classified_as_database_and_custom_manifests_as_build_metadata() {
        assert_eq!(classify_path("data/app.sqlite"), ArtifactCategory::Database);
        assert_eq!(
            classify_path("data/app.sqlite3"),
            ArtifactCategory::Database
        );
        assert_eq!(classify_path("data/local.db"), ArtifactCategory::Database);

        let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(1));
        cfg.mapping.output = "custom/my-map.json".to_string();
        cfg.server_split.manifest_output = "/tmp/out/srv-manifest.json".to_string();

        assert_eq!(
            classify_path_with_config("custom/my-map.json", &cfg),
            ArtifactCategory::BuildMetadata
        );
        assert_eq!(
            classify_path_with_config("nested/srv-manifest.json", &cfg),
            ArtifactCategory::BuildMetadata
        );
        assert_eq!(
            classify_path_with_config("config/settings.json", &cfg),
            ArtifactCategory::Config
        );

        let wildcard = compile_allowlist(&["*.json".to_string()]).unwrap();
        assert!(!is_effectively_allowlisted(
            "custom/my-map.json",
            ArtifactCategory::BuildMetadata,
            &wildcard
        ));
        assert!(!is_effectively_allowlisted(
            "nested/srv-manifest.json",
            ArtifactCategory::BuildMetadata,
            &wildcard
        ));
        let explicit = compile_allowlist(&["my-map.json".to_string()]).unwrap();
        assert!(is_effectively_allowlisted(
            "custom/my-map.json",
            ArtifactCategory::BuildMetadata,
            &explicit
        ));
    }
}
