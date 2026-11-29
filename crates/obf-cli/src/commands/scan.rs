use crate::audit::check_secret_gate;
use crate::config_mapper::resolve_config;
use crate::fs_util::require_existing_path;
use crate::ui::formatters::format_audit_summary;
use crate::ui::Reporter;
use anyhow::Result;
use obf_artifact_scanner::scan_project_artifacts;
use obf_config::CliOverrides;
use std::path::Path;

pub fn execute(
    input: &Path,
    config: Option<&Path>,
    fail_on_secrets: bool,
    json: bool,
) -> Result<()> {
    require_existing_path(input, "Input path")?;

    let overrides = CliOverrides {
        fail_on_secrets: fail_on_secrets.then_some(true),
        ..Default::default()
    };
    let cfg = resolve_config(input, config, &overrides)?;
    let report = scan_project_artifacts(input, &cfg)?;

    let mut out = Reporter::stdout();
    if json {
        out.raw(&format!("{}\n", report.to_json_pretty()?));
    } else {
        out.raw(&format_audit_summary(input, &report));
    }

    check_secret_gate(input, &report, cfg.artifacts.fail_on_secrets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use obf_artifact_scanner::{
        ArtifactAuditReport, ArtifactCategory, ArtifactEntry, SecretFinding, SensitivityLevel,
        SkipReason, SkippedFile, REPORT_SCHEMA_VERSION,
    };

    #[test]
    fn test_scan_execute_and_missing_path() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        execute(tmp.path(), None, false, false).unwrap();
        execute(tmp.path(), None, false, true).unwrap();

        let missing = tmp.path().join("does-not-exist");
        let err = execute(&missing, None, false, false).unwrap_err();
        assert!(err.to_string().contains("does not exist"));
    }

    #[test]
    fn test_scan_summary_shows_skipped_files_and_secret_gate() {
        let report = ArtifactAuditReport {
            schema_version: REPORT_SCHEMA_VERSION,
            scanned_files: 3,
            entries: vec![
                ArtifactEntry {
                    rel_path: "src/lib.rs".to_string(),
                    category: ArtifactCategory::RustSource,
                    sensitivity: SensitivityLevel::Internal,
                    copy_to_obf_tree: true,
                    copy_to_dist: false,
                },
                ArtifactEntry {
                    rel_path: "README.md".to_string(),
                    category: ArtifactCategory::Documentation,
                    sensitivity: SensitivityLevel::Internal,
                    copy_to_obf_tree: false,
                    copy_to_dist: false,
                },
            ],
            secrets: vec![SecretFinding {
                rel_path: ".env".to_string(),
                line: 4,
                rule_id: "env_credential".to_string(),
                summary: "Redacted env credential assignment".to_string(),
            }],
            skipped_files: vec![SkippedFile {
                rel_path: "legacy.txt".to_string(),
                reason: SkipReason::NotUtf8,
            }],
            suppressed_secrets: Vec::new(),
            stripped_paths: vec!["README.md".to_string()],
        };

        let summary = format_audit_summary(Path::new("demo"), &report);
        assert!(summary.contains("3 file(s) scanned, 1 secret finding(s), 1 skipped"));
        assert!(summary.contains("RustSource: 1"));
        assert!(summary.contains("Skipped files:"));
        assert!(summary.contains("legacy.txt [not_utf8]"));

        assert!(check_secret_gate(Path::new("demo"), &report, false).is_ok());
        assert!(check_secret_gate(Path::new("demo"), &report, true).is_err());
    }

    #[test]
    fn test_scan_loads_project_obfuscator_toml_ignore_rules() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("tests/fixtures")).unwrap();
        std::fs::write(
            tmp.path().join("tests/fixtures/fake.rs"),
            "const AWS: &str = \"AKIAIOSFODNN7EXAMPLE\";\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("obfuscator.toml"),
            "[artifacts]\nsecret_ignore_paths = [\"tests/fixtures/**\"]\n",
        )
        .unwrap();

        // Should succeed with --fail-on-secrets because obfuscator.toml suppresses tests/fixtures/**
        execute(tmp.path(), None, true, false).unwrap();
    }
}
