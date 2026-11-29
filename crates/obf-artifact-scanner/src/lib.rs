pub mod domain;
pub mod error;
pub mod io;
pub mod model;
pub mod service;

pub use domain::classifier::{
    classify_path, classify_path_with_config, evaluate_sensitivity, is_configured_private_manifest,
    is_dotenv_file, is_effectively_allowlisted, should_copy_to_dist, should_copy_to_obf_tree,
    should_copy_to_obf_tree_with_policy,
};
pub use domain::glob_rules::{
    compile_allowlist, is_allowlisted, is_safe_relative_path, normalize_rel_path, normalize_rel_str,
};
pub use domain::release_filter::{
    classify_release_binary_name, has_native_binary_magic, is_non_binary_extension,
    ReleaseBinaryNameCheck,
};
pub use domain::secrets::entropy::shannon_entropy;
pub use domain::secrets::fingerprint::compute_baseline_fingerprint;
pub use domain::secrets::{scan_text_secrets, scan_text_secrets_detailed, TextScanOptions};
pub use domain::symbols::{
    audit_binary_bytes, filter_leaked_symbol_lines, is_leaked_debug_section,
    is_leaked_internal_symbol,
};
pub use error::ScannerError;
pub use io::fs_ops::file_has_native_binary_magic;
pub use io::paths::{
    collect_strict_excluded_rels, is_path_inside_or_equal, is_rel_excluded,
    normalize_comparable_path,
};
pub use model::{
    ArtifactAuditReport, ArtifactCategory, ArtifactEntry, BaselineEntry, BinarySymbolAudit,
    DistManifest, DistManifestEntry, FileSecretScanOutcome, SecretBaseline, SecretFinding,
    SensitivityLevel, SkipReason, SkippedFile, SuppressedSecretFinding, SuppressionReason,
    SymbolLeakFinding, TreeFilterPolicy, BASELINE_SCHEMA_VERSION, DIST_MANIFEST_FILENAME,
    DIST_MANIFEST_SCHEMA_VERSION, MAX_SCAN_FILE_BYTES, REPORT_SCHEMA_VERSION,
};
pub use service::project_scan::{
    scan_output_artifacts_excluding, scan_project_artifacts, scan_project_artifacts_excluding,
};
pub use service::release_bundle::{stage_clean_release_bundle, verify_dist_bundle};
pub use service::secret_file_scan::{scan_file_secrets, scan_file_secrets_with_options};
pub use service::symbol_audit::{
    assert_binary_paths_stripped, assert_release_binaries_stripped,
    assert_release_binaries_stripped_with_options, audit_binary_symbols,
    scan_binary_paths_leaked_symbols, scan_release_dir_leaked_symbols,
};

#[cfg(test)]
mod tests {
    use super::*;
    use obf_config::{LevelPreset, ObfConfig};

    #[test]
    fn test_scanner_stub_smoke_and_legacy_v1_report_compat() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("README.md"), "# demo").unwrap();
        let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(1));
        let report = scan_project_artifacts(tmp.path(), &cfg).unwrap();
        assert_eq!(report.schema_version, REPORT_SCHEMA_VERSION);
        assert_eq!(report.scanned_files, 1);
        let json = report.to_json_pretty().unwrap();
        assert!(json.contains("\"schema_version\": 2"));
        assert!(json.contains("scanned_files"));

        // Legacy v1 report missing `schema_version` must deserialize as v1 (not v2)
        let legacy_json = r#"{
            "scanned_files": 0,
            "entries": [],
            "secrets": [],
            "stripped_paths": []
        }"#;
        let parsed: ArtifactAuditReport = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.schema_version, 1);
        assert!(parsed.skipped_files.is_empty());
        assert!(parsed.suppressed_secrets.is_empty());
    }

    #[test]
    fn test_scan_skips_nested_excluded_output_and_relative_dist_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let nested_obf = tmp.path().join("rusob-protected/obf");
        let nested_dist = tmp.path().join("rusob-protected/dist");
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::create_dir_all(&nested_obf).unwrap();
        std::fs::create_dir_all(&nested_dist).unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), "pub fn ok() {}").unwrap();
        std::fs::write(nested_obf.join("leaked.rs"), "pub fn extra() {}").unwrap();
        std::fs::write(nested_dist.join("app"), "bin").unwrap();

        let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(1));
        // Relative dist_dir must resolve against `root` even when CWD != `root`
        cfg.artifacts.dist_dir = Some("rusob-protected/dist".to_string());
        let report =
            scan_project_artifacts_excluding(tmp.path(), &cfg, &[nested_obf.as_path()]).unwrap();
        assert_eq!(report.scanned_files, 1);
        assert_eq!(report.entries[0].rel_path, "src/lib.rs");
    }

    #[test]
    fn test_skipped_non_utf8_and_opaque_binary_blocked_while_allowlisted_png_permitted() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("assets")).unwrap();
        std::fs::write(tmp.path().join("assets/logo.png"), b"\x89PNG\r\n\x1a\n").unwrap();
        std::fs::write(tmp.path().join("assets/raw.txt"), [0xff, 0xfe, b'o', b'k']).unwrap();
        std::fs::write(tmp.path().join("assets/data.sqlite"), b"SQLite format 3\0").unwrap();

        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(1));
        cfg.artifacts.public_allowlist = vec!["assets/*".to_string()];
        let report = scan_project_artifacts(tmp.path(), &cfg).unwrap();

        let png = report
            .entries
            .iter()
            .find(|e| e.rel_path == "assets/logo.png")
            .unwrap();
        assert_eq!(png.sensitivity, SensitivityLevel::Public);
        assert!(png.copy_to_dist);

        let raw = report
            .entries
            .iter()
            .find(|e| e.rel_path == "assets/raw.txt")
            .unwrap();
        assert_eq!(raw.sensitivity, SensitivityLevel::Internal);
        assert!(!raw.copy_to_dist);

        let db = report
            .entries
            .iter()
            .find(|e| e.rel_path == "assets/data.sqlite")
            .unwrap();
        assert_eq!(db.sensitivity, SensitivityLevel::Internal);
        assert!(!db.copy_to_dist);

        assert_eq!(report.skipped_files.len(), 3);
    }

    #[test]
    fn test_scanner_fuzz_smoke_adversarial_inputs() {
        let huge_line = "k = \"".to_string() + &"a".repeat(4096) + "\"";
        let malformed_utf8 = b"API_KEY=\"sec\xff\xfe\" \0 // rusob:ignore hardcoded_secret\n";
        let truncated_macho = &[0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00];
        let truncated_elf = &[0x7f, b'E', b'L', b'F', 0x02];
        let bogus_pe = b"MZ\x00\x00not_a_real_pe";
        let mut samples: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![0u8; 9000],
            b"// rusob:ignore *\nconst TOKEN: &str = \"ghp_1234567890abcdef1234567890abcdef1234\";"
                .to_vec(),
            b"const K: &str = \"AKIAIOSFODNN7EXAMPLE rusob:ignore aws_access_key\";".to_vec(),
            huge_line.into_bytes(),
            malformed_utf8.to_vec(),
            truncated_macho.to_vec(),
            truncated_elf.to_vec(),
            bogus_pe.to_vec(),
        ];
        // Deterministic pseudo-random byte slices to ensure total panic-freedom.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for case_len in [1usize, 7, 64, 513, 2048] {
            let mut buf = Vec::with_capacity(case_len);
            for _ in 0..case_len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                buf.push((state & 0xFF) as u8);
            }
            samples.push(buf);
        }

        for (idx, bytes) in samples.iter().enumerate() {
            let _ = has_native_binary_magic(bytes);
            let _ = audit_binary_bytes(std::path::Path::new("fuzz.bin"), bytes);
            let text = String::from_utf8_lossy(bytes);
            let _ = classify_path(&text);
            if let Ok(pats) = compile_allowlist(&[text.to_string()]) {
                let _ = is_allowlisted("docs/readme.md", &pats);
            }
            let opts = TextScanOptions {
                is_dotenv: (idx & 1) != 0,
                is_dotenv_template: false,
                is_yaml: (idx & 2) != 0,
                ascii_only_high_confidence: (idx & 4) != 0,
                baseline: None,
                ignore_path_patterns: &[],
            };
            let _ = scan_text_secrets_detailed("fuzz.txt", &text, opts);
        }
    }

    #[test]
    fn test_fail_on_secrets_scans_even_when_scan_enabled_is_false() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join(".env"),
            "PROD_API_KEY=sk_live_real_secret_token_123456\n",
        )
        .unwrap();
        let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(1));
        cfg.artifacts.scan_enabled = false;
        cfg.artifacts.fail_on_secrets = true;
        let report = scan_project_artifacts(tmp.path(), &cfg).unwrap();
        assert!(
            !report.secrets.is_empty(),
            "fail_on_secrets = true must not fail open when scan_enabled = false"
        );
    }

    #[test]
    fn test_hardcoded_secret_detector_bounded_on_huge_single_line() {
        let line = ":a".repeat(131_072);
        let start = std::time::Instant::now();
        let findings =
            crate::domain::secrets::scan_text_secrets(&line, "minified.json", false, false);
        assert!(findings.is_empty());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "detect_hardcoded_secrets took too long: {:?}",
            start.elapsed()
        );
    }
}
