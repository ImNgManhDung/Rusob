#![allow(clippy::chunks_exact_to_as_chunks)]

pub mod detectors;
pub mod entropy;
pub mod fingerprint;
pub mod suppression;

use crate::domain::secrets::detectors::env::detect_env_credential;
use crate::domain::secrets::detectors::hardcoded::detect_hardcoded_secrets;
use crate::domain::secrets::detectors::patterns::{
    detect_aws_access_key, detect_bearer_or_api_token, detect_database_dsn, detect_pem_private_key,
};
use crate::domain::secrets::detectors::RawSecretMatch;
use crate::domain::secrets::suppression::{is_inline_ignored, matching_ignore_path_pattern};
use crate::model::secret::{
    FileSecretScanOutcome, SecretBaseline, SecretFinding, SuppressedSecretFinding,
    SuppressionReason,
};

/// Pure configuration passed to [`scan_text_secrets_detailed`].
#[derive(Debug, Clone, Copy, Default)]
pub struct TextScanOptions<'a> {
    pub is_dotenv: bool,
    pub is_dotenv_template: bool,
    pub is_yaml: bool,
    pub ascii_only_high_confidence: bool,
    pub baseline: Option<&'a SecretBaseline>,
    pub ignore_path_patterns: &'a [(String, glob::Pattern)],
}

/// Attempts to decode UTF-16 LE/BE bytes (detected via BOM or alternating NUL bytes) into UTF-8.
pub(crate) fn try_decode_utf16_lossy(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 4 {
        return None;
    }
    let (is_le, payload) = if bytes.starts_with(&[0xFF, 0xFE]) {
        (true, &bytes[2..])
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        (false, &bytes[2..])
    } else {
        // Heuristic: check first 256 bytes for ASCII-heavy UTF-16LE/BE without BOM
        let sample_len = bytes.len().min(256) & !1;
        if sample_len < 8 {
            return None;
        }
        let sample = &bytes[..sample_len];
        let pairs = sample_len / 2;
        let le_ascii = sample
            .chunks_exact(2)
            .filter(|c| c[1] == 0 && (c[0].is_ascii_graphic() || c[0].is_ascii_whitespace()))
            .count();
        let be_ascii = sample
            .chunks_exact(2)
            .filter(|c| c[0] == 0 && (c[1].is_ascii_graphic() || c[1].is_ascii_whitespace()))
            .count();
        if le_ascii * 4 >= pairs * 3 {
            (true, bytes)
        } else if be_ascii * 4 >= pairs * 3 {
            (false, bytes)
        } else {
            return None;
        }
    };

    let units: Vec<u16> = payload
        .chunks_exact(2)
        .map(|c| {
            if is_le {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// Scans UTF-8 text content line-by-line and emits redacted [`SecretFinding`] entries.
pub fn scan_text_secrets(
    text: &str,
    rel_path: &str,
    is_dotenv: bool,
    is_dotenv_template: bool,
) -> Vec<SecretFinding> {
    scan_text_secrets_detailed(
        text,
        rel_path,
        TextScanOptions {
            is_dotenv,
            is_dotenv_template,
            ..Default::default()
        },
    )
    .findings
}

/// Pure text secret scanner with inline-ignore, baseline, and path-rule suppression.
pub fn scan_text_secrets_detailed(
    text: &str,
    rel_path: &str,
    opts: TextScanOptions<'_>,
) -> FileSecretScanOutcome {
    let mut outcome = FileSecretScanOutcome::default();
    let path_ignore = matching_ignore_path_pattern(rel_path, opts.ignore_path_patterns);

    let lines: Vec<&str> = text.lines().collect();
    for (idx, &line) in lines.iter().enumerate() {
        let line_num = idx + 1;
        let mut raw_matches: Vec<RawSecretMatch> = Vec::new();

        for raw_pem in detect_pem_private_key(line) {
            raw_matches.push(RawSecretMatch {
                line: line_num,
                rule_id: "pem_private_key",
                summary: "Detected PEM private key header (redacted)".to_string(),
                raw_value: raw_pem,
            });
        }

        for raw_akia in detect_aws_access_key(line) {
            raw_matches.push(RawSecretMatch {
                line: line_num,
                rule_id: "aws_access_key",
                summary: "Detected AWS access key ID (redacted)".to_string(),
                raw_value: raw_akia,
            });
        }

        for (scheme, raw_dsn) in detect_database_dsn(line) {
            raw_matches.push(RawSecretMatch {
                line: line_num,
                rule_id: "database_dsn",
                summary: format!(
                    "Detected {scheme} database DSN with embedded credentials (redacted)"
                ),
                raw_value: raw_dsn,
            });
        }

        for (rule_id, summary, raw_tok) in detect_bearer_or_api_token(line) {
            raw_matches.push(RawSecretMatch {
                line: line_num,
                rule_id,
                summary,
                raw_value: raw_tok,
            });
        }

        // Always run env/hardcoded detectors on the same line (handles minified / multi-secret lines)
        // while deduplicating values already caught by higher-confidence detectors.
        if opts.is_dotenv {
            if let Some((key, raw_val)) = detect_env_credential(line, opts.is_dotenv_template) {
                if !raw_matches.iter().any(|m| m.raw_value == raw_val) {
                    raw_matches.push(RawSecretMatch {
                        line: line_num,
                        rule_id: "env_credential",
                        summary: format!(
                            "Detected .env credential assignment for `{key}` (redacted)"
                        ),
                        raw_value: raw_val,
                    });
                }
            }
        } else if !opts.ascii_only_high_confidence {
            for (key, raw_val) in detect_hardcoded_secrets(line, opts.is_yaml) {
                if !raw_matches.iter().any(|m| m.raw_value == raw_val) {
                    raw_matches.push(RawSecretMatch {
                        line: line_num,
                        rule_id: "hardcoded_secret",
                        summary: format!(
                            "Detected hardcoded credential assignment for `{key}` (redacted)"
                        ),
                        raw_value: raw_val,
                    });
                }
            }
            let mut joined_ignore_line: Option<&str> = None;
            let trimmed_line = line.trim_end();
            let ends_assign_or_colon = (trimmed_line.ends_with('=')
                && !trimmed_line.ends_with("==")
                && !trimmed_line.ends_with("!=")
                && !trimmed_line.ends_with("<=")
                && !trimmed_line.ends_with(">=")
                && !trimmed_line.ends_with("=>"))
                || (trimmed_line.ends_with(':') && !trimmed_line.ends_with("::"));
            if ends_assign_or_colon {
                if let Some(&next_line) = lines
                    .iter()
                    .skip(idx + 1)
                    .take(2)
                    .find(|l| !l.trim().is_empty())
                {
                    let joined = format!("{trimmed_line} {}", next_line.trim_start());
                    for (key, raw_val) in detect_hardcoded_secrets(&joined, opts.is_yaml) {
                        if !raw_matches.iter().any(|m| m.raw_value == raw_val) {
                            joined_ignore_line = Some(next_line);
                            raw_matches.push(RawSecretMatch {
                                line: line_num,
                                rule_id: "hardcoded_secret",
                                summary: format!(
                                    "Detected hardcoded credential assignment for `{key}` (redacted)"
                                ),
                                raw_value: raw_val,
                            });
                        }
                    }
                }
            }
            for m in raw_matches {
                if m.rule_id != "pem_private_key" {
                    if let Some(ref pattern) = path_ignore {
                        outcome.suppressed.push(SuppressedSecretFinding {
                            rel_path: rel_path.to_string(),
                            line: m.line,
                            rule_id: m.rule_id.to_string(),
                            summary: m.summary,
                            reason: SuppressionReason::PathRule {
                                pattern: pattern.clone(),
                            },
                        });
                        continue;
                    }
                }
                if is_inline_ignored(line, m.rule_id)
                    || joined_ignore_line.is_some_and(|nl| is_inline_ignored(nl, m.rule_id))
                {
                    outcome.suppressed.push(SuppressedSecretFinding {
                        rel_path: rel_path.to_string(),
                        line: m.line,
                        rule_id: m.rule_id.to_string(),
                        summary: m.summary,
                        reason: SuppressionReason::InlineIgnore {
                            rule_id: m.rule_id.to_string(),
                        },
                    });
                    continue;
                }
                if let Some(bl) = opts.baseline {
                    if bl.matches(m.rule_id, rel_path, &m.raw_value) {
                        outcome.suppressed.push(SuppressedSecretFinding {
                            rel_path: rel_path.to_string(),
                            line: m.line,
                            rule_id: m.rule_id.to_string(),
                            summary: m.summary,
                            reason: SuppressionReason::Baseline,
                        });
                        continue;
                    }
                }
                outcome.findings.push(SecretFinding {
                    rel_path: rel_path.to_string(),
                    line: m.line,
                    rule_id: m.rule_id.to_string(),
                    summary: m.summary,
                });
            }
            continue;
        }

        for m in raw_matches {
            if m.rule_id != "pem_private_key" {
                if let Some(ref pattern) = path_ignore {
                    outcome.suppressed.push(SuppressedSecretFinding {
                        rel_path: rel_path.to_string(),
                        line: m.line,
                        rule_id: m.rule_id.to_string(),
                        summary: m.summary,
                        reason: SuppressionReason::PathRule {
                            pattern: pattern.clone(),
                        },
                    });
                    continue;
                }
            }
            if is_inline_ignored(line, m.rule_id) {
                outcome.suppressed.push(SuppressedSecretFinding {
                    rel_path: rel_path.to_string(),
                    line: m.line,
                    rule_id: m.rule_id.to_string(),
                    summary: m.summary,
                    reason: SuppressionReason::InlineIgnore {
                        rule_id: m.rule_id.to_string(),
                    },
                });
                continue;
            }
            if let Some(bl) = opts.baseline {
                if bl.matches(m.rule_id, rel_path, &m.raw_value) {
                    outcome.suppressed.push(SuppressedSecretFinding {
                        rel_path: rel_path.to_string(),
                        line: m.line,
                        rule_id: m.rule_id.to_string(),
                        summary: m.summary,
                        reason: SuppressionReason::Baseline,
                    });
                    continue;
                }
            }
            outcome.findings.push(SecretFinding {
                rel_path: rel_path.to_string(),
                line: m.line,
                rule_id: m.rule_id.to_string(),
                summary: m.summary,
            });
        }
    }

    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::glob_rules::compile_allowlist;

    #[test]
    fn test_minified_single_line_json_secret_detected() {
        let json = r#"{"host":"localhost","port":5432,"api_key":"prod_minified_secret_9988"}"#;
        let findings = scan_text_secrets(json, "config.json", false, false);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "hardcoded_secret");
        assert!(!findings[0].summary.contains("prod_minified_secret_9988"));
    }

    #[test]
    fn test_utf8_multibyte_comment_and_yaml_unquoted_secrets() {
        let secret_val = "yaml_unquoted_signing_key_9988";
        let utf8_secret = "utf8_boundary_secret_1234";
        let yaml = format!("# khóa bí mật\nsigning_key: {secret_val}\npublic_name: my_service\n");
        let out = scan_text_secrets_detailed(
            &yaml,
            "prod.yaml",
            TextScanOptions {
                is_yaml: true,
                ..Default::default()
            },
        );
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].line, 2);
        assert_eq!(out.findings[0].rule_id, "hardcoded_secret");
        assert!(!out.findings[0].summary.contains(secret_val));

        let utf8_src = format!("// 🔑khóa: api_key = \"{utf8_secret}\"\n");
        let utf8_findings = scan_text_secrets(&utf8_src, "note.txt", false, false);
        assert_eq!(utf8_findings.len(), 1);
        assert!(!utf8_findings[0].summary.contains(utf8_secret));
    }

    #[test]
    fn test_dotenv_export_and_quoted_hash_values() {
        let env_txt = "export DB_PASSWORD=\"my#complex#pw99\" # trailing\nAPP_ENV=prod\n";
        let findings = scan_text_secrets(env_txt, ".env.prod", true, false);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 1);
        assert_eq!(findings[0].rule_id, "env_credential");
        assert!(!findings[0].summary.contains("my#complex#pw99"));
    }

    #[test]
    fn test_inline_ignore_requires_rule_id_and_forbids_pem() {
        let src = "\
const API_KEY: &str = \"super_secret_token_9988\"; // rusob:ignore hardcoded_secret
const OTHER_API_KEY: &str = \"another_secret_token_7766\"; // rusob:ignore
// -----BEGIN PRIVATE KEY----- rusob:ignore pem_private_key
";
        let outcome = scan_text_secrets_detailed(src, "src/lib.rs", TextScanOptions::default());
        assert_eq!(outcome.suppressed.len(), 1);
        assert_eq!(outcome.suppressed[0].line, 1);
        assert_eq!(
            outcome.suppressed[0].reason,
            SuppressionReason::InlineIgnore {
                rule_id: "hardcoded_secret".to_string()
            }
        );
        assert_eq!(outcome.findings.len(), 2);
        assert_eq!(outcome.findings[0].line, 2);
        assert_eq!(outcome.findings[1].line, 3);
        assert_eq!(outcome.findings[1].rule_id, "pem_private_key");
    }

    #[test]
    fn test_entropy_filters_repetitive_generic_but_keeps_fixed_prefix() {
        let src = "\
const API_KEY: &str = \"aaaaaaaaaaaaaaaa\";
const REAL_API_KEY: &str = \"s3cr3t_Pr0d_K3y_99\";
const AWS: &str = \"AKIA0000000000000000\";
";
        let findings = scan_text_secrets(src, "src/lib.rs", false, false);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].line, 2);
        assert_eq!(findings[0].rule_id, "hardcoded_secret");
        assert_eq!(findings[1].line, 3);
        assert_eq!(findings[1].rule_id, "aws_access_key");
    }

    #[test]
    fn test_salted_baseline_suppresses_matching_normalizes_path_and_forbids_pem() {
        let mut baseline = SecretBaseline::new("repo-fixed-salt-v1");
        baseline.add_entry("hardcoded_secret", "./src\\cfg.rs", "legacy_key_998877");
        baseline.add_entry(
            "pem_private_key",
            "src/key.pem",
            "-----BEGIN PRIVATE KEY-----",
        );

        let json = serde_json::to_string(&baseline).unwrap();
        assert!(!json.contains("legacy_key_998877"));

        let same = "const API_KEY: &str = \"legacy_key_998877\";\n";
        let out_same = scan_text_secrets_detailed(
            same,
            "src/cfg.rs",
            TextScanOptions {
                baseline: Some(&baseline),
                ..Default::default()
            },
        );
        assert!(out_same.findings.is_empty());
        assert_eq!(out_same.suppressed.len(), 1);
        assert_eq!(out_same.suppressed[0].reason, SuppressionReason::Baseline);

        // PEM must NEVER be suppressed by baseline
        let pem = "-----BEGIN PRIVATE KEY-----\n";
        let out_pem = scan_text_secrets_detailed(
            pem,
            "src/key.pem",
            TextScanOptions {
                baseline: Some(&baseline),
                ..Default::default()
            },
        );
        assert_eq!(out_pem.findings.len(), 1);
        assert!(out_pem.suppressed.is_empty());
    }

    #[test]
    fn test_path_ignore_rule_logs_suppressed_finding_and_respects_literal_slash() {
        let patterns = compile_allowlist(&["tests/fixtures/*.rs".to_string()]).unwrap();
        let src = "const AWS: &str = \"AKIAIOSFODNN7EXAMPLE\";\n";

        let direct = scan_text_secrets_detailed(
            src,
            "tests/fixtures/fake.rs",
            TextScanOptions {
                ignore_path_patterns: &patterns,
                ..Default::default()
            },
        );
        assert!(direct.findings.is_empty());
        assert_eq!(direct.suppressed.len(), 1);

        // Nested file must NOT be matched by single `*`
        let nested = scan_text_secrets_detailed(
            src,
            "tests/fixtures/deep/real.rs",
            TextScanOptions {
                ignore_path_patterns: &patterns,
                ..Default::default()
            },
        );
        assert_eq!(nested.findings.len(), 1);
        assert!(nested.suppressed.is_empty());
    }

    #[test]
    fn test_inline_ignore_inside_string_literals_never_suppresses_secrets() {
        let rust_src = "\
const API_KEY: &str = \"prod_key_rusob:ignore:hardcoded_secret\";
const DSN: &str = \"postgres://admin:LivePw99@db.internal/app // rusob:ignore database_dsn\";
const AWS: &str = \"AKIAIOSFODNN7EXAMPLE rusob:ignore aws_access_key\";
const OK_API_KEY: &'static str = \"suppressed_prod_token_99\"; // rusob:ignore hardcoded_secret
";
        let rust_out =
            scan_text_secrets_detailed(rust_src, "src/lib.rs", TextScanOptions::default());
        assert_eq!(rust_out.findings.len(), 3, "got {:?}", rust_out.findings);
        assert_eq!(rust_out.findings[0].line, 1);
        assert_eq!(rust_out.findings[1].line, 2);
        assert_eq!(rust_out.findings[2].line, 3);
        assert_eq!(rust_out.suppressed.len(), 1);
        assert_eq!(rust_out.suppressed[0].line, 4);

        let env_src = "\
DB_PASSWORD=\"live_pw rusob:ignore env_credential\"
API_TOKEN=\"allowed_dev_tok\" # rusob:ignore env_credential
";
        let env_out = scan_text_secrets_detailed(
            env_src,
            ".env",
            TextScanOptions {
                is_dotenv: true,
                ..Default::default()
            },
        );
        assert_eq!(env_out.findings.len(), 1, "got {:?}", env_out.findings);
        assert_eq!(env_out.findings[0].line, 1);
        assert_eq!(env_out.suppressed.len(), 1);
        assert_eq!(env_out.suppressed[0].line, 2);
    }

    #[test]
    fn test_expanded_secret_detectors_cover_camelcase_long_lit_wrappers_dsn_aws_auth_jwt_env() {
        let long_secret = format!("ProdLong_{}", "A1b2C3d4E5f6G7h8".repeat(40));
        assert!(long_secret.len() > 600);
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzk5In0.s3cr3tS1gn4tur3_9876543210";
        let code = format!(
            r#"
const dbPassword: &str = "camel_db_pass_9988";
let clientSecret = String::from("wrapped_client_sec_77");
let long_api_key = "{long_secret}";
let cache_dsn = "redis://:LiveRedisPw99@redis.internal:6379/0";
let aws_id = "ABIA1234567890ABCDEF";
let auth_basic = "Authorization: Basic YWRtaW46c3VwZXJfc2VjcmV0Xzk5";
let auth_tok = "Authorization: Token abc123def456ghi789";
let bare_jwt = "{jwt}";
"#
        );
        let findings = scan_text_secrets(&code, "src/auth.rs", false, false);
        assert_eq!(findings.len(), 8, "expected 8 findings, got: {findings:?}");

        let env_txt =
            "DB_PASS=live_db_pw_99\nSSH_PASSPHRASE=ssh_unlock_secret\nBYPASS_CACHE=true\n";
        let env_findings = scan_text_secrets(env_txt, ".env.prod", true, false);
        assert_eq!(
            env_findings.len(),
            2,
            "expected DB_PASS and SSH_PASSPHRASE, got: {env_findings:?}"
        );
    }

    #[test]
    fn test_multiline_rustfmt_secret_assignment_detected_and_inline_ignored() {
        let wrapped = r#"
const API_SECRET: &str =
    "live_secret_value_12345";
const IGNORED_SECRET: &str =
    "allowed_secret_val_999"; // rusob:ignore hardcoded_secret
"#;
        let out = scan_text_secrets_detailed(wrapped, "src/cfg.rs", TextScanOptions::default());
        assert_eq!(
            out.findings.len(),
            1,
            "expected 1 finding, got: {:?}",
            out.findings
        );
        assert_eq!(out.findings[0].line, 2);
        assert_eq!(out.suppressed.len(), 1);
        assert_eq!(out.suppressed[0].line, 4);
    }
}
