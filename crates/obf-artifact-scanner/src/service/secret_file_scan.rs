use crate::domain::classifier::{is_dotenv_file, is_dotenv_template};
use crate::domain::secrets::{scan_text_secrets_detailed, try_decode_utf16_lossy, TextScanOptions};
use crate::model::artifact::ArtifactCategory;
use crate::model::secret::{
    FileSecretScanOutcome, SecretBaseline, SecretFinding, SkipReason, SkippedFile,
    MAX_SCAN_FILE_BYTES,
};
use std::io::Read;
use std::path::Path;

/// Known non-sensitive static binary assets (images/fonts) eligible for `public_allowlist`.
const SAFE_BINARY_ASSET_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "ico", "webp", "bmp", "tiff", "woff", "woff2", "ttf", "otf",
];

/// Opaque binary extensions (databases, archives, compiled objects, office docs) that cannot
/// be secret-scanned as UTF-8 and are blocked from `dist`.
const OPAQUE_BINARY_EXTENSIONS: &[&str] = &[
    "pdf", "docx", "xlsx", "pptx", "zip", "tar", "gz", "bz2", "xz", "7z", "wasm", "exe", "dll",
    "so", "dylib", "rlib", "rmeta", "o", "a", "lib", "pdb", "dwp", "sqlite", "sqlite3", "db",
];

/// Scans a file on disk for secrets, recording skip reasons and applying baseline/ignore rules.
pub fn scan_file_secrets_with_options(
    path: &Path,
    rel_path: &str,
    category: ArtifactCategory,
    baseline: Option<&SecretBaseline>,
    ignore_path_patterns: &[(String, glob::Pattern)],
) -> FileSecretScanOutcome {
    if category == ArtifactCategory::DebugSymbol {
        return FileSecretScanOutcome {
            skipped: Some(SkippedFile {
                rel_path: rel_path.to_string(),
                reason: SkipReason::DebugSymbol,
            }),
            ..Default::default()
        };
    }

    let mut is_safe_binary_asset = false;
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        let lower_ext = ext.to_ascii_lowercase();
        if SAFE_BINARY_ASSET_EXTENSIONS.contains(&lower_ext.as_str())
            && verify_safe_asset_magic(path, &lower_ext)
        {
            is_safe_binary_asset = true;
        } else if OPAQUE_BINARY_EXTENSIONS.contains(&lower_ext.as_str()) {
            return FileSecretScanOutcome {
                skipped: Some(SkippedFile {
                    rel_path: rel_path.to_string(),
                    reason: SkipReason::BinaryContent,
                }),
                ..Default::default()
            };
        }
    }

    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            return FileSecretScanOutcome {
                skipped: Some(SkippedFile {
                    rel_path: rel_path.to_string(),
                    reason: SkipReason::ReadError {
                        message: e.to_string(),
                    },
                }),
                ..Default::default()
            };
        }
    };
    if meta.len() == 0 {
        return FileSecretScanOutcome::default();
    }
    if meta.len() > MAX_SCAN_FILE_BYTES {
        return FileSecretScanOutcome {
            skipped: Some(SkippedFile {
                rel_path: rel_path.to_string(),
                reason: SkipReason::TooLarge {
                    bytes: meta.len(),
                    limit: MAX_SCAN_FILE_BYTES,
                },
            }),
            ..Default::default()
        };
    }

    // Bounded read (MAX_SCAN_FILE_BYTES + 1) to prevent TOCTOU memory exhaustion if file grows.
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return FileSecretScanOutcome {
                skipped: Some(SkippedFile {
                    rel_path: rel_path.to_string(),
                    reason: SkipReason::ReadError {
                        message: e.to_string(),
                    },
                }),
                ..Default::default()
            };
        }
    };
    let mut bytes = Vec::with_capacity(meta.len().min(MAX_SCAN_FILE_BYTES) as usize);
    if let Err(e) = file.take(MAX_SCAN_FILE_BYTES + 1).read_to_end(&mut bytes) {
        return FileSecretScanOutcome {
            skipped: Some(SkippedFile {
                rel_path: rel_path.to_string(),
                reason: SkipReason::ReadError {
                    message: e.to_string(),
                },
            }),
            ..Default::default()
        };
    }
    if bytes.len() as u64 > MAX_SCAN_FILE_BYTES {
        return FileSecretScanOutcome {
            skipped: Some(SkippedFile {
                rel_path: rel_path.to_string(),
                reason: SkipReason::TooLarge {
                    bytes: bytes.len() as u64,
                    limit: MAX_SCAN_FILE_BYTES,
                },
            }),
            ..Default::default()
        };
    }

    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let is_dotenv = is_dotenv_file(file_name);
    let is_template = is_dotenv_template(file_name);
    let is_yaml = path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"));

    // For magic-verified images/fonts, still scan printable ASCII runs for high-confidence
    // secret payloads (e.g. polyglot BMP/PNG/JPEG metadata) before marking SafeBinaryAsset.
    if is_safe_binary_asset {
        let ascii_runs = extract_printable_ascii_runs(&bytes, 8);
        let mut outcome = if ascii_runs.is_empty() {
            FileSecretScanOutcome::default()
        } else {
            scan_text_secrets_detailed(
                &ascii_runs,
                rel_path,
                TextScanOptions {
                    is_dotenv: false,
                    is_dotenv_template: false,
                    is_yaml: false,
                    ascii_only_high_confidence: true,
                    baseline,
                    ignore_path_patterns,
                },
            )
        };
        outcome.skipped = Some(SkippedFile {
            rel_path: rel_path.to_string(),
            reason: SkipReason::SafeBinaryAsset,
        });
        return outcome;
    }

    // NUL byte check: could be UTF-16 text OR opaque binary. Always blocks `dist`, and we still
    // run secret detection on UTF-16 or extracted ASCII runs so a NUL byte anywhere in the
    // bounded buffer cannot bypass binary classification or hardcoded-secret detection on text-like files.
    if bytes.contains(&0) {
        let is_text_like = matches!(
            category,
            ArtifactCategory::RustSource
                | ArtifactCategory::NonRustSource
                | ArtifactCategory::Config
                | ArtifactCategory::Documentation
                | ArtifactCategory::ApiSchema
                | ArtifactCategory::TestAsset
                | ArtifactCategory::BuildMetadata
        );
        let mut outcome = if let Some(decoded) = try_decode_utf16_lossy(&bytes) {
            scan_text_secrets_detailed(
                &decoded,
                rel_path,
                TextScanOptions {
                    is_dotenv,
                    is_dotenv_template: is_template,
                    is_yaml,
                    ascii_only_high_confidence: false,
                    baseline,
                    ignore_path_patterns,
                },
            )
        } else {
            let ascii_runs = extract_printable_ascii_runs(&bytes, 8);
            if ascii_runs.is_empty() {
                FileSecretScanOutcome::default()
            } else {
                scan_text_secrets_detailed(
                    &ascii_runs,
                    rel_path,
                    TextScanOptions {
                        is_dotenv,
                        is_dotenv_template: is_template,
                        is_yaml,
                        ascii_only_high_confidence: !is_text_like,
                        baseline,
                        ignore_path_patterns,
                    },
                )
            }
        };
        outcome.skipped = Some(SkippedFile {
            rel_path: rel_path.to_string(),
            reason: SkipReason::BinaryContent,
        });
        return outcome;
    }

    match std::str::from_utf8(&bytes) {
        Ok(text) => scan_text_secrets_detailed(
            text,
            rel_path,
            TextScanOptions {
                is_dotenv,
                is_dotenv_template: is_template,
                is_yaml,
                ascii_only_high_confidence: false,
                baseline,
                ignore_path_patterns,
            },
        ),
        Err(_) => {
            let lossy = String::from_utf8_lossy(&bytes);
            let mut outcome = scan_text_secrets_detailed(
                &lossy,
                rel_path,
                TextScanOptions {
                    is_dotenv,
                    is_dotenv_template: is_template,
                    is_yaml,
                    ascii_only_high_confidence: false,
                    baseline,
                    ignore_path_patterns,
                },
            );
            outcome.skipped = Some(SkippedFile {
                rel_path: rel_path.to_string(),
                reason: SkipReason::NotUtf8,
            });
            outcome
        }
    }
}

/// Scans a file on disk for secrets, skipping verified binary assets and falling back to UTF-16, printable ASCII runs, or lossy UTF-8 for non-UTF-8 files.
pub fn scan_file_secrets(
    path: &Path,
    rel_path: &str,
    category: ArtifactCategory,
) -> Vec<SecretFinding> {
    scan_file_secrets_with_options(path, rel_path, category, None, &[]).findings
}

/// Verify real file magic bytes for `SAFE_BINARY_ASSET_EXTENSIONS` so a renamed PEM/key file
/// (e.g. `assets/key.png`) cannot bypass secret scanning.
fn verify_safe_asset_magic(path: &Path, lower_ext: &str) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 16];
    let n = match f.read(&mut hdr) {
        Ok(n) => n,
        Err(_) => return false,
    };
    let h = &hdr[..n];
    match lower_ext {
        "png" => h.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]),
        "jpg" | "jpeg" => h.starts_with(&[0xff, 0xd8, 0xff]),
        "gif" => h.starts_with(b"GIF87a") || h.starts_with(b"GIF89a"),
        "webp" => h.len() >= 12 && &h[0..4] == b"RIFF" && &h[8..12] == b"WEBP",
        "bmp" => h.starts_with(b"BM"),
        "ico" => h.starts_with(&[0x00, 0x00, 0x01, 0x00]),
        "woff" => h.starts_with(b"wOFF"),
        "woff2" => h.starts_with(b"wOF2"),
        "ttf" => h.starts_with(&[0x00, 0x01, 0x00, 0x00]) || h.starts_with(b"true"),
        "otf" => h.starts_with(b"OTTO"),
        "tiff" | "tif" => {
            h.starts_with(&[0x49, 0x49, 0x2a, 0x00]) || h.starts_with(&[0x4d, 0x4d, 0x00, 0x2a])
        }
        _ => false,
    }
}

/// Extract printable ASCII runs of length >= `min_len` separated by newlines so NUL-byte injection
/// cannot hide high-confidence secrets (AWS keys, PEM headers, GitHub/Stripe tokens, DSNs).
fn extract_printable_ascii_runs(bytes: &[u8], min_len: usize) -> String {
    let mut out = String::new();
    let mut run_start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        let is_printable = (0x20..=0x7e).contains(&b) || b == b'\t';
        if is_printable {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(s) = run_start.take() {
            if i - s >= min_len {
                if let Ok(seg) = std::str::from_utf8(&bytes[s..i]) {
                    out.push_str(seg);
                    out.push('\n');
                }
            }
        }
    }
    if let Some(s) = run_start {
        if bytes.len() - s >= min_len {
            if let Ok(seg) = std::str::from_utf8(&bytes[s..]) {
                out.push_str(seg);
                out.push('\n');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_non_utf8_file_records_skip_and_still_catches_ascii_secret() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("legacy.txt");
        let mut bytes = vec![0xff, 0xfe, b' '];
        bytes.extend_from_slice(b"AKIAIOSFODNN7EXAMPLE\n");
        std::fs::write(&file, &bytes).unwrap();

        let outcome =
            scan_file_secrets_with_options(&file, "legacy.txt", ArtifactCategory::Other, None, &[]);
        assert_eq!(
            outcome.skipped,
            Some(SkippedFile {
                rel_path: "legacy.txt".to_string(),
                reason: SkipReason::NotUtf8,
            })
        );
        assert!(outcome.skipped.as_ref().unwrap().reason.blocks_dist());
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].rule_id, "aws_access_key");
    }

    #[test]
    fn test_utf16_config_blocks_dist_and_detects_secret() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("settings.txt");
        let text = "aws_id = AKIAIOSFODNN7EXAMPLE\n";
        let mut utf16_le = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            utf16_le.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&file, &utf16_le).unwrap();

        let outcome = scan_file_secrets_with_options(
            &file,
            "settings.txt",
            ArtifactCategory::Other,
            None,
            &[],
        );
        assert_eq!(
            outcome.skipped,
            Some(SkippedFile {
                rel_path: "settings.txt".to_string(),
                reason: SkipReason::BinaryContent,
            })
        );
        assert!(outcome.skipped.as_ref().unwrap().reason.blocks_dist());
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].rule_id, "aws_access_key");
    }

    #[test]
    fn test_non_utf8_dotenv_still_catches_env_credential() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join(".env");
        let mut bytes = b"# latin1 comment: \xe9\nJWT_SECRET=super_live_secret_9988\n".to_vec();
        bytes.push(b'\n');
        std::fs::write(&file, &bytes).unwrap();

        let outcome =
            scan_file_secrets_with_options(&file, ".env", ArtifactCategory::Config, None, &[]);
        assert_eq!(
            outcome.skipped.as_ref().map(|s| &s.reason),
            Some(&SkipReason::NotUtf8)
        );
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].rule_id, "env_credential");
    }

    #[test]
    fn test_nul_past_8192_and_non_utf8_hardcoded_secret_detected() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. NUL byte past 8192-byte prefix must still trigger BinaryContent + secret detection
        let nul_tail = tmp.path().join("polyglot.txt");
        let mut poly = vec![b'A'; 9000];
        poly.push(0);
        poly.extend_from_slice(b"\nAKIAIOSFODNN7EXAMPLE\n");
        std::fs::write(&nul_tail, &poly).unwrap();
        let out_poly = scan_file_secrets_with_options(
            &nul_tail,
            "polyglot.txt",
            ArtifactCategory::Other,
            None,
            &[],
        );
        assert_eq!(
            out_poly.skipped.as_ref().map(|s| &s.reason),
            Some(&SkipReason::BinaryContent)
        );
        assert_eq!(out_poly.findings.len(), 1);
        assert_eq!(out_poly.findings[0].rule_id, "aws_access_key");

        // 2. Non-UTF-8 file with Latin-1 byte still runs detect_hardcoded_secrets
        let latin1 = tmp.path().join("legacy_cfg.rs");
        let mut lbytes =
            b"// \xa9 copyright\nconst API_KEY: &str = \"NonUtf8ProdSecretKey_99\";\n".to_vec();
        lbytes.push(b'\n');
        std::fs::write(&latin1, &lbytes).unwrap();
        let out_latin1 = scan_file_secrets_with_options(
            &latin1,
            "legacy_cfg.rs",
            ArtifactCategory::RustSource,
            None,
            &[],
        );
        assert_eq!(
            out_latin1.skipped.as_ref().map(|s| &s.reason),
            Some(&SkipReason::NotUtf8)
        );
        assert!(
            out_latin1
                .findings
                .iter()
                .any(|f| f.rule_id == "hardcoded_secret"),
            "expected hardcoded_secret in non-UTF-8 file, got {:?}",
            out_latin1.findings
        );
    }

    #[test]
    fn test_polyglot_bmp_and_nul_injected_config_detect_secrets() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Polyglot BMP (2-byte BM header + PEM private key) must still trigger pem_private_key
        let poly_bmp = tmp.path().join("logo.bmp");
        std::fs::write(
            &poly_bmp,
            b"BM\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let out_bmp = scan_file_secrets_with_options(
            &poly_bmp,
            "assets/logo.bmp",
            ArtifactCategory::Other,
            None,
            &[],
        );
        assert_eq!(
            out_bmp.skipped.as_ref().map(|s| &s.reason),
            Some(&SkipReason::SafeBinaryAsset)
        );
        assert!(
            out_bmp
                .findings
                .iter()
                .any(|f| f.rule_id == "pem_private_key"),
            "polyglot BMP must detect embedded PEM key, got {:?}",
            out_bmp.findings
        );

        // 2. NUL byte injected into Config file must still run detect_hardcoded_secrets
        let nul_cfg = tmp.path().join("prod.toml");
        std::fs::write(
            &nul_cfg,
            b"name = \"app\"\0\napi_key = \"prod_live_secret_9988\"\n",
        )
        .unwrap();
        let out_cfg = scan_file_secrets_with_options(
            &nul_cfg,
            "config/prod.toml",
            ArtifactCategory::Config,
            None,
            &[],
        );
        assert!(
            out_cfg
                .findings
                .iter()
                .any(|f| f.rule_id == "hardcoded_secret"),
            "NUL-injected config must still detect hardcoded_secret, got {:?}",
            out_cfg.findings
        );
    }
}
