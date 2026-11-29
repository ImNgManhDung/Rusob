#![no_main]

use libfuzzer_sys::fuzz_target;
use std::path::Path;

const MAX_FUZZ_BYTES: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let bounded = &data[..data.len().min(MAX_FUZZ_BYTES)];
    let text = String::from_utf8_lossy(bounded);

    let _ = obf_artifact_scanner::has_native_binary_magic(bounded);
    let _ = obf_artifact_scanner::audit_binary_bytes(Path::new("fuzz.bin"), bounded);
    let _ = obf_artifact_scanner::classify_path(&text);

    if let Ok(pats) = obf_artifact_scanner::compile_allowlist(&[text.to_string()]) {
        let _ = obf_artifact_scanner::is_allowlisted("docs/readme.md", &pats);
    }

    let opts = obf_artifact_scanner::TextScanOptions {
        is_dotenv: data.first().is_some_and(|b| (b & 1) != 0),
        is_dotenv_template: false,
        is_yaml: data.first().is_some_and(|b| (b & 2) != 0),
        ascii_only_high_confidence: data.first().is_some_and(|b| (b & 4) != 0),
        baseline: None,
        ignore_path_patterns: &[],
    };
    let _ = obf_artifact_scanner::scan_text_secrets_detailed("fuzz_input.txt", &text, opts);
});

