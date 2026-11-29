#![no_main]

use libfuzzer_sys::fuzz_target;

const MAX_FUZZ_BYTES: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let bounded = &data[..data.len().min(MAX_FUZZ_BYTES)];
    let text = String::from_utf8_lossy(bounded);

    let _ = obf_evaluator::graphify_adapter::parse_graphify_json(&text);
    let _ = obf_evaluator::graphify_adapter::canonicalize_symbol_label(&text);
    let _ = obf_evaluator::decompiler_adapter::parse_rizin_aflj_count(&text);
    let _ = obf_evaluator::binary_audit::contains_project_src_rs_path(&text);

    let _ = obf_config::ObfConfig::resolve(Some(&text), &obf_config::CliOverrides::default());
    let _ = obf_mapping::MappingStore::from_json(&text);

    if let Ok(ast) = obf_parser::parse_rust_file(&text) {
        let _ = obf_parser::resolve_symbols(&ast, &[]);
        let _ = obf_codegen::generate_rust_code(&ast);
    }
});

