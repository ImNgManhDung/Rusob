//! In-process fuzzing entrypoints shared between `cargo-fuzz` targets and offline tests.

use crate::{
    ControlFlowPass, DeadCodePass, NumericPass, PassPipeline, RenamePass, RuntimeShieldPass,
    ServerSplitPass, StringEncryptPass, VirtualizePass,
};
use obf_codegen::generate_rust_code;
use obf_config::{LevelPreset, ObfConfig, ServerSplitMode, StringAlgorithm};
use obf_mapping::MappingStore;
use obf_parser::{parse_rust_file, resolve_symbols, ObfPass, PassContext};

const MAX_FUZZ_BYTES: usize = 8192;

fn decode_fuzz_header(data: &[u8]) -> (ObfConfig, &str, bool, bool) {
    if data.len() < 4 {
        return (
            ObfConfig::from_preset(LevelPreset::Medium, Some(1)),
            "",
            false,
            false,
        );
    }
    let f0 = data[0];
    let f1 = data[1];
    let f2 = data[2];
    let preset = match f0 & 0b11 {
        0 => LevelPreset::Low,
        1 => LevelPreset::Medium,
        _ => LevelPreset::High,
    };
    let seed = u64::from_le_bytes([data[0], data[1], data[2], data[3], 0x5A, 0xA5, 0x13, 0x37]);
    let mut cfg = ObfConfig::from_preset(preset, Some(seed));
    cfg.virtualize.enabled = (f0 & 0b0000_0100) != 0;
    cfg.strings.cache_strings = (f0 & 0b0000_1000) != 0;
    cfg.strings.split_chunks = (f0 & 0b0001_0000) != 0;
    cfg.strings.algorithm = if (f0 & 0b0010_0000) != 0 {
        StringAlgorithm::Xor
    } else {
        StringAlgorithm::ChaCha20
    };
    cfg.control_flow.use_dispatch_table = (f0 & 0b0100_0000) != 0;
    cfg.dead_code.anti_llm_decoys = (f0 & 0b1000_0000) != 0;

    cfg.virtualize.obfuscate_interpreter = (f1 & 0b0000_0001) != 0;
    cfg.virtualize.anti_debug_hook = (f1 & 0b0000_0010) != 0;
    cfg.virtualize.strict = (f1 & 0b0000_0100) != 0;
    cfg.virtualize.encrypt_bytecode = (f1 & 0b0000_1000) != 0;
    cfg.virtualize.encrypt_immediates = (f1 & 0b0001_0000) != 0;
    cfg.virtualize.integrity_check = (f1 & 0b0010_0000) != 0;
    cfg.numeric.mba_depth = match (f1 >> 6) & 0b11 {
        0 => 1,
        1 => 2,
        _ => 3,
    };

    cfg.runtime_shield.key_coupling = (f2 & 0b0000_0001) != 0;
    cfg.rename.stealth_names = (f2 & 0b0000_0010) != 0;
    let is_no_std = (f2 & 0b0000_0100) != 0;
    let allow_unsafe_code = (f2 & 0b0000_1000) != 0;
    cfg.runtime_shield.timing_check = (f2 & 0b0001_0000) != 0;
    cfg.strings.vault_integrity_check = (f2 & 0b0010_0000) != 0;
    cfg.strings.vault_pool = (f2 & 0b0100_0000) != 0;
    cfg.runtime_shield.strip_telemetry_macros = (f2 & 0b1000_0000) != 0;
    let f3 = data[3];
    cfg.server_split.mode = if (f3 & 0b0000_0001) != 0 {
        ServerSplitMode::RemoteStub
    } else {
        ServerSplitMode::KeyGated
    };
    cfg.server_split.allow_dev_fallback = (f3 & 0b0000_0010) != 0;
    cfg.server_split.manifest_output.clear();

    let bounded = &data[4..data.len().min(MAX_FUZZ_BYTES)];
    let src = match std::str::from_utf8(bounded) {
        Ok(s) => s,
        Err(_) => return (cfg, "", is_no_std, allow_unsafe_code),
    };
    (cfg, src, is_no_std, allow_unsafe_code)
}

fn run_single_pass_fuzz(pass: &dyn ObfPass, data: &[u8], force_enable: bool) {
    // Also exercise lossy UTF-8 tolerance in `parse_rust_file` on short raw inputs.
    if !data.is_empty() && data.len() <= 256 {
        let lossy = String::from_utf8_lossy(data);
        let _ = parse_rust_file(&lossy);
    }

    let (mut cfg, src, is_no_std, allow_unsafe_code) = decode_fuzz_header(data);
    if src.is_empty() {
        return;
    }
    if force_enable {
        match pass.name() {
            "virtualize" => cfg.virtualize.enabled = true,
            "string-encrypt" => cfg.strings.enabled = true,
            "control-flow" => cfg.control_flow.enabled = true,
            "numeric" => cfg.numeric.enabled = true,
            "dead-code" => cfg.dead_code.enabled = true,
            "rename" => cfg.rename.enabled = true,
            "runtime-shield" => cfg.runtime_shield.enabled = true,
            "server-split" => cfg.server_split.enabled = true,
            _ => {}
        }
    }

    let Ok(mut ast) = parse_rust_file(src) else {
        return;
    };
    let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
    let mut mapping = MappingStore::new(cfg.general.seed);
    let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs")
        .with_no_std(is_no_std)
        .with_allow_unsafe_code(allow_unsafe_code);
    ctx.reseed_for_pass(pass.name());

    if pass.run(&mut ast, &mut ctx).is_ok() {
        let out = generate_rust_code(&ast);
        assert!(
            parse_rust_file(&out).is_ok(),
            "pass `{}` emitted unparseable Rust output:\n{out}",
            pass.name()
        );
    }
}

/// Fuzz the entire [`PassPipeline`] on arbitrary bytes.
///
/// Asserts that no pass panics on malformed or adversarial inputs and that any
/// successful transformation yields syntactically valid Rust.
pub fn fuzz_pipeline_arbitrary(data: &[u8]) {
    let (cfg, src, is_no_std, allow_unsafe_code) = decode_fuzz_header(data);
    if src.is_empty() {
        return;
    }
    let Ok(mut ast) = parse_rust_file(src) else {
        return;
    };
    let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
    let mut mapping = MappingStore::new(cfg.general.seed);
    let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs")
        .with_no_std(is_no_std)
        .with_allow_unsafe_code(allow_unsafe_code);
    let pipeline = PassPipeline::new();
    if pipeline.run_all(&mut ast, &mut ctx).is_ok() {
        let out = generate_rust_code(&ast);
        assert!(
            parse_rust_file(&out).is_ok(),
            "pipeline emitted unparseable Rust output:\n{out}"
        );
    }
}

/// Fuzz [`VirtualizePass`] compilation and fallback behavior.
pub fn fuzz_virtualize_pass(data: &[u8]) {
    run_single_pass_fuzz(&VirtualizePass, data, true);
}

/// Fuzz [`StringEncryptPass`] across cached/ephemeral/chunked string contexts.
pub fn fuzz_string_encrypt_pass(data: &[u8]) {
    run_single_pass_fuzz(&StringEncryptPass, data, true);
}

/// Fuzz [`NumericPass`] and [`ControlFlowPass`] expression/block lowering.
pub fn fuzz_control_flow_and_numeric(data: &[u8]) {
    run_single_pass_fuzz(&NumericPass, data, true);
    run_single_pass_fuzz(&ControlFlowPass, data, true);
}

/// Fuzz [`DeadCodePass`] opaque predicate injection and shadow decoys.
pub fn fuzz_dead_code_pass(data: &[u8]) {
    run_single_pass_fuzz(&DeadCodePass, data, true);
}

/// Fuzz [`RenamePass`] scoped renaming and token rewriting.
pub fn fuzz_rename_pass(data: &[u8]) {
    run_single_pass_fuzz(&RenamePass, data, true);
}

/// Fuzz [`RuntimeShieldPass`] anti-debug probes and telemetry/stdio stripping.
pub fn fuzz_runtime_shield_pass(data: &[u8]) {
    run_single_pass_fuzz(&RuntimeShieldPass, data, true);
}

/// Fuzz [`ServerSplitPass`] client stub emission under KeyGated and RemoteStub modes.
pub fn fuzz_server_split_pass(data: &[u8]) {
    run_single_pass_fuzz(&ServerSplitPass, data, true);
}
