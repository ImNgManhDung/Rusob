mod const_lift;
mod crypto;
mod model;
mod vault;
mod visitor;

use const_lift::lift_eligible_consts_and_statics;
use model::{VaultCipherProfile, VaultNames};

use obf_config::ObfConfig;
use obf_parser::{
    file_forbids_unsafe, file_has_no_std, is_valid_guard_ident_in_file, runtime_guard_ident_for,
    ObfError, ObfPass, PassContext,
};
use rand::Rng;
use syn::visit_mut::VisitMut;
use vault::{emit_vault_and_helper, EmitVaultOptions};
use visitor::{ScopePolicy, StringVisitor};

/// Encrypts string and byte-string literals using a configurable stream cipher (4-round ARX or RFC 8439 ChaCha20) and masked 256-bit keys.
///
/// Supports cached (`OnceLock`) decryption and statement-scoped ephemeral decryption
/// via `__ObfTempStr`. When `unsafe_code` is disallowed, safe `Drop` byte-clearing
/// (`0u8` + `core::hint::black_box`) is a best-effort anti-casual-dump mitigation,
/// not cryptographic-grade hardware/volatile zeroization.
#[derive(Debug, Default)]
pub struct StringEncryptPass;

impl ObfPass for StringEncryptPass {
    fn name(&self) -> &'static str {
        "string-encrypt"
    }

    fn enabled(&self, cfg: &ObfConfig) -> bool {
        cfg.strings.enabled
    }

    fn obf_attr_flag(&self) -> Option<&'static str> {
        Some("encrypt_strings")
    }

    fn run(&self, file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError> {
        // String encryption helper emits `::std::sync::OnceLock` / `::std::vec::Vec`,
        // which cannot compile in `#![no_std]` crates without alloc.
        if ctx.is_no_std || file_has_no_std(file) {
            return Ok(());
        }
        lift_eligible_consts_and_statics(file, ctx.config, ctx.symbols, &mut ctx.rng);
        let globally_enabled = ctx.config.strings.enabled;
        let allow_unsafe = ctx.allow_unsafe_code && !file_forbids_unsafe(&file.attrs);
        let arena_tag: u8 = if ctx.config.strings.vault_integrity_check {
            ((ctx.config.general.seed ^ 0x5A) as u8) | 1
        } else {
            0
        };
        let seed_salt: u64 = ctx.rng.gen();
        let wrapper_layers = if ctx.config.strings.vault_pool {
            ctx.config.strings.wrapper_layers
        } else {
            0
        };
        let vault_names = VaultNames::generate(
            ctx.config.rename.stealth_names,
            wrapper_layers,
            &mut ctx.rng,
        );
        let cipher_profile = VaultCipherProfile::generate(&mut ctx.rng);
        let guard_ident = runtime_guard_ident_for(
            ctx.config.general.seed,
            &ctx.current_file,
            ctx.config.rename.stealth_names,
        );
        let has_valid_guard = ctx.config.runtime_shield.key_coupling
            && is_valid_guard_ident_in_file(file, &guard_ident);
        let ephemeral_default = !ctx.config.strings.cache_strings;
        let mut static_param_fns = ctx.symbols.cross_file_static_param_fns.clone();
        static_param_fns.extend(obf_parser::collect_static_param_fns(file));

        let mut visitor = StringVisitor::new(
            ctx,
            ScopePolicy::new(globally_enabled, ephemeral_default),
            arena_tag,
            seed_salt,
            vault_names.clone(),
            cipher_profile.clone(),
            guard_ident,
            has_valid_guard,
            static_param_fns,
        );
        visitor.visit_file_mut(file);

        if visitor.encrypted_count == 0 {
            return Ok(());
        }

        let usage = visitor.usage;
        let entries = std::mem::take(&mut visitor.arena_entries);
        let emit_opts = EmitVaultOptions {
            arena_tag,
            seed_salt,
            names: vault_names,
            cipher: cipher_profile,
            allow_unsafe,
            used_cached: usage.cached,
            used_ephemeral: usage.ephemeral,
            used_concat_temp: usage.concat_temp,
            used_raw_bytes: usage.raw_bytes,
        };
        emit_vault_and_helper(file, visitor.ctx, entries, &emit_opts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obf_codegen::generate_rust_code;
    use obf_config::LevelPreset;
    use obf_mapping::MappingStore;
    use obf_parser::{parse_rust_file, resolve_symbols};

    #[test]
    fn test_string_encrypt_pass_encrypts_long_strings_and_injects_helper() {
        let src = r#"
pub fn secret_banner() -> String {
    let s = "SUPER_SECRET_TOKEN_VALUE";
    let tiny = "ab";
    format!("{}:{}", s, tiny)
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::Medium, Some(2026));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(!code.contains("\"SUPER_SECRET_TOKEN_VALUE\""));
        assert!(code.contains("__obf_decrypt_str"));
        assert!(code.contains("__RUSOB_ARENA"));
        assert!(code.contains("\"ab\""));
    }

    #[test]
    fn test_string_vault_arena_chunk_splitting_and_integrity_guard() {
        let src = r#"
pub fn check_vault() -> String {
    let token = "RUSOB_HIGH_SECURITY_VAULT_PAYLOAD";
    token.to_string()
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(9001));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(!code.contains("RUSOB_HIGH_SECURITY_VAULT_PAYLOAD"));
        assert!(code.contains("__RUSOB_ARENA"));
        assert!(code.contains("__obf_vault_proxy_"));
        assert!(code.contains(".concat()"));
    }

    #[test]
    fn test_string_encrypt_skips_doc_comments_attributes_and_inline_test_mods() {
        let src = r#"
//! Module level documentation that must remain a literal.
/// Function level documentation that must remain a literal.
pub fn greet() -> String {
    let msg = "SENSITIVE_GREETING_MESSAGE";
    msg.to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn inner_test() {
        let s = "DO_NOT_ENCRYPT_IN_SUBMOD";
        assert_eq!(s.len(), 24);
    }
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(42));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("doc = {"),
            "Doc comments must not be replaced by block expressions"
        );
        assert!(!code.contains("SENSITIVE_GREETING_MESSAGE"));
        assert!(!code.contains("DO_NOT_ENCRYPT_IN_SUBMOD"));
        assert!(code.contains("super::__obf_"));
    }

    #[test]
    fn test_string_encrypt_skips_no_std_crates() {
        let src = r#"
#![no_std]

pub fn greeting() -> &'static str {
    "NO_STD_LITERAL_KEPT"
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::Library, Some(42));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(code.contains("NO_STD_LITERAL_KEPT"));
        assert!(!code.contains("::std::"));

        // Also skip submodule files when crate-level `is_no_std` is set on PassContext
        let sub_src = r#"
pub fn helper() -> &'static str {
    "SUBMOD_NO_STD_LITERAL"
}
"#;
        let mut sub_ast = parse_rust_file(sub_src).unwrap();
        let mut sub_symbols = resolve_symbols(&sub_ast, &cfg.rename.keep);
        let mut sub_ctx =
            PassContext::new(&cfg, &mut sub_symbols, &mut mapping, "src/sub.rs").with_no_std(true);
        StringEncryptPass.run(&mut sub_ast, &mut sub_ctx).unwrap();
        let sub_code = generate_rust_code(&sub_ast);
        assert!(sub_code.contains("SUBMOD_NO_STD_LITERAL"));
        assert!(!sub_code.contains("::std::"));
    }

    fn compile_and_run_lib_with_driver(lib_src: &str, driver_main_body: &str) -> String {
        let dir = tempfile::tempdir().unwrap();
        let lib_path = dir.path().join("obf_str_target.rs");
        let bin_path = dir.path().join("driver.rs");
        let rlib_path = dir.path().join("libobf_str_target.rlib");
        let exe_path = dir.path().join("driver_bin");

        std::fs::write(&lib_path, lib_src).unwrap();
        let driver_src =
            format!("extern crate obf_str_target;\nfn main() {{\n{driver_main_body}\n}}\n");
        std::fs::write(&bin_path, driver_src).unwrap();

        let lib_out = std::process::Command::new("rustc")
            .args([
                "--edition",
                "2021",
                "--crate-type",
                "lib",
                "--crate-name",
                "obf_str_target",
            ])
            .arg(&lib_path)
            .arg("-o")
            .arg(&rlib_path)
            .output()
            .unwrap();
        assert!(
            lib_out.status.success(),
            "rustc lib failed:\n{}\nsrc:\n{lib_src}",
            String::from_utf8_lossy(&lib_out.stderr)
        );

        let bin_out = std::process::Command::new("rustc")
            .args(["--edition", "2021", "--extern"])
            .arg(format!("obf_str_target={}", rlib_path.display()))
            .arg(&bin_path)
            .arg("-o")
            .arg(&exe_path)
            .output()
            .unwrap();
        assert!(
            bin_out.status.success(),
            "rustc driver failed:\n{}",
            String::from_utf8_lossy(&bin_out.stderr)
        );

        let run_out = std::process::Command::new(&exe_path).output().unwrap();
        assert!(
            run_out.status.success(),
            "driver exited non-zero: {:?}",
            run_out.status
        );
        String::from_utf8(run_out.stdout).unwrap()
    }

    #[test]
    fn test_string_encrypt_uses_masked_u64_keys_and_arx_without_unwrap() {
        let src = r#"
pub fn secret_token() -> String {
    let val = "TOP_SECRET_ARX_KEY_MASKED_TOKEN";
    val.to_string()
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(1234));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        // Must NOT emit 32-element `&[b0u8, b1u8, ...]` key arrays at call sites
        let fn_end = code.find("pub(crate) const ").unwrap_or(code.len());
        let callsite_code = &code[..fn_end];
        assert!(
            !callsite_code.contains("&["),
            "call sites must not emit &[u8; 32] key slices:\n{callsite_code}"
        );
        assert!(
            callsite_code.contains("u64,"),
            "expected masked u64 key words:\n{callsite_code}"
        );
        assert!(
            code.contains("rotate_left"),
            "expected ARX rotate_left:\n{code}"
        );
        assert!(
            code.contains("wrapping_add"),
            "expected ARX wrapping_add:\n{code}"
        );
        assert!(
            !code.contains(".unwrap("),
            "no .unwrap() in generated runtime:\n{code}"
        );
        assert!(
            !code.contains(".expect("),
            "no .expect() in generated runtime:\n{code}"
        );
    }

    #[test]
    fn test_arx_keystream_matches_host_and_runtime_across_multiple_blocks_and_no_vault_pool() {
        let key_words = [
            0x0123_4567_89AB_CDEFu64,
            0xFEDC_BA98_7654_3210u64,
            0x0F1E_2D3C_4B5A_6978u64,
            0x8899_AABB_CCDD_EEFFu64,
        ];
        let profile = VaultCipherProfile::generate(&mut rand::thread_rng());
        let aes_vec: Vec<u8> = (0..80)
            .map(|i| {
                crypto::compute_keystream_byte(
                    key_words,
                    i,
                    obf_config::StringAlgorithm::ChaCha20,
                    0x5Bu8,
                    0u64,
                    &profile,
                )
            })
            .collect();
        let xor_vec: Vec<u8> = (0..80)
            .map(|i| {
                crypto::compute_keystream_byte(
                    key_words,
                    i,
                    obf_config::StringAlgorithm::Xor,
                    0x5Bu8,
                    0u64,
                    &profile,
                )
            })
            .collect();
        assert_ne!(
            aes_vec, xor_vec,
            "mode 0 vs mode 1 must domain-separate keystream"
        );
        let tamper_vec: Vec<u8> = (0..80)
            .map(|i| {
                crypto::compute_keystream_byte(
                    key_words,
                    i,
                    obf_config::StringAlgorithm::ChaCha20,
                    0x5Bu8,
                    0xA5A5_0001u64,
                    &profile,
                )
            })
            .collect();
        assert_ne!(aes_vec, tamper_vec);

        // Also test runtime compilation when vault_pool = false and string spans > 64 bytes (multi-block)
        let long_secret = "MULTI_BLOCK_ARX_SECRET_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_END_9999";
        let src = format!(
            r#"
pub fn get_long() -> String {{
    let s = "{long_secret}";
    s.to_string()
}}
"#
        );
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(7171));
        cfg.strings.vault_pool = false;
        cfg.strings.split_chunks = false;
        let mut ast = parse_rust_file(&src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(!code.contains("__RUSOB_ARENA"));
        let out =
            compile_and_run_lib_with_driver(&code, "println!(\"{}\", obf_str_target::get_long());");
        assert_eq!(out.trim(), long_secret);
    }

    #[test]
    fn test_string_encrypt_ephemeral_escape_edge_cases_compile_and_run() {
        let src = r#"
pub fn mut_vec_push_in_branch(flag: bool) -> usize {
    let mut items: Vec<&str> = Vec::new();
    if flag {
        items.push("OUTER_MUT_VEC_PUSH_SECRET");
    }
    items.len()
}

pub fn assign_edge(flag: bool) -> usize {
    let mut x = "";
    if flag {
        x = "ASSIGN_BRANCH_SECRET_VAL";
    }
    x.len()
}

pub fn param_mut_escape(out: &mut Vec<&str>) {
    out.push("PARAM_MUT_ESCAPE_SECRET");
}

pub fn closure_escape() -> usize {
    let f = || "CLOSURE_ESCAPE_SECRET_VAL";
    f().len()
}

pub fn loop_break_escape() -> usize {
    let s = loop {
        break "LOOP_BREAK_ESCAPE_SECRET";
    };
    s.len()
}

pub fn multi_chunk_eph() -> String {
    let s = "VERY_LONG_MULTI_CHUNK_EPHEMERAL_SECRET_PAYLOAD_9876543210";
    s.to_string()
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(8080));
        cfg.rename.stealth_names = false;
        cfg.strings.cache_strings = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx =
            PassContext::new(&cfg, &mut syms, &mut map, "src/lib.rs").with_allow_unsafe_code(false);

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code_with_docs = obf_codegen::generate_rust_code_with_options(&ast, false);
        assert!(
            code_with_docs.contains("best-effort"),
            "expected best-effort doc comment:\n{code_with_docs}"
        );
        let code = generate_rust_code(&ast);
        assert!(
            code.contains("__obf_concat_temp"),
            "expected __obf_concat_temp for multi-chunk ephemeral:\n{code}"
        );

        let out = compile_and_run_lib_with_driver(
            &format!("#![deny(unsafe_code)]\n{code}"),
            "let mut v = Vec::new(); obf_str_target::param_mut_escape(&mut v); \
             println!(\"{}:{}:{}:{}:{}:{}\", \
                obf_str_target::mut_vec_push_in_branch(true), \
                obf_str_target::assign_edge(true), \
                v[0], \
                obf_str_target::closure_escape(), \
                obf_str_target::loop_break_escape(), \
                obf_str_target::multi_chunk_eph());",
        );
        assert_eq!(
            out.trim(),
            "1:24:PARAM_MUT_ESCAPE_SECRET:25:24:VERY_LONG_MULTI_CHUNK_EPHEMERAL_SECRET_PAYLOAD_9876543210"
        );
    }

    #[test]
    fn test_string_encrypt_guard_coupling_clean_and_tamper_silent_corruption() {
        let guard_ident = obf_parser::runtime_guard_ident_for(4242, "src/lib.rs", true);
        let src = format!(
            r#"
pub(crate) fn {guard_ident}() -> u64 {{
    0u64
}}

pub fn verify() -> String {{
    let s = "SECRET_COUPLED_TOKEN_2026";
    s.to_string()
}}

pub mod nested {{
    pub fn inner_verify() -> String {{
        let s = "INNER_MODULE_COUPLED_SECRET";
        s.to_string()
    }}
}}
"#
        );
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(4242));
        let mut ast = parse_rust_file(&src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            code.contains(&format!("{guard_ident}()")),
            "expected coupled guard call {guard_ident}():\n{code}"
        );
        assert!(
            code.contains(&format!("super::{guard_ident}()")),
            "expected nested module super::{guard_ident}():\n{code}"
        );

        let clean_out = compile_and_run_lib_with_driver(
            &code,
            "println!(\"{}|{}\" , obf_str_target::verify(), obf_str_target::nested::inner_verify());",
        );
        assert_eq!(
            clean_out.trim(),
            "SECRET_COUPLED_TOKEN_2026|INNER_MODULE_COUPLED_SECRET"
        );

        // Simulate attached debugger returning 0xA5A5_0001u64: must silently garble with zero panic!
        let tampered_code = code.replace(
            &format!("pub(crate) fn {guard_ident}() -> u64 {{\n    0u64\n}}"),
            &format!("pub(crate) fn {guard_ident}() -> u64 {{\n    0xA5A5_0001u64\n}}"),
        );
        assert_ne!(tampered_code, code, "guard body replacement must match");
        let tampered_out = compile_and_run_lib_with_driver(
            &tampered_code,
            "println!(\"{}|{}\", obf_str_target::verify(), obf_str_target::nested::inner_verify());",
        );
        assert_ne!(
            tampered_out.trim(),
            "SECRET_COUPLED_TOKEN_2026|INNER_MODULE_COUPLED_SECRET"
        );
        assert!(!tampered_out.contains("SECRET_COUPLED_TOKEN_2026"));
        assert!(!tampered_out.contains("INNER_MODULE_COUPLED_SECRET"));
    }

    #[test]
    fn test_string_encrypt_respects_no_shield_coupling_and_cfg_test_isolation() {
        let guard_ident = obf_parser::runtime_guard_ident_for(5150, "src/lib.rs", true);
        let src = format!(
            r#"
pub(crate) fn {guard_ident}() -> u64 {{
    0xA5A5_0001u64
}}

pub fn coupled() -> String {{
    let s = "COUPLED_NORMAL_SECRET_VALUE";
    s.to_string()
}}

#[obf(no_shield_coupling)]
pub fn uncoupled() -> String {{
    let s = "UNCOUPLED_BOUNDARY_SECRET";
    s.to_string()
}}

#[cfg(test)]
mod tests {{
    #[test]
    fn test_isolated() {{
        let s = "CFG_TEST_ISOLATED_SECRET";
        assert_eq!(s.len(), 24);
    }}
}}
"#
        );
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(5150));
        let mut ast = parse_rust_file(&src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        // Normal coupled() MUST reference guard_ident(), and garble when guard != 0,
        // while uncoupled() (#[obf(no_shield_coupling)]) MUST still decrypt cleanly!
        assert!(
            code.contains(&format!("{guard_ident}()")),
            "normal fn in file must couple to {guard_ident}():\n{code}"
        );
        let out = compile_and_run_lib_with_driver(
            &code,
            "println!(\"{}|{}\", obf_str_target::uncoupled(), obf_str_target::coupled());",
        );
        let parts: Vec<&str> = out.trim().split('|').collect();
        assert_eq!(parts[0], "UNCOUPLED_BOUNDARY_SECRET");
        assert_ne!(parts[1], "COUPLED_NORMAL_SECRET_VALUE");

        // And #[cfg(test)] must NOT call super::guard_ident()
        assert!(
            !code.contains(&format!("super::{guard_ident}()")),
            "#[cfg(test)] mod must not couple to guard fn:\n{code}"
        );
    }

    #[test]
    fn test_string_encrypt_ephemeral_hoisting_and_static_fallback() {
        let src = r#"
#[obf(ephemeral)]
pub fn check_ephemeral(input: &str) -> bool {
    let expected = "EPHEMERAL_SECRET_TOKEN_ALPHA";
    if input == "EPHEMERAL_BRANCH_OVERRIDE_BETA" {
        let local = "EPHEMERAL_INNER_BRANCH_GAMMA";
        return local.len() > 0;
    }
    input == expected
}

#[obf(no_string_cache)]
pub fn check_no_cache() -> usize {
    let s = "NO_STRING_CACHE_LONG_SECRET_DELTA";
    s.len()
}

#[obf(ephemeral)]
pub fn returns_static() -> &'static str {
    "STATIC_REF_FALLBACK_LITERAL"
}

#[obf(ephemeral)]
pub fn returns_conditional_tail(flag: bool) -> usize {
    let picked = if flag {
        "CONDITIONAL_TAIL_LITERAL_ONE"
    } else {
        "CONDITIONAL_TAIL_LITERAL_TWO"
    };
    picked.len()
}

pub mod nested {
    #[obf(ephemeral)]
    pub fn nested_ephemeral() -> String {
        let s = "NESTED_MOD_EPHEMERAL_SECRET_EPSILON";
        s.to_string()
    }
}
"#;
        // 1) Pure ephemeral file (without static fallback) omits OnceLock completely
        let pure_eph = r#"
pub fn check_only(input: &str) -> bool {
    let expected = "PURE_EPHEMERAL_SECRET_LITERAL";
    input == expected
}
"#;
        let mut cfg_no_cache = ObfConfig::from_preset(LevelPreset::High, Some(6001));
        cfg_no_cache.rename.stealth_names = false;
        cfg_no_cache.strings.cache_strings = false;
        let mut pure_ast = parse_rust_file(pure_eph).unwrap();
        let mut pure_syms = resolve_symbols(&pure_ast, &cfg_no_cache.rename.keep);
        let mut pure_map = MappingStore::new(cfg_no_cache.general.seed);
        let mut pure_ctx =
            PassContext::new(&cfg_no_cache, &mut pure_syms, &mut pure_map, "src/lib.rs")
                .with_allow_unsafe_code(false);
        StringEncryptPass.run(&mut pure_ast, &mut pure_ctx).unwrap();
        let pure_code = generate_rust_code(&pure_ast);

        assert!(
            !pure_code.contains("OnceLock"),
            "pure ephemeral mode must omit OnceLock:\n{pure_code}"
        );
        assert!(pure_code.contains("struct __ObfTempStr"));
        assert!(pure_code.contains("Drop for __ObfTempStr"));
        assert!(pure_code.contains("let __obf_es_"));
        assert!(
            !pure_code.contains("unsafe"),
            "deny-unsafe must emit no unsafe"
        );
        assert!(!pure_code.contains("write_volatile"));

        let pure_out = compile_and_run_lib_with_driver(
            &format!("#![deny(unsafe_code)]\n{pure_code}"),
            "println!(\"{}:{}\", obf_str_target::check_only(\"PURE_EPHEMERAL_SECRET_LITERAL\"), obf_str_target::check_only(\"wrong\"));",
        );
        assert_eq!(pure_out.trim(), "true:false");

        // 2) Mixed ephemeral + &'static str fallback + nested mod + conditional tail + allow_unsafe_code=true
        let mut cfg_default = ObfConfig::from_preset(LevelPreset::High, Some(6002));
        cfg_default.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg_default.rename.keep);
        let mut map = MappingStore::new(cfg_default.general.seed);
        let mut ctx = PassContext::new(&cfg_default, &mut syms, &mut map, "src/lib.rs")
            .with_allow_unsafe_code(true);
        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(code.contains("__ObfTempStr"));
        assert!(code.contains("OnceLock"));
        assert!(code.contains("write_volatile"));
        let mixed_out = compile_and_run_lib_with_driver(
            &code,
            "println!(\"{}:{}:{}:{}:{}:{}\", \
                obf_str_target::check_ephemeral(\"EPHEMERAL_SECRET_TOKEN_ALPHA\"), \
                obf_str_target::check_ephemeral(\"EPHEMERAL_BRANCH_OVERRIDE_BETA\"), \
                obf_str_target::check_no_cache(), \
                obf_str_target::returns_static(), \
                obf_str_target::returns_conditional_tail(true), \
                obf_str_target::nested::nested_ephemeral());",
        );
        assert_eq!(
            mixed_out.trim(),
            "true:true:33:STATIC_REF_FALLBACK_LITERAL:28:NESTED_MOD_EPHEMERAL_SECRET_EPSILON"
        );
    }

    #[test]
    fn test_macro_strings_gate_safe_formatting_and_skip_compile_time_macros() {
        let src = r#"
#![deny(unsafe_code)]

use std::fmt::Write as _;

macro_rules! anyhow {
    ($($arg:tt)*) => { format!($($arg)*) };
}

macro_rules! bail {
    ($($arg:tt)*) => { return Err(format!($($arg)*)) };
}

pub fn render_messages(flag: bool, named: &str) -> Result<String, String> {
    let a = format!("MACRO_SINGLE_SECRET_TOKEN_ALPHA");
    let b = format!("prefix: {} | named: {named}", "MACRO_ARG_SECRET_BETA");
    let mut buf = String::new();
    let _ = write!(&mut buf, "WRITE_SINGLE_SECRET_GAMMA");
    let _ = writeln!(&mut buf, "|{}", "WRITELN_ARG_SECRET_DELTA");
    let c = anyhow!("ANYHOW_SINGLE_SECRET_EPSILON");
    let _d = anyhow!("err={}", if flag { "COND_SECRET_TRUE" } else { "COND_SECRET_FALSE" });
    let escaped = format!("{{ESCAPED_BRACE_KEPT_LITERAL}}");
    let compiled = concat!("COMPILE_TIME_CONCAT_A", "_B");
    let has_matches = matches!(compiled.len(), 23);
    let list = vec!["VEC_LITERAL_STAY_STATIC_ONE"];
    let args_len = format_args!("ARGS_FMT_{}", "ARGS_STAY_STATIC_TWO").to_string().len();
    assert!(has_matches, "ASSERT_SINGLE_SECRET_ZETA");
    assert_eq!(list.len(), 1, "ASSERT_EQ_FMT={}", "ASSERT_EQ_ARG_SECRET");
    if !flag {
        bail!("BAIL_SINGLE_SECRET_ETA");
    }
    Ok(format!("{a}|{b}|{}|{c}|{escaped}|{args_len}|{}", buf.trim(), list[0]))
}

#[obf(ephemeral)]
pub fn ephemeral_macro_check(flag: bool) -> String {
    let top = format!("EPHEMERAL_SINGLE_MACRO_SECRET");
    let cond_arg = format!(
        "e={}",
        if flag {
            "EPHEMERAL_COND_MACRO_ARG_A"
        } else {
            "EPHEMERAL_COND_MACRO_ARG_B"
        }
    );
    format!("{top}:{cond_arg}")
}

pub fn run_all() -> String {
    let r1 = render_messages(true, "n1").unwrap();
    let r2 = render_messages(false, "n2").unwrap_err();
    let r3 = ephemeral_macro_check(true);
    let r4 = ephemeral_macro_check(false);
    format!("{r1}##{r2}##{r3}##{r4}")
}
"#;

        let mut cfg_off = ObfConfig::from_preset(LevelPreset::High, Some(7101));
        cfg_off.strings.macro_strings = false;
        let mut ast_off = parse_rust_file(src).unwrap();
        let mut syms_off = resolve_symbols(&ast_off, &cfg_off.rename.keep);
        let mut map_off = MappingStore::new(cfg_off.general.seed);
        let mut ctx_off = PassContext::new(&cfg_off, &mut syms_off, &mut map_off, "src/lib.rs");
        StringEncryptPass.run(&mut ast_off, &mut ctx_off).unwrap();
        let code_off = generate_rust_code(&ast_off);
        assert!(
            code_off.contains("\"MACRO_SINGLE_SECRET_TOKEN_ALPHA\""),
            "macro_strings=false must leave macro strings untouched:\n{code_off}"
        );

        let mut cfg_on = ObfConfig::from_preset(LevelPreset::High, Some(7102));
        assert!(cfg_on.strings.macro_strings);
        cfg_on.rename.stealth_names = true;
        let mut ast_on = parse_rust_file(src).unwrap();
        let mut syms_on = resolve_symbols(&ast_on, &cfg_on.rename.keep);
        let mut map_on = MappingStore::new(cfg_on.general.seed);
        let mut ctx_on = PassContext::new(&cfg_on, &mut syms_on, &mut map_on, "src/lib.rs")
            .with_allow_unsafe_code(false);
        StringEncryptPass.run(&mut ast_on, &mut ctx_on).unwrap();
        let code_on = generate_rust_code(&ast_on);

        for secret in [
            "MACRO_SINGLE_SECRET_TOKEN_ALPHA",
            "MACRO_ARG_SECRET_BETA",
            "WRITE_SINGLE_SECRET_GAMMA",
            "WRITELN_ARG_SECRET_DELTA",
            "ANYHOW_SINGLE_SECRET_EPSILON",
            "COND_SECRET_TRUE",
            "COND_SECRET_FALSE",
            "ASSERT_SINGLE_SECRET_ZETA",
            "ASSERT_EQ_ARG_SECRET",
            "BAIL_SINGLE_SECRET_ETA",
            "EPHEMERAL_SINGLE_MACRO_SECRET",
            "EPHEMERAL_COND_MACRO_ARG_A",
            "EPHEMERAL_COND_MACRO_ARG_B",
        ] {
            assert!(
                !code_on.contains(secret),
                "expected secret `{secret}` eliminated from macro code:\n{code_on}"
            );
        }

        // Compile-time & braced literals handled cleanly (escaped-brace & multi-arg formats now encrypted!)
        assert!(code_on.contains("COMPILE_TIME_CONCAT_A"));
        assert!(code_on.contains("VEC_LITERAL_STAY_STATIC_ONE"));
        assert!(code_on.contains("ARGS_STAY_STATIC_TWO"));
        assert!(!code_on.contains("ESCAPED_BRACE_KEPT_LITERAL"));
        assert!(!code_on.contains("ASSERT_EQ_FMT="));
        assert!(!code_on.contains("write_volatile"));
        assert!(!code_on.contains("unsafe ") && !code_on.contains("unsafe{"));

        let orig_code = generate_rust_code(&parse_rust_file(src).unwrap());
        let driver = r#"
let res = obf_str_target::run_all();
println!("{res}");
"#;
        let out_orig = compile_and_run_lib_with_driver(&orig_code, driver);
        let out_obf = compile_and_run_lib_with_driver(&code_on, driver);
        assert_eq!(out_obf.trim(), out_orig.trim());
    }

    #[test]
    fn test_string_encrypt_stealth_guard_no_self_recursion_and_nostd_skip() {
        let seed = 9001u64;
        let stealth_guard = runtime_guard_ident_for(seed, "src/lib.rs", true);
        assert!(!stealth_guard.starts_with("__obf_"));

        let src = format!(
            r#"
#[inline(never)]
pub(crate) fn {stealth_guard}() -> u64 {{
    let probe = "STEALTH_GUARD_INTERNAL_PROBE";
    if probe.len() > 100 {{ 1 }} else {{ 0 }}
}}

pub fn reveal() -> &'static str {{
    "STEALTH_COUPLED_SECRET_VALUE"
}}
"#
        );

        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(seed));
        cfg.rename.stealth_names = true;
        cfg.runtime_shield.key_coupling = true;
        let mut ast = parse_rust_file(&src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(seed);
        let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/lib.rs");
        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let guard_body = code
            .split(&format!("fn {stealth_guard}"))
            .nth(1)
            .unwrap()
            .split("pub fn reveal")
            .next()
            .unwrap();
        assert!(
            !guard_body.contains(&format!("{stealth_guard}()")),
            "stealth guard fn must not self-couple and infinitely recurse:\n{guard_body}"
        );
        let reveal_body = code.split("pub fn reveal").nth(1).unwrap();
        assert!(
            reveal_body.contains(&format!("{stealth_guard}()")),
            "normal fn must couple to stealth guard:\n{reveal_body}"
        );

        let out =
            compile_and_run_lib_with_driver(&code, "println!(\"{}\", obf_str_target::reveal());");
        assert_eq!(out.trim(), "STEALTH_COUPLED_SECRET_VALUE");

        // Ensure #![no_std] skips macro & normal string encryption cleanly
        let nostd_src = r#"
#![no_std]
pub fn msg() -> &'static str {
    "NO_STD_KEEP_LITERAL"
}
"#;
        let mut nostd_ast = parse_rust_file(nostd_src).unwrap();
        let mut nostd_syms = resolve_symbols(&nostd_ast, &cfg.rename.keep);
        let mut nostd_map = MappingStore::new(seed);
        let mut nostd_ctx = PassContext::new(&cfg, &mut nostd_syms, &mut nostd_map, "src/lib.rs");
        StringEncryptPass
            .run(&mut nostd_ast, &mut nostd_ctx)
            .unwrap();
        assert!(generate_rust_code(&nostd_ast).contains("NO_STD_KEEP_LITERAL"));
    }

    #[test]
    fn test_method_receiver_literals_and_select_macro_strings_encrypted() {
        let src = r#"
#![deny(unsafe_code)]

use std::fmt;

macro_rules! select {
    ($b1:pat = $e1:expr => $h1:block, $b2:pat = $e2:expr => $h2:expr $(,)?) => {{
        if $e1 > 0 {
            let $b1 = $e1;
            $h1
        } else {
            let $b2 = $e2;
            $h2
        }
    }};
}

const CONST_KEEP_STATIC: &str = "CONST_RECEIVER_STAY";

pub struct ParseErr;

impl fmt::Display for ParseErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        "protocol error; unexpected end of stream".fmt(f)
    }
}

pub fn into_boxed_error() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Err("protocol error; invalid string".into())
}

pub fn into_string_and_methods() -> (String, usize, Vec<&'static str>, usize) {
    let s: String = "protocol error; expected end of frame, but there was more".into();
    let split_count = "protocol error; invalid frame format,seg2".split(',').count();
    let arr_iter = ["ARRAY_ELEM_STAY_STATIC"].iter().next().unwrap().len();
    let c_len = CONST_KEEP_STATIC.len();
    (s, split_count, vec![if c_len > 0 { "ARRAY_ELEM_STAY_STATIC" } else { "" }], arr_iter)
}

pub fn select_strings(branch: i32) -> Result<String, String> {
    select!(
        _v = branch => {
            Ok("SELECT_BLOCK_SECRET_STRING".into())
        },
        _v = 0 => Err("SELECT_ARM_SECRET_STRING".into()),
    )
}

pub fn run_all() -> String {
    let e1 = into_boxed_error().unwrap_err().to_string();
    let d1 = format!("{}", ParseErr);
    let (s, cnt, _, alen) = into_string_and_methods();
    let sb1 = select_strings(1).unwrap();
    let sb2 = select_strings(0).unwrap_err();
    format!("{e1}|{d1}|{s}|{cnt}|{alen}|{sb1}|{sb2}")
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(7701));
        let mut ast = parse_rust_file(src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx =
            PassContext::new(&cfg, &mut syms, &mut map, "src/lib.rs").with_allow_unsafe_code(false);
        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        for secret in [
            "protocol error; unexpected end of stream",
            "protocol error; invalid string",
            "protocol error; expected end of frame, but there was more",
            "protocol error; invalid frame format,seg2",
            "SELECT_BLOCK_SECRET_STRING",
            "SELECT_ARM_SECRET_STRING",
        ] {
            assert!(
                !code.contains(secret),
                "expected receiver/select literal `{secret}` to be encrypted:\n{code}"
            );
        }
        assert!(!code.contains("CONST_RECEIVER_STAY"));
        assert!(code.contains("ARRAY_ELEM_STAY_STATIC"));

        let out =
            compile_and_run_lib_with_driver(&code, "println!(\"{}\", obf_str_target::run_all());");
        assert_eq!(
            out.trim(),
            "protocol error; invalid string|protocol error; unexpected end of stream|protocol error; expected end of frame, but there was more|2|22|SELECT_BLOCK_SECRET_STRING|SELECT_ARM_SECRET_STRING"
        );
    }

    #[test]
    fn test_no_cache_struct_field_and_borrowed_fallback_use_static_oncelock() {
        let src = r#"
use std::borrow::Cow;

pub struct FontSpec {
    pub family: &'static str,
    pub style: &'static str,
}

pub fn build_fonts(idx: usize) -> (Vec<FontSpec>, Cow<'static, str>) {
    let mut fonts = Vec::new();
    fonts.push(FontSpec {
        family: "STATIC_STRUCT_FIELD_SECRET",
        style: "STATIC_STRUCT_STYLE_SECRET",
    });
    let arr = [FontSpec {
        family: "STATIC_STRUCT_SECOND_SECRET",
        style: "Regular",
    }];
    fonts.extend(arr);
    let borrowed = if idx == 0 {
        Cow::Borrowed("STATIC_COW_BORROWED_SECRET")
    } else {
        Cow::Borrowed("STATIC_COW_ALT_SECRET")
    };
    let _ = fonts.len();
    (fonts, borrowed)
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(8802));
        cfg.strings.cache_strings = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx =
            PassContext::new(&cfg, &mut syms, &mut map, "src/lib.rs").with_allow_unsafe_code(false);
        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        for secret in [
            "STATIC_STRUCT_FIELD_SECRET",
            "STATIC_STRUCT_STYLE_SECRET",
            "STATIC_STRUCT_SECOND_SECRET",
            "STATIC_COW_BORROWED_SECRET",
            "STATIC_COW_ALT_SECRET",
        ] {
            assert!(
                !code.contains(secret),
                "expected `'static` aggregate/Cow literal `{secret}` to still be encrypted via OnceLock:\n{code}"
            );
        }

        let out = compile_and_run_lib_with_driver(
            &code,
            r#"let (f, c) = obf_str_target::build_fonts(0); println!("{}|{}|{}|{}", f[0].family, f[0].style, f[1].family, c);"#,
        );
        assert_eq!(
            out.trim(),
            "STATIC_STRUCT_FIELD_SECRET|STATIC_STRUCT_STYLE_SECRET|STATIC_STRUCT_SECOND_SECRET|STATIC_COW_BORROWED_SECRET"
        );
    }

    #[test]
    fn test_no_cache_static_param_fns_and_if_method_receiver_and_struct_shorthand_var() {
        let src = r#"
pub struct Sample {
    pub content: &'static str,
}

pub struct Sh;
impl Sh {
    pub fn node(prst: &'static str) -> &'static str {
        prst
    }
}

fn odd_header_blocks(story: &'static str) -> &'static str {
    story
}

fn ods_value(kind: &str, flag: bool) -> String {
    match kind {
        "boolean" => if flag { "TRUE_IF_RECV_SECRET" } else { "FALSE_IF_RECV_SECRET" }.into(),
        _ => "OTHER_VAL".into(),
    }
}

pub fn exercise() -> String {
    let content = "STRUCT_SHORTHAND_VAR_SECRET";
    let sample = Sample { content };
    let n = Sh::node("ASSOC_STATIC_FN_SECRET");
    let h = odd_header_blocks("FREE_STATIC_FN_SECRET");
    let b = ods_value("boolean", true);
    format!("{}|{}|{}|{}", sample.content, n, h, b)
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(8809));
        cfg.strings.cache_strings = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx =
            PassContext::new(&cfg, &mut syms, &mut map, "src/lib.rs").with_allow_unsafe_code(false);
        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        for secret in [
            "TRUE_IF_RECV_SECRET",
            "FALSE_IF_RECV_SECRET",
            "STRUCT_SHORTHAND_VAR_SECRET",
            "ASSOC_STATIC_FN_SECRET",
            "FREE_STATIC_FN_SECRET",
        ] {
            assert!(
                !code.contains(secret),
                "expected `{secret}` to be encrypted via OnceLock fallback:\n{code}"
            );
        }

        let out =
            compile_and_run_lib_with_driver(&code, "println!(\"{}\", obf_str_target::exercise());");
        assert_eq!(
            out.trim(),
            "STRUCT_SHORTHAND_VAR_SECRET|ASSOC_STATIC_FN_SECRET|FREE_STATIC_FN_SECRET|TRUE_IF_RECV_SECRET"
        );
    }

    #[test]
    fn test_no_cache_cross_file_static_param_fns_and_static_closures() {
        let ext_def = r#"
mod ext {
    pub fn mac_or(a: &'static str, b: &'static str) -> &'static str { a }
}
fn hold_static(s: &'static str) -> &'static str { s }

pub fn run_ext_and_closures() -> String {
    let picker = |label: &'static str| hold_static(label);
    let record = |lvl: u8, target: &'static str, msg: &'static str| {
        format!("{}:{}:{}", lvl, hold_static(target), hold_static(msg))
    };
    let a = ext::mac_or("CROSS_FILE_STATIC_FN_SECRET_A", "CROSS_FILE_STATIC_FN_SECRET_B");
    let p = picker("CLOSURE_STATIC_PARAM_SECRET");
    let r = record(1, "CLOSURE_TGT_SECRET", "CLOSURE_MSG_SECRET");
    format!("{a}|{p}|{r}")
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(8812));
        cfg.strings.cache_strings = false;
        let mut ast = parse_rust_file(ext_def).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        // Simulate cross-file function `mac_or` defined in another crate/module
        syms.cross_file_static_param_fns
            .insert("mac_or".to_string());
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx =
            PassContext::new(&cfg, &mut syms, &mut map, "src/lib.rs").with_allow_unsafe_code(false);
        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        for secret in [
            "CROSS_FILE_STATIC_FN_SECRET_A",
            "CROSS_FILE_STATIC_FN_SECRET_B",
            "CLOSURE_STATIC_PARAM_SECRET",
            "CLOSURE_TGT_SECRET",
            "CLOSURE_MSG_SECRET",
        ] {
            assert!(
                !code.contains(secret),
                "expected cross-file/closure `'static` literal `{secret}` to be encrypted via OnceLock:\n{code}"
            );
        }

        let out = compile_and_run_lib_with_driver(
            &code,
            "println!(\"{}\", obf_str_target::run_ext_and_closures());",
        );
        assert_eq!(
            out.trim(),
            "CROSS_FILE_STATIC_FN_SECRET_A|CLOSURE_STATIC_PARAM_SECRET|1:CLOSURE_TGT_SECRET:CLOSURE_MSG_SECRET"
        );
    }

    #[test]
    fn test_stealth_vault_names_default_omit_obf_and_rusob_identifiers() {
        let src = r#"
pub fn check_msg(input: &str) -> String {
    let secret = "STEALTH_VAULT_SECRET_PAYLOAD_123456";
    if input == secret {
        "MATCHED_STEALTH_LABEL".to_string()
    } else {
        secret.to_string()
    }
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(7777));
        cfg.strings.cache_strings = false;
        assert!(cfg.rename.stealth_names);
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        for forbidden in [
            "__RUSOB_ARENA",
            "__obf_decrypt_",
            "__obf_vault_proxy_",
            "__ObfTempStr",
            "__obf_concat_temp",
            "__OBF_OFF_",
        ] {
            assert!(
                !code.contains(forbidden),
                "stealth default must not emit `{forbidden}`:\n{code}"
            );
        }

        let out = compile_and_run_lib_with_driver(
            &code,
            "println!(\"{}|{}\" , obf_str_target::check_msg(\"STEALTH_VAULT_SECRET_PAYLOAD_123456\"), obf_str_target::check_msg(\"x\"));",
        );
        assert_eq!(
            out.trim(),
            "MATCHED_STEALTH_LABEL|STEALTH_VAULT_SECRET_PAYLOAD_123456"
        );
    }

    #[test]
    fn test_const_and_static_tables_lift_to_encrypted_oncelock_and_run() {
        let src = r#"
const PAGES: [(&str, &str, &str); 3] = [
    ("home", "HomePageLabel", "homeFolder"),
    ("saveAs", "SaveAsDialogLabel", "saveAsIcon"),
    ("export", "ExportPdfLabel", "exportIcon"),
];

static BANNER_TITLE: &str = "SECRET_STATIC_BANNER_2026";
pub const PUBLIC_API_CONST: &str = "PUBLIC_CONST_MUST_STAY";
const MATCH_PATTERN_CONST: &str = "PATTERN_CONST_MUST_STAY";

pub struct UiHolder;
impl UiHolder {
    pub fn render_summary(&self, tag: &str) -> String {
        let matched = match tag {
            MATCH_PATTERN_CONST => "HIT",
            _ => "MISS",
        };
        let mut out = String::new();
        for (id, label, icon) in PAGES.iter() {
            out.push_str(&format!("{id}:{label}:{icon};"));
        }
        let banner = BANNER_TITLE;
        format!("{out}{}|{}|{}", banner, PUBLIC_API_CONST, matched)
    }
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(2027));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        for hidden in [
            "HomePageLabel",
            "SaveAsDialogLabel",
            "ExportPdfLabel",
            "SECRET_STATIC_BANNER_2026",
        ] {
            assert!(
                !code.contains(hidden),
                "expected top-level const/static string `{hidden}` to be encrypted:\n{code}"
            );
        }
        assert!(code.contains("PUBLIC_CONST_MUST_STAY"));
        assert!(code.contains("PATTERN_CONST_MUST_STAY"));
        assert!(code.contains("OnceLock"));

        let out = compile_and_run_lib_with_driver(
            &code,
            "let h = obf_str_target::UiHolder; println!(\"{}\", h.render_summary(\"PATTERN_CONST_MUST_STAY\"));",
        );
        assert_eq!(
            out.trim(),
            "home:HomePageLabel:homeFolder;saveAs:SaveAsDialogLabel:saveAsIcon;export:ExportPdfLabel:exportIcon;SECRET_STATIC_BANNER_2026|PUBLIC_CONST_MUST_STAY|HIT"
        );
    }

    #[test]
    fn test_polymorphic_cipher_profile_and_chaff_arena_compile_and_run() {
        let src = r#"
pub fn multi_secrets() -> String {
    let a = "POLY_ALPHA_SECRET_VALUE_001";
    let b = "POLY_BETA_SECRET_VALUE_002";
    format!("{a}|{b}")
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(8888));

        let mut ast_a = parse_rust_file(src).unwrap();
        let mut syms_a = resolve_symbols(&ast_a, &cfg.rename.keep);
        let mut map_a = MappingStore::new(cfg.general.seed);
        let mut ctx_a = PassContext::new(&cfg, &mut syms_a, &mut map_a, "src/file_a.rs");
        StringEncryptPass.run(&mut ast_a, &mut ctx_a).unwrap();
        let code_a = generate_rust_code(&ast_a);

        // Second file with different seed/rng path must emit distinct ARX constants & no classic constants
        let cfg_b = ObfConfig::from_preset(LevelPreset::High, Some(9999));
        let mut ast_b = parse_rust_file(src).unwrap();
        let mut syms_b = resolve_symbols(&ast_b, &cfg_b.rename.keep);
        let mut map_b = MappingStore::new(cfg_b.general.seed);
        let mut ctx_b = PassContext::new(&cfg_b, &mut syms_b, &mut map_b, "src/file_b.rs");
        StringEncryptPass.run(&mut ast_b, &mut ctx_b).unwrap();
        let code_b = generate_rust_code(&ast_b);

        assert_ne!(code_a, code_b);
        assert!(!code_a.contains("0x9E37_79B9_7F4A_7C15"));
        assert!(!code_a.contains("0x243F_6A88_85A3_08D3"));
        // Chaff padding guarantees first entry offset is >= 4 (never 0usize)
        assert!(!code_a.contains(": usize = 0usize;"));

        for (tag, code) in [("a", code_a), ("b", code_b)] {
            let out = compile_and_run_lib_with_driver(
                &code,
                "println!(\"{}\", obf_str_target::multi_secrets());",
            );
            assert_eq!(
                out.trim(),
                "POLY_ALPHA_SECRET_VALUE_001|POLY_BETA_SECRET_VALUE_002",
                "failed for variant {tag}"
            );
        }
    }

    #[test]
    fn test_arena_tag_0xff_seed_164_branchless_integrity_and_tamper_corruption() {
        assert_eq!(((164u64 ^ 0x5A) as u8) | 1, 0xFFu8);

        let src = r#"
pub fn secret_payload() -> String {
    let s = "INTEGRITY_GUARD_SEED_164_SECRET_PAYLOAD";
    s.to_string()
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(164));
        cfg.rename.stealth_names = false;
        cfg.strings.vault_integrity_check = true;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(!code.contains("INTEGRITY_GUARD_SEED_164_SECRET_PAYLOAD"));
        assert!(code.contains("black_box"));
        assert!(code.contains("wrapping_neg"));

        let clean_out = compile_and_run_lib_with_driver(
            &code,
            "println!(\"{}\", obf_str_target::secret_payload());",
        );
        assert_eq!(clean_out.trim(), "INTEGRITY_GUARD_SEED_164_SECRET_PAYLOAD");

        // (b) Tamper 1 byte in __RUSOB_ARENA (byte 0 lies in chaff padding, so only
        //     the SipHash integrity check can detect it and corrupt decryption).
        let arena_marker = "static __RUSOB_ARENA:";
        let arena_pos = code
            .find(arena_marker)
            .expect("expected __RUSOB_ARENA static in generated code");
        let eq_pos = code[arena_pos..]
            .find("= [")
            .map(|p| arena_pos + p + 3)
            .expect("expected arena array initializer");
        let first_u8_end = code[eq_pos..]
            .find("u8")
            .map(|p| eq_pos + p)
            .expect("expected first u8 literal in arena");
        let orig_byte: u8 = code[eq_pos..first_u8_end]
            .trim()
            .parse()
            .expect("valid u8 byte literal");
        let flipped_byte = orig_byte ^ 0x01;
        let mut tampered_code = String::with_capacity(code.len() + 4);
        tampered_code.push_str(&code[..eq_pos]);
        tampered_code.push_str(&flipped_byte.to_string());
        tampered_code.push_str(&code[first_u8_end..]);

        let tampered_out = compile_and_run_lib_with_driver(
            &tampered_code,
            "println!(\"{}\", obf_str_target::secret_payload());",
        );
        assert_ne!(
            tampered_out.trim(),
            "INTEGRITY_GUARD_SEED_164_SECRET_PAYLOAD",
            "tampering 1 byte in __RUSOB_ARENA must corrupt decrypted output even when arena_tag == 0xFF"
        );
    }

    #[test]
    fn test_const_lift_preserves_consts_for_external_submodules_and_super_imports() {
        // Case 1: External submodule (`mod sub;`) can import private parent consts via
        // `use super::ORIGIN_KW;` or `use super::*;`.
        let parent_src = r#"
const ORIGIN_KW: &str = "origin_keyword_value";
const NS_CALC_FEATURES: &str = "http://schemas.example.com/calcFeatures";
mod sub;

pub fn parent_and_sub() -> String {
    format!("{}|{}|{}", ORIGIN_KW, NS_CALC_FEATURES, sub::from_sub())
}
"#;
        let sub_src = r#"
use super::ORIGIN_KW;
use super::*;

pub fn from_sub() -> String {
    format!("{}:{}", ORIGIN_KW, NS_CALC_FEATURES)
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(3031));
        let mut ast = parse_rust_file(parent_src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            code.contains("const ORIGIN_KW"),
            "external submodule file must preserve `const ORIGIN_KW`:\n{code}"
        );
        assert!(
            code.contains("const NS_CALC_FEATURES"),
            "external submodule file must preserve `const NS_CALC_FEATURES`:\n{code}"
        );

        // Compile both lib.rs and external sub.rs together with rustc to verify zero E0432/E0425.
        let dir = tempfile::tempdir().unwrap();
        let lib_path = dir.path().join("lib.rs");
        let sub_path = dir.path().join("sub.rs");
        let rlib_path = dir.path().join("libext_sub_target.rlib");
        std::fs::write(&lib_path, &code).unwrap();
        std::fs::write(&sub_path, sub_src).unwrap();

        let out = std::process::Command::new("rustc")
            .args([
                "--edition",
                "2021",
                "--crate-type",
                "lib",
                "--crate-name",
                "ext_sub_target",
            ])
            .arg(&lib_path)
            .arg("-o")
            .arg(&rlib_path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "rustc failed for parent + external sub.rs:\n{}\nparent:\n{code}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn test_const_lift_preserves_consts_used_by_use_paths_impl_consts_macros_and_cfg_test() {
        let src = r#"
const ORIGIN_KW: &str = "origin_keyword_inline";
const NS_CALC_FEATURES: &str = "http://schemas.example.com/calcFeatures";
const CALC_FEATURES_URI: &str = "http://schemas.example.com/calcFeaturesUri";
const CT_VML: &str = "application/vnd.openxmlformats-officedocument.vmlDrawing";
const EXT_X14_PIVOT_TABLE: &str = "{78C0D931-6437-407d-A8EE-F0AAD7539E65}";
const NS_X14: &str = "http://schemas.microsoft.com/office/spreadsheetml/2009/9/main";
const SAFE_PRIVATE_SECRET: &str = "SAFE_PRIVATE_CONST_LIFTED_AND_ENCRYPTED";

mod sub {
    use super::ORIGIN_KW;

    pub fn get_origin_and_ns() -> String {
        format!("{}|{}", ORIGIN_KW, super::NS_CALC_FEATURES)
    }
}

pub struct XmlHolder;
impl XmlHolder {
    const ASSOCIATED_NS: &'static str = NS_X14;
}

macro_rules! pivot_ext {
    () => {
        EXT_X14_PIVOT_TABLE
    };
}

#[cfg(test)]
fn test_only_uri() -> &'static str {
    CALC_FEATURES_URI
}

pub fn run_all() -> String {
    let vml = self::CT_VML;
    let secret = SAFE_PRIVATE_SECRET;
    format!(
        "{}|{}|{}|{}|{}",
        sub::get_origin_and_ns(),
        XmlHolder::ASSOCIATED_NS,
        pivot_ext!(),
        vml,
        secret
    )
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(3032));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        for kept in [
            "const ORIGIN_KW",
            "const NS_CALC_FEATURES",
            "const CALC_FEATURES_URI",
            "const CT_VML",
            "const EXT_X14_PIVOT_TABLE",
            "const NS_X14",
        ] {
            assert!(
                code.contains(kept),
                "expected `{kept}` to remain defined:\n{code}"
            );
        }
        assert!(
            !code.contains("SAFE_PRIVATE_CONST_LIFTED_AND_ENCRYPTED"),
            "safe private const should still be lifted & encrypted:\n{code}"
        );

        let out =
            compile_and_run_lib_with_driver(&code, "println!(\"{}\", obf_str_target::run_all());");
        assert_eq!(
            out.trim(),
            "origin_keyword_inline|http://schemas.example.com/calcFeatures|http://schemas.microsoft.com/office/spreadsheetml/2009/9/main|{78C0D931-6437-407d-A8EE-F0AAD7539E65}|application/vnd.openxmlformats-officedocument.vmlDrawing|SAFE_PRIVATE_CONST_LIFTED_AND_ENCRYPTED"
        );
    }

    #[test]
    fn test_string_encrypt_wrappers_bstr_cstr_ephemeral_edge_cases_and_safe_drop() {
        let src = r#"
struct Holder<'a> {
    v: Vec<&'a str>,
}

impl<'a> Holder<'a> {
    fn record_self(&mut self) {
        self.v.push("SECRET_SELF_PUSH");
    }
}

fn push_mut<'a>(out: &mut Vec<&'a str>, val: &'a str) {
    out.push(val);
}

pub fn run_edge_cases(flag: i32) -> String {
    let mut list: Vec<&str> = Vec::new();
    let local_s = "SECRET_LOCAL_VAR_PUSH";
    list.push(local_s);

    let mut holder = Holder { v: Vec::new() };
    holder.record_self();
    push_mut(&mut holder.v, "SECRET_MUT_CALL_ARG");

    let cond_val = if flag == 0 {
        "BRANCH_ZERO_STR"
    } else if flag == 1 && "SECRET_ELSE_IF_COND" == "SECRET_ELSE_IF_COND" {
        "BRANCH_ONE_STR"
    } else {
        "BRANCH_OTHER_STR"
    };

    let matched = match flag {
        1 => "SECRET_NON_BLOCK_MATCH_ARM",
        _ => "SECRET_OTHER_MATCH_ARM",
    };

    let raw_b: &[u8; 16] = b"SECRET_RAW_BYTES";
    let raw_c: &::core::ffi::CStr = c"SECRET_C_LITERAL";
    let c_utf8 = raw_c.to_str().unwrap_or("");
    let b_utf8 = ::core::str::from_utf8(raw_b).unwrap_or("");

    let ephem_len = "SECRET_EPHEMERAL_TEMP".len();

    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        list.join(","),
        holder.v.join(","),
        cond_val,
        matched,
        b_utf8,
        c_utf8,
        list.len(),
        ephem_len
    )
}
"#;
        // 1. Ephemeral (cache_strings = false), allow_unsafe_code = false (safe O(1) Deref + Drop), wrapper_layers = 3
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(4242));
        cfg.rename.stealth_names = false;
        cfg.strings.cache_strings = false;
        cfg.strings.wrapper_layers = 3;
        cfg.strings.split_chunks = true;
        cfg.strings.chunk_size = 6;

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs")
            .with_allow_unsafe_code(false);

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        for secret in [
            "SECRET_SELF_PUSH",
            "SECRET_LOCAL_VAR_PUSH",
            "SECRET_MUT_CALL_ARG",
            "SECRET_ELSE_IF_COND",
            "SECRET_NON_BLOCK_MATCH_ARM",
            "SECRET_RAW_BYTES",
            "SECRET_C_LITERAL",
            "SECRET_EPHEMERAL_TEMP",
        ] {
            assert!(
                !code.contains(secret),
                "expected secret `{secret}` to be encrypted:\n{code}"
            );
        }
        assert!(
            !code.contains("unsafe"),
            "safe mode must emit zero unsafe blocks:\n{code}"
        );
        assert!(
            code.contains("self.0.as_str()"),
            "safe mode TempStr must use O(1) self.0.as_str() Deref:\n{code}"
        );
        assert_eq!(
            code.matches("fn __obf_vault_proxy_").count(),
            6,
            "3 cached + 3 _raw wrapper layers expected:\n{code}"
        );

        let out = compile_and_run_lib_with_driver(
            &code,
            "println!(\"{}\", obf_str_target::run_edge_cases(1));",
        );
        assert_eq!(
            out.trim(),
            "SECRET_LOCAL_VAR_PUSH|SECRET_SELF_PUSH,SECRET_MUT_CALL_ARG|BRANCH_ONE_STR|SECRET_NON_BLOCK_MATCH_ARM|SECRET_RAW_BYTES|SECRET_C_LITERAL|1|21"
        );
    }

    #[test]
    fn test_const_lift_preserves_repeat_attr_and_match_patterns() {
        let input = r#"
const SECRET_REPEAT: &str = "SECRET_REPEAT_LEN_CONST";
const SECRET_DOC: &str = "SECRET_DOC_ATTR_CONST";
const SECRET_PAT: &str = "SECRET_MATCH_PAT_CONST";
const SECRET_RUNTIME: &str = "SECRET_RUNTIME_LIFTED_CONST";

pub fn exercise_consts(input: &str) -> String {
    #[doc = SECRET_DOC]
    fn inner_documented() -> usize {
        3
    }

    let arr = [1u8; SECRET_REPEAT.len()];
    let pat_val = match input {
        SECRET_PAT => 10,
        _ => 20,
    };
    let runtime_secret = SECRET_RUNTIME;
    format!(
        "{}|{}|{}|{}",
        arr.len(),
        inner_documented(),
        pat_val,
        runtime_secret
    )
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(4242));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(input).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs")
            .with_allow_unsafe_code(false);

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("SECRET_RUNTIME_LIFTED_CONST"),
            "runtime-only const must be lifted and encrypted:\n{code}"
        );
        let out = compile_and_run_lib_with_driver(
            &code,
            "println!(\"{}|{}\", obf_str_target::exercise_consts(\"SECRET_MATCH_PAT_CONST\"), obf_str_target::exercise_consts(\"other\"));",
        );
        assert_eq!(
            out.trim(),
            "23|3|10|SECRET_RUNTIME_LIFTED_CONST|23|3|20|SECRET_RUNTIME_LIFTED_CONST"
        );
    }

    #[test]
    fn test_const_lift_preserves_shadowed_nested_consts_and_linker_statics() {
        let input = r#"
const SHADOW_TAG: &str = "OUTER_SECRET_VALUE";
const LIFTED_SECRET: &str = "LIFTED_SECRET_CONST_999";

#[no_mangle]
static ABI_VERSION_TAG: &str = "ABI_V1_EXPORTED_TAG";

#[used]
static USED_BANNER: &str = "USED_LINKER_BANNER_2026";

pub fn shadowed_local() -> &'static str {
    const SHADOW_TAG: &str = "INNER_LOCAL_VALUE";
    SHADOW_TAG
}

pub fn outer_reader() -> &'static str {
    SHADOW_TAG
}

pub fn lifted_reader() -> &'static str {
    LIFTED_SECRET
}

pub fn abi_tags() -> (&'static str, &'static str) {
    (ABI_VERSION_TAG, USED_BANNER)
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(7777));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(input).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs")
            .with_allow_unsafe_code(false);

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            !code.contains("LIFTED_SECRET_CONST_999"),
            "eligible runtime const must be lifted and encrypted:\n{code}"
        );
        assert!(
            code.contains("static ABI_VERSION_TAG"),
            "#[no_mangle] static must not be lifted:\n{code}"
        );
        assert!(
            code.contains("static USED_BANNER"),
            "#[used] static must not be lifted:\n{code}"
        );

        let out = compile_and_run_lib_with_driver(
            &code,
            "let (a, u) = obf_str_target::abi_tags(); println!(\"{}|{}|{}|{}|{}\", obf_str_target::shadowed_local(), obf_str_target::outer_reader(), obf_str_target::lifted_reader(), a, u);",
        );
        assert_eq!(
            out.trim(),
            "INNER_LOCAL_VALUE|OUTER_SECRET_VALUE|LIFTED_SECRET_CONST_999|ABI_V1_EXPORTED_TAG|USED_LINKER_BANNER_2026"
        );
    }

    #[test]
    fn test_ephemeral_hoisting_sound_with_cell_refcell_chains_call_alias_and_return_alias() {
        let src = r#"
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

pub type Tag = &'static str;

pub fn aliased_return() -> Tag {
    "ALIAS_RET_STATIC_TAG_VAL"
}

pub fn aliased_opt() -> Option<Tag> {
    Some("ALIAS_OPT_STATIC_TAG_VAL")
}

pub fn cell_set_no_mut() -> String {
    let cell = Cell::new("INIT_CELL");
    cell.set("CELL_SET_SECRET_VALUE");
    cell.get().to_string()
}

pub fn refcell_borrow_mut_chain() -> String {
    let rc = RefCell::new(Vec::<&str>::new());
    rc.borrow_mut().push("REFCELL_CHAIN_SECRET_VAL");
    let res = rc.borrow()[0].to_string();
    res
}

pub fn map_entry_or_insert() -> String {
    let mut map: HashMap<u32, &str> = HashMap::new();
    map.entry(1).or_insert("MAP_ENTRY_OR_INSERT_SECRET");
    map[&1].to_string()
}

fn set_slot<'a>(slot: &mut &'a str, val: &'a str) {
    *slot = val;
}

fn put_cell<'a>(cell: &Cell<&'a str>, val: &'a str) {
    cell.set(val);
}

pub fn call_mut_ref_and_cell_alias() -> String {
    let mut slot = "EMPTY";
    let r = &mut slot;
    set_slot(r, "CALL_ALIAS_MUT_REF_SECRET");

    let mut slot2 = "EMPTY";
    let r2 = &mut slot2;
    let s = "LOCAL_ALIAS_MUT_REF_SECRET";
    set_slot(r2, s);

    let cell = Cell::new("EMPTY");
    put_cell(&cell, "CALL_SHARED_CELL_REF_SECRET");

    format!("{}|{}|{}", slot, slot2, cell.get())
}

pub fn check_literal_still_ephemeral(probe: &str) -> bool {
    probe == "EPHEMERAL_COMPARE_LITERAL"
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(9191));
        cfg.rename.stealth_names = false;
        cfg.strings.cache_strings = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx =
            PassContext::new(&cfg, &mut syms, &mut map, "src/lib.rs").with_allow_unsafe_code(false);

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            code.contains("let __obf_es_"),
            "safe comparison literal should still use ephemeral hoist:\n{code}"
        );

        let out = compile_and_run_lib_with_driver(
            &code,
            "println!(\"{}|{}|{}|{}|{}|{}\", \
                obf_str_target::aliased_return(), \
                obf_str_target::aliased_opt().unwrap(), \
                obf_str_target::cell_set_no_mut(), \
                obf_str_target::refcell_borrow_mut_chain(), \
                obf_str_target::map_entry_or_insert(), \
                obf_str_target::call_mut_ref_and_cell_alias()); \
             assert!(obf_str_target::check_literal_still_ephemeral(\"EPHEMERAL_COMPARE_LITERAL\"));",
        );
        assert_eq!(
            out.trim(),
            "ALIAS_RET_STATIC_TAG_VAL|ALIAS_OPT_STATIC_TAG_VAL|CELL_SET_SECRET_VALUE|REFCELL_CHAIN_SECRET_VAL|MAP_ENTRY_OR_INSERT_SECRET|CALL_ALIAS_MUT_REF_SECRET|LOCAL_ALIAS_MUT_REF_SECRET|CALL_SHARED_CELL_REF_SECRET"
        );
    }

    #[test]
    fn test_string_encrypt_skips_vm_core_exec_and_registers_const_lift_no_coupling() {
        let src = r#"
const LIFTED_TABLE: &str = "LIFTED_CONST_TABLE_SECRET_VAL";

pub fn read_table() -> &'static str {
    LIFTED_TABLE
}

fn _vm_core_exec_deadbeef(x: u64) -> u64 {
    if x == 0 {
        ::core::panic!("attempt to divide by zero");
    }
    x
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(1010));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            code.contains("\"attempt to divide by zero\""),
            "StringEncryptPass must leave _vm_core_exec_* panic strings untouched:\n{code}"
        );
        assert!(
            !symbols.no_shield_coupling_items.is_empty(),
            "const_lift must register lifted getters into no_shield_coupling_items"
        );
    }

    #[test]
    fn test_vault_integrity_check_has_no_255_call_blind_window() {
        let src = r#"
pub fn secret_msg() -> &'static str {
    "ALWAYS_CHECKED_SECRET_VALUE"
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(606));
        cfg.strings.vault_integrity_check = true;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("0xFFu32") && !code.contains("STATE_DIGEST_STEP"),
            "SipHash integrity check must not skip 255/256 calls:\n{code}"
        );
        assert!(
            code.contains("Acquire") && code.contains("Release"),
            "expected Acquire/Release ordering for tamper latch:\n{code}"
        );
    }

    #[test]
    fn test_string_encrypt_vault_constants_mba_and_mac_bound_keys() {
        let src = r#"
pub fn read_vault_items() -> String {
    let a = "VAULT_MBA_BOUND_ALPHA";
    let b = "VAULT_MBA_BOUND_BETA";
    format!("{a}|{b}")
}

#[obf(ephemeral)]
pub fn read_ephem() -> String {
    let e = "EPHEM_MBA_BOUND_GAMMA";
    e.to_string()
}
"#;
        for alg in [
            obf_config::StringAlgorithm::Xor,
            obf_config::StringAlgorithm::ChaCha20,
        ] {
            let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(7711));
            cfg.rename.stealth_names = false;
            cfg.strings.algorithm = alg;
            cfg.strings.vault_integrity_check = true;
            cfg.strings.vault_pool = true;
            let mut ast = parse_rust_file(src).unwrap();
            let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
            let mut mapping = MappingStore::new(cfg.general.seed);
            let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

            StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
            let code = generate_rust_code(&ast);
            assert!(code.contains("mac_bind"));
            assert!(code.contains("::core::hint::black_box"));
            let out = compile_and_run_lib_with_driver(
                &code,
                r#"println!("{}|{}", obf_str_target::read_vault_items(), obf_str_target::read_ephem());"#,
            );
            assert_eq!(
                out.trim(),
                "VAULT_MBA_BOUND_ALPHA|VAULT_MBA_BOUND_BETA|EPHEM_MBA_BOUND_GAMMA"
            );

            // Tamper a byte in the arena AND neutralize `__bad.wrapping_mul(0x5Au8)`: MAC-bound keys still garble output!
            let tampered = code.replace("__bad.wrapping_mul(0x5Au8)", "0u8");
            let corrupted = if let Some(pos) = tampered.find("pub(crate) static __RUSOB_ARENA") {
                if let Some(eq) = tampered[pos..].find("= [") {
                    let start = pos + eq + 3;
                    let comma = tampered[start..].find("u8").unwrap() + start;
                    let b: u8 = tampered[start..comma].trim().parse().unwrap();
                    format!("{}{}{}", &tampered[..start], b ^ 0x41u8, &tampered[comma..])
                } else {
                    panic!("arena elements missing");
                }
            } else {
                panic!("arena missing");
            };
            let bad_out = compile_and_run_lib_with_driver(
                &corrupted,
                r#"println!("{}|{}", obf_str_target::read_vault_items(), obf_str_target::read_ephem());"#,
            );
            assert!(
                !bad_out.contains("VAULT_MBA_BOUND_ALPHA")
                    && !bad_out.contains("EPHEM_MBA_BOUND_GAMMA"),
                "MAC-bound key derivation must garble arena decrypt even when __bad=0: {bad_out}"
            );
        }
    }

    #[test]
    fn test_string_encrypt_refs_rvalue_arrays_and_multi_arg_format_macros() {
        let src = r#"
pub fn check_all(tok: &str, needle: &str, k: i32) -> (String, &'static &'static str) {
    let r = &"SECRET_REF_LITERAL";
    let has = ["SECRET_ARR_ITEM"].contains(&needle);
    let joined = ["SECRET_JOIN_A", "SECRET_JOIN_B"].join(":");
    let f1 = format!("API_KEY_PREFIX={}", tok);
    let f2 = format!("IMPLICIT_TOKEN={tok}");
    let f3 = format!("POS_SECRET={0}|NAMED={k}", tok, k = k);
    let dbg_val = dbg!("DBG_SECRET_LITERAL");
    (format!("{r}|{has}|{joined}|{f1}|{f2}|{f3}|{dbg_val}"), r)
}
"#;
        let orig_code = generate_rust_code(&parse_rust_file(src).unwrap());
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(8822));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        for leaked in [
            "SECRET_REF_LITERAL",
            "SECRET_ARR_ITEM",
            "SECRET_JOIN_A",
            "SECRET_JOIN_B",
            "API_KEY_PREFIX=",
            "IMPLICIT_TOKEN=",
            "POS_SECRET=",
            "DBG_SECRET_LITERAL",
        ] {
            assert!(
                !code.contains(leaked),
                "plaintext `{leaked}` must be encrypted:\n{code}"
            );
        }
        let driver = r#"let (s, r) = obf_str_target::check_all("T1", "SECRET_ARR_ITEM", 9); println!("{s}|{}", *r);"#;
        let out_orig = compile_and_run_lib_with_driver(&orig_code, driver);
        let out_obf = compile_and_run_lib_with_driver(&code, driver);
        assert_eq!(out_obf.trim(), out_orig.trim());
    }

    #[test]
    fn test_ephemeral_while_async_and_post_try_ordering_and_const_lift_collisions() {
        let src = r#"
use std::sync::atomic::{AtomicUsize, Ordering};

static DEC_HITS: AtomicUsize = AtomicUsize::new(0);

#[obf(ephemeral)]
pub fn loop_cond_check(limit: &str, rounds: usize) -> usize {
    let mut n = 0usize;
    while n < rounds && n < "EPHEMERAL_WHILE_SECRET".len() && limit == "LIMIT_CONST_TOKEN" {
        n += 1;
    }
    n
}

#[obf(ephemeral)]
pub async fn async_not_hoisted(flag: bool) -> &'static str {
    let s = "ASYNC_AWAIT_SECRET_LITERAL";
    core::future::ready(()).await;
    if flag { s } else { "ASYNC_FALLBACK_LITERAL" }
}

fn may_err(fail: bool) -> Result<(), ()> {
    if fail { Err(()) } else { Ok(()) }
}

fn take_secret(s: &str) -> usize {
    DEC_HITS.fetch_add(1, Ordering::Relaxed);
    s.len()
}

#[obf(ephemeral)]
pub fn post_try(fail: bool) -> Result<usize, ()> {
    let _ = may_err(fail)?;
    Ok(take_secret("POST_TRY_SECRET_VALUE"))
}

pub fn try_in_arg(fail: bool) -> Result<usize, ()> {
    fn pair(_a: (), s: &str) -> usize {
        DEC_HITS.fetch_add(1, Ordering::Relaxed);
        s.len()
    }
    Ok(pair(may_err(fail)?, "POST_TRY_ARG_SECRET"))
}

const C_A: &str = "CONST_LIFT_ALPHA_1234";
const C_B: &str = "CONST_LIFT_BETA_1234";
const C_C: &str = "CONST_LIFT_GAMMA_1234";
pub fn read_consts() -> (&'static str, &'static str, &'static str) {
    (C_A, C_B, C_C)
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(3344));
        cfg.strings.cache_strings = false;
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let while_part = code
            .split("pub fn loop_cond_check")
            .nth(1)
            .unwrap()
            .split("pub async fn async_not_hoisted")
            .next()
            .unwrap();
        let before_while = while_part.split("while").next().unwrap();
        assert!(
            !before_while.contains("__obf_es_"),
            "while condition must NOT hoist ephemeral temp before loop:\n{while_part}"
        );

        let async_part = code
            .split("pub async fn async_not_hoisted")
            .nth(1)
            .unwrap()
            .split("fn may_err")
            .next()
            .unwrap();
        assert!(
            !async_part.contains("__obf_es_"),
            "async fn must NOT hoist ephemeral temp across .await:\n{async_part}"
        );

        let try_arg_part = code
            .split("pub fn try_in_arg")
            .nth(1)
            .unwrap()
            .split("pub fn read_consts")
            .next()
            .unwrap();
        let before_pair = try_arg_part.split("pair(").next().unwrap();
        assert!(
            !before_pair.contains("__obf_es_"),
            "arg after `?` must NOT hoist before `?`:\n{try_arg_part}"
        );
        assert!(
            code.contains("__OBF_INT_CACHE")
                && ctx.symbols.protected_names.contains("__OBF_INT_CACHE")
        );

        let out = compile_and_run_lib_with_driver(
            &code,
            r#"
            assert!(obf_str_target::post_try(true).is_err());
            assert!(obf_str_target::try_in_arg(true).is_err());
            let (a, b, c) = obf_str_target::read_consts();
            println!("{}|{}|{}|{a}|{b}|{c}", obf_str_target::loop_cond_check("LIMIT_CONST_TOKEN", 3), obf_str_target::post_try(false).unwrap(), obf_str_target::try_in_arg(false).unwrap());
            "#,
        );
        assert_eq!(
            out.trim(),
            "3|21|19|CONST_LIFT_ALPHA_1234|CONST_LIFT_BETA_1234|CONST_LIFT_GAMMA_1234"
        );
    }

    #[test]
    fn test_volatile_zeroize_no_box_leak_and_concurrent_differential_ciphers() {
        let src = r#"
const LIFTED_TOKEN: &str = "CONST_LIFT_NO_LEAK_TOKEN";

pub fn read_short() -> String {
    let a = "SHORT_SECRET_A";
    a.to_string()
}

pub fn read_medium() -> String {
    let b = "MEDIUM_SECRET_STRING_OVER_32_BYTES_LONG";
    b.to_string()
}

#[obf(ephemeral)]
pub fn read_long_ephem() -> String {
    let c = "LONG_EPHEMERAL_SECRET_OVER_64_BYTES_WITH_MULTIPLE_CHACHA_AND_ARX_BLOCKS_END";
    c.to_string()
}

pub fn read_lifted() -> &'static str {
    LIFTED_TOKEN
}
"#;
        for (alg_idx, alg) in [
            obf_config::StringAlgorithm::Xor,
            obf_config::StringAlgorithm::ChaCha20,
        ]
        .into_iter()
        .enumerate()
        {
            for seed in [101u64, 202, 303, 404] {
                let mut cfg =
                    ObfConfig::from_preset(LevelPreset::High, Some(seed + alg_idx as u64));
                cfg.strings.algorithm = alg;
                cfg.strings.vault_integrity_check = true;
                cfg.strings.vault_pool = true;
                cfg.rename.stealth_names = false;
                let mut ast = parse_rust_file(src).unwrap();
                let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
                let mut map = MappingStore::new(cfg.general.seed);
                let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/lib.rs")
                    .with_allow_unsafe_code(true);
                StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
                let code = generate_rust_code(&ast);

                assert!(
                    !code.contains("Box::leak"),
                    "const_lift must not wrap literals in redundant Box::leak:\n{code}"
                );
                assert!(
                    code.contains("write_volatile(&mut __k0") && code.contains("write_volatile(&mut __k1"),
                    "decrypt_bytes_fn must volatile-zeroize __k0/__k1 under allow_unsafe=true:\n{code}"
                );
                assert!(
                    code.contains("write_volatile(w, 0u64)") && code.contains("write_volatile(w, 0u32)"),
                    "decrypt_bytes_fn must volatile-zeroize key/state arrays under allow_unsafe=true:\n{code}"
                );

                // Run differential + 8-thread concurrency verification only on first two combinations per alg to keep suite fast.
                if seed <= 202 {
                    let driver = r#"
                    let mut handles = Vec::new();
                    for _ in 0..8 {
                        handles.push(std::thread::spawn(|| {
                            for _ in 0..8 {
                                assert_eq!(obf_str_target::read_short(), "SHORT_SECRET_A");
                                assert_eq!(obf_str_target::read_medium(), "MEDIUM_SECRET_STRING_OVER_32_BYTES_LONG");
                                assert_eq!(obf_str_target::read_long_ephem(), "LONG_EPHEMERAL_SECRET_OVER_64_BYTES_WITH_MULTIPLE_CHACHA_AND_ARX_BLOCKS_END");
                                assert_eq!(obf_str_target::read_lifted(), "CONST_LIFT_NO_LEAK_TOKEN");
                            }
                        }));
                    }
                    for h in handles {
                        h.join().unwrap();
                    }
                    println!("MT_CIPHER_OK");
                    "#;
                    let out = compile_and_run_lib_with_driver(&code, driver);
                    assert_eq!(out.trim(), "MT_CIPHER_OK");
                }
            }
        }
    }

    #[test]
    fn test_string_encrypt_ephemeral_assign_escape_and_const_ref_and_skip() {
        let src = r#"
const LEN_REF: &usize = &"SECRET_STR_LEN".len();

#[obf(skip)]
pub fn skipped_len_reader() -> usize {
    *LEN_REF
}

#[obf(ephemeral)]
pub fn escape_via_assign(flag: bool) -> usize {
    let mut out: &str = "";
    {
        let r = "INNER_EPHEMERAL_ASSIGN_SECRET";
        if flag {
            out = r;
        }
    }
    out.len()
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(888));
        cfg.strings.cache_strings = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        StringEncryptPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let driver = r#"
        assert_eq!(obf_str_target::skipped_len_reader(), 14);
        assert_eq!(obf_str_target::escape_via_assign(true), 29);
        println!("STR_REGRESS_OK");
        "#;
        let out = compile_and_run_lib_with_driver(&code, driver);
        assert_eq!(out.trim(), "STR_REGRESS_OK");
    }
}
