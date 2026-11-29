mod generator;
mod token_rewriter;
mod visitor;

pub use generator::IdentifierGenerator;

use generator::assign_new_name;
use obf_config::ObfConfig;
use obf_mapping::SymbolKind;
use obf_parser::{ObfError, ObfPass, PassContext};
use std::collections::{HashMap, HashSet};
use syn::visit_mut::VisitMut;
use visitor::RenameVisitor;

fn collect_inline_mod_names(items: &[syn::Item], out: &mut HashSet<String>) {
    for item in items {
        if let syn::Item::Mod(m) = item {
            if let Some((_, inner)) = &m.content {
                out.insert(m.ident.to_string());
                collect_inline_mod_names(inner, out);
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct RenamePass;

impl ObfPass for RenamePass {
    fn name(&self) -> &'static str {
        "rename"
    }

    fn enabled(&self, cfg: &ObfConfig) -> bool {
        cfg.rename.enabled
    }

    fn mutates_symbols(&self) -> bool {
        true
    }

    fn run(&self, file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError> {
        let mut sorted_names: Vec<String> = ctx.symbols.symbols.keys().cloned().collect();
        sorted_names.sort();

        let id_gen = IdentifierGenerator::new(ctx.config);
        let mut rename_map = HashMap::new();
        let mut type_rename_map = HashMap::new();
        let mut field_rename_map = HashMap::new();
        let mut used_names: HashSet<String> = ctx.symbols.protected_names.clone();
        let mut used_field_names: HashSet<String> = ctx.symbols.protected_fields.clone();
        for name in &sorted_names {
            if name.starts_with('_') || ctx.symbols.is_protected(name) {
                used_names.insert(name.clone());
            }
        }
        for name in ctx.symbols.field_symbols.keys() {
            if name.starts_with('_') || ctx.symbols.is_field_protected(name) {
                used_field_names.insert(name.clone());
            }
        }
        let current_file = ctx.current_file.clone();

        for name in sorted_names {
            let protected = ctx.symbols.is_protected(&name);
            if let Some((kind, new_name)) = assign_new_name(
                &name,
                &mut ctx.symbols.symbols,
                protected,
                &id_gen,
                ctx.mapping,
                &mut ctx.rng,
                &current_file,
                &mut used_names,
            ) {
                match kind {
                    SymbolKind::Struct | SymbolKind::Enum => {
                        type_rename_map.insert(name, new_name);
                    }
                    _ => {
                        rename_map.insert(name, new_name);
                    }
                }
            }
        }

        let mut sorted_field_names: Vec<String> =
            ctx.symbols.field_symbols.keys().cloned().collect();
        sorted_field_names.sort();
        for name in sorted_field_names {
            let protected = ctx.symbols.is_field_protected(&name);
            if let Some((_, new_name)) = assign_new_name(
                &name,
                &mut ctx.symbols.field_symbols,
                protected,
                &id_gen,
                ctx.mapping,
                &mut ctx.rng,
                &current_file,
                &mut used_field_names,
            ) {
                field_rename_map.insert(name, new_name);
            }
        }

        let mut inline_mod_names = HashSet::new();
        collect_inline_mod_names(&file.items, &mut inline_mod_names);

        let mut skip_item_bodies: HashSet<String> = ctx.symbols.no_shield_coupling_items.clone();
        skip_item_bodies.extend(ctx.symbols.vm_exec_fns.iter().cloned());

        let mut visitor = RenameVisitor {
            rename_map: &rename_map,
            type_rename_map: &type_rename_map,
            field_rename_map: &field_rename_map,
            inline_mod_names: &inline_mod_names,
            skip_item_bodies: &skip_item_bodies,
        };
        visitor.visit_file_mut(file);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obf_codegen::generate_rust_code;
    use obf_config::{LevelPreset, NameGeneratorStyle};
    use obf_mapping::{MappingStore, SymbolKind};
    use obf_parser::{parse_rust_file, resolve_symbols};

    #[test]
    fn test_rename_pass_renames_private_and_preserves_pub_and_keep() {
        let src = r#"
pub fn compute_total(input_val: i32) -> i32 {
    let multiplier = secret_factor(input_val);
    multiplier + 1
}

fn secret_factor(raw_num: i32) -> i32 {
    raw_num * 2
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(42));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        RenamePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(code.contains("pub fn compute_total"));
        assert!(!code.contains("fn secret_factor"));
        assert!(!code.contains("let multiplier"));
        assert!(code.contains("_obf_"));
        assert!(mapping
            .entries()
            .iter()
            .any(|e| e.old_name == "secret_factor"));
    }

    #[test]
    fn test_rename_pass_reuses_incremental_mapping() {
        let src = "fn secret_factor(x: i32) -> i32 { x + 1 }";
        let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(42));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        mapping.record(
            "secret_factor",
            "_obf_fixed999",
            SymbolKind::Fn,
            "src/lib.rs",
            1,
        );
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        RenamePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(code.contains("fn _obf_fixed999"));
    }

    #[test]
    fn test_all_four_name_generator_styles() {
        let src = "fn inner_calc(val: i32) -> i32 { val * 3 }";
        for style in [
            NameGeneratorStyle::Hex,
            NameGeneratorStyle::Base52,
            NameGeneratorStyle::ShuffledBase52,
            NameGeneratorStyle::Dictionary,
        ] {
            let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(2026));
            cfg.rename.style = style;
            cfg.rename.prefix = "_rs_".to_string();
            let mut ast = parse_rust_file(src).unwrap();
            let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
            let mut mapping = MappingStore::new(cfg.general.seed);
            let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

            RenamePass.run(&mut ast, &mut ctx).unwrap();
            let code = generate_rust_code(&ast);
            assert!(code.contains("fn _rs_"));
            assert!(!code.contains("inner_calc"));
        }
    }

    #[test]
    fn test_rename_pass_does_not_corrupt_method_calls_matching_local_var_names() {
        let src = r#"
pub fn check_path(p: &std::path::Path, items: &[i32]) -> usize {
    let file_name = p.file_name().is_some();
    let count = items.iter().count();
    if file_name { count } else { 0 }
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(42));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        RenamePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            code.contains(".file_name()"),
            "Method call .file_name() must not be renamed"
        );
        assert!(
            code.contains(".count()"),
            "Method call .count() must not be renamed"
        );
        assert!(
            !code.contains("let file_name"),
            "Local var file_name should be renamed"
        );
        assert!(
            !code.contains("let count"),
            "Local var count should be renamed"
        );
    }

    fn compile_and_run_rename_bin(src: &str, name: &str) -> String {
        let dir =
            std::env::temp_dir().join(format!("rusob_rename_test_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rs_path = dir.join("main.rs");
        let bin_path = dir.join("main_bin");
        std::fs::write(&rs_path, src).unwrap();

        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "rustc failed for {name}:\n{}\n--- src ---\n{src}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(run.status.success(), "binary failed for {name}");
        String::from_utf8_lossy(&run.stdout).to_string()
    }

    #[test]
    fn test_stealth_names_deterministic_and_no_obf_prefixes() {
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(7777));
        cfg.rename.stealth_names = true;
        cfg.rename.scope = obf_config::RenameScope::CrateInternal;
        let guard_name = obf_parser::runtime_guard_ident_for(7777, "src/main.rs", true);

        let src = format!(
            r#"
#[inline(never)]
pub(crate) fn {guard_name}() -> u64 {{
    0
}}

pub(crate) struct SecretState {{
    pub(crate) hidden_val: i32,
}}

pub(crate) enum SecretMode {{
    FastTrack,
    SlowTrack(i32),
}}

fn helper_calc(raw_num: i32) -> i32 {{
    let acc = raw_num + 10;
    acc * 2
}}

pub fn entry(x: i32) -> i32 {{
    let st = SecretState {{ hidden_val: helper_calc(x) }};
    let mode = if x > 0 {{ SecretMode::FastTrack }} else {{ SecretMode::SlowTrack(1) }};
    match mode {{
        SecretMode::FastTrack => st.hidden_val + ({guard_name}() as i32),
        SecretMode::SlowTrack(v) => st.hidden_val + v,
    }}
}}

fn main() {{
    println!("{{}}:{{}}", entry(5), entry(-2));
}}
"#
        );

        let mut ast1 = parse_rust_file(&src).unwrap();
        let mut syms1 =
            obf_parser::resolve_symbols_with_scope(&ast1, &cfg.rename.keep, cfg.rename.scope);
        let mut map1 = MappingStore::new(cfg.general.seed);
        let mut ctx1 = PassContext::new(&cfg, &mut syms1, &mut map1, "src/main.rs");
        RenamePass.run(&mut ast1, &mut ctx1).unwrap();
        let code1 = generate_rust_code(&ast1);

        let mut ast2 = parse_rust_file(&src).unwrap();
        let mut syms2 =
            obf_parser::resolve_symbols_with_scope(&ast2, &cfg.rename.keep, cfg.rename.scope);
        let mut map2 = MappingStore::new(cfg.general.seed);
        let mut ctx2 = PassContext::new(&cfg, &mut syms2, &mut map2, "src/main.rs");
        RenamePass.run(&mut ast2, &mut ctx2).unwrap();
        let code2 = generate_rust_code(&ast2);
        assert_eq!(code1, code2, "stealth renaming must be deterministic");

        // Zero _obf_ / __obf_ markers and stealth guard preserved verbatim
        assert!(
            !code1.contains("_obf_"),
            "stealth mode must omit _obf_:\n{code1}"
        );
        assert!(
            !code1.contains("__obf_"),
            "stealth mode must omit __obf_:\n{code1}"
        );
        assert!(code1.contains(&format!("fn {guard_name}(")));
        assert!(!code1.contains("SecretState"));
        assert!(!code1.contains("SecretMode"));
        assert!(!code1.contains("hidden_val"));
        assert!(!code1.contains("helper_calc"));

        for entry in map1.entries() {
            match entry.kind {
                SymbolKind::Struct | SymbolKind::Enum => {
                    assert!(
                        entry
                            .new_name
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_uppercase())
                            && !entry.new_name.contains('_'),
                        "expected PascalCase without underscore for {:?}: {}",
                        entry.kind,
                        entry.new_name
                    );
                }
                _ => {
                    assert!(
                        entry
                            .new_name
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_lowercase())
                            && entry.new_name.contains('_'),
                        "expected snake_case_<4hex> for {:?}: {}",
                        entry.kind,
                        entry.new_name
                    );
                }
            }
        }

        let out = compile_and_run_rename_bin(&code1, "stealth_names");
        assert_eq!(out.trim(), "30:17");
    }

    #[test]
    fn test_crate_internal_renames_traits_impls_bounds_and_inline_mods() {
        let src = r#"
pub(crate) trait InternalEncoder {
    fn encode_unit(&self, v: i32) -> i32;
}

pub trait PublicApi {
    fn api_val(&self) -> i32;
}

pub(crate) struct CodecBox {
    pub(crate) factor: i32,
}

impl InternalEncoder for CodecBox {
    fn encode_unit(&self, v: i32) -> i32 {
        v * self.factor
    }
}

impl PublicApi for CodecBox {
    fn api_val(&self) -> i32 {
        self.factor
    }
}

impl std::fmt::Display for CodecBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let fac = self.factor;
        write!(f, "Codec({})", fac)
    }
}

pub(crate) mod internal_helpers {
    pub(crate) fn mix_value(x: i32) -> i32 {
        internal_leaf(x) + 4
    }

    fn internal_leaf(y: i32) -> i32 {
        y * 3
    }
}

fn run_with_bound<T: InternalEncoder>(item: &T, v: i32) -> i32 {
    item.encode_unit(v)
}

fn run_dyn(item: &dyn InternalEncoder, v: i32) -> i32 {
    item.encode_unit(v)
}

pub fn entry() -> i32 {
    let b = CodecBox { factor: 5 };
    run_with_bound(&b, 2) + run_dyn(&b, 3) + internal_helpers::mix_value(4) + b.api_val()
}

fn main() {
    let b = CodecBox { factor: 5 };
    println!("{}:{}", entry(), b);
}
"#;

        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(8888));
        cfg.rename.scope = obf_config::RenameScope::CrateInternal;
        cfg.rename.stealth_names = true;

        let mut ast = parse_rust_file(src).unwrap();
        let mut syms =
            obf_parser::resolve_symbols_with_scope(&ast, &cfg.rename.keep, cfg.rename.scope);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/main.rs");

        RenamePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            !code.contains("InternalEncoder"),
            "CrateInternal trait should rename:\n{code}"
        );
        assert!(
            !code.contains("CodecBox"),
            "CrateInternal struct should rename:\n{code}"
        );
        assert!(
            !code.contains("internal_helpers"),
            "CrateInternal inline mod should rename:\n{code}"
        );
        assert!(
            !code.contains("internal_leaf"),
            "private fn inside inline mod should rename:\n{code}"
        );
        assert!(
            !code.contains("factor"),
            "pub(crate) field should rename:\n{code}"
        );
        assert!(code.contains("pub trait PublicApi"));
        assert!(code.contains("pub fn entry"));
        assert!(code.contains("std::fmt::Display"));
        assert!(
            code.contains("mix_value"),
            "qualified tail stays protected per resolver"
        );

        let out = compile_and_run_rename_bin(&code, "crate_internal");
        assert_eq!(out.trim(), "46:Codec(5)");
    }

    #[test]
    fn test_rename_macro_fields_dot_and_struct_literal() {
        let src = r#"
struct SecretRec {
    secret_field: i32,
}

fn build(secret_val: i32) -> i32 {
    let items = vec![SecretRec { secret_field: secret_val }];
    let typed_check: i32 = 42;
    assert_eq!(items[0].secret_field, typed_check);
    items[0].secret_field
}

fn main() {
    println!("{}", build(42));
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(1234));
        let mut ast = parse_rust_file(src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/main.rs");

        RenamePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("secret_field"),
            "private struct field in macro dot access & struct literal must rename:\n{code}"
        );
        assert!(
            code.contains(": i32 = 42;"),
            "type annotation in normal let statement must stay untouched:\n{code}"
        );
        let out = compile_and_run_rename_bin(&code, "macro_fields");
        assert_eq!(out.trim(), "42");
    }

    #[test]
    fn test_rename_private_type_alias_and_union_compile_and_run() {
        let src = r#"
type SecretPair = (i32, i32);
type Wrapped<T> = (T, i32);

mod hidden_reexports {
    pub type ReexportedAlias = u64;
}
pub use hidden_reexports::ReexportedAlias;

#[repr(C)]
union BitOverlay {
    signed_val: i32,
    raw_bits: u32,
}

pub fn check_types_and_unions(v: i32, w: ReexportedAlias) -> (i32, u32, u64) {
    let pair: SecretPair = (v, v + 5);
    let wrapped: Wrapped<i32> = (pair.0 + pair.1, 3);
    let u = BitOverlay {
        signed_val: wrapped.0 - wrapped.1,
    };
    let raw = unsafe { u.raw_bits };
    let sv = unsafe { u.signed_val };
    (sv, raw, w)
}

fn main() {
    let (sv, raw, w) = check_types_and_unions(-10, 77);
    println!("{sv}|{raw}|{w}");
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(4321));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/main.rs");

        RenamePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        for priv_name in [
            "SecretPair",
            "Wrapped",
            "BitOverlay",
            "signed_val",
            "raw_bits",
        ] {
            assert!(
                !code.contains(priv_name),
                "private type/union symbol `{priv_name}` must be renamed everywhere:\n{code}"
            );
        }
        assert!(
            code.contains("ReexportedAlias"),
            "pub use re-exported type alias must stay protected:\n{code}"
        );

        let out = compile_and_run_rename_bin(&code, "type_alias_union");
        assert_eq!(out.trim(), "-18|4294967278|77");
    }

    #[test]
    fn test_apply_mapping_uses_scoped_lookup_and_avoids_collisions() {
        let mut prev_map = MappingStore::new(77);
        prev_map.record("helper", "_obf_file_a", SymbolKind::Fn, "src/a.rs", 1);
        prev_map.record("helper", "_obf_file_b", SymbolKind::Fn, "src/b.rs", 1);
        prev_map.record("collide_fn", "public_api", SymbolKind::Fn, "src/b.rs", 2);

        let src = r#"
pub fn public_api() -> i32 { helper() + collide_fn() }
fn helper() -> i32 { 20 }
fn collide_fn() -> i32 { 22 }
fn main() { println!("{}", public_api()); }
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(77));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::from_json(&prev_map.to_json().unwrap()).unwrap();
        let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/b.rs");

        RenamePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            code.contains("_obf_file_b"),
            "scoped --apply-mapping must choose src/b.rs entry:\n{code}"
        );
        assert!(
            !code.contains("_obf_file_a"),
            "must not pull src/a.rs mapping into src/b.rs:\n{code}"
        );
        // `collide_fn` had mapped target `public_api` which collides with a protected symbol;
        // RenamePass must assign a fresh unique name instead of emitting duplicate `fn public_api`.
        let out = compile_and_run_rename_bin(&code, "scoped_apply_mapping_collision");
        assert_eq!(out.trim(), "42");
    }

    #[test]
    fn test_rename_inline_mod_named_test_and_matches_mut_field_pattern() {
        let src = r#"
mod test {
    pub fn helper(v: i32) -> i32 {
        v + 5
    }
}

struct Pair {
    val: i32,
}

pub fn check(p: Pair) -> i32 {
    let mut out = test::helper(10);
    if matches!(p, Pair { mut val } if val > 0) {
        out += p.val;
    }
    assert!(out > 0, "sum={out}");
    out
}

fn main() {
    println!("{}", check(Pair { val: 7 }));
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(5151));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/main.rs");

        RenamePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let out = compile_and_run_rename_bin(&code, "inline_mod_test_matches_mut");
        assert_eq!(out.trim(), "22");
    }

    #[test]
    fn test_identifier_generator_styles_use_mix64_avalanche() {
        for style in [
            obf_config::NameGeneratorStyle::Hex,
            obf_config::NameGeneratorStyle::Base52,
            obf_config::NameGeneratorStyle::ShuffledBase52,
            obf_config::NameGeneratorStyle::Dictionary,
        ] {
            let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(1234));
            cfg.rename.style = style;
            cfg.rename.stealth_names = false;
            cfg.rename.prefix = "_m_".to_string();
            let gen = IdentifierGenerator::new(&cfg);
            let a0 = gen.generate("a0");
            let a1 = gen.generate("a1");
            let a2 = gen.generate("a2");
            assert_ne!(a0, a1);
            assert_ne!(a1, a2);
            assert_ne!(a0, a2);
            if style == obf_config::NameGeneratorStyle::Hex {
                let h0 = u32::from_str_radix(a0.trim_start_matches("_m_"), 16).unwrap();
                let h1 = u32::from_str_radix(a1.trim_start_matches("_m_"), 16).unwrap();
                assert!(
                    (h0 ^ h1).count_ones() >= 8,
                    "expected mix64 avalanche between a0={a0} and a1={a1}"
                );
            }
        }
    }

    #[test]
    fn test_rename_preserves_if_match_braces_and_compile_time_macros() {
        let src = r#"
struct GenericBox<T> {
    val: T,
}

macro_rules! pick_val {
    (secret => $e:expr) => {
        $e
    };
}

fn compute(flag: bool, k: i32, secret: i32, unix: bool) -> (Vec<i32>, i32, bool, &'static str, i32) {
    const FLAG: bool = true;
    let v1 = vec![if flag { secret } else { 0 }];
    let v2 = vec![if !FLAG { 0 } else { secret }];
    assert_eq!(match k { 0 => { secret }, _ => 0 }, secret);
    let gb = match k {
        0 => GenericBox::<i32> { val: secret },
        _ => GenericBox { val: 0 },
    };
    let is_unix = cfg!(unix) && unix;
    let tag = stringify!(secret);
    let picked = pick_val!(secret => v2[0] + gb.val);
    (v1, picked, is_unix, tag, k)
}

fn main() {
    let (v1, picked, is_unix, tag, _) = compute(true, 0, 21, true);
    println!("{}|{}|{}|{}", v1[0], picked, is_unix, tag);
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(9090));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/main.rs");

        RenamePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            code.contains("cfg!(unix)") && code.contains("stringify!(secret)"),
            "compile-time macros must not have their tokens renamed:\n{code}"
        );
        let out = compile_and_run_rename_bin(&code, "macro_if_match_cfg_stringify");
        assert_eq!(out.trim(), format!("21|42|{}|secret", cfg!(unix)));
    }

    #[test]
    fn test_rename_format_slots_width_capture_and_qself_trait_path() {
        let src = r#"
mod inner {
    pub trait InternalEncoder {
        fn encode_unit(&self, v: i32) -> i32;
    }
}

struct CodecBox(i32);

impl inner::InternalEncoder for CodecBox {
    fn encode_unit(&self, v: i32) -> i32 {
        self.0 + v
    }
}

fn format_and_check(secret: &str, width: usize) -> String {
    assert_eq!(secret, "{secret}");
    let val = <CodecBox as self::inner::InternalEncoder>::encode_unit(&CodecBox(40), 2);
    format!("{val:width$}")
}

fn main() {
    println!("{}", format_and_check("{secret}", 4));
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(1010));
        cfg.rename.stealth_names = false;
        cfg.rename.scope = obf_config::RenameScope::CrateInternal;
        let mut ast = parse_rust_file(src).unwrap();
        let mut syms =
            obf_parser::resolve_symbols_with_scope(&ast, &cfg.rename.keep, cfg.rename.scope);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/main.rs");

        RenamePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let out = compile_and_run_rename_bin(&code, "qself_width_assert_eq");
        assert_eq!(out.trim_end_matches(['\r', '\n']), "  42");
    }
}
