//! Rust AST parsing, visibility-aware symbol resolution, and pass context traits for Rusob.
//!
//! Exposes [`parse_rust_file`], [`resolve_symbols`], [`SymbolTable`], guard naming contracts,
//! and the [`ObfPass`] / [`PassContext`] abstractions shared across all transformation passes.

pub mod ast_utils;
pub mod error;
pub mod guard_contract;
pub mod pass;
pub mod resolver;
pub mod symbol_table;

pub use ast_utils::{
    attrs_forbid_lint, collect_pat_idents, ensure_allow_lint, extract_format_captured_idents,
    file_forbids_unsafe, file_has_no_std, file_has_obf_flag, has_obf_flag, is_diverging_macro,
    mix64, odd_inverse, parse_rust_file,
};
pub use error::{ObfError, ParseError};
pub use guard_contract::{
    is_reserved_obf_ident, is_runtime_guard_or_reserved, is_stealth_guard_ident, is_test_ctx_attrs,
    is_valid_guard_ident_in_file, item_impl_type_ident, runtime_guard_ident,
    runtime_guard_ident_for,
};
pub use pass::{CrateContext, ObfPass, PassContext};
pub use resolver::{
    collect_excluded_file_references, collect_static_param_fns, pat_mentions_static,
    resolve_symbols, resolve_symbols_with_scope, sig_has_static_param, type_mentions_static,
};
pub use symbol_table::{SymbolInfo, SymbolTable};

#[cfg(test)]
mod tests {
    use super::*;
    use syn::Item;

    #[test]
    fn test_resolve_protects_pub_no_mangle_extern_main_and_keep() {
        let src = r#"
pub fn public_api(x: i32) -> i32 {
    internal_helper(x)
}

fn internal_helper(secret_arg: i32) -> i32 {
    let local_temp = secret_arg + 1;
    local_temp
}

#[no_mangle]
fn ffi_callback() {}

extern "C" fn c_abi_fn() {}

struct PrivateStruct {
    pub exposed_field: i32,
    secret_field: i32,
}

fn kept_by_config() {}

fn main() {
    let _ = public_api(10);
}
"#;
        let ast = parse_rust_file(src).unwrap();
        let table = resolve_symbols(&ast, &["kept_by_config".to_string()]);

        assert!(table.is_protected("public_api"));
        assert!(table.is_protected("ffi_callback"));
        assert!(table.is_protected("c_abi_fn"));
        assert!(table.is_field_protected("exposed_field"));
        assert!(table.is_protected("kept_by_config"));
        assert!(table.is_protected("main"));

        assert!(!table.is_protected("internal_helper"));
        assert!(table.symbols.contains_key("internal_helper"));
        assert!(!table.is_protected("PrivateStruct"));
        assert!(table.symbols.contains_key("PrivateStruct"));
        assert!(!table.is_field_protected("secret_field"));
        assert!(table.field_symbols.contains_key("secret_field"));
    }

    #[test]
    fn test_rename_scope_crate_internal_allows_pub_crate_and_crlf_normalized() {
        let src = "pub(crate) fn crate_helper() -> &'static str {\r\n    r#\"line1\r\nline2\"#\r\n}\r\npub fn real_pub() {}\n";
        let ast = parse_rust_file(src).unwrap();
        if let Item::Fn(f) = &ast.items[0] {
            if let syn::Stmt::Expr(syn::Expr::Lit(lit), _) = &f.block.stmts[0] {
                if let syn::Lit::Str(s) = &lit.lit {
                    assert!(
                        !s.value().contains('\r'),
                        "CRLF must be normalized to LF during parse"
                    );
                }
            }
        }

        let table_priv = resolve_symbols_with_scope(&ast, &[], obf_config::RenameScope::Private);
        assert!(table_priv.is_protected("crate_helper"));
        assert!(table_priv.is_protected("real_pub"));

        let table_internal =
            resolve_symbols_with_scope(&ast, &[], obf_config::RenameScope::CrateInternal);
        assert!(!table_internal.is_protected("crate_helper"));
        assert!(table_internal.is_protected("real_pub"));
    }

    #[test]
    fn test_resolve_protects_format_string_captured_identifiers() {
        let src = r#"
fn format_msg(forms: usize, normal_arg: usize) -> String {
    let other = normal_arg + 1;
    format!("expected {forms} plural forms, got {other:?}")
}
"#;
        let ast = parse_rust_file(src).unwrap();
        let table = resolve_symbols(&ast, &[]);
        assert!(table.is_protected("forms"));
        assert!(table.is_protected("other"));
        assert!(!table.is_protected("normal_arg"));
    }

    #[test]
    fn test_resolve_allows_var_and_param_with_same_name() {
        let src = r#"
fn f1(spec: i32) -> i32 {
    spec + 1
}
fn f2() -> i32 {
    let spec = 42;
    spec
}
"#;
        let ast = parse_rust_file(src).unwrap();
        let table = resolve_symbols(&ast, &[]);
        assert!(!table.is_protected("spec"));
    }

    #[test]
    fn test_runtime_guard_contract_detection() {
        let g1 = runtime_guard_ident(42, "src/lib.rs");
        let g2 = runtime_guard_ident(42, "src/main.rs");
        let g3 = runtime_guard_ident(43, "src/lib.rs");
        assert!(g1.starts_with("__obf_env_shield_"));
        assert_eq!(g1.len(), "__obf_env_shield_".len() + 8);
        assert_ne!(g1, g2);
        assert_ne!(g1, g3);

        let ast = parse_rust_file(&format!("pub(crate) fn {g1}() -> u64 {{ 0u64 }}")).unwrap();
        assert!(is_valid_guard_ident_in_file(&ast, &g1));

        let bad_ret = parse_rust_file(&format!("pub(crate) fn {g1}() -> i32 {{ 0 }}")).unwrap();
        assert!(!is_valid_guard_ident_in_file(&bad_ret, &g1));

        let bad_args =
            parse_rust_file(&format!("pub(crate) fn {g1}(x: u64) -> u64 {{ x }}")).unwrap();
        assert!(!is_valid_guard_ident_in_file(&bad_args, &g1));

        let nested = parse_rust_file(&format!(
            "mod inner {{ pub(crate) fn {g1}() -> u64 {{ 0 }} }}"
        ))
        .unwrap();
        assert!(!is_valid_guard_ident_in_file(&nested, &g1));
    }

    #[test]
    fn test_is_test_ctx_attrs_and_new_obf_flags() {
        let ast = parse_rust_file(
            r#"
#[test]
fn unit_test() {}

#[cfg(test)]
mod tests {}

#[cfg(not(test))]
fn prod_fn() {}

#[obf(fast, ephemeral, no_string_cache, no_shield_coupling)]
fn hot_fn() {}
"#,
        )
        .unwrap();

        let Item::Fn(unit_fn) = &ast.items[0] else {
            panic!("expected fn");
        };
        assert!(is_test_ctx_attrs(&unit_fn.attrs));

        let Item::Mod(test_mod) = &ast.items[1] else {
            panic!("expected mod");
        };
        assert!(is_test_ctx_attrs(&test_mod.attrs));

        let Item::Fn(prod_fn) = &ast.items[2] else {
            panic!("expected fn");
        };
        assert!(!is_test_ctx_attrs(&prod_fn.attrs));

        let Item::Fn(hot_fn) = &ast.items[3] else {
            panic!("expected fn");
        };
        assert!(!is_test_ctx_attrs(&hot_fn.attrs));
        assert!(has_obf_flag(&hot_fn.attrs, "fast"));
        assert!(has_obf_flag(&hot_fn.attrs, "ephemeral"));
        assert!(has_obf_flag(&hot_fn.attrs, "no_string_cache"));
        assert!(has_obf_flag(&hot_fn.attrs, "no_shield_coupling"));
    }

    #[test]
    fn test_protects_reserved_obf_and_rusob_prefixes() {
        let src = r#"
static __RUSOB_ARENA: [u8; 4] = [1, 2, 3, 4];
fn __obf_env_shield_00000001() -> u64 {
    let __obf_canary_0 = "secret";
    0
}
fn normal_private(normal_param: u64) -> u64 {
    let normal_local = normal_param + 1;
    normal_local
}
"#;
        let ast = parse_rust_file(src).unwrap();
        let table = resolve_symbols(&ast, &[]);
        assert!(table.is_protected("__RUSOB_ARENA"));
        assert!(table.is_protected("__obf_env_shield_00000001"));
        assert!(table.is_protected("__obf_canary_0"));
        assert!(table.is_protected("__obf_anything_unregistered"));
        assert!(table.is_protected("__RUSOB_UNREGISTERED"));
        assert!(table.is_field_protected("__obf_internal_field"));
        assert!(!table.is_protected("normal_private"));
        assert!(!table.is_protected("normal_param"));
        assert!(!table.is_protected("normal_local"));
    }

    #[test]
    fn test_stealth_runtime_guard_ident_contract() {
        let classic = runtime_guard_ident_for(42, "src/lib.rs", false);
        assert_eq!(classic, runtime_guard_ident(42, "src/lib.rs"));
        assert!(classic.starts_with("__obf_env_shield_"));

        let s1 = runtime_guard_ident_for(42, "src/lib.rs", true);
        let s1_again = runtime_guard_ident_for(42, "src/lib.rs", true);
        let s2 = runtime_guard_ident_for(42, "src/main.rs", true);
        let s3 = runtime_guard_ident_for(43, "src/lib.rs", true);
        assert_eq!(s1, s1_again);
        assert_ne!(s1, s2);
        assert_ne!(s1, s3);

        for cand in [&s1, &s2, &s3] {
            assert!(!cand.starts_with("_obf_"));
            assert!(!cand.starts_with("__obf_"));
            let parts: Vec<&str> = cand.split('_').collect();
            assert_eq!(parts.len(), 4, "expected 3-token+hex4 stealth name: {cand}");
            assert!(parts[0].chars().all(|c| c.is_ascii_lowercase()));
            assert!(parts[1].chars().all(|c| c.is_ascii_lowercase()));
            assert!(parts[2].chars().all(|c| c.is_ascii_lowercase()));
            assert_eq!(parts[3].len(), 4);
            assert!(parts[3].chars().all(|c| c.is_ascii_hexdigit()));
        }

        // Verify distinctness across a 64-file sweep
        let unique: std::collections::HashSet<String> = (0..64)
            .map(|i| runtime_guard_ident_for(9999, &format!("src/mod_{i}.rs"), true))
            .collect();
        assert!(unique.len() >= 60);

        assert!(is_runtime_guard_or_reserved(&s1, 42, "src/lib.rs", true));
        assert!(is_runtime_guard_or_reserved(
            "__obf_custom",
            42,
            "src/lib.rs",
            true
        ));
        assert!(!is_runtime_guard_or_reserved(
            "normal_user_fn",
            42,
            "src/lib.rs",
            true
        ));

        let ast = parse_rust_file(&format!("pub(crate) fn {s1}() -> u64 {{ 0u64 }}")).unwrap();
        assert!(is_valid_guard_ident_in_file(&ast, &s1));
    }

    #[test]
    fn test_crate_internal_resolution_allows_pub_crate_items_and_preserves_safety() {
        let src = r#"
use std::fmt;

mod external_mod_file;

pub fn public_entrypoint(v: i32) -> i32 {
    crate_fn(v)
}

pub struct PublicApiStruct {
    pub public_field: i32,
}

pub trait PublicApiTrait {
    fn api_method(&self) -> i32;
}

pub(crate) fn crate_fn(x: i32) -> i32 {
    x + CRATE_LIMIT
}

pub(crate) struct CrateEngine {
    pub(crate) weight: i32,
    pub exposed_tag: i32,
}

pub(crate) enum CrateMode {
    Fast,
    Strict,
}

pub(crate) const CRATE_LIMIT: i32 = 99;

pub(crate) trait CratePolicy {
    fn score(&self) -> i32;
}

pub(crate) mod crate_inline_mod {
    pub fn inner_effective_crate_fn() -> i32 {
        7
    }
    pub(crate) const INNER_CRATE_CONST: i32 = 3;
}

impl CratePolicy for CrateEngine {
    fn score(&self) -> i32 {
        self.weight
    }
}

impl fmt::Display for CrateEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.weight)
    }
}

#[no_mangle]
pub(crate) extern "C" fn abi_crate_hook() {}

#[obf(skip)]
pub(crate) fn skipped_crate_fn() {}
"#;
        let ast = parse_rust_file(src).unwrap();

        let priv_tbl = resolve_symbols_with_scope(&ast, &[], obf_config::RenameScope::Private);
        assert!(priv_tbl.is_protected("crate_fn"));
        assert!(priv_tbl.is_protected("CrateEngine"));
        assert!(priv_tbl.is_protected("CrateMode"));
        assert!(priv_tbl.is_protected("CRATE_LIMIT"));
        assert!(priv_tbl.is_protected("CratePolicy"));
        assert!(priv_tbl.is_protected("crate_inline_mod"));
        assert!(priv_tbl.is_protected("inner_effective_crate_fn"));

        let crate_tbl =
            resolve_symbols_with_scope(&ast, &[], obf_config::RenameScope::CrateInternal);
        // All pub(crate) items and items inside pub(crate) inline mod are renameable
        assert!(!crate_tbl.is_protected("crate_fn"));
        assert!(crate_tbl.symbols.contains_key("crate_fn"));
        assert!(!crate_tbl.is_protected("CrateEngine"));
        // File declares `mod external_mod_file;`, so struct fields stay protected for cross-file safety
        assert!(crate_tbl.is_field_protected("weight"));
        assert!(!crate_tbl.is_protected("CrateMode"));
        assert!(!crate_tbl.is_protected("CRATE_LIMIT"));
        assert!(!crate_tbl.is_protected("CratePolicy"));
        assert!(!crate_tbl.is_protected("crate_inline_mod"));
        assert!(!crate_tbl.is_protected("inner_effective_crate_fn"));
        assert!(!crate_tbl.is_protected("INNER_CRATE_CONST"));

        // Preserved safety rules: public API, external mod file, exposed fields, std/trait impls, #[no_mangle], #[obf(skip)], imports
        assert!(crate_tbl.is_protected("public_entrypoint"));
        assert!(crate_tbl.is_protected("PublicApiStruct"));
        assert!(crate_tbl.is_field_protected("public_field"));
        assert!(crate_tbl.is_protected("PublicApiTrait"));
        assert!(crate_tbl.is_protected("external_mod_file"));
        assert!(crate_tbl.is_field_protected("exposed_tag"));
        assert!(crate_tbl.is_protected("abi_crate_hook"));
        assert!(crate_tbl.is_protected("skipped_crate_fn"));
        assert!(crate_tbl.is_protected("fmt"));
        assert!(crate_tbl.is_protected("Display"));

        // Without external child modules, pub(crate) struct fields rename while pub fields stay protected
        let single_mod_src = r#"
pub(crate) struct SingleModState {
    pub(crate) internal_count: i32,
    pub exposed_count: i32,
}
pub(crate) mod qualified_mod {
    pub(crate) fn qualified_target() -> i32 { 1 }
    pub(crate) fn unqualified_target() -> i32 { qualified_target() }
}
pub fn call_qualified() -> i32 {
    qualified_mod::qualified_target()
}
"#;
        let single_ast = parse_rust_file(single_mod_src).unwrap();
        let single_tbl =
            resolve_symbols_with_scope(&single_ast, &[], obf_config::RenameScope::CrateInternal);
        assert!(!single_tbl.is_protected("SingleModState"));
        assert!(!single_tbl.is_field_protected("internal_count"));
        assert!(single_tbl.is_field_protected("exposed_count"));
        assert!(single_tbl.is_protected("qualified_target"));
        assert!(!single_tbl.is_protected("unqualified_target"));
    }

    #[test]
    fn test_crate_internal_protects_cross_file_imported_tails_and_external_fields() {
        let caller_src = r#"
pub(crate) mod user;
use crate::{emf, wmf};

pub fn check_all(ext: crate::fallback_data::SysFallback) -> bool {
    let a = emf::is_emf();
    let b = wmf::is_wmf();
    let u = user::UserFonts::from_sys();
    let ok = !ext.tried.is_empty();
    let _ = crate::fallback_data::SysFallback { tried: Vec::new() };
    a && b && u && ok
}
"#;
        let ast = parse_rust_file(caller_src).unwrap();
        let tbl = resolve_symbols_with_scope(&ast, &[], obf_config::RenameScope::CrateInternal);
        assert!(tbl.cross_file_protected.contains("is_emf"));
        assert!(tbl.cross_file_protected.contains("is_wmf"));
        assert!(tbl.cross_file_protected.contains("UserFonts"));
        assert!(tbl.is_field_protected("tried"));
    }

    #[test]
    fn test_crate_internal_protects_self_use_group_and_serde_with_attrs() {
        let src = r#"
use crate::geom::{self, ArcKind};

#[derive(serde::Serialize)]
pub(crate) struct Doc {
    #[serde(skip_serializing_if = "BTreeMap::is_empty", with = "byte_store")]
    pub(crate) media: std::collections::BTreeMap<String, Vec<u8>>,
}

pub(crate) fn run() -> u32 {
    let _k: Option<ArcKind> = None;
    geom::arc_shape()
}
"#;
        let ast = parse_rust_file(src).unwrap();
        let tbl = resolve_symbols_with_scope(&ast, &[], obf_config::RenameScope::CrateInternal);
        assert!(tbl.cross_file_protected.contains("geom"));
        assert!(tbl.cross_file_protected.contains("arc_shape"));
        assert!(tbl.cross_file_protected.contains("byte_store"));
        assert!(tbl.cross_file_protected.contains("serialize"));
        assert!(tbl.cross_file_protected.contains("deserialize"));
        assert!(tbl.protected_names.contains("serialize"));
        assert!(tbl.protected_names.contains("deserialize"));
    }

    #[test]
    fn test_collect_excluded_file_references_protects_imports_paths_fields_and_macros() {
        let excluded_src = r#"
use crate::crypt::{F_OBFUSCATED, md5};

#[test]
fn checks_excluded_refs() {
    let local_val = crate::media::decode_work(1);
    let mut alphas = contour::Alphas::default();
    alphas.decoded = contour::MAX_DECODED_PIXELS;
    assert_eq!(alphas.decoded, contour::MAX_DECODED_PIXELS);
    assert_eq!(alphas.helper_check(), Err(contour::OverBudget));
    assert_eq!(textbox::flow_work(&[local_val]), 1);
}
"#;
        let ast = parse_rust_file(excluded_src).unwrap();
        let mut items = std::collections::HashSet::new();
        let mut fields = std::collections::HashSet::new();
        collect_excluded_file_references(&ast, &mut items, &mut fields);
        for expected_item in [
            "F_OBFUSCATED",
            "md5",
            "decode_work",
            "MAX_DECODED_PIXELS",
            "OverBudget",
            "flow_work",
            "helper_check",
            "Alphas",
        ] {
            assert!(
                items.contains(expected_item),
                "missing item {expected_item}"
            );
        }
        assert!(fields.contains("decoded"));
        assert!(!items.contains("local_val"));
    }

    #[test]
    fn test_glob_import_protects_qualified_path_tails_and_static_param_fns() {
        let test_mod_src = r#"
use super::*;

pub fn run_test() -> u32 {
    chrome::nudge_id(1)
}
"#;
        let ast1 = parse_rust_file(test_mod_src).unwrap();
        let tbl1 = resolve_symbols_with_scope(&ast1, &[], obf_config::RenameScope::CrateInternal);
        assert!(tbl1.cross_file_protected.contains("chrome"));
        assert!(tbl1.cross_file_protected.contains("nudge_id"));

        let api_src = r#"
pub const fn mac_or(mac: &'static str, other: &'static str) -> &'static str { mac }
pub struct State;
impl State {
    pub(crate) fn window_id(&self, name: &'static str) -> &'static str { name }
}
pub fn normal_fn(s: &str) -> usize { s.len() }
"#;
        let ast2 = parse_rust_file(api_src).unwrap();
        let tbl2 = resolve_symbols_with_scope(&ast2, &[], obf_config::RenameScope::CrateInternal);
        assert!(tbl2.cross_file_static_param_fns.contains("mac_or"));
        assert!(tbl2.cross_file_static_param_fns.contains("window_id"));
        assert!(!tbl2.cross_file_static_param_fns.contains("normal_fn"));
    }

    #[test]
    fn test_p0_pub_use_reexport_and_rename_protection() {
        let src = r#"
mod detail {
    pub struct ReexportedApi {
        pub api_id: u64,
    }
    pub struct RenamedOrig {
        pub val: i32,
    }
    fn truly_private_helper() -> i32 { 1 }
}
pub use detail::*;
pub use detail::RenamedOrig as PublicAlias;
"#;
        let ast = parse_rust_file(src).unwrap();
        let tbl = resolve_symbols_with_scope(&ast, &[], obf_config::RenameScope::CrateInternal);
        assert!(tbl.is_protected("ReexportedApi"));
        assert!(tbl.is_field_protected("api_id"));
        assert!(tbl.is_protected("RenamedOrig"));
        assert!(tbl.is_protected("PublicAlias"));
        assert!(!tbl.is_protected("truly_private_helper"));
    }

    #[test]
    fn test_p0_mod_vs_fn_namespace_union_type_impl_and_external_2018_paths() {
        let src = r#"
mod foo {
    pub fn inner() {}
}
fn foo() {}

pub union RawPayload {
    pub as_int: u64,
    as_bytes: [u8; 8],
}

pub type PublicAlias<T> = Option<T>;

struct LocalHolder;
impl LocalHolder {
    fn collide_method(&self) -> i32 { 1 }
}
fn collide_method() -> i32 { 2 }

fn call_ext(v: &i32) -> String {
    let h = LocalHolder;
    let _ = h.collide_method();
    serde_json::to_string(v).unwrap()
}
"#;
        let ast = parse_rust_file(src).unwrap();
        let tbl = resolve_symbols_with_scope(&ast, &[], obf_config::RenameScope::CrateInternal);
        // mod foo + fn foo namespace collision must protect `foo`
        assert!(tbl.is_protected("foo"));
        assert!(tbl.is_protected("RawPayload"));
        assert!(tbl.is_field_protected("as_int"));
        assert!(tbl.is_field_protected("as_bytes"));
        assert!(tbl.is_protected("PublicAlias"));
        assert!(tbl.is_protected("collide_method"));
        // Rust 2018+ external crate path without `use` must protect segments
        assert!(tbl.is_protected("serde_json"));
        assert!(tbl.is_protected("to_string"));
    }

    #[test]
    fn test_p0_attrs_cfg_attr_unsafe_2024_proc_macro_and_obf_kv() {
        let src = r#"
#![cfg_attr(not(feature = "std"), no_std)]

#[tauri::command]
fn greet_cmd() {}

#[cfg_attr(all(), derive(serde::Serialize))]
struct CfgSerdeStruct {
    field_a: i32,
}

#[unsafe(no_mangle)]
fn rust_2024_ffi() {}

#[obf(mode = "custom", skip)]
fn kv_then_skip() {}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn async_test_case() {
        let _ = parent_helper();
    }
}

fn parent_helper() -> i32 { 42 }
"#;
        let ast = parse_rust_file(src).unwrap();
        assert!(file_has_no_std(&ast));
        let tbl = resolve_symbols_with_scope(&ast, &[], obf_config::RenameScope::CrateInternal);
        assert!(tbl.is_protected("greet_cmd"));
        assert!(tbl.is_protected("CfgSerdeStruct"));
        assert!(tbl.is_field_protected("field_a"));
        assert!(tbl.is_protected("rust_2024_ffi"));
        assert!(tbl.is_protected("kv_then_skip"));
        assert!(tbl.is_protected("async_test_case"));
        assert!(tbl.cross_file_protected.contains("parent_helper"));
    }

    #[test]
    fn test_p0_pat_or_expr_struct_shorthand_merge_from_and_static_where() {
        let src = r#"
struct Boxed {
    item: i32,
}
fn build(item: i32) -> Boxed {
    let (Ok(v) | Err(v)) = Ok::<i32, i32>(item);
    Boxed { item }
}
fn spawn_like<F>(f: F) where F: FnOnce() + 'static { f(); }
"#;
        let ast = parse_rust_file(src).unwrap();
        let mut tbl1 = resolve_symbols(&ast, &[]);
        // Shorthand `Boxed { item }` protects both field and binding
        assert!(tbl1.is_field_protected("item"));
        assert!(tbl1.is_protected("item"));
        assert!(tbl1.symbols.contains_key("v"));
        assert!(tbl1.cross_file_static_param_fns.contains("spawn_like"));

        // `merge_from` must synchronize `symbols[k].is_protected` and clear `renamed_to`
        if let Some(info) = tbl1.symbols.get_mut("build") {
            info.renamed_to = Some("_obf_build".to_string());
        }
        let mut tbl2 = SymbolTable::new();
        tbl2.protected_names.insert("build".to_string());
        tbl1.merge_from(&tbl2);
        assert!(tbl1.is_protected("build"));
        assert!(tbl1.symbols["build"].is_protected);
        assert!(tbl1.symbols["build"].renamed_to.is_none());
    }

    #[test]
    fn test_p1_pub_use_alias_fields_cfg_test_mod_standalone_test_and_external_field() {
        let src = r#"
mod detail {
    pub struct Reexported {
        pub exported_val: i32,
    }
}
pub use detail::Reexported as PublicAlias;

fn parent_helper() -> i32 { 7 }

struct LocalPriv {
    shared_field: i32,
}

fn use_ext() -> i32 {
    let lp = LocalPriv { shared_field: 1 };
    let _ = ext_crate::get_val().shared_field;
    lp.shared_field
}

struct LocalBoundPriv {
    secret: i32,
}

fn use_ext_var() -> i32 {
    let local = LocalBoundPriv { secret: 1 };
    let v = ext_crate::get();
    let _ = v.secret;
    local.secret
}

#[test]
fn standalone_test(test_param: i32) {
    let test_local = test_param + 1;
    assert_eq!(test_local, 2);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn calls_parent() {
        assert_eq!(parent_helper(), 7);
    }
}
"#;
        let ast = parse_rust_file(src).unwrap();
        let tbl = resolve_symbols_with_scope(&ast, &[], obf_config::RenameScope::CrateInternal);
        assert!(
            tbl.is_field_protected("exported_val"),
            "pub use detail::Reexported as PublicAlias must protect pub fields"
        );
        assert!(
            tbl.is_protected("parent_helper"),
            "#[cfg(test)] mod tests {{ use super::*; }} must protect referenced parent fn in protected_names"
        );
        assert!(
            tbl.is_protected("test_param") && tbl.is_protected("test_local"),
            "standalone #[test] fn must protect its params and locals"
        );
        assert!(
            tbl.is_field_protected("shared_field"),
            "external receiver `.shared_field` must protect field even when local private struct declares it"
        );
        assert!(
            tbl.is_field_protected("secret"),
            "local var bound from `ext_crate::get()` must protect accessed field `.secret`"
        );
    }

    #[test]
    fn test_file_forbids_unsafe_direct_and_cfg_attr() {
        let direct = syn::parse_file("#![forbid(unsafe_code)]\nfn main() {}").unwrap();
        assert!(file_forbids_unsafe(&direct.attrs));

        let deny_multi =
            syn::parse_file("#![deny(clippy::all, rust::unsafe_code)]\nfn main() {}").unwrap();
        assert!(file_forbids_unsafe(&deny_multi.attrs));

        let cfg_wrapped =
            syn::parse_file("#![cfg_attr(not(miri), forbid(unsafe_code))]\nfn main() {}").unwrap();
        assert!(file_forbids_unsafe(&cfg_wrapped.attrs));

        let no_false_pos = syn::parse_file(
            "#![cfg_attr(all(forbid(clippy::all)), allow(unsafe_code))]\nfn main() {}",
        )
        .unwrap();
        assert!(!file_forbids_unsafe(&no_false_pos.attrs));
    }

    #[test]
    fn test_pub_use_nested_mod_and_all_reexported_item_kinds_protected_under_crate_internal() {
        let src = r#"
mod outer_priv {
    pub mod inner_pub {
        pub struct ApiCfg {
            pub timeout_ms: u64,
        }
        pub fn api_fn() {}
    }
}
mod priv_items {
    pub fn re_fn() {}
    pub enum ReEnum {
        One,
    }
    pub const RE_C: u32 = 1;
    pub static RE_S: u32 = 2;
    pub trait ReTrait {
        fn method(&self);
    }
}
fn truly_priv() {}
pub use outer_priv::inner_pub;
pub use priv_items::{re_fn, ReEnum, RE_C, RE_S, ReTrait};
"#;
        let ast = parse_rust_file(src).unwrap();
        let tbl = resolve_symbols_with_scope(&ast, &[], obf_config::RenameScope::CrateInternal);
        assert!(
            tbl.is_protected("inner_pub"),
            "nested pub use mod must stay protected"
        );
        assert!(
            tbl.is_protected("ApiCfg"),
            "pub struct inside re-exported mod must stay protected"
        );
        assert!(
            tbl.is_field_protected("timeout_ms"),
            "pub field inside re-exported mod must stay protected"
        );
        assert!(
            tbl.is_protected("api_fn"),
            "pub fn inside re-exported mod must stay protected"
        );
        for sym in ["re_fn", "ReEnum", "RE_C", "RE_S", "ReTrait"] {
            assert!(
                tbl.is_protected(sym),
                "re-exported `{sym}` must stay protected"
            );
        }
        assert!(
            !tbl.is_protected("truly_priv"),
            "non-exported private fn should remain obfuscated"
        );
    }

    #[test]
    fn test_cfg_attr_bool_unsafe_2024_and_test_only_predicates() {
        let src_active = r#"
#![cfg_attr(true, no_std)]

#[cfg_attr(unix, unsafe(no_mangle), obf(skip))]
pub fn exported_skip() {}

#[cfg_attr(true, obf(skip))]
fn bool_true_skip() {}

#[cfg_attr(false, obf(skip))]
fn bool_false_no_skip() {}

#[cfg_attr(test, obf(skip))]
fn test_only_no_prod_skip() {}

#[cfg_attr(test, tokio::test)]
async fn cfg_attr_tokio_test() {}

#[cfg_attr(false, test)]
fn false_test_attr() {}
"#;
        let file = parse_rust_file(src_active).unwrap();
        assert!(file_has_no_std(&file));

        let fn_at = |idx: usize| -> &syn::ItemFn {
            match &file.items[idx] {
                syn::Item::Fn(f) => f,
                _ => panic!("expected fn at {idx}"),
            }
        };
        assert!(has_obf_flag(&fn_at(0).attrs, "skip"));
        assert!(ast_utils::has_protecting_attr(&fn_at(0).attrs));
        assert!(has_obf_flag(&fn_at(1).attrs, "skip"));
        assert!(!has_obf_flag(&fn_at(2).attrs, "skip"));
        assert!(!has_obf_flag(&fn_at(3).attrs, "skip"));
        assert!(is_test_ctx_attrs(&fn_at(4).attrs));
        assert!(!is_test_ctx_attrs(&fn_at(5).attrs));

        let src_false_test = r#"
#![cfg_attr(false, no_std)]
#![cfg_attr(test, forbid(unsafe_code))]
fn main() {}
"#;
        let file2 = parse_rust_file(src_false_test).unwrap();
        assert!(!file_has_no_std(&file2));
        assert!(!file_forbids_unsafe(&file2.attrs));
    }

    #[test]
    fn test_domain_01_014_trait_alias_builtins_guard_sync_external_vars_and_excluded_macros() {
        let src = r#"
use ext_crate::{ExtParam, get_ext_opt, get_ext_slice};

pub trait MyAlias<T> = Clone + Send where T: Sync;
trait PrivAlias<T> = Clone;

struct LocalCfg {
    port: u16,
    opt_f: u16,
    match_f: u16,
    label: u16,
}

fn demo(ext: ExtParam) {
    let std = 1usize;
    let _ = std;
    let Clone_var = 2;
    let _ = Clone_var;
    let _ = ext.port;

    if let Some(bound_opt) = get_ext_opt() {
        let _ = bound_opt.opt_f;
    }

    match get_ext_opt() {
        Some(matched_val) => {
            let _ = matched_val.match_f;
        }
        None => {}
    }

    for item in get_ext_slice() {
        let _ = item.label;
    }
}
"#;
        let file = parse_rust_file(src).unwrap();
        let mut tbl =
            resolve_symbols_with_scope(&file, &[], obf_config::RenameScope::CrateInternal);
        assert!(tbl.is_protected("MyAlias"));
        assert!(!tbl.is_protected("PrivAlias"));
        let tbl_priv = resolve_symbols_with_scope(&file, &[], obf_config::RenameScope::Private);
        assert!(tbl_priv.is_protected("PrivAlias"));
        assert!(tbl.is_protected("std"));
        assert!(
            tbl.is_field_protected("port"),
            "param external `.port` must protect field `port`"
        );
        assert!(
            tbl.is_field_protected("opt_f"),
            "if-let external `.opt_f` must protect field `opt_f`"
        );
        assert!(
            tbl.is_field_protected("match_f"),
            "match external `.match_f` must protect field `match_f`"
        );
        assert!(
            tbl.is_field_protected("label"),
            "for-loop external `.label` must protect field `label`"
        );

        // Guard name matching an existing non-protected local/private symbol must sync `symbols[guard_name]`.
        let cfg = obf_config::ObfConfig::from_preset(obf_config::LevelPreset::Low, Some(7));
        let guard_name = crate::guard_contract::runtime_guard_ident_for(
            cfg.general.seed,
            "src/lib.rs",
            cfg.rename.stealth_names,
        );
        tbl.register_symbol(guard_name.clone(), obf_mapping::SymbolKind::Fn, false, 10);
        let mut mapping = obf_mapping::MappingStore::new(cfg.general.seed);
        let ctx = PassContext::new(&cfg, &mut tbl, &mut mapping, "src/lib.rs");
        assert!(ctx.symbols.symbols.get(&guard_name).unwrap().is_protected);

        // ExcludedRefCollector captures `{captured_fmt}` in LitStr and standalone idents in DSL macros.
        let excl_src = r#"
fn test_helper() {
    let local_x = 1;
    println!("{captured_fmt}");
    serde_json::json!({
        "k": dsl_ident,
        "local": local_x
    });
}
"#;
        let excl_file = parse_rust_file(excl_src).unwrap();
        let mut prot_items = std::collections::HashSet::new();
        let mut prot_fields = std::collections::HashSet::new();
        collect_excluded_file_references(&excl_file, &mut prot_items, &mut prot_fields);
        assert!(prot_items.contains("captured_fmt"));
        assert!(prot_items.contains("dsl_ident"));
        assert!(!prot_items.contains("local_x"));
    }

    #[test]
    fn test_shared_ast_and_math_helpers() {
        for bits in [8u32, 16, 32, 64] {
            let mask: u128 = if bits == 64 {
                u64::MAX as u128
            } else {
                (1u128 << bits) - 1
            };
            for a in [1u64, 3, 7, 13, 0xA5A5_5A5B] {
                let am = (a as u128) & mask;
                let inv = odd_inverse(a, bits) as u128;
                assert_eq!((am * inv) & mask, 1);
            }
        }

        let panic_mac: syn::Macro = syn::parse_str("core::panic!(\"boom\")").unwrap();
        let println_mac: syn::Macro = syn::parse_str("println!(\"ok\")").unwrap();
        assert!(is_diverging_macro(&panic_mac));
        assert!(!is_diverging_macro(&println_mac));

        let pat =
            syn::parse::Parser::parse_str(syn::Pat::parse_single, "(a @ (b, ref c), Some(d))")
                .unwrap();
        let mut bound = Vec::new();
        collect_pat_idents(&pat, &mut bound);
        assert_eq!(bound, vec!["a", "b", "c", "d"]);

        let mut captured = std::collections::HashSet::new();
        extract_format_captured_idents("{{escaped}} {foo:?} {0:width$}", &mut captured);
        assert!(captured.contains("foo"));
        assert!(captured.contains("width"));
        assert!(!captured.contains("escaped"));
    }

    #[test]
    fn test_crate_internal_protects_pub_fields_on_pub_api_returned_private_mod_structs_and_merge_vm_exec(
    ) {
        let src = r#"
mod inner_priv {
    pub struct ReturnedCfg {
        pub exported_timeout: u64,
        internal_flag: bool,
    }
    pub struct TrulyInternal {
        pub hidden_only: u64,
    }
}

pub fn build_cfg() -> inner_priv::ReturnedCfg {
    todo!()
}
"#;
        let ast = parse_rust_file(src).unwrap();
        let tbl = resolve_symbols_with_scope(&ast, &[], obf_config::RenameScope::CrateInternal);
        assert!(
            tbl.is_field_protected("exported_timeout"),
            "pub field of private-module struct returned by `pub fn` must be protected under CrateInternal"
        );
        assert!(
            !tbl.is_field_protected("internal_flag"),
            "private field of private-module struct should still be renamable"
        );
        assert!(
            !tbl.is_field_protected("hidden_only"),
            "pub field of un-exported internal struct should remain renamable under CrateInternal"
        );

        let mut dst = SymbolTable::new();
        let mut other = SymbolTable::new();
        other.vm_exec_fns.insert("_vm_exec_demo".to_string());
        dst.merge_from(&other);
        assert!(dst.vm_exec_fns.contains("_vm_exec_demo"));
    }
}
