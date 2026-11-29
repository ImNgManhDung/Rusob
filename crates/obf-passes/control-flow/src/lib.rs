pub mod mba_transition;
pub mod splitter;
mod visitor;

use obf_config::ObfConfig;
use obf_parser::{
    is_valid_guard_ident_in_file, runtime_guard_ident_for, ObfError, ObfPass, PassContext,
};
use std::collections::HashSet;
use syn::visit_mut::VisitMut;
use visitor::ControlFlowVisitor;

#[derive(Debug, Default)]
pub struct ControlFlowPass;

impl ObfPass for ControlFlowPass {
    fn name(&self) -> &'static str {
        "control-flow"
    }

    fn enabled(&self, cfg: &ObfConfig) -> bool {
        cfg.control_flow.enabled
    }

    fn obf_attr_flag(&self) -> Option<&'static str> {
        Some("flatten")
    }

    fn run(&self, file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError> {
        if obf_parser::has_obf_flag(&file.attrs, "skip")
            || obf_parser::has_obf_flag(&file.attrs, "fast")
        {
            return Ok(());
        }
        let globally_enabled = ctx.config.control_flow.enabled;
        let guard_candidate = runtime_guard_ident_for(
            ctx.config.general.seed,
            &ctx.current_file,
            ctx.config.rename.stealth_names,
        );
        let guard_ident = if ctx.config.runtime_shield.key_coupling
            && is_valid_guard_ident_in_file(file, &guard_candidate)
        {
            Some(guard_candidate)
        } else {
            None
        };
        let max_nested = ctx.config.budget.max_nested_flattens_per_fn;
        let mut visitor = ControlFlowVisitor {
            ctx,
            active_in_scope: globally_enabled,
            force_flatten_in_scope: false,
            in_const_context: false,
            nesting_depth: 0,
            nested_flatten_budget: max_nested,
            flattened_fns_in_file: 0,
            mod_depth: 0,
            no_shield_coupling: false,
            guard_ident,
            non_copy_params: HashSet::new(),
            known_copy_vars: HashSet::new(),
            flattened_in_current_fn: false,
            forbids_unreachable_code: false,
            forbids_unused_variables: false,
            forbids_unused_mut: false,
            current_fn_returns_non_unit: false,
        };
        visitor.visit_file_mut(file);
        Ok(())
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
    fn test_control_flow_pass_splits_statements_shuffles_arms_and_adds_dead_states() {
        let src = r#"
pub fn step_calc(x: i32, ok: bool) -> i32 {
    let a: i32 = x + 1;
    let b: i32 = a * 3;
    let both: bool = ok && (b > 0);
    if both {
        let bonus: i32 = b + 7;
        bonus * 2
    } else {
        0
    }
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(77));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        // Verify per-statement hoisted slots without leaking original variable names
        assert!(code.contains("__obf_slot_0"));
        assert!(code.contains("__obf_slot_1"));
        assert!(code.contains("__obf_slot_2"));
        assert!(!code.contains("__obf_slot_a"));
        assert!(!code.contains("__obf_slot_b"));
        assert!(!code.contains("__obf_slot_both"));
        assert!(!code.contains("__obf_slot_bonus"));
        // Verify nested `if` branch was also recursively flattened (2 blocks with `__obf_slot_0`)
        assert!(
            code.matches("let mut __obf_slot_0:").count() >= 2,
            "expected outer and nested if blocks to hoist slots:\n{code}"
        );
        assert!(code.contains("__obf_decoy"));
        assert!(code.contains("__obf_table"));
        assert!(!code.contains("&&"));
    }

    #[test]
    fn test_per_function_flatten_attribute_works_when_globally_disabled() {
        let src = r#"
#[obf(flatten)]
pub fn targeted_fn(x: i32) -> i32 {
    let y: i32 = x + 1;
    y * 2
}

pub fn untouched_fn(x: i32) -> i32 {
    let y: i32 = x + 1;
    y * 2
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(77));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(code.contains("__obf_state"));
        assert!(code.contains("__obf_slot_0"));
        assert!(!code.contains("__obf_slot_y"));
    }

    #[test]
    fn test_control_flow_linear_slot_scaling_and_safe_move_handling() {
        let mut lines = vec!["pub fn chain_calc(x: i32) -> i32 {".to_string()];
        let mut prev = "x".to_string();
        for i in 0..40 {
            lines.push(format!("    let v{i}: i32 = {prev} + {i};"));
            prev = format!("v{i}");
        }
        lines.push(format!("    {prev}"));
        lines.push("}".to_string());
        let src = lines.join("\n");

        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(77));
        let mut ast = parse_rust_file(&src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let take_count = code.matches("::core::option::Option::take").count();
        assert!(
            (35..=45).contains(&take_count),
            "Expected O(N) linear slot takes in 35..=45, got {take_count}"
        );
    }

    #[test]
    fn test_control_flow_splits_statements_without_locals_and_prefix_before_complex_local() {
        let src = r#"
pub fn no_locals(a: &mut Vec<i32>) {
    a.push(1);
    a.push(2);
    a.sort();
}

pub fn mixed_prefix_and_complex(x: i32) -> usize {
    let flag = true;
    let casted = x as usize;
    let label = String::from("ok");
    if flag { label.len() + casted } else { casted }
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(99));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        // `mixed_prefix_and_complex` hoisted both `flag` and `casted` even without `: Type`
        assert!(code.contains("__obf_slot_0"));
        assert!(code.contains("__obf_slot_1"));
        assert!(!code.contains("__obf_slot_flag"));
        assert!(!code.contains("__obf_slot_casted"));
        // `no_locals` did not fall back to 2-entry whole-block wrap: `__obf_table` has >= 3 transitions
        assert!(code.contains("a.push(1)"));
        assert!(code.contains("a.push(2)"));
        assert!(code.contains("else {"));
    }

    #[test]
    fn test_control_flow_skips_unsafe_fn_extern_fn_and_unsafe_blocks() {
        let src = r#"
pub unsafe fn raw_write_seq(ptr: *mut i32, a: i32, b: i32) -> i32 {
    let sum: i32 = a + b;
    *ptr = sum;
    *ptr
}

pub extern "C" fn ffi_entry(x: i32) -> i32 {
    let doubled: i32 = x * 2;
    doubled + 1
}

pub fn safe_wrapper_with_unsafe_block(flag: bool, ptr: *mut i32) -> i32 {
    let base: i32 = 10;
    let delta: i32 = 20;
    unsafe {
        if flag && !ptr.is_null() {
            let v: i32 = base + delta;
            *ptr = v;
        }
    }
    base + delta
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(108));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        // `unsafe fn` and `extern "C" fn` bodies must not be flattened into state machines
        let raw_write_part = code
            .split("pub unsafe fn raw_write_seq")
            .nth(1)
            .unwrap()
            .split("pub extern \"C\" fn ffi_entry")
            .next()
            .unwrap();
        assert!(
            !raw_write_part.contains("__obf_state"),
            "unsafe fn should not be flattened:\n{raw_write_part}"
        );

        let ffi_part = code
            .split("pub extern \"C\" fn ffi_entry")
            .nth(1)
            .unwrap()
            .split("pub fn safe_wrapper_with_unsafe_block")
            .next()
            .unwrap();
        assert!(
            !ffi_part.contains("__obf_state"),
            "extern \"C\" fn should not be flattened:\n{ffi_part}"
        );

        // Inside `unsafe { ... }`, short-circuit `&&` and inner `if` must remain intact
        let unsafe_block_part = code
            .split("unsafe {")
            .nth(1)
            .unwrap()
            .split("*ptr = v;")
            .next()
            .unwrap();
        assert!(
            unsafe_block_part.contains("flag && !ptr.is_null()"),
            "unsafe block conditions must not be rewritten:\n{unsafe_block_part}"
        );
        assert!(
            !unsafe_block_part.contains("__obf_state"),
            "unsafe block must not be flattened:\n{unsafe_block_part}"
        );

        // Generated state machine code must avoid `.unwrap()` and `::std::` for no_std/lint compatibility
        assert!(
            !code.contains(".unwrap()"),
            "generated code should not use .unwrap():\n{code}"
        );
        assert!(
            !code.contains("::std::"),
            "generated code should use ::core:: instead of ::std:::\n{code}"
        );
    }

    fn compile_and_run_temp_bin(code: &str, name: &str) -> String {
        let mut path = std::env::temp_dir();
        let pid = std::process::id();
        path.push(format!("rusob_cfg_test_{pid}_{name}"));
        std::fs::create_dir_all(&path).unwrap();
        let rs_path = path.join("main.rs");
        let bin_path = path.join("app");
        std::fs::write(&rs_path, code).unwrap();

        let compile = std::process::Command::new("rustc")
            .arg("--edition")
            .arg("2021")
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "rustc failed for {name}:\n{}\n--- code ---\n{code}",
            String::from_utf8_lossy(&compile.stderr)
        );

        let run = std::process::Command::new(&bin_path).output().unwrap();
        let _ = std::fs::remove_dir_all(&path);
        assert!(
            run.status.success(),
            "binary {name} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        String::from_utf8_lossy(&run.stdout).into_owned()
    }

    #[test]
    fn test_non_copy_string_vec_struct_hoisting_and_runtime_equivalence() {
        let src = r#"
#![deny(unsafe_code)]

#[derive(Debug, PartialEq, Eq)]
pub struct Bag {
    pub label: String,
    pub items: Vec<i32>,
}

pub fn build_msg() -> String {
    let mut msg = String::from("abc");
    let a = 10;
    let b = a + 2;
    msg.push_str(&b.to_string());
    msg
}

pub fn build_bag_with_shield_prefix(seed: i32) -> (String, usize, Bag) {
    let _ = ::core::hint::black_box(0u64);
    let tag = String::from("tag");
    let mut bag = Bag {
        label: String::from("v1"),
        items: vec![seed + 3, seed],
    };
    let tag_len: usize = tag.len();
    bag.items.push(seed + 1);
    bag.label.push_str("-ok");
    bag.items.sort();
    (tag, tag_len, bag)
}

fn main() {
    let m = build_msg();
    let (tag, tag_len, bag) = build_bag_with_shield_prefix(5);
    println!("{m}|{tag}|{tag_len}|{}|{:?}", bag.label, bag.items);
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(123));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            code.contains("__obf_slot_0"),
            "missing __obf_slot_0:\n{code}"
        );
        assert!(
            code.contains("__obf_slot_1"),
            "missing __obf_slot_1:\n{code}"
        );
        assert!(
            code.contains("__obf_slot_2"),
            "missing __obf_slot_2:\n{code}"
        );
        assert!(
            !code.contains("__obf_slot_msg")
                && !code.contains("__obf_slot_tag")
                && !code.contains("__obf_slot_bag"),
            "slot names must not leak original variable names:\n{code}"
        );
        assert!(
            code.contains("::core::option::Option::take"),
            "missing Option::take:\n{code}"
        );
        assert!(
            code.contains("::core::option::Option::as_mut"),
            "missing Option::as_mut:\n{code}"
        );
        assert!(
            code.contains("::core::option::Option::as_ref"),
            "missing Option::as_ref:\n{code}"
        );
        assert!(
            code.contains("::core::unreachable!()"),
            "missing ::core::unreachable!():\n{code}"
        );
        assert!(
            !code.contains(".unwrap()"),
            "generated code must not contain .unwrap():\n{code}"
        );
        assert!(
            !code.contains("::std::"),
            "generated code must not use ::std:::\n{code}"
        );

        let out = compile_and_run_temp_bin(&code, "non_copy_hoist");
        assert_eq!(out.trim(), "abc12|tag|3|v1-ok|[5, 6, 8]");
    }

    #[test]
    fn test_non_copy_intermediate_ref_and_closure_borrow_barriers() {
        let src = r#"
#![deny(unsafe_code)]

fn check_ref(s: &str) -> usize {
    s.len()
}

pub fn ref_and_borrow_cases(x: i32) -> usize {
    let mut s = String::from("hello");
    let n = check_ref(&s);
    s.push_str("-world");
    let r = s.as_str();
    let c = || r.len() + n + (x as usize);
    c()
}

pub fn macro_and_shadow_cases() -> String {
    let mut s = String::from("start");
    let _dbg = format!("{s}-mid");
    s.push('!');
    let s = format!("{s}:end");
    s
}

fn main() {
    println!("{}|{}", ref_and_borrow_cases(2), macro_and_shadow_cases());
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(456));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            code.contains("__obf_slot_0") && !code.contains("__obf_slot_s"),
            "expected indexed slot without leaking var name s:\n{code}"
        );
        let out = compile_and_run_temp_bin(&code, "non_copy_barriers");
        assert_eq!(out.trim(), "18|start!:end");
    }

    #[test]
    fn test_skips_obf_fast_and_test_contexts() {
        let src = r#"
#[obf(fast)]
pub fn fast_hot(x: i32, ok: bool) -> i32 {
    let a = x + 1;
    let b = a * 2;
    if ok && (b > 0) { b } else { 0 }
}

#[test]
fn my_unit_test() {
    let a = 1;
    let b = a + 2;
    assert_eq!(b, 3);
}

#[cfg(test)]
mod tests {
    pub fn test_helper(x: i32) -> i32 {
        let a = x + 1;
        let b = a * 2;
        b
    }
}

pub struct FastMod;

#[obf(fast)]
impl FastMod {
    pub fn tick(x: i32) -> i32 {
        let a = x + 1;
        a * 2
    }
}

pub fn normal_fn(x: i32) -> i32 {
    let a = x + 1;
    a * 2
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(77));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let fast_part = code
            .split("pub fn fast_hot")
            .nth(1)
            .unwrap()
            .split("fn my_unit_test")
            .next()
            .unwrap();
        assert!(
            !fast_part.contains("__obf_state"),
            "fast fn should not be flattened:\n{fast_part}"
        );
        assert!(
            fast_part.contains("ok && (b > 0)"),
            "fast fn should preserve &&:\n{fast_part}"
        );

        let unit_part = code
            .split("fn my_unit_test")
            .nth(1)
            .unwrap()
            .split("mod tests")
            .next()
            .unwrap();
        assert!(
            !unit_part.contains("__obf_state"),
            "#[test] fn should not be flattened:\n{unit_part}"
        );

        let test_mod_part = code
            .split("mod tests")
            .nth(1)
            .unwrap()
            .split("pub struct FastMod")
            .next()
            .unwrap();
        assert!(
            !test_mod_part.contains("__obf_state"),
            "#[cfg(test)] mod should not be flattened:\n{test_mod_part}"
        );

        let fast_impl_part = code
            .split("impl FastMod")
            .nth(1)
            .unwrap()
            .split("pub fn normal_fn")
            .next()
            .unwrap();
        assert!(
            !fast_impl_part.contains("__obf_state"),
            "#[obf(fast)] impl should not be flattened:\n{fast_impl_part}"
        );

        let normal_part = code.split("pub fn normal_fn").nth(1).unwrap();
        assert!(
            normal_part.contains("__obf_state"),
            "normal_fn should be flattened:\n{normal_part}"
        );
        assert!(
            normal_part.contains("__obf_slot_0") && !normal_part.contains("__obf_slot_a"),
            "normal_fn should hoist into indexed slot without leaking a:\n{normal_part}"
        );
    }

    #[test]
    fn test_mba_transition_nonlinear_and_guard_coupling() {
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(77));
        let guard_name = obf_parser::runtime_guard_ident_for(
            cfg.general.seed,
            "src/main.rs",
            cfg.rename.stealth_names,
        );

        let src = format!(
            r#"
#![deny(unsafe_code)]

#[doc(hidden)]
#[inline(never)]
pub(crate) fn {guard_name}() -> u64 {{
    0u64
}}

pub fn coupled_calc(x: i32) -> i32 {{
    let a = x + 1;
    let b = a * 3;
    b + 7
}}

#[obf(no_shield_coupling)]
pub fn uncoupled_calc(x: i32) -> i32 {{
    let a = x + 1;
    let b = a * 3;
    b + 7
}}

pub mod nested {{
    pub fn inner_calc(x: i32) -> i32 {{
        let a = x + 2;
        let b = a * 5;
        b + 1
    }}
}}

fn main() {{
    println!("{{}}|{{}}|{{}}", coupled_calc(4), uncoupled_calc(4), nested::inner_calc(4));
}}
"#
        );

        let mut ast = parse_rust_file(&src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let coupled_part = code
            .split("pub fn coupled_calc")
            .nth(1)
            .unwrap()
            .split("pub fn uncoupled_calc")
            .next()
            .unwrap();
        assert!(
            coupled_part.contains(".rotate_left("),
            "expected non-linear rotate_left:\n{coupled_part}"
        );
        assert!(
            coupled_part.contains(".wrapping_mul("),
            "expected wrapping_mul:\n{coupled_part}"
        );
        assert!(
            coupled_part.contains(&guard_name),
            "expected guard coupling in coupled_calc:\n{coupled_part}"
        );
        assert!(
            coupled_part.contains("as u32"),
            "expected u32 cast of guard:\n{coupled_part}"
        );

        let uncoupled_part = code
            .split("pub fn uncoupled_calc")
            .nth(1)
            .unwrap()
            .split("pub mod nested")
            .next()
            .unwrap();
        assert!(
            !uncoupled_part.contains(&guard_name),
            "no_shield_coupling fn must not call guard:\n{uncoupled_part}"
        );

        let nested_part = code
            .split("pub mod nested")
            .nth(1)
            .unwrap()
            .split("fn main")
            .next()
            .unwrap();
        let super_guard = format!("super::{guard_name}");
        assert!(
            nested_part.contains(&super_guard),
            "expected super:: guard path in nested mod:\n{nested_part}"
        );

        let out = compile_and_run_temp_bin(&code, "coupled_mba");
        assert_eq!(out.trim(), "22|22|31");
    }

    #[test]
    fn test_no_std_deny_unsafe_and_nested_non_copy_compiles_cleanly() {
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(321));
        cfg.rename.stealth_names = false;
        let guard_name = obf_parser::runtime_guard_ident_for(
            cfg.general.seed,
            "src/lib.rs",
            cfg.rename.stealth_names,
        );

        let src = format!(
            r#"
#![no_std]
#![deny(unsafe_code)]

#[doc(hidden)]
#[inline(never)]
pub(crate) fn {guard_name}() -> u64 {{
    0u64
}}

pub struct Token {{
    pub code: u32,
    pub tag: [u8; 4],
}}

impl Token {{
    pub fn bump(&mut self, delta: u32) {{
        self.code = self.code.wrapping_add(delta);
        self.tag[0] ^= (delta & 0xff) as u8;
    }}
}}

pub fn process_token(seed: u32, flag: bool) -> u32 {{
    let mut tok = Token {{ code: seed, tag: [1, 2, 3, 4] }};
    tok.bump(7);
    if flag {{
        let extra: u32 = 11;
        tok.bump(extra);
        tok.code ^ (tok.tag[0] as u32)
    }} else {{
        tok.code
    }}
}}
"#
        );

        let mut ast = parse_rust_file(&src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs")
            .with_no_std(true)
            .with_allow_unsafe_code(false);

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            code.contains("__obf_slot_0") && !code.contains("__obf_slot_tok"),
            "expected indexed slot without leaking var name tok:\n{code}"
        );
        assert!(
            !code.contains("::std::"),
            "must not emit ::std:: in no_std:\n{code}"
        );
        assert!(
            !code.contains(".unwrap()"),
            "must not emit .unwrap():\n{code}"
        );
        assert!(
            !code.contains("unsafe {") && !code.contains("unsafe fn"),
            "must not emit unsafe:\n{code}"
        );

        let mut path = std::env::temp_dir();
        let pid = std::process::id();
        path.push(format!("rusob_cfg_nostd_{pid}"));
        std::fs::create_dir_all(&path).unwrap();
        let lib_path = path.join("lib.rs");
        let rlib_path = path.join("libnostd_cfg.rlib");
        std::fs::write(&lib_path, &code).unwrap();

        let compile = std::process::Command::new("rustc")
            .arg("--edition")
            .arg("2021")
            .arg("--crate-type")
            .arg("lib")
            .arg("-D")
            .arg("warnings")
            .arg(&lib_path)
            .arg("-o")
            .arg(&rlib_path)
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&path);
        assert!(
            compile.status.success(),
            "rustc no_std -D warnings failed:\n{}\n--- code ---\n{code}",
            String::from_utf8_lossy(&compile.stderr)
        );
    }

    #[test]
    fn test_mba_transition_runtime_clean_vs_tampered_guard() {
        use crate::mba_transition::build_mba_transition_with_guard;
        use rand::SeedableRng;

        let mut rng = rand::rngs::StdRng::seed_from_u64(777);
        let guard: syn::Path = syn::parse_str("guard_stub").unwrap();
        let (trans_table, delta) =
            build_mba_transition_with_guard(0x1337, 0x4242, true, 0, Some(&guard), &mut rng);
        let (trans_direct, _) =
            build_mba_transition_with_guard(0xCAFE, 0xBEEF, false, 0, Some(&guard), &mut rng);

        let harness = format!(
            r#"
use std::sync::atomic::{{AtomicU64, Ordering}};
static GUARD_RET: AtomicU64 = AtomicU64::new(0);
fn guard_stub() -> u64 {{
    GUARD_RET.load(Ordering::Relaxed)
}}
fn step_table(__obf_state: u32, __obf_table: &[u32; 1]) -> u32 {{
    {trans_table}
}}
fn step_direct(__obf_state: u32) -> u32 {{
    {trans_direct}
}}
fn main() {{
    GUARD_RET.store(0, Ordering::Relaxed);
    let table = [{delta}u32];
    let ok1 = step_table(0x1337, &table);
    let ok2 = step_direct(0xCAFE);
    GUARD_RET.store(0xA5A5_0001u64, Ordering::Relaxed);
    let bad1 = step_table(0x1337, &table);
    let bad2 = step_direct(0xCAFE);
    println!("{{ok1:#x}}|{{ok2:#x}}|{{bad1:#x}}|{{bad2:#x}}");
}}
"#
        );

        let out = compile_and_run_temp_bin(&harness, "mba_guard_tamper");
        assert_eq!(
            out.trim(),
            format!(
                "0x4242|0xbeef|0x{:x}|0x{:x}",
                0x4242u32 ^ 0xA5A5_0001u32,
                0xBEEFu32 ^ 0xA5A5_0001u32
            )
        );
    }

    #[test]
    fn test_control_flow_stealth_guard_skips_guard_body_and_couples() {
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(99));
        cfg.rename.stealth_names = true;
        cfg.runtime_shield.key_coupling = true;
        let guard_name = runtime_guard_ident_for(cfg.general.seed, "src/main.rs", true);
        assert!(!guard_name.starts_with("__obf_"));

        let src = format!(
            r#"
#[inline(never)]
pub(crate) fn {guard_name}() -> u64 {{
    let a = 1u64;
    let b = a.wrapping_add(2);
    let c = b.wrapping_mul(3);
    c ^ 9
}}

pub fn target_calc(x: i32) -> i32 {{
    let a = x + 1;
    let b = a * 3;
    b + 7
}}

fn main() {{
    println!("{{}}", target_calc(4));
}}
"#
        );

        let mut ast = parse_rust_file(&src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let guard_body = code
            .split(&format!("fn {guard_name}"))
            .nth(1)
            .unwrap()
            .split("pub fn target_calc")
            .next()
            .unwrap();
        assert!(
            !guard_body.contains("__obf_state") && !guard_body.contains(&format!("{guard_name}()")),
            "stealth guard body must not be flattened or call itself:\n{guard_body}"
        );

        let target_body = code.split("pub fn target_calc").nth(1).unwrap();
        assert!(
            target_body.contains(&format!("{guard_name}()")),
            "target_calc must couple to stealth guard:\n{target_body}"
        );

        let out = compile_and_run_temp_bin(&code, "cfg_stealth_guard");
        assert_eq!(out.trim(), "22");
    }

    #[test]
    fn test_splitter_preserves_inferred_type_annotation_for_collect() {
        let src = r#"
pub fn collect_sorted() -> Vec<i32> {
    let mut v: Vec<_> = [3, 1, 2].into_iter().collect();
    v.sort();
    v
}

fn main() {
    println!("{:?}", collect_sorted());
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(91));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(code.contains("__obf_state"), "expected flattening:\n{code}");
        assert!(
            code.contains("let __obf_val: Vec<_>"),
            "expected preserved partial type hint on __obf_val:\n{code}"
        );

        let out = compile_and_run_temp_bin(&code, "cfg_infer_collect");
        assert_eq!(out.trim(), "[1, 2, 3]");
    }

    #[test]
    fn test_splitter_let_else_diverge_and_cfg_stmt_compile_and_run() {
        let src = r#"
fn compute(opt: Option<[u8; 2]>, add: u8) -> [u8; 2] {
    let none = [add, add.wrapping_add(1)];
    let mut extra = 10u8;
    extra = extra.wrapping_add(add);
    let Some(val) = opt else {
        return none;
    };
    let a = val[0].wrapping_add(extra);
    let b = val[1].wrapping_add(1);
    let mut sum = [a, b];
    sum[0] = sum[0].wrapping_add(2);
    sum
}

fn time_tag() -> u64 {
    let mut acc = 1u64;
    acc += 2;
    acc += 3;
    acc += 4;
    #[cfg(not(target_arch = "wasm32"))]
    {
        acc + 100
    }
    #[cfg(target_arch = "wasm32")]
    {
        acc + 999
    }
}

fn main() {
    let r1 = compute(None, 5);
    let r2 = compute(Some([3, 4]), 5);
    let t = time_tag();
    println!("{:?}|{:?}|{}", r1, r2, t);
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(9911));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(code.contains("__obf_state"), "expected flattening:\n{code}");

        let out = compile_and_run_temp_bin(&code, "cfg_let_else_and_cfg_stmt");
        assert_eq!(out.trim(), "[5, 6]|[20, 5]|110");
    }

    #[test]
    fn test_splitter_by_value_methods_on_copy_non_primitive_option_and_result() {
        let src = r#"
pub fn use_option_twice(x: i32) -> i32 {
    let opt = Some(x);
    let a = opt.unwrap_or(0);
    let b = opt.unwrap_or(1);
    a + b
}

pub fn use_result_twice(x: i32) -> i32 {
    let res: Result<i32, i32> = Ok(x);
    let a = res.map(|v| v + 2).unwrap_or(0);
    let b = res.unwrap_or_default();
    a + b
}

fn main() {
    println!("{}|{}", use_option_twice(21), use_result_twice(10));
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(2026));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(code.contains("__obf_state"), "expected flattening:\n{code}");
        assert!(
            !code.contains("__obf_slot_opt") && !code.contains("__obf_slot_res"),
            "slot names must not leak original variable names:\n{code}"
        );

        let out = compile_and_run_temp_bin(&code, "cfg_copy_non_prim_by_value_methods");
        assert_eq!(out.trim(), "42|22");
    }

    #[test]
    fn test_p0_raii_drop_order_diverging_tail_and_temp_guard_short_circuit() {
        let src = r#"
use std::sync::atomic::{AtomicUsize, Ordering};

static EVENTS: AtomicUsize = AtomicUsize::new(0);

struct DropGuard(&'static AtomicUsize);
impl DropGuard {
    fn is_ready(&self) -> bool { true }
}
impl Drop for DropGuard {
    fn drop(&mut self) {
        self.0.fetch_add(100, Ordering::SeqCst);
    }
}

fn acquire() -> DropGuard {
    DropGuard(&EVENTS)
}

pub fn check_raii_order() -> usize {
    let g = acquire();
    let ok = g.is_ready();
    let mid_snapshot = EVENTS.load(Ordering::SeqCst);
    if ok {
        mid_snapshot + 1
    } else {
        0
    }
}

pub fn check_temp_guard_and() -> usize {
    EVENTS.store(0, Ordering::SeqCst);
    let r = acquire().is_ready() && {
        EVENTS.load(Ordering::SeqCst) == 0
    };
    if r { 1 } else { 0 }
}

pub fn diverging_tail_returns_i32(x: i32) -> i32 {
    if x > 0 {
        return x * 2;
    }
    let y = x + 1;
    let _ = y;
    panic!("unreachable");
}

pub fn copy_opt_copied(v: &i32) -> i32 {
    let opt = Some(v);
    let a = opt.copied().unwrap_or(0);
    let b = opt.filter(|&&n| n > 0).copied().unwrap_or(0);
    a + b
}

fn main() {
    EVENTS.store(0, Ordering::SeqCst);
    let snap = check_raii_order();
    let after = EVENTS.load(Ordering::SeqCst);
    let temp_ok = check_temp_guard_and();
    let div_ok = diverging_tail_returns_i32(7);
    let opt_ok = copy_opt_copied(&5);
    println!("{snap}|{after}|{temp_ok}|{div_ok}|{opt_ok}");
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(404));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let out = compile_and_run_temp_bin(&code, "p0_raii_div_temp");
        // - mid_snapshot == 0 (guard NOT dropped prematurely before stmt ends) => snap == 1
        // - after == 100 (guard dropped at end of check_raii_order)
        // - temp_ok == 0 (matches native Rust 2021 `&&` temporary drop semantics; `&&` NOT rewritten to `if`)
        assert!(
            !code.contains("if acquire().is_ready()"),
            "&& with call creating temp guard must not be rewritten to if:\n{code}"
        );
        assert_eq!(out.trim(), "1|100|0|14|10");
    }

    #[test]
    fn test_control_flow_stealth_names_omits_obf_identifiers() {
        let src = r#"
pub fn compute_fsm(x: i32) -> i32 {
    let a = x + 10;
    let b = a * 2;
    let c = b - 3;
    c
}

fn main() {
    println!("{}", compute_fsm(5));
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(5150));
        cfg.rename.stealth_names = true;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("__obf_"),
            "stealth_names = true must emit zero __obf_ identifiers:\n{code}"
        );
        assert!(
            code.contains("fsm_state_") && code.contains("fsm_slot_"),
            "expected neutral fsm_* identifiers:\n{code}"
        );
        let out = compile_and_run_temp_bin(&code, "stealth_fsm");
        assert_eq!(out.trim(), "27");
    }

    #[test]
    fn test_cff_raii_lifo_mutex_wrapped_closure_and_raw_addr() {
        let src = r#"
use std::cell::RefCell;
use std::sync::Mutex;

struct DropLog<'a>(&'static str, &'a RefCell<Vec<&'static str>>);

impl<'a> Drop for DropLog<'a> {
    fn drop(&mut self) {
        self.1.borrow_mut().push(self.0);
    }
}

fn lock_and_add(m: &Mutex<i32>, delta: i32) -> i32 {
    let a = delta + 1;
    let mut guard = m.lock().unwrap();
    let b = a + 2;
    *guard += b;
    *guard
}

fn test_raii_lifo(log: &RefCell<Vec<&'static str>>) -> i32 {
    let x = 10;
    let t = DropLog("first", log);
    let y = x + 5;
    let t = DropLog("second_shadowed", log);
    let _last = &t;
    x + y
}

fn test_wrapped_closure_and_raw_addr(seed: i32) -> i32 {
    let x = seed + 3;
    let cb = Some(|| x + 7);
    let p = &raw const x;
    let y = cb.map(|f| f()).unwrap_or(0);
    let z = unsafe { *p };
    y + z
}

fn main() {
    let m = Mutex::new(10);
    let r1 = lock_and_add(&m, 4);
    let r2 = if *m.lock().unwrap() > 10 && *m.lock().unwrap() < 100 {
        *m.lock().unwrap()
    } else {
        -1
    };
    let log = RefCell::new(Vec::new());
    let r3 = test_raii_lifo(&log);
    let drops = log.borrow().join(",");
    let r4 = test_wrapped_closure_and_raw_addr(5);
    println!("{r1}|{r2}|{r3}|{drops}|{r4}");
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(7788));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let out = compile_and_run_temp_bin(&code, "raii_closure_raw");
        assert_eq!(out.trim(), "17|17|25|second_shadowed,first|23");
    }

    #[test]
    fn test_cff_deep_nesting_and_polymorphic_dispatcher_modes() {
        let src = r#"
fn nested_matrix(n: i32, mode: i32) -> i32 {
    let mut acc = 0;
    for i in 0..n {
        if i % 2 == 0 {
            let mut j = i;
            while j > 0 {
                let inner = {
                    let a = j + 1;
                    let b = a * 2;
                    match mode {
                        0 => {
                            let x = b + 3;
                            let y = x ^ 1;
                            y
                        }
                        _ => {
                            let u = b + 5;
                            let v = u - 2;
                            v
                        }
                    }
                };
                acc += inner;
                j -= 1;
            }
        } else {
            acc += 1;
        }
    }
    let arr = [7i32; {
        let k = 2;
        k + 1
    }];
    acc + arr[0]
}

fn main() {
    println!("{}|{}", nested_matrix(5, 0), nested_matrix(5, 1));
}
"#;
        let ref_out = compile_and_run_temp_bin(src, "deep_poly_ref");
        assert_eq!(ref_out.trim(), "59|65");

        let mut saw_if_else_dispatch = false;
        let mut saw_match_dispatch = false;
        for seed in [101u64, 202u64, 303u64, 404u64, 505u64, 606u64] {
            let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(seed));
            cfg.rename.stealth_names = true;
            let mut ast = parse_rust_file(src).unwrap();
            let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
            let mut mapping = MappingStore::new(cfg.general.seed);
            let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

            ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
            let code = generate_rust_code(&ast);
            assert!(
                !code.contains("match ::core::hint::black_box(__obf_state)"),
                "must not emit predictable __obf_state match pattern:\n{code}"
            );
            assert!(
                code.contains("fsm_shadow_"),
                "expected coupled shadow state variable in:\n{code}"
            );
            if code.contains("else if") {
                saw_if_else_dispatch = true;
            }
            if code.contains("match fsm_op_") {
                saw_match_dispatch = true;
            }
            let out = compile_and_run_temp_bin(&code, &format!("deep_poly_{seed}"));
            assert_eq!(out.trim(), ref_out.trim());
        }
        assert!(
            saw_if_else_dispatch && saw_match_dispatch,
            "expected both if/else-if cascade and masked match dispatcher variants across seeds"
        );
    }

    #[test]
    fn test_cff_copy_local_raw_ptr_addr_of_and_ptr_int_cast_no_dangling() {
        let src = r#"
macro_rules! grab_ptr {
    ($v:expr) => {
        ::core::ptr::addr_of_mut!($v)
    };
}

#[inline(never)]
fn take_addr(r: &mut i32) -> usize {
    (r as *mut i32) as usize
}

pub fn raw_ptr_uaf() -> i32 {
    let mut x: i32 = 10;
    let p_addr: usize = (&raw mut x as *mut i32) as usize;
    let q: *mut i32 = ::core::ptr::addr_of_mut!(x);
    let _pad = 123i32;
    unsafe {
        *(p_addr as *mut i32) = 99;
        *q = 77;
    }
    x
}

pub fn raw_ptr_assign_uaf() -> i32 {
    let mut x: i32 = 10;
    let mut p_addr: usize = 0;
    p_addr = (&raw mut x as *mut i32) as usize;
    let _pad = 123i32;
    unsafe {
        *(p_addr as *mut i32) = 77;
    }
    x
}

pub fn final_use_raw_ptr() -> i32 {
    let x: i32 = 42;
    let mut p: *const i32 = ::core::ptr::null();
    p = ::core::ptr::addr_of!(x);
    let _pad = 123i32;
    unsafe { *p }
}

pub fn ref_helper_to_usize() -> i32 {
    let mut x: i32 = 11;
    let p_addr: usize = take_addr(&mut x);
    let _pad = 123i32;
    unsafe {
        *(p_addr as *mut i32) = 55;
    }
    x
}

pub fn custom_macro_addr_of() -> i32 {
    let mut x: i32 = 22;
    let q = grab_ptr!(x);
    let _pad = 123i32;
    unsafe {
        *q = 88;
    }
    x
}

pub fn normal_fmt_still_flattens(v: i32) -> String {
    let x = v + 1;
    let s = format!("{x}");
    let y = x + 2;
    format!("{s}:{y}")
}

fn main() {
    println!(
        "{}|{}|{}|{}|{}|{}",
        raw_ptr_uaf(),
        raw_ptr_assign_uaf(),
        final_use_raw_ptr(),
        ref_helper_to_usize(),
        custom_macro_addr_of(),
        normal_fmt_still_flattens(10)
    );
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(2027));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let fmt_section = code
            .split("pub fn normal_fmt_still_flattens")
            .nth(1)
            .expect("normal_fmt_still_flattens present");
        assert!(
            fmt_section.contains("__obf_state"),
            "normal format! usage must remain flattened:\n{fmt_section}"
        );

        let out_debug = compile_and_run_temp_bin(&code, "cfg_copy_raw_ptr_debug");
        assert_eq!(out_debug.trim(), "77|77|42|55|88|11:13");

        // Also compile & run at `-C opt-level=3` to verify optimized stack reuse never aliases dangling slots.
        let mut opt_dir = std::env::temp_dir();
        opt_dir.push(format!(
            "rusob_cfg_test_{}_copy_raw_ptr_opt3",
            std::process::id()
        ));
        std::fs::create_dir_all(&opt_dir).unwrap();
        let rs_path = opt_dir.join("main.rs");
        let bin_path = opt_dir.join("app");
        std::fs::write(&rs_path, &code).unwrap();
        let comp = std::process::Command::new("rustc")
            .args(["--edition", "2021", "-C", "opt-level=3"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            comp.status.success(),
            "rustc -C opt-level=3 failed:\n{}\n--- code ---\n{code}",
            String::from_utf8_lossy(&comp.stderr)
        );
        let run_opt = std::process::Command::new(&bin_path).output().unwrap();
        let _ = std::fs::remove_dir_all(&opt_dir);
        assert!(
            run_opt.status.success(),
            "opt-level=3 binary failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&run_opt.stdout),
            String::from_utf8_lossy(&run_opt.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&run_opt.stdout).trim(),
            "77|77|42|55|88|11:13"
        );
    }

    #[test]
    fn test_control_flow_inherits_flatten_from_mod_impl_and_skips_vm_core_exec() {
        let src = r#"
#[obf(flatten)]
mod flat_mod {
    pub fn inside_mod(x: i32) -> i32 {
        let a = x + 1;
        a * 2
    }
}

struct FlatSvc;
#[obf(flatten)]
impl FlatSvc {
    pub fn inside_impl(x: i32) -> i32 {
        let a = x + 3;
        a * 4
    }
}

fn _vm_core_exec_deadbeef(x: u64) -> u64 {
    let y = x + 1;
    y ^ 0x55
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(5151));
        cfg.control_flow.enabled = false;
        cfg.control_flow.threshold_pct = 100;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let mod_part = code
            .split("pub fn inside_mod")
            .nth(1)
            .unwrap()
            .split("struct FlatSvc")
            .next()
            .unwrap();
        let impl_part = code
            .split("pub fn inside_impl")
            .nth(1)
            .unwrap()
            .split("fn _vm_core_exec_deadbeef")
            .next()
            .unwrap();
        let vm_part = code.split("fn _vm_core_exec_deadbeef").nth(1).unwrap();
        assert!(
            mod_part.contains("__obf_state"),
            "mod #[obf(flatten)] failed:\n{code}"
        );
        assert!(
            impl_part.contains("__obf_state"),
            "impl #[obf(flatten)] failed:\n{code}"
        );
        assert!(
            !vm_part.contains("__obf_state"),
            "_vm_core_exec_* must not be flattened:\n{code}"
        );
    }

    #[test]
    fn test_control_flow_diverging_match_semi_and_consuming_self_builder_compile_and_run() {
        let src = r#"
struct Builder(i32);
impl Builder {
    fn push(self, v: i32) -> Self { Self(self.0 + v) }
    fn len(self) -> usize { self.0 as usize }
}

pub fn match_semi_tail(x: i32) -> i32 {
    let y = x + 1;
    match y {
        0 => return 10,
        _ => return 20 + y,
    };
}

pub fn build_consuming() -> usize {
    let b = Builder(1);
    let c = b.push(4);
    let d = c.push(5);
    d.len()
}

fn main() {
    println!("{}|{}|{}", match_semi_tail(-1), match_semi_tail(4), build_consuming());
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(6262));
        cfg.control_flow.enabled = true;
        cfg.control_flow.threshold_pct = 100;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let dir =
            std::env::temp_dir().join(format!("rusob-cfg-match-builder-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rs_path = dir.join("cfg_match_builder.rs");
        let bin_path = dir.join("cfg_match_builder");
        std::fs::write(&rs_path, &code).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "rustc failed:\n{}\n--- code ---\n{code}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().unwrap();
        assert!(run.status.success());
        let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(stdout.trim(), "10|25|10");
    }

    #[test]
    fn test_cfg_high_entropy_ids_shuffled_arms_and_multibit_opaque_predicates() {
        let src = r#"
pub fn compute_typed(x: i32, y: i32) -> i32 {
    let a: i32 = x.wrapping_mul(3);
    let b: i32 = y.wrapping_add(7);
    let c: i32 = a ^ b;
    let d: i32 = c.wrapping_sub(5);
    a.wrapping_add(b).wrapping_add(c).wrapping_add(d)
}

pub fn compute_inferred(v: i32) -> usize {
    let mut buf = Vec::new();
    buf.push(v);
    buf.push(v + 1);
    buf.len()
}

fn main() {
    println!("{}|{}", compute_typed(10, 4), compute_inferred(9));
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(7373));
        cfg.control_flow.enabled = true;
        cfg.control_flow.threshold_pct = 100;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            !code.contains("& 1u32) == 1u32") && !code.contains("& 3u32) == 2u32"),
            "must use multi-bit opaque predicates instead of trivial 1-bit parity checks:\n{code}"
        );
        assert!(
            code.contains("compute_typed") && code.contains("compute_inferred"),
            "expected both functions present in output:\n{code}"
        );

        let dir = std::env::temp_dir().join(format!("rusob-cfg-hardened-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rs_path = dir.join("cfg_hardened.rs");
        let bin_path = dir.join("cfg_hardened");
        std::fs::write(&rs_path, &code).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021", "-D", "warnings"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "rustc -D warnings failed:\n{}\n--- code ---\n{code}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().unwrap();
        assert!(run.status.success());
        let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(stdout.trim(), "78|2");
    }

    #[test]
    fn test_cfg_unwraps_redundant_parens_on_rewritten_bool_conditions_under_deny_warnings() {
        let src = r#"
pub fn check_bools(a: bool, b: bool, c: i32) -> i32 {
    let mut x = c;
    if (a && b) {
        x += 10;
    }
    while (x < 12 && a) {
        x += 1;
    }
    if (a || b) {
        x += 5;
    }
    x
}

fn main() {
    println!("{}|{}", check_bools(true, true, 1), check_bools(false, false, 1));
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(912));
        cfg.control_flow.enabled = true;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let dir = std::env::temp_dir().join(format!("rusob-cfg-parens-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rs_path = dir.join("cfg_parens.rs");
        let bin_path = dir.join("cfg_parens");
        std::fs::write(&rs_path, &code).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021", "-D", "warnings"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "rustc -D warnings failed on rewritten if/while bool conditions:\n{}\n--- code ---\n{code}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().unwrap();
        assert!(run.status.success());
        let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(stdout.trim(), "17|1");
    }

    #[test]
    fn test_cfg_flattens_nested_expr_first_blocks_and_handles_delayed_init() {
        let src = r#"
#[inline(never)]
fn side_add(v: &mut i32, d: i32) {
    *v += d;
}

pub fn nested_and_delayed(cond: bool, mut acc: i32) -> (i32, i32) {
    let delayed: i32;
    if cond {
        side_add(&mut acc, 10);
        side_add(&mut acc, 20);
        delayed = acc + 5;
    } else {
        side_add(&mut acc, 1);
        side_add(&mut acc, 2);
        delayed = acc + 3;
    }

    if cond {
        let x: i32 = 4;
        let y: i32 = x + 6;
        acc += y;
    }
    (acc, delayed)
}

pub fn skipped_nested_does_not_mark_flattened(cond: bool) -> i32 {
    loop {
        if cond {
            let a: i32 = 1;
            let b: i32 = a + 2;
            break b;
        }
        break 0;
    }
}

fn main() {
    let (a1, d1) = nested_and_delayed(true, 100);
    let (a2, d2) = nested_and_delayed(false, 100);
    println!("{}|{}|{}|{}|{}", a1, d1, a2, d2, skipped_nested_does_not_mark_flattened(true));
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(515));
        cfg.control_flow.enabled = true;
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        // Delayed init blocks must remain safely unflattened (non-copy outer delayed var),
        // while the expr-first pure block or inner nested Copy blocks work without error.
        let nested_sec = code
            .split("pub fn nested_and_delayed")
            .nth(1)
            .unwrap()
            .split("pub fn skipped_nested_does_not_mark_flattened")
            .next()
            .unwrap();
        assert!(
            nested_sec.matches("__obf_state").count() >= 2,
            "expected outer and expr-first/nested blocks flattened in nested_and_delayed:\n{nested_sec}"
        );

        let dir = std::env::temp_dir().join(format!("rusob-cfg-nested-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rs_path = dir.join("cfg_nested.rs");
        let bin_path = dir.join("cfg_nested");
        std::fs::write(&rs_path, &code).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021", "-D", "warnings"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "rustc -D warnings failed:\n{}\n--- code ---\n{code}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().unwrap();
        assert!(run.status.success());
        let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(stdout.trim(), "140|135|103|106|3");
    }

    #[test]
    fn test_cfg_nested_expr_first_block_actually_flattens() {
        let src = r#"
#[inline(never)]
fn tick(v: &mut u32) {
    *v = v.wrapping_add(1);
}

#[obf(flatten)]
pub fn run_ticks(cond: bool) -> u32 {
    let mut x: u32 = 0;
    if cond {
        tick(&mut x);
        tick(&mut x);
        tick(&mut x);
    }
    x
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(777));
        cfg.control_flow.enabled = true;
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        // Both outer fn AND the `if cond { tick(..); tick(..); tick(..); }` block must flatten.
        assert!(
            code.matches("let mut __obf_state").count() >= 2,
            "expected nested expr-first block to be flattened too:\n{code}"
        );
    }

    #[test]
    fn test_control_flow_clone_never_tail_and_forbid_warnings_compile() {
        let src = r#"
#![forbid(warnings)]

fn die(code: i32) -> ! {
    std::process::exit(code);
}

fn consume(x: String) -> usize {
    x.len()
}

pub fn check_clone(flag: bool) -> usize {
    let s = String::from("hello");
    let n: usize = consume(s.clone());
    let m: usize = s.len();
    if flag {
        return n + m;
    }
    n + m + 1
}

pub fn fail_hard(x: i32) -> ! {
    let y = x + 1;
    die(y);
}

fn main() {
    println!("{}", check_clone(true));
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(31415));
        cfg.control_flow.enabled = true;
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("#[allow(unreachable_code)]")
                && !code.contains("#[allow(unused_variables"),
            "must not emit #[allow(...)] under #![forbid(warnings)]:\n{code}"
        );
        let dir = std::env::temp_dir().join(format!("rusob_cf_forbid_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let rs_path = dir.join("cf_forbid.rs");
        let bin_path = dir.join(if cfg!(windows) {
            "cf_forbid.exe"
        } else {
            "cf_forbid"
        });
        std::fs::write(&rs_path, &code).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "rustc failed:\n{}\n{code}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "10");
    }

    #[test]
    fn test_control_flow_respects_budget_caps_and_allows_obf_flatten_override() {
        let src = r#"
pub fn short_skip(x: i32) -> i32 {
    let a: i32 = x + 1;
    a
}

pub fn f1(x: i32) -> i32 {
    let a: i32 = x + 1;
    let b: i32 = a * 2;
    let c: i32 = b + 3;
    c
}

pub fn f2(x: i32) -> i32 {
    let a: i32 = x + 4;
    let b: i32 = a * 2;
    let c: i32 = b + 5;
    c
}

#[obf(flatten)]
pub fn forced_fn(x: i32) -> i32 {
    let a: i32 = x + 7;
    a
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::Balanced, Some(101));
        cfg.control_flow.threshold_pct = 100;
        cfg.rename.stealth_names = false;
        cfg.budget.min_cf_stmts = 3;
        cfg.budget.max_flattened_fns_per_file = Some(1);

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        ControlFlowPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let short_part = code
            .split("pub fn short_skip")
            .nth(1)
            .unwrap()
            .split("pub fn f1")
            .next()
            .unwrap();
        let f1_part = code
            .split("pub fn f1")
            .nth(1)
            .unwrap()
            .split("pub fn f2")
            .next()
            .unwrap();
        let f2_part = code
            .split("pub fn f2")
            .nth(1)
            .unwrap()
            .split("pub fn forced_fn")
            .next()
            .unwrap();
        let forced_part = code.split("pub fn forced_fn").nth(1).unwrap();

        assert!(
            !short_part.contains("__obf_state"),
            "2-stmt fn must be skipped when min_cf_stmts=3:\n{short_part}"
        );
        assert!(
            f1_part.contains("__obf_state"),
            "first eligible fn f1 must be flattened:\n{f1_part}"
        );
        assert!(
            !f2_part.contains("__obf_state"),
            "f2 must be skipped once max_flattened_fns_per_file=1 is reached:\n{f2_part}"
        );
        assert!(
            forced_part.contains("__obf_state"),
            "#[obf(flatten)] must bypass min_cf_stmts and per-file cap:\n{forced_part}"
        );
    }
}
