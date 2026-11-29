pub mod benchmark;
pub mod cargo;
pub mod error;
mod mod_obf;
pub mod pipeline;
mod progress;
pub mod report;
pub mod workspace;

pub use benchmark::run_benchmark_suite;
pub use cargo::{
    run_cargo_release_build, run_cargo_release_build_with_jobs, run_cargo_validation,
    run_cargo_validation_with_jobs,
};
pub use error::ValidatorError;
pub use pipeline::{obfuscate_target, obfuscate_target_with_pipeline};
pub use report::{BenchmarkRow, BenchmarkSuiteReport, BloatWarning, ObfuscateReport};

#[cfg(test)]
mod tests {
    use super::*;
    use obf_config::{LevelPreset, ObfConfig};
    use obf_parser::{ObfError, ObfPass, PassContext};
    use obf_passes::PassPipeline;

    struct BrokenSyntaxPass;
    impl ObfPass for BrokenSyntaxPass {
        fn name(&self) -> &'static str {
            "broken-pass"
        }
        fn enabled(&self, _cfg: &ObfConfig) -> bool {
            true
        }
        fn run(&self, file: &mut syn::File, _ctx: &mut PassContext) -> Result<(), ObfError> {
            // Inject an unresolved identifier reference that will fail `cargo check`
            let bad_item: syn::Item = syn::parse_str(
                "fn __broken_fn() { let _ = __non_existent_symbol_that_fails_compile(); }",
            )
            .unwrap();
            file.items.push(bad_item);
            Ok(())
        }
    }

    #[test]
    fn test_obfuscate_single_file_and_dry_run() {
        let tmp = tempfile::tempdir().unwrap();
        let src_file = tmp.path().join("input.rs");
        let out_file = tmp.path().join("output.rs");
        std::fs::write(
            &src_file,
            r#"
pub fn api(x: i32) -> i32 {
    helper(x)
}
fn helper(y: i32) -> i32 {
    let msg = "HELLO_SECRET_WORLD";
    let _ = msg.len();
    y + 42
}
"#,
        )
        .unwrap();

        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(12345));
        cfg.mapping.emit = false;

        let dry_rep = obfuscate_target(&src_file, &out_file, &cfg, true, false, false).unwrap();
        assert_eq!(dry_rep.processed_files.len(), 1);
        assert!(!out_file.exists());

        let rep = obfuscate_target(&src_file, &out_file, &cfg, false, false, false).unwrap();
        assert_eq!(rep.processed_files.len(), 1);
        assert!(out_file.exists());
        assert!(rep.lines_after >= rep.lines_before);
        let out_src = std::fs::read_to_string(&out_file).unwrap();
        assert!(out_src.contains("pub fn api"));
        assert!(!out_src.contains("fn helper"));
        assert!(!out_src.contains("\"HELLO_SECRET_WORLD\""));
    }

    #[test]
    fn test_validator_automatically_rolls_back_pass_that_breaks_cargo_check() {
        let tmp = tempfile::tempdir().unwrap();
        let proj_dir = tmp.path().join("mini-proj");
        let out_dir = tmp.path().join("mini-proj-obf");
        std::fs::create_dir_all(proj_dir.join("src")).unwrap();
        std::fs::write(
            proj_dir.join("Cargo.toml"),
            "[package]\nname = \"mini-proj\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            proj_dir.join("src/lib.rs"),
            "pub fn public_add(a: i32) -> i32 { private_helper(a) }\nfn private_helper(x: i32) -> i32 { x + 1 }\n",
        )
        .unwrap();

        let pipeline = PassPipeline::with_passes(vec![
            Box::new(obf_passes::RenamePass),
            Box::new(BrokenSyntaxPass),
        ]);
        let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(42));
        let rep = obfuscate_target_with_pipeline(
            &proj_dir, &out_dir, &cfg, &pipeline, false, true, false,
        )
        .unwrap();

        assert_eq!(rep.executed_passes, vec!["rename"]);
        assert_eq!(rep.rolled_back_passes, vec!["broken-pass"]);
        let final_code = std::fs::read_to_string(out_dir.join("src/lib.rs")).unwrap();
        assert!(!final_code.contains("__broken_fn"));
        assert!(final_code.contains("pub fn public_add"));
    }

    #[test]
    fn test_validator_fails_closed_when_all_active_passes_roll_back() {
        let tmp = tempfile::tempdir().unwrap();
        let proj_dir = tmp.path().join("fail-closed-proj");
        let out_dir = tmp.path().join("fail-closed-proj-obf");
        std::fs::create_dir_all(proj_dir.join("src")).unwrap();
        std::fs::write(
            proj_dir.join("Cargo.toml"),
            "[package]\nname = \"fail-closed-proj\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            proj_dir.join("src/lib.rs"),
            "pub fn public_add(a: i32) -> i32 { a + 1 }\n",
        )
        .unwrap();

        let pipeline = PassPipeline::with_passes(vec![Box::new(BrokenSyntaxPass)]);
        let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(42));
        let res = obfuscate_target_with_pipeline(
            &proj_dir, &out_dir, &cfg, &pipeline, false, true, false,
        );
        assert!(
            res.is_err(),
            "Expected fail-closed Err when all active passes roll back, got Ok"
        );
    }

    #[test]
    fn test_validator_resolves_workspace_inherited_manifest_and_skips_dot_cargo() {
        let tmp = tempfile::tempdir().unwrap();
        let ws_dir = tmp.path().join("ws");
        let crate_dir = ws_dir.join("crates/sub");
        let out_dir = tmp.path().join("sub-obf");
        std::fs::create_dir_all(crate_dir.join("src")).unwrap();
        std::fs::create_dir_all(crate_dir.join(".cargo")).unwrap();
        std::fs::write(
            crate_dir.join(".cargo/config.toml"),
            "[build]\nrustc-wrapper = \"/bin/false\"\n",
        )
        .unwrap();
        std::fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/sub\"]\n[workspace.package]\nversion = \"0.2.0\"\nedition = \"2021\"\nlicense = \"MIT\"\n",
        )
        .unwrap();
        std::fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"sub\"\nversion.workspace = true\nedition.workspace = true\nlicense.workspace = true\n",
        )
        .unwrap();
        std::fs::write(
            crate_dir.join("src/lib.rs"),
            "pub fn compute(x: i32) -> i32 { helper(x) }\nfn helper(v: i32) -> i32 { v + 10 }\n",
        )
        .unwrap();

        let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(42));
        let rep = obfuscate_target(&crate_dir, &out_dir, &cfg, false, true, false).unwrap();
        assert!(!rep.executed_passes.is_empty());
        assert!(
            !out_dir.join(".cargo/config.toml").exists(),
            ".cargo/config.toml should not be copied to output workspace"
        );
    }

    #[test]
    fn test_incremental_single_file_edit_preserves_unchanged_file_mtime() {
        let tmp = tempfile::tempdir().unwrap();
        let proj_dir = tmp.path().join("inc-proj");
        let out_dir = tmp.path().join("inc-proj-obf");
        std::fs::create_dir_all(proj_dir.join("src")).unwrap();
        std::fs::write(
            proj_dir.join("Cargo.toml"),
            "[package]\nname = \"inc-proj\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            proj_dir.join("src/lib.rs"),
            "pub mod helper;\npub fn a(x: i32) -> i32 { let v = x + 1; v }\n",
        )
        .unwrap();
        std::fs::write(
            proj_dir.join("src/helper.rs"),
            "pub fn b(y: i32) -> i32 { let w = y + 2; w }\n",
        )
        .unwrap();

        let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(2026));
        obfuscate_target(&proj_dir, &out_dir, &cfg, false, false, false).unwrap();

        let out_lib = out_dir.join("src/lib.rs");
        let out_helper = out_dir.join("src/helper.rs");
        let lib_mtime_1 = std::fs::metadata(&out_lib).unwrap().modified().unwrap();
        let helper_mtime_1 = std::fs::metadata(&out_helper).unwrap().modified().unwrap();
        let helper_code_1 = std::fs::read_to_string(&out_helper).unwrap();

        // Sleep >1s so even filesystems with 1s mtime granularity detect a timestamp change
        std::thread::sleep(std::time::Duration::from_millis(1100));

        std::fs::write(
            proj_dir.join("src/helper.rs"),
            "pub fn b(y: i32) -> i32 { let w = y + 99; w }\n",
        )
        .unwrap();
        obfuscate_target(&proj_dir, &out_dir, &cfg, false, false, false).unwrap();

        let lib_mtime_2 = std::fs::metadata(&out_lib).unwrap().modified().unwrap();
        let helper_mtime_2 = std::fs::metadata(&out_helper).unwrap().modified().unwrap();
        let helper_code_2 = std::fs::read_to_string(&out_helper).unwrap();

        assert_eq!(
            lib_mtime_2, lib_mtime_1,
            "unchanged file mtime must stay identical"
        );
        assert!(
            helper_mtime_2 > helper_mtime_1,
            "modified file mtime should advance"
        );
        assert_ne!(helper_code_2, helper_code_1);
        assert!(helper_code_2.contains("99"));
    }

    #[test]
    fn test_high_preset_preserves_macros_ffi_raii_drop_order_and_lifetimes() {
        let tmp = tempfile::tempdir().unwrap();
        let proj_dir = tmp.path().join("edge-proj");
        let out_dir = tmp.path().join("edge-proj-obf");
        std::fs::create_dir_all(proj_dir.join("src")).unwrap();
        std::fs::write(
            proj_dir.join("Cargo.toml"),
            "[package]\nname = \"edge-proj\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            proj_dir.join("src/lib.rs"),
            r#"
use std::sync::Mutex;

macro_rules! make_offset_fn {
    ($name:ident, $delta:expr) => {
        fn $name(input: i32) -> i32 {
            let local_offset = $delta;
            input + local_offset
        }
    };
}

make_offset_fn!(macro_added_fn, 17);

#[repr(C)]
pub struct FfiPair {
    pub tag: u32,
    pub value: i32,
}

#[no_mangle]
pub extern "C" fn c_abi_sum(pair: FfiPair) -> i32 {
    let base: i32 = pair.value;
    let extra: i32 = pair.tag as i32;
    base + extra
}

pub unsafe fn raw_ptr_sum(ptr: *const i32, count: usize) -> i32 {
    let mut acc: i32 = 0;
    let mut idx: usize = 0;
    while idx < count {
        acc += *ptr.add(idx);
        idx += 1;
    }
    acc
}

fn secret_locked_update(m: &Mutex<i32>, delta: i32) -> i32 {
    {
        let mut guard = m.lock().unwrap();
        *guard += delta;
    }
    // Must not deadlock: temporary MutexGuard from `if` condition drops before body runs.
    if *m.lock().unwrap() > 0 {
        let mut second = m.lock().unwrap();
        *second += 0;
        *second
    } else {
        0
    }
}

trait DynReducer {
    fn reduce(&self, x: i32) -> i32;
}

struct PrivateReducer {
    bias: i32,
}

impl DynReducer for PrivateReducer {
    fn reduce(&self, x: i32) -> i32 {
        x + self.bias
    }
}

async fn async_step(a: i32, b: i32) -> i32 {
    let sum = a + b;
    sum * 2
}

fn poll_once<F: std::future::Future<Output = T>, T>(fut: F) -> T {
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn noop_clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(noop_clone, noop, noop, noop);

    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut pinned = pin!(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("unexpected Pending"),
    }
}

fn longest_slice<'a>(left: &'a str, right: &'a str) -> &'a str {
    if left.len() >= right.len() {
        left
    } else {
        right
    }
}

pub fn run_edge_pipeline(flag: bool) -> i32 {
    let mtx = Mutex::new(10);
    let updated = secret_locked_update(&mtx, 5);
    let arr = [1i32, 2, 3];
    let ptr_sum = unsafe {
        if flag && !arr.is_empty() {
            raw_ptr_sum(arr.as_ptr(), arr.len())
        } else {
            0
        }
    };
    let reducer: Box<dyn DynReducer> = Box::new(PrivateReducer { bias: 3 });
    let dyn_val = reducer.reduce(0);
    let async_val = poll_once(async_step(2, 3));
    let _edge_min: i32 = i32::MIN;
    let _edge_u8: u8 = 255;
    let _edge_i8: i8 = 127;
    let s = longest_slice("ALPHA_TOKEN_LONG", "BETA");
    let tag_name = stringify!(macro_added_fn);
    let msg = format!("{tag_name}:{s}");
    assert!(msg.starts_with("macro_added_fn:"));
    macro_added_fn(updated + ptr_sum + dyn_val + async_val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_cases_runtime_behavior() {
        assert_eq!(run_edge_pipeline(true), 15 + 6 + 3 + 10 + 17);
        assert_eq!(c_abi_sum(FfiPair { tag: 4, value: 38 }), 42);
    }
}
"#,
        )
        .unwrap();

        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(2026));
        let rep = obfuscate_target(&proj_dir, &out_dir, &cfg, false, true, true).unwrap();
        assert!(
            rep.rolled_back_passes.is_empty(),
            "No passes should roll back on edge cases, rolled back: {:?}",
            rep.rolled_back_passes
        );
        let out_src = std::fs::read_to_string(out_dir.join("src/lib.rs")).unwrap();
        assert!(out_src.contains("pub extern \"C\" fn c_abi_sum"));
        assert!(out_src.contains("pub unsafe fn raw_ptr_sum"));
    }

    #[test]
    fn test_high_preset_no_std_and_deny_unsafe_compiles_without_rollback() {
        let tmp = tempfile::tempdir().unwrap();
        let proj_dir = tmp.path().join("nostd-proj");
        let out_dir = tmp.path().join("nostd-proj-obf");
        std::fs::create_dir_all(proj_dir.join("src")).unwrap();
        std::fs::write(
            proj_dir.join("Cargo.toml"),
            "[package]\nname = \"nostd-proj\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lints.rust]\nunsafe_code = \"deny\"\n",
        )
        .unwrap();
        std::fs::write(
            proj_dir.join("src/lib.rs"),
            r#"
#![no_std]
#![deny(unsafe_code)]

pub fn entry(x: i32, ok: bool) -> i32 {
    let a: i32 = private_step(x);
    let b: i32 = a + 42;
    if ok && b > 0 {
        b * 2
    } else {
        b
    }
}

fn private_step(v: i32) -> i32 {
    let delta: i32 = 1337;
    v.wrapping_add(delta)
}
"#,
        )
        .unwrap();

        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(999));
        let rep = obfuscate_target(&proj_dir, &out_dir, &cfg, false, true, false).unwrap();
        assert!(
            rep.rolled_back_passes.is_empty(),
            "No passes should roll back on #![no_std] + deny(unsafe_code), rolled back: {:?}",
            rep.rolled_back_passes
        );
        let out_src = std::fs::read_to_string(out_dir.join("src/lib.rs")).unwrap();
        assert!(!out_src.contains("unsafe {"));
        assert!(!out_src.contains("unsafe extern"));
        assert!(!out_src.contains("::std::"));

        // Verify pure `#![no_std]` library compilation with rustc (without test-harness `std`).
        let rustc_out = std::process::Command::new("rustc")
            .arg("--edition")
            .arg("2021")
            .arg("--crate-type")
            .arg("lib")
            .arg("-D")
            .arg("unsafe_code")
            .arg(out_dir.join("src/lib.rs"))
            .arg("-o")
            .arg(tmp.path().join("libnostd_proj.rlib"))
            .output()
            .unwrap();
        assert!(
            rustc_out.status.success(),
            "rustc --crate-type lib failed on #![no_std] output:\n{}\n--- src ---\n{}",
            String::from_utf8_lossy(&rustc_out.stderr),
            out_src
        );
    }

    #[test]
    fn test_high_preset_renames_private_module_files_and_crate_internal_items() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src_mod_obf");
        let out_dir = tmp.path().join("out_mod_obf");
        std::fs::create_dir_all(src_dir.join("src")).unwrap();
        std::fs::write(
            src_dir.join("Cargo.toml"),
            "[package]\nname = \"mod_obf_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            src_dir.join("src/main.rs"),
            r#"
mod secret_billing;
use crate::secret_billing::compute_invoice_total;

fn main() {
    println!("{}", compute_invoice_total(21));
}
"#,
        )
        .unwrap();
        std::fs::write(
            src_dir.join("src/secret_billing.rs"),
            r#"
pub(crate) fn compute_invoice_total(v: i32) -> i32 {
    v * 2
}
"#,
        )
        .unwrap();

        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(2028));
        assert!(cfg.rename.obfuscate_modules);
        assert_eq!(cfg.rename.scope, obf_config::RenameScope::CrateInternal);

        let report = obfuscate_target(&src_dir, &out_dir, &cfg, false, true, false).unwrap();
        assert!(report.rolled_back_passes.is_empty());

        // Original private module file must be gone and replaced with a stealth filename
        assert!(!out_dir.join("src/secret_billing.rs").exists());
        let main_out = std::fs::read_to_string(out_dir.join("src/main.rs")).unwrap();
        assert!(!main_out.contains("mod secret_billing;"));
        assert!(!main_out.contains("secret_billing::"));
        assert!(report
            .processed_files
            .iter()
            .all(|f| !f.contains("secret_billing")));

        let rel_dir = run_cargo_release_build(&out_dir).unwrap();
        let bin_name = format!("mod_obf_demo{}", std::env::consts::EXE_SUFFIX);
        let bin_out = std::process::Command::new(rel_dir.join(bin_name))
            .output()
            .unwrap();
        assert!(bin_out.status.success());
        assert_eq!(String::from_utf8_lossy(&bin_out.stdout).trim(), "42");
    }

    #[test]
    fn test_tiered_workspace_per_crate_mod_obf_and_budget_actions() {
        let tmp = tempfile::tempdir().unwrap();
        let ws_dir = tmp.path().join("ws-tiered");
        let core_dir = ws_dir.join("crates/core");
        let ui_dir = ws_dir.join("crates/ui");
        std::fs::create_dir_all(core_dir.join("src")).unwrap();
        std::fs::create_dir_all(ui_dir.join("src")).unwrap();
        std::fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/core\", \"crates/ui\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::write(
            core_dir.join("Cargo.toml"),
            "[package]\nname = \"demo-core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ui_dir.join("Cargo.toml"),
            "[package]\nname = \"demo-ui\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();

        let mut core_lines = String::from("mod secret_core;\npub fn core_entry(x: i32) -> i32 {\n");
        for i in 0..24 {
            core_lines.push_str(&format!("    let v{i}: i32 = x + {i};\n"));
        }
        core_lines.push_str("    secret_core::calc(v23)\n}\n");
        std::fs::write(core_dir.join("src/lib.rs"), &core_lines).unwrap();
        std::fs::write(
            core_dir.join("src/secret_core.rs"),
            "pub(crate) fn calc(v: i32) -> i32 { v * 3 }\n",
        )
        .unwrap();
        std::fs::write(
            ui_dir.join("src/lib.rs"),
            "mod ui_widget;\npub fn draw_ui(x: i32) -> i32 { ui_widget::widget_fn(x) }\n",
        )
        .unwrap();
        std::fs::write(
            ui_dir.join("src/ui_widget.rs"),
            "pub(crate) fn widget_fn(x: i32) -> i32 { let msg = \"UI_PLAIN_LABEL\"; let _ = msg; x + 1 }\n",
        )
        .unwrap();

        // 1. Global low/light with `[[module]] crate = "demo-core" level = "high"`:
        // Verify mod-obf runs ONLY on demo-core (even though global obfuscate_modules=false)
        // and control-flow/strings skip demo-ui.
        let toml_tiered = r#"
[general]
level = "low"
seed = 2026

[[module]]
crate = "demo-core"
level = "high"
"#;
        let out_tiered = tmp.path().join("out-tiered");
        let cfg_tiered =
            ObfConfig::resolve(Some(toml_tiered), &obf_config::CliOverrides::default()).unwrap();
        let rep = obfuscate_target(&ws_dir, &out_tiered, &cfg_tiered, false, true, false).unwrap();
        assert!(
            rep.executed_passes.contains(&"mod-obf"),
            "mod-obf must run for per-crate high rule even when global is low: {:?}",
            rep.executed_passes
        );
        assert!(!out_tiered.join("crates/core/src/secret_core.rs").exists());
        assert!(out_tiered.join("crates/ui/src/ui_widget.rs").exists());
        let ui_out =
            std::fs::read_to_string(out_tiered.join("crates/ui/src/ui_widget.rs")).unwrap();
        assert!(ui_out.contains("\"UI_PLAIN_LABEL\""));
        assert!(!ui_out.contains("__obf_state"));

        let out_warn = tmp.path().join("out-warn");
        let mut cfg_warn = ObfConfig::from_preset(LevelPreset::High, Some(10));
        cfg_warn.budget.max_expansion_pct = Some(110);
        cfg_warn.budget.on_exceed = obf_config::BudgetAction::Warn;
        let rep_warn =
            obfuscate_target(&ws_dir, &out_warn, &cfg_warn, false, false, false).unwrap();
        assert!(
            !rep_warn.bloat_warnings.is_empty(),
            "BudgetAction::Warn must report bloat warning"
        );

        let out_cap = tmp.path().join("out-cap");
        let mut cfg_cap = ObfConfig::from_preset(LevelPreset::High, Some(10));
        cfg_cap.budget.max_expansion_pct = Some(110);
        cfg_cap.budget.on_exceed = obf_config::BudgetAction::Cap;
        let rep_cap = obfuscate_target(&ws_dir, &out_cap, &cfg_cap, false, false, false).unwrap();
        assert!(
            rep_cap.bloat_warnings.iter().any(|w| w.capped),
            "BudgetAction::Cap must mark capped=true: {:?}",
            rep_cap.bloat_warnings
        );
        let core_capped = std::fs::read_to_string(out_cap.join("crates/core/src/lib.rs")).unwrap();
        assert!(
            !core_capped.contains("Option::take"),
            "capped heavy control-flow must have been reverted"
        );

        let out_err = tmp.path().join("out-err");
        let mut cfg_err = ObfConfig::from_preset(LevelPreset::High, Some(10));
        cfg_err.budget.max_expansion_pct = Some(110);
        cfg_err.budget.on_exceed = obf_config::BudgetAction::Error;
        let err = obfuscate_target(&ws_dir, &out_err, &cfg_err, false, false, false).unwrap_err();
        assert!(
            matches!(err, ValidatorError::BudgetExceeded { .. }),
            "expected BudgetExceeded error, got {err:?}"
        );
    }

    struct SelectiveFaultPass {
        pass_name: &'static str,
        fault_rel_suffix: &'static str,
    }

    impl obf_parser::ObfPass for SelectiveFaultPass {
        fn name(&self) -> &'static str {
            self.pass_name
        }

        fn enabled(&self, _cfg: &ObfConfig) -> bool {
            true
        }

        fn run(
            &self,
            file: &mut syn::File,
            ctx: &mut obf_parser::PassContext,
        ) -> Result<(), obf_parser::ObfError> {
            let norm = ctx.current_file.replace('\\', "/");
            if norm == self.fault_rel_suffix {
                let bad_fn: syn::Item =
                    syn::parse_str("fn __selective_broken() { let _x: i32 = \"not_an_int\"; }")
                        .unwrap();
                file.items.push(bad_fn);
            } else {
                let marker_fn: syn::Item =
                    syn::parse_str("fn __selective_ok_marker() -> i32 { 77 }").unwrap();
                file.items.push(marker_fn);
            }
            Ok(())
        }
    }

    #[test]
    fn test_per_file_rollback_keeps_parallel_pass_on_healthy_files() {
        let tmp = tempfile::tempdir().unwrap();
        let ws_dir = tmp.path().join("ws-per-file");
        let out_dir = tmp.path().join("ws-per-file-out");
        std::fs::create_dir_all(ws_dir.join("crates/crate-ok/src")).unwrap();
        std::fs::create_dir_all(ws_dir.join("crates/crate-bad/src")).unwrap();
        std::fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/crate-ok\", \"crates/crate-bad\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws_dir.join("crates/crate-ok/Cargo.toml"),
            "[package]\nname = \"crate-ok\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws_dir.join("crates/crate-ok/src/lib.rs"),
            "pub fn ok_api() -> i32 { 1 }\n",
        )
        .unwrap();
        std::fs::write(
            ws_dir.join("crates/crate-bad/Cargo.toml"),
            "[package]\nname = \"crate-bad\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws_dir.join("crates/crate-bad/src/lib.rs"),
            "pub mod good;\npub mod bad;\n",
        )
        .unwrap();
        std::fs::write(
            ws_dir.join("crates/crate-bad/src/good.rs"),
            "pub fn good_fn() -> i32 { 2 }\n",
        )
        .unwrap();
        std::fs::write(
            ws_dir.join("crates/crate-bad/src/bad.rs"),
            "pub fn bad_fn() -> i32 { 3 }\n",
        )
        .unwrap();

        let pipeline = PassPipeline::with_passes(vec![Box::new(SelectiveFaultPass {
            pass_name: "selective-pass",
            fault_rel_suffix: "crates/crate-bad/src/bad.rs",
        })]);
        let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(7));
        let rep =
            obfuscate_target_with_pipeline(&ws_dir, &out_dir, &cfg, &pipeline, false, true, false)
                .unwrap();

        assert!(
            rep.executed_passes.contains(&"selective-pass"),
            "parallel pass must stay executed via per-file rollback: {:?}",
            rep.executed_passes
        );
        assert!(
            rep.rolled_back_passes.is_empty(),
            "whole pass must not roll back: {:?}",
            rep.rolled_back_passes
        );
        assert_eq!(
            rep.rolled_back_files,
            vec![("selective-pass", "crates/crate-bad/src/bad.rs".to_string())]
        );

        let bad_out = std::fs::read_to_string(out_dir.join("crates/crate-bad/src/bad.rs")).unwrap();
        let good_out =
            std::fs::read_to_string(out_dir.join("crates/crate-bad/src/good.rs")).unwrap();
        let ok_out = std::fs::read_to_string(out_dir.join("crates/crate-ok/src/lib.rs")).unwrap();
        assert!(!bad_out.contains("__selective_broken"));
        assert!(good_out.contains("__selective_ok_marker"));
        assert!(ok_out.contains("__selective_ok_marker"));
    }

    #[test]
    fn test_per_file_rollback_exact_path_match_does_not_revert_same_basename_in_other_crate() {
        let tmp = tempfile::tempdir().unwrap();
        let ws_dir = tmp.path().join("ws-exact-match");
        let out_dir = tmp.path().join("ws-exact-match-out");
        std::fs::create_dir_all(ws_dir.join("crates/crate-a/src")).unwrap();
        std::fs::create_dir_all(ws_dir.join("crates/crate-b/src")).unwrap();
        std::fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/crate-a\", \"crates/crate-b\"]\n",
        )
        .unwrap();
        for name in ["crate-a", "crate-b"] {
            std::fs::write(
                ws_dir.join(format!("crates/{name}/Cargo.toml")),
                format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
            )
            .unwrap();
            std::fs::write(
                ws_dir.join(format!("crates/{name}/src/lib.rs")),
                "pub mod shared;\n",
            )
            .unwrap();
            std::fs::write(
                ws_dir.join(format!("crates/{name}/src/shared.rs")),
                "pub fn val() -> i32 { 10 }\n",
            )
            .unwrap();
        }

        let pipeline = PassPipeline::with_passes(vec![Box::new(SelectiveFaultPass {
            pass_name: "exact-pass",
            fault_rel_suffix: "crates/crate-b/src/shared.rs",
        })]);
        let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(9));
        let rep =
            obfuscate_target_with_pipeline(&ws_dir, &out_dir, &cfg, &pipeline, false, true, false)
                .unwrap();

        assert_eq!(
            rep.rolled_back_files,
            vec![("exact-pass", "crates/crate-b/src/shared.rs".to_string())]
        );
        let a_shared =
            std::fs::read_to_string(out_dir.join("crates/crate-a/src/shared.rs")).unwrap();
        let b_shared =
            std::fs::read_to_string(out_dir.join("crates/crate-b/src/shared.rs")).unwrap();
        assert!(
            a_shared.contains("__selective_ok_marker"),
            "crate-a/src/shared.rs must NOT be reverted when only crate-b/src/shared.rs failed"
        );
        assert!(!b_shared.contains("__selective_broken"));
    }

    struct BreakApiInCrateAPass;

    impl obf_parser::ObfPass for BreakApiInCrateAPass {
        fn name(&self) -> &'static str {
            "break-api-pass"
        }

        fn enabled(&self, _cfg: &ObfConfig) -> bool {
            true
        }

        fn mutates_symbols(&self) -> bool {
            // Non-parallel pass so it breaks reverse-dep `crate-b` only when checked together.
            true
        }

        fn run(
            &self,
            file: &mut syn::File,
            ctx: &mut obf_parser::PassContext,
        ) -> Result<(), obf_parser::ObfError> {
            let norm = ctx.current_file.replace('\\', "/");
            if norm == "crates/crate-a/src/lib.rs" {
                // Change return type of `api_val` from i32 to u64 -> crate-a still compiles,
                // but reverse-dep crate-b (`let x: i32 = crate_a::api_val();`) fails!
                *file = syn::parse_str("pub fn api_val() -> u64 { 42 }\n").unwrap();
            }
            Ok(())
        }
    }

    #[test]
    fn test_targeted_fallback_expands_on_reverse_dep_failure_in_final_check() {
        let tmp = tempfile::tempdir().unwrap();
        let ws_dir = tmp.path().join("ws-revdep");
        let out_dir = tmp.path().join("ws-revdep-out");
        std::fs::create_dir_all(ws_dir.join("crates/crate-a/src")).unwrap();
        std::fs::create_dir_all(ws_dir.join("crates/crate-b/src")).unwrap();
        std::fs::create_dir_all(ws_dir.join("crates/crate-c/src")).unwrap();
        std::fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/crate-a\", \"crates/crate-b\", \"crates/crate-c\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws_dir.join("crates/crate-a/Cargo.toml"),
            "[package]\nname = \"crate-a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws_dir.join("crates/crate-a/src/lib.rs"),
            "pub fn api_val() -> i32 { 42 }\n",
        )
        .unwrap();
        std::fs::write(
            ws_dir.join("crates/crate-b/Cargo.toml"),
            "[package]\nname = \"crate-b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncrate-a = { path = \"../crate-a\" }\n",
        )
        .unwrap();
        std::fs::write(
            ws_dir.join("crates/crate-b/src/lib.rs"),
            "pub fn use_a() -> i32 { let x: i32 = crate_a::api_val(); x }\n",
        )
        .unwrap();
        std::fs::write(
            ws_dir.join("crates/crate-c/Cargo.toml"),
            "[package]\nname = \"crate-c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws_dir.join("crates/crate-c/src/lib.rs"),
            "pub fn c_ok() -> i32 { 5 }\n",
        )
        .unwrap();

        let pipeline = PassPipeline::with_passes(vec![
            Box::new(BreakApiInCrateAPass),
            Box::new(SelectiveFaultPass {
                pass_name: "fault-c",
                fault_rel_suffix: "crates/crate-c/src/lib.rs",
            }),
        ]);
        let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(11));
        let rep =
            obfuscate_target_with_pipeline(&ws_dir, &out_dir, &cfg, &pipeline, false, true, false)
                .unwrap();

        assert!(
            rep.rolled_back_passes.contains(&"break-api-pass"),
            "reverse-dep breaking pass must be rolled back: {:?}",
            rep.rolled_back_passes
        );
        assert!(
            rep.executed_passes.contains(&"fault-c"),
            "parallel pass must stay executed on healthy crates: {:?}",
            rep.executed_passes
        );
        assert_eq!(
            rep.rolled_back_files,
            vec![("fault-c", "crates/crate-c/src/lib.rs".to_string())]
        );
        // Final workspace must compile cleanly.
        run_cargo_validation(&out_dir, false).unwrap();
    }
}
