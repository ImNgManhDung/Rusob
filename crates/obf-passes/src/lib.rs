pub mod fuzzing;

pub use obf_parser::{file_has_obf_flag, CrateContext, ObfError, ObfPass, PassContext};
pub use obf_pass_control_flow::ControlFlowPass;
pub use obf_pass_dead_code::DeadCodePass;
pub use obf_pass_numeric::NumericPass;
pub use obf_pass_rename::RenamePass;
pub use obf_pass_runtime_shield::RuntimeShieldPass;
pub use obf_pass_server_split::ServerSplitPass;
pub use obf_pass_string_encrypt::StringEncryptPass;
pub use obf_pass_virtualize::VirtualizePass;

pub struct PassPipeline {
    passes: Vec<Box<dyn ObfPass>>,
}

impl Default for PassPipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl PassPipeline {
    pub fn new() -> Self {
        Self {
            passes: vec![
                Box::new(ServerSplitPass),
                Box::new(RuntimeShieldPass),
                Box::new(RenamePass),
                Box::new(VirtualizePass),
                Box::new(NumericPass),
                Box::new(DeadCodePass),
                Box::new(StringEncryptPass),
                Box::new(ControlFlowPass),
            ],
        }
    }

    pub fn with_passes(passes: Vec<Box<dyn ObfPass>>) -> Self {
        Self { passes }
    }

    pub fn passes(&self) -> &[Box<dyn ObfPass>] {
        &self.passes
    }

    pub fn is_pass_active_for_file(
        pass: &dyn ObfPass,
        file: &syn::File,
        cfg: &obf_config::ObfConfig,
    ) -> bool {
        if pass.name() == "virtualize" && cfg.virtualize.suppressed {
            return false;
        }
        let attr_requested = pass
            .obf_attr_flag()
            .is_some_and(|flag| file_has_obf_flag(file, flag));
        let targets_requested = (pass.name() == "virtualize" && !cfg.virtualize.targets.is_empty())
            || (pass.name() == "server-split" && !cfg.server_split.targets.is_empty());
        pass.enabled(cfg) || attr_requested || targets_requested
    }

    pub fn run_all(
        &self,
        file: &mut syn::File,
        ctx: &mut PassContext,
    ) -> Result<Vec<&'static str>, ObfError> {
        let mut executed = Vec::new();
        for pass in &self.passes {
            if Self::is_pass_active_for_file(pass.as_ref(), file, ctx.config) {
                ctx.reseed_for_pass(pass.name());
                pass.run(file, ctx)?;
                executed.push(pass.name());
            }
        }
        Ok(executed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obf_codegen::generate_rust_code;
    use obf_config::{LevelPreset, ObfConfig};
    use obf_mapping::MappingStore;
    use obf_parser::{parse_rust_file, resolve_symbols};

    #[test]
    fn test_pipeline_deterministic_same_seed_produces_identical_output() {
        let src = r#"
pub fn verify_license(code: i32) -> String {
    let computed = transform_code(code);
    if computed > 100 {
        let msg = "VALID_LICENSE_KEY";
        msg.to_string()
    } else {
        let err = "INVALID_KEY_ERR";
        err.to_string()
    }
}

fn transform_code(v: i32) -> i32 {
    let offset = 42;
    v * 3 + offset
}
"#;
        let run_once = |seed: u64| -> (String, String) {
            let cfg = ObfConfig::from_preset(LevelPreset::High, Some(seed));
            let mut ast = parse_rust_file(src).unwrap();
            let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
            let mut mapping = MappingStore::new(cfg.general.seed);
            let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
            let pipeline = PassPipeline::new();
            pipeline.run_all(&mut ast, &mut ctx).unwrap();
            (generate_rust_code(&ast), mapping.to_json().unwrap())
        };

        let (out1, map1) = run_once(20261112);
        let (out2, map2) = run_once(20261112);
        let (out3, _) = run_once(99999999);

        assert_eq!(
            out1, out2,
            "Same seed must produce identical output byte-for-byte"
        );
        assert_eq!(map1, map2, "Same seed must produce identical mapping.json");
        assert_ne!(
            out1, out3,
            "Different seed must produce different obfuscated output"
        );
    }

    #[test]
    fn test_pipeline_order_places_dead_code_before_string_encrypt() {
        let pipeline = PassPipeline::new();
        let names: Vec<&'static str> = pipeline.passes().iter().map(|p| p.name()).collect();
        assert_eq!(
            names,
            vec![
                "server-split",
                "runtime-shield",
                "rename",
                "virtualize",
                "numeric",
                "dead-code",
                "string-encrypt",
                "control-flow",
            ]
        );
    }

    #[test]
    fn test_server_split_targets_activate_pass_when_disabled() {
        let src = r#"
pub fn secret_fn(x: i32) -> i32 {
    x + 1
}
"#;
        let ast = parse_rust_file(src).unwrap();
        let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(2026));
        cfg.server_split.enabled = false;
        cfg.server_split.targets.clear();

        assert!(
            !PassPipeline::is_pass_active_for_file(&ServerSplitPass, &ast, &cfg),
            "server-split should be inactive when disabled and targets is empty"
        );

        cfg.server_split.targets.push("secret_fn".to_string());
        assert!(
            PassPipeline::is_pass_active_for_file(&ServerSplitPass, &ast, &cfg),
            "server-split should be active when targets is non-empty even if enabled=false"
        );
    }

    #[test]
    fn test_guard_fn_and_linux_vault_decryption_have_no_reentrant_guard_cycle() {
        use std::collections::{HashMap, HashSet};
        use syn::visit::{self, Visit};

        let src = r#"
fn mix_round(acc: u64, b: u8) -> u64 {
    acc.rotate_left(5).wrapping_add((b as u64) ^ 0xA5u64)
}

#[obf(virtualize)]
pub fn verify_license(key: &[u8], tag: &str, rounds: u8) -> u64 {
    let mut acc: u64 = 0x7331_CAFE_BABE_1337u64;
    if key.is_empty() || tag.is_empty() {
        return 0u64;
    }
    for i in 0..rounds {
        let b = key[(i as usize) % key.len()];
        let t = tag.as_bytes()[(i as usize) % tag.len()];
        acc = mix_round(acc, b ^ t);
    }
    acc ^ (rounds as u64)
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(778899));
        cfg.virtualize.obfuscate_interpreter = true;
        cfg.virtualize.encrypt_bytecode = true;
        cfg.virtualize.integrity_check = true;
        cfg.virtualize.anti_debug_hook = true;

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
        PassPipeline::new().run_all(&mut ast, &mut ctx).unwrap();

        let guard_name = obf_parser::runtime_guard_ident_for(
            cfg.general.seed,
            "src/lib.rs",
            cfg.rename.stealth_names,
        );
        let out = generate_rust_code(&ast);
        let parsed = parse_rust_file(&out).expect("generated code parses cleanly");

        struct CalleeCollector(HashSet<String>);
        impl<'ast> Visit<'ast> for CalleeCollector {
            fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
                if let syn::Expr::Path(ep) = &*node.func {
                    if let Some(last) = ep.path.segments.last() {
                        self.0.insert(last.ident.to_string());
                    }
                }
                visit::visit_expr_call(self, node);
            }
        }

        let mut fn_callees: HashMap<String, HashSet<String>> = HashMap::new();
        for item in &parsed.items {
            if let syn::Item::Fn(f) = item {
                let mut col = CalleeCollector(HashSet::new());
                col.visit_block(&f.block);
                fn_callees.insert(f.sig.ident.to_string(), col.0);
            }
        }

        // BFS from functions called by `guard_fn` (such as vault wrappers / decoders):
        // none of them may ever call back into `guard_fn`, which on Linux would re-enter
        // the `OnceLock::get_or_init` decrypting `/proc/self/status` and deadlock.
        let direct = fn_callees
            .get(&guard_name)
            .unwrap_or_else(|| panic!("missing guard function `{guard_name}` in:\n{out}"));
        let mut queue: Vec<String> = direct
            .iter()
            .filter(|name| *name != &guard_name && fn_callees.contains_key(*name))
            .cloned()
            .collect();
        let mut visited: HashSet<String> = HashSet::new();
        while let Some(cur) = queue.pop() {
            if !visited.insert(cur.clone()) {
                continue;
            }
            if let Some(callees) = fn_callees.get(&cur) {
                assert!(
                    !callees.contains(&guard_name),
                    "re-entrant guard cycle detected: `{cur}` (reachable from `{guard_name}`) calls `{guard_name}`!\n{out}"
                );
                for next in callees {
                    if fn_callees.contains_key(next) && !visited.contains(next) {
                        queue.push(next.clone());
                    }
                }
            }
        }
    }

    #[test]
    fn test_runtime_shield_timing_asm_survives_rename_pass() {
        use obf_codegen::generate_rust_code;
        use obf_config::{LevelPreset, ObfConfig};
        use obf_mapping::MappingStore;
        use obf_parser::{parse_rust_file, resolve_symbols};

        let src = r#"
fn helper_with_asm_keyword_locals(out: i32, reg: i32, options: i32, nomem: i32, nostack: i32) -> i32 {
    let getpid = out + reg;
    let sysctl = options + nomem + nostack;
    getpid + sysctl
}

pub fn run_calc(x: i32) -> i32 {
    let a = helper_with_asm_keyword_locals(x, 1, 2, 3, 4);
    let b = a.wrapping_mul(2);
    b + 5
}

fn main() {
    println!("{}", run_calc(10));
}
"#;
        for stealth_names in [false, true] {
            let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(4242));
            cfg.rename.stealth_names = stealth_names;
            cfg.runtime_shield.enabled = true;
            cfg.runtime_shield.timing_check = true;
            cfg.runtime_shield.key_coupling = true;
            cfg.virtualize.enabled = false;
            cfg.server_split.enabled = false;

            let mut ast = parse_rust_file(src).unwrap();
            let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
            let mut mapping = MappingStore::new(cfg.general.seed);
            let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

            RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
            RenamePass.run(&mut ast, &mut ctx).unwrap();

            let code = generate_rust_code(&ast);
            if code.contains("asm!") {
                assert!(
                    code.contains("out(reg)") && code.contains("options(nomem, nostack)"),
                    "RenamePass corrupted asm! operands inside runtime guard (stealth={stealth_names}):\n{code}"
                );
            }

            let tmp = tempfile::tempdir().unwrap();
            let rs_path = tmp.path().join("main.rs");
            let bin_path = tmp
                .path()
                .join(if cfg!(windows) { "main.exe" } else { "main" });
            std::fs::write(&rs_path, &code).unwrap();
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
                "rustc failed (stealth={stealth_names}):\n{}\n---\n{code}",
                String::from_utf8_lossy(&compile.stderr)
            );
            let run = std::process::Command::new(&bin_path).output().unwrap();
            assert!(run.status.success());
            assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "45");
        }
    }
}
