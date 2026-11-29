//! Layered configuration schema, presets, and TOML/CLI resolver for Rusob.
//!
//! Configuration resolves with precedence `CLI overrides > [[module]] rules > obfuscator.toml > LevelPreset`,
//! covering pass settings, bloat budgets, release build LTO/job options, and artifact policies.

pub mod error;
pub mod preset;
mod raw;
pub mod resolver;
pub mod types;

pub use error::ConfigError;
pub use types::{
    ArtifactsConfig, BudgetAction, BudgetConfig, BuildConfig, CliOverrides, ControlFlowConfig,
    DeadCodeConfig, GeneralConfig, LevelPreset, LtoMode, MappingConfig, ModuleRuleConfig,
    NameGeneratorStyle, NumericConfig, ObfConfig, RenameConfig, RenameScope, RuntimeShieldConfig,
    ServerSplitConfig, ServerSplitMode, StringAlgorithm, StringsConfig, VirtualizeConfig,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_preset_defaults_low_medium_high() {
        let low = ObfConfig::from_preset(LevelPreset::Low, Some(42));
        assert!(low.rename.enabled);
        assert!(!low.numeric.enabled);
        assert!(!low.strings.enabled);
        assert!(!low.control_flow.enabled);
        assert!(!low.dead_code.enabled);
        assert!(!low.runtime_shield.enabled);
        assert_eq!(low.general.seed, 42);

        let med = ObfConfig::from_preset(LevelPreset::Medium, Some(42));
        assert!(med.rename.enabled);
        assert!(med.numeric.enabled);
        assert!(med.strings.enabled);
        assert!(med.strings.vault_pool);
        assert!(!med.control_flow.enabled);
        assert!(!med.dead_code.enabled);

        let high = ObfConfig::from_preset(LevelPreset::High, Some(42));
        assert!(high.rename.enabled);
        assert!(high.numeric.enabled);
        assert_eq!(high.numeric.mba_depth, 2);
        assert!(high.strings.enabled);
        assert!(high.strings.split_chunks);
        assert!(high.strings.vault_integrity_check);
        assert!(high.control_flow.enabled);
        assert!(high.control_flow.use_dispatch_table);
        assert!(high.dead_code.enabled);
        assert!(high.runtime_shield.enabled);
    }

    #[test]
    fn test_priority_cli_overrides_toml_overrides_preset() {
        let toml_src = r#"
[general]
level = "low"
seed = 111111
exclude = ["tests/*", "benches/*"]

[rename]
enabled = true
scope = "private"
style = "dictionary"
prefix = "_rx_"
keep = ["MyPublicStruct"]

[strings]
enabled = true
algorithm = "aes256"
min_length = 6
split_chunks = true

[control_flow]
enabled = false
max_fn_size = 150
"#;
        let cli = CliOverrides {
            seed: Some(999999),
            enable_control_flow: Some(true),
            ..Default::default()
        };

        let cfg = ObfConfig::resolve(Some(toml_src), &cli).unwrap();
        assert_eq!(cfg.general.seed, 999999);
        assert!(cfg.control_flow.enabled);
        assert!(cfg.strings.enabled);
        assert!(cfg.strings.split_chunks);
        assert_eq!(cfg.rename.style, NameGeneratorStyle::Dictionary);
        assert_eq!(cfg.rename.prefix, "_rx_");
        assert_eq!(cfg.strings.min_length, 6);
        assert_eq!(cfg.control_flow.max_fn_size, 150);
        assert_eq!(cfg.rename.keep, vec!["MyPublicStruct".to_string()]);
    }

    #[test]
    fn test_glob_path_exclusion() {
        let cfg = ObfConfig::from_preset(LevelPreset::Medium, Some(1));
        assert!(cfg.is_path_excluded("tests/integration.rs"));
        assert!(cfg.is_path_excluded("benches/bench_main.rs"));
        assert!(cfg.is_path_excluded("build.rs"));
        assert!(!cfg.is_path_excluded("src/lib.rs"));
        assert!(!cfg.is_path_excluded("src/main.rs"));
    }

    #[test]
    fn test_hierarchical_module_rules_override_global_config() {
        let toml_src = r#"
[general]
level = "low"
seed = 42

[[module]]
pattern = "src/crypto/*"
level = "high"

[[module]]
pattern = "src/fast.rs"
control_flow = false
numeric = true
"#;
        let cfg = ObfConfig::resolve(Some(toml_src), &CliOverrides::default()).unwrap();
        let normal = cfg.for_file("src/lib.rs");
        assert!(!normal.control_flow.enabled);
        assert!(!normal.numeric.enabled);

        let crypto_cfg = cfg.for_file("src/crypto/key.rs");
        assert!(crypto_cfg.control_flow.enabled);
        assert!(crypto_cfg.dead_code.enabled);
        assert!(crypto_cfg.strings.enabled);

        let fast_cfg = cfg.for_file("src/fast.rs");
        assert!(!fast_cfg.control_flow.enabled);
        assert!(fast_cfg.numeric.enabled);
    }

    #[test]
    fn test_default_preset_is_safe_low_and_invalid_toml_reports_line() {
        let cfg = ObfConfig::resolve(None, &CliOverrides::default()).unwrap();
        assert_eq!(cfg.general.level, LevelPreset::Low);
        assert!(cfg.rename.enabled);
        assert!(!cfg.control_flow.enabled);

        let bad_toml = "[general]\nlevel = \"low\"\nseed = \"not_a_number\"\n";
        let err = ObfConfig::resolve(Some(bad_toml), &CliOverrides::default()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("seed") || msg.contains("invalid type"));
    }

    #[test]
    fn test_rejects_path_traversal_in_outputs() {
        let toml_src = r#"
[mapping]
output = "../../etc/passwd"
"#;
        let res = ObfConfig::resolve(Some(toml_src), &CliOverrides::default());
        assert!(
            res.is_err(),
            "Should reject parent directory traversal in mapping.output"
        );
    }

    #[test]
    fn test_library_preset_keeps_docs_and_disables_runtime_shield() {
        let lib = ObfConfig::from_preset(LevelPreset::Library, Some(42));
        assert!(lib.general.keep_docs);
        assert!(lib.rename.enabled);
        assert!(lib.numeric.enabled);
        assert!(lib.strings.enabled);
        assert!(lib.control_flow.enabled);
        assert!(lib.dead_code.enabled);
        assert!(!lib.runtime_shield.enabled);
        assert!(!lib.virtualize.enabled);
    }

    #[test]
    fn test_virtualize_config_toml_cli_and_module_overrides() {
        let toml_src = r#"
[general]
level = "medium"
seed = 2026

[virtualize]
enabled = false
targets = ["verify_license"]
encrypt_bytecode = true
integrity_check = true
obfuscate_interpreter = true
anti_debug_hook = true
max_stack_depth = 128
max_locals = 32

[[module]]
pattern = "src/hot.rs"
virtualize = false
"#;
        let cfg = ObfConfig::resolve(Some(toml_src), &CliOverrides::default()).unwrap();
        assert!(!cfg.virtualize.enabled);
        assert!(!cfg.virtualize.suppressed);
        assert_eq!(cfg.virtualize.targets, vec!["verify_license".to_string()]);
        assert!(cfg.virtualize.obfuscate_interpreter);
        assert!(cfg.virtualize.anti_debug_hook);
        assert_eq!(cfg.virtualize.max_stack_depth, 128);
        assert_eq!(cfg.virtualize.max_locals, 32);

        let hot_cfg = cfg.for_file("src/hot.rs");
        assert!(!hot_cfg.virtualize.enabled);
        assert!(hot_cfg.virtualize.suppressed);

        let cli_no_vm = CliOverrides {
            enable_virtualize: Some(false),
            ..Default::default()
        };
        let suppressed_cfg = ObfConfig::resolve(Some(toml_src), &cli_no_vm).unwrap();
        assert!(!suppressed_cfg.virtualize.enabled);
        assert!(suppressed_cfg.virtualize.suppressed);
    }

    #[test]
    fn test_hardening_preset_and_escape_hatch_defaults() {
        let high = ObfConfig::from_preset(LevelPreset::High, Some(42));
        assert!(high.runtime_shield.key_coupling);
        assert!(!high.runtime_shield.timing_check);
        assert!(high.strings.cache_strings);
        assert!(high.dead_code.anti_llm_decoys);
        assert!(!high.virtualize.enabled);
        assert!(high.virtualize.obfuscate_interpreter);
        assert!(high.virtualize.encrypt_immediates);

        let lib = ObfConfig::from_preset(LevelPreset::Library, Some(42));
        assert!(!lib.runtime_shield.key_coupling);
        assert!(!lib.runtime_shield.timing_check);
        assert!(lib.strings.cache_strings);
        assert!(lib.dead_code.anti_llm_decoys);
        assert!(!lib.virtualize.enabled);
        assert!(lib.virtualize.obfuscate_interpreter);
        assert!(lib.virtualize.encrypt_immediates);

        let med = ObfConfig::from_preset(LevelPreset::Medium, Some(42));
        assert!(!med.runtime_shield.key_coupling);
        assert!(!med.runtime_shield.timing_check);
        assert!(med.strings.cache_strings);
        assert!(!med.dead_code.anti_llm_decoys);
        assert!(!med.virtualize.obfuscate_interpreter);
        assert!(med.virtualize.encrypt_immediates);

        let low = ObfConfig::from_preset(LevelPreset::Low, Some(42));
        assert!(!low.runtime_shield.key_coupling);
        assert!(!low.runtime_shield.timing_check);
        assert!(low.strings.cache_strings);
        assert!(!low.dead_code.anti_llm_decoys);
        assert!(!low.virtualize.obfuscate_interpreter);
        assert!(low.virtualize.encrypt_immediates);

        let cli = CliOverrides {
            level: Some(LevelPreset::High),
            no_shield_coupling: true,
            no_string_cache: true,
            anti_llm_decoys: Some(false),
            ..Default::default()
        };
        let resolved = ObfConfig::resolve(None, &cli).unwrap();
        assert!(!resolved.runtime_shield.key_coupling);
        assert!(!resolved.strings.cache_strings);
        assert!(!resolved.dead_code.anti_llm_decoys);
    }

    #[test]
    fn test_old_minimal_toml_backwards_compatibility() {
        let old_toml = r#"
[general]
level = "high"
seed = 777

[strings]
enabled = true
min_length = 8

[runtime_shield]
enabled = true

[dead_code]
enabled = true

[virtualize]
targets = ["check_key"]
"#;
        let cfg = ObfConfig::resolve(Some(old_toml), &CliOverrides::default()).unwrap();
        assert!(cfg.runtime_shield.key_coupling);
        assert!(!cfg.runtime_shield.timing_check);
        assert!(cfg.strings.cache_strings);
        assert!(cfg.dead_code.anti_llm_decoys);
        assert!(!cfg.virtualize.enabled);
        assert!(cfg.virtualize.obfuscate_interpreter);
        assert!(cfg.virtualize.encrypt_immediates);
        assert_eq!(cfg.virtualize.targets, vec!["check_key".to_string()]);

        let override_toml = r#"
[general]
level = "high"

[strings]
cache_strings = false

[runtime_shield]
key_coupling = false
timing_check = true

[dead_code]
anti_llm_decoys = false

[virtualize]
encrypt_immediates = false
obfuscate_interpreter = false
"#;
        let cfg2 = ObfConfig::resolve(Some(override_toml), &CliOverrides::default()).unwrap();
        assert!(!cfg2.strings.cache_strings);
        assert!(!cfg2.runtime_shield.key_coupling);
        assert!(cfg2.runtime_shield.timing_check);
        assert!(!cfg2.dead_code.anti_llm_decoys);
        assert!(!cfg2.virtualize.encrypt_immediates);
        assert!(!cfg2.virtualize.obfuscate_interpreter);
    }

    #[test]
    fn test_anti_reconstruction_preset_defaults() {
        let low = ObfConfig::from_preset(LevelPreset::Low, Some(10));
        assert!(!low.strings.macro_strings);
        assert!(!low.runtime_shield.strip_telemetry_macros);
        assert!(!low.rename.stealth_names);
        assert!(low.artifacts.scan_enabled);
        assert!(!low.artifacts.fail_on_secrets);
        assert!(!low.artifacts.strip_non_public_docs);
        assert!(!low.artifacts.strip_tests_in_output);
        assert!(low.artifacts.public_allowlist.is_empty());
        assert!(low.artifacts.dist_dir.is_none());
        assert!(low.artifacts.private_artifacts_dir.is_none());

        let med = ObfConfig::from_preset(LevelPreset::Medium, Some(10));
        assert!(!med.strings.macro_strings);
        assert!(!med.runtime_shield.strip_telemetry_macros);
        assert!(med.rename.stealth_names);

        let high = ObfConfig::from_preset(LevelPreset::High, Some(10));
        assert!(high.strings.macro_strings);
        assert!(!high.runtime_shield.strip_telemetry_macros);
        assert!(high.rename.stealth_names);
        assert!(high.artifacts.scan_enabled);
        assert!(high.artifacts.public_allowlist.is_empty());

        let lib = ObfConfig::from_preset(LevelPreset::Library, Some(10));
        assert!(lib.strings.macro_strings);
        assert!(!lib.runtime_shield.strip_telemetry_macros);
        assert!(lib.rename.stealth_names);
    }

    #[test]
    fn test_anti_reconstruction_toml_and_cli_precedence() {
        let toml_src = r#"
[general]
level = "high"
seed = 555

[rename]
scope = "private"
stealth_names = false

[strings]
macro_strings = true

[runtime_shield]
strip_telemetry_macros = false

[artifacts]
scan_enabled = true
fail_on_secrets = false
strip_non_public_docs = false
strip_tests_in_output = false
public_allowlist = ["LICENSE", "openapi.json"]
dist_dir = "dist-from-toml"
private_artifacts_dir = "private-meta"
"#;
        let toml_only = ObfConfig::resolve(Some(toml_src), &CliOverrides::default()).unwrap();
        assert_eq!(toml_only.rename.scope, RenameScope::Private);
        assert!(!toml_only.rename.stealth_names);
        assert!(toml_only.strings.macro_strings);
        assert!(!toml_only.runtime_shield.strip_telemetry_macros);
        assert_eq!(
            toml_only.artifacts.public_allowlist,
            vec!["LICENSE".to_string(), "openapi.json".to_string()]
        );
        assert_eq!(
            toml_only.artifacts.dist_dir.as_deref(),
            Some("dist-from-toml")
        );
        assert_eq!(
            toml_only.artifacts.private_artifacts_dir.as_deref(),
            Some("private-meta")
        );

        let cli = CliOverrides {
            rename_scope: Some(RenameScope::CrateInternal),
            stealth_names: Some(true),
            macro_strings: Some(false),
            strip_telemetry: Some(true),
            dist_dir: Some("dist-from-cli".to_string()),
            strip_non_public_docs: Some(true),
            strip_tests_in_output: Some(true),
            fail_on_secrets: Some(true),
            ..Default::default()
        };
        let overridden = ObfConfig::resolve(Some(toml_src), &cli).unwrap();
        assert_eq!(overridden.rename.scope, RenameScope::CrateInternal);
        assert!(overridden.rename.stealth_names);
        assert!(!overridden.strings.macro_strings);
        assert!(overridden.runtime_shield.enabled);
        assert!(overridden.runtime_shield.strip_telemetry_macros);
        assert_eq!(
            overridden.artifacts.dist_dir.as_deref(),
            Some("dist-from-cli")
        );
        assert!(overridden.artifacts.strip_non_public_docs);
        assert!(overridden.artifacts.strip_tests_in_output);
        assert!(overridden.artifacts.fail_on_secrets);
        // Allowlist from TOML remains intact when CLI only overrides dist_dir/strip/fail flags
        assert_eq!(
            overridden.artifacts.public_allowlist,
            vec!["LICENSE".to_string(), "openapi.json".to_string()]
        );
    }

    #[test]
    fn test_balanced_preset_per_crate_module_rules_and_cli_protect_light() {
        let balanced = ObfConfig::from_preset(LevelPreset::Balanced, Some(2026));
        assert_eq!(balanced.general.level, LevelPreset::Balanced);
        assert!(balanced.rename.enabled);
        assert!(balanced.rename.obfuscate_modules);
        assert_eq!(balanced.rename.scope, RenameScope::CrateInternal);
        assert_eq!(balanced.numeric.threshold_pct, 35);
        assert_eq!(balanced.control_flow.threshold_pct, 25);
        assert_eq!(balanced.control_flow.max_fn_size, 80);
        assert_eq!(balanced.control_flow.max_nesting_depth, 2);
        assert_eq!(balanced.dead_code.threshold_pct, 25);
        assert!(!balanced.dead_code.anti_llm_decoys);
        assert!(balanced.runtime_shield.enabled);
        assert_eq!(balanced.budget.max_expansion_pct, Some(500));
        assert_eq!(balanced.budget.on_exceed, BudgetAction::Cap);
        assert_eq!(balanced.budget.max_flattened_fns_per_file, Some(8));
        assert_eq!(balanced.budget.max_nested_flattens_per_fn, 4);
        assert_eq!(balanced.budget.min_cf_stmts, 3);
        assert_eq!(balanced.budget.max_dead_code_per_file, Some(8));
        assert_eq!(balanced.budget.min_dead_code_stmts, 2);
        assert_eq!(balanced.budget.max_numeric_per_file, Some(64));

        // Legacy High keeps unlimited budget for 100% backwards compatibility
        let high = ObfConfig::from_preset(LevelPreset::High, Some(2026));
        assert_eq!(high.budget.max_expansion_pct, None);
        assert_eq!(high.budget.max_nested_flattens_per_fn, 24);
        assert_eq!(high.budget.min_cf_stmts, 1);

        let toml_cfg = r#"
[general]
level = "balanced"
seed = 777

[build]
lto = "thin"
codegen_units = 4
cargo_jobs = 2

[budget]
max_expansion_pct = 400
on_exceed = "cap"

[[module]]
crate = "my-core"
level = "high"
control_flow_threshold_pct = 60
anti_llm_decoys = false
obfuscate_modules = true

[[module]]
crate = "my-core"
pattern = "crates/core/src/fast.rs"
control_flow = false
"#;
        let cli = CliOverrides {
            light: vec!["crate:my-ui".to_string()],
            protect: vec!["crates/auth/*".to_string()],
            enable_control_flow: Some(true),
            ..Default::default()
        };
        let cfg = ObfConfig::resolve(Some(toml_cfg), &cli).unwrap();
        assert_eq!(cfg.build.lto, LtoMode::Thin);
        assert_eq!(cfg.build.codegen_units, Some(4));
        assert_eq!(cfg.build.cargo_jobs, Some(2));
        assert_eq!(cfg.budget.max_expansion_pct, Some(400));
        assert_eq!(cfg.budget.on_exceed, BudgetAction::Cap);

        // `my-ui` matched CLI `--light crate:my-ui`
        let ui_cfg = cfg.for_file_in_crate("crates/ui/src/lib.rs", Some("my-ui"));
        assert!(ui_cfg.rename.enabled);
        assert!(ui_cfg.rename.obfuscate_modules);
        assert!(!ui_cfg.numeric.enabled);
        assert!(!ui_cfg.strings.enabled);
        assert!(!ui_cfg.dead_code.enabled);
        // Explicit CLI pass flag `--flatten` overrides `--light` (`CLI pass flags > --light`)
        assert!(ui_cfg.control_flow.enabled);

        // `my-core` matched TOML `[[module]] crate = "my-core"`
        let core_cfg = cfg.for_file_in_crate("crates/core/src/lib.rs", Some("my-core"));
        assert_eq!(core_cfg.general.level, LevelPreset::High);
        assert_eq!(core_cfg.control_flow.threshold_pct, 60);
        assert!(!core_cfg.dead_code.anti_llm_decoys);
        assert!(core_cfg.rename.obfuscate_modules);
        // Global explicit [budget] tuning reapplies over rule level preset
        assert_eq!(core_cfg.budget.max_expansion_pct, Some(400));
        assert_eq!(core_cfg.budget.on_exceed, BudgetAction::Cap);

        // `crates/auth/*` matched CLI `--protect`
        let auth_cfg = cfg.for_file_in_crate("crates/auth/src/token.rs", Some("my-app"));
        assert_eq!(auth_cfg.general.level, LevelPreset::High);
        assert!(auth_cfg.strings.split_chunks);

        let empty_rule = "[[module]]\nlevel = \"high\"\n";
        assert!(matches!(
            ObfConfig::resolve(Some(empty_rule), &CliOverrides::default()),
            Err(ConfigError::InvalidValue("module", _))
        ));
        let bad_exp = "[budget]\nmax_expansion_pct = 50\n";
        assert!(matches!(
            ObfConfig::resolve(Some(bad_exp), &CliOverrides::default()),
            Err(ConfigError::InvalidValue("budget.max_expansion_pct", _))
        ));
        let bad_jobs = "[build]\ncargo_jobs = 0\n";
        assert!(matches!(
            ObfConfig::resolve(Some(bad_jobs), &CliOverrides::default()),
            Err(ConfigError::InvalidValue("build.cargo_jobs", _))
        ));
    }
}
