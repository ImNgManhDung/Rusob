use crate::types::{
    ArtifactsConfig, BudgetAction, BudgetConfig, BuildConfig, ControlFlowConfig, DeadCodeConfig,
    GeneralConfig, LevelPreset, MappingConfig, NameGeneratorStyle, NumericConfig, ObfConfig,
    RenameConfig, RenameScope, RuntimeShieldConfig, ServerSplitConfig, ServerSplitMode,
    StringAlgorithm, StringsConfig, VirtualizeConfig,
};
use rand::Rng;

impl ObfConfig {
    /// Builds a complete [`ObfConfig`] initialized from `level` and an optional deterministic `seed`.
    pub fn from_preset(level: LevelPreset, seed: Option<u64>) -> Self {
        let resolved_seed = seed.unwrap_or_else(|| rand::thread_rng().gen());
        let (
            rename_en,
            numeric_en,
            mba_depth,
            strings_en,
            strings_alg,
            split_chunks,
            wrapper_layers,
            integrity_chk,
            cf_en,
            dispatch_tbl,
            dc_en,
            shield_en,
        ) = match level {
            LevelPreset::Low => (
                true,
                false,
                1,
                false,
                StringAlgorithm::Xor,
                false,
                0,
                false,
                false,
                false,
                false,
                false,
            ),
            LevelPreset::Medium => (
                true,
                true,
                1,
                true,
                StringAlgorithm::ChaCha20,
                false,
                1,
                false,
                false,
                false,
                false,
                false,
            ),
            LevelPreset::Balanced => (
                true,
                true,
                1,
                true,
                StringAlgorithm::ChaCha20,
                false,
                1,
                false,
                true,
                true,
                true,
                true,
            ),
            LevelPreset::Custom => (
                false,
                false,
                1,
                false,
                StringAlgorithm::Xor,
                false,
                0,
                false,
                false,
                false,
                false,
                false,
            ),
            LevelPreset::High => (
                true,
                true,
                2,
                true,
                StringAlgorithm::ChaCha20,
                true,
                2,
                true,
                true,
                true,
                true,
                true,
            ),
            LevelPreset::Library => (
                true,
                true,
                2,
                true,
                StringAlgorithm::ChaCha20,
                true,
                2,
                true,
                true,
                true,
                true,
                false,
            ),
        };

        let is_balanced = matches!(level, LevelPreset::Balanced);
        let budget = if is_balanced {
            BudgetConfig {
                max_expansion_pct: Some(500),
                on_exceed: BudgetAction::Cap,
                max_flattened_fns_per_file: Some(8),
                max_nested_flattens_per_fn: 4,
                min_cf_stmts: 3,
                max_dead_code_per_file: Some(8),
                min_dead_code_stmts: 2,
                max_numeric_per_file: Some(64),
            }
        } else {
            BudgetConfig::unlimited()
        };

        Self {
            general: GeneralConfig {
                level,
                seed: resolved_seed,
                exclude: vec![
                    "tests/*".to_string(),
                    "**/tests/**".to_string(),
                    "benches/*".to_string(),
                    "**/benches/**".to_string(),
                    "build.rs".to_string(),
                ],
                keep_docs: matches!(level, LevelPreset::Library),
            },
            rename: RenameConfig {
                enabled: rename_en,
                scope: if matches!(level, LevelPreset::High | LevelPreset::Balanced) {
                    RenameScope::CrateInternal
                } else {
                    RenameScope::Private
                },
                keep: Vec::new(),
                style: NameGeneratorStyle::Hex,
                prefix: "_obf_".to_string(),
                dictionary: vec![
                    "alpha".to_string(),
                    "bravo".to_string(),
                    "delta".to_string(),
                    "echo".to_string(),
                    "flux".to_string(),
                    "gate".to_string(),
                    "node".to_string(),
                    "pulse".to_string(),
                ],
                stealth_names: !matches!(level, LevelPreset::Low | LevelPreset::Custom),
                obfuscate_modules: matches!(level, LevelPreset::High | LevelPreset::Balanced),
            },
            numeric: NumericConfig {
                enabled: numeric_en,
                mba_depth,
                threshold_pct: if is_balanced { 35 } else { 100 },
            },
            strings: StringsConfig {
                enabled: strings_en,
                algorithm: strings_alg,
                min_length: 4,
                vault_pool: true,
                shuffle_vault: true,
                split_chunks,
                chunk_size: 6,
                wrapper_layers,
                vault_integrity_check: integrity_chk,
                cache_strings: true,
                macro_strings: matches!(level, LevelPreset::High | LevelPreset::Library),
            },
            control_flow: ControlFlowConfig {
                enabled: cf_en,
                max_fn_size: if is_balanced { 80 } else { 200 },
                use_dispatch_table: dispatch_tbl,
                threshold_pct: if is_balanced { 25 } else { 100 },
                max_nesting_depth: if is_balanced { 2 } else { 4 },
            },
            dead_code: DeadCodeConfig {
                enabled: dc_en,
                threshold_pct: if is_balanced { 25 } else { 100 },
                anti_llm_decoys: matches!(level, LevelPreset::High | LevelPreset::Library),
            },
            runtime_shield: RuntimeShieldConfig {
                enabled: shield_en,
                strip_stdio_macros: false,
                anti_debug_guard: shield_en,
                key_coupling: matches!(level, LevelPreset::High | LevelPreset::Balanced),
                timing_check: false,
                strip_telemetry_macros: false,
            },
            server_split: ServerSplitConfig {
                // Experimental: disabled by default across all presets (opt-in via config/CLI or #[obf(server)]).
                enabled: false,
                mode: ServerSplitMode::KeyGated,
                endpoint_env: "RUSOB_SERVER_KEY".to_string(),
                manifest_output: "target/obf-server-manifest.json".to_string(),
                targets: Vec::new(),
                allow_dev_fallback: false,
            },
            virtualize: VirtualizeConfig {
                enabled: false,
                suppressed: false,
                targets: Vec::new(),
                encrypt_bytecode: true,
                encrypt_immediates: true,
                integrity_check: true,
                obfuscate_interpreter: matches!(level, LevelPreset::High | LevelPreset::Library),
                anti_debug_hook: shield_en,
                max_stack_depth: 64,
                max_locals: 64,
                strict: false,
            },
            mapping: MappingConfig {
                emit: true,
                output: "target/obf-mapping.json".to_string(),
                apply_mapping: None,
            },
            build: BuildConfig::default(),
            budget,
            artifacts: ArtifactsConfig::default(),
            module: Vec::new(),
            applied_raw: crate::raw::RawObfConfig::default(),
            applied_cli: crate::types::CliOverrides::default(),
        }
    }
}
