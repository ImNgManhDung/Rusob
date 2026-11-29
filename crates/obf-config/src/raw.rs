use crate::types::{
    BudgetAction, LevelPreset, LtoMode, ModuleRuleConfig, NameGeneratorStyle, RenameScope,
    ServerSplitMode, StringAlgorithm,
};
use serde::Deserialize;

/// Deserialized partial configuration parsed from `obfuscator.toml` before layering onto a preset.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawObfConfig {
    pub general: RawGeneralConfig,
    pub rename: RawRenameConfig,
    pub numeric: RawNumericConfig,
    pub strings: RawStringsConfig,
    pub control_flow: RawControlFlowConfig,
    pub dead_code: RawDeadCodeConfig,
    pub runtime_shield: RawRuntimeShieldConfig,
    pub server_split: RawServerSplitConfig,
    pub virtualize: RawVirtualizeConfig,
    pub mapping: RawMappingConfig,
    pub build: RawBuildConfig,
    pub budget: RawBudgetConfig,
    pub artifacts: RawArtifactsConfig,
    pub module: Vec<ModuleRuleConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawGeneralConfig {
    pub level: Option<LevelPreset>,
    pub seed: Option<u64>,
    pub exclude: Option<Vec<String>>,
    pub keep_docs: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawRenameConfig {
    pub enabled: Option<bool>,
    pub scope: Option<RenameScope>,
    pub keep: Option<Vec<String>>,
    pub style: Option<NameGeneratorStyle>,
    pub prefix: Option<String>,
    pub dictionary: Option<Vec<String>>,
    pub stealth_names: Option<bool>,
    pub obfuscate_modules: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawNumericConfig {
    pub enabled: Option<bool>,
    pub mba_depth: Option<usize>,
    pub threshold_pct: Option<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawStringsConfig {
    pub enabled: Option<bool>,
    pub algorithm: Option<StringAlgorithm>,
    pub min_length: Option<usize>,
    pub vault_pool: Option<bool>,
    pub shuffle_vault: Option<bool>,
    pub split_chunks: Option<bool>,
    pub chunk_size: Option<usize>,
    pub wrapper_layers: Option<usize>,
    pub vault_integrity_check: Option<bool>,
    pub cache_strings: Option<bool>,
    pub macro_strings: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawControlFlowConfig {
    pub enabled: Option<bool>,
    pub max_fn_size: Option<usize>,
    pub use_dispatch_table: Option<bool>,
    pub threshold_pct: Option<u8>,
    pub max_nesting_depth: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawDeadCodeConfig {
    pub enabled: Option<bool>,
    pub threshold_pct: Option<u8>,
    pub anti_llm_decoys: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawRuntimeShieldConfig {
    pub enabled: Option<bool>,
    pub strip_stdio_macros: Option<bool>,
    pub anti_debug_guard: Option<bool>,
    pub key_coupling: Option<bool>,
    pub timing_check: Option<bool>,
    pub strip_telemetry_macros: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawServerSplitConfig {
    pub enabled: Option<bool>,
    pub mode: Option<ServerSplitMode>,
    pub endpoint_env: Option<String>,
    pub manifest_output: Option<String>,
    pub targets: Option<Vec<String>>,
    pub allow_dev_fallback: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawVirtualizeConfig {
    pub enabled: Option<bool>,
    pub targets: Option<Vec<String>>,
    pub encrypt_bytecode: Option<bool>,
    pub encrypt_immediates: Option<bool>,
    pub integrity_check: Option<bool>,
    pub obfuscate_interpreter: Option<bool>,
    pub anti_debug_hook: Option<bool>,
    pub max_stack_depth: Option<usize>,
    pub max_locals: Option<usize>,
    pub strict: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawMappingConfig {
    pub emit: Option<bool>,
    pub output: Option<String>,
    pub apply_mapping: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawBuildConfig {
    pub strip_debug: Option<bool>,
    pub lto: Option<LtoMode>,
    pub codegen_units: Option<u32>,
    pub cargo_jobs: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawBudgetConfig {
    pub max_expansion_pct: Option<u32>,
    pub on_exceed: Option<BudgetAction>,
    pub max_flattened_fns_per_file: Option<usize>,
    pub max_nested_flattens_per_fn: Option<usize>,
    pub min_cf_stmts: Option<usize>,
    pub max_dead_code_per_file: Option<usize>,
    pub min_dead_code_stmts: Option<usize>,
    pub max_numeric_per_file: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawArtifactsConfig {
    pub scan_enabled: Option<bool>,
    pub fail_on_secrets: Option<bool>,
    pub strip_non_public_docs: Option<bool>,
    pub strip_tests_in_output: Option<bool>,
    pub public_allowlist: Option<Vec<String>>,
    pub dist_dir: Option<String>,
    pub private_artifacts_dir: Option<String>,
    pub allow_unparseable_binaries: Option<bool>,
    pub baseline_path: Option<String>,
    pub secret_ignore_paths: Option<Vec<String>>,
}
