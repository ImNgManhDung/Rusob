use serde::{Deserialize, Serialize};

/// Predefined protection profiles ranging from minimal identifier renaming to full obfuscation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LevelPreset {
    #[default]
    Low,
    Medium,
    Balanced,
    High,
    Library,
    Custom,
}

/// Visibility boundary for identifier renaming.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RenameScope {
    #[default]
    Private,
    CrateInternal,
    AllNonPub,
}

/// Strategy used to synthesize obfuscated identifier names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum NameGeneratorStyle {
    #[default]
    Hex,
    Base52,
    ShuffledBase52,
    Dictionary,
}

/// Stream cipher algorithm used for string literal encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum StringAlgorithm {
    Xor,
    #[default]
    #[serde(alias = "aes256")]
    ChaCha20,
}

/// Top-level preset, deterministic seed, file exclusion, and doc-stripping settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneralConfig {
    pub level: LevelPreset,
    pub seed: u64,
    pub exclude: Vec<String>,
    #[serde(default)]
    pub keep_docs: bool,
}

/// Settings controlling identifier renaming, whitelisting, stealth naming, and module filename scrambling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameConfig {
    pub enabled: bool,
    pub scope: RenameScope,
    pub keep: Vec<String>,
    pub style: NameGeneratorStyle,
    pub prefix: String,
    pub dictionary: Vec<String>,
    /// Emit plausible domain-style identifiers instead of `_obf_` prefixes (default `false`).
    #[serde(default)]
    pub stealth_names: bool,
    /// Obfuscate private external module declarations and `.rs` filenames within a crate.
    #[serde(default)]
    pub obfuscate_modules: bool,
}

/// Settings for Mixed Boolean-Arithmetic (MBA) integer/float literal rewriting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NumericConfig {
    pub enabled: bool,
    pub mba_depth: usize,
    pub threshold_pct: u8,
}

fn default_true() -> bool {
    true
}

/// Settings for encrypted static string vaults and runtime decoder helpers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringsConfig {
    pub enabled: bool,
    pub algorithm: StringAlgorithm,
    pub min_length: usize,
    pub vault_pool: bool,
    pub shuffle_vault: bool,
    pub split_chunks: bool,
    pub chunk_size: usize,
    pub wrapper_layers: usize,
    pub vault_integrity_check: bool,
    /// Cache decrypted strings in a `OnceLock` (default `true`). When `false` (or
    /// `#[obf(ephemeral)]` / `#[obf(no_string_cache)]`), use statement-scoped ephemeral
    /// buffers cleared on `Drop`; safe heap-buffer overwrite is best-effort anti-casual-dump
    /// mitigation rather than cryptographic/volatile zeroization under `unsafe_code = "deny"`.
    #[serde(default = "default_true")]
    pub cache_strings: bool,
    /// Encrypt string literal arguments inside safe runtime formatting/error macros (`format!`, `anyhow!`, etc.).
    #[serde(default)]
    pub macro_strings: bool,
}

/// Settings for state-machine control-flow flattening.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlFlowConfig {
    pub enabled: bool,
    pub max_fn_size: usize,
    pub use_dispatch_table: bool,
    pub threshold_pct: u8,
    #[serde(default = "default_max_nesting_depth")]
    pub max_nesting_depth: usize,
}

fn default_max_nesting_depth() -> usize {
    4
}

/// Settings for opaque predicates and shadow decoy injection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadCodeConfig {
    pub enabled: bool,
    pub threshold_pct: u8,
    #[serde(default)]
    pub anti_llm_decoys: bool,
}

/// Settings for runtime anti-debug probes, key coupling, and stdio/telemetry stripping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeShieldConfig {
    pub enabled: bool,
    pub strip_stdio_macros: bool,
    pub anti_debug_guard: bool,
    /// Mix runtime guard output (`0u64` cleanly) into downstream string/numeric/CFG passes.
    #[serde(default)]
    pub key_coupling: bool,
    /// Opt-in timing check (defaults to `false` across all presets to avoid CI/VM jitter false positives).
    #[serde(default)]
    pub timing_check: bool,
    /// Strip `tracing::*` / `log::*` telemetry macros and `#[instrument]` attributes (default `false`).
    #[serde(default)]
    pub strip_telemetry_macros: bool,
}

/// Execution mode for extracted server-split functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ServerSplitMode {
    #[default]
    KeyGated,
    RemoteStub,
}

/// Experimental configuration for extracting sensitive functions behind runtime key gates or stubs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSplitConfig {
    pub enabled: bool,
    pub mode: ServerSplitMode,
    pub endpoint_env: String,
    pub manifest_output: String,
    pub targets: Vec<String>,
    #[serde(default)]
    pub allow_dev_fallback: bool,
}

/// Settings for compiling targeted functions into encrypted stack-VM bytecode interpreters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VirtualizeConfig {
    pub enabled: bool,
    #[serde(default)]
    pub suppressed: bool,
    pub targets: Vec<String>,
    pub encrypt_bytecode: bool,
    #[serde(default = "default_true")]
    pub encrypt_immediates: bool,
    pub integrity_check: bool,
    pub obfuscate_interpreter: bool,
    pub anti_debug_hook: bool,
    pub max_stack_depth: usize,
    pub max_locals: usize,
    #[serde(default)]
    pub strict: bool,
}

impl Default for VirtualizeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            suppressed: false,
            targets: Vec::new(),
            encrypt_bytecode: true,
            encrypt_immediates: true,
            integrity_check: true,
            obfuscate_interpreter: false,
            anti_debug_hook: false,
            max_stack_depth: 64,
            max_locals: 64,
            strict: false,
        }
    }
}

/// Settings controlling symbol-mapping file emission and incremental `--apply-mapping` reuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappingConfig {
    pub emit: bool,
    pub output: String,
    pub apply_mapping: Option<String>,
}

/// Enforcement behavior when a file exceeds the configured code-expansion budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum BudgetAction {
    #[default]
    Warn,
    Cap,
    Error,
}

/// Per-file code-size and transformation-intensity caps to bound obfuscation bloat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BudgetConfig {
    /// Maximum allowed per-file LOC expansion percentage (e.g. `500` = 5.0x). `None` disables budget caps.
    pub max_expansion_pct: Option<u32>,
    /// Action taken when a file exceeds `max_expansion_pct` (`warn` | `cap` | `error`).
    pub on_exceed: BudgetAction,
    /// Maximum top-level functions flattened per file (functions marked `#[obf(flatten)]` bypass this cap).
    pub max_flattened_fns_per_file: Option<usize>,
    /// Maximum nested blocks flattened per function (default `24`).
    pub max_nested_flattens_per_fn: usize,
    /// Minimum top-level statements required for global control-flow flattening (default `1`).
    pub min_cf_stmts: usize,
    /// Maximum dead-code guard injections per file (functions marked `#[obf(dead_code)]` bypass this cap).
    pub max_dead_code_per_file: Option<usize>,
    /// Minimum block statements required for global dead-code injection (default `1`).
    pub min_dead_code_stmts: usize,
    /// Maximum integer/float literal MBA rewrites per file (`#[obf(numeric)]` bypasses this cap).
    pub max_numeric_per_file: Option<usize>,
}

impl BudgetConfig {
    /// Returns an unconstrained budget matching legacy `low | medium | high | library | custom` presets.
    pub fn unlimited() -> Self {
        Self {
            max_expansion_pct: None,
            on_exceed: BudgetAction::Warn,
            max_flattened_fns_per_file: None,
            max_nested_flattens_per_fn: 24,
            min_cf_stmts: 1,
            max_dead_code_per_file: None,
            min_dead_code_stmts: 1,
            max_numeric_per_file: None,
        }
    }
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self::unlimited()
    }
}

/// Release LTO strategy applied to obfuscated workspace builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LtoMode {
    #[default]
    Auto,
    Fat,
    Thin,
    Off,
    Preserve,
}

/// Release compilation, symbol-stripping, LTO, and Cargo concurrency settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BuildConfig {
    pub strip_debug: bool,
    pub lto: LtoMode,
    pub codegen_units: Option<u32>,
    pub cargo_jobs: Option<usize>,
}

/// Artifact scanning, secret-gate failure, test/doc stripping, and clean dist-bundle settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArtifactsConfig {
    #[serde(default = "default_true")]
    pub scan_enabled: bool,
    pub fail_on_secrets: bool,
    pub strip_non_public_docs: bool,
    pub strip_tests_in_output: bool,
    pub public_allowlist: Vec<String>,
    pub dist_dir: Option<String>,
    pub private_artifacts_dir: Option<String>,
    pub allow_unparseable_binaries: bool,
    pub baseline_path: Option<String>,
    pub secret_ignore_paths: Vec<String>,
}

impl Default for ArtifactsConfig {
    fn default() -> Self {
        Self {
            scan_enabled: true,
            fail_on_secrets: false,
            strip_non_public_docs: false,
            strip_tests_in_output: false,
            public_allowlist: Vec::new(),
            dist_dir: None,
            private_artifacts_dir: None,
            allow_unparseable_binaries: false,
            baseline_path: None,
            secret_ignore_paths: Vec::new(),
        }
    }
}

/// Hierarchical per-module / per-crate override rule (inspired by ConfuserEx `[[module]]`)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ModuleRuleConfig {
    pub pattern: Option<String>,
    #[serde(rename = "crate", alias = "crate_name")]
    pub crate_name: Option<String>,
    pub level: Option<LevelPreset>,
    pub rename: Option<bool>,
    pub obfuscate_modules: Option<bool>,
    pub numeric: Option<bool>,
    pub numeric_threshold_pct: Option<u8>,
    pub strings: Option<bool>,
    pub split_chunks: Option<bool>,
    pub control_flow: Option<bool>,
    pub control_flow_threshold_pct: Option<u8>,
    pub max_fn_size: Option<usize>,
    pub max_nesting_depth: Option<usize>,
    pub dead_code: Option<bool>,
    pub dead_code_threshold_pct: Option<u8>,
    pub anti_llm_decoys: Option<bool>,
    pub runtime_shield: Option<bool>,
    pub server_split: Option<bool>,
    pub virtualize: Option<bool>,
}

/// Complete resolved obfuscation configuration across all passes, budgets, and build policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObfConfig {
    pub general: GeneralConfig,
    pub rename: RenameConfig,
    pub numeric: NumericConfig,
    pub strings: StringsConfig,
    pub control_flow: ControlFlowConfig,
    pub dead_code: DeadCodeConfig,
    pub runtime_shield: RuntimeShieldConfig,
    pub server_split: ServerSplitConfig,
    #[serde(default)]
    pub virtualize: VirtualizeConfig,
    pub mapping: MappingConfig,
    pub build: BuildConfig,
    #[serde(default)]
    pub budget: BudgetConfig,
    #[serde(default)]
    pub artifacts: ArtifactsConfig,
    #[serde(default)]
    pub module: Vec<ModuleRuleConfig>,
    #[serde(skip)]
    pub(crate) applied_raw: crate::raw::RawObfConfig,
    #[serde(skip)]
    pub(crate) applied_cli: CliOverrides,
}

/// Highest-precedence command-line overrides applied after loading `obfuscator.toml` and presets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliOverrides {
    pub level: Option<LevelPreset>,
    pub seed: Option<u64>,
    pub exclude: Vec<String>,
    pub protect: Vec<String>,
    pub light: Vec<String>,
    pub no_rename: bool,
    pub rename_scope: Option<RenameScope>,
    pub name_style: Option<NameGeneratorStyle>,
    pub name_prefix: Option<String>,
    pub stealth_names: Option<bool>,
    pub no_numeric: bool,
    pub no_strings: bool,
    /// Disable `OnceLock` string caching (best-effort ephemeral heap-buffer overwrite on `Drop`).
    pub no_string_cache: bool,
    pub macro_strings: Option<bool>,
    pub split_strings: Option<bool>,
    pub enable_control_flow: Option<bool>,
    pub max_fn_size: Option<usize>,
    pub enable_dead_code: Option<bool>,
    pub anti_llm_decoys: Option<bool>,
    pub enable_runtime_shield: Option<bool>,
    pub no_shield_coupling: bool,
    pub strip_stdio: Option<bool>,
    pub strip_telemetry: Option<bool>,
    pub enable_server_split: Option<bool>,
    pub enable_virtualize: Option<bool>,
    pub strip_debug: Option<bool>,
    pub lto: Option<LtoMode>,
    pub cargo_jobs: Option<usize>,
    pub max_expansion_pct: Option<u32>,
    pub budget_action: Option<BudgetAction>,
    pub keep_docs: Option<bool>,
    pub mapping_output: Option<String>,
    pub apply_mapping: Option<String>,
    pub dist_dir: Option<String>,
    pub strip_non_public_docs: Option<bool>,
    pub strip_tests_in_output: Option<bool>,
    pub fail_on_secrets: Option<bool>,
}
