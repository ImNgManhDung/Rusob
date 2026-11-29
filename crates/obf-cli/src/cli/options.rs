use crate::cli::{CliBudgetAction, CliLevel, CliLtoMode, CliNameStyle, CliRenameScope};
use clap::Args;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, Args, Default)]
pub struct ObfuscateOptions {
    /// Output file or directory (defaults to `<input>-obfuscated`)
    #[arg(short, long, help_heading = "I/O & Configuration")]
    pub output: Option<PathBuf>,

    /// Path to `obfuscator.toml` configuration file
    #[arg(short, long, help_heading = "I/O & Configuration")]
    pub config: Option<PathBuf>,

    /// Obfuscation preset level (low | medium | balanced | high | library | custom)
    #[arg(short, long, value_enum, help_heading = "I/O & Configuration")]
    pub level: Option<CliLevel>,

    /// Deterministic PRNG seed (u64)
    #[arg(long, help_heading = "I/O & Configuration")]
    pub seed: Option<u64>,

    /// Glob patterns to exclude (can be passed multiple times)
    #[arg(long, help_heading = "I/O & Configuration")]
    pub exclude: Vec<String>,

    /// Apply high-protection preset (`high`) to a path glob or `crate:<name>` (repeatable)
    #[arg(long, value_name = "SPEC", help_heading = "I/O & Configuration")]
    pub protect: Vec<String>,

    /// Apply lightweight obfuscation (`rename` + `mod-obf` only) to a path glob or `crate:<name>` (repeatable)
    #[arg(long, value_name = "SPEC", help_heading = "I/O & Configuration")]
    pub light: Vec<String>,

    /// Disable identifier renaming pass
    #[arg(long, help_heading = "Obfuscation Passes")]
    pub no_rename: bool,

    /// Identifier generator style (hex | base52 | shuffled-base52 | dictionary)
    #[arg(long, value_enum, help_heading = "Obfuscation Passes")]
    pub name_style: Option<CliNameStyle>,

    /// Custom prefix prepended to renamed identifiers (e.g. `_obf_`)
    #[arg(long, help_heading = "Obfuscation Passes")]
    pub name_prefix: Option<String>,

    /// Disable numeric literal obfuscation pass
    #[arg(long, help_heading = "Obfuscation Passes")]
    pub no_numeric: bool,

    /// Disable string literal encryption pass
    #[arg(long, help_heading = "Obfuscation Passes")]
    pub no_strings: bool,

    /// Disable `OnceLock` string caching (use best-effort ephemeral heap buffers cleared on drop)
    #[arg(long, help_heading = "Obfuscation Passes")]
    pub no_string_cache: bool,

    /// Split long string literals into encrypted chunks inside `__RUSOB_ARENA`
    #[arg(
        long,
        conflicts_with = "no_split_strings",
        help_heading = "Obfuscation Passes"
    )]
    pub split_strings: bool,

    /// Disable string chunk splitting (override preset/TOML)
    #[arg(
        long,
        conflicts_with = "split_strings",
        help_heading = "Obfuscation Passes"
    )]
    pub no_split_strings: bool,

    /// Explicitly enable control-flow flattening pass
    #[arg(long, conflicts_with = "no_flow", help_heading = "Obfuscation Passes")]
    pub flatten: bool,

    /// Disable control-flow flattening pass
    #[arg(long, conflicts_with = "flatten", help_heading = "Obfuscation Passes")]
    pub no_flow: bool,

    /// Maximum statement count per function for control-flow flattening
    #[arg(long, help_heading = "Obfuscation Passes")]
    pub max_fn_size: Option<usize>,

    /// Explicitly enable dead-code injection pass
    #[arg(
        long,
        conflicts_with = "no_dead_code",
        help_heading = "Obfuscation Passes"
    )]
    pub dead_code: bool,

    /// Disable dead-code injection pass
    #[arg(
        long,
        conflicts_with = "dead_code",
        help_heading = "Obfuscation Passes"
    )]
    pub no_dead_code: bool,

    /// Enable anti-LLM semantic decoy injection inside dead-code pass
    #[arg(
        long,
        conflicts_with = "no_anti_llm_decoys",
        help_heading = "Obfuscation Passes"
    )]
    pub anti_llm_decoys: bool,

    /// Disable anti-LLM semantic decoy injection inside dead-code pass
    #[arg(
        long,
        conflicts_with = "anti_llm_decoys",
        help_heading = "Obfuscation Passes"
    )]
    pub no_anti_llm_decoys: bool,

    /// Enable Runtime Shield pass (environment/timing probe & optional stdio stripping)
    #[arg(
        long,
        conflicts_with = "no_runtime_shield",
        help_heading = "Obfuscation Passes"
    )]
    pub runtime_shield: bool,

    /// Disable Runtime Shield pass
    #[arg(
        long,
        conflicts_with = "runtime_shield",
        help_heading = "Obfuscation Passes"
    )]
    pub no_runtime_shield: bool,

    /// Disable cross-pass runtime shield key-coupling into downstream passes
    #[arg(long, help_heading = "Obfuscation Passes")]
    pub no_shield_coupling: bool,

    /// Strip `println!`, `eprintln!`, `print!`, `eprint!` in non-test code
    #[arg(
        long,
        conflicts_with = "no_strip_stdio",
        help_heading = "Obfuscation Passes"
    )]
    pub strip_stdio: bool,

    /// Disable stdio macro stripping
    #[arg(
        long,
        conflicts_with = "strip_stdio",
        help_heading = "Obfuscation Passes"
    )]
    pub no_strip_stdio: bool,

    /// Preserve `///` and `//!` doc comments in obfuscated output (stripped by default)
    #[arg(
        long,
        conflicts_with = "no_keep_docs",
        help_heading = "Obfuscation Passes"
    )]
    pub keep_docs: bool,

    /// Strip `///` and `//!` doc comments in obfuscated output (override `library` preset/TOML)
    #[arg(
        long,
        conflicts_with = "keep_docs",
        help_heading = "Obfuscation Passes"
    )]
    pub no_keep_docs: bool,

    /// Enable Server-side Logic Split pass (`#[obf(server)]` session gating & manifest extraction)
    #[arg(
        long,
        conflicts_with = "no_server_split",
        help_heading = "Obfuscation Passes"
    )]
    pub server_split: bool,

    /// Disable Server-side Logic Split pass
    #[arg(
        long,
        conflicts_with = "server_split",
        help_heading = "Obfuscation Passes"
    )]
    pub no_server_split: bool,

    /// Enable bytecode Virtualization pass across eligible functions (use `#[obf(virtualize)]` for selective targeting)
    #[arg(long, conflicts_with = "no_vm", help_heading = "Obfuscation Passes")]
    pub virtualize: bool,

    /// Disable bytecode Virtualization pass (even for `#[obf(virtualize)]` functions, useful for fast debug builds)
    #[arg(
        long,
        conflicts_with = "virtualize",
        help_heading = "Obfuscation Passes"
    )]
    pub no_vm: bool,

    /// Encrypt string literals inside safe runtime formatting/error macros (`format!`, `anyhow!`, etc.)
    #[arg(
        long,
        conflicts_with = "no_macro_strings",
        help_heading = "Obfuscation Passes"
    )]
    pub macro_strings: bool,

    /// Disable string encryption inside runtime formatting/error macros
    #[arg(
        long,
        conflicts_with = "macro_strings",
        help_heading = "Obfuscation Passes"
    )]
    pub no_macro_strings: bool,

    /// Strip `tracing::*` / `log::*` telemetry macros and `#[instrument]` attributes
    #[arg(
        long,
        conflicts_with = "no_strip_telemetry",
        help_heading = "Obfuscation Passes"
    )]
    pub strip_telemetry: bool,

    /// Disable telemetry macro stripping
    #[arg(
        long,
        conflicts_with = "strip_telemetry",
        help_heading = "Obfuscation Passes"
    )]
    pub no_strip_telemetry: bool,

    /// Emit plausible domain-style identifiers instead of `_obf_` / `__obf_` prefixes
    #[arg(
        long,
        conflicts_with = "no_stealth_names",
        help_heading = "Obfuscation Passes"
    )]
    pub stealth_names: bool,

    /// Emit prefixed/non-stealth identifiers (override preset/TOML `stealth_names = true`)
    #[arg(
        long,
        conflicts_with = "stealth_names",
        help_heading = "Obfuscation Passes"
    )]
    pub no_stealth_names: bool,

    /// Explicit identifier renaming scope (private | crate-internal | all-non-pub)
    #[arg(
        long,
        value_enum,
        conflicts_with = "crate_internal",
        help_heading = "Obfuscation Passes"
    )]
    pub rename_scope: Option<CliRenameScope>,

    /// Enable crate-internal renaming scope (`pub(crate)` items renamed, `pub` API preserved)
    #[arg(
        long,
        conflicts_with = "rename_scope",
        help_heading = "Obfuscation Passes"
    )]
    pub crate_internal: bool,

    /// Strip debug symbols and panic info in release profile (equivalent to garble -tiny)
    #[arg(long, conflicts_with = "no_tiny", help_heading = "Build & Validation")]
    pub tiny: bool,

    /// Disable release symbol stripping (override TOML `build.strip_debug = true`)
    #[arg(long, conflicts_with = "tiny", help_heading = "Build & Validation")]
    pub no_tiny: bool,

    /// Maximum allowed per-file LOC expansion percentage (e.g. `500` = 5.0x)
    #[arg(long, value_name = "PCT", help_heading = "Obfuscation Passes")]
    pub max_expansion: Option<u32>,

    /// Action when a file exceeds `--max-expansion` (warn | cap | error)
    #[arg(long, value_enum, help_heading = "Obfuscation Passes")]
    pub budget_action: Option<CliBudgetAction>,

    /// Release LTO strategy when `--tiny` is active (auto | fat | thin | off | preserve)
    #[arg(long, value_enum, help_heading = "Build & Validation")]
    pub lto: Option<CliLtoMode>,

    /// Parallel jobs passed to Cargo during `--check`, `--test`, and `--release`
    #[arg(
        short = 'j',
        long,
        value_name = "N",
        help_heading = "Build & Validation"
    )]
    pub jobs: Option<usize>,

    /// Override output path for mapping.json
    #[arg(long, help_heading = "Build & Validation")]
    pub mapping_output: Option<String>,

    /// Reuse an existing mapping.json for incremental builds (inspired by ProGuard -applymapping)
    #[arg(long, help_heading = "Build & Validation")]
    pub apply_mapping: Option<String>,

    /// Preview files and passes that would run without writing output
    #[arg(long, help_heading = "Build & Validation")]
    pub dry_run: bool,

    /// Run `cargo check` on the obfuscated Cargo project (with per-pass rollback)
    #[arg(long, help_heading = "Build & Validation")]
    pub check: bool,

    /// Run `cargo test` on the obfuscated Cargo project
    #[arg(long, help_heading = "Build & Validation")]
    pub test: bool,

    /// Build release binary (`cargo build --release`) on the obfuscated Cargo project
    #[arg(long, help_heading = "Build & Validation")]
    pub release: bool,

    /// Stage a Clean Release Bundle containing only compiled binaries and allowlisted public assets
    #[arg(long, help_heading = "Artifacts & Audit")]
    pub dist_dir: Option<String>,

    /// Run artifact & secret audit scan on the input project
    #[arg(long, help_heading = "Artifacts & Audit")]
    pub audit_artifacts: bool,

    /// Fail obfuscation if potential secrets are detected in the project tree
    #[arg(
        long,
        conflicts_with = "no_fail_on_secrets",
        help_heading = "Artifacts & Audit"
    )]
    pub fail_on_secrets: bool,

    /// Allow obfuscation to proceed without failing on secret findings (override TOML)
    #[arg(
        long,
        conflicts_with = "fail_on_secrets",
        help_heading = "Artifacts & Audit"
    )]
    pub no_fail_on_secrets: bool,

    /// Strip non-public documentation, database, and build-metadata files from obfuscated output
    #[arg(
        long,
        conflicts_with = "no_strip_docs",
        help_heading = "Artifacts & Audit"
    )]
    pub strip_docs: bool,

    /// Preserve non-public documentation/database files in obfuscated output (override TOML)
    #[arg(
        long,
        conflicts_with = "strip_docs",
        help_heading = "Artifacts & Audit"
    )]
    pub no_strip_docs: bool,

    /// Strip `tests/` directories and test assets from obfuscated output
    #[arg(
        long,
        conflicts_with = "no_strip_tests",
        help_heading = "Artifacts & Audit"
    )]
    pub strip_tests: bool,

    /// Preserve `tests/` directories and test assets in obfuscated output (override TOML)
    #[arg(
        long,
        conflicts_with = "strip_tests",
        help_heading = "Artifacts & Audit"
    )]
    pub no_strip_tests: bool,

    /// Print verbose execution details and complexity benchmark stats
    #[arg(short, long, help_heading = "Output")]
    pub verbose: bool,
}

impl ObfuscateOptions {
    /// Returns `true` if no non-default flags were set.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}
