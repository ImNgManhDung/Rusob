pub mod options;

pub use options::ObfuscateOptions;

use clap::{Parser, Subcommand, ValueEnum};
use obf_config::{BudgetAction, LevelPreset, LtoMode, NameGeneratorStyle, RenameScope};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliLevel {
    Low,
    Medium,
    Balanced,
    High,
    Library,
    Custom,
}

impl From<CliLevel> for LevelPreset {
    fn from(v: CliLevel) -> Self {
        match v {
            CliLevel::Low => LevelPreset::Low,
            CliLevel::Medium => LevelPreset::Medium,
            CliLevel::Balanced => LevelPreset::Balanced,
            CliLevel::High => LevelPreset::High,
            CliLevel::Library => LevelPreset::Library,
            CliLevel::Custom => LevelPreset::Custom,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliBudgetAction {
    Warn,
    Cap,
    Error,
}

impl From<CliBudgetAction> for BudgetAction {
    fn from(v: CliBudgetAction) -> Self {
        match v {
            CliBudgetAction::Warn => BudgetAction::Warn,
            CliBudgetAction::Cap => BudgetAction::Cap,
            CliBudgetAction::Error => BudgetAction::Error,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliLtoMode {
    Auto,
    Fat,
    Thin,
    Off,
    Preserve,
}

impl From<CliLtoMode> for LtoMode {
    fn from(v: CliLtoMode) -> Self {
        match v {
            CliLtoMode::Auto => LtoMode::Auto,
            CliLtoMode::Fat => LtoMode::Fat,
            CliLtoMode::Thin => LtoMode::Thin,
            CliLtoMode::Off => LtoMode::Off,
            CliLtoMode::Preserve => LtoMode::Preserve,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliNameStyle {
    Hex,
    Base52,
    ShuffledBase52,
    Dictionary,
}

impl From<CliNameStyle> for NameGeneratorStyle {
    fn from(v: CliNameStyle) -> Self {
        match v {
            CliNameStyle::Hex => NameGeneratorStyle::Hex,
            CliNameStyle::Base52 => NameGeneratorStyle::Base52,
            CliNameStyle::ShuffledBase52 => NameGeneratorStyle::ShuffledBase52,
            CliNameStyle::Dictionary => NameGeneratorStyle::Dictionary,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliRenameScope {
    Private,
    CrateInternal,
    AllNonPub,
}

impl From<CliRenameScope> for RenameScope {
    fn from(v: CliRenameScope) -> Self {
        match v {
            CliRenameScope::Private => RenameScope::Private,
            CliRenameScope::CrateInternal => RenameScope::CrateInternal,
            CliRenameScope::AllNonPub => RenameScope::AllNonPub,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "rust-obfuscator",
    version,
    about = "Deterministic AST-based obfuscator for Rust crates and source files"
)]
pub struct Cli {
    /// Shorthand mode: obfuscate a Cargo project directory (`rust-obfuscator --project . --level medium`)
    #[arg(long, conflicts_with_all = ["file", "dir"])]
    pub project: Option<PathBuf>,

    /// Shorthand mode: obfuscate a single Rust `.rs` file
    #[arg(long, conflicts_with_all = ["project", "dir"])]
    pub file: Option<PathBuf>,

    /// Shorthand mode: obfuscate a directory of Rust files
    #[arg(long, conflicts_with_all = ["project", "file"])]
    pub dir: Option<PathBuf>,

    #[command(flatten)]
    pub root_opts: ObfuscateOptions,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Obfuscate a Rust file, directory, or Cargo project into an output location
    Obfuscate {
        /// Input Rust file or Cargo project directory
        input: PathBuf,

        #[command(flatten)]
        opts: ObfuscateOptions,
    },

    /// Obfuscate and build a Cargo project in one step (`cargo obf build`, inspired by `garble build`)
    Build {
        /// Path to Cargo project directory (defaults to current directory `.`)
        #[arg(default_value = ".")]
        input: PathBuf,

        #[command(flatten)]
        opts: ObfuscateOptions,
    },

    /// Validate an obfuscated Cargo project by running `cargo check` (and optionally `cargo test`)
    Validate {
        /// Path to the obfuscated Cargo project directory
        project_path: PathBuf,

        /// Also execute `cargo test`
        #[arg(long)]
        test: bool,
    },

    /// Restore obfuscated identifiers in a panic log or stack trace using `mapping.json`
    Restore {
        /// Path to `mapping.json`
        #[arg(short, long)]
        mapping: PathBuf,

        /// Path to panic log / stack trace file (use `-` to read from stdin)
        #[arg(short, long)]
        input: PathBuf,

        /// Optional file path to write restored log (prints to stdout if omitted)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Run automated benchmark across presets (Original, Low, Medium, High, High+Tiny) and emit Markdown table
    Benchmark {
        /// Path to the Cargo project to benchmark
        project_path: PathBuf,

        /// Deterministic seed to use across benchmark runs
        #[arg(long, default_value_t = 123456)]
        seed: u64,

        /// Optional path to write the Markdown table
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Generate a starter `obfuscator.toml` configuration template
    Init {
        /// Output path for the generated config file
        #[arg(short, long, default_value = "obfuscator.toml")]
        output: PathBuf,

        /// Overwrite existing config file if it already exists
        #[arg(short, long)]
        force: bool,
    },

    /// Scan a project tree for sensitive artifacts, secrets, and distribution classification
    Scan {
        /// Path to project directory to scan
        input: PathBuf,

        /// Path to `obfuscator.toml` configuration file (defaults to `<input>/obfuscator.toml` if present)
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Exit with an error if any potential secrets are detected
        #[arg(long)]
        fail_on_secrets: bool,

        /// Emit machine-readable JSON audit report to stdout
        #[arg(long)]
        json: bool,
    },

    /// Evaluate anti-reconstruction resistance across original, obfuscated, and release bundles
    Eval {
        /// Path to original source project directory
        original: PathBuf,

        /// Path to obfuscated project directory
        obfuscated: PathBuf,

        /// Optional path to staged Clean Release Bundle (`--dist-dir`)
        #[arg(long)]
        dist: Option<PathBuf>,

        /// Path to `obfuscator.toml` configuration file (defaults to `<original>/obfuscator.toml` if present)
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Optional path to write Markdown reconstruction report
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Optional path to write JSON reconstruction metrics
        #[arg(long)]
        json: Option<PathBuf>,
    },
}
