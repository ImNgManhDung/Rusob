pub mod audit;
pub mod cli;
pub mod commands;
pub mod config_mapper;
pub mod fs_util;
pub mod ui;

pub use cli::{Cli, CliLevel, CliNameStyle, Commands, ObfuscateOptions};

use anyhow::{bail, Result};
use clap::Parser;

pub fn run_cli(cli: Cli) -> Result<()> {
    if let Some(cmd) = cli.command {
        if cli.project.is_some()
            || cli.dir.is_some()
            || cli.file.is_some()
            || !cli.root_opts.is_default()
        {
            bail!(
                "Root-level flags (`--project`/`--dir`/`--file` or obfuscation options) cannot be combined with a subcommand; pass options after the subcommand instead."
            );
        }
        match cmd {
            Commands::Obfuscate { input, opts } => commands::obfuscate::execute(input, opts, false),
            Commands::Build { input, opts } => commands::obfuscate::execute(input, opts, true),
            Commands::Validate { project_path, test } => {
                commands::validate::execute(&project_path, test)
            }
            Commands::Restore {
                mapping,
                input,
                output,
            } => commands::restore::execute(&mapping, &input, output.as_deref()),
            Commands::Benchmark {
                project_path,
                seed,
                output,
            } => commands::benchmark::execute(&project_path, seed, output.as_deref()),
            Commands::Init { output, force } => commands::init::execute(&output, force),
            Commands::Scan {
                input,
                config,
                fail_on_secrets,
                json,
            } => commands::scan::execute(&input, config.as_deref(), fail_on_secrets, json),
            Commands::Eval {
                original,
                obfuscated,
                dist,
                config,
                output,
                json,
            } => commands::eval::execute(
                &original,
                &obfuscated,
                dist.as_deref(),
                config.as_deref(),
                output.as_deref(),
                json.as_deref(),
            ),
        }
    } else if let Some(target) = cli.project.or(cli.dir).or(cli.file) {
        commands::obfuscate::execute(target, cli.root_opts, false)
    } else {
        bail!("No subcommand or input target (`--project`, `--dir`, `--file`) provided. Run with `--help` for usage.")
    }
}

/// Entrypoint for the standalone `rust-obfuscator` binary.
pub fn run_from_env() -> Result<()> {
    let cli = Cli::parse();
    run_cli(cli)
}

/// Entrypoint for the `cargo-obf` subcommand binary (strips Cargo's injected `"obf"` arg).
pub fn run_cargo_subcommand_from_env() -> Result<()> {
    let mut args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if args.get(1).and_then(|s| s.to_str()) == Some("obf") {
        args.remove(1);
    }
    let cli = Cli::parse_from(args);
    run_cli(cli)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_root_flags_with_subcommand_returns_error() {
        let cli = Cli::parse_from(["rust-obfuscator", "--level", "high", "obfuscate", "src"]);
        let err = run_cli(cli).unwrap_err();
        assert!(err.to_string().contains("Root-level flags"));
    }

    #[test]
    fn test_conflicting_shorthand_targets_rejected_by_clap() {
        let err = Cli::try_parse_from(["rust-obfuscator", "--project", "a", "--file", "b"]);
        assert!(err.is_err());
    }

    #[test]
    fn test_conflicting_pass_flags_rejected_by_clap() {
        assert!(Cli::try_parse_from([
            "rust-obfuscator",
            "obfuscate",
            "src",
            "--flatten",
            "--no-flow"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "rust-obfuscator",
            "obfuscate",
            "src",
            "--virtualize",
            "--no-vm"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "rust-obfuscator",
            "obfuscate",
            "src",
            "--macro-strings",
            "--no-macro-strings"
        ])
        .is_err());
    }
}
