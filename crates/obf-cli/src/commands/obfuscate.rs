use crate::audit::check_secret_gate;
use crate::cli::ObfuscateOptions;
use crate::config_mapper::{build_overrides, resolve_config};
use crate::fs_util::{
    require_existing_path, resolve_against_input, resolve_output_path, validate_distinct_dist_dir,
    validate_distinct_output,
};
use crate::ui::formatters::{format_audit_summary, format_verbose_report};
use crate::ui::Reporter;
use anyhow::{bail, Context, Result};
use obf_artifact_scanner::{
    assert_release_binaries_stripped_with_options, scan_project_artifacts_excluding,
    stage_clean_release_bundle, ArtifactAuditReport,
};
use obf_config::ObfConfig;
use obf_validator::{obfuscate_target, run_cargo_release_build_with_jobs};
use std::path::{Path, PathBuf};

fn validate_preconditions(
    input: &Path,
    out_path: &Path,
    opts: &ObfuscateOptions,
    cfg: &ObfConfig,
    force_build: bool,
) -> Result<()> {
    require_existing_path(input, "Input path")?;
    validate_distinct_output(input, out_path)?;

    if let Some(raw_dist) = cfg.artifacts.dist_dir.as_deref() {
        let trimmed = raw_dist.trim();
        if !trimmed.is_empty() {
            let dist_path = resolve_against_input(input, trimmed);
            validate_distinct_dist_dir(input, out_path, &dist_path)?;
        }
        if !opts.dry_run {
            if !(opts.release || force_build) {
                bail!("--dist-dir requires --release (or `build`) so release binaries can be compiled and staged.");
            }
            if !input.is_dir() {
                bail!(
                    "--dist-dir is only supported for Cargo project directories containing Cargo.toml."
                );
            }
        }
    }
    Ok(())
}

fn resolve_private_exclude_path(
    raw: &str,
    private_dir: Option<&Path>,
    default_base: &Path,
) -> Option<PathBuf> {
    if raw.is_empty() {
        return None;
    }
    let raw_path = Path::new(raw);
    if raw_path.is_absolute() {
        return Some(raw_path.to_path_buf());
    }
    if let Some(priv_d) = private_dir {
        let rel = raw_path
            .strip_prefix("target")
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(raw_path);
        Some(priv_d.join(rel))
    } else {
        Some(default_base.join(raw_path))
    }
}

fn build_scan_excludes(input: &Path, out_path: &Path, cfg: &ObfConfig) -> Vec<PathBuf> {
    let input_base = if input.is_file() {
        input.parent().unwrap_or_else(|| Path::new("."))
    } else {
        input
    };
    let out_base = if input.is_file() {
        out_path.parent().unwrap_or_else(|| Path::new("."))
    } else {
        out_path
    };

    let mut excludes = vec![out_path.to_path_buf()];
    if let Some(ref raw_dist) = cfg.artifacts.dist_dir {
        excludes.push(resolve_against_input(input_base, raw_dist));
    }
    let private_dir = cfg
        .artifacts
        .private_artifacts_dir
        .as_deref()
        .map(|raw_priv| resolve_against_input(input_base, raw_priv));
    if let Some(ref p) = private_dir {
        excludes.push(p.clone());
    }
    if cfg.mapping.emit {
        if let Some(map_out) =
            resolve_private_exclude_path(&cfg.mapping.output, private_dir.as_deref(), out_base)
        {
            excludes.push(map_out);
        }
    }
    if let Some(manifest_out) = resolve_private_exclude_path(
        &cfg.server_split.manifest_output,
        private_dir.as_deref(),
        out_base,
    ) {
        excludes.push(manifest_out);
    }
    excludes
}

fn run_pre_audit(
    input: &Path,
    out_path: &Path,
    opts: &ObfuscateOptions,
    cfg: &ObfConfig,
) -> Result<Option<ArtifactAuditReport>> {
    if !(opts.audit_artifacts || (cfg.artifacts.fail_on_secrets && !cfg.artifacts.scan_enabled)) {
        return Ok(None);
    }
    let excludes = build_scan_excludes(input, out_path, cfg);
    let scan_excludes: Vec<&Path> = excludes.iter().map(PathBuf::as_path).collect();
    let audit = scan_project_artifacts_excluding(input, cfg, &scan_excludes)?;
    if opts.audit_artifacts {
        Reporter::stdout().raw(&format_audit_summary(input, &audit));
    }
    check_secret_gate(input, &audit, cfg.artifacts.fail_on_secrets)?;
    Ok(Some(audit))
}

fn run_release_and_staging(
    input: &Path,
    out_path: &Path,
    cfg: &ObfConfig,
    pre_audit: Option<ArtifactAuditReport>,
) -> Result<()> {
    let mut out = Reporter::stdout();
    if !out_path.join("Cargo.toml").exists() {
        bail!(
            "--release / `build` requires a Cargo project with Cargo.toml in {}",
            out_path.display()
        );
    }

    let release_dir = run_cargo_release_build_with_jobs(out_path, cfg.build.cargo_jobs)?;
    out.info(format!(
        "release build artifacts -> {}",
        release_dir.display()
    ));

    if cfg.build.strip_debug {
        assert_release_binaries_stripped_with_options(
            &release_dir,
            cfg.artifacts.allow_unparseable_binaries,
        )
        .context("Post-build symbol verification failed (unstripped internal symbols remain)")?;
    }

    if let Some(raw_dist) = cfg.artifacts.dist_dir.as_deref() {
        let dist_path: PathBuf = resolve_against_input(input, raw_dist);
        let audit = match pre_audit {
            Some(a) => a,
            None => {
                let excludes = build_scan_excludes(input, out_path, cfg);
                let scan_excludes: Vec<&Path> = excludes.iter().map(PathBuf::as_path).collect();
                scan_project_artifacts_excluding(input, cfg, &scan_excludes)?
            }
        };
        let staged = stage_clean_release_bundle(&release_dir, input, &dist_path, &audit, cfg)
            .with_context(|| {
                if cfg.build.strip_debug {
                    format!(
                        "Failed to stage verified release bundle into {}",
                        dist_path.display()
                    )
                } else {
                    format!(
                        "Failed to stage verified release bundle into {} (hint: enable `--tiny` / `build.strip_debug = true` so release binaries strip internal symbols)",
                        dist_path.display()
                    )
                }
            })?;
        out.info(format!(
            "clean release bundle: {} file(s) staged -> {}",
            staged.len(),
            dist_path.display()
        ));
    }

    Ok(())
}

pub fn execute(input: PathBuf, opts: ObfuscateOptions, force_build: bool) -> Result<()> {
    let overrides = build_overrides(&opts);
    let resolved_cfg = resolve_config(&input, opts.config.as_deref(), &overrides)?;
    let out_path = resolve_output_path(&input, opts.output.clone());

    validate_preconditions(&input, &out_path, &opts, &resolved_cfg, force_build)?;

    if resolved_cfg.build.strip_debug {
        Reporter::stderr().warn(
            "--tiny / strip_debug is enabled. Release binaries will strip symbols and panic messages.",
        );
    }

    let server_split_configured = resolved_cfg.server_split.enabled
        || !resolved_cfg.server_split.targets.is_empty()
        || resolved_cfg
            .module
            .iter()
            .any(|m| m.server_split == Some(true));
    if server_split_configured {
        Reporter::stderr().warn(
            "server_split is EXPERIMENTAL; verify extracted functions and key provisioning thoroughly before production use.",
        );
    }
    if resolved_cfg.server_split.allow_dev_fallback {
        Reporter::stderr().warn(
            "server_split.allow_dev_fallback = true is enabled: key-gated functions FAIL OPEN when the server key env var is missing. Never ship this setting in production.",
        );
    }

    let pre_audit = run_pre_audit(&input, &out_path, &opts, &resolved_cfg)?;

    let should_check = opts.check || force_build;
    let report = obfuscate_target(
        &input,
        &out_path,
        &resolved_cfg,
        opts.dry_run,
        should_check,
        opts.test,
    )?;

    if !server_split_configured && report.executed_passes.contains(&"server-split") {
        Reporter::stderr().warn(
            "server_split pass executed via #[obf(server)] (EXPERIMENTAL); verify extracted functions and key provisioning thoroughly before production use.",
        );
    }

    let mut out = Reporter::stdout();
    if opts.verbose || opts.dry_run {
        out.raw(&format_verbose_report(&resolved_cfg, &report, opts.dry_run));
    }
    if !report.bloat_warnings.is_empty() && !opts.verbose && !opts.dry_run {
        let mut err = Reporter::stderr();
        err.warn(format!(
            "bloat budget triggered on {} item(s) (pass `--verbose` for details):",
            report.bloat_warnings.len()
        ));
        for w in report.bloat_warnings.iter().take(5) {
            let status = if w.capped { "capped" } else { "warn" };
            let pass_lbl = w.pass.unwrap_or("total");
            err.warn(format!(
                "  {}: {} -> {} lines ({}%, {pass_lbl}, {status})",
                w.rel_path, w.lines_before, w.lines_after, w.expansion_pct
            ));
        }
    }

    if let Some(map_path) = &report.mapping_path {
        if opts.verbose || opts.seed.is_some() {
            out.info(format!(
                "mapping written to {} (seed: {})",
                map_path.display(),
                resolved_cfg.general.seed
            ));
        } else {
            out.info(format!("mapping written to {}", map_path.display()));
        }
    }

    if !opts.dry_run && (opts.release || force_build) {
        let reused_audit = pre_audit.or(report.artifact_audit.clone());
        run_release_and_staging(&input, &out_path, &resolved_cfg, reused_audit)?;
    }

    if opts.dry_run {
        out.info(format!(
            "dry-run completed: {} file(s) previewed (no files written)",
            report.processed_files.len()
        ));
    } else {
        out.info(format!(
            "completed: {} file(s) obfuscated -> {}",
            report.processed_files.len(),
            out_path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Commands};
    use clap::Parser;
    use obf_config::{LevelPreset, RenameScope};

    #[test]
    fn test_cli_escape_hatches_wire_into_overrides() {
        let cli = Cli::parse_from([
            "rust-obfuscator",
            "obfuscate",
            "src",
            "--level",
            "high",
            "--no-shield-coupling",
            "--no-string-cache",
        ]);
        let Some(Commands::Obfuscate { opts, .. }) = cli.command else {
            panic!("expected obfuscate subcommand");
        };
        let overrides = build_overrides(&opts);
        assert!(overrides.no_shield_coupling);
        assert!(overrides.no_string_cache);
        assert_eq!(overrides.level, Some(LevelPreset::High));

        let cfg = ObfConfig::resolve(None, &overrides).unwrap();
        assert!(!cfg.runtime_shield.key_coupling);
        assert!(!cfg.strings.cache_strings);
    }

    #[test]
    fn test_anti_reconstruction_cli_flags_wire_into_overrides_and_subcommands_parse() {
        let cli = Cli::parse_from([
            "rust-obfuscator",
            "obfuscate",
            "src",
            "--level",
            "medium",
            "--dist-dir",
            "out-dist",
            "--audit-artifacts",
            "--fail-on-secrets",
            "--strip-docs",
            "--strip-tests",
            "--macro-strings",
            "--strip-telemetry",
            "--stealth-names",
            "--crate-internal",
        ]);
        let Some(Commands::Obfuscate { opts, .. }) = cli.command else {
            panic!("expected obfuscate subcommand");
        };
        assert!(opts.audit_artifacts);
        let overrides = build_overrides(&opts);
        let expected_dist = std::env::current_dir()
            .unwrap()
            .join("out-dist")
            .to_string_lossy()
            .into_owned();
        assert_eq!(overrides.dist_dir.as_deref(), Some(expected_dist.as_str()));
        assert_eq!(overrides.fail_on_secrets, Some(true));
        assert_eq!(overrides.strip_non_public_docs, Some(true));
        assert_eq!(overrides.strip_tests_in_output, Some(true));
        assert_eq!(overrides.macro_strings, Some(true));
        assert_eq!(overrides.strip_telemetry, Some(true));
        assert_eq!(overrides.stealth_names, Some(true));
        assert_eq!(overrides.rename_scope, Some(RenameScope::CrateInternal));

        let cfg = ObfConfig::resolve(None, &overrides).unwrap();
        assert_eq!(
            cfg.artifacts.dist_dir.as_deref(),
            Some(expected_dist.as_str())
        );
        assert!(cfg.artifacts.fail_on_secrets);
        assert!(cfg.artifacts.strip_non_public_docs);
        assert!(cfg.artifacts.strip_tests_in_output);
        assert!(cfg.strings.macro_strings);
        assert!(cfg.runtime_shield.enabled);
        assert!(cfg.runtime_shield.strip_telemetry_macros);
        assert!(cfg.rename.stealth_names);
        assert_eq!(cfg.rename.scope, RenameScope::CrateInternal);

        let cli_no_macro = Cli::parse_from([
            "rust-obfuscator",
            "obfuscate",
            "src",
            "--level",
            "high",
            "--no-macro-strings",
        ]);
        let Some(Commands::Obfuscate { opts: opts_nm, .. }) = cli_no_macro.command else {
            panic!("expected obfuscate subcommand");
        };
        let cfg_nm = ObfConfig::resolve(None, &build_overrides(&opts_nm)).unwrap();
        assert!(!cfg_nm.strings.macro_strings);

        let scan_cli = Cli::parse_from([
            "rust-obfuscator",
            "scan",
            "my-proj",
            "--fail-on-secrets",
            "--json",
        ]);
        assert!(matches!(
            scan_cli.command,
            Some(Commands::Scan {
                fail_on_secrets: true,
                json: true,
                ..
            })
        ));

        let eval_cli = Cli::parse_from([
            "rust-obfuscator",
            "eval",
            "orig-proj",
            "obf-proj",
            "--dist",
            "dist-proj",
            "--output",
            "report.md",
            "--json",
            "metrics.json",
        ]);
        assert!(matches!(
            eval_cli.command,
            Some(Commands::Eval {
                dist: Some(_),
                output: Some(_),
                json: Some(_),
                ..
            })
        ));
    }

    #[test]
    fn test_dist_dir_without_release_returns_actionable_error() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(
            proj.join("Cargo.toml"),
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(proj.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let opts = ObfuscateOptions {
            dist_dir: Some(tmp.path().join("dist").to_string_lossy().into_owned()),
            ..Default::default()
        };
        let err = execute(proj, opts, false).unwrap_err();
        assert!(err.to_string().contains("--dist-dir requires --release"));
    }

    #[test]
    fn test_release_without_cargo_toml_fails_instead_of_silent_exit() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("plain_dir");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::write(src_dir.join("a.rs"), "pub fn ok() {}\n").unwrap();

        let opts = ObfuscateOptions {
            output: Some(tmp.path().join("out")),
            release: true,
            ..Default::default()
        };
        let err = execute(src_dir, opts, false).unwrap_err();
        assert!(err.to_string().contains("Cargo.toml"));
    }

    #[test]
    fn test_dry_run_allows_toml_dist_dir_and_scan_excludes_include_private_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(
            proj.join("Cargo.toml"),
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(proj.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        std::fs::write(
            proj.join("obfuscator.toml"),
            "[artifacts]\ndist_dir = \"dist\"\nprivate_artifacts_dir = \"priv\"\n",
        )
        .unwrap();

        let opts = ObfuscateOptions {
            output: Some(tmp.path().join("out")),
            dry_run: true,
            ..Default::default()
        };
        execute(proj.clone(), opts, false).unwrap();

        let cfg = resolve_config(&proj, None, &obf_config::CliOverrides::default()).unwrap();
        let excludes = build_scan_excludes(&proj, &tmp.path().join("out"), &cfg);
        assert!(excludes.contains(&tmp.path().join("out")));
        assert!(excludes.contains(&proj.join("dist")));
        assert!(excludes.contains(&proj.join("priv")));
        assert!(excludes.contains(&proj.join("priv/obf-mapping.json")));
        assert!(excludes.contains(&proj.join("priv/obf-server-manifest.json")));
    }

    #[test]
    fn test_cli_rename_scope_negative_flags_and_ancestor_config_lookup() {
        let cli = Cli::parse_from([
            "rust-obfuscator",
            "obfuscate",
            "src",
            "--level",
            "high",
            "--rename-scope",
            "all-non-pub",
            "--no-anti-llm-decoys",
            "--no-stealth-names",
            "--no-dead-code",
            "--no-runtime-shield",
            "--no-fail-on-secrets",
        ]);
        let Some(Commands::Obfuscate { opts, .. }) = cli.command else {
            panic!("expected obfuscate subcommand");
        };
        let toml_cfg = r#"
[rename]
scope = "crate-internal"
stealth_names = true

[dead_code]
enabled = true
anti_llm_decoys = true

[runtime_shield]
enabled = true

[artifacts]
fail_on_secrets = true
"#;
        let resolved = ObfConfig::resolve(Some(toml_cfg), &build_overrides(&opts)).unwrap();
        assert_eq!(resolved.rename.scope, RenameScope::AllNonPub);
        assert!(!resolved.rename.stealth_names);
        assert!(!resolved.dead_code.enabled);
        assert!(!resolved.dead_code.anti_llm_decoys);
        assert!(!resolved.runtime_shield.enabled);
        assert!(!resolved.artifacts.fail_on_secrets);

        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("ws-member");
        let sub_file = proj.join("src/nested/mod.rs");
        std::fs::create_dir_all(sub_file.parent().unwrap()).unwrap();
        std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"m\"\n").unwrap();
        std::fs::write(proj.join("obfuscator.toml"), "[general]\nseed = 123\n").unwrap();
        std::fs::write(&sub_file, "fn inner() {}\n").unwrap();

        let found = crate::config_mapper::find_default_config(&sub_file);
        assert_eq!(
            found.as_deref(),
            Some(proj.join("obfuscator.toml").as_path())
        );
    }

    #[test]
    fn test_new_tiered_budget_and_build_cli_flags_parse_and_wire() {
        let cli = Cli::parse_from([
            "rust-obfuscator",
            "obfuscate",
            "src",
            "--level",
            "balanced",
            "--protect",
            "crate:wordcraft-engine",
            "--light",
            "crate:wordcraft-ui-egui",
            "--max-expansion",
            "450",
            "--budget-action",
            "cap",
            "--lto",
            "thin",
            "-j",
            "2",
        ]);
        let Some(Commands::Obfuscate { opts, .. }) = cli.command else {
            panic!("expected obfuscate subcommand");
        };
        let overrides = build_overrides(&opts);
        let cfg = ObfConfig::resolve(None, &overrides).unwrap();
        assert_eq!(cfg.general.level, LevelPreset::Balanced);
        assert_eq!(cfg.budget.max_expansion_pct, Some(450));
        assert_eq!(cfg.budget.on_exceed, obf_config::BudgetAction::Cap);
        assert_eq!(cfg.build.lto, obf_config::LtoMode::Thin);
        assert_eq!(cfg.build.cargo_jobs, Some(2));

        let ui_cfg = cfg.for_file_in_crate("crates/ui/src/lib.rs", Some("wordcraft-ui-egui"));
        assert!(!ui_cfg.control_flow.enabled);
        assert!(ui_cfg.rename.obfuscate_modules);

        let eng_cfg = cfg.for_file_in_crate("crates/engine/src/lib.rs", Some("wordcraft-engine"));
        assert_eq!(eng_cfg.general.level, LevelPreset::High);
    }
}
