use crate::cli::ObfuscateOptions;
use anyhow::{Context, Result};
use obf_config::{CliOverrides, ObfConfig, RenameScope};
use std::path::{Path, PathBuf};

fn tri_state(enable: bool, disable: bool) -> Option<bool> {
    if disable {
        Some(false)
    } else if enable {
        Some(true)
    } else {
        None
    }
}

fn resolve_cli_path(raw: Option<&String>) -> Option<String> {
    let s = raw?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Some(s.clone());
    }
    let p = Path::new(trimmed);
    let has_parent = p
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir));
    let has_normal = p
        .components()
        .any(|c| matches!(c, std::path::Component::Normal(_)));
    if p.is_absolute() || has_parent || !has_normal {
        return Some(s.clone());
    }
    match std::env::current_dir() {
        Ok(cwd) => Some(cwd.join(p).to_string_lossy().into_owned()),
        Err(_) => Some(s.clone()),
    }
}

/// Converts CLI [`ObfuscateOptions`] into `obf-config` [`CliOverrides`].
pub fn build_overrides(opts: &ObfuscateOptions) -> CliOverrides {
    CliOverrides {
        level: opts.level.map(Into::into),
        seed: opts.seed,
        exclude: opts.exclude.clone(),
        protect: opts.protect.clone(),
        light: opts.light.clone(),
        no_rename: opts.no_rename,
        rename_scope: opts
            .rename_scope
            .map(Into::into)
            .or_else(|| opts.crate_internal.then_some(RenameScope::CrateInternal)),
        name_style: opts.name_style.map(Into::into),
        name_prefix: opts.name_prefix.clone(),
        stealth_names: tri_state(opts.stealth_names, opts.no_stealth_names),
        no_numeric: opts.no_numeric,
        no_strings: opts.no_strings,
        no_string_cache: opts.no_string_cache,
        macro_strings: tri_state(opts.macro_strings, opts.no_macro_strings),
        split_strings: tri_state(opts.split_strings, opts.no_split_strings),
        enable_control_flow: tri_state(opts.flatten, opts.no_flow),
        max_fn_size: opts.max_fn_size,
        enable_dead_code: tri_state(opts.dead_code, opts.no_dead_code),
        anti_llm_decoys: tri_state(opts.anti_llm_decoys, opts.no_anti_llm_decoys),
        enable_runtime_shield: tri_state(opts.runtime_shield, opts.no_runtime_shield),
        no_shield_coupling: opts.no_shield_coupling,
        strip_stdio: tri_state(opts.strip_stdio, opts.no_strip_stdio),
        strip_telemetry: tri_state(opts.strip_telemetry, opts.no_strip_telemetry),
        enable_server_split: tri_state(opts.server_split, opts.no_server_split),
        enable_virtualize: tri_state(opts.virtualize, opts.no_vm),
        strip_debug: tri_state(opts.tiny, opts.no_tiny),
        lto: opts.lto.map(Into::into),
        cargo_jobs: opts.jobs,
        max_expansion_pct: opts.max_expansion,
        budget_action: opts.budget_action.map(Into::into),
        keep_docs: tri_state(opts.keep_docs, opts.no_keep_docs),
        mapping_output: resolve_cli_path(opts.mapping_output.as_ref()),
        apply_mapping: resolve_cli_path(opts.apply_mapping.as_ref()),
        dist_dir: resolve_cli_path(opts.dist_dir.as_ref()),
        strip_non_public_docs: tri_state(opts.strip_docs, opts.no_strip_docs),
        strip_tests_in_output: tri_state(opts.strip_tests, opts.no_strip_tests),
        fail_on_secrets: tri_state(opts.fail_on_secrets, opts.no_fail_on_secrets),
    }
}

/// Finds `obfuscator.toml` inside `input` (for directories) or by walking up ancestors
/// toward the crate/workspace root (for single files).
pub fn find_default_config(input: &Path) -> Option<PathBuf> {
    if !input.is_file() {
        let candidate = input.join("obfuscator.toml");
        return candidate.is_file().then_some(candidate);
    }

    let abs_input = if input.is_absolute() {
        input.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(input)
    };
    let start_dir = abs_input.parent()?;
    for dir in start_dir.ancestors() {
        let candidate = dir.join("obfuscator.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
        // Stop once we pass the enclosing crate/workspace or git repository boundary.
        let is_git_root = dir.join(".git").exists();
        if is_git_root {
            break;
        }
        if dir.join("Cargo.toml").is_file() {
            let parent_has_project = dir.parent().is_some_and(|p| {
                p.join("Cargo.toml").is_file() || p.join("obfuscator.toml").is_file()
            });
            if !parent_has_project {
                break;
            }
        }
    }
    None
}

/// Resolves [`ObfConfig`] from an explicit config path (or discovered default `obfuscator.toml`)
/// layered with [`CliOverrides`].
pub fn resolve_config(
    input: &Path,
    explicit_config: Option<&Path>,
    overrides: &CliOverrides,
) -> Result<ObfConfig> {
    let default_toml = if explicit_config.is_none() {
        find_default_config(input)
    } else {
        None
    };
    let config_path = explicit_config.or(default_toml.as_deref());
    ObfConfig::from_file_and_cli(config_path, overrides)
        .context("Failed to resolve obfuscator configuration")
}
