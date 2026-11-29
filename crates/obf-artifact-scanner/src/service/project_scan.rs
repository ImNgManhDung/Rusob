use crate::domain::classifier::{
    classify_path_with_config, evaluate_sensitivity, is_effectively_allowlisted,
    should_copy_to_dist, should_copy_to_obf_tree,
};
use crate::domain::glob_rules::compile_allowlist;
use crate::io::paths::collect_strict_excluded_rels;
use crate::io::walker::collect_project_files;
use crate::model::artifact::{ArtifactEntry, SensitivityLevel};
use crate::model::report::{ArtifactAuditReport, REPORT_SCHEMA_VERSION};
use crate::model::secret::SecretBaseline;
use crate::service::secret_file_scan::scan_file_secrets_with_options;
use obf_config::ObfConfig;
use std::path::{Path, PathBuf};

fn resolve_exclude_against_root(root: &Path, raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        Some(p.to_path_buf())
    } else {
        Some(root.join(p))
    }
}

/// Scans a project directory (or single file) for artifact classification and potential secrets.
pub fn scan_project_artifacts(
    root: &Path,
    cfg: &ObfConfig,
) -> std::io::Result<ArtifactAuditReport> {
    scan_project_artifacts_excluding(root, cfg, &[])
}

/// Scans a project directory while skipping `excluded_paths` (such as nested output/dist folders).
pub fn scan_project_artifacts_excluding(
    root: &Path,
    cfg: &ObfConfig,
    excluded_paths: &[&Path],
) -> std::io::Result<ArtifactAuditReport> {
    scan_project_artifacts_inner(root, cfg, excluded_paths, true, false)
}

/// Audits an obfuscated output or release `dist` directory without auto-excluding configured
/// private artifact paths (`mapping.output`, `server_split.manifest_output`, `private_artifacts_dir`),
/// ensuring any leaked private artifacts inside `obf`/`dist` are always reported.
pub fn scan_output_artifacts_excluding(
    root: &Path,
    cfg: &ObfConfig,
    excluded_paths: &[&Path],
) -> std::io::Result<ArtifactAuditReport> {
    scan_project_artifacts_inner(root, cfg, excluded_paths, false, true)
}

fn scan_project_artifacts_inner(
    root: &Path,
    cfg: &ObfConfig,
    excluded_paths: &[&Path],
    auto_exclude_cfg_paths: bool,
    force_scan: bool,
) -> std::io::Result<ArtifactAuditReport> {
    let allowlist = compile_allowlist(&cfg.artifacts.public_allowlist)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let ignore_path_patterns = compile_allowlist(&cfg.artifacts.secret_ignore_paths)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    if (!force_scan && !cfg.artifacts.scan_enabled && !cfg.artifacts.fail_on_secrets)
        || !root.exists()
    {
        return Ok(ArtifactAuditReport::default());
    }

    let baseline = match cfg.artifacts.baseline_path.as_deref() {
        Some(p) if !p.trim().is_empty() => {
            let bl_path = Path::new(p.trim());
            let resolved = if bl_path.is_absolute() {
                bl_path.to_path_buf()
            } else {
                root.join(bl_path)
            };
            Some(
                SecretBaseline::load(&resolved)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
            )
        }
        _ => None,
    };

    // Resolve relative config exclude paths against `root` when auditing the source workspace.
    let mut owned_excludes: Vec<PathBuf> = excluded_paths.iter().map(|p| p.to_path_buf()).collect();
    if auto_exclude_cfg_paths {
        if let Some(ref dist) = cfg.artifacts.dist_dir {
            if let Some(p) = resolve_exclude_against_root(root, dist) {
                owned_excludes.push(p);
            }
        }
        if let Some(ref priv_d) = cfg.artifacts.private_artifacts_dir {
            if let Some(p) = resolve_exclude_against_root(root, priv_d) {
                owned_excludes.push(p);
            }
        }
        if let Some(p) = resolve_exclude_against_root(root, &cfg.mapping.output) {
            owned_excludes.push(p);
        }
        if let Some(p) = resolve_exclude_against_root(root, &cfg.server_split.manifest_output) {
            owned_excludes.push(p);
        }
    }
    let exclude_refs: Vec<&Path> = owned_excludes.iter().map(PathBuf::as_path).collect();
    let excluded_rels = collect_strict_excluded_rels(root, &exclude_refs);

    let files = collect_project_files(root, &excluded_rels)?;

    let mut entries = Vec::with_capacity(files.len());
    let mut secrets = Vec::new();
    let mut skipped_files = Vec::new();
    let mut suppressed_secrets = Vec::new();
    let mut stripped_paths = Vec::new();

    for (rel_path, abs_path) in &files {
        let category = classify_path_with_config(rel_path, cfg);
        let outcome = scan_file_secrets_with_options(
            abs_path,
            rel_path,
            category,
            baseline.as_ref(),
            &ignore_path_patterns,
        );
        let has_secrets = !outcome.findings.is_empty();
        let skip_blocks_dist = outcome
            .skipped
            .as_ref()
            .is_some_and(|s| s.reason.blocks_dist());

        secrets.extend(outcome.findings);
        suppressed_secrets.extend(outcome.suppressed);
        if let Some(skipped) = outcome.skipped {
            skipped_files.push(skipped);
        }

        let allowlisted = is_effectively_allowlisted(rel_path, category, &allowlist);
        let mut sensitivity = evaluate_sensitivity(rel_path, category, has_secrets, &allowlist);
        if skip_blocks_dist && sensitivity == SensitivityLevel::Public {
            sensitivity = SensitivityLevel::Internal;
        }
        let copy_to_obf_tree = should_copy_to_obf_tree(category, sensitivity, allowlisted, cfg);
        let copy_to_dist =
            !skip_blocks_dist && should_copy_to_dist(rel_path, category, sensitivity, &allowlist);

        if !copy_to_obf_tree {
            stripped_paths.push(rel_path.clone());
        }

        entries.push(ArtifactEntry {
            rel_path: rel_path.clone(),
            category,
            sensitivity,
            copy_to_obf_tree,
            copy_to_dist,
        });
    }

    Ok(ArtifactAuditReport {
        schema_version: REPORT_SCHEMA_VERSION,
        scanned_files: entries.len(),
        entries,
        secrets,
        skipped_files,
        suppressed_secrets,
        stripped_paths,
    })
}
