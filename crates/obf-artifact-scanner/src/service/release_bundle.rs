use crate::domain::classifier::{
    classify_path_with_config, is_configured_private_manifest, should_copy_to_dist,
};
use crate::domain::glob_rules::{
    compile_allowlist, is_safe_relative_path, normalize_rel_path, normalize_rel_str,
};
use crate::error::ScannerError;
use crate::io::fs_ops::{
    atomic_swap_dir, copy_if_distinct, file_has_native_binary_magic, hash_file_sha256,
    reject_symlink_ancestors, reject_symlink_in_rel_ancestors,
};
use crate::io::walker::collect_release_binaries;
use crate::model::artifact::{ArtifactCategory, SensitivityLevel};
use crate::model::bundle::{
    DistManifest, DistManifestEntry, DIST_MANIFEST_FILENAME, DIST_MANIFEST_SCHEMA_VERSION,
};
use crate::model::report::ArtifactAuditReport;
use crate::service::project_scan::scan_project_artifacts;
use crate::service::symbol_audit::assert_binary_paths_stripped;
use obf_config::ObfConfig;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Verifies a staged `dist` directory against its `dist-manifest.json` (schema version,
/// no duplicate/unsafe paths, exact file set, SHA-256 digests, sizes, no symlinks/special files)
/// and runs binary symbol verification on all staged binaries (plus any file with native binary magic).
pub fn verify_dist_bundle(
    dist_dir: &Path,
    allow_unparseable_binaries: bool,
) -> Result<DistManifest, ScannerError> {
    let manifest_path = dist_dir.join(DIST_MANIFEST_FILENAME);
    if !manifest_path.is_file() {
        return Err(ScannerError::BundleVerification(format!(
            "missing {} in '{}'",
            DIST_MANIFEST_FILENAME,
            dist_dir.display()
        )));
    }
    let manifest_raw = std::fs::read_to_string(&manifest_path)?;
    let manifest: DistManifest = serde_json::from_str(&manifest_raw)?;
    if manifest.schema_version != DIST_MANIFEST_SCHEMA_VERSION {
        return Err(ScannerError::BundleVerification(format!(
            "unsupported manifest schema_version {} (expected {})",
            manifest.schema_version, DIST_MANIFEST_SCHEMA_VERSION
        )));
    }

    let mut expected: BTreeMap<String, &DistManifestEntry> = BTreeMap::new();
    for entry in &manifest.entries {
        if entry.rel_path == DIST_MANIFEST_FILENAME {
            return Err(ScannerError::BundleVerification(
                "manifest must not list itself".to_string(),
            ));
        }
        let norm = normalize_rel_str(&entry.rel_path);
        if norm != entry.rel_path || !is_safe_relative_path(Path::new(&norm)) {
            return Err(ScannerError::BundleVerification(format!(
                "unsafe or non-normalized manifest path: '{}'",
                entry.rel_path
            )));
        }
        if expected.insert(norm, entry).is_some() {
            return Err(ScannerError::BundleVerification(format!(
                "duplicate manifest entry: '{}'",
                entry.rel_path
            )));
        }
    }

    // Fail-closed WalkDir: propagate any IO error and reject symlinks or special files (FIFO/socket).
    let mut actual_files = BTreeSet::new();
    for entry in WalkDir::new(dist_dir) {
        let entry = entry.map_err(|e| ScannerError::Io(std::io::Error::other(e)))?;
        if entry.depth() == 0 {
            continue;
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(ScannerError::BundleVerification(format!(
                "unexpected symlink in dist bundle: '{}'",
                path.display()
            )));
        }
        if meta.file_type().is_dir() {
            continue;
        }
        if !meta.file_type().is_file() {
            return Err(ScannerError::BundleVerification(format!(
                "unexpected special file in dist bundle: '{}'",
                path.display()
            )));
        }
        let rel = path.strip_prefix(dist_dir).map_err(|_| {
            ScannerError::BundleVerification(format!("failed to relativize '{}'", path.display()))
        })?;
        let rel_norm = normalize_rel_path(rel);
        if rel_norm == DIST_MANIFEST_FILENAME {
            continue;
        }
        actual_files.insert(rel_norm);
    }

    for rel in &actual_files {
        if !expected.contains_key(rel) {
            return Err(ScannerError::BundleVerification(format!(
                "unexpected file in dist not listed in manifest: '{rel}'"
            )));
        }
    }

    let mut binaries_to_audit = Vec::new();
    for (rel, entry) in &expected {
        if !actual_files.contains(rel) {
            return Err(ScannerError::BundleVerification(format!(
                "missing file listed in manifest: '{rel}'"
            )));
        }
        let full = dist_dir.join(rel);
        let (size, sha256) = hash_file_sha256(&full)?;
        if size != entry.size || sha256 != entry.sha256 {
            return Err(ScannerError::BundleVerification(format!(
                "integrity mismatch for '{rel}': expected ({} bytes, {}), got ({size} bytes, {sha256})",
                entry.size, entry.sha256
            )));
        }
        // Audit declared binaries AND any asset whose bytes have native ELF/Mach-O/PE magic
        // (avoids false-failing on `+x` text/image assets such as `LICENSE` or `logo.png`).
        if entry.is_binary || file_has_native_binary_magic(&full) {
            binaries_to_audit.push(full);
        }
    }

    assert_binary_paths_stripped(&binaries_to_audit, allow_unparseable_binaries)?;

    Ok(manifest)
}

/// Atomically stages compiled release binaries/shared libraries and allowlisted public assets
/// into `dist_dir`, writes `dist-manifest.json` with SHA-256 digests, and verifies the staged
/// bundle before swapping it into place.
pub fn stage_clean_release_bundle(
    release_dir: &Path,
    project_src: &Path,
    dist_dir: &Path,
    audit: &ArtifactAuditReport,
    cfg: &ObfConfig,
) -> Result<Vec<PathBuf>, ScannerError> {
    let allowlist = compile_allowlist(&cfg.artifacts.public_allowlist)?;
    reject_symlink_ancestors(dist_dir, std::io::ErrorKind::PermissionDenied)?;

    let parent_dir = match dist_dir.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    std::fs::create_dir_all(&parent_dir)?;

    let tmp_dir = tempfile::Builder::new()
        .prefix(".dist.tmp-")
        .tempdir_in(&parent_dir)?;
    let tmp_root = tmp_dir.path();

    // rel_path -> (category, is_binary)
    let mut staged_rels: BTreeMap<String, (ArtifactCategory, bool)> = BTreeMap::new();

    for src in collect_release_binaries(release_dir)? {
        let Ok(rel) = src.strip_prefix(release_dir) else {
            continue;
        };
        if !is_safe_relative_path(rel) {
            continue;
        }
        let rel_norm = normalize_rel_path(rel);
        if rel_norm == DIST_MANIFEST_FILENAME || is_configured_private_manifest(&rel_norm, cfg) {
            continue;
        }
        let dst = tmp_root.join(rel);
        reject_symlink_in_rel_ancestors(release_dir, rel)?;
        reject_symlink_in_rel_ancestors(tmp_root, rel)?;
        copy_if_distinct(&src, &dst)?;
        staged_rels.insert(rel_norm, (ArtifactCategory::Other, true));
    }

    if !allowlist.is_empty() && project_src.exists() {
        let fallback_audit;
        let effective_audit = if !audit.entries.is_empty() {
            audit
        } else {
            fallback_audit = scan_project_artifacts(project_src, cfg)?;
            &fallback_audit
        };

        let blocked_skipped: BTreeSet<String> = effective_audit
            .skipped_files
            .iter()
            .filter(|s| s.reason.blocks_dist())
            .map(|s| normalize_rel_str(&s.rel_path))
            .collect();

        for entry in &effective_audit.entries {
            let rel_norm = normalize_rel_str(&entry.rel_path);
            let rel_path = Path::new(&rel_norm);
            if !is_safe_relative_path(rel_path) || rel_norm == DIST_MANIFEST_FILENAME {
                continue;
            }
            // Never allow a source asset to overwrite a compiled release binary.
            if staged_rels.contains_key(&rel_norm) {
                continue;
            }
            if blocked_skipped.contains(&rel_norm) {
                continue;
            }
            let category = classify_path_with_config(&rel_norm, cfg);
            if !should_copy_to_dist(&rel_norm, category, entry.sensitivity, &allowlist) {
                continue;
            }
            if entry.sensitivity == SensitivityLevel::Secret {
                continue;
            }
            let src = project_src.join(rel_path);
            let Ok(src_meta) = std::fs::symlink_metadata(&src) else {
                continue;
            };
            if src_meta.file_type().is_symlink() || !src_meta.is_file() {
                continue;
            }
            let dst = tmp_root.join(rel_path);
            reject_symlink_in_rel_ancestors(project_src, rel_path)?;
            reject_symlink_in_rel_ancestors(tmp_root, rel_path)?;
            copy_if_distinct(&src, &dst)?;
            staged_rels.insert(rel_norm, (category, false));
        }
    }

    let mut manifest_entries = Vec::with_capacity(staged_rels.len());
    for (rel_norm, (category, is_binary)) in &staged_rels {
        let full = tmp_root.join(rel_norm);
        let (size, sha256) = hash_file_sha256(&full)?;
        manifest_entries.push(DistManifestEntry {
            rel_path: rel_norm.clone(),
            size,
            sha256,
            category: *category,
            is_binary: *is_binary,
        });
    }
    let manifest = DistManifest {
        schema_version: DIST_MANIFEST_SCHEMA_VERSION,
        entries: manifest_entries,
    };
    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    std::fs::write(tmp_root.join(DIST_MANIFEST_FILENAME), manifest_json)?;

    verify_dist_bundle(tmp_root, cfg.artifacts.allow_unparseable_binaries)?;

    atomic_swap_dir(tmp_dir, &parent_dir, dist_dir)?;

    let result: Vec<PathBuf> = staged_rels.keys().map(|rel| dist_dir.join(rel)).collect();
    Ok(result)
}
