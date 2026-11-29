use obf_artifact_scanner::{
    classify_path_with_config, collect_strict_excluded_rels, compile_allowlist,
    evaluate_sensitivity, is_effectively_allowlisted, is_rel_excluded, normalize_rel_path,
    should_copy_to_obf_tree, ArtifactAuditReport, ArtifactCategory, SensitivityLevel,
};
use obf_config::ObfConfig;
use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use walkdir::WalkDir;

static TMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Refuses symlinks on any existing parent directory component of `path`
/// (allowing OS root symlinks such as macOS `/var` -> `/private/var` and `/tmp` -> `/private/tmp`).
pub(crate) fn reject_symlinked_ancestors(path: &Path) -> std::io::Result<()> {
    let mut cur = path;
    while let Some(parent) = cur.parent() {
        if parent.as_os_str().is_empty() || parent == Path::new("/") {
            break;
        }
        match std::fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if !(parent.is_absolute() && parent.components().count() <= 2) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing to write through symlinked parent directory '{}'",
                            parent.display()
                        ),
                    ));
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        cur = parent;
    }
    Ok(())
}

/// Writes `content` to `path` atomically (temp file + rename) only if its bytes differ from
/// the existing file, refusing to traverse or overwrite any symlink component.
///
/// Preserving unchanged files' `mtime` speeds up downstream incremental `cargo check` / `cargo build`
/// runs; `rust-obfuscator` itself still runs all passes in memory to compute the output bytes.
pub(crate) fn write_file_if_changed(path: &Path, content: &[u8]) -> std::io::Result<()> {
    reject_symlinked_ancestors(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing to write through symlink '{}'", path.display()),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if std::fs::read(path).ok().as_deref() == Some(content) {
        return Ok(());
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(p) = parent {
        if !p.exists() {
            std::fs::create_dir_all(p)?;
        }
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("rusob");
    let (mut file, tmp_path) = loop {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".{file_name}.rusob-tmp-{}-{nanos}-{seq}",
            std::process::id()
        );
        let candidate = match parent {
            Some(p) => p.join(tmp_name),
            None => PathBuf::from(tmp_name),
        };
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => break (f, candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    if let Err(e) = file.write_all(content) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Atomically writes sensitive bytes to `path` with `0o600` permissions on Unix,
/// refusing to traverse or overwrite any symlink component.
pub(crate) fn write_secret_file_atomic(path: &Path, content: &[u8]) -> std::io::Result<()> {
    reject_symlinked_ancestors(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to write secret file through symlink '{}'",
                    path.display()
                ),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(p) = parent {
        if !p.exists() {
            std::fs::create_dir_all(p)?;
        }
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("rusob");
    let (mut file, tmp_path) = loop {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".{file_name}.rusob-sec-{}-{nanos}-{seq}",
            std::process::id()
        );
        let candidate = match parent {
            Some(p) => p.join(tmp_name),
            None => PathBuf::from(tmp_name),
        };
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => break (f, candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    if let Err(e) = file.write_all(content) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = file.sync_all() {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

pub(crate) fn copy_project_tree(
    src_dir: &Path,
    dst_dir: &Path,
    skip_cfg: Option<&ObfConfig>,
) -> std::io::Result<()> {
    copy_project_tree_with_audit(src_dir, dst_dir, skip_cfg).map(|_| ())
}

/// Copies non-obfuscated project files from `src_dir` to `dst_dir` while enforcing
/// L1 artifact stripping (`strip_non_public_docs`, `strip_tests_in_output`) and
/// returning sorted relative paths of stripped files.
pub(crate) fn copy_project_tree_with_audit(
    src_dir: &Path,
    dst_dir: &Path,
    skip_cfg: Option<&ObfConfig>,
) -> std::io::Result<Vec<String>> {
    copy_project_tree_with_audit_excluding(src_dir, dst_dir, skip_cfg, &[], None)
}

pub(crate) fn copy_project_tree_with_audit_excluding(
    src_dir: &Path,
    dst_dir: &Path,
    skip_cfg: Option<&ObfConfig>,
    excluded_paths: &[&Path],
    artifact_audit: Option<&ArtifactAuditReport>,
) -> std::io::Result<Vec<String>> {
    let allowlist = match skip_cfg {
        Some(cfg) => compile_allowlist(&cfg.artifacts.public_allowlist)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?,
        None => Vec::new(),
    };
    let audit_sensitivities: HashMap<&str, SensitivityLevel> = artifact_audit
        .map(|audit| {
            audit
                .entries
                .iter()
                .map(|e| (e.rel_path.as_str(), e.sensitivity))
                .collect()
        })
        .unwrap_or_default();
    let mut exclude_candidates: Vec<&Path> = excluded_paths.to_vec();
    exclude_candidates.push(dst_dir);
    let excluded_rels = collect_strict_excluded_rels(src_dir, &exclude_candidates);

    if !dst_dir.exists() {
        std::fs::create_dir_all(dst_dir)?;
    }

    let mut stripped_paths = Vec::new();
    for entry in WalkDir::new(src_dir).into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        if is_rel_excluded(src_dir, e.path(), &excluded_rels) {
            return false;
        }
        let name = e.file_name().to_str().unwrap_or("");
        name != "target" && name != ".git" && name != ".DS_Store" && name != ".cargo"
    }) {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry.path().strip_prefix(src_dir).unwrap_or(entry.path());
        let dest_path = dst_dir.join(rel);
        if let Some(cfg) = skip_cfg {
            let rel_str = normalize_rel_path(rel);
            let category = classify_path_with_config(&rel_str, cfg);
            let is_rs = entry.path().extension().and_then(|s| s.to_str()) == Some("rs");
            if is_rs && !cfg.is_path_excluded(&rel_str) {
                if category == ArtifactCategory::TestAsset && cfg.artifacts.strip_tests_in_output {
                    stripped_paths.push(rel_str);
                }
                continue;
            }
            let allowlisted = is_effectively_allowlisted(&rel_str, category, &allowlist);
            let sensitivity = audit_sensitivities
                .get(rel_str.as_str())
                .copied()
                .unwrap_or_else(|| evaluate_sensitivity(&rel_str, category, false, &allowlist));
            if !should_copy_to_obf_tree(category, sensitivity, allowlisted, cfg) {
                stripped_paths.push(rel_str);
                continue;
            }
            if rel == Path::new("Cargo.toml") && dest_path.exists() {
                continue;
            }
        }
        let bytes = std::fs::read(entry.path())?;
        write_file_if_changed(&dest_path, &bytes)?;
    }
    stripped_paths.sort();
    Ok(stripped_paths)
}

fn find_parent_workspace_manifest(start_dir: &Path) -> Option<(PathBuf, toml::Table)> {
    let abs = start_dir.canonicalize().ok()?;
    let mut cur = abs.parent();
    while let Some(dir) = cur {
        let candidate = dir.join("Cargo.toml");
        if candidate.exists() {
            if let Ok(raw) = std::fs::read_to_string(&candidate) {
                if let Ok(val) = toml::from_str::<toml::Table>(&raw) {
                    if val.get("workspace").is_some() {
                        return Some((dir.to_path_buf(), val));
                    }
                }
            }
        }
        cur = dir.parent();
    }
    None
}

fn is_workspace_true(val: &toml::Value) -> bool {
    val.as_table()
        .and_then(|t| t.get("workspace"))
        .and_then(|v| v.as_bool())
        == Some(true)
}

fn resolve_dep_table(
    deps: &mut toml::map::Map<String, toml::Value>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    ws_root: Option<&Path>,
    crate_src_dir: &Path,
) {
    let abs_crate_dir = crate_src_dir
        .canonicalize()
        .unwrap_or_else(|_| crate_src_dir.to_path_buf());
    for (dep_name, dep_val) in deps.iter_mut() {
        if is_workspace_true(dep_val) {
            if let Some(ws_dep) = ws_deps.and_then(|m| m.get(dep_name)) {
                let mut resolved = match ws_dep {
                    toml::Value::String(ver) => {
                        let mut tbl = toml::map::Map::new();
                        tbl.insert("version".to_string(), toml::Value::String(ver.clone()));
                        toml::Value::Table(tbl)
                    }
                    other => other.clone(),
                };
                if let (Some(orig_tbl), Some(res_tbl)) =
                    (dep_val.as_table(), resolved.as_table_mut())
                {
                    for (k, v) in orig_tbl {
                        if k == "workspace" {
                            continue;
                        }
                        if k == "features" {
                            if let (
                                Some(toml::Value::Array(res_arr)),
                                toml::Value::Array(orig_arr),
                            ) = (res_tbl.get_mut("features"), v)
                            {
                                for feat in orig_arr {
                                    if !res_arr.contains(feat) {
                                        res_arr.push(feat.clone());
                                    }
                                }
                                continue;
                            }
                        }
                        res_tbl.insert(k.clone(), v.clone());
                    }
                    if let (Some(root), Some(toml::Value::String(rel_p))) =
                        (ws_root, res_tbl.get("path").cloned())
                    {
                        if Path::new(&rel_p).is_relative() {
                            let joined = root.join(&rel_p);
                            let full = joined.canonicalize().unwrap_or(joined);
                            if !full.starts_with(&abs_crate_dir) {
                                res_tbl.insert(
                                    "path".to_string(),
                                    toml::Value::String(full.to_string_lossy().into_owned()),
                                );
                            }
                        }
                    }
                }
                *dep_val = resolved;
            }
        } else if let Some(tbl) = dep_val.as_table_mut() {
            if let Some(toml::Value::String(rel_p)) = tbl.get("path").cloned() {
                if Path::new(&rel_p).is_relative() {
                    let joined = abs_crate_dir.join(&rel_p);
                    let full = joined.canonicalize().unwrap_or(joined);
                    // Keep internal sub-crate paths relative so copied workspaces don't collide with the source repo
                    if !full.starts_with(&abs_crate_dir) {
                        tbl.insert(
                            "path".to_string(),
                            toml::Value::String(full.to_string_lossy().into_owned()),
                        );
                    }
                }
            }
        }
    }
}

#[allow(dead_code)]
pub(crate) fn ensure_standalone_workspace(
    src_dir: Option<&Path>,
    cargo_toml_path: &Path,
    strip_debug: bool,
) -> std::io::Result<()> {
    ensure_standalone_workspace_excluding(src_dir, cargo_toml_path, strip_debug, &[])
}

fn apply_strip_release_profile_with_config(
    doc: &mut toml::Table,
    build_cfg: &obf_config::BuildConfig,
    is_large_workspace: bool,
) {
    let profile = doc
        .entry("profile".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    if !profile.is_table() {
        *profile = toml::Value::Table(toml::map::Map::new());
    }
    let Some(profile_tbl) = profile.as_table_mut() else {
        return;
    };
    let release = profile_tbl
        .entry("release".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    if !release.is_table() {
        *release = toml::Value::Table(toml::map::Map::new());
    }
    let Some(release_tbl) = release.as_table_mut() else {
        return;
    };
    // Strip symbols, debuginfo, and panic unwinding strings when --tiny is enabled.
    release_tbl.insert("strip".to_string(), toml::Value::Boolean(true));
    release_tbl.insert("debug".to_string(), toml::Value::Boolean(false));
    release_tbl.insert(
        "panic".to_string(),
        toml::Value::String("abort".to_string()),
    );
    let effective_lto = match build_cfg.lto {
        obf_config::LtoMode::Auto => {
            if is_large_workspace {
                obf_config::LtoMode::Thin
            } else {
                obf_config::LtoMode::Fat
            }
        }
        other => other,
    };
    match effective_lto {
        obf_config::LtoMode::Fat | obf_config::LtoMode::Auto => {
            let cu = build_cfg.codegen_units.unwrap_or(1) as i64;
            release_tbl.insert("codegen-units".to_string(), toml::Value::Integer(cu));
            let already_fat_lto =
                matches!(release_tbl.get("lto"), Some(toml::Value::Boolean(true)))
                    || matches!(release_tbl.get("lto"), Some(toml::Value::String(s)) if s == "fat");
            if !already_fat_lto {
                release_tbl.insert("lto".to_string(), toml::Value::String("fat".to_string()));
            }
        }
        obf_config::LtoMode::Thin => {
            release_tbl.insert("lto".to_string(), toml::Value::String("thin".to_string()));
            if let Some(cu) = build_cfg.codegen_units {
                release_tbl.insert("codegen-units".to_string(), toml::Value::Integer(cu as i64));
            }
        }
        obf_config::LtoMode::Off => {
            release_tbl.insert("lto".to_string(), toml::Value::Boolean(false));
            if let Some(cu) = build_cfg.codegen_units {
                release_tbl.insert("codegen-units".to_string(), toml::Value::Integer(cu as i64));
            }
        }
        obf_config::LtoMode::Preserve => {
            if let Some(cu) = build_cfg.codegen_units {
                release_tbl.insert("codegen-units".to_string(), toml::Value::Integer(cu as i64));
            }
        }
    }
    release_tbl
        .entry("opt-level".to_string())
        .or_insert_with(|| toml::Value::String("z".to_string()));
}

#[cfg(test)]
fn apply_strip_release_profile(doc: &mut toml::Table) {
    let cfg = obf_config::BuildConfig {
        strip_debug: true,
        ..Default::default()
    };
    apply_strip_release_profile_with_config(doc, &cfg, false);
}

pub(crate) fn ensure_standalone_workspace_excluding(
    src_dir: Option<&Path>,
    cargo_toml_path: &Path,
    strip_debug: bool,
    excluded_paths: &[&Path],
) -> std::io::Result<()> {
    ensure_standalone_workspace_excluding_with_remap_root(
        src_dir,
        cargo_toml_path,
        None,
        strip_debug,
        excluded_paths,
    )
}

pub(crate) fn ensure_standalone_workspace_excluding_with_remap_root(
    src_dir: Option<&Path>,
    cargo_toml_path: &Path,
    remap_root: Option<&Path>,
    strip_debug: bool,
    excluded_paths: &[&Path],
) -> std::io::Result<()> {
    let build_cfg = obf_config::BuildConfig {
        strip_debug,
        ..Default::default()
    };
    ensure_standalone_workspace_with_build_config(
        src_dir,
        cargo_toml_path,
        remap_root,
        &build_cfg,
        false,
        excluded_paths,
    )
}

pub(crate) fn ensure_standalone_workspace_with_build_config(
    src_dir: Option<&Path>,
    cargo_toml_path: &Path,
    remap_root: Option<&Path>,
    build_cfg: &obf_config::BuildConfig,
    is_large_workspace: bool,
    excluded_paths: &[&Path],
) -> std::io::Result<()> {
    let strip_debug = build_cfg.strip_debug;
    let read_manifest = src_dir
        .map(|d| d.join("Cargo.toml"))
        .filter(|p| p.exists())
        .unwrap_or_else(|| cargo_toml_path.to_path_buf());
    if !read_manifest.exists() {
        return Ok(());
    }
    let content = std::fs::read_to_string(&read_manifest)?;
    if let (Some(crate_dir), Ok(mut doc)) = (src_dir, toml::from_str::<toml::Table>(&content)) {
        let parent_ws = find_parent_workspace_manifest(crate_dir);
        let ws_root = parent_ws.as_ref().map(|(p, _)| p.as_path());
        let ws_pkg = parent_ws
            .as_ref()
            .and_then(|(_, v)| v.get("workspace"))
            .and_then(|w| w.get("package"))
            .and_then(|p| p.as_table());
        let ws_deps = parent_ws
            .as_ref()
            .and_then(|(_, v)| v.get("workspace"))
            .and_then(|w| w.get("dependencies"))
            .and_then(|d| d.as_table());
        let ws_lints = parent_ws
            .as_ref()
            .and_then(|(_, v)| v.get("workspace"))
            .and_then(|w| w.get("lints"))
            .and_then(|l| l.as_table());
        let ws_patch = parent_ws
            .as_ref()
            .and_then(|(_, v)| v.get("patch"))
            .and_then(|p| p.as_table());

        if let Some(pkg) = doc.get_mut("package").and_then(|p| p.as_table_mut()) {
            let keys: Vec<String> = pkg.keys().cloned().collect();
            for k in keys {
                if let Some(v) = pkg.get(&k) {
                    if is_workspace_true(v) {
                        if let Some(inherited) = ws_pkg.and_then(|wp| wp.get(&k)) {
                            pkg.insert(k, inherited.clone());
                        }
                    }
                }
            }
        }

        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(deps) = doc.get_mut(section).and_then(|d| d.as_table_mut()) {
                resolve_dep_table(deps, ws_deps, ws_root, crate_dir);
            }
        }
        if let Some(target_tbl) = doc.get_mut("target").and_then(|t| t.as_table_mut()) {
            for (_, target_cfg_val) in target_tbl.iter_mut() {
                if let Some(target_cfg_tbl) = target_cfg_val.as_table_mut() {
                    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                        if let Some(deps) = target_cfg_tbl
                            .get_mut(section)
                            .and_then(|d| d.as_table_mut())
                        {
                            resolve_dep_table(deps, ws_deps, ws_root, crate_dir);
                        }
                    }
                }
            }
        }

        let mut ws_tbl = toml::map::Map::new();
        if let Some(wp) = ws_pkg {
            ws_tbl.insert("package".to_string(), toml::Value::Table(wp.clone()));
        }
        if let Some(wd) = ws_deps {
            let mut resolved_wd = wd.clone();
            if let Some(root) = ws_root {
                let abs_crate_dir = crate_dir
                    .canonicalize()
                    .unwrap_or_else(|_| crate_dir.to_path_buf());
                for (_, dep_val) in resolved_wd.iter_mut() {
                    if let Some(dep_tbl) = dep_val.as_table_mut() {
                        if let Some(rel) = dep_tbl
                            .get("path")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                        {
                            if Path::new(&rel).is_relative() {
                                let joined = root.join(&rel);
                                let full = joined.canonicalize().unwrap_or(joined);
                                if !full.starts_with(&abs_crate_dir) {
                                    dep_tbl.insert(
                                        "path".to_string(),
                                        toml::Value::String(full.to_string_lossy().into_owned()),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            ws_tbl.insert("dependencies".to_string(), toml::Value::Table(resolved_wd));
        }
        if let Some(wl) = ws_lints {
            ws_tbl.insert("lints".to_string(), toml::Value::Table(wl.clone()));
        }
        doc.entry("workspace".to_string())
            .or_insert_with(|| toml::Value::Table(ws_tbl));
        if let Some(patch_tbl) = ws_patch {
            let mut merged_patch = patch_tbl.clone();
            if let Some(root) = ws_root {
                for (_, source_tbl) in merged_patch.iter_mut() {
                    if let Some(entries) = source_tbl.as_table_mut() {
                        for (_, dep_val) in entries.iter_mut() {
                            if let Some(dep_tbl) = dep_val.as_table_mut() {
                                if let Some(rel) = dep_tbl
                                    .get("path")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string())
                                {
                                    let p = Path::new(&rel);
                                    if p.is_relative() {
                                        let abs = root.join(p);
                                        let abs = abs.canonicalize().unwrap_or(abs);
                                        dep_tbl.insert(
                                            "path".to_string(),
                                            toml::Value::String(abs.to_string_lossy().to_string()),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
            doc.entry("patch".to_string())
                .or_insert_with(|| toml::Value::Table(merged_patch));
        }

        if strip_debug {
            apply_strip_release_profile_with_config(&mut doc, build_cfg, is_large_workspace);
        }
        let serialized = toml::to_string(&doc).unwrap_or_else(|_| doc.to_string());
        write_file_if_changed(cargo_toml_path, serialized.as_bytes())?;

        if let Some(out_dir) = cargo_toml_path.parent() {
            if let Some(root) = ws_root {
                let ws_lock = root.join("Cargo.lock");
                let out_lock = out_dir.join("Cargo.lock");
                if let Ok(meta) = std::fs::symlink_metadata(&ws_lock) {
                    if meta.file_type().is_file() && !out_lock.exists() {
                        if let Ok(lock_bytes) = std::fs::read(&ws_lock) {
                            let _ = write_file_if_changed(&out_lock, &lock_bytes);
                        }
                    }
                }
            }
            if strip_debug {
                write_strip_debug_cargo_config_excluding(
                    src_dir,
                    out_dir,
                    remap_root,
                    excluded_paths,
                )?;
            }
        }
        return Ok(());
    }

    let fallback = if let Ok(mut doc) = toml::from_str::<toml::Table>(&content) {
        doc.entry("workspace".to_string())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
        if strip_debug {
            apply_strip_release_profile_with_config(&mut doc, build_cfg, is_large_workspace);
        }
        toml::to_string(&doc).unwrap_or(content)
    } else {
        let mut raw = content;
        if !raw.contains("[workspace]") {
            raw.push_str("\n[workspace]\n");
        }
        if strip_debug && !raw.contains("[profile.release]") {
            let lto_line = match build_cfg.lto {
                obf_config::LtoMode::Auto if is_large_workspace => "lto = \"thin\"\n",
                obf_config::LtoMode::Thin => "lto = \"thin\"\n",
                obf_config::LtoMode::Off => "lto = false\n",
                _ => "",
            };
            raw.push_str(&format!(
                "\n[profile.release]\nstrip = true\ndebug = false\npanic = \"abort\"\nopt-level = \"z\"\n{lto_line}"
            ));
        }
        raw
    };
    write_file_if_changed(cargo_toml_path, fallback.as_bytes())?;
    if strip_debug {
        if let Some(out_dir) = cargo_toml_path.parent() {
            write_strip_debug_cargo_config_excluding(src_dir, out_dir, remap_root, excluded_paths)?;
        }
    }
    Ok(())
}

fn canonicalize_existing_or_ancestor(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    let mut cur = normalized.as_path();
    let mut missing_tail = Vec::new();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            missing_tail.push(name.to_os_string());
        }
        cur = cur.parent()?;
    }
    let mut canon = std::fs::canonicalize(cur).ok()?;
    for name in missing_tail.into_iter().rev() {
        canon.push(name);
    }
    Some(canon)
}

fn trim_trailing_sep(p: &Path) -> String {
    let s = p.to_string_lossy().to_string();
    if s.len() > 1 {
        s.trim_end_matches(['/', '\\']).to_string()
    } else {
        s
    }
}

fn push_prefix_remaps(
    flags: &mut Vec<String>,
    raw_out: &str,
    canon_out: Option<&str>,
    rel: Option<&Path>,
    target: &str,
) {
    match rel {
        None => {
            flags.push(format!("--remap-path-prefix={raw_out}={target}"));
            if let Some(canon) = canon_out {
                flags.push(format!("--remap-path-prefix={canon}={target}"));
            }
        }
        Some(rel_path) => {
            flags.push(format!(
                "--remap-path-prefix={}={target}",
                rel_path.to_string_lossy()
            ));
            let joined_raw = Path::new(raw_out).join(rel_path);
            flags.push(format!(
                "--remap-path-prefix={}={target}",
                joined_raw.to_string_lossy()
            ));
            if let Some(canon) = canon_out {
                let joined_canon = Path::new(canon).join(rel_path);
                flags.push(format!(
                    "--remap-path-prefix={}={target}",
                    joined_canon.to_string_lossy()
                ));
            }
        }
    }
}

/// Writes `<out_dir>/.cargo/config.toml` with `--remap-path-prefix` flags when `--tiny`
/// (`strip_debug`) is enabled so `rustc` replaces workspace root paths, crate dirs, and
/// `src/.../*.rs` `Location` strings with opaque tags (last matching flag wins in `rustc`).
fn write_strip_debug_cargo_config_excluding(
    src_dir: Option<&Path>,
    out_dir: &Path,
    remap_root: Option<&Path>,
    excluded_paths: &[&Path],
) -> std::io::Result<()> {
    let walk_root = src_dir.filter(|p| p.is_dir()).unwrap_or(out_dir);
    let mut exclude_candidates: Vec<&Path> = excluded_paths.to_vec();
    exclude_candidates.push(out_dir);
    let excluded_rels = collect_strict_excluded_rels(walk_root, &exclude_candidates);
    let mut crate_rel_dirs: Vec<PathBuf> = Vec::new();
    let mut src_rel_dirs: Vec<PathBuf> = Vec::new();

    for entry in WalkDir::new(walk_root)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if is_rel_excluded(walk_root, e.path(), &excluded_rels) {
                return false;
            }
            let name = e.file_name().to_str().unwrap_or("");
            name != "target" && name != ".git" && name != ".cargo" && name != "tests"
        })
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_dir() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(walk_root) else {
            continue;
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        if entry.path().join("Cargo.toml").is_file() {
            crate_rel_dirs.push(rel.to_path_buf());
        }
        if entry.file_name() == "src" {
            src_rel_dirs.push(rel.to_path_buf());
        }
    }

    let root_src = PathBuf::from("src");
    if !src_rel_dirs.contains(&root_src) {
        src_rel_dirs.push(root_src);
    }

    let sort_key = |p: &PathBuf| (p.components().count(), p.to_string_lossy().into_owned());
    crate_rel_dirs.sort_by_key(sort_key);
    crate_rel_dirs.dedup();
    src_rel_dirs.sort_by_key(sort_key);
    src_rel_dirs.dedup();

    let remap_dir = remap_root.unwrap_or(out_dir);
    let raw_out = trim_trailing_sep(remap_dir);
    let canon_owned = canonicalize_existing_or_ancestor(remap_dir)
        .map(|p| trim_trailing_sep(&p))
        .filter(|c| c != &raw_out);
    let canon_out = canon_owned.as_deref();

    // Order broadest -> narrowest because `rustc` applies the last matching `--remap-path-prefix`.
    let mut rustflags = Vec::new();
    push_prefix_remaps(&mut rustflags, &raw_out, canon_out, None, "o");
    for (idx, rel_crate) in crate_rel_dirs.iter().enumerate() {
        push_prefix_remaps(
            &mut rustflags,
            &raw_out,
            canon_out,
            Some(rel_crate),
            &format!("c{idx}"),
        );
    }
    for (idx, rel_src) in src_rel_dirs.iter().enumerate() {
        push_prefix_remaps(
            &mut rustflags,
            &raw_out,
            canon_out,
            Some(rel_src),
            &format!("m{idx}"),
        );
    }

    let mut build_tbl = toml::map::Map::new();
    build_tbl.insert(
        "rustflags".to_string(),
        toml::Value::Array(rustflags.into_iter().map(toml::Value::String).collect()),
    );
    let mut root_tbl = toml::map::Map::new();
    root_tbl.insert("build".to_string(), toml::Value::Table(build_tbl));
    let content =
        toml::to_string_pretty(&toml::Value::Table(root_tbl)).map_err(std::io::Error::other)?;

    write_file_if_changed(
        &out_dir.join(".cargo").join("config.toml"),
        content.as_bytes(),
    )
}

fn lint_value_forbids_or_denies(val: &toml::Value) -> bool {
    if let Some(s) = val.as_str() {
        return matches!(s, "forbid" | "deny");
    }
    if let Some(tbl) = val.as_table() {
        if let Some(lvl) = tbl.get("level").and_then(|v| v.as_str()) {
            return matches!(lvl, "forbid" | "deny");
        }
    }
    false
}

fn cargo_toml_forbids_unsafe(cargo_toml: &Path) -> bool {
    let Ok(content) = std::fs::read_to_string(cargo_toml) else {
        return false;
    };
    if let Ok(doc) = toml::from_str::<toml::Table>(&content) {
        let rust_lints = [
            doc.get("lints")
                .and_then(|l| l.get("rust"))
                .and_then(|r| r.get("unsafe_code")),
            doc.get("workspace")
                .and_then(|w| w.get("lints"))
                .and_then(|l| l.get("rust"))
                .and_then(|r| r.get("unsafe_code")),
        ];
        return rust_lints
            .into_iter()
            .flatten()
            .any(lint_value_forbids_or_denies);
    }
    false
}

#[allow(dead_code)]
pub(crate) fn cargo_forbids_unsafe(input: &Path) -> bool {
    cargo_forbids_unsafe_excluding(input, &[])
}

fn cargo_manifest_uses_workspace_lints(doc: &toml::Table) -> bool {
    doc.get("lints")
        .and_then(|l| l.get("workspace"))
        .and_then(|v| v.as_bool())
        == Some(true)
}

pub(crate) fn cargo_crate_root_entry_paths(crate_root: &Path) -> HashSet<String> {
    let mut entries = HashSet::from([
        "src/lib.rs".to_string(),
        "src/main.rs".to_string(),
        "lib.rs".to_string(),
        "main.rs".to_string(),
    ]);
    let manifest = crate_root.join("Cargo.toml");
    if let Ok(raw) = std::fs::read_to_string(&manifest) {
        if let Ok(doc) = toml::from_str::<toml::Table>(&raw) {
            if let Some(lib_path) = doc
                .get("lib")
                .and_then(|l| l.get("path"))
                .and_then(|p| p.as_str())
            {
                let mut norm = lib_path.replace('\\', "/");
                while let Some(stripped) = norm.strip_prefix("./") {
                    norm = stripped.to_string();
                }
                if !norm.is_empty() {
                    entries.insert(norm);
                }
            }
        }
    }
    entries
}

pub(crate) fn cargo_forbids_unsafe_for_crate(crate_root: &Path) -> bool {
    let manifest = crate_root.join("Cargo.toml");
    if cargo_toml_forbids_unsafe(&manifest) {
        return true;
    }
    let inherits_ws_lints = std::fs::read_to_string(&manifest)
        .ok()
        .and_then(|raw| toml::from_str::<toml::Table>(&raw).ok())
        .is_none_or(|doc| cargo_manifest_uses_workspace_lints(&doc));
    if inherits_ws_lints {
        if let Some((_, ws_doc)) = find_parent_workspace_manifest(crate_root) {
            if let Some(unsafe_val) = ws_doc
                .get("workspace")
                .and_then(|w| w.get("lints"))
                .and_then(|l| l.get("rust"))
                .and_then(|r| r.get("unsafe_code"))
            {
                if lint_value_forbids_or_denies(unsafe_val) {
                    return true;
                }
            }
        }
    }
    false
}

pub(crate) fn collect_forbidden_lints_for_crate(crate_root: &Path) -> HashSet<String> {
    let mut out = HashSet::new();
    let manifest = crate_root.join("Cargo.toml");
    if manifest.is_file() {
        collect_forbidden_from_cargo_toml(&manifest, &mut out);
    }
    let inherits_ws_lints = std::fs::read_to_string(&manifest)
        .ok()
        .and_then(|raw| toml::from_str::<toml::Table>(&raw).ok())
        .is_none_or(|doc| cargo_manifest_uses_workspace_lints(&doc));
    if inherits_ws_lints {
        if let Some((_, ws_doc)) = find_parent_workspace_manifest(crate_root) {
            if let Some(tbl) = ws_doc
                .get("workspace")
                .and_then(|w| w.get("lints"))
                .and_then(|l| l.get("rust"))
                .and_then(|r| r.as_table())
            {
                for (lint_name, val) in tbl {
                    if lint_value_forbids(val) {
                        out.insert(lint_name.clone());
                    }
                }
            }
            if let Some(tbl) = ws_doc
                .get("workspace")
                .and_then(|w| w.get("lints"))
                .and_then(|l| l.get("clippy"))
                .and_then(|c| c.as_table())
            {
                for (lint_name, val) in tbl {
                    if lint_value_forbids(val) {
                        out.insert(format!("clippy::{lint_name}"));
                    }
                }
            }
        }
    }
    out
}

pub(crate) fn cargo_forbids_unsafe_excluding(input: &Path, excluded_paths: &[&Path]) -> bool {
    if input.is_file() {
        let mut dir = input.parent();
        while let Some(d) = dir {
            let manifest = d.join("Cargo.toml");
            if manifest.is_file() && cargo_toml_forbids_unsafe(&manifest) {
                return true;
            }
            dir = d.parent();
        }
        return false;
    }

    let excluded_rels = collect_strict_excluded_rels(input, excluded_paths);
    let found_in_tree = WalkDir::new(input)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() > 0 && is_rel_excluded(input, e.path(), &excluded_rels) {
                return false;
            }
            let name = e.file_name().to_str().unwrap_or("");
            name != "target" && name != ".git"
        })
        .filter_map(|e| e.ok())
        .any(|e| {
            e.file_type().is_file()
                && e.file_name() == "Cargo.toml"
                && cargo_toml_forbids_unsafe(e.path())
        });
    if found_in_tree {
        return true;
    }
    let mut dir = input.parent();
    while let Some(d) = dir {
        let manifest = d.join("Cargo.toml");
        if manifest.is_file() && cargo_toml_forbids_unsafe(&manifest) {
            return true;
        }
        dir = d.parent();
    }
    false
}

fn lint_value_forbids(val: &toml::Value) -> bool {
    if let Some(s) = val.as_str() {
        return s == "forbid";
    }
    if let Some(tbl) = val.as_table() {
        if let Some(lvl) = tbl.get("level").and_then(|v| v.as_str()) {
            return lvl == "forbid";
        }
    }
    false
}

fn collect_forbidden_from_cargo_toml(cargo_toml: &Path, out: &mut HashSet<String>) {
    let Ok(content) = std::fs::read_to_string(cargo_toml) else {
        return;
    };
    let Ok(doc) = toml::from_str::<toml::Table>(&content) else {
        return;
    };
    let rust_tables = [
        doc.get("lints")
            .and_then(|l| l.get("rust"))
            .and_then(|r| r.as_table()),
        doc.get("workspace")
            .and_then(|w| w.get("lints"))
            .and_then(|l| l.get("rust"))
            .and_then(|r| r.as_table()),
    ];
    for tbl in rust_tables.into_iter().flatten() {
        for (lint_name, val) in tbl {
            if lint_value_forbids(val) {
                out.insert(lint_name.clone());
            }
        }
    }
    let clippy_tables = [
        doc.get("lints")
            .and_then(|l| l.get("clippy"))
            .and_then(|c| c.as_table()),
        doc.get("workspace")
            .and_then(|w| w.get("lints"))
            .and_then(|l| l.get("clippy"))
            .and_then(|c| c.as_table()),
    ];
    for tbl in clippy_tables.into_iter().flatten() {
        for (lint_name, val) in tbl {
            if lint_value_forbids(val) {
                out.insert(format!("clippy::{lint_name}"));
            }
        }
    }
}

pub(crate) fn collect_cargo_forbidden_lints(
    input: &Path,
    excluded_paths: &[&Path],
) -> HashSet<String> {
    let mut out = HashSet::new();
    if input.is_file() {
        let mut dir = input.parent();
        while let Some(d) = dir {
            let manifest = d.join("Cargo.toml");
            if manifest.is_file() {
                collect_forbidden_from_cargo_toml(&manifest, &mut out);
            }
            dir = d.parent();
        }
        return out;
    }

    let excluded_rels = collect_strict_excluded_rels(input, excluded_paths);
    for entry in WalkDir::new(input)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() > 0 && is_rel_excluded(input, e.path(), &excluded_rels) {
                return false;
            }
            let name = e.file_name().to_string_lossy();
            name != "target" && name != ".git"
        })
        .filter_map(|e| e.ok())
    {
        if entry.file_type().is_file() && entry.file_name() == "Cargo.toml" {
            collect_forbidden_from_cargo_toml(entry.path(), &mut out);
        }
    }
    let mut dir = input.parent();
    while let Some(d) = dir {
        let manifest = d.join("Cargo.toml");
        if manifest.is_file() {
            collect_forbidden_from_cargo_toml(&manifest, &mut out);
        }
        dir = d.parent();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cargo_toml_detects_forbid_and_deny_unsafe_code() {
        let tmp = tempfile::tempdir().unwrap();
        let manifest_deny = tmp.path().join("Cargo_deny.toml");
        std::fs::write(&manifest_deny, "[lints.rust]\nunsafe_code = \"deny\"\n").unwrap();
        assert!(cargo_toml_forbids_unsafe(&manifest_deny));

        let manifest_single = tmp.path().join("Cargo_single.toml");
        std::fs::write(&manifest_single, "[lints.rust]\nunsafe_code = 'forbid'\n").unwrap();
        assert!(cargo_toml_forbids_unsafe(&manifest_single));

        let manifest_allow = tmp.path().join("Cargo_allow.toml");
        std::fs::write(&manifest_allow, "[lints.rust]\nunsafe_code = \"warn\"\n").unwrap();
        assert!(!cargo_toml_forbids_unsafe(&manifest_allow));
    }

    #[test]
    fn test_strip_release_profile_merges_existing_profile_release() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src_proj");
        let out_dir = tmp.path().join("out_proj");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        std::fs::write(
            src_dir.join("Cargo.toml"),
            r#"[package]
name = "demo_strip"
version = "0.1.0"
edition = "2021"

[profile.release]
lto = true
strip = false
debug = true
opt-level = 3
"#,
        )
        .unwrap();

        let out_manifest = out_dir.join("Cargo.toml");
        ensure_standalone_workspace_excluding(Some(&src_dir), &out_manifest, true, &[]).unwrap();

        let updated = std::fs::read_to_string(&out_manifest).unwrap();
        let parsed: toml::Table = toml::from_str(&updated).unwrap();
        let release = parsed["profile"]["release"].as_table().unwrap();
        assert_eq!(release.get("strip").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(release.get("debug").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(release.get("panic").and_then(|v| v.as_str()), Some("abort"));
        assert_eq!(release.get("lto").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            release.get("codegen-units").and_then(|v| v.as_integer()),
            Some(1)
        );
        assert_eq!(
            release.get("opt-level").and_then(|v| v.as_integer()),
            Some(3)
        );

        // Verify missing or weaker LTO (`"thin"`) gets upgraded to `"fat"`
        let thin_manifest = tmp.path().join("ThinCargo.toml");
        std::fs::write(
            &thin_manifest,
            "[package]\nname = \"demo_thin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[profile.release]\nlto = \"thin\"\n",
        )
        .unwrap();
        let mut thin_doc: toml::Table =
            toml::from_str(&std::fs::read_to_string(&thin_manifest).unwrap()).unwrap();
        apply_strip_release_profile(&mut thin_doc);
        let thin_rel = thin_doc["profile"]["release"].as_table().unwrap();
        assert_eq!(thin_rel.get("lto").and_then(|v| v.as_str()), Some("fat"));
        assert_eq!(
            thin_rel.get("codegen-units").and_then(|v| v.as_integer()),
            Some(1)
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_write_file_if_changed_refuses_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target.txt");
        let link = tmp.path().join("link.txt");
        std::fs::write(&target, b"original").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = write_file_if_changed(&link, b"overwritten").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
    }

    #[test]
    fn test_target_dependencies_resolve_relative_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let ws_root = tmp.path().join("ws");
        let crate_dir = ws_root.join("app");
        let helper_dir = ws_root.join("helper");
        let out_dir = tmp.path().join("out_app");
        std::fs::create_dir_all(&crate_dir).unwrap();
        std::fs::create_dir_all(&helper_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        std::fs::write(
            ws_root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"app\", \"helper\"]\n[workspace.dependencies]\nhelper = { path = \"helper\" }\n",
        )
        .unwrap();
        std::fs::write(
            helper_dir.join("Cargo.toml"),
            "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            crate_dir.join("Cargo.toml"),
            r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"

[target.'cfg(unix)'.dependencies]
helper = { workspace = true }
local_dep = { path = "../helper" }
"#,
        )
        .unwrap();

        let out_manifest = out_dir.join("Cargo.toml");
        ensure_standalone_workspace_excluding(Some(&crate_dir), &out_manifest, false, &[]).unwrap();

        let parsed: toml::Table =
            toml::from_str(&std::fs::read_to_string(&out_manifest).unwrap()).unwrap();
        let unix_deps = parsed["target"]["cfg(unix)"]["dependencies"]
            .as_table()
            .unwrap();
        let helper_path = unix_deps["helper"]["path"].as_str().unwrap();
        let local_path = unix_deps["local_dep"]["path"].as_str().unwrap();
        assert!(
            Path::new(helper_path).is_absolute(),
            "workspace dep under [target.*.dependencies] must resolve to absolute path: {helper_path}"
        );
        assert!(
            Path::new(local_path).is_absolute(),
            "relative path dep under [target.*.dependencies] must resolve to absolute path: {local_path}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_write_strip_debug_cargo_config_remaps_nonexistent_target_via_symlink_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let real_parent = tmp.path().join("real_parent");
        let link_parent = tmp.path().join("link_parent");
        let out_dir = tmp.path().join("staging_out");
        std::fs::create_dir_all(&real_parent).unwrap();
        std::fs::create_dir_all(out_dir.join("src")).unwrap();
        std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();

        let fresh_remap = link_parent.join("fresh_output");
        assert!(!fresh_remap.exists());
        write_strip_debug_cargo_config_excluding(None, &out_dir, Some(&fresh_remap), &[]).unwrap();

        let cfg_toml = std::fs::read_to_string(out_dir.join(".cargo/config.toml")).unwrap();
        let expected_canon_parent = std::fs::canonicalize(&real_parent).unwrap();
        let expected_canon = expected_canon_parent.join("fresh_output");
        assert!(
            cfg_toml.contains(&format!("--remap-path-prefix={}=o", fresh_remap.display())),
            "missing raw remap-path-prefix:\n{cfg_toml}"
        );
        assert!(
            cfg_toml.contains(&format!(
                "--remap-path-prefix={}=o",
                expected_canon.display()
            )),
            "missing canonicalized ancestor remap-path-prefix:\n{cfg_toml}"
        );
    }

    #[test]
    fn test_resolve_workspace_deps_merges_features_string_version_and_absolutizes_ws_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let ws_root = tmp.path().join("ws");
        let crate_dir = ws_root.join("crates/app");
        let shared_dir = ws_root.join("crates/shared");
        let out_dir = tmp.path().join("out");
        std::fs::create_dir_all(crate_dir.join("src")).unwrap();
        std::fs::create_dir_all(shared_dir.join("src")).unwrap();
        std::fs::create_dir_all(out_dir.join("src")).unwrap();

        std::fs::write(
            ws_root.join("Cargo.toml"),
            r#"[workspace]
members = ["crates/app", "crates/shared"]

[workspace.dependencies]
serde = "1.0"
tokio = { version = "1", features = ["rt", "sync"] }
shared = { path = "crates/shared" }
"#,
        )
        .unwrap();
        std::fs::write(
            shared_dir.join("Cargo.toml"),
            "[package]\nname = \"shared\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            crate_dir.join("Cargo.toml"),
            r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = { workspace = true, features = ["derive"], optional = true }
tokio = { workspace = true, features = ["macros", "rt"] }
shared = { workspace = true }
"#,
        )
        .unwrap();

        let out_manifest = out_dir.join("Cargo.toml");
        ensure_standalone_workspace_excluding(Some(&crate_dir), &out_manifest, false, &[]).unwrap();

        let parsed: toml::Table =
            toml::from_str(&std::fs::read_to_string(&out_manifest).unwrap()).unwrap();
        let deps = parsed["dependencies"].as_table().unwrap();

        let serde_tbl = deps["serde"].as_table().unwrap();
        assert_eq!(serde_tbl["version"].as_str(), Some("1.0"));
        assert_eq!(serde_tbl["optional"].as_bool(), Some(true));
        let serde_feats: Vec<&str> = serde_tbl["features"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(serde_feats, vec!["derive"]);

        let tokio_feats: Vec<&str> = deps["tokio"]["features"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(tokio_feats, vec!["rt", "sync", "macros"]);

        let ws_shared_path = parsed["workspace"]["dependencies"]["shared"]["path"]
            .as_str()
            .unwrap();
        assert!(
            Path::new(ws_shared_path).is_absolute(),
            "copied [workspace.dependencies] relative path must be absolutized: {ws_shared_path}"
        );
    }

    #[test]
    fn test_apply_strip_release_profile_lto_modes_for_small_and_large_workspaces() {
        let make_doc = || {
            toml::from_str::<toml::Table>(
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .unwrap()
        };

        // Auto + small workspace -> fat + codegen-units=1
        let mut d_small = make_doc();
        let cfg_auto = obf_config::BuildConfig {
            strip_debug: true,
            lto: obf_config::LtoMode::Auto,
            codegen_units: None,
            cargo_jobs: None,
        };
        apply_strip_release_profile_with_config(&mut d_small, &cfg_auto, false);
        assert_eq!(d_small["profile"]["release"]["lto"].as_str(), Some("fat"));
        assert_eq!(
            d_small["profile"]["release"]["codegen-units"].as_integer(),
            Some(1)
        );

        // Auto + large workspace -> thin (without forcing codegen-units = 1)
        let mut d_large = make_doc();
        apply_strip_release_profile_with_config(&mut d_large, &cfg_auto, true);
        assert_eq!(d_large["profile"]["release"]["lto"].as_str(), Some("thin"));
        assert!(d_large["profile"]["release"].get("codegen-units").is_none());

        // Explicit Thin with codegen_units override
        let mut d_thin = make_doc();
        let cfg_thin = obf_config::BuildConfig {
            strip_debug: true,
            lto: obf_config::LtoMode::Thin,
            codegen_units: Some(4),
            cargo_jobs: Some(2),
        };
        apply_strip_release_profile_with_config(&mut d_thin, &cfg_thin, false);
        assert_eq!(d_thin["profile"]["release"]["lto"].as_str(), Some("thin"));
        assert_eq!(
            d_thin["profile"]["release"]["codegen-units"].as_integer(),
            Some(4)
        );

        let mut d_off = make_doc();
        let cfg_off = obf_config::BuildConfig {
            strip_debug: true,
            lto: obf_config::LtoMode::Off,
            codegen_units: None,
            cargo_jobs: None,
        };
        apply_strip_release_profile_with_config(&mut d_off, &cfg_off, false);
        assert_eq!(d_off["profile"]["release"]["lto"].as_bool(), Some(false));

        let mut d_preserve = toml::from_str::<toml::Table>(
            "[package]\nname = \"p\"\n[profile.release]\nlto = \"thin\"\n",
        )
        .unwrap();
        let cfg_preserve = obf_config::BuildConfig {
            strip_debug: true,
            lto: obf_config::LtoMode::Preserve,
            codegen_units: None,
            cargo_jobs: None,
        };
        apply_strip_release_profile_with_config(&mut d_preserve, &cfg_preserve, false);
        assert_eq!(
            d_preserve["profile"]["release"]["lto"].as_str(),
            Some("thin")
        );
    }
}
