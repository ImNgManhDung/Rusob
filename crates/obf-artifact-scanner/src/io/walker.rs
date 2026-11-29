use crate::domain::glob_rules::normalize_rel_path;
use crate::domain::release_filter::is_excluded_release_dir;
use crate::io::fs_ops::is_compiled_release_binary;
use crate::io::paths::is_rel_excluded;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Collects sorted `(normalized_rel_path, abs_path)` pairs under `root`, skipping `target`,
/// `.git`, and `excluded_rels`. Propagates `WalkDir` I/O errors instead of silently ignoring them.
pub fn collect_project_files(
    root: &Path,
    excluded_rels: &[PathBuf],
) -> std::io::Result<Vec<(String, PathBuf)>> {
    let mut files = Vec::new();
    if root.is_file() {
        let name = root
            .file_name()
            .map(Path::new)
            .map(normalize_rel_path)
            .unwrap_or_else(|| "input".to_string());
        files.push((name, root.to_path_buf()));
        return Ok(files);
    }

    let walker = WalkDir::new(root).into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        if is_rel_excluded(root, e.path(), excluded_rels) {
            return false;
        }
        if !e.file_type().is_dir() {
            return true;
        }
        let name = e.file_name().to_str().unwrap_or("");
        !matches!(
            name,
            "target" | ".git" | "node_modules" | ".venv" | ".cargo" | "graphify-out"
        )
    });

    for entry in walker {
        let entry = entry.map_err(std::io::Error::other)?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry.path().strip_prefix(root).unwrap_or(entry.path());
        let rel_norm = normalize_rel_path(rel);
        files.push((rel_norm, entry.path().to_path_buf()));
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

/// Collects sorted compiled release binaries under `release_dir`, skipping Cargo internal dirs
/// and symlinks. Propagates `WalkDir` I/O errors (fail-closed).
pub fn collect_release_binaries(release_dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut binaries = Vec::new();
    if !release_dir.exists() {
        return Ok(binaries);
    }

    let walker = WalkDir::new(release_dir).into_iter().filter_entry(|e| {
        e.depth() == 0
            || !e.file_type().is_dir()
            || !is_excluded_release_dir(e.file_name().to_str().unwrap_or(""))
    });

    for entry in walker {
        let entry = entry.map_err(std::io::Error::other)?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(true)
        {
            continue;
        }
        if is_compiled_release_binary(path) {
            binaries.push(path.to_path_buf());
        }
    }

    binaries.sort();
    Ok(binaries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collect_project_files_skips_heavy_tooling_and_cache_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for dir in ["src", "node_modules", ".venv", ".cargo", "graphify-out"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        std::fs::write(root.join("node_modules/pkg.js"), "console.log(1);").unwrap();
        std::fs::write(root.join(".venv/py.py"), "x = 1").unwrap();
        std::fs::write(root.join(".cargo/config.toml"), "").unwrap();
        std::fs::write(root.join("graphify-out/graph.json"), "{}").unwrap();

        let files = collect_project_files(root, &[]).unwrap();
        let rels: Vec<&str> = files.iter().map(|(r, _)| r.as_str()).collect();
        assert_eq!(rels, vec!["src/lib.rs"]);
    }
}
