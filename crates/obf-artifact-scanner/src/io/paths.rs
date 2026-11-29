use std::path::{Component, Path, PathBuf};

/// Normalizes a filesystem path (even if it does not exist yet) for prefix comparisons.
pub fn normalize_comparable_path(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut existing = abs;
    let mut tail = Vec::new();
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            tail.push(name.to_os_string());
            if !existing.pop() {
                break;
            }
        } else {
            break;
        }
    }
    // Fall back to `existing` (NOT `abs`) so `tail` is never appended twice when canonicalize fails.
    let base = existing.canonicalize().unwrap_or(existing);
    let mut combined = base;
    for part in tail.into_iter().rev() {
        combined.push(part);
    }
    let mut clean = PathBuf::new();
    for comp in combined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                clean.pop();
            }
            other => clean.push(other),
        }
    }
    clean
}

/// Returns true when `candidate` is equal to or nested inside `dir`.
pub fn is_path_inside_or_equal(candidate: &Path, dir: &Path) -> bool {
    let cand_norm = normalize_comparable_path(candidate);
    let dir_norm = normalize_comparable_path(dir);
    #[cfg(windows)]
    {
        let c = PathBuf::from(cand_norm.to_string_lossy().to_ascii_lowercase());
        let d = PathBuf::from(dir_norm.to_string_lossy().to_ascii_lowercase());
        c.starts_with(d)
    }
    #[cfg(not(windows))]
    {
        cand_norm.starts_with(dir_norm)
    }
}

/// Computes normalized relative subpaths inside `root` for any `candidates` strictly nested under `root`.
pub fn collect_strict_excluded_rels(root: &Path, candidates: &[&Path]) -> Vec<PathBuf> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let root_norm = normalize_comparable_path(root);
    #[cfg(windows)]
    let root_cmp = PathBuf::from(root_norm.to_string_lossy().to_ascii_lowercase());
    #[cfg(not(windows))]
    let root_cmp = root_norm;

    let mut out = Vec::new();
    for cand in candidates {
        if cand.as_os_str().is_empty() {
            continue;
        }
        let cand_norm = normalize_comparable_path(cand);
        #[cfg(windows)]
        let cand_cmp = PathBuf::from(cand_norm.to_string_lossy().to_ascii_lowercase());
        #[cfg(not(windows))]
        let cand_cmp = cand_norm;

        if cand_cmp != root_cmp {
            if let Ok(rel) = cand_cmp.strip_prefix(&root_cmp) {
                if !rel.as_os_str().is_empty() {
                    out.push(rel.to_path_buf());
                }
            }
        }
    }
    out
}

/// Returns true if `entry_path` under `root` matches any relative path in `excluded_rels`.
pub fn is_rel_excluded(root: &Path, entry_path: &Path, excluded_rels: &[PathBuf]) -> bool {
    if excluded_rels.is_empty() {
        return false;
    }
    if let Ok(rel) = entry_path.strip_prefix(root) {
        #[cfg(windows)]
        {
            let rel_cmp = PathBuf::from(rel.to_string_lossy().to_ascii_lowercase());
            return excluded_rels.iter().any(|ex| rel_cmp.starts_with(ex));
        }
        #[cfg(not(windows))]
        return excluded_rels.iter().any(|ex| rel.starts_with(ex));
    }
    false
}
