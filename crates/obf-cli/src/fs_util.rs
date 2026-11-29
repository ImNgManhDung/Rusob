use anyhow::{bail, Context, Result};
use obf_artifact_scanner::is_path_inside_or_equal;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Ensures the parent directory of `path` exists before writing.
pub fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create parent directory {}", parent.display())
            })?;
        }
    }
    Ok(())
}

/// Atomically writes `content` to `path`, creating parent directories automatically
/// while refusing to traverse or overwrite symlinks.
pub fn write_file_creating_dirs(path: &Path, content: impl AsRef<[u8]>) -> Result<()> {
    let mut cur = path;
    while let Some(parent) = cur.parent() {
        if parent.as_os_str().is_empty() || parent == Path::new("/") {
            break;
        }
        match std::fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if !(parent.is_absolute() && parent.components().count() <= 2) {
                    bail!(
                        "Refusing to write through symlinked parent directory {}",
                        parent.display()
                    );
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| format!("Failed to stat {}", parent.display()))
            }
        }
        cur = parent;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!("Refusing to overwrite symlink {}", path.display());
        }
    }
    ensure_parent_dir(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("rusob");
    let (mut file, tmp_path) = loop {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".{file_name}.rusob-tmp-{}-{nanos}-{seq}",
            std::process::id()
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => break (f, candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("Failed to write file {}", path.display()))
            }
        }
    };
    if let Err(e) = file.write_all(content.as_ref()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e).with_context(|| format!("Failed to write file {}", path.display()));
    }
    drop(file);
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e).with_context(|| format!("Failed to write file {}", path.display()));
    }
    Ok(())
}

/// Verifies `path` exists on disk, returning an actionable error otherwise.
pub fn require_existing_path(path: &Path, label: &str) -> Result<()> {
    if !path.exists() {
        bail!("{label} does not exist: {}", path.display());
    }
    Ok(())
}

/// Resolves a config path relative to `input` (or `input.parent()` for files) when not absolute.
pub fn resolve_against_input(input: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw.trim());
    if p.is_absolute() {
        p.to_path_buf()
    } else if input.is_file() {
        input
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join(p)
    } else {
        input.join(p)
    }
}

/// Computes the default output path when `--output` is omitted.
///
/// Preserves the file extension for single-file inputs (e.g. `src/foo.rs` -> `src/foo-obfuscated.rs`).
pub fn resolve_output_path(input: &Path, explicit_output: Option<PathBuf>) -> PathBuf {
    if let Some(out) = explicit_output {
        return out;
    }

    let canonical = input.canonicalize().unwrap_or_else(|_| input.to_path_buf());
    let base_dir = if input == Path::new(".") {
        if input.join("Cargo.toml").is_file() {
            Path::new("target")
        } else {
            canonical.parent().unwrap_or_else(|| Path::new("."))
        }
    } else {
        input
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    };

    if input.is_file() {
        let stem = canonical
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("file");
        let name = match canonical.extension().and_then(|s| s.to_str()) {
            Some(ext) if !ext.is_empty() => format!("{stem}-obfuscated.{ext}"),
            _ => format!("{stem}-obfuscated"),
        };
        return base_dir.join(name);
    }

    let name = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("project");
    base_dir.join(format!("{name}-obfuscated"))
}

/// Refuses destructive output paths where `out_path` equals `input` or is an ancestor of `input`.
pub fn validate_distinct_output(input: &Path, out_path: &Path) -> Result<()> {
    if is_path_inside_or_equal(input, out_path) {
        if is_path_inside_or_equal(out_path, input) {
            bail!(
                "Refusing to overwrite input in-place: output path {} equals input path {}",
                out_path.display(),
                input.display()
            );
        }
        bail!(
            "Refusing destructive output path: input {} resides inside output directory {}",
            input.display(),
            out_path.display()
        );
    }
    Ok(())
}

/// Refuses destructive or overlapping `dist_dir` paths relative to `input` and `out_path`.
pub fn validate_distinct_dist_dir(input: &Path, out_path: &Path, dist_path: &Path) -> Result<()> {
    if is_path_inside_or_equal(input, dist_path) {
        bail!(
            "Refusing destructive dist_dir: input {} equals or resides inside dist_dir {}",
            input.display(),
            dist_path.display()
        );
    }
    if is_path_inside_or_equal(out_path, dist_path) {
        bail!(
            "Refusing destructive dist_dir: output {} equals or resides inside dist_dir {}",
            out_path.display(),
            dist_path.display()
        );
    }
    if is_path_inside_or_equal(dist_path, out_path) {
        bail!(
            "Refusing dist_dir inside obfuscated output directory: dist_dir {} resides inside {}",
            dist_path.display(),
            out_path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_output_path_preserves_single_file_extension() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("demo.rs");
        std::fs::write(&file, "fn main() {}\n").unwrap();
        let out = resolve_output_path(&file, None);
        assert_eq!(out, tmp.path().join("demo-obfuscated.rs"));
    }

    #[test]
    fn test_validate_distinct_output_rejects_in_place_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(validate_distinct_output(tmp.path(), tmp.path()).is_err());
        assert!(validate_distinct_output(tmp.path(), &tmp.path().join("out")).is_ok());
    }

    #[test]
    fn test_resolve_output_path_handles_bare_names_consistently() {
        let dir_out = resolve_output_path(Path::new("my_dir"), None);
        assert_eq!(dir_out, PathBuf::from("./my_dir-obfuscated"));

        let tmp = tempfile::tempdir().unwrap();
        let nested = tmp.path().join("foo.rs");
        std::fs::write(&nested, "fn main() {}\n").unwrap();
        let file_out = resolve_output_path(&nested, None);
        assert_eq!(file_out, tmp.path().join("foo-obfuscated.rs"));

        // Inside Rusob workspace (has Cargo.toml), "." still defaults into target/<dir>-obfuscated
        let dot_out = resolve_output_path(Path::new("."), None);
        assert!(dot_out.starts_with("target"));
    }
}
