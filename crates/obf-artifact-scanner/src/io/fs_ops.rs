use crate::domain::release_filter::{
    classify_release_binary_name, has_native_binary_magic, ReleaseBinaryNameCheck,
};
use crate::domain::secrets::fingerprint::bytes_to_hex;
use crate::error::ScannerError;
use crate::io::paths::normalize_comparable_path;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Checks whether `path` is a compiled release binary (combining pure name rules with OS exec bit
/// and native binary header magic so extensionless `+x` scripts are never misstaged).
pub fn is_compiled_release_binary(path: &Path) -> bool {
    match classify_release_binary_name(path) {
        ReleaseBinaryNameCheck::DefiniteBinary => true,
        ReleaseBinaryNameCheck::Excluded => false,
        ReleaseBinaryNameCheck::CheckExecutableBit => {
            is_executable_file(path) && file_has_native_binary_magic(path)
        }
    }
}

/// Returns `true` when `path` has Unix executable permissions (`0o111`), or on non-Unix
/// platforms (e.g. Windows) when the file header matches a native executable binary magic.
pub fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            return meta.permissions().mode() & 0o111 != 0;
        }
        false
    }
    #[cfg(not(unix))]
    {
        file_has_native_binary_magic(path)
    }
}

/// Reads the file header and returns `true` if it matches a genuine ELF, Mach-O, or PE binary.
/// For `MZ` headers, verifies the `PE\0\0` signature at `e_lfanew` so plain text starting with
/// `"MZ"` is never misclassified as a Windows executable.
pub fn file_has_native_binary_magic(path: &Path) -> bool {
    use std::io::{Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 64];
    let n = match file.read(&mut hdr) {
        Ok(n) => n,
        Err(_) => return false,
    };
    if n < 4 {
        return false;
    }
    if hdr[0] == b'M' && hdr[1] == b'Z' {
        if n < 64 {
            return false;
        }
        let pe_offset = u32::from_le_bytes([hdr[0x3c], hdr[0x3d], hdr[0x3e], hdr[0x3f]]) as u64;
        if !(64..=1024 * 1024).contains(&pe_offset) {
            return false;
        }
        if file.seek(SeekFrom::Start(pe_offset)).is_err() {
            return false;
        }
        let mut pe_sig = [0u8; 4];
        if file.read_exact(&mut pe_sig).is_err() {
            return false;
        }
        return pe_sig == *b"PE\0\0";
    }
    has_native_binary_magic(&hdr[..n])
}

#[cfg(target_os = "macos")]
fn is_allowed_os_symlink_prefix(ancestor: &Path, tmp_ancestors: &[PathBuf]) -> bool {
    tmp_ancestors.iter().any(|p| p == ancestor)
        || matches!(
            ancestor.to_string_lossy().as_ref(),
            "/tmp" | "/var" | "/etc"
        )
}

#[cfg(not(target_os = "macos"))]
fn is_allowed_os_symlink_prefix(ancestor: &Path, tmp_ancestors: &[PathBuf]) -> bool {
    tmp_ancestors.iter().any(|p| p == ancestor)
}

/// Rejects symlinked ancestor directories along `path` without rejecting host OS symlinks
/// (such as `/var` -> `/private/var` or `/tmp` -> `/private/tmp` on macOS).
pub(crate) fn reject_symlink_ancestors(
    path: &Path,
    err_kind: std::io::ErrorKind,
) -> std::io::Result<()> {
    let tmp_dir = std::env::temp_dir();
    let tmp_ancestors: Vec<PathBuf> = tmp_dir.ancestors().map(Path::to_path_buf).collect();
    if let Some(parent) = path.parent() {
        for ancestor in parent.ancestors() {
            if ancestor.as_os_str().is_empty()
                || ancestor.file_name().is_none()
                || is_allowed_os_symlink_prefix(ancestor, &tmp_ancestors)
            {
                continue;
            }
            if let Ok(meta) = std::fs::symlink_metadata(ancestor) {
                if meta.file_type().is_symlink() {
                    return Err(std::io::Error::new(
                        err_kind,
                        format!(
                            "refusing to traverse symlink directory '{}'",
                            ancestor.display()
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Validates that no existing component of `rel` under `root` is a symlink.
pub(crate) fn reject_symlink_in_rel_ancestors(root: &Path, rel: &Path) -> std::io::Result<()> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing to traverse symlink '{}'", cur.display()),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Symlink-safe file copy that refuses to follow or overwrite symlinks (including parent dirs).
pub fn copy_if_distinct(src: &Path, dst: &Path) -> std::io::Result<()> {
    reject_symlink_ancestors(src, std::io::ErrorKind::InvalidInput)?;
    if std::fs::symlink_metadata(src)?.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to copy symlink '{}'", src.display()),
        ));
    }
    reject_symlink_ancestors(dst, std::io::ErrorKind::PermissionDenied)?;
    if let Ok(meta) = std::fs::symlink_metadata(dst) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing to overwrite symlink '{}'", dst.display()),
            ));
        }
    }
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let src_norm = normalize_comparable_path(src);
    let dst_norm = normalize_comparable_path(dst);
    #[cfg(windows)]
    let same_path = src_norm
        .to_string_lossy()
        .eq_ignore_ascii_case(&dst_norm.to_string_lossy());
    #[cfg(not(windows))]
    let same_path = src_norm == dst_norm;
    if !same_path {
        std::fs::copy(src, dst)?;
    }
    Ok(())
}

/// Streams `path` through SHA-256 and returns `(byte_size, lowercase_hex_digest)`.
pub fn hash_file_sha256(path: &Path) -> std::io::Result<(u64, String)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let size = std::io::copy(&mut file, &mut hasher)?;
    let digest = hasher.finalize();
    Ok((size, bytes_to_hex(&digest)))
}

/// Atomically swaps a prepared RAII `tmp_dir` into `dist_dir` (same filesystem), backing up
/// any existing `dist_dir` and rolling back if the final rename fails.
///
/// Refuses if `dist_dir` is a symlink (including broken symlinks) or resolves to `.`.
pub fn atomic_swap_dir(
    tmp_dir: tempfile::TempDir,
    parent_dir: &Path,
    dist_dir: &Path,
) -> Result<(), ScannerError> {
    if dist_dir.file_name().is_none() {
        return Err(ScannerError::BundleVerification(format!(
            "dist_dir '{}' must have a concrete directory name",
            dist_dir.display()
        )));
    }

    // Check symlink_metadata (does NOT follow symlinks, catches broken symlinks too).
    let existing_meta = match std::fs::symlink_metadata(dist_dir) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(ScannerError::Io(e)),
    };
    if let Some(ref meta) = existing_meta {
        if meta.file_type().is_symlink() {
            return Err(ScannerError::BundleVerification(format!(
                "refusing to replace symlink dist_dir '{}'",
                dist_dir.display()
            )));
        }
    }

    // Allocate backup path BEFORE `tmp_dir.keep()` so any error here still auto-cleans `tmp_dir`.
    let backup_path: Option<PathBuf> = if existing_meta.is_some() {
        let backup_dir = tempfile::Builder::new()
            .prefix(".dist.old-")
            .tempdir_in(parent_dir)?;
        let bp = backup_dir.keep();
        std::fs::remove_dir(&bp)?;
        Some(bp)
    } else {
        None
    };

    let tmp_path = tmp_dir.keep();

    if let Some(ref bp) = backup_path {
        if let Err(e) = std::fs::rename(dist_dir, bp) {
            let _ = std::fs::remove_dir_all(&tmp_path);
            return Err(ScannerError::Io(e));
        }
    }

    if let Err(e) = std::fs::rename(&tmp_path, dist_dir) {
        let _ = std::fs::remove_dir_all(&tmp_path);
        if let Some(ref bp) = backup_path {
            let _ = std::fs::rename(bp, dist_dir);
        }
        return Err(ScannerError::Io(e));
    }

    if let Some(bp) = backup_path {
        let _ = std::fs::remove_dir_all(bp);
    }

    Ok(())
}
