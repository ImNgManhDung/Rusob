use crate::model::bundle::DIST_MANIFEST_FILENAME;
use std::path::Path;

const EXCLUDED_RELEASE_DIRS: &[&str] = &[
    ".fingerprint",
    "examples",
    "deps",
    "build",
    "incremental",
    ".git",
    "target",
];

const NON_BINARY_EXTENSIONS: &[&str] = &[
    "d", "pdb", "dsym", "dwp", "rlib", "rmeta", "map", "rs", "toml", "md", "markdown", "txt",
    "json", "yaml", "yml", "lock", "sql", "prisma", "sqlite", "sqlite3", "db", "env", "sh", "bash",
    "zsh", "py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "o", "a", "lib", "exp", "ilk", "log",
    "html", "css", "pdf", "docx", "proto", "graphql", "gql", "png", "jpg", "jpeg", "gif", "ico",
    "webp", "bmp", "tiff", "svg", "woff", "woff2", "ttf", "otf", "eot", "csv", "xml", "class",
    "jar", "bc",
];

/// Returns `true` when `ext` (without leading `.`) is a known non-binary source, metadata, or asset extension.
pub fn is_non_binary_extension(ext: &str) -> bool {
    !ext.is_empty() && NON_BINARY_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
}

const EXCLUDED_RELEASE_FILENAMES: &[&str] = &[
    "cargo.toml",
    "cargo.lock",
    ".cargo-lock",
    "obf-mapping.json",
    "obf-server-manifest.json",
    DIST_MANIFEST_FILENAME,
];

/// Returns `true` when `name` is an internal Cargo/debug directory that should be skipped.
pub fn is_excluded_release_dir(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    EXCLUDED_RELEASE_DIRS.contains(&lower.as_str()) || lower.ends_with(".dsym")
}

/// Returns `true` for Linux versioned shared library names such as `libfoo.so.1` or `libfoo.so.1.2.3`.
pub fn is_versioned_so_name(file_name_lower: &str) -> bool {
    if let Some((_, suffix)) = file_name_lower.split_once(".so.") {
        !suffix.is_empty()
            && suffix
                .split('.')
                .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
    } else {
        false
    }
}

/// Pure classification of a release file name before checking OS executable permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseBinaryNameCheck {
    /// Definitely a compiled binary/shared library by filename/extension (`.dylib`, `.so`, `.so.1`, `.dll`, `.exe`).
    DefiniteBinary,
    /// Definitely NOT a compiled release binary (dotfile, metadata, source, asset extension).
    Excluded,
    /// Extensionless or unknown extension — caller should check OS executable bit.
    CheckExecutableBit,
}

/// Pure filename/extension check for release binaries (no filesystem I/O).
pub fn classify_release_binary_name(path: &Path) -> ReleaseBinaryNameCheck {
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if file_name.is_empty() || file_name.starts_with('.') {
        return ReleaseBinaryNameCheck::Excluded;
    }
    let lower_name = file_name.to_ascii_lowercase();
    if EXCLUDED_RELEASE_FILENAMES.contains(&lower_name.as_str()) {
        return ReleaseBinaryNameCheck::Excluded;
    }
    if is_versioned_so_name(&lower_name) {
        return ReleaseBinaryNameCheck::DefiniteBinary;
    }

    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if ext.eq_ignore_ascii_case("dylib")
        || ext.eq_ignore_ascii_case("so")
        || ext.eq_ignore_ascii_case("dll")
        || ext.eq_ignore_ascii_case("exe")
    {
        return ReleaseBinaryNameCheck::DefiniteBinary;
    }
    if is_non_binary_extension(ext) {
        return ReleaseBinaryNameCheck::Excluded;
    }
    ReleaseBinaryNameCheck::CheckExecutableBit
}

/// Returns `true` if `header` begins with ELF, Mach-O (32/64/Fat), or PE (`MZ` + `PE\0\0`) magic bytes.
pub fn has_native_binary_magic(header: &[u8]) -> bool {
    if header.len() < 4 {
        return false;
    }
    let magic = [header[0], header[1], header[2], header[3]];
    if matches!(
        magic,
        [0x7f, b'E', b'L', b'F']
            | [0xfe, 0xed, 0xfa, 0xce]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbf]
            | [0xbf, 0xba, 0xfe, 0xca]
    ) {
        return true;
    }
    // Distinguish Fat Mach-O (`0xCAFEBABE`) from Java `.class` files via `nfat_arch` (1..=32).
    if matches!(magic, [0xca, 0xfe, 0xba, 0xbe] | [0xbe, 0xba, 0xfe, 0xca]) {
        if header.len() >= 8 {
            let nfat = if magic == [0xca, 0xfe, 0xba, 0xbe] {
                u32::from_be_bytes([header[4], header[5], header[6], header[7]])
            } else {
                u32::from_le_bytes([header[4], header[5], header[6], header[7]])
            };
            return (1..=32).contains(&nfat);
        }
        return false;
    }
    if header[0] == b'M' && header[1] == b'Z' {
        if header.len() >= 64 {
            let pe_off =
                u32::from_le_bytes([header[0x3c], header[0x3d], header[0x3e], header[0x3f]])
                    as usize;
            if pe_off >= 64 && pe_off.saturating_add(4) <= header.len() {
                return &header[pe_off..pe_off + 4] == b"PE\0\0";
            }
            return false;
        }
        return false;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_versioned_so_and_non_binary_assets() {
        assert_eq!(
            classify_release_binary_name(Path::new("libfoo.so.1")),
            ReleaseBinaryNameCheck::DefiniteBinary
        );
        assert_eq!(
            classify_release_binary_name(Path::new("libfoo.so.1.2.3")),
            ReleaseBinaryNameCheck::DefiniteBinary
        );
        assert_eq!(
            classify_release_binary_name(Path::new("libfoo.so.bak")),
            ReleaseBinaryNameCheck::CheckExecutableBit
        );
        assert_eq!(
            classify_release_binary_name(Path::new("logo.png")),
            ReleaseBinaryNameCheck::Excluded
        );
        assert_eq!(
            classify_release_binary_name(Path::new("dist-manifest.json")),
            ReleaseBinaryNameCheck::Excluded
        );
    }

    #[test]
    fn test_fat_macho_rejects_short_header() {
        assert!(!has_native_binary_magic(&[0xca, 0xfe, 0xba, 0xbe]));
        assert!(!has_native_binary_magic(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0]));
        assert!(has_native_binary_magic(&[
            0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2
        ]));
    }
}
