use crate::domain::symbols::{audit_binary_bytes, format_symbol_leak_details};
use crate::error::ScannerError;
use crate::io::walker::collect_release_binaries;
use crate::model::symbol::{BinarySymbolAudit, SymbolLeakFinding};
use std::path::{Path, PathBuf};

/// Maximum compiled binary size read into memory for fail-closed symbol auditing (256 MiB).
const MAX_BINARY_AUDIT_BYTES: u64 = 256 * 1024 * 1024;

/// Reads and audits a single compiled binary on disk in fail-closed mode.
pub fn audit_binary_symbols(binary_path: &Path) -> Result<BinarySymbolAudit, ScannerError> {
    use std::io::Read as _;

    let file = std::fs::File::open(binary_path)?;
    if file.metadata()?.len() > MAX_BINARY_AUDIT_BYTES {
        return Err(ScannerError::UnparseableBinary {
            path: binary_path.to_path_buf(),
            reason: format!("binary exceeds maximum audit size ({MAX_BINARY_AUDIT_BYTES} bytes)"),
        });
    }
    let mut bytes = Vec::new();
    file.take(MAX_BINARY_AUDIT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BINARY_AUDIT_BYTES {
        return Err(ScannerError::UnparseableBinary {
            path: binary_path.to_path_buf(),
            reason: format!("binary exceeds maximum audit size ({MAX_BINARY_AUDIT_BYTES} bytes)"),
        });
    }
    audit_binary_bytes(binary_path, &bytes)
}

/// Audits an explicit list of binary paths and returns any leaked symbol/PDB findings.
pub fn scan_binary_paths_leaked_symbols(
    binary_paths: &[PathBuf],
    allow_unparseable: bool,
) -> Result<Vec<SymbolLeakFinding>, ScannerError> {
    let mut findings = Vec::new();
    for path in binary_paths {
        match audit_binary_symbols(path) {
            Ok(BinarySymbolAudit::Clean) => {}
            Ok(BinarySymbolAudit::Leaked {
                symbols,
                pdb_paths,
                debug_sections,
            }) => {
                findings.push(SymbolLeakFinding {
                    binary_path: path.clone(),
                    leaked_symbols: symbols,
                    leaked_pdb_paths: pdb_paths,
                    leaked_debug_sections: debug_sections,
                });
            }
            Err(ScannerError::UnparseableBinary { .. }) if allow_unparseable => {}
            Err(err) => return Err(err),
        }
    }
    Ok(findings)
}

/// Scans compiled release binaries in `release_dir` and returns any leaked symbol/PDB findings.
///
/// Fails closed with [`ScannerError::UnparseableBinary`] unless `allow_unparseable` is `true`.
pub fn scan_release_dir_leaked_symbols(
    release_dir: &Path,
    allow_unparseable: bool,
) -> Result<Vec<SymbolLeakFinding>, ScannerError> {
    let binary_paths = collect_release_binaries(release_dir)?;
    scan_binary_paths_leaked_symbols(&binary_paths, allow_unparseable)
}

/// Verifies an explicit list of binary paths does not leak `__obf` / `__RUSOB` symbols, PE PDB paths, or unstripped DWARF/debug sections.
pub fn assert_binary_paths_stripped(
    binary_paths: &[PathBuf],
    allow_unparseable: bool,
) -> Result<(), ScannerError> {
    let findings = scan_binary_paths_leaked_symbols(binary_paths, allow_unparseable)?;
    if findings.is_empty() {
        return Ok(());
    }
    Err(ScannerError::LeakedSymbols(format_symbol_leak_details(
        &findings,
    )))
}

/// Verifies that compiled release binaries in `release_dir` do not leak `__obf` / `__RUSOB`
/// symbols, PE PDB paths, or unstripped DWARF/debug sections. Fails closed on unparseable binaries.
pub fn assert_release_binaries_stripped(release_dir: &Path) -> Result<(), ScannerError> {
    assert_release_binaries_stripped_with_options(release_dir, false)
}

/// Same as [`assert_release_binaries_stripped`], with an explicit escape hatch for unparseable binaries.
pub fn assert_release_binaries_stripped_with_options(
    release_dir: &Path,
    allow_unparseable: bool,
) -> Result<(), ScannerError> {
    let findings = scan_release_dir_leaked_symbols(release_dir, allow_unparseable)?;
    if findings.is_empty() {
        return Ok(());
    }
    Err(ScannerError::LeakedSymbols(format_symbol_leak_details(
        &findings,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_unparseable_binary_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let corrupt = tmp.path().join("broken.so");
        std::fs::write(&corrupt, b"not a valid binary").unwrap();

        let err = audit_binary_symbols(&corrupt).unwrap_err();
        assert!(matches!(err, ScannerError::UnparseableBinary { .. }));

        let dir_err = assert_release_binaries_stripped(tmp.path()).unwrap_err();
        assert!(matches!(dir_err, ScannerError::UnparseableBinary { .. }));

        assert_release_binaries_stripped_with_options(tmp.path(), true).unwrap();
    }

    #[test]
    fn test_audit_current_native_executable_parses() {
        let exe = std::env::current_exe().unwrap();
        let res = audit_binary_symbols(&exe);
        assert!(
            res.is_ok(),
            "current test binary should parse via object: {res:?}"
        );
    }
}
