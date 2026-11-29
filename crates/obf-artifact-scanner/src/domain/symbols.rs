use crate::error::ScannerError;
use crate::model::symbol::{BinarySymbolAudit, SymbolLeakFinding};
use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
use object::{Object, ObjectSection, ObjectSymbol};
use std::collections::BTreeSet;
use std::path::Path;

const LEAKED_INTERNAL_SYMBOL_MARKERS: &[&str] = &[
    "__obf",
    "_obf_",
    "_obfnoopspan",
    "__rusob",
    "_vm_core_exec_",
    "verify_attestation_digest_",
    "unseal_session_envelope_",
    "rusob_sk_",
];

pub fn is_leaked_internal_symbol(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    LEAKED_INTERNAL_SYMBOL_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Returns `true` when an object section header represents unstripped DWARF / debug info.
pub fn is_leaked_debug_section(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with(".debug_")
        || lower.starts_with(".zdebug_")
        || lower.starts_with(".debug$")
        || lower.starts_with("__debug_")
        || matches!(
            lower.as_str(),
            ".gnu_debuglink" | ".gnu_debugaltlink" | ".gnu_debugdata" | ".stab" | ".stabstr"
        )
}

/// Returns `true` when an embedded PDB path reveals build-machine directories or internal markers.
///
/// Relative filename-only values (e.g. `app.pdb` produced by MSVC `/PDBALTPATH:%_PDB%`) are
/// permitted unless they contain internal `__obf` / `__rusob` markers.
fn is_leaked_pdb_path(pdb_path: &str) -> bool {
    let trimmed = pdb_path.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || is_leaked_internal_symbol(trimmed)
}

/// Filters text symbol-table lines (e.g. `nm` output) for leaked `__obf` or `__RUSOB` symbols.
pub fn filter_leaked_symbol_lines(nm_stdout: &str) -> Vec<String> {
    nm_stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| is_leaked_internal_symbol(line))
        .map(ToString::to_string)
        .collect()
}

fn inspect_object_file(
    path: &Path,
    file: &object::File<'_>,
    leaked_symbols: &mut BTreeSet<String>,
    leaked_pdb_paths: &mut BTreeSet<String>,
    leaked_debug_sections: &mut BTreeSet<String>,
) -> Result<(), ScannerError> {
    for sym in file.symbols() {
        let name = sym.name().map_err(|e| ScannerError::UnparseableBinary {
            path: path.to_path_buf(),
            reason: format!("corrupt symbol entry: {e}"),
        })?;
        if is_leaked_internal_symbol(name) {
            leaked_symbols.insert(name.to_string());
        }
    }

    for sym in file.dynamic_symbols() {
        let name = sym.name().map_err(|e| ScannerError::UnparseableBinary {
            path: path.to_path_buf(),
            reason: format!("corrupt dynamic symbol entry: {e}"),
        })?;
        if is_leaked_internal_symbol(name) {
            leaked_symbols.insert(name.to_string());
        }
    }

    let exports = file
        .exports()
        .map_err(|e| ScannerError::UnparseableBinary {
            path: path.to_path_buf(),
            reason: format!("corrupt export table: {e}"),
        })?;
    for export in exports {
        let name = String::from_utf8_lossy(export.name());
        if is_leaked_internal_symbol(&name) {
            leaked_symbols.insert(name.into_owned());
        }
    }

    for section in file.sections() {
        let name = section
            .name()
            .map_err(|e| ScannerError::UnparseableBinary {
                path: path.to_path_buf(),
                reason: format!("corrupt section header: {e}"),
            })?;
        if is_leaked_debug_section(name) {
            leaked_debug_sections.insert(name.to_string());
        }
    }

    if let Some(pdb) = file
        .pdb_info()
        .map_err(|e| ScannerError::UnparseableBinary {
            path: path.to_path_buf(),
            reason: format!("corrupt debug/PDB directory: {e}"),
        })?
    {
        let pdb_path = String::from_utf8_lossy(pdb.path()).trim().to_string();
        if is_leaked_pdb_path(&pdb_path) {
            leaked_pdb_paths.insert(pdb_path);
        }
    }

    Ok(())
}

fn inspect_fat_arches<A: FatArch>(
    path: &Path,
    label: &str,
    arches: &[A],
    bytes: &[u8],
    leaked_symbols: &mut BTreeSet<String>,
    leaked_pdb_paths: &mut BTreeSet<String>,
    leaked_debug_sections: &mut BTreeSet<String>,
) -> Result<(), ScannerError> {
    if arches.is_empty() {
        return Err(ScannerError::UnparseableBinary {
            path: path.to_path_buf(),
            reason: format!("{label} contains no architecture slices"),
        });
    }
    for arch in arches {
        let slice = arch
            .data(bytes)
            .map_err(|e| ScannerError::UnparseableBinary {
                path: path.to_path_buf(),
                reason: format!("invalid {label} slice: {e}"),
            })?;
        let obj = object::File::parse(slice).map_err(|e| ScannerError::UnparseableBinary {
            path: path.to_path_buf(),
            reason: format!("failed to parse {label} slice: {e}"),
        })?;
        inspect_object_file(
            path,
            &obj,
            leaked_symbols,
            leaked_pdb_paths,
            leaked_debug_sections,
        )?;
    }
    Ok(())
}

/// Parses and audits raw binary bytes (ELF, Mach-O, Universal/Fat Mach-O, PE) in fail-closed mode.
pub fn audit_binary_bytes(path: &Path, bytes: &[u8]) -> Result<BinarySymbolAudit, ScannerError> {
    let mut leaked_symbols = BTreeSet::new();
    let mut leaked_pdb_paths = BTreeSet::new();
    let mut leaked_debug_sections = BTreeSet::new();

    if let Ok(fat) = MachOFatFile32::parse(bytes) {
        inspect_fat_arches(
            path,
            "Mach-O fat binary",
            fat.arches(),
            bytes,
            &mut leaked_symbols,
            &mut leaked_pdb_paths,
            &mut leaked_debug_sections,
        )?;
    } else if let Ok(fat) = MachOFatFile64::parse(bytes) {
        inspect_fat_arches(
            path,
            "Mach-O fat64 binary",
            fat.arches(),
            bytes,
            &mut leaked_symbols,
            &mut leaked_pdb_paths,
            &mut leaked_debug_sections,
        )?;
    } else {
        let obj = object::File::parse(bytes).map_err(|e| ScannerError::UnparseableBinary {
            path: path.to_path_buf(),
            reason: e.to_string(),
        })?;
        inspect_object_file(
            path,
            &obj,
            &mut leaked_symbols,
            &mut leaked_pdb_paths,
            &mut leaked_debug_sections,
        )?;
    }

    if leaked_symbols.is_empty() && leaked_pdb_paths.is_empty() && leaked_debug_sections.is_empty()
    {
        Ok(BinarySymbolAudit::Clean)
    } else {
        Ok(BinarySymbolAudit::Leaked {
            symbols: leaked_symbols.into_iter().collect(),
            pdb_paths: leaked_pdb_paths.into_iter().collect(),
            debug_sections: leaked_debug_sections.into_iter().collect(),
        })
    }
}

/// Formats leaked symbol/PDB/debug-section findings into a human-readable error detail string.
pub fn format_symbol_leak_details(findings: &[SymbolLeakFinding]) -> String {
    findings
        .iter()
        .map(|f| {
            let mut parts = Vec::new();
            if !f.leaked_symbols.is_empty() {
                let sample = f
                    .leaked_symbols
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                parts.push(format!(
                    "{} symbol(s), e.g. [{}]",
                    f.leaked_symbols.len(),
                    sample
                ));
            }
            if !f.leaked_pdb_paths.is_empty() {
                let sample = f
                    .leaked_pdb_paths
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                parts.push(format!(
                    "{} PDB path(s), e.g. [{}]",
                    f.leaked_pdb_paths.len(),
                    sample
                ));
            }
            if !f.leaked_debug_sections.is_empty() {
                let sample = f
                    .leaked_debug_sections
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                parts.push(format!(
                    "{} debug section(s), e.g. [{}]",
                    f.leaked_debug_sections.len(),
                    sample
                ));
            }
            format!("{} ({})", f.binary_path.display(), parts.join("; "))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_elf64_with_sections(
        symbol_names: &[&str],
        extra_sections: &[&str],
    ) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut sym_offsets = Vec::new();
        for name in symbol_names {
            sym_offsets.push(strtab.len() as u32);
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
        }

        let mut shstrtab: Vec<u8> = b"\0.symtab\0.strtab\0.shstrtab\0".to_vec();
        let mut extra_name_offs = Vec::new();
        for sec in extra_sections {
            extra_name_offs.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(sec.as_bytes());
            shstrtab.push(0);
        }

        let symtab_entry_size = 24usize;
        let symtab_count = 1 + symbol_names.len();
        let symtab_size = symtab_count * symtab_entry_size;
        let sh_count = 4 + extra_sections.len();

        let ehdr_size = 64usize;
        let symtab_off = ehdr_size;
        let strtab_off = symtab_off + symtab_size;
        let shstrtab_off = strtab_off + strtab.len();
        let shoff = (shstrtab_off + shstrtab.len() + 7) & !7;

        let mut buf = vec![0u8; shoff + sh_count * 64];

        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&(sh_count as u16).to_le_bytes());
        buf[62..64].copy_from_slice(&3u16.to_le_bytes());

        for (i, &name_off) in sym_offsets.iter().enumerate() {
            let base = symtab_off + (i + 1) * symtab_entry_size;
            buf[base..base + 4].copy_from_slice(&name_off.to_le_bytes());
            buf[base + 4] = 0x12;
        }

        buf[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);
        buf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(&shstrtab);

        let s1 = shoff + 64;
        buf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[s1 + 4..s1 + 8].copy_from_slice(&2u32.to_le_bytes());
        buf[s1 + 24..s1 + 32].copy_from_slice(&(symtab_off as u64).to_le_bytes());
        buf[s1 + 32..s1 + 40].copy_from_slice(&(symtab_size as u64).to_le_bytes());
        buf[s1 + 40..s1 + 44].copy_from_slice(&2u32.to_le_bytes());
        buf[s1 + 56..s1 + 64].copy_from_slice(&(symtab_entry_size as u64).to_le_bytes());

        let s2 = shoff + 2 * 64;
        buf[s2..s2 + 4].copy_from_slice(&9u32.to_le_bytes());
        buf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes());
        buf[s2 + 24..s2 + 32].copy_from_slice(&(strtab_off as u64).to_le_bytes());
        buf[s2 + 32..s2 + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());

        let s3 = shoff + 3 * 64;
        buf[s3..s3 + 4].copy_from_slice(&17u32.to_le_bytes());
        buf[s3 + 4..s3 + 8].copy_from_slice(&3u32.to_le_bytes());
        buf[s3 + 24..s3 + 32].copy_from_slice(&(shstrtab_off as u64).to_le_bytes());
        buf[s3 + 32..s3 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

        for (i, &name_off) in extra_name_offs.iter().enumerate() {
            let sec = shoff + (4 + i) * 64;
            buf[sec..sec + 4].copy_from_slice(&name_off.to_le_bytes());
            // SHT_PROGBITS = 1
            buf[sec + 4..sec + 8].copy_from_slice(&1u32.to_le_bytes());
        }

        buf
    }

    fn build_minimal_elf64(symbol_names: &[&str]) -> Vec<u8> {
        build_minimal_elf64_with_sections(symbol_names, &[])
    }

    #[test]
    fn test_filter_leaked_symbol_lines_detects_obf_and_rusob() {
        let sample = "\
0000000100001200 T _main
00000001000014a0 t __ZN4demo16__obf_decrypt_str17h1234E
0000000100008000 s __ZN4demo13__RUSOB_ARENA17h5678E
0000000100009000 T _normal_symbol
";
        let leaked = filter_leaked_symbol_lines(sample);
        assert_eq!(leaked.len(), 2);
        assert!(leaked[0].contains("__obf_decrypt_str"));
        assert!(leaked[1].contains("__RUSOB_ARENA"));
    }

    #[test]
    fn test_audit_elf64_clean_and_leaked() {
        let clean_bytes = build_minimal_elf64(&["main", "normal_helper"]);
        assert_eq!(
            audit_binary_bytes(Path::new("clean_app"), &clean_bytes).unwrap(),
            BinarySymbolAudit::Clean
        );

        let leaked_bytes = build_minimal_elf64(&["main", "__obf_decrypt_str", "__RUSOB_ARENA"]);
        let res = audit_binary_bytes(Path::new("leaked_app"), &leaked_bytes).unwrap();
        assert_eq!(
            res,
            BinarySymbolAudit::Leaked {
                symbols: vec!["__RUSOB_ARENA".to_string(), "__obf_decrypt_str".to_string(),],
                pdb_paths: Vec::new(),
                debug_sections: Vec::new(),
            }
        );
    }

    #[test]
    fn test_audit_elf64_detects_vm_decoy_markers_and_dwarf_sections() {
        let vm_decoy_bytes = build_minimal_elf64(&[
            "main",
            "_vm_core_exec_deadbeef",
            "verify_attestation_digest_1234",
            "unseal_session_envelope_99",
            "rusob_sk_00112233",
        ]);
        let res = audit_binary_bytes(Path::new("vm_app"), &vm_decoy_bytes).unwrap();
        assert_eq!(
            res,
            BinarySymbolAudit::Leaked {
                symbols: vec![
                    "_vm_core_exec_deadbeef".to_string(),
                    "rusob_sk_00112233".to_string(),
                    "unseal_session_envelope_99".to_string(),
                    "verify_attestation_digest_1234".to_string(),
                ],
                pdb_paths: Vec::new(),
                debug_sections: Vec::new(),
            }
        );

        let nm_sample = "\
0000000100001100 t __vm_core_exec_cafebabe
0000000100001200 t _verify_attestation_digest_01
0000000100001300 t _unseal_session_envelope_02
0000000100001400 T _regular_fn
";
        let nm_leaked = filter_leaked_symbol_lines(nm_sample);
        assert_eq!(nm_leaked.len(), 3);

        let clean_sections =
            build_minimal_elf64_with_sections(&["main"], &[".text", ".rodata", ".eh_frame"]);
        assert_eq!(
            audit_binary_bytes(Path::new("clean_sec"), &clean_sections).unwrap(),
            BinarySymbolAudit::Clean
        );

        let dwarf_bytes = build_minimal_elf64_with_sections(
            &["main"],
            &[
                ".text",
                ".debug_info",
                ".debug_line",
                ".zdebug_str",
                ".gnu_debuglink",
            ],
        );
        let dwarf_res = audit_binary_bytes(Path::new("dwarf_app"), &dwarf_bytes).unwrap();
        assert_eq!(
            dwarf_res,
            BinarySymbolAudit::Leaked {
                symbols: Vec::new(),
                pdb_paths: Vec::new(),
                debug_sections: vec![
                    ".debug_info".to_string(),
                    ".debug_line".to_string(),
                    ".gnu_debuglink".to_string(),
                    ".zdebug_str".to_string(),
                ],
            }
        );
    }

    #[test]
    fn test_pdb_path_leak_heuristic() {
        assert!(is_leaked_pdb_path(
            "C:\\Users\\alice\\project\\target\\app.pdb"
        ));
        assert!(is_leaked_pdb_path("/Users/alice/app.pdb"));
        assert!(is_leaked_pdb_path("__rusob_app.pdb"));
        assert!(!is_leaked_pdb_path("app.pdb"));
    }
}
