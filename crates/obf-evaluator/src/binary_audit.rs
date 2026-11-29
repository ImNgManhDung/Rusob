use obf_artifact_scanner::{
    collect_strict_excluded_rels, is_leaked_debug_section, is_leaked_internal_symbol,
    is_non_binary_extension, is_rel_excluded,
};
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Results of inspecting compiled release binaries via pure-Rust `object` parsing and bounded string extraction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BinaryAuditResult {
    pub inspected_binaries: Vec<PathBuf>,
    pub nm_leaks: usize,
    pub obf_symbol_leaks: usize,
    pub string_leaks: usize,
    pub unparseable_binaries: usize,
}

fn push_marker(out: &mut Vec<String>, seen: &mut HashSet<String>, raw: &str) {
    let trimmed = raw.trim();
    if trimmed.len() < 2 {
        return;
    }
    if seen.insert(trimmed.to_string()) {
        out.push(trimmed.to_string());
    }
    let snake = trimmed.replace('-', "_");
    if snake != trimmed && seen.insert(snake.clone()) {
        out.push(snake);
    }
}

/// Parses a `Cargo.toml` manifest cleanly using `toml`, extracting package/lib/bin
/// target names and returning any `[workspace].members` entries for workspace discovery.
fn extract_names_from_cargo_toml(
    path: &Path,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
) -> Vec<String> {
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(doc) = toml::from_str::<toml::Table>(&content) else {
        return Vec::new();
    };

    if let Some(pkg) = doc.get("package").and_then(|v| v.as_table()) {
        if let Some(name) = pkg.get("name").and_then(|v| v.as_str()) {
            push_marker(out, seen, name);
        }
    }
    if let Some(lib) = doc.get("lib").and_then(|v| v.as_table()) {
        if let Some(name) = lib.get("name").and_then(|v| v.as_str()) {
            push_marker(out, seen, name);
        }
    }
    if let Some(bins) = doc.get("bin").and_then(|v| v.as_array()) {
        for bin in bins {
            if let Some(name) = bin.get("name").and_then(|v| v.as_str()) {
                push_marker(out, seen, name);
            }
        }
    }

    doc.get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(|m| m.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Derives default crate/target name markers from `original_dir/Cargo.toml` (and workspace members)
/// when the caller did not specify explicit `crate_markers`.
pub fn derive_crate_markers(original_dir: &Path) -> Vec<String> {
    derive_crate_markers_excluding(original_dir, &[])
}

pub fn derive_crate_markers_excluding(
    original_dir: &Path,
    excluded_paths: &[&Path],
) -> Vec<String> {
    let mut markers = Vec::new();
    let mut seen = HashSet::new();
    if !original_dir.exists() {
        return markers;
    }

    let excluded_rels = collect_strict_excluded_rels(original_dir, excluded_paths);
    let mut visited_manifests = HashSet::new();

    let root_manifest = original_dir.join("Cargo.toml");
    let mut member_patterns = Vec::new();
    if root_manifest.is_file() {
        visited_manifests.insert(root_manifest.clone());
        member_patterns = extract_names_from_cargo_toml(&root_manifest, &mut markers, &mut seen);
    }

    for pat in member_patterns {
        let trimmed = pat.trim().trim_start_matches("./");
        if trimmed.is_empty() {
            continue;
        }
        if let Some(prefix) = trimmed.strip_suffix("/*") {
            let base = original_dir.join(prefix);
            if let Ok(entries) = std::fs::read_dir(&base) {
                for sub in entries.flatten() {
                    let candidate = sub.path().join("Cargo.toml");
                    if candidate.is_file()
                        && !is_rel_excluded(original_dir, &candidate, &excluded_rels)
                        && visited_manifests.insert(candidate.clone())
                    {
                        let _ = extract_names_from_cargo_toml(&candidate, &mut markers, &mut seen);
                    }
                }
            }
        } else if !trimmed.contains('*') {
            let candidate = original_dir.join(trimmed).join("Cargo.toml");
            if candidate.is_file()
                && !is_rel_excluded(original_dir, &candidate, &excluded_rels)
                && visited_manifests.insert(candidate.clone())
            {
                let _ = extract_names_from_cargo_toml(&candidate, &mut markers, &mut seen);
            }
        }
    }

    for entry in WalkDir::new(original_dir)
        .max_depth(6)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() > 0 && is_rel_excluded(original_dir, e.path(), &excluded_rels) {
                return false;
            }
            let name = e.file_name().to_string_lossy();
            !(e.depth() > 0
                && e.file_type().is_dir()
                && matches!(&*name, "target" | ".git" | "node_modules"))
        })
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file()
            && entry.file_name() == "Cargo.toml"
            && visited_manifests.insert(entry.path().to_path_buf())
        {
            let _ = extract_names_from_cargo_toml(entry.path(), &mut markers, &mut seen);
        }
    }

    markers
}

fn has_binary_magic(path: &Path) -> bool {
    obf_artifact_scanner::file_has_native_binary_magic(path)
}

/// Returns `true` if `path` is a compiled native executable or shared library binary.
pub fn is_compiled_binary(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        if is_non_binary_extension(ext) {
            return false;
        }
    }
    has_binary_magic(path)
}

fn collect_release_dir_binaries(release_dir: &Path, binaries: &mut Vec<PathBuf>) {
    if !release_dir.is_dir() {
        return;
    }
    if let Ok(entries) = std::fs::read_dir(release_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if is_compiled_binary(&path) {
                binaries.push(path);
            }
        }
    }
}

/// Discovers compiled binaries to inspect in `dist_dir` (if provided) or
/// `obfuscated_dir/target/release` and `obfuscated_dir/target/<triple>/release`.
pub fn collect_compiled_binaries(dist_dir: Option<&Path>, obfuscated_dir: &Path) -> Vec<PathBuf> {
    let mut binaries = Vec::new();

    if let Some(dist) = dist_dir {
        if dist.is_dir() {
            for entry in WalkDir::new(dist)
                .into_iter()
                .filter_entry(|e| {
                    let name = e.file_name().to_string_lossy();
                    !(e.depth() > 0
                        && e.file_type().is_dir()
                        && (name == ".git" || name.ends_with(".dSYM")))
                })
                .filter_map(Result::ok)
            {
                if is_compiled_binary(entry.path()) {
                    binaries.push(entry.path().to_path_buf());
                }
            }
        } else if is_compiled_binary(dist) {
            binaries.push(dist.to_path_buf());
        }
    } else {
        let target_dir = obfuscated_dir.join("target");
        collect_release_dir_binaries(&target_dir.join("release"), &mut binaries);
        if let Ok(entries) = std::fs::read_dir(&target_dir) {
            for entry in entries.flatten() {
                let triple_dir = entry.path();
                if !triple_dir.is_dir() {
                    continue;
                }
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if matches!(
                    name_str.as_ref(),
                    "release" | "debug" | "doc" | "package" | "tmp"
                ) || name_str.starts_with('.')
                {
                    continue;
                }
                collect_release_dir_binaries(&triple_dir.join("release"), &mut binaries);
            }
        }
    }

    binaries.sort();
    binaries.dedup();
    binaries
}

const IGNORED_TOOLCHAIN_SEGMENTS: &[&str] = &[
    "/rustc/",
    "\\rustc\\",
    "/library/core/src/",
    "\\library\\core\\src\\",
    "/library/std/src/",
    "\\library\\std\\src\\",
    "/library/alloc/src/",
    "\\library\\alloc\\src\\",
    "/library/proc_macro/src/",
    "\\library\\proc_macro\\src\\",
    "/library/test/src/",
    "\\library\\test\\src\\",
    "/library/panic_unwind/src/",
    "\\library\\panic_unwind\\src\\",
    "/library/panic_abort/src/",
    "\\library\\panic_abort\\src\\",
    "/library/std_detect/src/",
    "\\library\\std_detect\\src\\",
    "/library/unwind/src/",
    "\\library\\unwind\\src\\",
    "/library/backtrace/src/",
    "\\library\\backtrace\\src\\",
    "/library/rtstartup/src/",
    "\\library\\rtstartup\\src\\",
    "/library/portable-simd/",
    "\\library\\portable-simd\\",
    "/cargo/registry/",
    "\\cargo\\registry\\",
    "/.cargo/registry/",
    "\\.cargo\\registry\\",
    "/cargo/git/",
    "\\cargo\\git\\",
    "/.cargo/git/",
    "\\.cargo\\git\\",
    "/.rustup/toolchains/",
    "\\.rustup\\toolchains\\",
];

fn is_toolchain_or_registry_path(line: &str) -> bool {
    IGNORED_TOOLCHAIN_SEGMENTS
        .iter()
        .any(|seg| line.contains(seg))
}

/// Strips only the specific Rust toolchain/registry `.rs` path spans out of a contiguous
/// `.rodata` string run so adjacent non-NUL-terminated user string literals remain visible.
fn strip_toolchain_or_registry_spans(line: &str) -> std::borrow::Cow<'_, str> {
    if !is_toolchain_or_registry_path(line) {
        return std::borrow::Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while !rest.is_empty() {
        let mut earliest: Option<(usize, usize)> = None;
        for seg in IGNORED_TOOLCHAIN_SEGMENTS {
            if let Some(pos) = rest.find(seg) {
                if earliest.is_none_or(|(best_pos, _)| pos < best_pos) {
                    earliest = Some((pos, seg.len()));
                }
            }
        }
        let Some((seg_pos, seg_len)) = earliest else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..seg_pos]);
        out.push(' ');
        let after = &rest[seg_pos + seg_len..];
        let path_len = after
            .bytes()
            .take_while(|b| {
                b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.' | b'/' | b'\\' | b':')
            })
            .count();
        let path_slice = &after[..path_len];
        let skip_len = path_slice
            .find(".rs")
            .map(|rs_idx| rs_idx + 3)
            .unwrap_or(path_len);
        rest = &after[skip_len..];
    }
    std::borrow::Cow::Owned(out)
}

/// Detects project-relative or absolute `src/.../*.rs` paths while excluding Rust stdlib and cargo registry paths.
pub fn contains_project_src_rs_path(line: &str) -> bool {
    let cleaned = strip_toolchain_or_registry_spans(line);
    for needle in ["src/", "src\\"] {
        let mut rest = cleaned.as_ref();
        while let Some(idx) = rest.find(needle) {
            let after_src = &rest[idx + needle.len()..];
            let path_len = after_src
                .bytes()
                .take_while(|b| {
                    b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.' | b'/' | b'\\')
                })
                .count();
            let candidate = &after_src[..path_len];
            if (candidate.ends_with(".rs") && candidate.len() > 3)
                || candidate.find(".rs").is_some_and(|rs_idx| rs_idx > 0)
            {
                return true;
            }
            rest = &rest[idx + needle.len()..];
        }
    }
    false
}

/// Matches `marker` against `haystack` using substring search for longer identifiers
/// and strict token or Rust-mangled length-prefix boundaries for short (`< 4`-char) crate names.
pub fn matches_marker(haystack: &str, marker: &str) -> bool {
    if marker.is_empty() {
        return false;
    }
    if marker.len() >= 4 {
        return haystack.contains(marker);
    }

    let bytes = haystack.as_bytes();
    let mlen = marker.len();
    for (idx, _) in haystack.match_indices(marker) {
        let after = bytes.get(idx + mlen).copied();
        let right_boundary = after.is_none_or(|b| !b.is_ascii_alphanumeric());
        let left_boundary = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        if left_boundary && right_boundary {
            return true;
        }
        // Also recognize Rust mangled path segments of the form `<len><marker>` (e.g. `_ZN2db4initE`).
        if after.is_none_or(|b| !b.is_ascii_lowercase()) && idx > 0 {
            let mut digit_start = idx;
            while digit_start > 0 && bytes[digit_start - 1].is_ascii_digit() {
                digit_start -= 1;
            }
            if digit_start < idx {
                if let Ok(parsed_len) = haystack[digit_start..idx].parse::<usize>() {
                    if parsed_len == mlen {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Streams `reader` in bounded windows with `overlap` bytes of trailing context and
/// passes `(window_bytes, base_offset, is_eof)` so callers can detect boundary-straddling
/// strings while deduplicating hits inside carried overlap prefixes.
fn scan_reader_chunked(
    reader: &mut dyn Read,
    chunk_size: usize,
    overlap: usize,
    max_bytes: u64,
    scan_window: &mut dyn FnMut(&[u8], u64, bool),
) {
    let chunk_size = chunk_size.max(1);
    let mut total_read = 0u64;
    let mut base_offset = 0u64;
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; chunk_size];
    let mut flushed_eof = false;

    while total_read < max_bytes {
        let remaining = (max_bytes - total_read) as usize;
        let to_read = remaining.min(chunk_size);
        let n = match reader.read(&mut chunk[..to_read]) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        total_read += n as u64;
        buf.extend_from_slice(&chunk[..n]);
        let is_eof = total_read >= max_bytes;
        scan_window(&buf, base_offset, is_eof);
        flushed_eof = is_eof;

        if overlap == 0 {
            base_offset += buf.len() as u64;
            buf.clear();
        } else if buf.len() > overlap {
            let keep_from = buf.len() - overlap;
            buf.drain(..keep_from);
            base_offset += keep_from as u64;
        }
    }

    if !flushed_eof && !buf.is_empty() {
        scan_window(&buf, base_offset, true);
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct SingleBinaryAudit {
    nm_leaks: usize,
    obf_symbol_leaks: usize,
    string_leaks: usize,
    unparseable: bool,
}

fn scan_window_dedup(
    buf: &[u8],
    base_offset: u64,
    is_eof: bool,
    overlap: usize,
    last_emitted_ascii_end: &mut u64,
    last_emitted_utf16_end: &mut [u64; 2],
    inspect_string: &mut dyn FnMut(&str),
) {
    // 1. Printable ASCII runs (min length 4, matching POSIX `strings`).
    let mut run_start: Option<usize> = None;
    for (i, &b) in buf.iter().enumerate() {
        let printable = (0x20..=0x7e).contains(&b) || b == b'\t';
        if printable {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(s) = run_start.take() {
            if i - s >= 4 {
                let global_end = base_offset + i as u64;
                if global_end > *last_emitted_ascii_end {
                    if let Ok(seg) = std::str::from_utf8(&buf[s..i]) {
                        inspect_string(seg);
                    }
                    *last_emitted_ascii_end = global_end;
                }
            }
        }
    }
    if let Some(s) = run_start {
        let len = buf.len() - s;
        let defer = !is_eof && overlap > 0 && len <= overlap;
        if !defer && len >= 4 {
            let global_end = base_offset + buf.len() as u64;
            if global_end > *last_emitted_ascii_end {
                if let Ok(seg) = std::str::from_utf8(&buf[s..]) {
                    inspect_string(seg);
                }
                *last_emitted_ascii_end = global_end;
            }
        }
    }

    // 2. UTF-16LE printable ASCII runs on both global even and odd byte alignments.
    for (parity, last_end) in last_emitted_utf16_end.iter_mut().enumerate() {
        let start_align = usize::from(((base_offset & 1) as usize) != parity);
        let mut utf16_buf = String::new();
        let mut utf16_start: Option<usize> = None;
        let mut j = start_align;
        while j + 1 < buf.len() {
            let lo = buf[j];
            let hi = buf[j + 1];
            if hi == 0 && ((0x20..=0x7e).contains(&lo) || lo == b'\t') {
                if utf16_start.is_none() {
                    utf16_start = Some(j);
                }
                utf16_buf.push(lo as char);
            } else {
                if let Some(_rs) = utf16_start.take() {
                    if utf16_buf.len() >= 4 {
                        let global_end = base_offset + j as u64;
                        if global_end > *last_end {
                            inspect_string(&utf16_buf);
                            *last_end = global_end;
                        }
                    }
                }
                utf16_buf.clear();
            }
            j += 2;
        }
        if let Some(rs) = utf16_start {
            let byte_len = j.saturating_sub(rs);
            let defer = !is_eof && overlap > 0 && byte_len <= overlap;
            if !defer && utf16_buf.len() >= 4 {
                let global_end = base_offset + j as u64;
                if global_end > *last_end {
                    inspect_string(&utf16_buf);
                    *last_end = global_end;
                }
            }
        }
    }
}

fn audit_single_binary_inner(binary: &Path, markers: &[String]) -> SingleBinaryAudit {
    use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
    use object::{Object, ObjectSection, ObjectSymbol};

    const MAX_FULL_PARSE_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_STREAM_SCAN_BYTES: u64 = 1024 * 1024 * 1024;
    const STREAM_CHUNK_BYTES: usize = 4 * 1024 * 1024;
    const STREAM_OVERLAP_BYTES: usize = 1024;

    let active_markers: Vec<&str> = markers
        .iter()
        .map(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .collect();

    let Ok(mut file) = std::fs::File::open(binary) else {
        return SingleBinaryAudit {
            nm_leaks: 1,
            unparseable: true,
            ..Default::default()
        };
    };
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if file_len == 0 {
        return SingleBinaryAudit {
            nm_leaks: 1,
            unparseable: true,
            ..Default::default()
        };
    }

    let mut nm_leaks = 0usize;
    let mut obf_symbol_leaks = 0usize;
    let mut unparseable = false;

    let check_symbol_name = |name: &str| -> (usize, usize) {
        let nm_hit = usize::from(
            !active_markers.is_empty() && active_markers.iter().any(|m| matches_marker(name, m)),
        );
        let obf_hit = usize::from(is_leaked_internal_symbol(name));
        (nm_hit, obf_hit)
    };

    let mut string_leaks = 0usize;
    let mut inspect_string = |s: &str| {
        let cleaned = strip_toolchain_or_registry_spans(s);
        let marker_hit = active_markers.iter().any(|m| matches_marker(&cleaned, m));
        let path_hit = contains_project_src_rs_path(&cleaned);
        if marker_hit || path_hit {
            string_leaks += 1;
        }
    };

    let mut scan_buffer = |buf: &[u8]| {
        let mut last_ascii = 0u64;
        let mut last_utf16 = [0u64; 2];
        scan_window_dedup(
            buf,
            0,
            true,
            0,
            &mut last_ascii,
            &mut last_utf16,
            &mut inspect_string,
        );
    };

    if file_len > MAX_FULL_PARSE_BYTES {
        let mut last_ascii = 0u64;
        let mut last_utf16 = [0u64; 2];
        scan_reader_chunked(
            &mut file,
            STREAM_CHUNK_BYTES,
            STREAM_OVERLAP_BYTES,
            MAX_STREAM_SCAN_BYTES,
            &mut |buf, base_offset, is_eof| {
                scan_window_dedup(
                    buf,
                    base_offset,
                    is_eof,
                    STREAM_OVERLAP_BYTES,
                    &mut last_ascii,
                    &mut last_utf16,
                    &mut inspect_string,
                );
            },
        );
        // Oversized (>256 MiB) binaries skip full object symbol/section parsing -> fail closed.
        return SingleBinaryAudit {
            nm_leaks: nm_leaks + 1,
            obf_symbol_leaks,
            string_leaks,
            unparseable: true,
        };
    }

    let mut bytes = Vec::new();
    if file
        .take(MAX_FULL_PARSE_BYTES)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.is_empty()
    {
        return SingleBinaryAudit {
            nm_leaks: 1,
            unparseable: true,
            ..Default::default()
        };
    }

    let mut covered_ranges: Vec<(usize, usize)> = Vec::new();
    let mut inspect_obj = |obj: &object::File<'_>, slice_base: usize| -> bool {
        let mut corrupt = false;
        for sym in obj.symbols() {
            match sym.name() {
                Ok(name) if !name.is_empty() => {
                    let (nm_hit, obf_hit) = check_symbol_name(name);
                    nm_leaks += nm_hit;
                    obf_symbol_leaks += obf_hit;
                }
                Ok(_) => {}
                Err(_) => corrupt = true,
            }
        }
        for sym in obj.dynamic_symbols() {
            match sym.name() {
                Ok(name) if !name.is_empty() => {
                    let (nm_hit, obf_hit) = check_symbol_name(name);
                    nm_leaks += nm_hit;
                    obf_symbol_leaks += obf_hit;
                }
                Ok(_) => {}
                Err(_) => corrupt = true,
            }
        }
        match obj.imports() {
            Ok(imports) => {
                for imp in imports {
                    let name = String::from_utf8_lossy(imp.name());
                    if !name.is_empty() {
                        let (nm_hit, obf_hit) = check_symbol_name(&name);
                        nm_leaks += nm_hit;
                        obf_symbol_leaks += obf_hit;
                    }
                }
            }
            Err(_) => corrupt = true,
        }
        match obj.exports() {
            Ok(exports) => {
                for exp in exports {
                    let name = String::from_utf8_lossy(exp.name());
                    if !name.is_empty() {
                        let (nm_hit, obf_hit) = check_symbol_name(&name);
                        nm_leaks += nm_hit;
                        obf_symbol_leaks += obf_hit;
                    }
                }
            }
            Err(_) => corrupt = true,
        }
        match obj.pdb_info() {
            Ok(Some(pdb)) => {
                if !pdb.path().is_empty() {
                    let pdb_str = String::from_utf8_lossy(pdb.path());
                    let trimmed = pdb_str.trim();
                    if !trimmed.is_empty()
                        && !is_toolchain_or_registry_path(trimmed)
                        && (trimmed.contains('/')
                            || trimmed.contains('\\')
                            || trimmed.contains(':')
                            || is_leaked_internal_symbol(trimmed)
                            || active_markers.iter().any(|m| matches_marker(trimmed, m)))
                    {
                        nm_leaks += 1;
                    }
                    scan_buffer(pdb.path());
                }
            }
            Ok(None) => {}
            Err(_) => corrupt = true,
        }
        for section in obj.sections() {
            match section.name() {
                Ok(name) => {
                    if is_leaked_debug_section(name) {
                        nm_leaks += 1;
                    }
                }
                Err(_) => corrupt = true,
            }
            match section.data() {
                Ok(data) => {
                    if !data.is_empty() {
                        scan_buffer(data);
                        if let Some((off, size)) = section.file_range() {
                            if let (Ok(off), Ok(size)) =
                                (usize::try_from(off), usize::try_from(size))
                            {
                                let start = slice_base.saturating_add(off).min(bytes.len());
                                let end = start.saturating_add(size).min(bytes.len());
                                if start < end {
                                    covered_ranges.push((start, end));
                                }
                            }
                        }
                    }
                }
                Err(_) => corrupt = true,
            }
        }
        // Apple's linker embeds an ad-hoc `LC_CODE_SIGNATURE` whose CodeDirectory identifier is
        // the output filename; exclude that signature payload from uncovered-byte leak scanning
        // while keeping the rest of `__LINKEDIT` (symtab, strtab, export trie, etc.) audited.
        let mut mark_macho_code_sig =
            |cmd: object::read::macho::LoadCommandData<'_, object::Endianness>,
             endian: object::Endianness| {
                if cmd.cmd() == object::macho::LC_CODE_SIGNATURE {
                    if let Ok(sig) =
                        cmd.data::<object::macho::LinkeditDataCommand<object::Endianness>>()
                    {
                        let off = sig.dataoff.get(endian) as usize;
                        let size = sig.datasize.get(endian) as usize;
                        let start = slice_base.saturating_add(off).min(bytes.len());
                        let end = start.saturating_add(size).min(bytes.len());
                        if start < end {
                            covered_ranges.push((start, end));
                        }
                    }
                }
            };
        match obj {
            object::File::MachO32(m) => {
                let endian = m.endian();
                if let Ok(mut cmds) = m.macho_load_commands() {
                    while let Ok(Some(cmd)) = cmds.next() {
                        mark_macho_code_sig(cmd, endian);
                    }
                }
            }
            object::File::MachO64(m) => {
                let endian = m.endian();
                if let Ok(mut cmds) = m.macho_load_commands() {
                    while let Ok(Some(cmd)) = cmds.next() {
                        mark_macho_code_sig(cmd, endian);
                    }
                }
            }
            _ => {}
        }
        corrupt
    };

    if let Ok(fat) = MachOFatFile32::parse(bytes.as_slice()) {
        let arches = fat.arches();
        if arches.is_empty() {
            unparseable = true;
        }
        for arch in arches {
            match arch.data(bytes.as_slice()) {
                Ok(slice) => {
                    let slice_base =
                        (slice.as_ptr() as usize).saturating_sub(bytes.as_ptr() as usize);
                    match object::File::parse(slice) {
                        Ok(obj) => unparseable |= inspect_obj(&obj, slice_base),
                        Err(_) => unparseable = true,
                    }
                }
                Err(_) => unparseable = true,
            }
        }
    } else if let Ok(fat) = MachOFatFile64::parse(bytes.as_slice()) {
        let arches = fat.arches();
        if arches.is_empty() {
            unparseable = true;
        }
        for arch in arches {
            match arch.data(bytes.as_slice()) {
                Ok(slice) => {
                    let slice_base =
                        (slice.as_ptr() as usize).saturating_sub(bytes.as_ptr() as usize);
                    match object::File::parse(slice) {
                        Ok(obj) => unparseable |= inspect_obj(&obj, slice_base),
                        Err(_) => unparseable = true,
                    }
                }
                Err(_) => unparseable = true,
            }
        }
    } else if let Ok(obj) = object::File::parse(bytes.as_slice()) {
        unparseable |= inspect_obj(&obj, 0);
    } else {
        unparseable = true;
    }

    // Scan all byte ranges not already covered by parsed sections (e.g. Mach-O __LINKEDIT,
    // headers, overlays, or unparseable slices) without double-counting scanned section data.
    if covered_ranges.is_empty() {
        scan_buffer(&bytes);
    } else {
        covered_ranges.sort_unstable();
        let mut cursor = 0usize;
        for (start, end) in covered_ranges {
            if start > cursor {
                scan_buffer(&bytes[cursor..start]);
            }
            cursor = cursor.max(end);
        }
        if cursor < bytes.len() {
            scan_buffer(&bytes[cursor..]);
        }
    }

    if unparseable {
        nm_leaks += 1;
    }

    SingleBinaryAudit {
        nm_leaks,
        obf_symbol_leaks,
        string_leaks,
        unparseable,
    }
}

/// Audits a single compiled binary using pure-Rust `object` parsing (ELF/Mach-O/PE symtab, dynsym,
/// exports, PDB info, DWARF debug sections) and bounded ASCII + UTF-16LE string extraction — works
/// identically on Windows, macOS, and Linux without shelling out to `nm`/`strings`.
///
/// Fails closed (`nm_leaks >= 1`) when a binary header, symbol table, or oversized binary (>256 MiB)
/// cannot be completely verified.
///
/// Returns `(symbol_leaks, obf_symbol_leaks, string_leaks)`.
pub fn audit_single_binary_detailed(binary: &Path, markers: &[String]) -> (usize, usize, usize) {
    let r = audit_single_binary_inner(binary, markers);
    (r.nm_leaks, r.obf_symbol_leaks, r.string_leaks)
}

/// Audits a single compiled binary via `object` parsing and string extraction, returning `(nm_leaks, string_leaks)`.
pub fn audit_single_binary(binary: &Path, markers: &[String]) -> (usize, usize) {
    let (nm_leaks, _obf_leaks, string_leaks) = audit_single_binary_detailed(binary, markers);
    (nm_leaks, string_leaks)
}

/// Inspects compiled binaries in `dist_dir` (or `obfuscated_dir/target/release`) for symbol and string leaks.
pub fn audit_binaries(
    dist_dir: Option<&Path>,
    obfuscated_dir: &Path,
    markers: &[String],
) -> BinaryAuditResult {
    let inspected_binaries = collect_compiled_binaries(dist_dir, obfuscated_dir);
    let mut nm_leaks = 0usize;
    let mut obf_symbol_leaks = 0usize;
    let mut string_leaks = 0usize;
    let mut unparseable_binaries = 0usize;

    for bin in &inspected_binaries {
        let r = audit_single_binary_inner(bin, markers);
        nm_leaks += r.nm_leaks;
        obf_symbol_leaks += r.obf_symbol_leaks;
        string_leaks += r.string_leaks;
        unparseable_binaries += usize::from(r.unparseable);
    }

    BinaryAuditResult {
        inspected_binaries,
        nm_leaks,
        obf_symbol_leaks,
        string_leaks,
        unparseable_binaries,
    }
}

#[cfg(test)]
mod tests {
    use super::{scan_reader_chunked, scan_window_dedup};

    #[test]
    fn test_scan_reader_chunked_detects_marker_across_boundary_exactly_once() {
        let mut payload = vec![0u8; 10];
        payload.extend_from_slice(b"secret_boundary_marker");
        payload.extend_from_slice(&[0u8; 10]);

        let mut cursor = std::io::Cursor::new(payload);
        let mut hits = Vec::new();
        let mut last_ascii = 0u64;
        let mut last_utf16 = [0u64; 2];
        let mut inspect = |s: &str| hits.push(s.to_string());
        scan_reader_chunked(&mut cursor, 16, 24, 1024, &mut |win, base, is_eof| {
            scan_window_dedup(
                win,
                base,
                is_eof,
                24,
                &mut last_ascii,
                &mut last_utf16,
                &mut inspect,
            );
        });
        assert_eq!(hits, vec!["secret_boundary_marker".to_string()]);
    }

    #[test]
    fn test_scan_reader_chunked_dedups_marker_inside_overlap_prefix() {
        let mut payload = vec![0u8; 40];
        payload[28..36].copy_from_slice(b"api_tokn");
        let mut cursor = std::io::Cursor::new(payload);
        let mut hits = Vec::new();
        let mut last_ascii = 0u64;
        let mut last_utf16 = [0u64; 2];
        let mut inspect = |s: &str| hits.push(s.to_string());
        scan_reader_chunked(&mut cursor, 38, 16, 1024, &mut |win, base, is_eof| {
            scan_window_dedup(
                win,
                base,
                is_eof,
                16,
                &mut last_ascii,
                &mut last_utf16,
                &mut inspect,
            );
        });
        assert_eq!(hits, vec!["api_tokn".to_string()]);
    }

    #[test]
    fn test_rodata_adjacent_to_rustc_toolchain_path_still_detects_project_leaks() {
        let merged = "/rustc/abc123/library/core/src/panicking.rssrc/license.rsmy_secret_crate";
        assert!(
            super::contains_project_src_rs_path(merged),
            "adjacent project src/license.rs must not be hidden by /rustc/ prefix"
        );
        let cleaned = super::strip_toolchain_or_registry_spans(merged);
        assert!(
            super::matches_marker(&cleaned, "my_secret_crate"),
            "adjacent crate marker must still match after stripping toolchain span: {cleaned}"
        );
        assert!(!super::contains_project_src_rs_path(
            "/rustc/abc123/library/core/src/panicking.rs"
        ));
    }
}
