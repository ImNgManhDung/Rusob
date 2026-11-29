//! Bidirectional symbol-mapping persistence (`obf-mapping.json`) and stack-trace/code restoration.
//!
//! Stores deterministic rename tables with an integrity checksum, atomic `0o600` file writes,
//! and incremental `--apply-mapping` lookup helpers.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use thiserror::Error;

/// Current serialized schema version written to `obf-mapping.json`.
pub const MAPPING_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    MAPPING_SCHEMA_VERSION
}

/// Errors produced when loading, verifying, or saving mapping files.
#[derive(Debug, Error)]
pub enum MappingError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Mapping file integrity check failed (expected {expected}, got {actual})")]
    IntegrityMismatch { expected: String, actual: String },
    #[error("Unsupported mapping schema version: {0}")]
    UnsupportedSchemaVersion(u32),
}

/// Syntactic category of a renamed Rust symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SymbolKind {
    Fn,
    Struct,
    Enum,
    Field,
    Var,
    Param,
    Const,
    Mod,
}

/// Single rename record pairing an original identifier with its obfuscated replacement.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MappingEntry {
    pub old_name: String,
    pub new_name: String,
    pub kind: SymbolKind,
    pub file: String,
    pub line: usize,
}

/// Persistent store of symbol rename mappings, lookup indices, and schema integrity metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MappingStore {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub seed: u64,
    entries: Vec<MappingEntry>,
    /// Unkeyed SHA-256 checksum over `(schema_version, seed, entries)` for accidental corruption
    /// detection only; not a keyed MAC or tamper-resistant signature against an adversary with
    /// filesystem write access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_integrity: Option<String>,
    #[serde(skip)]
    old_to_new: HashMap<String, String>,
    #[serde(skip)]
    old_to_new_by_kind: HashMap<(SymbolKind, String), String>,
    #[serde(skip)]
    old_to_new_scoped: HashMap<(String, SymbolKind, String), String>,
    #[serde(skip)]
    seen_entries: HashSet<(String, String, SymbolKind, String)>,
}

#[derive(Serialize)]
struct IntegrityPayload<'a> {
    schema_version: u32,
    seed: u64,
    entries: &'a [MappingEntry],
}

impl PartialEq for MappingStore {
    fn eq(&self, other: &Self) -> bool {
        self.schema_version == other.schema_version
            && self.seed == other.seed
            && self.entries == other.entries
    }
}

impl Eq for MappingStore {}

impl MappingStore {
    /// Creates an empty [`MappingStore`] tagged with `seed` and [`MAPPING_SCHEMA_VERSION`].
    pub fn new(seed: u64) -> Self {
        Self {
            schema_version: MAPPING_SCHEMA_VERSION,
            seed,
            entries: Vec::new(),
            sha256_integrity: None,
            old_to_new: HashMap::new(),
            old_to_new_by_kind: HashMap::new(),
            old_to_new_scoped: HashMap::new(),
            seen_entries: HashSet::new(),
        }
    }

    /// Returns all recorded symbol-mapping entries in insertion order.
    pub fn entries(&self) -> &[MappingEntry] {
        &self.entries
    }

    /// Computes an unkeyed SHA-256 integrity checksum to detect accidental file truncation or corruption.
    fn compute_integrity(&self) -> Result<String, MappingError> {
        let payload = IntegrityPayload {
            schema_version: self.schema_version,
            seed: self.seed,
            entries: &self.entries,
        };
        let bytes = serde_json::to_vec(&payload)?;
        let digest = Sha256::digest(&bytes);
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(hex)
    }

    fn rebuild_indices(&mut self) {
        self.old_to_new.clear();
        self.old_to_new_by_kind.clear();
        self.old_to_new_scoped.clear();
        self.seen_entries.clear();
        for e in &self.entries {
            let norm_file = e.file.replace('\\', "/");
            self.seen_entries.insert((
                e.old_name.clone(),
                e.new_name.clone(),
                e.kind,
                norm_file.clone(),
            ));
            self.old_to_new
                .entry(e.old_name.clone())
                .or_insert_with(|| e.new_name.clone());
            self.old_to_new_by_kind
                .entry((e.kind, e.old_name.clone()))
                .or_insert_with(|| e.new_name.clone());
            self.old_to_new_scoped
                .entry((norm_file, e.kind, e.old_name.clone()))
                .or_insert_with(|| e.new_name.clone());
        }
    }

    /// Updates the seed stored in this mapping (e.g. when `--apply-mapping` runs with a new `--seed`).
    pub fn set_seed(&mut self, seed: u64) {
        if self.seed != seed {
            self.seed = seed;
            self.sha256_integrity = None;
        }
    }

    fn mod_entry_original_file(entry: &MappingEntry) -> Option<String> {
        if entry.kind != SymbolKind::Mod {
            return None;
        }
        let norm = entry.file.replace('\\', "/");
        let suffix_file = format!("/{}.rs", entry.new_name);
        if let Some(prefix) = norm.strip_suffix(&suffix_file) {
            return Some(format!("{prefix}/{}.rs", entry.old_name));
        }
        if norm == format!("{}.rs", entry.new_name) {
            return Some(format!("{}.rs", entry.old_name));
        }
        let suffix_mod = format!("/{}/mod.rs", entry.new_name);
        if let Some(prefix) = norm.strip_suffix(&suffix_mod) {
            return Some(format!("{prefix}/{}/mod.rs", entry.old_name));
        }
        if norm == format!("{}/mod.rs", entry.new_name) {
            return Some(format!("{}/mod.rs", entry.old_name));
        }
        None
    }

    /// Removes mapping entries belonging to files no longer present in `active_files`
    /// while retaining prior `mod_obf`-renamed paths whose original module file is still active.
    pub fn prune_stale_files(&mut self, active_files: &HashSet<String>) {
        let mut effective_active: HashSet<String> =
            active_files.iter().map(|f| f.replace('\\', "/")).collect();
        for entry in &self.entries {
            if let Some(orig_file) = Self::mod_entry_original_file(entry) {
                if effective_active.contains(&orig_file) {
                    effective_active.insert(entry.file.replace('\\', "/"));
                }
            }
        }
        let before = self.entries.len();
        self.entries
            .retain(|e| effective_active.contains(&e.file.replace('\\', "/")));
        if self.entries.len() != before {
            self.rebuild_indices();
            self.sha256_integrity = None;
        }
    }

    /// Updates all recorded entries matching `old_file` (after `\` -> `/` normalization)
    /// to `new_file` and rebuilds lookup indices so path disambiguation remains valid after `mod_obf`.
    pub fn remap_file_path(&mut self, old_file: &str, new_file: &str) {
        let old_norm = old_file.replace('\\', "/");
        let new_norm = new_file.replace('\\', "/");
        let mut changed = false;
        for entry in &mut self.entries {
            if (entry.file == old_file || entry.file.replace('\\', "/") == old_norm)
                && entry.file != new_norm
            {
                entry.file = new_norm.clone();
                changed = true;
            }
        }
        if changed {
            self.rebuild_indices();
            self.sha256_integrity = None;
        }
    }

    /// Records a symbol rename mapping and invalidates any stale serialized checksum.
    pub fn record(
        &mut self,
        old_name: impl Into<String>,
        new_name: impl Into<String>,
        kind: SymbolKind,
        file: impl Into<String>,
        line: usize,
    ) {
        let old_name = old_name.into();
        let new_name = new_name.into();
        let file = file.into();
        let norm_file = file.replace('\\', "/");
        if self
            .seen_entries
            .insert((old_name.clone(), new_name.clone(), kind, norm_file.clone()))
        {
            self.old_to_new
                .entry(old_name.clone())
                .or_insert_with(|| new_name.clone());
            self.old_to_new_by_kind
                .entry((kind, old_name.clone()))
                .or_insert_with(|| new_name.clone());
            self.old_to_new_scoped
                .entry((norm_file, kind, old_name.clone()))
                .or_insert_with(|| new_name.clone());
            self.entries.push(MappingEntry {
                old_name,
                new_name,
                kind,
                file,
                line,
            });
            self.sha256_integrity = None;
        }
    }

    /// Serializes the mapping store to pretty JSON stamped with `sha256_integrity`.
    pub fn to_json(&self) -> Result<String, MappingError> {
        let mut with_integrity = self.clone();
        with_integrity.sha256_integrity = Some(self.compute_integrity()?);
        Ok(serde_json::to_string_pretty(&with_integrity)?)
    }

    /// Deserializes a mapping JSON string after verifying schema version and `sha256_integrity`.
    pub fn from_json(json: &str) -> Result<Self, MappingError> {
        let mut store: Self = serde_json::from_str(json)?;
        if store.schema_version != MAPPING_SCHEMA_VERSION {
            return Err(MappingError::UnsupportedSchemaVersion(store.schema_version));
        }
        let actual = store.compute_integrity()?;
        match store.sha256_integrity.as_ref() {
            Some(expected) if expected == &actual => {}
            Some(expected) => {
                return Err(MappingError::IntegrityMismatch {
                    expected: expected.clone(),
                    actual,
                });
            }
            None => {
                // Schema v1+ mappings must carry a valid `sha256_integrity` digest; rejecting
                // stripped checksums prevents silent corruption-check bypasses.
                return Err(MappingError::IntegrityMismatch {
                    expected: "<missing>".to_string(),
                    actual,
                });
            }
        }
        store.rebuild_indices();
        Ok(store)
    }

    /// Atomically writes the serialized mapping store to `path` (refusing symlinks, `0o600` on Unix).
    pub fn save_to_file(&self, path: &Path) -> Result<(), MappingError> {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => {
                std::fs::create_dir_all(p)?;
                p
            }
            _ => Path::new("."),
        };

        let json = self.to_json()?;
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(MappingError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to overwrite symlink mapping path '{}'",
                    path.display()
                ),
            )));
        }

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("obf-mapping.json");
        static MAPPING_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);

        let mut tmp_path = None;
        for _ in 0..64u32 {
            let seq = MAPPING_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let tmp_name = format!(".{file_name}.tmp-{}-{nanos}-{seq}", std::process::id(),);
            let candidate = parent.join(tmp_name);

            let open_res = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&candidate)
                }
                #[cfg(not(unix))]
                {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&candidate)
                }
            };

            match open_res {
                Ok(mut f) => {
                    use std::io::Write as _;
                    if let Err(err) = f.write_all(json.as_bytes()).and_then(|_| f.sync_all()) {
                        let _ = std::fs::remove_file(&candidate);
                        return Err(MappingError::Io(err));
                    }
                    tmp_path = Some(candidate);
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(MappingError::Io(err)),
            }
        }

        let tmp_path = tmp_path.ok_or_else(|| {
            MappingError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed to allocate unique temporary mapping file after 64 attempts",
            ))
        })?;

        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(MappingError::Io(err));
        }
        Ok(())
    }

    /// Reads and validates a mapping store from `path` on disk.
    pub fn load_from_file(path: &Path) -> Result<Self, MappingError> {
        let content = std::fs::read_to_string(path)?;
        Self::from_json(&content)
    }

    /// Look up a previously mapped `new_name` for incremental obfuscation (`--apply-mapping`).
    pub fn lookup_existing_new_name(&self, old_name: &str) -> Option<&str> {
        self.old_to_new.get(old_name).map(|s| s.as_str())
    }

    /// Look up a previously mapped `new_name` scoped by `(file, kind, old_name)`,
    /// checking remapped module filenames when `mod_obf` relocated the file, and
    /// falling back to same-`(kind, old_name)` matches when absent in that file.
    pub fn lookup_existing_new_name_scoped(
        &self,
        file: &str,
        kind: SymbolKind,
        old_name: &str,
    ) -> Option<&str> {
        let norm_file = file.replace('\\', "/");
        if let Some(found) =
            self.old_to_new_scoped
                .get(&(norm_file.clone(), kind, old_name.to_string()))
        {
            return Some(found.as_str());
        }

        if let Some(mod_base) = norm_file.strip_suffix("/mod.rs") {
            let (grandparent_dir, mod_dir_name) = mod_base
                .rsplit_once('/')
                .map(|(dir, leaf)| (Some(dir), leaf))
                .unwrap_or((None, mod_base));
            for entry in &self.entries {
                if entry.kind != SymbolKind::Mod || entry.old_name != mod_dir_name {
                    continue;
                }
                let expected_remapped = match grandparent_dir {
                    Some(dir) if !dir.is_empty() => format!("{dir}/{}/mod.rs", entry.new_name),
                    _ => format!("{}/mod.rs", entry.new_name),
                };
                if entry.file.replace('\\', "/") == expected_remapped {
                    if let Some(found) =
                        self.old_to_new_scoped
                            .get(&(expected_remapped, kind, old_name.to_string()))
                    {
                        return Some(found.as_str());
                    }
                }
            }
        } else if let Some(stem) = norm_file.strip_suffix(".rs").and_then(|s| {
            s.rsplit_once('/')
                .map(|(dir, leaf)| (Some(dir), leaf))
                .or(Some((None, s)))
        }) {
            let (parent_dir, file_stem) = stem;
            for entry in &self.entries {
                if entry.kind != SymbolKind::Mod || entry.old_name != file_stem {
                    continue;
                }
                let expected_remapped = match parent_dir {
                    Some(dir) if !dir.is_empty() => format!("{dir}/{}.rs", entry.new_name),
                    _ => format!("{}.rs", entry.new_name),
                };
                if entry.file.replace('\\', "/") == expected_remapped {
                    if let Some(found) =
                        self.old_to_new_scoped
                            .get(&(expected_remapped, kind, old_name.to_string()))
                    {
                        return Some(found.as_str());
                    }
                }
            }
        }

        self.old_to_new_by_kind
            .get(&(kind, old_name.to_string()))
            .map(|s| s.as_str())
    }

    /// Computes a checksum over `entries` to detect in-place mutations as well as length changes.
    pub fn entries_checksum(&self) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        self.entries.len().hash(&mut hasher);
        for entry in &self.entries {
            entry.hash(&mut hasher);
        }
        hasher.finish()
    }

    /// Restore obfuscated Rust identifiers in `input` (e.g. panic stack traces or logs)
    /// using a single-pass identifier tokenizer (`O(|input| + |entries|)`).
    ///
    /// Guarantees:
    /// - Word-boundary safe (never corrupts substrings inside English words, hex, or paths).
    /// - Single-pass (no cascading replacement when `a -> b` and `b -> c`).
    /// - Empty `new_name` entries are ignored (prevents DoS).
    /// - Multi-file collisions on the same `new_name` are disambiguated using file paths
    ///   appearing on the current or immediately following backtrace line, or annotated as
    ///   `old_a /* or: old_b */` when still ambiguous.
    pub fn restore_text(&self, input: &str) -> String {
        if self.entries.is_empty() || input.is_empty() {
            return input.to_string();
        }

        let mut new_to_entries: HashMap<&str, Vec<&MappingEntry>> = HashMap::new();
        for entry in &self.entries {
            if entry.new_name.is_empty() {
                continue;
            }
            new_to_entries
                .entry(entry.new_name.as_str())
                .or_default()
                .push(entry);
        }

        if new_to_entries.is_empty() {
            return input.to_string();
        }

        let mut mod_file_aliases: HashMap<String, Vec<String>> = HashMap::new();
        for entry in &self.entries {
            if let Some(orig_file) = Self::mod_entry_original_file(entry) {
                let norm = entry.file.replace('\\', "/");
                if orig_file != norm {
                    mod_file_aliases
                        .entry(norm.clone())
                        .or_default()
                        .push(orig_file.clone());
                    mod_file_aliases.entry(orig_file).or_default().push(norm);
                }
            }
        }

        let lines: Vec<&str> = input.split_inclusive('\n').collect();
        let mut output = String::with_capacity(input.len());
        let mut str_state = StringState::None;

        for (line_idx, line) in lines.iter().enumerate() {
            let remaining = &lines[line_idx + 1..];
            restore_line(
                line,
                remaining,
                &mut str_state,
                &new_to_entries,
                &mod_file_aliases,
                &mut output,
            );
        }

        output
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn line_mentions_full_file(line: &str, entry_file: &str) -> bool {
    if entry_file.is_empty() {
        return false;
    }
    let norm = entry_file.replace('\\', "/");
    line.contains(&norm) || line.contains(entry_file)
}

fn line_mentions_file_name(line: &str, entry_file: &str) -> bool {
    if entry_file.is_empty() {
        return false;
    }
    let norm = entry_file.replace('\\', "/");
    if let Some(file_name) = Path::new(&norm).file_name().and_then(|s| s.to_str()) {
        if !file_name.is_empty() && line.contains(file_name) {
            return true;
        }
    }
    false
}

fn entry_matches_line_full(
    entry_file: &str,
    cur_line: &str,
    next_line: &str,
    mod_aliases: &HashMap<String, Vec<String>>,
) -> bool {
    if line_mentions_full_file(cur_line, entry_file)
        || line_mentions_full_file(next_line, entry_file)
    {
        return true;
    }
    let norm = entry_file.replace('\\', "/");
    mod_aliases.get(&norm).is_some_and(|aliases| {
        aliases
            .iter()
            .any(|a| line_mentions_full_file(cur_line, a) || line_mentions_full_file(next_line, a))
    })
}

fn entry_matches_line_name(
    entry_file: &str,
    cur_line: &str,
    next_line: &str,
    mod_aliases: &HashMap<String, Vec<String>>,
) -> bool {
    if line_mentions_file_name(cur_line, entry_file)
        || line_mentions_file_name(next_line, entry_file)
    {
        return true;
    }
    let norm = entry_file.replace('\\', "/");
    mod_aliases.get(&norm).is_some_and(|aliases| {
        aliases
            .iter()
            .any(|a| line_mentions_file_name(cur_line, a) || line_mentions_file_name(next_line, a))
    })
}

fn resolve_replacement(
    candidates: &[&MappingEntry],
    cur_line: &str,
    next_line: &str,
    mod_aliases: &HashMap<String, Vec<String>>,
) -> String {
    let mut unique_olds: Vec<&str> = Vec::new();
    for c in candidates {
        if !unique_olds.contains(&c.old_name.as_str()) {
            unique_olds.push(c.old_name.as_str());
        }
    }
    if unique_olds.len() == 1 {
        return unique_olds[0].to_string();
    }

    // Disambiguate using full/normalized file path (or its mod_obf alias) on current or next line
    // first; only fall back to basename when no candidate matched by full path.
    let mut file_matched: Vec<&str> = Vec::new();
    for c in candidates {
        if entry_matches_line_full(&c.file, cur_line, next_line, mod_aliases)
            && !file_matched.contains(&c.old_name.as_str())
        {
            file_matched.push(c.old_name.as_str());
        }
    }
    if file_matched.is_empty() {
        for c in candidates {
            if entry_matches_line_name(&c.file, cur_line, next_line, mod_aliases)
                && !file_matched.contains(&c.old_name.as_str())
            {
                file_matched.push(c.old_name.as_str());
            }
        }
    }
    if file_matched.len() == 1 {
        return file_matched[0].to_string();
    }

    let mut ambiguous = if file_matched.is_empty() {
        unique_olds
    } else {
        file_matched
    };
    ambiguous.sort_unstable();
    format!("{} /* or: {} */", ambiguous[0], ambiguous[1..].join(", "))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StringState {
    None,
    Quoted,
    Raw(usize),
}

fn find_quoted_string_end(bytes: &[u8], mut p: usize) -> Option<usize> {
    let len = bytes.len();
    while p < len {
        if bytes[p] == b'\\' {
            p = (p + 2).min(len);
        } else if bytes[p] == b'"' {
            return Some(p + 1);
        } else {
            p += 1;
        }
    }
    None
}

fn has_closing_quoted_in_remaining(remaining: &[&str]) -> bool {
    let mut escaped = false;
    for rem in remaining {
        for &b in rem.as_bytes() {
            if escaped {
                escaped = false;
                continue;
            }
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                return true;
            }
        }
        escaped = false;
    }
    false
}

fn find_raw_string_end(bytes: &[u8], mut q: usize, hashes: usize) -> Option<usize> {
    let len = bytes.len();
    while q < len {
        if bytes[q] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && q + 1 + matched < len && bytes[q + 1 + matched] == b'#' {
                matched += 1;
            }
            if matched == hashes {
                return Some(q + 1 + hashes);
            }
        }
        q += 1;
    }
    None
}

fn has_closing_raw_in_remaining(hashes: usize, remaining: &[&str]) -> bool {
    remaining
        .iter()
        .any(|rem| find_raw_string_end(rem.as_bytes(), 0, hashes).is_some())
}

fn try_consume_raw_string(
    bytes: &[u8],
    start: usize,
    remaining: &[&str],
) -> Option<(usize, StringState)> {
    let len = bytes.len();
    let mut p = if bytes[start] == b'r' {
        start + 1
    } else if (bytes[start] == b'b' || bytes[start] == b'c')
        && start + 1 < len
        && bytes[start + 1] == b'r'
    {
        start + 2
    } else {
        return None;
    };
    let mut hashes = 0usize;
    while p < len && bytes[p] == b'#' {
        hashes += 1;
        p += 1;
    }
    if p >= len || bytes[p] != b'"' {
        return None;
    }
    if let Some(end) = find_raw_string_end(bytes, p + 1, hashes) {
        Some((end, StringState::None))
    } else if has_closing_raw_in_remaining(hashes, remaining) {
        Some((len, StringState::Raw(hashes)))
    } else {
        Some((p + 1, StringState::None))
    }
}

fn try_consume_quoted_string(
    bytes: &[u8],
    start: usize,
    remaining: &[&str],
) -> Option<(usize, StringState)> {
    let len = bytes.len();
    let quote_pos = if bytes[start] == b'"' {
        start
    } else if (bytes[start] == b'b' || bytes[start] == b'c')
        && start + 1 < len
        && bytes[start + 1] == b'"'
    {
        start + 1
    } else {
        return None;
    };
    if let Some(end) = find_quoted_string_end(bytes, quote_pos + 1) {
        Some((end, StringState::None))
    } else if has_closing_quoted_in_remaining(remaining) {
        Some((len, StringState::Quoted))
    } else {
        Some((quote_pos + 1, StringState::None))
    }
}

fn try_consume_char_lit(line: &str, bytes: &[u8], quote_pos: usize) -> Option<usize> {
    let len = bytes.len();
    if quote_pos >= len || bytes[quote_pos] != b'\'' || quote_pos + 2 >= len {
        return None;
    }
    if bytes[quote_pos + 1] == b'\\' {
        let esc = bytes[quote_pos + 2];
        if matches!(esc, b'n' | b'r' | b't' | b'\\' | b'\'' | b'"' | b'0')
            && quote_pos + 3 < len
            && bytes[quote_pos + 3] == b'\''
        {
            return Some(quote_pos + 4);
        }
        if esc == b'x'
            && quote_pos + 5 < len
            && bytes[quote_pos + 3].is_ascii_hexdigit()
            && bytes[quote_pos + 4].is_ascii_hexdigit()
            && bytes[quote_pos + 5] == b'\''
        {
            return Some(quote_pos + 6);
        }
        if esc == b'u' && quote_pos + 4 < len && bytes[quote_pos + 3] == b'{' {
            let mut p = quote_pos + 4;
            let mut hex_count = 0usize;
            while p < len && (bytes[p].is_ascii_hexdigit() || bytes[p] == b'_') {
                if bytes[p].is_ascii_hexdigit() {
                    hex_count += 1;
                }
                p += 1;
            }
            if (1..=6).contains(&hex_count)
                && p + 1 < len
                && bytes[p] == b'}'
                && bytes[p + 1] == b'\''
            {
                return Some(p + 2);
            }
        }
        return None;
    }
    let ch = line[quote_pos + 1..].chars().next()?;
    if ch == '\'' || ch == '\\' || ch == '\n' || ch == '\r' {
        return None;
    }
    let close_pos = quote_pos + 1 + ch.len_utf8();
    if close_pos < len && bytes[close_pos] == b'\'' {
        Some(close_pos + 1)
    } else {
        None
    }
}

fn restore_line(
    line: &str,
    remaining: &[&str],
    state: &mut StringState,
    map: &HashMap<&str, Vec<&MappingEntry>>,
    mod_aliases: &HashMap<String, Vec<String>>,
    out: &mut String,
) {
    let next_line = remaining.first().copied().unwrap_or("");
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    match *state {
        StringState::None => {}
        StringState::Quoted => {
            if let Some(end) = find_quoted_string_end(bytes, 0) {
                out.push_str(&line[0..end]);
                *state = StringState::None;
                i = end;
            } else {
                out.push_str(line);
                return;
            }
        }
        StringState::Raw(hashes) => {
            if let Some(end) = find_raw_string_end(bytes, 0, hashes) {
                out.push_str(&line[0..end]);
                *state = StringState::None;
                i = end;
            } else {
                out.push_str(line);
                return;
            }
        }
    }

    while i < len {
        if let Some((end, next_state)) = try_consume_raw_string(bytes, i, remaining) {
            out.push_str(&line[i..end]);
            *state = next_state;
            i = end;
        } else if let Some((end, next_state)) = try_consume_quoted_string(bytes, i, remaining) {
            out.push_str(&line[i..end]);
            *state = next_state;
            i = end;
        } else if let Some(end) = (bytes[i] == b'b')
            .then(|| try_consume_char_lit(line, bytes, i + 1))
            .flatten()
        {
            out.push_str(&line[i..end]);
            i = end;
        } else if let Some(end) = try_consume_char_lit(line, bytes, i) {
            out.push_str(&line[i..end]);
            i = end;
        } else if bytes[i] == b'\''
            && i + 1 < len
            && is_ident_start(bytes[i + 1])
            && !(i + 2 < len && bytes[i + 2] == b'\'')
        {
            // Preserve Rust lifetimes (e.g. `'a`, `'static`).
            let start = i;
            i += 2;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            out.push_str(&line[start..i]);
        } else if bytes[i] == b'r'
            && i + 2 < len
            && bytes[i + 1] == b'#'
            && is_ident_start(bytes[i + 2])
        {
            // Preserve raw identifiers (`r#match`, `r#type`, etc.) verbatim so `r` is never split.
            let start = i;
            i += 3;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            out.push_str(&line[start..i]);
        } else if is_ident_start(bytes[i]) {
            let start = i;
            i += 1;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            let ident = &line[start..i];
            if let Some(candidates) = map.get(ident) {
                let replacement = resolve_replacement(candidates, line, next_line, mod_aliases);
                out.push_str(&replacement);
            } else {
                out.push_str(ident);
            }
        } else if bytes[i].is_ascii_digit() {
            // Keep numeric literals (e.g. `0xab`, `1a`, `0b1010`, `42u64`) intact so hex/suffix
            // letters are never mistaken for standalone Rust identifiers.
            let start = i;
            i += 1;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            out.push_str(&line[start..i]);
        } else {
            let start = i;
            i += 1;
            while i < len
                && !is_ident_start(bytes[i])
                && !bytes[i].is_ascii_digit()
                && bytes[i] != b'\''
                && bytes[i] != b'"'
            {
                i += 1;
            }
            out.push_str(&line[start..i]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_record_and_json_roundtrip() {
        let mut store = MappingStore::new(123456);
        store.record(
            "calculate_checksum",
            "_obf_a1b2",
            SymbolKind::Fn,
            "src/lib.rs",
            12,
        );
        store.record(
            "InternalState",
            "_obf_c3d4",
            SymbolKind::Struct,
            "src/lib.rs",
            4,
        );

        let json = store.to_json().unwrap();
        assert!(json.contains("\"old_name\": \"calculate_checksum\""));
        assert!(json.contains("\"new_name\": \"_obf_a1b2\""));
        assert!(json.contains("\"kind\": \"fn\""));
        assert!(json.contains("\"schema_version\": 1"));
        assert!(json.contains("\"sha256_integrity\""));

        let decoded = MappingStore::from_json(&json).unwrap();
        assert_eq!(decoded.seed, store.seed);
        assert_eq!(decoded.entries(), store.entries());
    }

    #[test]
    fn test_from_json_detects_tampering() {
        let mut store = MappingStore::new(42);
        store.record("secret_fn", "_obf_1111", SymbolKind::Fn, "src/lib.rs", 1);
        let json = store.to_json().unwrap();
        let tampered = json.replace("secret_fn", "public_fn");
        let err = MappingStore::from_json(&tampered).unwrap_err();
        assert!(matches!(err, MappingError::IntegrityMismatch { .. }));
    }

    #[test]
    fn test_restore_stack_trace_replaces_obfuscated_identifiers() {
        let mut store = MappingStore::new(777);
        store.record(
            "process_payment",
            "_obf_9f8e7d",
            SymbolKind::Fn,
            "src/payment.rs",
            45,
        );
        store.record(
            "validate_card",
            "_obf_1a2b3c",
            SymbolKind::Fn,
            "src/payment.rs",
            18,
        );

        let panic_log = "\
thread 'main' panicked at 'invalid checksum', src/payment.rs:22:9
stack backtrace:
   0: sample_app::_obf_1a2b3c
             at ./src/payment.rs:22:9
   1: sample_app::_obf_9f8e7d
             at ./src/payment.rs:48:5";

        let restored = store.restore_text(panic_log);
        assert!(restored.contains("sample_app::validate_card"));
        assert!(restored.contains("sample_app::process_payment"));
        assert!(!restored.contains("_obf_1a2b3c"));
        assert!(!restored.contains("_obf_9f8e7d"));
    }

    #[test]
    fn test_restore_text_word_boundary_and_no_cascading_corruption() {
        let mut store = MappingStore::new(99);
        // Overlapping names & swap cycle: `a -> b` and `b -> a`
        store.record("orig_a", "a", SymbolKind::Fn, "src/lib.rs", 1);
        store.record("orig_ab", "ab", SymbolKind::Fn, "src/lib.rs", 2);
        store.record("first", "second", SymbolKind::Fn, "src/lib.rs", 3);
        store.record("second", "first", SymbolKind::Fn, "src/lib.rs", 4);
        // Empty new_name must be safely ignored (no DoS)
        store.record("empty_target", "", SymbolKind::Var, "src/lib.rs", 5);

        let input = "alpha a ab first second abort";
        let restored = store.restore_text(input);
        assert_eq!(restored, "alpha orig_a orig_ab second first abort");
    }

    #[test]
    fn test_restore_text_multi_file_disambiguation_and_ambiguity() {
        let mut store = MappingStore::new(101);
        store.record(
            "parse_header",
            "handle_item",
            SymbolKind::Fn,
            "src/net.rs",
            10,
        );
        store.record(
            "verify_sig",
            "handle_item",
            SymbolKind::Fn,
            "src/crypto.rs",
            20,
        );

        let backtrace = "\
   0: app::handle_item
             at ./src/crypto.rs:24:5
   1: app::handle_item
             at ./src/net.rs:14:9
   2: app::handle_item";

        let restored = store.restore_text(backtrace);
        let lines: Vec<&str> = restored.lines().collect();
        assert!(lines[0].contains("app::verify_sig"), "line 0: {}", lines[0]);
        assert!(
            lines[2].contains("app::parse_header"),
            "line 2: {}",
            lines[2]
        );
        assert!(
            lines[4].contains("parse_header /* or: verify_sig */"),
            "line 4: {}",
            lines[4]
        );
    }

    #[test]
    fn test_entries_checksum_detects_in_place_entry_mutation() {
        let mut store = MappingStore::new(42);
        store.record("alpha", "_obf_1111", SymbolKind::Fn, "src/lib.rs", 10);
        store.record("beta", "_obf_2222", SymbolKind::Var, "src/lib.rs", 20);
        let before = store.entries_checksum();

        // Replace new_name in place without changing entries.len()
        store.entries[0].new_name = "_obf_9999".to_string();
        assert_eq!(store.entries().len(), 2);
        assert_ne!(store.entries_checksum(), before);
    }

    #[cfg(unix)]
    #[test]
    fn test_save_to_file_sets_0600_permissions() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("rusob-map-perm-{}", std::process::id()));
        let path = dir.join("obf-mapping.json");
        let mut store = MappingStore::new(7);
        store.record("secret", "_obf_7777", SymbolKind::Fn, "src/lib.rs", 1);
        store.save_to_file(&path).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let loaded = MappingStore::load_from_file(&path).unwrap();
        assert_eq!(loaded.entries(), store.entries());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_p1_restore_preserves_hex_and_numeric_literals_and_rejects_stripped_integrity() {
        let mut store = MappingStore::new(99);
        store.record("orig_xab", "xab", SymbolKind::Fn, "src/lib.rs", 1);
        store.record("orig_a", "a", SymbolKind::Var, "src/lib.rs", 2);

        let text = "addr=0xab val=1a call=xab() var=a";
        let restored = store.restore_text(text);
        assert_eq!(restored, "addr=0xab val=1a call=orig_xab() var=orig_a");

        // Stripping sha256_integrity from schema v1 JSON must be rejected.
        let json = store.to_json().unwrap();
        let mut val: serde_json::Value = serde_json::from_str(&json).unwrap();
        val.as_object_mut().unwrap().remove("sha256_integrity");
        let stripped = serde_json::to_string(&val).unwrap();
        assert!(
            MappingStore::from_json(&stripped).is_err(),
            "schema v1 mapping without sha256_integrity must be rejected"
        );
    }

    #[test]
    fn test_roundtrip_eq_and_mod_rs_disambiguation_and_lifetimes_raw_idents() {
        let mut store = MappingStore::new(77);
        store.record("auth_init", "a", SymbolKind::Fn, "src/auth/mod.rs", 10);
        store.record("net_init", "a", SymbolKind::Fn, "src/net/mod.rs", 20);
        store.record("raw_helper", "r", SymbolKind::Fn, "src/lib.rs", 30);

        let decoded = MappingStore::from_json(&store.to_json().unwrap()).unwrap();
        assert_eq!(decoded, store);

        let trace = "\
   0: crate::a<'a>()
             at ./src/net/mod.rs:22:1
   1: fn r#match(x: &'a str) -> r#type { a() }
             at ./src/auth/mod.rs:12:3";
        let restored = decoded.restore_text(trace);
        assert!(restored.contains("crate::net_init<'a>()"), "{restored}");
        assert!(
            restored.contains("fn r#match(x: &'a str) -> r#type { auth_init() }"),
            "{restored}"
        );
    }

    #[test]
    fn test_remap_file_path_and_scoped_lookup() {
        let mut store = MappingStore::new(55);
        store.record("init", "_obf_net_init", SymbolKind::Fn, "src/net.rs", 5);
        store.record("init", "_obf_auth_init", SymbolKind::Fn, "src/auth.rs", 8);
        store.record("init", "_obf_init_ty", SymbolKind::Struct, "src/cfg.rs", 2);

        // Distinct files and kinds resolve accurately without cross-kind pollution.
        assert_eq!(
            store.lookup_existing_new_name_scoped("src\\auth.rs", SymbolKind::Fn, "init"),
            Some("_obf_auth_init")
        );
        assert_eq!(
            store.lookup_existing_new_name_scoped("src/cfg.rs", SymbolKind::Struct, "init"),
            Some("_obf_init_ty")
        );
        // Same-kind fallback never pulls Struct mapping for Var.
        assert_eq!(
            store.lookup_existing_new_name_scoped("src/other.rs", SymbolKind::Var, "init"),
            None
        );

        // Remapping a module file updates existing entry paths and keeps restore_text working.
        store.remap_file_path("src/auth.rs", "src/m9a2.rs");
        store.record("auth", "m9a2", SymbolKind::Mod, "src/m9a2.rs", 1);
        assert_eq!(
            store.lookup_existing_new_name_scoped("src/auth.rs", SymbolKind::Fn, "init"),
            Some("_obf_auth_init")
        );

        let mut colliding = MappingStore::new(56);
        colliding.record("auth_step", "_obf_dup", SymbolKind::Fn, "src/auth.rs", 10);
        colliding.record("net_step", "_obf_dup", SymbolKind::Fn, "src/net.rs", 20);
        colliding.remap_file_path("src/auth.rs", "src/m_auth.rs");
        let trace = "   0: app::_obf_dup\n             at ./src/m_auth.rs:12:1";
        let restored = colliding.restore_text(trace);
        assert!(restored.contains("app::auth_step"), "{restored}");
    }

    #[test]
    fn test_restore_preserves_char_raw_byte_strings_and_mapping_dedup_pruning() {
        let mut store = MappingStore::new(111);
        store.record("newline_fn", "n", SymbolKind::Fn, "src/lib.rs", 1);
        store.record("unicode_fn", "u", SymbolKind::Fn, "src/lib.rs", 2);
        store.record("hex_fn", "x", SymbolKind::Fn, "src/lib.rs", 3);
        store.record("raw_fn", "r", SymbolKind::Fn, "src/lib.rs", 4);
        store.record("byte_fn", "b", SymbolKind::Fn, "src/lib.rs", 5);
        store.record("cstr_fn", "c", SymbolKind::Fn, "src/lib.rs", 6);

        let src_like = r##"let s = '\n'; let h = '\x41'; let u = '\u{1234}'; let bc = b'x'; let bn = b'\n'; let rs = r#"r b n"#; let rs2 = r"r"; let bs = b"b"; let cs = c"c"; n(); r(); b(); c();"##;
        let restored = store.restore_text(src_like);
        assert!(
            restored.contains(r"'\n'"),
            "must preserve newline char: {restored}"
        );
        assert!(
            restored.contains(r"'\x41'"),
            "must preserve hex char: {restored}"
        );
        assert!(
            restored.contains(r"'\u{1234}'"),
            "must preserve unicode char: {restored}"
        );
        assert!(
            restored.contains("b'x'") && restored.contains(r"b'\n'"),
            "must preserve byte chars: {restored}"
        );
        assert!(
            restored.contains(r##"r#"r b n"#"##) && restored.contains(r#"r"r""#),
            "must preserve raw strings: {restored}"
        );
        assert!(
            restored.contains(r#"b"b""#) && restored.contains(r#"c"c""#),
            "must preserve byte/c strings: {restored}"
        );
        assert!(
            restored.contains("newline_fn(); raw_fn(); byte_fn(); cstr_fn();"),
            "{restored}"
        );

        // Distinct old_name / kind sharing `(new_name, file)` must both be recorded.
        let mut dedup = MappingStore::new(10);
        dedup.record("old_alpha", "_obf_shared", SymbolKind::Fn, "src/a.rs", 1);
        dedup.record("old_beta", "_obf_shared", SymbolKind::Struct, "src/a.rs", 2);
        assert_eq!(dedup.entries().len(), 2);

        // `set_seed` + `prune_stale_files` updates seed and drops deleted files while keeping mod_obf aliases.
        dedup.record("auth", "m9a2", SymbolKind::Mod, "src/m9a2.rs", 1);
        dedup.record("auth_helper", "dup_fn", SymbolKind::Fn, "src/m9a2.rs", 5);
        dedup.record("dead_sym", "_obf_dead", SymbolKind::Fn, "src/deleted.rs", 9);
        dedup.set_seed(999);
        assert_eq!(dedup.seed, 999);
        dedup.prune_stale_files(&HashSet::from([
            "src/a.rs".to_string(),
            "src/auth.rs".to_string(),
        ]));
        assert!(!dedup.entries().iter().any(|e| e.file == "src/deleted.rs"));
        assert!(dedup.entries().iter().any(|e| e.file == "src/m9a2.rs"));

        // `mod_obf` Mod alias lets original-path traces disambiguate even when `entry.file` is remapped.
        dedup.record("net_helper", "dup_fn", SymbolKind::Fn, "src/net.rs", 7);
        let trace_orig_path = "   0: app::dup_fn\n             at ./src/auth.rs:5:1";
        let restored_alias = dedup.restore_text(trace_orig_path);
        assert!(
            restored_alias.contains("app::auth_helper"),
            "expected Mod alias disambiguation via src/auth.rs -> src/m9a2.rs: {restored_alias}"
        );
    }

    #[test]
    fn test_restore_multiline_strings_and_mod_rs_scoped_lookup() {
        let mut store = MappingStore::new(123);
        store.record("real_fn", "a", SymbolKind::Fn, "src/lib.rs", 1);
        store.record(
            "auth_step",
            "_obf_auth",
            SymbolKind::Fn,
            "src/m_auth/mod.rs",
            5,
        );
        store.record("auth", "m_auth", SymbolKind::Mod, "src/m_auth/mod.rs", 1);

        assert_eq!(
            store.lookup_existing_new_name_scoped("src/auth/mod.rs", SymbolKind::Fn, "auth_step"),
            Some("_obf_auth")
        );

        let src = "let q = \"prefix a\nmiddle a\";\nlet r = r#\"raw a\nmore a\"#;\nlet ok = a();\nlet stray = \"unclosed\na();";
        let restored = store.restore_text(src);
        assert!(restored.contains("\"prefix a\nmiddle a\""), "{restored}");
        assert!(restored.contains("r#\"raw a\nmore a\"#"), "{restored}");
        assert!(restored.contains("let ok = real_fn();"), "{restored}");
        assert!(restored.contains("\nreal_fn();"), "{restored}");
    }

    #[cfg(unix)]
    #[test]
    fn test_save_to_file_rejects_symlink_destination() {
        let dir = std::env::temp_dir().join(format!("rusob-map-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.json");
        let link = dir.join("link.json");
        std::fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let store = MappingStore::new(1);
        assert!(store.save_to_file(&link).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
