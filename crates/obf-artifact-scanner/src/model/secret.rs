use serde::{Deserialize, Serialize};

pub const MAX_SCAN_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const BASELINE_SCHEMA_VERSION: u32 = 1;

/// A redacted secret finding detected inside a project file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    pub rel_path: String,
    pub line: usize,
    pub rule_id: String,
    pub summary: String,
}

/// Reason why a file could not be fully scanned as UTF-8 text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SkipReason {
    TooLarge {
        bytes: u64,
        limit: u64,
    },
    /// Known non-sensitive static binary asset (e.g., images, fonts) eligible for `public_allowlist`.
    SafeBinaryAsset,
    /// Opaque binary or NUL-containing file (e.g., databases, archives, UTF-16, unknown binary).
    BinaryContent,
    NotUtf8,
    DebugSymbol,
    ReadError {
        message: String,
    },
}

impl SkipReason {
    /// Returns `true` when this skip reason represents an unverified/risky file that must not
    /// be staged into `dist` as `Public`.
    ///
    /// Only [`SkipReason::SafeBinaryAsset`] (images/fonts explicitly allowlisted) may enter `dist`.
    pub fn blocks_dist(&self) -> bool {
        !matches!(self, SkipReason::SafeBinaryAsset)
    }
}

/// Record of a file skipped (or only partially scanned) during secret scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedFile {
    pub rel_path: String,
    pub reason: SkipReason,
}

/// Why a detected secret finding was suppressed instead of failing the audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SuppressionReason {
    InlineIgnore { rule_id: String },
    Baseline,
    PathRule { pattern: String },
}

/// Auditable record of a suppressed secret finding (redacted; never contains raw secret value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressedSecretFinding {
    pub rel_path: String,
    pub line: usize,
    pub rule_id: String,
    pub summary: String,
    pub reason: SuppressionReason,
}

/// Detailed result of scanning a single file for secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileSecretScanOutcome {
    pub findings: Vec<SecretFinding>,
    pub suppressed: Vec<SuppressedSecretFinding>,
    pub skipped: Option<SkippedFile>,
}

/// Single salted-hash entry inside a [`SecretBaseline`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub rule_id: String,
    pub rel_path: String,
    pub fingerprint: String,
}

/// Salted-hash secret baseline file (never stores raw secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretBaseline {
    pub schema_version: u32,
    pub salt: String,
    #[serde(default)]
    pub entries: Vec<BaselineEntry>,
}

impl SecretBaseline {
    /// Creates an empty baseline with a caller-supplied deterministic salt.
    pub fn new(salt: impl Into<String>) -> Self {
        Self {
            schema_version: BASELINE_SCHEMA_VERSION,
            salt: salt.into(),
            entries: Vec::new(),
        }
    }
}
