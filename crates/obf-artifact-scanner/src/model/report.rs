use crate::error::ScannerError;
use crate::model::artifact::ArtifactEntry;
use crate::model::secret::{SecretFinding, SkippedFile, SuppressedSecretFinding};
use serde::{Deserialize, Serialize};

/// Current schema version of [`ArtifactAuditReport`].
pub const REPORT_SCHEMA_VERSION: u32 = 2;

/// Legacy reports serialized before `schema_version` was introduced are treated as v1.
fn legacy_report_schema_version() -> u32 {
    1
}

/// Complete L1 artifact audit report for a scanned project root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactAuditReport {
    #[serde(default = "legacy_report_schema_version")]
    pub schema_version: u32,
    pub scanned_files: usize,
    pub entries: Vec<ArtifactEntry>,
    pub secrets: Vec<SecretFinding>,
    #[serde(default)]
    pub skipped_files: Vec<SkippedFile>,
    #[serde(default)]
    pub suppressed_secrets: Vec<SuppressedSecretFinding>,
    pub stripped_paths: Vec<String>,
}

impl Default for ArtifactAuditReport {
    fn default() -> Self {
        Self {
            schema_version: REPORT_SCHEMA_VERSION,
            scanned_files: 0,
            entries: Vec::new(),
            secrets: Vec::new(),
            skipped_files: Vec::new(),
            suppressed_secrets: Vec::new(),
            stripped_paths: Vec::new(),
        }
    }
}

impl ArtifactAuditReport {
    /// Serializes this audit report as pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, ScannerError> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}
