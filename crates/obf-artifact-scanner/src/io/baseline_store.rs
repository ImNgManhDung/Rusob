use crate::error::ScannerError;
use crate::model::secret::{SecretBaseline, BASELINE_SCHEMA_VERSION};
use std::path::Path;

impl SecretBaseline {
    /// Loads and validates a JSON baseline file from disk.
    pub fn load(path: &Path) -> Result<Self, ScannerError> {
        let text = std::fs::read_to_string(path)?;
        let baseline: Self = serde_json::from_str(&text)?;
        if baseline.schema_version != BASELINE_SCHEMA_VERSION {
            return Err(ScannerError::InvalidBaseline(format!(
                "unsupported baseline schema_version {} (expected {})",
                baseline.schema_version, BASELINE_SCHEMA_VERSION
            )));
        }
        if baseline.salt.trim().is_empty() {
            return Err(ScannerError::InvalidBaseline(
                "baseline salt must not be empty".to_string(),
            ));
        }
        Ok(baseline)
    }

    /// Saves this baseline as pretty-printed JSON.
    pub fn save(&self, path: &Path) -> Result<(), ScannerError> {
        if self.salt.trim().is_empty() {
            return Err(ScannerError::InvalidBaseline(
                "baseline salt must not be empty".to_string(),
            ));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        Ok(())
    }
}
