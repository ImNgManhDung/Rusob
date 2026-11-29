use anyhow::{bail, Result};
use obf_artifact_scanner::ArtifactAuditReport;
use std::path::Path;

/// Fails with an actionable error when `fail_on_secrets` is enabled and secrets were found.
pub fn check_secret_gate(
    input: &Path,
    report: &ArtifactAuditReport,
    fail_on_secrets: bool,
) -> Result<()> {
    if fail_on_secrets && !report.secrets.is_empty() {
        bail!(
            "Detected {} potential secret(s) in {}",
            report.secrets.len(),
            input.display()
        );
    }
    Ok(())
}
