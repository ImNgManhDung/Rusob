use crate::fs_util::require_existing_path;
use crate::ui::Reporter;
use anyhow::{bail, Result};
use obf_validator::run_cargo_validation;
use std::path::Path;

pub fn execute(project_path: &Path, test: bool) -> Result<()> {
    require_existing_path(project_path, "Project path")?;
    if !project_path.join("Cargo.toml").is_file() {
        bail!("Cargo.toml not found in {}", project_path.display());
    }
    run_cargo_validation(project_path, test)?;
    Reporter::stdout().info(format!(
        "validation succeeded for {}",
        project_path.display()
    ));
    Ok(())
}
