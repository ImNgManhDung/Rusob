use crate::fs_util::{require_existing_path, write_file_creating_dirs};
use crate::ui::Reporter;
use anyhow::Result;
use obf_validator::run_benchmark_suite;
use std::path::Path;

pub fn execute(project_path: &Path, seed: u64, output: Option<&Path>) -> Result<()> {
    require_existing_path(project_path, "Project path")?;
    let tmp = tempfile::tempdir()?;
    let report = run_benchmark_suite(project_path, tmp.path(), seed)?;
    let md = report.to_markdown_table();
    Reporter::stdout().raw(&md);
    if let Some(out_file) = output {
        write_file_creating_dirs(out_file, &md)?;
        Reporter::stderr().info(format!(
            "benchmark markdown written to {}",
            out_file.display()
        ));
    }
    Ok(())
}
