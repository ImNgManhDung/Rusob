use crate::fs_util::write_file_creating_dirs;
use crate::ui::Reporter;
use anyhow::{Context, Result};
use obf_mapping::MappingStore;
use std::io::Read;
use std::path::Path;

pub fn execute(mapping: &Path, input: &Path, output: Option<&Path>) -> Result<()> {
    let store = MappingStore::load_from_file(mapping)
        .with_context(|| format!("Failed to load mapping file {}", mapping.display()))?;
    let raw_log = if input == Path::new("-") {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("Failed to read input log from stdin")?;
        buf
    } else {
        std::fs::read_to_string(input)
            .with_context(|| format!("Failed to read input log {}", input.display()))?
    };
    let restored = store.restore_text(&raw_log);

    if let Some(out_file) = output {
        write_file_creating_dirs(out_file, &restored)?;
        Reporter::stderr().info(format!("restored log written to {}", out_file.display()));
    } else {
        Reporter::stdout().raw(&restored);
    }
    Ok(())
}
