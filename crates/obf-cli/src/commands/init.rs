use crate::fs_util::write_file_creating_dirs;
use crate::ui::Reporter;
use anyhow::{bail, Result};
use std::path::Path;

pub fn execute(output: &Path, force: bool) -> Result<()> {
    if output.exists() && !force {
        bail!(
            "Config file already exists at {} (pass `--force` to overwrite)",
            output.display()
        );
    }
    let template = include_str!("../../../../obfuscator.example.toml");
    write_file_creating_dirs(output, template)?;
    Reporter::stdout().info(format!("template config written to {}", output.display()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use obf_config::{CliOverrides, ObfConfig};

    #[test]
    fn test_example_toml_template_parses_with_nested_excludes() {
        let template = include_str!("../../../../obfuscator.example.toml");
        let cfg = ObfConfig::resolve(Some(template), &CliOverrides::default()).unwrap();
        assert!(cfg.general.exclude.contains(&"**/tests/**".to_string()));
        assert!(cfg.general.exclude.contains(&"**/benches/**".to_string()));
        assert!(cfg.general.exclude.contains(&"build.rs".to_string()));
        assert!(!cfg.virtualize.strict);
    }
}
