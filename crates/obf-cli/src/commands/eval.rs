use crate::config_mapper::resolve_config;
use crate::fs_util::{require_existing_path, write_file_creating_dirs};
use crate::ui::Reporter;
use anyhow::Result;
use obf_config::CliOverrides;
use obf_evaluator::{evaluate_reconstruction_with_config, render_markdown_report_with_paths};
use std::path::Path;

pub fn execute(
    original: &Path,
    obfuscated: &Path,
    dist: Option<&Path>,
    config: Option<&Path>,
    output: Option<&Path>,
    json: Option<&Path>,
) -> Result<()> {
    require_existing_path(original, "Original path")?;
    require_existing_path(obfuscated, "Obfuscated path")?;
    if let Some(dist_path) = dist {
        require_existing_path(dist_path, "Dist bundle path")?;
    }

    let cfg = resolve_config(original, config, &CliOverrides::default())?;
    let metrics = evaluate_reconstruction_with_config(original, obfuscated, dist, &[], &cfg)?;
    let summary =
        render_markdown_report_with_paths(&metrics, Some(original), Some(obfuscated), dist);
    Reporter::stdout().raw(&summary);

    let mut err_log = Reporter::stderr();
    if let Some(out_path) = output {
        write_file_creating_dirs(out_path, &summary)?;
        err_log.info(format!(
            "evaluation report written to {}",
            out_path.display()
        ));
    }

    if let Some(json_path) = json {
        let payload = metrics.to_json_pretty()?;
        write_file_creating_dirs(json_path, payload)?;
        err_log.info(format!(
            "evaluation metrics written to {}",
            json_path.display()
        ));
    }

    if metrics.critical_failure {
        anyhow::bail!(
            "Evaluation detected critical security/artifact failure (leak_score={:.1}, secrets={}, parse_errors={})",
            metrics.leak_score,
            metrics.leaked_secrets,
            metrics.parse_errors
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use obf_evaluator::ReconstructionMetrics;

    #[test]
    fn test_eval_execute_writes_markdown_and_json_outputs() {
        let tmp = tempfile::tempdir().unwrap();
        let orig = tmp.path().join("orig");
        let obf = tmp.path().join("obf");
        let dist = tmp.path().join("dist");
        std::fs::create_dir_all(orig.join("src")).unwrap();
        std::fs::create_dir_all(obf.join("src")).unwrap();
        std::fs::create_dir_all(&dist).unwrap();

        std::fs::write(
            orig.join("src/lib.rs"),
            "pub fn api() {}\nfn internal_helper() {}\n",
        )
        .unwrap();
        std::fs::write(
            obf.join("src/lib.rs"),
            "pub fn api() {}\nfn _obf_1122() {}\n",
        )
        .unwrap();

        let md_out = tmp.path().join("reports/eval.md");
        let json_out = tmp.path().join("reports/metrics.json");

        execute(
            &orig,
            &obf,
            Some(&dist),
            None,
            Some(&md_out),
            Some(&json_out),
        )
        .unwrap();

        let md = std::fs::read_to_string(&md_out).unwrap();
        assert!(md.contains("# Anti-Reconstruction Evaluation Report"));
        assert!(md.contains("| Baseline AST Symbol Nodes | 2 |"));
        assert!(md.contains("| Release Dist Bundle AST Nodes | 0 |"));

        let raw_json = std::fs::read_to_string(&json_out).unwrap();
        let parsed: ReconstructionMetrics = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(parsed.baseline_nodes, 2);
        assert_eq!(parsed.obf_src_nodes, 2);
        assert_eq!(parsed.dist_bundle_nodes, 0);
        assert_eq!(parsed.symbol_recovery_pct, 50.0);
        assert_eq!(parsed.filtered_symbol_recovery_pct, 50.0);
    }

    #[test]
    fn test_eval_execute_errors_on_missing_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let err = execute(
            &tmp.path().join("missing_orig"),
            &tmp.path().join("missing_obf"),
            None,
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Original path does not exist"));
    }

    #[test]
    fn test_eval_loads_obfuscator_toml_public_allowlist() {
        let tmp = tempfile::tempdir().unwrap();
        let orig = tmp.path().join("orig");
        let obf = tmp.path().join("obf");
        let dist = tmp.path().join("dist");
        std::fs::create_dir_all(orig.join("src")).unwrap();
        std::fs::create_dir_all(obf.join("src")).unwrap();
        std::fs::create_dir_all(&dist).unwrap();

        std::fs::write(
            orig.join("obfuscator.toml"),
            "[artifacts]\npublic_allowlist = [\"README.md\"]\n",
        )
        .unwrap();
        std::fs::write(orig.join("src/lib.rs"), "pub fn api() {}\n").unwrap();
        std::fs::write(obf.join("src/lib.rs"), "pub fn api() {}\n").unwrap();
        std::fs::write(dist.join("README.md"), "# Public Release Notes\n").unwrap();

        let json_out = tmp.path().join("metrics.json");
        execute(&orig, &obf, Some(&dist), None, None, Some(&json_out)).unwrap();
        let parsed: ReconstructionMetrics =
            serde_json::from_str(&std::fs::read_to_string(&json_out).unwrap()).unwrap();
        assert_eq!(parsed.leaked_doc_files, 0);
        assert!(!parsed.critical_failure);
    }
}
