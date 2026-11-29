pub mod binary_audit;
pub mod decompiler_adapter;
pub mod graphify_adapter;
pub mod metrics;
pub mod report;

pub use report::{render_markdown_report, render_markdown_report_with_paths};

use binary_audit::{audit_binaries, derive_crate_markers_excluding, is_compiled_binary};
use decompiler_adapter::probe_decompiled_nodes;
use graphify_adapter::{
    extract_code_graph, extract_code_graph_excluding, extract_graph_with_syn_excluding,
};
use metrics::{
    compute_graph_metrics, compute_leak_score, compute_source_leak_metrics_excluding,
    count_leaked_doc_files, has_critical_private_artifact_with_config,
    has_prohibited_dist_artifact,
};
use obf_artifact_scanner::{
    normalize_comparable_path, scan_output_artifacts_excluding, SkipReason,
};
use obf_config::{LevelPreset, ObfConfig};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ReconstructionMetrics {
    pub baseline_nodes: usize,
    pub obf_src_nodes: usize,
    pub dist_bundle_nodes: usize,
    pub symbol_recovery_pct: f64,
    pub filtered_symbol_recovery_pct: f64,
    pub edge_recovery_pct: f64,
    #[serde(default)]
    pub file_recovery_pct: f64,
    #[serde(default)]
    pub baseline_string_literals: usize,
    #[serde(default)]
    pub leaked_string_literals: usize,
    #[serde(default)]
    pub string_leak_pct: f64,
    pub leaked_doc_files: usize,
    pub leaked_secrets: usize,
    pub binary_nm_leaks: usize,
    #[serde(default)]
    pub binary_obf_symbol_leaks: usize,
    pub binary_string_leaks: usize,
    #[serde(default)]
    pub leak_score: f64,
    #[serde(default)]
    pub parse_errors: usize,
    #[serde(default)]
    pub critical_failure: bool,
    pub decompiled_nodes: Option<usize>,
}

impl ReconstructionMetrics {
    pub fn to_json_pretty(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(self)
    }
}

/// Evaluates anti-reconstruction resistance across original, obfuscated, and release dist views
/// using default `Low` preset configuration.
pub fn evaluate_reconstruction(
    original_dir: &Path,
    obfuscated_dir: &Path,
    dist_dir: Option<&Path>,
    crate_markers: &[String],
) -> anyhow::Result<ReconstructionMetrics> {
    let default_cfg = ObfConfig::from_preset(LevelPreset::Low, Some(0));
    evaluate_reconstruction_with_config(
        original_dir,
        obfuscated_dir,
        dist_dir,
        crate_markers,
        &default_cfg,
    )
}

/// Evaluates anti-reconstruction resistance across original, obfuscated, and release dist views
/// using the caller's resolved `ObfConfig` (allowlist, ignore rules, custom manifests).
pub fn evaluate_reconstruction_with_config(
    original_dir: &Path,
    obfuscated_dir: &Path,
    dist_dir: Option<&Path>,
    crate_markers: &[String],
    cfg: &ObfConfig,
) -> anyhow::Result<ReconstructionMetrics> {
    let mut orig_excludes: Vec<&Path> = vec![obfuscated_dir];
    if let Some(dist) = dist_dir {
        orig_excludes.push(dist);
    }
    if let (Some(obf_parent), Some(orig_norm)) = (
        obfuscated_dir.parent(),
        Some(normalize_comparable_path(original_dir)),
    ) {
        let p_norm = normalize_comparable_path(obf_parent);
        if p_norm != orig_norm && p_norm.starts_with(&orig_norm) {
            // If obfuscated_dir sits inside a dedicated sibling parent (e.g. `rusob-protected/obf`),
            // keep baseline strictly limited to original sources.
            orig_excludes.push(obf_parent);
        }
    }

    let obf_excludes: Vec<&Path> = dist_dir.into_iter().collect();
    let mut orig_graph = extract_code_graph_excluding(original_dir, true, &orig_excludes)?;
    let mut obf_graph = extract_code_graph_excluding(obfuscated_dir, true, &obf_excludes)?;
    if orig_graph.used_graphify != obf_graph.used_graphify {
        // Ensure apples-to-apples engine parity: if only one side succeeded with graphify,
        // fall back to `syn` on both sides so node/edge schemas match.
        if orig_graph.used_graphify {
            orig_graph = extract_graph_with_syn_excluding(original_dir, true, &orig_excludes)?;
        }
        if obf_graph.used_graphify {
            obf_graph = extract_graph_with_syn_excluding(obfuscated_dir, true, &obf_excludes)?;
        }
    }
    let dist_graph = match dist_dir {
        Some(dist) => Some(extract_code_graph(dist, false)?),
        None => None,
    };

    let graph_metrics = compute_graph_metrics(&orig_graph, &obf_graph, dist_graph.as_ref());
    let source_leaks = compute_source_leak_metrics_excluding(
        original_dir,
        obfuscated_dir,
        &orig_excludes,
        &obf_excludes,
    );

    let obf_audit = scan_output_artifacts_excluding(obfuscated_dir, cfg, &obf_excludes)?;
    let dist_audit = match dist_dir {
        Some(dist) => Some(scan_output_artifacts_excluding(dist, cfg, &[])?),
        None => None,
    };

    let leaked_doc_files = count_leaked_doc_files(&obf_audit.entries)
        + dist_audit
            .as_ref()
            .map(|a| count_leaked_doc_files(&a.entries))
            .unwrap_or(0);
    let leaked_secrets =
        obf_audit.secrets.len() + dist_audit.as_ref().map(|a| a.secrets.len()).unwrap_or(0);

    let effective_markers = if crate_markers.is_empty() {
        derive_crate_markers_excluding(original_dir, &orig_excludes)
    } else {
        crate_markers.to_vec()
    };
    let bin_audit = audit_binaries(dist_dir, obfuscated_dir, &effective_markers);
    let decompiled_nodes = probe_decompiled_nodes(&bin_audit.inspected_binaries);
    let mut leak_score = compute_leak_score(
        graph_metrics.filtered_symbol_recovery_pct,
        graph_metrics.edge_recovery_pct,
        source_leaks.file_recovery_pct,
        source_leaks.string_leak_pct,
        leaked_doc_files,
        leaked_secrets,
        bin_audit.nm_leaks,
        bin_audit.obf_symbol_leaks,
        bin_audit.string_leaks,
    );

    let has_critical_private = has_critical_private_artifact_with_config(&obf_audit.entries, cfg)
        || dist_audit
            .as_ref()
            .is_some_and(|a| has_critical_private_artifact_with_config(&a.entries, cfg));
    let has_prohibited_dist = match (dist_dir, dist_audit.as_ref()) {
        (Some(dist), Some(audit)) => {
            has_prohibited_dist_artifact(&audit.entries)
                || audit.skipped_files.iter().any(|s| {
                    s.reason.blocks_dist()
                        && !(matches!(
                            s.reason,
                            SkipReason::BinaryContent | SkipReason::TooLarge { .. }
                        ) && is_compiled_binary(&dist.join(&s.rel_path)))
                })
        }
        _ => false,
    };
    let critical_failure = leaked_secrets > 0
        || source_leaks.parse_errors > 0
        || has_critical_private
        || has_prohibited_dist
        || bin_audit.unparseable_binaries > 0;
    if critical_failure {
        leak_score = leak_score.max(85.0);
    }

    Ok(ReconstructionMetrics {
        baseline_nodes: graph_metrics.baseline_nodes,
        obf_src_nodes: graph_metrics.obf_src_nodes,
        dist_bundle_nodes: graph_metrics.dist_bundle_nodes,
        symbol_recovery_pct: graph_metrics.symbol_recovery_pct,
        filtered_symbol_recovery_pct: graph_metrics.filtered_symbol_recovery_pct,
        edge_recovery_pct: graph_metrics.edge_recovery_pct,
        file_recovery_pct: source_leaks.file_recovery_pct,
        baseline_string_literals: source_leaks.baseline_string_literals,
        leaked_string_literals: source_leaks.leaked_string_literals,
        string_leak_pct: source_leaks.string_leak_pct,
        leaked_doc_files,
        leaked_secrets,
        binary_nm_leaks: bin_audit.nm_leaks,
        binary_obf_symbol_leaks: bin_audit.obf_symbol_leaks,
        binary_string_leaks: bin_audit.string_leaks,
        leak_score,
        parse_errors: source_leaks.parse_errors,
        critical_failure,
        decompiled_nodes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evaluator_stub_smoke() {
        let tmp = tempfile::tempdir().unwrap();
        let orig = tmp.path().join("orig");
        let obf = tmp.path().join("obf");
        std::fs::create_dir_all(orig.join("src")).unwrap();
        std::fs::create_dir_all(obf.join("src")).unwrap();
        std::fs::write(orig.join("src/lib.rs"), "pub fn a() {}\nfn b() {}\n").unwrap();
        std::fs::write(obf.join("src/lib.rs"), "pub fn a() {}\n").unwrap();

        let metrics = evaluate_reconstruction(&orig, &obf, None, &[]).unwrap();
        assert_eq!(metrics.baseline_nodes, 2);
        assert_eq!(metrics.obf_src_nodes, 1);
        assert_eq!(metrics.symbol_recovery_pct, 50.0);
        // Recall-based filtered recovery: 1 of 2 baseline symbols remains exposed = 50.0%
        assert_eq!(metrics.filtered_symbol_recovery_pct, 50.0);
        assert!(metrics.to_json_pretty().unwrap().contains("baseline_nodes"));
        assert!(!orig.join("graphify-out").exists());
        assert!(!obf.join("graphify-out").exists());
    }

    #[test]
    fn test_evaluator_excludes_nested_obf_and_dist_from_baseline() {
        let tmp = tempfile::tempdir().unwrap();
        let orig = tmp.path().join("orig");
        let nested_obf = orig.join("rusob-protected/obf");
        let nested_dist = orig.join("rusob-protected/dist");
        std::fs::create_dir_all(orig.join("src")).unwrap();
        std::fs::create_dir_all(nested_obf.join("src")).unwrap();
        std::fs::create_dir_all(&nested_dist).unwrap();
        std::fs::write(
            orig.join("src/lib.rs"),
            "pub fn api() {}\nfn priv_fn() {}\n",
        )
        .unwrap();
        std::fs::write(
            nested_obf.join("src/lib.rs"),
            "pub fn api() {}\nfn _obf_1122() {}\nfn _obf_3344() {}\n",
        )
        .unwrap();

        let metrics = evaluate_reconstruction(&orig, &nested_obf, Some(&nested_dist), &[]).unwrap();
        assert_eq!(metrics.baseline_nodes, 2);
        assert_eq!(metrics.obf_src_nodes, 3);
        assert_eq!(metrics.dist_bundle_nodes, 0);
    }

    #[test]
    fn test_p1_evaluator_fails_closed_on_parse_error_and_dist_mapping_leak() {
        let tmp = tempfile::tempdir().unwrap();
        let orig = tmp.path().join("orig");
        let obf = tmp.path().join("obf");
        let dist = tmp.path().join("dist");
        std::fs::create_dir_all(orig.join("src")).unwrap();
        std::fs::create_dir_all(obf.join("src")).unwrap();
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(orig.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        // Broken Rust syntax in obf must trigger parse_errors > 0 and critical_failure = true.
        std::fs::write(obf.join("src/lib.rs"), "pub fn broken( {\n").unwrap();

        let metrics = evaluate_reconstruction(&orig, &obf, Some(&dist), &[]).unwrap();
        assert_eq!(metrics.parse_errors, 1);
        assert!(metrics.critical_failure);
        assert!(metrics.leak_score >= 85.0);

        // Fix syntax, but leak obf-mapping.json inside dist -> must still trigger critical_failure.
        std::fs::write(obf.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        std::fs::write(dist.join("obf-mapping.json"), "{}").unwrap();
        let metrics2 = evaluate_reconstruction(&orig, &obf, Some(&dist), &[]).unwrap();
        assert_eq!(metrics2.parse_errors, 0);
        assert!(metrics2.critical_failure);
        assert!(metrics2.leak_score >= 85.0);

        // Custom mapping.output leaked into dist/ must still be caught by output audit.
        let dist_custom = tmp.path().join("dist_custom");
        std::fs::create_dir_all(&dist_custom).unwrap();
        std::fs::write(dist_custom.join("my-custom-map.json"), "{}").unwrap();
        let mut custom_cfg = ObfConfig::from_preset(LevelPreset::High, Some(1));
        custom_cfg.mapping.output = "my-custom-map.json".to_string();
        let metrics3 =
            evaluate_reconstruction_with_config(&orig, &obf, Some(&dist_custom), &[], &custom_cfg)
                .unwrap();
        assert!(
            metrics3.critical_failure,
            "leaked custom mapping.output inside dist must trigger critical_failure"
        );
    }

    #[test]
    fn test_evaluator_fuzz_smoke_adversarial_inputs() {
        let mut samples = vec![
            String::new(),
            "not json at all {{{".to_string(),
            r#"{"nodes": [{"id": "1", "label": "Foo::<Bar<Baz>>::qux()", "source_file": "src/lib.rs"}], "edges": [{"source": "1", "target": "missing", "relation": "calls"}]}"#.to_string(),
            r#"[{"name":"sym.foo"}]"#.to_string(),
            "[]".to_string(),
            "<Engine as Trait<i32>>::run()".to_string(),
            "src/secret/mod.rs:42".to_string(),
            "/rustc/abc/library/core/src/ops.rs".to_string(),
        ];
        let mut state: u64 = 0x517C_C1B7_2722_0A95;
        for len in [8usize, 65, 512] {
            let mut s = String::with_capacity(len);
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let ch = ((state % 95) + 32) as u8 as char;
                s.push(ch);
            }
            samples.push(s);
        }
        for sample in &samples {
            let _ = graphify_adapter::parse_graphify_json(sample);
            let _ = graphify_adapter::canonicalize_symbol_label(sample);
            let _ = decompiler_adapter::parse_rizin_aflj_count(sample);
            let _ = binary_audit::contains_project_src_rs_path(sample);
        }
        assert_eq!(
            graphify_adapter::canonicalize_symbol_label("Foo::<Bar<Baz>>::qux()"),
            "qux"
        );
        assert_eq!(
            graphify_adapter::canonicalize_symbol_label("<Engine as Trait<i32>>::run()"),
            "run"
        );
    }
}
