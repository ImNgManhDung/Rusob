use crate::ReconstructionMetrics;
use std::path::Path;

/// Formats `metrics` as a concise Markdown table summarizing AST, artifact, and binary audit results.
pub fn render_markdown_report(metrics: &ReconstructionMetrics) -> String {
    render_markdown_report_with_paths(metrics, None, None, None)
}

/// Formats `metrics` as a Markdown evaluation report including optional source/dist path headers.
pub fn render_markdown_report_with_paths(
    metrics: &ReconstructionMetrics,
    original_dir: Option<&Path>,
    obfuscated_dir: Option<&Path>,
    dist_dir: Option<&Path>,
) -> String {
    let mut out = String::new();
    out.push_str("# Anti-Reconstruction Evaluation Report\n\n");
    if metrics.critical_failure {
        out.push_str("> **WARNING:** Critical security or audit failure detected.\n\n");
    }

    if original_dir.is_some() || obfuscated_dir.is_some() || dist_dir.is_some() {
        if let Some(orig) = original_dir {
            out.push_str(&format!("- **Original:** `{}`\n", orig.display()));
        }
        if let Some(obf) = obfuscated_dir {
            out.push_str(&format!("- **Obfuscated:** `{}`\n", obf.display()));
        }
        if let Some(dist) = dist_dir {
            out.push_str(&format!(
                "- **Release Dist Bundle:** `{}`\n",
                dist.display()
            ));
        }
        out.push('\n');
    }

    let decompiled_str = match metrics.decompiled_nodes {
        Some(n) => n.to_string(),
        None => "N/A (decompiler unavailable)".to_string(),
    };

    out.push_str("| Metric | Value |\n");
    out.push_str("| --- | ---: |\n");
    out.push_str(&format!(
        "| Baseline AST Symbol Nodes | {} |\n",
        metrics.baseline_nodes
    ));
    out.push_str(&format!(
        "| Obfuscated Source AST Nodes | {} |\n",
        metrics.obf_src_nodes
    ));
    out.push_str(&format!(
        "| Release Dist Bundle AST Nodes | {} |\n",
        metrics.dist_bundle_nodes
    ));
    out.push_str(&format!(
        "| Raw Symbol Recovery | {:.1}% |\n",
        metrics.symbol_recovery_pct
    ));
    out.push_str(&format!(
        "| Filtered Symbol Exposure (`_obf_*` stripped) | {:.1}% |\n",
        metrics.filtered_symbol_recovery_pct
    ));
    out.push_str(&format!(
        "| Edge Recovery | {:.1}% |\n",
        metrics.edge_recovery_pct
    ));
    out.push_str(&format!(
        "| Module File Recovery | {:.1}% |\n",
        metrics.file_recovery_pct
    ));
    out.push_str(&format!(
        "| Plaintext String Literal Leaks | {}/{} ({:.1}%) |\n",
        metrics.leaked_string_literals, metrics.baseline_string_literals, metrics.string_leak_pct
    ));
    out.push_str(&format!(
        "| Leaked Non-Public Docs | {} |\n",
        metrics.leaked_doc_files
    ));
    out.push_str(&format!(
        "| Leaked Secrets | {} |\n",
        metrics.leaked_secrets
    ));
    out.push_str(&format!(
        "| Binary `nm` Symbol Leaks | {} |\n",
        metrics.binary_nm_leaks
    ));
    out.push_str(&format!(
        "| Binary `nm` Obfuscator Signature Leaks | {} |\n",
        metrics.binary_obf_symbol_leaks
    ));
    out.push_str(&format!(
        "| Binary `strings` Leaks | {} |\n",
        metrics.binary_string_leaks
    ));
    out.push_str(&format!(
        "| Overall Leak Score (lower is better) | {:.1} / 100.0 |\n",
        metrics.leak_score
    ));
    out.push_str(&format!(
        "| Decompiled Function Nodes | {decompiled_str} |\n"
    ));
    out.push_str(&format!("| Parse Errors | {} |\n", metrics.parse_errors));
    out.push_str(&format!(
        "| Critical Failure | {} |\n",
        metrics.critical_failure
    ));

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_markdown_report_shows_warning_banner_when_critical_failure() {
        let mut metrics = ReconstructionMetrics::default();
        let clean = render_markdown_report(&metrics);
        assert!(!clean.contains("WARNING:"));
        assert!(clean.contains("| Parse Errors | 0 |"));
        assert!(clean.contains("| Critical Failure | false |"));

        metrics.parse_errors = 2;
        metrics.critical_failure = true;
        let crit = render_markdown_report(&metrics);
        assert!(crit.contains("> **WARNING:** Critical security or audit failure detected."));
        assert!(crit.contains("| Parse Errors | 2 |"));
        assert!(crit.contains("| Critical Failure | true |"));
    }
}
