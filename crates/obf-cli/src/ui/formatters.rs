use obf_artifact_scanner::{ArtifactAuditReport, ArtifactCategory, SkipReason, SuppressionReason};
use obf_config::ObfConfig;
use obf_validator::ObfuscateReport;
use std::fmt::Write as _;
use std::path::Path;

fn category_label(cat: ArtifactCategory) -> &'static str {
    match cat {
        ArtifactCategory::RustSource => "RustSource",
        ArtifactCategory::NonRustSource => "NonRustSource",
        ArtifactCategory::Database => "Database",
        ArtifactCategory::Config => "Config",
        ArtifactCategory::Documentation => "Documentation",
        ArtifactCategory::DebugSymbol => "DebugSymbol",
        ArtifactCategory::BuildMetadata => "BuildMetadata",
        ArtifactCategory::ApiSchema => "ApiSchema",
        ArtifactCategory::TestAsset => "TestAsset",
        ArtifactCategory::Other => "Other",
    }
}

const ALL_CATEGORIES: [ArtifactCategory; 10] = [
    ArtifactCategory::RustSource,
    ArtifactCategory::NonRustSource,
    ArtifactCategory::Database,
    ArtifactCategory::Config,
    ArtifactCategory::Documentation,
    ArtifactCategory::DebugSymbol,
    ArtifactCategory::BuildMetadata,
    ArtifactCategory::ApiSchema,
    ArtifactCategory::TestAsset,
    ArtifactCategory::Other,
];

fn format_skip_reason(reason: &SkipReason) -> String {
    match reason {
        SkipReason::TooLarge { bytes, limit } => {
            format!("too_large ({bytes} bytes > {limit} limit)")
        }
        SkipReason::SafeBinaryAsset => "safe_binary_asset".to_string(),
        SkipReason::BinaryContent => "binary_content".to_string(),
        SkipReason::NotUtf8 => "not_utf8".to_string(),
        SkipReason::DebugSymbol => "debug_symbol".to_string(),
        SkipReason::ReadError { message } => format!("read_error ({message})"),
    }
}

fn format_suppression_reason(reason: &SuppressionReason) -> String {
    match reason {
        SuppressionReason::InlineIgnore { rule_id } => format!("inline_ignore({rule_id})"),
        SuppressionReason::Baseline => "baseline".to_string(),
        SuppressionReason::PathRule { pattern } => format!("path_rule({pattern})"),
    }
}

/// Formats an [`ArtifactAuditReport`] as a human-readable summary including skipped and
/// suppressed entries so nothing is hidden in CI output.
pub fn format_audit_summary(input: &Path, report: &ArtifactAuditReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "[rust-obfuscator] artifact scan ({}): {} file(s) scanned, {} secret finding(s), {} skipped, {} suppressed",
        input.display(),
        report.scanned_files,
        report.secrets.len(),
        report.skipped_files.len(),
        report.suppressed_secrets.len(),
    );
    let _ = writeln!(out, "Category counts:");
    for cat in ALL_CATEGORIES {
        let count = report.entries.iter().filter(|e| e.category == cat).count();
        let _ = writeln!(out, "  {}: {count}", category_label(cat));
    }
    if !report.secrets.is_empty() {
        let _ = writeln!(out, "Secret findings:");
        for finding in &report.secrets {
            let _ = writeln!(
                out,
                "  {}:{} [{}] {}",
                finding.rel_path, finding.line, finding.rule_id, finding.summary
            );
        }
    }
    if !report.skipped_files.is_empty() {
        let _ = writeln!(out, "Skipped files:");
        for skipped in &report.skipped_files {
            let _ = writeln!(
                out,
                "  {} [{}]",
                skipped.rel_path,
                format_skip_reason(&skipped.reason)
            );
        }
    }
    if !report.suppressed_secrets.is_empty() {
        let _ = writeln!(out, "Suppressed findings:");
        for sup in &report.suppressed_secrets {
            let _ = writeln!(
                out,
                "  {}:{} [{}] ({})",
                sup.rel_path,
                sup.line,
                sup.rule_id,
                format_suppression_reason(&sup.reason)
            );
        }
    }
    out
}

/// Formats verbose obfuscation execution statistics as a pure string.
pub fn format_verbose_report(cfg: &ObfConfig, report: &ObfuscateReport, dry_run: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "[rust-obfuscator] seed={} level={:?} dry_run={}",
        cfg.general.seed, cfg.general.level, dry_run
    );
    let _ = writeln!(
        out,
        "[rust-obfuscator] active passes: {:?}",
        report.executed_passes
    );
    if !report.rolled_back_passes.is_empty() {
        let _ = writeln!(
            out,
            "[rust-obfuscator] rolled back passes: {:?}",
            report.rolled_back_passes
        );
    }
    if !report.rolled_back_files.is_empty() {
        let _ = writeln!(
            out,
            "[rust-obfuscator] rolled back files ({}):",
            report.rolled_back_files.len()
        );
        for (pass_name, rel_path) in report.rolled_back_files.iter().take(20) {
            let _ = writeln!(out, "  ! {pass_name} -> {rel_path}");
        }
    }
    let factor = if report.lines_before > 0 {
        report.lines_after as f64 / report.lines_before as f64
    } else {
        1.0
    };
    let _ = writeln!(
        out,
        "[rust-obfuscator] stats: lines {} -> {} ({factor:.2}x), symbols mapped={}, time={}ms",
        report.lines_before,
        report.lines_after,
        report.mapping.entries().len(),
        report.elapsed_ms
    );
    if !report.bloat_warnings.is_empty() {
        let _ = writeln!(
            out,
            "[rust-obfuscator] bloat warnings ({}):",
            report.bloat_warnings.len()
        );
        for w in report.bloat_warnings.iter().take(20) {
            let status = if w.capped { "capped" } else { "exceeded" };
            let pass_lbl = w.pass.unwrap_or("total");
            let _ = writeln!(
                out,
                "  ! {}: {} -> {} lines ({}%, pass={pass_lbl}, {status})",
                w.rel_path, w.lines_before, w.lines_after, w.expansion_pct
            );
        }
    }
    for f in &report.processed_files {
        let _ = writeln!(out, "  + processed: {f}");
    }
    for s in &report.skipped_files {
        let _ = writeln!(out, "  - excluded:  {s}");
    }
    out
}
