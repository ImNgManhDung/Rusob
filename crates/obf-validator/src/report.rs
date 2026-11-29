use obf_artifact_scanner::ArtifactAuditReport;
use obf_mapping::MappingStore;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BloatWarning {
    pub rel_path: String,
    pub pass: Option<&'static str>,
    pub lines_before: usize,
    pub lines_after: usize,
    pub expansion_pct: u32,
    pub capped: bool,
}

#[derive(Debug, Clone)]
pub struct ObfuscateReport {
    pub processed_files: Vec<String>,
    pub skipped_files: Vec<String>,
    pub executed_passes: Vec<&'static str>,
    pub rolled_back_passes: Vec<&'static str>,
    pub rolled_back_files: Vec<(&'static str, String)>,
    pub mapping_path: Option<PathBuf>,
    pub mapping: MappingStore,
    pub lines_before: usize,
    pub lines_after: usize,
    pub elapsed_ms: u128,
    pub stripped_paths: Vec<String>,
    pub artifact_audit: Option<ArtifactAuditReport>,
    pub bloat_warnings: Vec<BloatWarning>,
}

#[derive(Debug, Clone)]
pub struct BenchmarkRow {
    pub profile_name: String,
    pub passes_count: usize,
    pub lines_of_code: usize,
    pub mapped_symbols: usize,
    pub build_time_ms: u128,
    pub binary_size_bytes: u64,
    pub tests_passed: bool,
}

#[derive(Debug, Clone)]
pub struct BenchmarkSuiteReport {
    pub rows: Vec<BenchmarkRow>,
}

impl BenchmarkSuiteReport {
    pub fn to_markdown_table(&self) -> String {
        let base_size = self
            .rows
            .first()
            .map(|r| r.binary_size_bytes.max(1))
            .unwrap_or(1);
        let mut out = String::new();
        out.push_str("| Preset / Mode | Active Passes | LOC | Mapped Symbols | Build + Test Time (ms) | Release Binary Size | Size Delta | `cargo test` |\n");
        out.push_str("| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n");
        for row in &self.rows {
            let delta_pct =
                ((row.binary_size_bytes as f64 - base_size as f64) / (base_size as f64)) * 100.0;
            let status = if row.tests_passed { "PASS" } else { "FAIL" };
            out.push_str(&format!(
                "| **{}** | {} | {} | {} | {} ms | {} B | {:+.1}% | {} |\n",
                row.profile_name,
                row.passes_count,
                row.lines_of_code,
                row.mapped_symbols,
                row.build_time_ms,
                row.binary_size_bytes,
                delta_pct,
                status
            ));
        }
        out
    }
}
