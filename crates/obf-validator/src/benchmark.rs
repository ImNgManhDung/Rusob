use crate::cargo::{find_largest_release_artifact, run_cargo_release_build, run_cargo_validation};
use crate::error::ValidatorError;
use crate::pipeline::obfuscate_target;
use crate::report::{BenchmarkRow, BenchmarkSuiteReport};
use crate::workspace::{copy_project_tree, ensure_standalone_workspace};
use obf_config::{LevelPreset, ObfConfig};
use std::path::Path;
use std::time::Instant;
use walkdir::WalkDir;

fn count_non_excluded_loc(root: &Path, cfg: &ObfConfig) -> usize {
    WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0 || !matches!(e.file_name().to_str(), Some("target" | ".git"))
        })
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_type().is_file() && e.path().extension().and_then(|s| s.to_str()) == Some("rs")
        })
        .filter(|e| {
            let rel = e
                .path()
                .strip_prefix(root)
                .unwrap_or(e.path())
                .to_string_lossy()
                .replace('\\', "/");
            !cfg.is_path_excluded(&rel)
        })
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .map(|s| s.lines().count())
        .sum()
}

pub fn run_benchmark_suite(
    project_dir: &Path,
    work_dir: &Path,
    seed: u64,
) -> Result<BenchmarkSuiteReport, ValidatorError> {
    let mut rows = Vec::new();

    // 1. Baseline (un-obfuscated)
    let base_dir = work_dir.join("bench-baseline");
    copy_project_tree(project_dir, &base_dir, None)?;
    ensure_standalone_workspace(Some(project_dir), &base_dir.join("Cargo.toml"), false)?;
    let base_cfg = ObfConfig::from_preset(LevelPreset::Low, Some(seed));
    let base_loc = count_non_excluded_loc(&base_dir, &base_cfg);
    let t0 = Instant::now();
    let base_test_ok = run_cargo_validation(&base_dir, true).is_ok();
    let base_rel = run_cargo_release_build(&base_dir)?;
    let base_ms = t0.elapsed().as_millis();
    let base_size = find_largest_release_artifact(&base_rel);
    rows.push(BenchmarkRow {
        profile_name: "Original (Baseline)".to_string(),
        passes_count: 0,
        lines_of_code: base_loc,
        mapped_symbols: 0,
        build_time_ms: base_ms,
        binary_size_bytes: base_size,
        tests_passed: base_test_ok,
    });

    // 2. Presets: Low, Medium, High, High + Tiny
    let configs = [
        ("Low (`--level low`)", LevelPreset::Low, false),
        ("Medium (`--level medium`)", LevelPreset::Medium, false),
        ("High (`--level high`)", LevelPreset::High, false),
        (
            "High + Tiny (`--level high --tiny`)",
            LevelPreset::High,
            true,
        ),
    ];

    for (idx, (label, level, tiny)) in configs.iter().enumerate() {
        let out_dir = work_dir.join(format!("bench-mode-{idx}"));
        let mut cfg = ObfConfig::from_preset(*level, Some(seed));
        cfg.build.strip_debug = *tiny;

        let t_start = Instant::now();
        let rep = obfuscate_target(project_dir, &out_dir, &cfg, false, true, false)?;
        let (test_ok, bin_size) = match run_cargo_release_build(&out_dir) {
            Ok(rel_dir) => (
                run_cargo_validation(&out_dir, true).is_ok(),
                find_largest_release_artifact(&rel_dir),
            ),
            Err(_) => (false, 0),
        };
        let total_ms = t_start.elapsed().as_millis();

        rows.push(BenchmarkRow {
            profile_name: (*label).to_string(),
            passes_count: rep.executed_passes.len(),
            lines_of_code: rep.lines_after,
            mapped_symbols: rep.mapping.entries().len(),
            build_time_ms: total_ms,
            binary_size_bytes: bin_size,
            tests_passed: test_ok,
        });
    }

    Ok(BenchmarkSuiteReport { rows })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_count_non_excluded_loc_skips_tests_benches_build_rs_and_target() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::create_dir_all(root.join("benches")).unwrap();
        std::fs::create_dir_all(root.join("target/debug")).unwrap();

        std::fs::write(root.join("src/lib.rs"), "pub fn a() {}\npub fn b() {}\n").unwrap();
        std::fs::write(
            root.join("tests/it.rs"),
            "fn t1() {}\nfn t2() {}\nfn t3() {}\n",
        )
        .unwrap();
        std::fs::write(root.join("benches/b.rs"), "fn bench() {}\n").unwrap();
        std::fs::write(root.join("build.rs"), "fn main() {}\n").unwrap();
        std::fs::write(root.join("target/debug/gen.rs"), "fn gen() {}\n").unwrap();

        let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(1));
        assert_eq!(count_non_excluded_loc(root, &cfg), 2);
    }
}
