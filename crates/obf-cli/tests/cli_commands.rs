use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn bin_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rust-obfuscator"))
}

fn write_minimal_cargo_project(dir: &Path) {
    let cargo_toml = r#"[package]
name = "cli_smoke_pkg"
version = "0.1.0"
edition = "2021"
"#;
    let lib_rs = r#"pub fn add_offset(a: u64, b: u64) -> u64 {
    a.wrapping_add(b).wrapping_add(7)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_offset() {
        assert_eq!(add_offset(10, 20), 37);
    }
}
"#;
    std::fs::create_dir_all(dir.join("src")).expect("create src");
    std::fs::write(dir.join("Cargo.toml"), cargo_toml).expect("write Cargo.toml");
    std::fs::write(dir.join("src/lib.rs"), lib_rs).expect("write src/lib.rs");
}

#[test]
fn test_cli_init_creates_default_and_custom_config() {
    let dir = tempdir().expect("tempdir");

    let out_default = bin_cmd()
        .current_dir(dir.path())
        .arg("init")
        .output()
        .expect("run init default");
    assert!(
        out_default.status.success(),
        "init default failed: {}",
        String::from_utf8_lossy(&out_default.stderr)
    );
    let default_cfg = dir.path().join("obfuscator.toml");
    assert!(default_cfg.exists(), "obfuscator.toml should exist");
    let content = std::fs::read_to_string(&default_cfg).expect("read obfuscator.toml");
    assert!(
        content.contains("[general]"),
        "generated config should contain [general] section"
    );

    let custom_cfg = dir.path().join("custom.toml");
    let out_custom = bin_cmd()
        .arg("init")
        .arg("-o")
        .arg(&custom_cfg)
        .output()
        .expect("run init -o");
    assert!(
        out_custom.status.success(),
        "init -o failed: {}",
        String::from_utf8_lossy(&out_custom.stderr)
    );
    assert!(custom_cfg.exists(), "custom.toml should exist");
    assert_eq!(
        std::fs::read_to_string(&custom_cfg).expect("read custom.toml"),
        content
    );
}

#[test]
fn test_cli_validate_success_and_missing_path_error() {
    let dir = tempdir().expect("tempdir");
    let proj_dir = dir.path().join("smoke_proj");
    write_minimal_cargo_project(&proj_dir);

    let ok_out = bin_cmd()
        .arg("validate")
        .arg(&proj_dir)
        .arg("--test")
        .output()
        .expect("run validate --test");
    assert!(
        ok_out.status.success(),
        "validate --test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(
        stdout.contains("validation succeeded"),
        "unexpected validate stdout: {stdout}"
    );

    let missing_dir = dir.path().join("does_not_exist");
    let err_out = bin_cmd()
        .arg("validate")
        .arg(&missing_dir)
        .output()
        .expect("run validate on missing path");
    assert!(
        !err_out.status.success(),
        "validate on missing path should fail"
    );
}

#[test]
fn test_cli_benchmark_help_and_missing_path_error() {
    let help_out = bin_cmd()
        .arg("benchmark")
        .arg("--help")
        .output()
        .expect("run benchmark --help");
    assert!(
        help_out.status.success(),
        "benchmark --help failed: {}",
        String::from_utf8_lossy(&help_out.stderr)
    );
    let help_stdout = String::from_utf8_lossy(&help_out.stdout);
    assert!(help_stdout.contains("--seed"));
    assert!(help_stdout.contains("--output"));

    let dir = tempdir().expect("tempdir");
    let missing_dir = dir.path().join("missing_bench_proj");
    let err_out = bin_cmd()
        .arg("benchmark")
        .arg(&missing_dir)
        .output()
        .expect("run benchmark on missing path");
    assert!(
        !err_out.status.success(),
        "benchmark on missing path should fail"
    );
    assert!(
        !err_out.stderr.is_empty(),
        "benchmark error should emit message on stderr"
    );
}

#[test]
fn test_cli_init_refuses_overwrite_without_force_and_creates_parent_dirs() {
    let dir = tempdir().expect("tempdir");
    let cfg_path = dir.path().join("nested/dir/obfuscator.toml");

    let first = bin_cmd()
        .args(["init", "-o", cfg_path.to_str().unwrap()])
        .output()
        .expect("run init first");
    assert!(first.status.success());

    std::fs::write(&cfg_path, "# custom user edits\n").unwrap();

    let second = bin_cmd()
        .args(["init", "-o", cfg_path.to_str().unwrap()])
        .output()
        .expect("run init second");
    assert!(!second.status.success());
    assert_eq!(
        std::fs::read_to_string(&cfg_path).unwrap(),
        "# custom user edits\n"
    );

    let forced = bin_cmd()
        .args(["init", "-o", cfg_path.to_str().unwrap(), "--force"])
        .output()
        .expect("run init --force");
    assert!(forced.status.success());
    assert!(std::fs::read_to_string(&cfg_path)
        .unwrap()
        .contains("[general]"));
}

#[test]
fn test_cli_scan_json_and_cargo_obf_binary() {
    let dir = tempdir().expect("tempdir");
    let proj_dir = dir.path().join("scan_proj");
    write_minimal_cargo_project(&proj_dir);

    let out = bin_cmd()
        .args(["scan", proj_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("run scan --json");
    assert!(
        out.status.success(),
        "scan --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON");
    assert_eq!(parsed["schema_version"], 2);
    assert!(parsed["scanned_files"].as_u64().unwrap() >= 2);

    // Exercise `cargo-obf` binary with Cargo's injected `"obf"` argument
    let cargo_obf = Command::new(env!("CARGO_BIN_EXE_cargo-obf"))
        .args(["obf", "scan", proj_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("run cargo-obf obf scan");
    assert!(
        cargo_obf.status.success(),
        "cargo-obf failed: {}",
        String::from_utf8_lossy(&cargo_obf.stderr)
    );
    let parsed_cargo: serde_json::Value =
        serde_json::from_slice(&cargo_obf.stdout).expect("cargo-obf stdout must be valid JSON");
    assert_eq!(parsed_cargo["schema_version"], 2);
}
