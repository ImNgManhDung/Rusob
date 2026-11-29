use clap::Parser;
use obf_cli::{run_cli, Cli};
use obf_mapping::MappingStore;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn test_cli_obfuscate_sample_app_shorthand_and_restore_end_to_end() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let sample_app_dir = workspace_root.join("examples/sample-app");
    let tmp = tempfile::tempdir().unwrap();
    let out_dir_1 = tmp.path().join("sample-obf-1");
    let out_dir_2 = tmp.path().join("sample-obf-2");

    for out_dir in [&out_dir_1, &out_dir_2] {
        let cli = Cli::parse_from([
            "rust-obfuscator",
            "--project",
            sample_app_dir.to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
            "--level",
            "high",
            "--seed",
            "20261112",
        ]);
        run_cli(cli).unwrap();
    }

    let lib_1 = std::fs::read_to_string(out_dir_1.join("src/lib.rs")).unwrap();
    let lib_2 = std::fs::read_to_string(out_dir_2.join("src/lib.rs")).unwrap();
    assert_eq!(
        lib_1, lib_2,
        "Two builds with identical seed must match byte-for-byte"
    );

    assert!(lib_1.contains("pub fn evaluate_license"));
    assert!(!lib_1.contains("fn compute_internal_score"));
    assert!(!lib_1.contains("let label = \"ENTERPRISE_TIER_ACTIVE\""));
    assert!(!lib_1.contains("__obf_decrypt_str"));
    assert!(!lib_1.contains("__RUSOB_ARENA"));

    let map_path = out_dir_1.join("target/obf-mapping.json");
    assert!(map_path.exists());
}

#[test]
fn test_real_panic_stack_trace_restoration_stage_5_dod() {
    let tmp = tempfile::tempdir().unwrap();
    let crash_proj = tmp.path().join("crash-app");
    let obf_proj = tmp.path().join("crash-app-obf");
    std::fs::create_dir_all(crash_proj.join("src")).unwrap();
    std::fs::write(
        crash_proj.join("Cargo.toml"),
        "[package]\nname = \"crash-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        crash_proj.join("src/main.rs"),
        r#"
#[inline(never)]
fn secret_inner_crash(v: i32) {
    if v > 0 {
        panic!("intentional crash for restore test");
    }
}

fn main() {
    secret_inner_crash(42);
}
"#,
    )
    .unwrap();

    let cli = Cli::parse_from([
        "rust-obfuscator",
        "build",
        crash_proj.to_str().unwrap(),
        "--output",
        obf_proj.to_str().unwrap(),
        "--level",
        "low",
        "--seed",
        "77777",
    ]);
    run_cli(cli).unwrap();

    let output = Command::new("cargo")
        .arg("run")
        .arg("--manifest-path")
        .arg(obf_proj.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", obf_proj.join("target"))
        .env("RUST_BACKTRACE", "1")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr_str = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        stderr_str.contains("_obf_"),
        "Backtrace should contain obfuscated fn name"
    );
    assert!(!stderr_str.contains("secret_inner_crash"));

    let map_path = obf_proj.join("target/obf-mapping.json");
    let store = MappingStore::load_from_file(&map_path).unwrap();
    let restored = store.restore_text(&stderr_str);
    assert!(
        restored.contains("secret_inner_crash"),
        "Restored backtrace must contain original fn name `secret_inner_crash`"
    );
}

fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            std::fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

#[test]
fn test_cli_rejects_destructive_dist_dir_and_preserves_input() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let tmp = tempfile::tempdir().unwrap();
    let app_dir = tmp.path().join("app");
    copy_dir_recursive(&workspace_root.join("examples/sample-app"), &app_dir);
    let out_dir = tmp.path().join("app-obf");

    for bad_dist in [".", app_dir.to_str().unwrap()] {
        let out = Command::new(env!("CARGO_BIN_EXE_rust-obfuscator"))
            .current_dir(tmp.path())
            .args([
                "obfuscate",
                app_dir.to_str().unwrap(),
                "--output",
                out_dir.to_str().unwrap(),
                "--dist-dir",
                bad_dist,
                "--release",
                "--tiny",
            ])
            .output()
            .expect("run rust-obfuscator with destructive dist-dir");
        assert!(
            !out.status.success(),
            "expected failure for --dist-dir {bad_dist}"
        );
        assert!(
            app_dir.join("src/lib.rs").is_file(),
            "input source must remain untouched after rejecting --dist-dir {bad_dist}"
        );
    }
}

#[test]
fn test_cli_relative_dist_dir_resolves_from_cwd_and_eval_succeeds() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let tmp = tempfile::tempdir().unwrap();
    let app_dir = tmp.path().join("app");
    copy_dir_recursive(&workspace_root.join("examples/sample-app"), &app_dir);

    let obf_out = Command::new(env!("CARGO_BIN_EXE_rust-obfuscator"))
        .current_dir(tmp.path())
        .args([
            "obfuscate",
            "app",
            "--output",
            "target/ci-obf",
            "--dist-dir",
            "target/ci-dist",
            "--level",
            "high",
            "--seed",
            "20261112",
            "--release",
            "--tiny",
        ])
        .output()
        .expect("run relative obfuscate --dist-dir");
    assert!(
        obf_out.status.success(),
        "obfuscate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&obf_out.stdout),
        String::from_utf8_lossy(&obf_out.stderr)
    );
    assert!(
        tmp.path()
            .join("target/ci-dist/dist-manifest.json")
            .is_file(),
        "expected CWD-relative target/ci-dist/dist-manifest.json"
    );
    assert!(
        !app_dir.join("target/ci-dist").exists(),
        "CLI --dist-dir must not pollute input directory"
    );

    let eval_out = Command::new(env!("CARGO_BIN_EXE_rust-obfuscator"))
        .current_dir(tmp.path())
        .args([
            "eval",
            "app",
            "target/ci-obf",
            "--dist",
            "target/ci-dist",
            "--output",
            "target/ci-eval.md",
        ])
        .output()
        .expect("run eval with CWD-relative --dist");
    assert!(
        eval_out.status.success(),
        "eval failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&eval_out.stdout),
        String::from_utf8_lossy(&eval_out.stderr)
    );
    assert!(tmp.path().join("target/ci-eval.md").is_file());
}
