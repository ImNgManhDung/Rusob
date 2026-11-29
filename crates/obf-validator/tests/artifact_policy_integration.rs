use obf_config::{LevelPreset, ObfConfig};
use obf_validator::{obfuscate_target, run_cargo_release_build, ValidatorError};
use std::path::Path;

fn create_sample_crate_with_artifacts(dir: &Path, include_secret: bool) {
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join("docs")).unwrap();
    std::fs::create_dir_all(dir.join("tools")).unwrap();
    std::fs::create_dir_all(dir.join("language-data/licences")).unwrap();
    std::fs::create_dir_all(dir.join("language-data/ru")).unwrap();
    std::fs::create_dir_all(dir.join("migrations")).unwrap();
    std::fs::create_dir_all(dir.join("tests/fixtures")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"l1_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();

    let lib_src = if include_secret {
        r#"pub fn score(x: i32) -> i32 {
    helper(x)
}

fn helper(v: i32) -> i32 {
    let _k = "AKIAIOSFODNN7EXAMPLE";
    v + 7
}
"#
    } else {
        r#"pub fn score(x: i32) -> i32 {
    helper(x)
}

#[obf(server)]
pub fn verify_license_signature(serial: i32) -> i32 {
    (serial ^ 0x5A5A) * 3
}

fn helper(v: i32) -> i32 {
    v + 7
}
"#
    };
    std::fs::write(dir.join("src/lib.rs"), lib_src).unwrap();
    std::fs::write(dir.join("README.md"), "# Internal Architecture\n").unwrap();
    std::fs::write(dir.join("LICENSE"), "MIT License\n").unwrap();
    std::fs::write(dir.join("docs/design.txt"), "secret architecture notes\n").unwrap();
    std::fs::write(dir.join("docs/whitepaper.pdf"), "%PDF-1.4\n").unwrap();
    std::fs::write(dir.join("tools/helper.py"), "print('dev tool')\n").unwrap();
    std::fs::write(
        dir.join("language-data/licences/MIT.txt"),
        "MIT Licence text\n",
    )
    .unwrap();
    std::fs::write(dir.join("language-data/ru/ru-extra.txt"), "extra\n").unwrap();
    std::fs::write(
        dir.join("migrations/001_init.sql"),
        "CREATE TABLE x(id INT);\n",
    )
    .unwrap();
    std::fs::write(dir.join("schema.prisma"), "model X { id Int @id }\n").unwrap();
    std::fs::write(dir.join("internal.proto"), "syntax = \"proto3\";\n").unwrap();
    std::fs::write(dir.join("openapi.json"), "{\"openapi\":\"3.0.0\"}\n").unwrap();
    std::fs::write(dir.join("bundle.js.map"), "{}\n").unwrap();
    std::fs::write(
        dir.join("tests/integration_test.rs"),
        "#[test] fn it_works() { assert_eq!(l1_demo::score(1), 8); }\n",
    )
    .unwrap();
    std::fs::write(dir.join("tests/fixtures/data.json"), "{\"v\":1}\n").unwrap();
    if include_secret {
        std::fs::write(
            dir.join(".env"),
            "DATABASE_URL=postgres://admin:UltraSecretPw99@db.local:5432/prod\n",
        )
        .unwrap();
    }
}

#[test]
fn test_validator_fail_on_secrets_aborts_early_without_leaking_raw_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src_proj");
    let out_dir = tmp.path().join("out_proj");
    create_sample_crate_with_artifacts(&src_dir, true);

    let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(101));
    cfg.artifacts.fail_on_secrets = true;

    let err = obfuscate_target(&src_dir, &out_dir, &cfg, false, false, false)
        .expect_err("expected fail_on_secrets to abort obfuscation");

    assert!(
        !out_dir.exists(),
        "fail_on_secrets must abort before creating output directory"
    );
    match &err {
        ValidatorError::SecretsDetected { count, findings } => {
            assert_eq!(*count, 2);
            assert!(findings.contains("src/lib.rs:6 [aws_access_key]"));
            assert!(findings.contains(".env:1 [database_dsn]"));
            assert!(!findings.contains("AKIAIOSFODNN7EXAMPLE"));
            assert!(!findings.contains("UltraSecretPw99"));
        }
        other => panic!("expected ValidatorError::SecretsDetected, got {other:?}"),
    }
}

#[test]
fn test_validator_fail_on_secrets_works_on_single_file_target() {
    let tmp = tempfile::tempdir().unwrap();
    let src_file = tmp.path().join("leak.rs");
    let out_file = tmp.path().join("out.rs");
    std::fs::write(
        &src_file,
        "const PEM: &str = \"-----BEGIN EC PRIVATE KEY-----\";\n",
    )
    .unwrap();

    let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(1));
    cfg.artifacts.fail_on_secrets = true;

    let err = obfuscate_target(&src_file, &out_file, &cfg, false, false, false)
        .expect_err("expected single-file secret scan failure");
    assert!(!out_file.exists());
    assert!(matches!(
        err,
        ValidatorError::SecretsDetected { count: 1, .. }
    ));
}

#[test]
fn test_validator_strips_docs_tests_and_relocates_private_artifacts() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src_proj");
    let out_dir = tmp.path().join("out_proj");
    let priv_dir = tmp.path().join("private_artifacts");
    let dist_dir = tmp.path().join("dist_bundle");
    create_sample_crate_with_artifacts(&src_dir, false);

    let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(2026));
    cfg.artifacts.strip_non_public_docs = true;
    cfg.artifacts.strip_tests_in_output = true;
    cfg.artifacts.public_allowlist = vec!["LICENSE".to_string(), "openapi.json".to_string()];
    cfg.artifacts.private_artifacts_dir = Some(priv_dir.to_string_lossy().into_owned());
    cfg.artifacts.dist_dir = Some(dist_dir.to_string_lossy().into_owned());
    cfg.server_split.enabled = true;

    let report = obfuscate_target(&src_dir, &out_dir, &cfg, false, true, false).unwrap();
    assert!(report.rolled_back_passes.is_empty());

    // Non-public docs, non-Rust tools, DB files, build metadata, internal schemas, and tests must be stripped from output
    assert!(!out_dir.join("README.md").exists());
    assert!(!out_dir.join("docs/design.txt").exists());
    assert!(!out_dir.join("docs/whitepaper.pdf").exists());
    assert!(!out_dir.join("tools/helper.py").exists());
    assert!(!out_dir.join("migrations/001_init.sql").exists());
    assert!(!out_dir.join("migrations").exists());
    assert!(!out_dir.join("schema.prisma").exists());
    assert!(!out_dir.join("internal.proto").exists());
    assert!(!out_dir.join("bundle.js.map").exists());
    assert!(!out_dir.join("tests/integration_test.rs").exists());
    assert!(!out_dir.join("tests/fixtures/data.json").exists());
    assert!(!out_dir.join("tests").exists());

    // Runtime `.txt` data assets, allowlisted docs/schemas, and Cargo.toml remain in output
    assert!(out_dir.join("Cargo.toml").exists());
    assert!(out_dir.join("LICENSE").exists());
    assert!(out_dir.join("openapi.json").exists());
    assert!(out_dir.join("language-data/licences/MIT.txt").exists());
    assert!(out_dir.join("language-data/ru/ru-extra.txt").exists());

    // Report records stripped_paths and artifact_audit
    for expected in [
        "README.md",
        "docs/design.txt",
        "docs/whitepaper.pdf",
        "tools/helper.py",
        "migrations/001_init.sql",
        "schema.prisma",
        "internal.proto",
        "bundle.js.map",
        "tests/integration_test.rs",
        "tests/fixtures/data.json",
    ] {
        assert!(
            report.stripped_paths.iter().any(|p| p == expected),
            "expected `{expected}` in report.stripped_paths: {:?}",
            report.stripped_paths
        );
    }
    assert!(report.artifact_audit.is_some());

    // Private artifacts (`obf-mapping.json` & `obf-server-manifest.json`) relocated under private_artifacts_dir
    assert!(!out_dir.join("target/obf-mapping.json").exists());
    assert!(!out_dir.join("target/obf-server-manifest.json").exists());

    let expected_map = priv_dir.join("obf-mapping.json");
    let expected_manifest = priv_dir.join("obf-server-manifest.json");
    assert_eq!(report.mapping_path.as_deref(), Some(expected_map.as_path()));
    assert!(expected_map.exists(), "relocated mapping must exist");
    assert!(
        expected_manifest.exists(),
        "relocated server-split manifest must exist"
    );
    let manifest_json = std::fs::read_to_string(&expected_manifest).unwrap();
    assert!(manifest_json.contains("verify_license_signature"));
}

#[test]
fn test_validator_rejects_private_artifacts_or_mapping_inside_dist_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src_proj");
    let out_dir = tmp.path().join("out_proj");
    let dist_dir = tmp.path().join("dist");
    create_sample_crate_with_artifacts(&src_dir, false);

    let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(1));
    cfg.artifacts.dist_dir = Some(dist_dir.to_string_lossy().into_owned());
    cfg.artifacts.private_artifacts_dir =
        Some(dist_dir.join("nested").to_string_lossy().into_owned());

    let err = obfuscate_target(&src_dir, &out_dir, &cfg, false, false, false)
        .expect_err("private_artifacts_dir inside dist_dir must be rejected");
    assert!(matches!(err, ValidatorError::ArtifactPolicy(_)));

    let mut cfg2 = ObfConfig::from_preset(LevelPreset::Low, Some(1));
    cfg2.artifacts.dist_dir = Some(dist_dir.to_string_lossy().into_owned());
    cfg2.mapping.output = dist_dir
        .join("obf-mapping.json")
        .to_string_lossy()
        .into_owned();

    let err2 = obfuscate_target(
        &src_dir,
        &tmp.path().join("out_proj_2"),
        &cfg2,
        false,
        false,
        false,
    )
    .expect_err("mapping.output inside dist_dir must be rejected");
    assert!(matches!(err2, ValidatorError::ArtifactPolicy(_)));

    let mut cfg3 = ObfConfig::from_preset(LevelPreset::Low, Some(1));
    cfg3.artifacts.dist_dir = Some(dist_dir.to_string_lossy().into_owned());
    cfg3.server_split.enabled = false;
    cfg3.server_split.manifest_output = dist_dir
        .join("srv-manifest.json")
        .to_string_lossy()
        .into_owned();

    let err3 = obfuscate_target(
        &src_dir,
        &tmp.path().join("out_proj_3"),
        &cfg3,
        false,
        false,
        false,
    )
    .expect_err("server_split.manifest_output inside dist_dir must be rejected");
    assert!(matches!(err3, ValidatorError::ArtifactPolicy(_)));
}

#[test]
fn test_validator_rejects_dist_dir_overlapping_input_or_output() {
    let tmp = tempfile::tempdir().unwrap();
    let nested_root = tmp.path().join("workspace");
    let src_dir = nested_root.join("crate_a");
    let out_dir = tmp.path().join("out_proj");
    create_sample_crate_with_artifacts(&src_dir, false);

    let mut cfg_eq_in = ObfConfig::from_preset(LevelPreset::Low, Some(1));
    cfg_eq_in.artifacts.dist_dir = Some(src_dir.to_string_lossy().into_owned());
    let err_eq_in = obfuscate_target(&src_dir, &out_dir, &cfg_eq_in, false, false, false)
        .expect_err("dist_dir == input must be rejected");
    assert!(matches!(err_eq_in, ValidatorError::ArtifactPolicy(_)));

    let mut cfg_anc_in = ObfConfig::from_preset(LevelPreset::Low, Some(1));
    cfg_anc_in.artifacts.dist_dir = Some(nested_root.to_string_lossy().into_owned());
    let err_anc_in = obfuscate_target(&src_dir, &out_dir, &cfg_anc_in, false, false, false)
        .expect_err("dist_dir enclosing input must be rejected");
    assert!(matches!(err_anc_in, ValidatorError::ArtifactPolicy(_)));

    let mut cfg_eq_out = ObfConfig::from_preset(LevelPreset::Low, Some(1));
    cfg_eq_out.artifacts.dist_dir = Some(out_dir.to_string_lossy().into_owned());
    let err_eq_out = obfuscate_target(&src_dir, &out_dir, &cfg_eq_out, false, false, false)
        .expect_err("dist_dir == output must be rejected");
    assert!(matches!(err_eq_out, ValidatorError::ArtifactPolicy(_)));

    let mut cfg_in_out = ObfConfig::from_preset(LevelPreset::Low, Some(1));
    cfg_in_out.artifacts.dist_dir = Some(out_dir.join("dist").to_string_lossy().into_owned());
    let err_in_out = obfuscate_target(&src_dir, &out_dir, &cfg_in_out, false, false, false)
        .expect_err("dist_dir inside output must be rejected");
    assert!(matches!(err_in_out, ValidatorError::ArtifactPolicy(_)));
}

#[test]
fn test_validator_default_preserves_artifacts_and_dry_run_records_stripped_without_writing() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src_proj");
    let out_default = tmp.path().join("out_default");
    let out_dry = tmp.path().join("out_dry");
    create_sample_crate_with_artifacts(&src_dir, false);

    // Default config preserves docs, tests, and output/target/obf-mapping.json
    let cfg_default = ObfConfig::from_preset(LevelPreset::Low, Some(77));
    let rep_default =
        obfuscate_target(&src_dir, &out_default, &cfg_default, false, true, false).unwrap();
    assert!(rep_default.stripped_paths.is_empty());
    assert!(out_default.join("README.md").exists());
    assert!(out_default.join("tests/integration_test.rs").exists());
    assert_eq!(
        rep_default.mapping_path.as_deref(),
        Some(out_default.join("target/obf-mapping.json").as_path())
    );
    assert!(out_default.join("target/obf-mapping.json").exists());

    // Dry-run with stripping enabled populates stripped_paths without creating out_dry or writing manifest
    let mut cfg_dry = ObfConfig::from_preset(LevelPreset::High, Some(77));
    cfg_dry.artifacts.strip_non_public_docs = true;
    cfg_dry.artifacts.strip_tests_in_output = true;
    let rep_dry = obfuscate_target(&src_dir, &out_dry, &cfg_dry, true, false, false).unwrap();
    assert!(!out_dry.exists());
    assert!(rep_dry.mapping_path.is_none());
    assert!(rep_dry.stripped_paths.iter().any(|p| p == "README.md"));
    assert!(rep_dry
        .stripped_paths
        .iter()
        .any(|p| p == "tests/integration_test.rs"));
}

#[test]
fn test_tiny_release_build_remaps_src_location_paths_in_workspace_binaries() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("ws_src");
    let out_dir = tmp.path().join("ws_obf");

    std::fs::create_dir_all(src_dir.join("src")).unwrap();
    std::fs::create_dir_all(src_dir.join("crates/sub_mod/src")).unwrap();

    std::fs::write(
        src_dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\".\", \"crates/sub_mod\"]\nresolver = \"2\"\n\n\
         [package]\nname = \"tiny_root_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\nsub_mod = { path = \"crates/sub_mod\" }\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("crates/sub_mod/Cargo.toml"),
        "[package]\nname = \"sub_mod\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("crates/sub_mod/src/lib.rs"),
        "pub fn pick(idx: usize) -> i32 {\n    let vals = [11, 22, 33];\n    vals[idx]\n}\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("src/main.rs"),
        "fn main() {\n\
         let idx = std::env::args().nth(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);\n\
         println!(\"{}\", sub_mod::pick(idx));\n\
         }\n",
    )
    .unwrap();

    let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(99));
    cfg.build.strip_debug = true;
    obfuscate_target(&src_dir, &out_dir, &cfg, false, false, false).unwrap();

    let cargo_cfg = std::fs::read_to_string(out_dir.join(".cargo/config.toml"))
        .expect("--tiny must write .cargo/config.toml");
    assert!(cargo_cfg.contains("--remap-path-prefix="));

    let out_manifest: toml::Table = toml::from_str(
        &std::fs::read_to_string(out_dir.join("Cargo.toml")).expect("read out Cargo.toml"),
    )
    .expect("parse out Cargo.toml");
    let release_tbl = out_manifest["profile"]["release"]
        .as_table()
        .expect("profile.release must exist under --tiny");
    assert_eq!(
        release_tbl.get("strip").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        release_tbl.get("panic").and_then(|v| v.as_str()),
        Some("abort")
    );
    assert_eq!(
        release_tbl
            .get("codegen-units")
            .and_then(|v| v.as_integer()),
        Some(1)
    );
    assert_eq!(release_tbl.get("lto").and_then(|v| v.as_str()), Some("fat"));

    let rel_dir = run_cargo_release_build(&out_dir).expect("tiny release build");
    let bin_path = rel_dir.join(if cfg!(windows) {
        "tiny_root_app.exe"
    } else {
        "tiny_root_app"
    });
    assert!(bin_path.is_file());

    let run = std::process::Command::new(&bin_path)
        .arg("1")
        .output()
        .unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "22");

    let bin_bytes = std::fs::read(&bin_path).unwrap();
    assert!(
        !bin_bytes
            .windows(b"src/main.rs".len())
            .any(|w| w == b"src/main.rs"),
        "compiled --tiny binary must not embed `src/main.rs` path"
    );
    assert!(
        !bin_bytes
            .windows(b"crates/sub_mod/src/lib.rs".len())
            .any(|w| w == b"crates/sub_mod/src/lib.rs"),
        "compiled --tiny binary must not embed `crates/sub_mod/src/lib.rs` path"
    );
}

#[test]
fn test_validator_strips_secret_env_pem_config_and_sqlite_from_obf_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src_proj");
    std::fs::create_dir_all(src_dir.join("src")).unwrap();
    std::fs::create_dir_all(src_dir.join("config")).unwrap();
    std::fs::create_dir_all(src_dir.join("data")).unwrap();

    std::fs::write(
        src_dir.join("Cargo.toml"),
        "[package]\nname = \"secret_strip_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    )
    .unwrap();
    std::fs::write(src_dir.join("LICENSE"), "MIT License\n").unwrap();
    std::fs::write(
        src_dir.join(".env"),
        "DATABASE_URL=postgres://admin:UltraSecretPw99@db.local:5432/prod\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join(".env.example"),
        "JWT_SECRET=your_jwt_secret_here\nAPI_KEY=<replace_me>\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("keys.pem"),
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7fakeKeyMaterialBody\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("config/prod.yaml"),
        "aws_access_key_id: \"AKIAIOSFODNN7EXAMPLE\"\n",
    )
    .unwrap();
    std::fs::write(src_dir.join("data/app.sqlite"), b"SQLite format 3\0").unwrap();

    // Case 1: strip_non_public_docs = true + fail_on_secrets = false, even with allowlisted secret filenames.
    let out_strip = tmp.path().join("out_strip");
    let mut cfg1 = ObfConfig::from_preset(LevelPreset::Low, Some(10));
    cfg1.artifacts.fail_on_secrets = false;
    cfg1.artifacts.strip_non_public_docs = true;
    cfg1.artifacts.public_allowlist = vec![
        ".env".to_string(),
        "keys.pem".to_string(),
        "LICENSE".to_string(),
    ];
    let rep1 = obfuscate_target(&src_dir, &out_strip, &cfg1, false, true, false).unwrap();

    assert!(!out_strip.join(".env").exists());
    assert!(!out_strip.join("keys.pem").exists());
    assert!(!out_strip.join("config/prod.yaml").exists());
    assert!(!out_strip.join("data/app.sqlite").exists());
    for expected in [".env", "keys.pem", "config/prod.yaml", "data/app.sqlite"] {
        assert!(
            rep1.stripped_paths.iter().any(|p| p == expected),
            "expected `{expected}` in rep1.stripped_paths: {:?}",
            rep1.stripped_paths
        );
    }
    assert!(out_strip.join("Cargo.toml").exists());
    assert!(out_strip.join(".env.example").exists());
    assert!(out_strip.join("LICENSE").exists());

    // Case 2: strip_non_public_docs = false must STILL strip Secret files from obf_tree.
    let out_default = tmp.path().join("out_default");
    let mut cfg2 = ObfConfig::from_preset(LevelPreset::Low, Some(10));
    cfg2.artifacts.fail_on_secrets = false;
    cfg2.artifacts.strip_non_public_docs = false;
    cfg2.artifacts.public_allowlist = vec![".env".to_string()];
    let rep2 = obfuscate_target(&src_dir, &out_default, &cfg2, false, false, false).unwrap();

    assert!(!out_default.join(".env").exists());
    assert!(!out_default.join("keys.pem").exists());
    assert!(!out_default.join("config/prod.yaml").exists());
    for expected in [".env", "keys.pem", "config/prod.yaml"] {
        assert!(
            rep2.stripped_paths.iter().any(|p| p == expected),
            "expected `{expected}` in rep2.stripped_paths: {:?}",
            rep2.stripped_paths
        );
    }
}

#[test]
fn test_validator_release_build_stage_clean_dist_and_verify_e2e() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src_app");
    let out_dir = tmp.path().join("out_app");
    let priv_dir = tmp.path().join("private_artifacts");
    let dist_dir = tmp.path().join("dist_bundle");

    std::fs::create_dir_all(src_dir.join("src")).unwrap();
    std::fs::create_dir_all(src_dir.join("docs")).unwrap();
    std::fs::create_dir_all(src_dir.join("tests")).unwrap();

    std::fs::write(
        src_dir.join("Cargo.toml"),
        "[package]\nname = \"dist_e2e_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("src/main.rs"),
        r#"fn main() {
    let msg = "DIST_E2E_RUNTIME_BANNER";
    println!("{}:{}", msg, 21 * 2);
}
"#,
    )
    .unwrap();
    std::fs::write(src_dir.join("README.md"), "# Internal README\n").unwrap();
    std::fs::write(src_dir.join("LICENSE"), "MIT License\n").unwrap();
    std::fs::write(src_dir.join("docs/secret.txt"), "internal design\n").unwrap();
    std::fs::write(
        src_dir.join("tests/t.rs"),
        "#[test] fn t_ok() { assert_eq!(2 + 2, 4); }\n",
    )
    .unwrap();

    let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(2026_0411));
    cfg.build.strip_debug = true;
    cfg.artifacts.strip_non_public_docs = true;
    cfg.artifacts.strip_tests_in_output = true;
    cfg.artifacts.public_allowlist = vec!["LICENSE".to_string()];
    cfg.artifacts.dist_dir = Some(dist_dir.to_string_lossy().into_owned());
    cfg.artifacts.private_artifacts_dir = Some(priv_dir.to_string_lossy().into_owned());

    let rep = obfuscate_target(&src_dir, &out_dir, &cfg, false, true, false).unwrap();
    assert!(
        rep.rolled_back_passes.is_empty(),
        "unexpected rollbacks: {:?}",
        rep.rolled_back_passes
    );

    let release_dir = run_cargo_release_build(&out_dir).expect("release build for dist E2E");
    let audit = obf_artifact_scanner::scan_project_artifacts_excluding(
        &src_dir,
        &cfg,
        &[&out_dir, &dist_dir, &priv_dir],
    )
    .unwrap();
    let staged = obf_artifact_scanner::stage_clean_release_bundle(
        &release_dir,
        &src_dir,
        &dist_dir,
        &audit,
        &cfg,
    )
    .expect("stage clean release bundle");
    assert!(!staged.is_empty());

    let manifest = obf_artifact_scanner::verify_dist_bundle(&dist_dir, false)
        .expect("verify_dist_bundle must succeed on stripped release bundle");
    assert!(!manifest.entries.is_empty());
    assert!(dist_dir.join("dist-manifest.json").is_file());
    assert!(dist_dir.join("LICENSE").is_file());
    assert!(!dist_dir.join("README.md").exists());
    assert!(!dist_dir.join("docs").exists());
    assert!(!dist_dir.join("tests").exists());
    assert!(priv_dir.join("obf-mapping.json").is_file());

    let bin_name = format!("dist_e2e_app{}", std::env::consts::EXE_SUFFIX);
    let dist_bin = dist_dir.join(bin_name);
    assert!(dist_bin.is_file(), "staged binary missing in dist_dir");
    let exec = std::process::Command::new(&dist_bin).output().unwrap();
    assert!(exec.status.success());
    assert_eq!(
        String::from_utf8_lossy(&exec.stdout).trim(),
        "DIST_E2E_RUNTIME_BANNER:42"
    );
}
