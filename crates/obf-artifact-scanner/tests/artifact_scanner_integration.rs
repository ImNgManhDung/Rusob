use obf_artifact_scanner::{
    classify_path, scan_project_artifacts, stage_clean_release_bundle, verify_dist_bundle,
    ArtifactAuditReport, ArtifactCategory, ScannerError, SensitivityLevel, DIST_MANIFEST_FILENAME,
};
use obf_config::{LevelPreset, ObfConfig};
use std::collections::HashMap;
use std::path::Path;

#[test]
fn test_classification_all_categories_and_ignores_target_and_git() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let files = [
        ("src/lib.rs", "pub fn ok() {}\n"),
        ("src/tests.rs", "pub fn helper() {}\n"),
        ("scripts/build.py", "print('hi')\n"),
        ("web/client.ts", "export const x = 1;\n"),
        ("web/legacy.js", "module.exports = {};\n"),
        ("scripts/run.sh", "#!/bin/sh\necho hi\n"),
        ("db/init.sql", "CREATE TABLE t (id INT);\n"),
        ("prisma/schema.prisma", "model User { id Int @id }\n"),
        ("migrations/001_init.sql", "ALTER TABLE t ADD a INT;\n"),
        ("migrations/meta.json", "{}\n"),
        ("Cargo.toml", "[package]\nname=\"demo\"\n"),
        ("config/app.yaml", "port: 8080\n"),
        ("config/dev.yml", "debug: false\n"),
        ("config/settings.json", "{\"retries\": 3}\n"),
        (".env", "PORT=8080\n"),
        (".env.example", "API_KEY=your_api_key_here\n"),
        ("README.md", "# Demo\n"),
        ("docs/notes.txt", "internal notes\n"),
        ("docs/whitepaper.pdf", "%PDF-1.4\n"),
        ("docs/spec.docx", "PK\x03\x04"),
        ("LICENSE", "MIT\n"),
        ("LICENSE-APACHE", "Apache-2.0\n"),
        ("debug/app.pdb", "pdb"),
        ("debug/app.dSYM/Contents/Resources/DWARF/app", "dwarf"),
        ("debug/app.dwp", "dwp"),
        ("dist/app.js.map", "{}\n"),
        ("build/demo.d", "demo: src/lib.rs\n"),
        ("obf-mapping.json", "{}\n"),
        ("obf-server-manifest.json", "{}\n"),
        ("api/openapi.json", "{\"openapi\":\"3.0.0\"}\n"),
        ("docs/openapi.yaml", "openapi: 3.0.0\n"),
        ("api/swagger.yml", "swagger: '2.0'\n"),
        ("proto/service.proto", "syntax = \"proto3\";\n"),
        ("graphql/schema.graphql", "type Query { ok: Boolean }\n"),
        ("graphql/types.gql", "type Item { id: ID! }\n"),
        ("tests/integration_test.rs", "#[test] fn t() {}\n"),
        ("tests/fixtures/seed.json", "{\"ok\":true}\n"),
        ("crates/sub/tests/e2e.rs", "#[test] fn e() {}\n"),
        ("Cargo.lock", "# lock\n"),
        ("assets/logo.dat", "raw"),
        // Must be ignored during tree scan:
        ("target/debug/build.rs", "fn main() {}\n"),
        (".git/config", "[core]\n"),
    ];

    for (rel, content) in files {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, content).unwrap();
    }

    let cfg = ObfConfig::from_preset(LevelPreset::Low, Some(7));
    let report = scan_project_artifacts(root, &cfg).unwrap();

    // 42 created minus 2 inside target/ and .git/ = 40
    assert_eq!(report.scanned_files, 40);
    assert!(report
        .entries
        .iter()
        .all(|e| !e.rel_path.starts_with("target/")));
    assert!(report
        .entries
        .iter()
        .all(|e| !e.rel_path.starts_with(".git/")));

    let by_path: HashMap<&str, ArtifactCategory> = report
        .entries
        .iter()
        .map(|e| (e.rel_path.as_str(), e.category))
        .collect();

    assert_eq!(by_path["src/lib.rs"], ArtifactCategory::RustSource);
    assert_eq!(by_path["src/tests.rs"], ArtifactCategory::RustSource);
    assert_eq!(by_path["scripts/build.py"], ArtifactCategory::NonRustSource);
    assert_eq!(by_path["web/client.ts"], ArtifactCategory::NonRustSource);
    assert_eq!(by_path["web/legacy.js"], ArtifactCategory::NonRustSource);
    assert_eq!(by_path["scripts/run.sh"], ArtifactCategory::NonRustSource);
    assert_eq!(by_path["db/init.sql"], ArtifactCategory::Database);
    assert_eq!(by_path["prisma/schema.prisma"], ArtifactCategory::Database);
    assert_eq!(
        by_path["migrations/001_init.sql"],
        ArtifactCategory::Database
    );
    assert_eq!(by_path["migrations/meta.json"], ArtifactCategory::Database);
    assert_eq!(by_path["Cargo.toml"], ArtifactCategory::Config);
    assert_eq!(by_path["config/app.yaml"], ArtifactCategory::Config);
    assert_eq!(by_path["config/dev.yml"], ArtifactCategory::Config);
    assert_eq!(by_path["config/settings.json"], ArtifactCategory::Config);
    assert_eq!(by_path[".env"], ArtifactCategory::Config);
    assert_eq!(by_path[".env.example"], ArtifactCategory::Config);
    assert_eq!(by_path["README.md"], ArtifactCategory::Documentation);
    assert_eq!(by_path["docs/notes.txt"], ArtifactCategory::Documentation);
    assert_eq!(
        by_path["docs/whitepaper.pdf"],
        ArtifactCategory::Documentation
    );
    assert_eq!(by_path["docs/spec.docx"], ArtifactCategory::Documentation);
    assert_eq!(by_path["LICENSE"], ArtifactCategory::Documentation);
    assert_eq!(by_path["LICENSE-APACHE"], ArtifactCategory::Documentation);
    assert_eq!(by_path["debug/app.pdb"], ArtifactCategory::DebugSymbol);
    assert_eq!(
        by_path["debug/app.dSYM/Contents/Resources/DWARF/app"],
        ArtifactCategory::DebugSymbol
    );
    assert_eq!(by_path["debug/app.dwp"], ArtifactCategory::DebugSymbol);
    assert_eq!(by_path["dist/app.js.map"], ArtifactCategory::BuildMetadata);
    assert_eq!(by_path["build/demo.d"], ArtifactCategory::BuildMetadata);
    assert_eq!(by_path["obf-mapping.json"], ArtifactCategory::BuildMetadata);
    assert_eq!(
        by_path["obf-server-manifest.json"],
        ArtifactCategory::BuildMetadata
    );
    assert_eq!(by_path["api/openapi.json"], ArtifactCategory::ApiSchema);
    assert_eq!(by_path["docs/openapi.yaml"], ArtifactCategory::ApiSchema);
    assert_eq!(by_path["api/swagger.yml"], ArtifactCategory::ApiSchema);
    assert_eq!(by_path["proto/service.proto"], ArtifactCategory::ApiSchema);
    assert_eq!(
        by_path["graphql/schema.graphql"],
        ArtifactCategory::ApiSchema
    );
    assert_eq!(by_path["graphql/types.gql"], ArtifactCategory::ApiSchema);
    assert_eq!(
        by_path["tests/integration_test.rs"],
        ArtifactCategory::TestAsset
    );
    assert_eq!(
        by_path["tests/fixtures/seed.json"],
        ArtifactCategory::TestAsset
    );
    assert_eq!(
        by_path["crates/sub/tests/e2e.rs"],
        ArtifactCategory::TestAsset
    );
    assert_eq!(by_path["Cargo.lock"], ArtifactCategory::Other);
    assert_eq!(by_path["assets/logo.dat"], ArtifactCategory::Other);

    assert_eq!(
        classify_path("./docs/README.md"),
        ArtifactCategory::Documentation
    );
}

#[test]
fn test_secret_detection_redaction_and_binary_safety() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let raw_aws = "AKIAIOSFODNN7EXAMPLE";
    let raw_dsn_pw = "S3cr3tDbPass!99";
    let raw_bearer = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload99.sig99";
    let raw_gh = "ghp_1234567890abcdef1234567890abcdef1234";
    let raw_env = "prod_jwt_signing_secret_2026";
    let raw_hardcoded = "hardcoded_stripe_fallback_key_8877";
    let raw_pem_body = "MIIEowIBAAKCAQEA7fakeKeyMaterialBody";

    std::fs::write(
        root.join("keys.pem"),
        format!("-----BEGIN RSA PRIVATE KEY-----\n{raw_pem_body}\n-----END RSA PRIVATE KEY-----\n"),
    )
    .unwrap();
    std::fs::write(
        root.join("public.crt"),
        "-----BEGIN CERTIFICATE-----\nMIIFakeCertData\n-----END CERTIFICATE-----\n",
    )
    .unwrap();

    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/lib.rs"),
        format!(
            "pub const AWS_ID: &str = \"{raw_aws}\";\n\
             pub const DB: &str = \"postgres://dbadmin:{raw_dsn_pw}@db.internal:5432/prod\";\n\
             pub const AUTH: &str = \"Bearer {raw_bearer}\";\n\
             pub const GH: &str = \"{raw_gh}\";\n\
             const API_KEY: &str = \"{raw_hardcoded}\";\n\
             const SAFE_ENV_NAME: &str = \"RUSOB_SERVER_KEY\";\n\
             const SAFE_ERR: &str = \"ERR_INVALID_SIGNATURE\";\n\
             const SAFE_KEBAB: &str = \"task-manager-workspace-cache\";\n"
        ),
    )
    .unwrap();

    std::fs::write(
        root.join(".env"),
        format!("APP_PORT=8080\nJWT_SECRET=\"{raw_env}\"\nEMPTY_TOKEN=\n"),
    )
    .unwrap();
    std::fs::write(
        root.join(".env.example"),
        "JWT_SECRET=your_jwt_secret_here\nAPI_KEY=<replace_me>\n",
    )
    .unwrap();

    // Binary / non-UTF8 files must be skipped safely without panicking or failing.
    std::fs::write(
        root.join("blob.bin"),
        [0xFFu8, 0xFE, 0x00, 0x89, b'P', b'N', b'G'],
    )
    .unwrap();
    std::fs::write(root.join("doc.pdf"), b"%PDF-1.4\n\x00\xFF\xFEbinary").unwrap();

    let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(1));
    cfg.artifacts.public_allowlist = vec![".env".to_string(), "src/lib.rs".to_string()];
    let report = scan_project_artifacts(root, &cfg).unwrap();

    assert!(report
        .secrets
        .iter()
        .any(|s| s.rel_path == "keys.pem" && s.line == 1 && s.rule_id == "pem_private_key"));
    assert!(
        !report.secrets.iter().any(|s| s.rel_path == "public.crt"),
        "TLS certificate must not trigger private key rule"
    );
    assert!(report
        .secrets
        .iter()
        .any(|s| s.rel_path == "src/lib.rs" && s.line == 1 && s.rule_id == "aws_access_key"));
    assert!(report
        .secrets
        .iter()
        .any(|s| s.rel_path == "src/lib.rs" && s.line == 2 && s.rule_id == "database_dsn"));
    assert!(report
        .secrets
        .iter()
        .any(|s| s.rel_path == "src/lib.rs" && s.line == 3 && s.rule_id == "bearer_token"));
    assert!(report
        .secrets
        .iter()
        .any(|s| s.rel_path == "src/lib.rs" && s.line == 4 && s.rule_id == "api_token"));
    assert!(report
        .secrets
        .iter()
        .any(|s| s.rel_path == "src/lib.rs" && s.line == 5 && s.rule_id == "hardcoded_secret"));
    assert_eq!(
        report
            .secrets
            .iter()
            .filter(|s| s.rel_path == "src/lib.rs")
            .count(),
        5,
        "safe lines must not false-positive: {:?}",
        report.secrets
    );
    assert_eq!(
        report
            .secrets
            .iter()
            .filter(|s| s.rel_path == ".env")
            .count(),
        1
    );
    assert!(report
        .secrets
        .iter()
        .any(|s| s.rel_path == ".env" && s.line == 2 && s.rule_id == "env_credential"));
    assert!(
        !report.secrets.iter().any(|s| s.rel_path == ".env.example"),
        ".env.example template placeholders must not trigger"
    );

    // Ensure NO raw secret value ever leaks into summaries or serialized audit JSON.
    let json = report.to_json_pretty().unwrap();
    for raw in [
        raw_aws,
        raw_dsn_pw,
        raw_bearer,
        raw_gh,
        raw_env,
        raw_hardcoded,
    ] {
        for f in &report.secrets {
            assert!(
                !f.summary.contains(raw),
                "raw secret leaked into summary: {}",
                f.summary
            );
        }
        assert!(
            !json.contains(raw),
            "raw secret leaked into JSON report: {json}"
        );
    }

    // Secret-bearing files must stay SensitivityLevel::Secret and never copy_to_dist even if allowlisted.
    let env_entry = report
        .entries
        .iter()
        .find(|e| e.rel_path == ".env")
        .unwrap();
    assert_eq!(env_entry.sensitivity, SensitivityLevel::Secret);
    assert!(!env_entry.copy_to_dist);

    let lib_entry = report
        .entries
        .iter()
        .find(|e| e.rel_path == "src/lib.rs")
        .unwrap();
    assert_eq!(lib_entry.sensitivity, SensitivityLevel::Secret);
    assert!(!lib_entry.copy_to_dist);
}

#[cfg(unix)]
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms).unwrap();
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) {}

fn minimal_clean_elf64() -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf
}

#[test]
fn test_stage_clean_release_bundle_binaries_only_and_allowlist() {
    let tmp = tempfile::tempdir().unwrap();
    let release_dir = tmp.path().join("target/release");
    let project_src = tmp.path().join("project");
    let dist_default = tmp.path().join("dist_default");
    let dist_allowlisted = tmp.path().join("dist_allowlisted");

    // Populate release_dir with compiled binaries + Cargo internal noise
    for sub in [
        "deps",
        "build",
        "examples",
        "incremental",
        ".fingerprint",
        "my_app.dSYM/Contents/Resources/DWARF",
    ] {
        std::fs::create_dir_all(release_dir.join(sub)).unwrap();
    }
    let clean_bin = minimal_clean_elf64();
    let bin_path = release_dir.join("my_app");
    std::fs::write(&bin_path, &clean_bin).unwrap();
    make_executable(&bin_path);
    std::fs::write(release_dir.join("libcore.dylib"), &clean_bin).unwrap();
    std::fs::write(release_dir.join("libcore.so"), &clean_bin).unwrap();
    std::fs::write(release_dir.join("core.dll"), &clean_bin).unwrap();

    std::fs::write(release_dir.join("my_app.d"), "dep").unwrap();
    std::fs::write(release_dir.join("my_app.pdb"), "pdb").unwrap();
    std::fs::write(release_dir.join("libcore.rlib"), "rlib").unwrap();
    std::fs::write(release_dir.join("libcore.rmeta"), "rmeta").unwrap();
    std::fs::write(release_dir.join(".cargo-lock"), "").unwrap();
    std::fs::write(release_dir.join("Cargo.toml"), "[package]").unwrap();
    std::fs::write(release_dir.join("README.md"), "# leak").unwrap();
    std::fs::write(release_dir.join("main.rs"), "fn main() {}").unwrap();
    std::fs::write(release_dir.join("obf-mapping.json"), "{}").unwrap();
    std::fs::write(release_dir.join("obf-server-manifest.json"), "{}").unwrap();
    let sh_path = release_dir.join("deploy.sh");
    std::fs::write(&sh_path, "#!/bin/sh\necho hi\n").unwrap();
    make_executable(&sh_path);
    let dep_bin = release_dir.join("deps/helper");
    std::fs::write(&dep_bin, b"depbin").unwrap();
    make_executable(&dep_bin);
    let build_bin = release_dir.join("build/build-script-build");
    std::fs::write(&build_bin, b"buildbin").unwrap();
    make_executable(&build_bin);
    let ex_bin = release_dir.join("examples/demo");
    std::fs::write(&ex_bin, b"exbin").unwrap();
    make_executable(&ex_bin);
    std::fs::write(
        release_dir.join("my_app.dSYM/Contents/Resources/DWARF/my_app"),
        b"dsym",
    )
    .unwrap();
    std::fs::write(release_dir.join("incremental/cache.bin"), b"inc").unwrap();
    std::fs::write(release_dir.join(".fingerprint/fp"), b"fp").unwrap();

    std::fs::create_dir_all(project_src.join("src")).unwrap();
    std::fs::create_dir_all(project_src.join("migrations")).unwrap();
    std::fs::write(project_src.join("Cargo.toml"), "[package]\nname=\"p\"\n").unwrap();
    std::fs::write(project_src.join("src/lib.rs"), "pub fn api() {}\n").unwrap();
    std::fs::write(project_src.join("README.md"), "# Internal\n").unwrap();
    std::fs::write(project_src.join("LICENSE"), "MIT License\n").unwrap();
    std::fs::write(
        project_src.join("openapi.json"),
        "{\"openapi\":\"3.1.0\"}\n",
    )
    .unwrap();
    std::fs::write(project_src.join("migrations/001.sql"), "SELECT 1;\n").unwrap();
    std::fs::write(project_src.join("obf-mapping.json"), "{\"seed\":1}\n").unwrap();
    std::fs::write(project_src.join("obf-server-manifest.json"), "{}\n").unwrap();
    std::fs::write(project_src.join(".env"), "DB_PASSWORD=top_secret_value\n").unwrap();

    // 1. Default empty public_allowlist -> ONLY compiled binaries enter dist_dir
    let cfg_default = ObfConfig::from_preset(LevelPreset::High, Some(42));
    assert!(cfg_default.artifacts.public_allowlist.is_empty());
    let audit_default = scan_project_artifacts(&project_src, &cfg_default).unwrap();
    let staged_default = stage_clean_release_bundle(
        &release_dir,
        &project_src,
        &dist_default,
        &audit_default,
        &cfg_default,
    )
    .unwrap();

    let names_default: Vec<String> = staged_default
        .iter()
        .map(|p| {
            p.strip_prefix(&dist_default)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        names_default,
        vec![
            "core.dll".to_string(),
            "libcore.dylib".to_string(),
            "libcore.so".to_string(),
            "my_app".to_string(),
        ]
    );
    assert!(!dist_default.join("LICENSE").exists());
    assert!(!dist_default.join("README.md").exists());
    assert!(!dist_default.join("Cargo.toml").exists());
    assert!(!dist_default.join("src/lib.rs").exists());
    assert!(!dist_default.join("obf-mapping.json").exists());
    assert!(!dist_default.join("obf-server-manifest.json").exists());
    assert!(!dist_default.join("my_app.d").exists());
    assert!(!dist_default.join("my_app.pdb").exists());
    assert!(!dist_default.join("my_app.dSYM").exists());
    assert!(!dist_default.join("deps").exists());
    assert!(!dist_default.join("examples").exists());

    // 2. Explicit allowlist (`LICENSE`, `*.json` -> `openapi.json` allowed, `obf-mapping.json` still blocked!)
    let mut cfg_allow = ObfConfig::from_preset(LevelPreset::High, Some(42));
    cfg_allow.artifacts.public_allowlist = vec!["LICENSE".to_string(), "*.json".to_string()];
    let audit_allow = scan_project_artifacts(&project_src, &cfg_allow).unwrap();
    let staged_allow = stage_clean_release_bundle(
        &release_dir,
        &project_src,
        &dist_allowlisted,
        &audit_allow,
        &cfg_allow,
    )
    .unwrap();
    let names_allow: Vec<String> = staged_allow
        .iter()
        .map(|p| {
            p.strip_prefix(&dist_allowlisted)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        names_allow,
        vec![
            "LICENSE".to_string(),
            "core.dll".to_string(),
            "libcore.dylib".to_string(),
            "libcore.so".to_string(),
            "my_app".to_string(),
            "openapi.json".to_string(),
        ]
    );
    assert!(!dist_allowlisted.join("obf-mapping.json").exists());
    assert!(!dist_allowlisted.join("obf-server-manifest.json").exists());
    assert!(!dist_allowlisted.join("README.md").exists());
    assert!(!dist_allowlisted.join("Cargo.toml").exists());
    assert!(!dist_allowlisted.join("src/lib.rs").exists());

    // 3. Even with empty ArtifactAuditReport::default(), allowlisted assets from project_src still stage
    let dist_fallback = tmp.path().join("dist_fallback");
    let staged_fallback = stage_clean_release_bundle(
        &release_dir,
        &project_src,
        &dist_fallback,
        &ArtifactAuditReport::default(),
        &cfg_allow,
    )
    .unwrap();
    assert_eq!(staged_fallback.len(), 6);
    assert!(dist_fallback.join(DIST_MANIFEST_FILENAME).is_file());
    let manifest = verify_dist_bundle(&dist_fallback, false).unwrap();
    assert_eq!(manifest.entries.len(), 6);
}

#[test]
fn test_stage_atomic_preserves_existing_dist_on_failure_and_detects_tampering() {
    let tmp = tempfile::tempdir().unwrap();
    let release_ok = tmp.path().join("release_ok");
    let release_bad = tmp.path().join("release_bad");
    let project_src = tmp.path().join("project");
    let dist_dir = tmp.path().join("dist");

    std::fs::create_dir_all(&release_ok).unwrap();
    std::fs::create_dir_all(&release_bad).unwrap();
    std::fs::create_dir_all(&project_src).unwrap();

    let ok_bin = release_ok.join("app");
    std::fs::write(&ok_bin, minimal_clean_elf64()).unwrap();
    make_executable(&ok_bin);

    let bad_bin = release_bad.join("app");
    // Prefix with ELF magic so all platforms (including Windows without +x bit) recognize it
    // as a native binary candidate and fail closed with `UnparseableBinary` on corrupt body.
    std::fs::write(&bad_bin, b"\x7fELFcorrupt_not_a_binary").unwrap();
    make_executable(&bad_bin);

    let cfg = ObfConfig::from_preset(LevelPreset::High, Some(1));
    let audit = scan_project_artifacts(&project_src, &cfg).unwrap();

    stage_clean_release_bundle(&release_ok, &project_src, &dist_dir, &audit, &cfg).unwrap();
    let original_manifest = verify_dist_bundle(&dist_dir, false).unwrap();
    assert_eq!(original_manifest.entries.len(), 1);

    // Failed stage with corrupt binary must fail closed AND keep original dist intact
    let err = stage_clean_release_bundle(&release_bad, &project_src, &dist_dir, &audit, &cfg)
        .unwrap_err();
    assert!(matches!(err, ScannerError::UnparseableBinary { .. }));
    assert_eq!(
        verify_dist_bundle(&dist_dir, false).unwrap(),
        original_manifest
    );

    // Tampering with staged file fails manifest verification
    std::fs::write(dist_dir.join("app"), b"tampered").unwrap();
    assert!(matches!(
        verify_dist_bundle(&dist_dir, false).unwrap_err(),
        ScannerError::BundleVerification(_)
    ));

    // Restoring file and injecting an extra unlisted file also fails verification
    std::fs::write(dist_dir.join("app"), minimal_clean_elf64()).unwrap();
    std::fs::write(dist_dir.join("extra.txt"), "sneaky").unwrap();
    assert!(matches!(
        verify_dist_bundle(&dist_dir, false).unwrap_err(),
        ScannerError::BundleVerification(_)
    ));
}

#[test]
fn test_executable_allowlisted_assets_versioned_so_and_manifest_validation() {
    let tmp = tempfile::tempdir().unwrap();
    let release_dir = tmp.path().join("release");
    let project_src = tmp.path().join("project");
    let dist_dir = tmp.path().join("dist");

    std::fs::create_dir_all(&release_dir).unwrap();
    std::fs::create_dir_all(project_src.join("assets")).unwrap();

    // Versioned Linux .so (no +x bit) must still be staged and audited
    std::fs::write(release_dir.join("libcore.so.1.2"), minimal_clean_elf64()).unwrap();

    // Allowlisted assets with +x bit (e.g. NTFS/WSL 0755) must NOT trigger UnparseableBinary
    let license = project_src.join("LICENSE");
    std::fs::write(&license, "MIT License\n").unwrap();
    make_executable(&license);

    let logo = project_src.join("assets/logo.png");
    std::fs::write(&logo, b"\x89PNG\r\n\x1a\n").unwrap();
    make_executable(&logo);

    let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(1));
    cfg.artifacts.public_allowlist = vec!["LICENSE".to_string(), "assets/*.png".to_string()];
    let audit = scan_project_artifacts(&project_src, &cfg).unwrap();

    let staged =
        stage_clean_release_bundle(&release_dir, &project_src, &dist_dir, &audit, &cfg).unwrap();
    assert_eq!(staged.len(), 3);

    let manifest = verify_dist_bundle(&dist_dir, false).unwrap();
    assert_eq!(manifest.entries.len(), 3);
    assert!(manifest
        .entries
        .iter()
        .any(|e| e.rel_path == "libcore.so.1.2" && e.is_binary));
    assert!(manifest
        .entries
        .iter()
        .any(|e| e.rel_path == "LICENSE" && !e.is_binary));
    assert!(manifest
        .entries
        .iter()
        .any(|e| e.rel_path == "assets/logo.png" && !e.is_binary));

    let manifest_path = dist_dir.join(DIST_MANIFEST_FILENAME);
    let orig_raw = std::fs::read_to_string(&manifest_path).unwrap();
    std::fs::write(
        &manifest_path,
        orig_raw.replace("\"schema_version\": 1", "\"schema_version\": 99"),
    )
    .unwrap();
    assert!(matches!(
        verify_dist_bundle(&dist_dir, false).unwrap_err(),
        ScannerError::BundleVerification(_)
    ));
    std::fs::write(&manifest_path, &orig_raw).unwrap();

    #[cfg(unix)]
    {
        let symlink_dist = tmp.path().join("dist_link");
        std::os::unix::fs::symlink(&dist_dir, &symlink_dist).unwrap();
        let err =
            stage_clean_release_bundle(&release_dir, &project_src, &symlink_dist, &audit, &cfg)
                .unwrap_err();
        assert!(matches!(err, ScannerError::BundleVerification(_)));
    }
}

#[test]
fn test_non_rust_tooling_stripped_while_runtime_txt_data_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let files = [
        ("src/lib.rs", "pub fn ok() {}\n"),
        ("tools/rekey.py", "print('tool')\n"),
        ("scripts/deploy.sh", "#!/bin/sh\necho deploy\n"),
        ("web/helper.ts", "export const x = 1;\n"),
        ("web/bundle.js", "module.exports = {};\n"),
        (
            "native/ffi.c",
            "int ffi_add(int a, int b) { return a + b; }\n",
        ),
        ("README.md", "# Project\n"),
        ("README.txt", "readme text\n"),
        ("docs/design.txt", "design notes\n"),
        ("language-data/licences/MIT.txt", "MIT\n"),
        ("language-data/ru/ru-extra.txt", "word\n"),
    ];
    for (rel, body) in files {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, body).unwrap();
    }

    let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(11));
    cfg.artifacts.strip_non_public_docs = true;
    let report = scan_project_artifacts(root, &cfg).unwrap();

    let by_path: HashMap<&str, (ArtifactCategory, bool)> = report
        .entries
        .iter()
        .map(|e| (e.rel_path.as_str(), (e.category, e.copy_to_obf_tree)))
        .collect();

    assert_eq!(
        by_path["tools/rekey.py"],
        (ArtifactCategory::NonRustSource, false)
    );
    assert_eq!(
        by_path["scripts/deploy.sh"],
        (ArtifactCategory::NonRustSource, false)
    );
    assert_eq!(
        by_path["web/helper.ts"],
        (ArtifactCategory::NonRustSource, false)
    );
    assert_eq!(
        by_path["web/bundle.js"],
        (ArtifactCategory::NonRustSource, false)
    );
    assert_eq!(
        by_path["README.md"],
        (ArtifactCategory::Documentation, false)
    );
    assert_eq!(
        by_path["README.txt"],
        (ArtifactCategory::Documentation, false)
    );
    assert_eq!(
        by_path["docs/design.txt"],
        (ArtifactCategory::Documentation, false)
    );
    assert_eq!(by_path["native/ffi.c"], (ArtifactCategory::Other, true));
    assert_eq!(
        by_path["language-data/licences/MIT.txt"],
        (ArtifactCategory::Other, true)
    );
    assert_eq!(
        by_path["language-data/ru/ru-extra.txt"],
        (ArtifactCategory::Other, true)
    );
}

#[test]
fn test_custom_manifests_excluded_from_scan_and_blocked_from_dist_wildcard() {
    let tmp = tempfile::tempdir().unwrap();
    let release_dir = tmp.path().join("target/release");
    let project_src = tmp.path().join("project");
    let dist_dir = tmp.path().join("dist");

    std::fs::create_dir_all(&release_dir).unwrap();
    let clean_bin = minimal_clean_elf64();
    let bin_path = release_dir.join("app_bin");
    std::fs::write(&bin_path, &clean_bin).unwrap();
    make_executable(&bin_path);
    std::fs::write(release_dir.join("srv.json"), "{}\n").unwrap();

    std::fs::create_dir_all(project_src.join("src")).unwrap();
    std::fs::create_dir_all(project_src.join("in-tree")).unwrap();
    std::fs::create_dir_all(project_src.join("data")).unwrap();
    std::fs::write(
        project_src.join("Cargo.toml"),
        "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(project_src.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    std::fs::write(project_src.join("in-tree/srv-manifest.json"), "{}\n").unwrap();
    std::fs::write(project_src.join("srv.json"), "{\"functions\":[]}\n").unwrap();
    std::fs::write(project_src.join("my-map.json"), "{\"entries\":[]}\n").unwrap();
    std::fs::write(project_src.join("public.json"), "{\"ok\":true}\n").unwrap();
    std::fs::write(
        project_src.join(".env"),
        "API_TOKEN=live_secret_value_1234\n",
    )
    .unwrap();
    std::fs::write(
        project_src.join("keys.pem"),
        "-----BEGIN PRIVATE KEY-----\nMIIFakeKeyBody\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    std::fs::write(project_src.join("data/app.sqlite"), b"SQLite format 3\0").unwrap();

    // Configured in-tree server_split.manifest_output path must be excluded from project scan.
    let mut cfg_excl = ObfConfig::from_preset(LevelPreset::Low, Some(1));
    cfg_excl.server_split.manifest_output = "in-tree/srv-manifest.json".to_string();
    let report_excl = scan_project_artifacts(&project_src, &cfg_excl).unwrap();
    assert!(!report_excl
        .entries
        .iter()
        .any(|e| e.rel_path == "in-tree/srv-manifest.json"));
    std::fs::remove_dir_all(project_src.join("in-tree")).unwrap();

    // Custom manifest filenames in root must classify as BuildMetadata and be blocked from `*.json` wildcard in dist.
    let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(42));
    cfg.server_split.manifest_output = "target/srv.json".to_string();
    cfg.mapping.output = "target/my-map.json".to_string();
    cfg.artifacts.public_allowlist = vec![
        "*.json".to_string(),
        ".env".to_string(),
        "keys.pem".to_string(),
    ];

    let audit = scan_project_artifacts(&project_src, &cfg).unwrap();
    let by_path: HashMap<&str, _> = audit
        .entries
        .iter()
        .map(|e| (e.rel_path.as_str(), e))
        .collect();

    assert_eq!(
        by_path["srv.json"].category,
        ArtifactCategory::BuildMetadata
    );
    assert!(!by_path["srv.json"].copy_to_dist);
    assert_eq!(
        by_path["my-map.json"].category,
        ArtifactCategory::BuildMetadata
    );
    assert!(!by_path["my-map.json"].copy_to_dist);
    assert_eq!(by_path["public.json"].category, ArtifactCategory::Config);
    assert!(by_path["public.json"].copy_to_dist);
    assert_eq!(by_path[".env"].sensitivity, SensitivityLevel::Secret);
    assert!(!by_path[".env"].copy_to_obf_tree);
    assert!(!by_path[".env"].copy_to_dist);
    assert_eq!(by_path["keys.pem"].sensitivity, SensitivityLevel::Secret);
    assert!(!by_path["keys.pem"].copy_to_obf_tree);
    assert!(!by_path["keys.pem"].copy_to_dist);
    assert_eq!(
        by_path["data/app.sqlite"].category,
        ArtifactCategory::Database
    );

    let staged =
        stage_clean_release_bundle(&release_dir, &project_src, &dist_dir, &audit, &cfg).unwrap();
    let staged_names: Vec<String> = staged
        .iter()
        .map(|p| {
            p.strip_prefix(&dist_dir)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        staged_names,
        vec!["app_bin".to_string(), "public.json".to_string()]
    );
    assert!(!dist_dir.join("srv.json").exists());
    assert!(!dist_dir.join("my-map.json").exists());
    assert!(!dist_dir.join(".env").exists());
    assert!(!dist_dir.join("keys.pem").exists());
    assert!(!dist_dir.join("data/app.sqlite").exists());
}

#[cfg(unix)]
#[test]
fn test_unix_executable_script_ignored_in_release_dir_and_copy_if_distinct_blocks_parent_symlink() {
    use obf_artifact_scanner::io::fs_ops::{copy_if_distinct, is_compiled_release_binary};

    let tmp = tempfile::tempdir().unwrap();
    let release_dir = tmp.path().join("release");
    let project_src = tmp.path().join("project");
    let dist_dir = tmp.path().join("dist");
    std::fs::create_dir_all(&release_dir).unwrap();
    std::fs::create_dir_all(&project_src).unwrap();

    let real_bin = release_dir.join("my_app");
    std::fs::write(&real_bin, minimal_clean_elf64()).unwrap();
    make_executable(&real_bin);
    assert!(is_compiled_release_binary(&real_bin));

    // Extensionless `+x` shell script in release_dir must NOT be treated as a compiled binary
    // and must NOT cause `UnparseableBinary` during `stage_clean_release_bundle`.
    let helper_script = release_dir.join("run_helper");
    std::fs::write(&helper_script, b"#!/bin/sh\necho ok\n").unwrap();
    make_executable(&helper_script);
    assert!(!is_compiled_release_binary(&helper_script));

    let cfg = ObfConfig::from_preset(LevelPreset::High, Some(1));
    let audit = scan_project_artifacts(&project_src, &cfg).unwrap();
    let staged =
        stage_clean_release_bundle(&release_dir, &project_src, &dist_dir, &audit, &cfg).unwrap();
    assert_eq!(staged, vec![dist_dir.join("my_app")]);
    assert!(!dist_dir.join("run_helper").exists());

    // `copy_if_distinct` must reject symlinked parent directories on both `dst` and `src`.
    let real_sub = tmp.path().join("real_sub");
    std::fs::create_dir_all(&real_sub).unwrap();
    let link_sub = tmp.path().join("link_sub");
    std::os::unix::fs::symlink(&real_sub, &link_sub).unwrap();

    let src_file = tmp.path().join("src.txt");
    std::fs::write(&src_file, b"hello").unwrap();
    let dst_via_symlink_parent = link_sub.join("out.txt");
    let err_dst = copy_if_distinct(&src_file, &dst_via_symlink_parent).unwrap_err();
    assert_eq!(err_dst.kind(), std::io::ErrorKind::PermissionDenied);

    let src_in_real = real_sub.join("in.txt");
    std::fs::write(&src_in_real, b"hello").unwrap();
    let src_via_symlink_parent = link_sub.join("in.txt");
    let dst_plain = tmp.path().join("plain_out.txt");
    let err_src = copy_if_distinct(&src_via_symlink_parent, &dst_plain).unwrap_err();
    assert_eq!(err_src.kind(), std::io::ErrorKind::InvalidInput);
}
