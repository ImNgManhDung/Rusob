use obf_artifact_scanner::{ArtifactCategory, ArtifactEntry, SensitivityLevel};
use obf_config::{LevelPreset, ObfConfig};
use obf_evaluator::binary_audit::{
    audit_binaries, audit_single_binary, collect_compiled_binaries, contains_project_src_rs_path,
    derive_crate_markers, matches_marker,
};
use obf_evaluator::decompiler_adapter::{parse_rizin_aflj_count, probe_decompiled_nodes};
use obf_evaluator::graphify_adapter::{
    canonicalize_symbol_label, extract_graph_with_syn, parse_graphify_json, ExtractedEdge,
    ExtractedGraph, ExtractedNode,
};
use obf_evaluator::metrics::{
    compute_graph_metrics, compute_leak_score, compute_source_leak_metrics, count_leaked_doc_files,
    has_prohibited_dist_artifact, is_adversarial_obfuscator_ident,
};
use obf_evaluator::{
    evaluate_reconstruction, evaluate_reconstruction_with_config,
    render_markdown_report_with_paths, ReconstructionMetrics,
};
use std::path::Path;
use std::process::Command;

fn sym_node(name: &str) -> ExtractedNode {
    ExtractedNode {
        id: format!("src_lib_{name}"),
        label: name.to_string(),
        canonical_name: name.to_string(),
        source_file: "src/lib.rs".to_string(),
        is_file_node: false,
        is_external: false,
    }
}

fn compile_rustc_binary(src_path: &Path, out_path: &Path, strip: bool) {
    let mut cmd = Command::new("rustc");
    cmd.arg("--edition").arg("2021");
    if strip {
        cmd.args([
            "-C",
            "strip=symbols",
            "-C",
            "debuginfo=0",
            "-C",
            "opt-level=3",
        ]);
        #[cfg(target_env = "msvc")]
        cmd.args(["-C", "link-arg=/DEBUG:NONE"]);
    }
    let out = cmd
        .arg(src_path)
        .arg("-o")
        .arg(out_path)
        .output()
        .expect("invoke rustc");
    assert!(
        out.status.success(),
        "rustc failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_binary_audit_unstripped_vs_stripped_and_stdlib_filter() {
    let tmp = tempfile::tempdir().unwrap();
    let leak_rs = tmp.path().join("leak.rs");
    let clean_rs = tmp.path().join("clean.rs");
    let unstripped_bin = tmp.path().join("app_unstripped");
    let stripped_bin = tmp.path().join("app_stripped");

    std::fs::write(
        &leak_rs,
        r#"
#[inline(never)]
pub fn my_secret_crate_evaluate_token(x: u64) -> u64 {
    println!("src/secret_engine.rs:42 my_secret_crate::evaluate_token");
    x.wrapping_add(7)
}
fn main() {
    println!("{}", my_secret_crate_evaluate_token(10));
}
"#,
    )
    .unwrap();

    std::fs::write(
        &clean_rs,
        r#"
#[inline(never)]
fn k9(x: u64) -> u64 {
    x.wrapping_add(7)
}
fn main() {
    println!("{}", k9(10));
}
"#,
    )
    .unwrap();

    compile_rustc_binary(&leak_rs, &unstripped_bin, false);
    compile_rustc_binary(&clean_rs, &stripped_bin, true);

    let markers = vec!["my_secret_crate".to_string()];
    let (unstripped_nm, unstripped_str) = audit_single_binary(&unstripped_bin, &markers);
    #[cfg(not(target_env = "msvc"))]
    assert!(
        unstripped_nm >= 1,
        "expected unstripped binary to expose nm marker leak, got {unstripped_nm}"
    );
    #[cfg(target_env = "msvc")]
    let _ = unstripped_nm;
    assert!(
        unstripped_str >= 1,
        "expected unstripped binary to expose string leak, got {unstripped_str}"
    );

    let (stripped_nm, stripped_str) = audit_single_binary(&stripped_bin, &markers);
    assert_eq!(
        stripped_nm, 0,
        "stripped binary should have 0 nm marker leaks"
    );
    assert_eq!(
        stripped_str, 0,
        "stripped clean binary should have 0 string leaks (ignoring /rustc stdlib paths)"
    );

    // Ensure non-binary files in dist_dir are ignored during binary audit
    let dist_dir = tmp.path().join("dist");
    std::fs::create_dir_all(&dist_dir).unwrap();
    std::fs::copy(&stripped_bin, dist_dir.join("app_stripped")).unwrap();
    std::fs::write(dist_dir.join("notes.txt"), "my_secret_crate src/main.rs").unwrap();
    let dist_audit = audit_binaries(Some(&dist_dir), tmp.path(), &markers);
    assert_eq!(dist_audit.inspected_binaries.len(), 1);
    assert_eq!(dist_audit.nm_leaks, 0);
    assert_eq!(dist_audit.string_leaks, 0);
}

#[test]
fn test_src_path_leak_filter_ignores_rustc_and_cargo_registry() {
    assert!(contains_project_src_rs_path("src/cmd/ping.rs:279"));
    assert!(contains_project_src_rs_path("/tmp/myproj/src/lib.rs"));
    assert!(!contains_project_src_rs_path(
        "/rustc/0ef1bc386059596dada8fb65b50425aab2ea637a/library/core/src/cell/once.rs"
    ));
    assert!(!contains_project_src_rs_path(
        "/home/builder/.cargo/registry/src/index.crates.io/gimli/src/read/line.rs"
    ));
    assert!(!contains_project_src_rs_path(
        r"C:\Users\builder\.cargo\registry\src\index.crates.io\gimli\src\read\line.rs"
    ));
}

#[test]
fn test_derive_crate_markers_from_cargo_toml() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"mini-redis\"\nversion = \"0.1.0\"\n\n[[bin]]\nname = \"mini-redis-server\"\n",
    )
    .unwrap();
    let markers = derive_crate_markers(tmp.path());
    assert!(markers.contains(&"mini-redis".to_string()));
    assert!(markers.contains(&"mini_redis".to_string()));
    assert!(markers.contains(&"mini-redis-server".to_string()));
    assert!(markers.contains(&"mini_redis_server".to_string()));
}

#[test]
fn test_adversarial_filter_math_distinguishes_classic_decoys_from_stealth() {
    let orig = ExtractedGraph {
        nodes: vec![
            sym_node("Frame"),
            sym_node("Db"),
            sym_node("secret_parse"),
            sym_node("compute_ttl"),
        ],
        edges: vec![ExtractedEdge {
            source_name: "Frame".to_string(),
            target_name: "secret_parse".to_string(),
            relation: "calls".to_string(),
        }],
        used_graphify: true,
    };

    // Classic mode: 2 domain symbols leaked verbatim + 5 recognizable obfuscator/decoy nodes
    let obf_classic = ExtractedGraph {
        nodes: vec![
            sym_node("Frame"),
            sym_node("Db"),
            sym_node("_obf_a1b2c3d4"),
            sym_node("__obf_decrypt_str"),
            sym_node("__obf_env_shield_deadbeef"),
            sym_node("verify_attestation_digest_1234"),
            sym_node("unseal_session_envelope_9999"),
        ],
        edges: vec![],
        used_graphify: true,
    };

    let m_classic = compute_graph_metrics(&orig, &obf_classic, None);
    assert_eq!(m_classic.baseline_nodes, 4);
    assert_eq!(m_classic.obf_src_nodes, 7);
    assert_eq!(m_classic.symbol_recovery_pct, 50.0);
    assert_eq!(
        m_classic.filtered_symbol_recovery_pct, 50.0,
        "Recall-based filtered recovery reports 2/4 = 50% leaked baseline symbols"
    );
    assert_eq!(m_classic.edge_recovery_pct, 0.0);

    // Stealth mode: 2 domain symbols leaked + 5 plausible stealth identifiers.
    // Under Recall-based scoring, adding stealth decoys MUST NOT dilute the 50% leak rate.
    let obf_stealth = ExtractedGraph {
        nodes: vec![
            sym_node("Frame"),
            sym_node("Db"),
            sym_node("align_lease_epoch_1a2b"),
            sym_node("probe_buffer_digest_3c4d"),
            sym_node("fold_index_nonce_5e6f"),
            sym_node("audit_header_guard_7788"),
            sym_node("sync_ticket_pulse_99aa"),
        ],
        edges: vec![],
        used_graphify: true,
    };

    let m_stealth = compute_graph_metrics(&orig, &obf_stealth, None);
    assert_eq!(m_stealth.symbol_recovery_pct, 50.0);
    assert_eq!(
        m_stealth.filtered_symbol_recovery_pct, 50.0,
        "injecting stealth decoy bloat must not dilute Recall of leaked baseline symbols"
    );

    assert!(is_adversarial_obfuscator_ident("_obf_1234"));
    assert!(is_adversarial_obfuscator_ident("__obf_decrypt_str"));
    assert!(is_adversarial_obfuscator_ident("__RUSOB_ARENA"));
    assert!(is_adversarial_obfuscator_ident(
        "verify_attestation_digest_1"
    ));
    assert!(!is_adversarial_obfuscator_ident("align_lease_epoch_1a2b"));
}

#[test]
fn test_syn_fallback_and_graphify_parser_normalization() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(
        proj.join("src/lib.rs"),
        r#"
pub trait Scorer {
    fn score(&self, v: u64) -> u64;
}
pub struct Engine {
    bias: u64,
}
impl Scorer for Engine {
    fn score(&self, v: u64) -> u64 {
        helper_mix(v + self.bias)
    }
}
fn helper_mix(x: u64) -> u64 {
    x ^ 0x55
}
pub fn run(e: &Engine, v: u64) -> u64 {
    e.score(v)
}
"#,
    )
    .unwrap();

    let syn_graph = extract_graph_with_syn(&proj, true).unwrap();
    assert!(!syn_graph.used_graphify);
    let syms: Vec<&str> = syn_graph
        .symbol_nodes()
        .map(|n| n.canonical_name.as_str())
        .collect();
    assert!(syms.contains(&"Scorer"));
    assert!(syms.contains(&"Engine"));
    assert!(syms.contains(&"score"));
    assert!(syms.contains(&"helper_mix"));
    assert!(syms.contains(&"run"));

    assert!(syn_graph.edges.iter().any(|e| {
        e.source_name == "score" && e.target_name == "helper_mix" && e.relation == "calls"
    }));
    assert!(syn_graph.edges.iter().any(|e| {
        e.source_name == "Engine" && e.target_name == "Scorer" && e.relation == "implements"
    }));

    // Verify Graphify JSON parser canonicalizes methods, generics, file nodes, and external nodes
    let sample_json = r#"{
        "nodes": [
            {"id": "src_lib", "label": "lib.rs", "source_file": "src/lib.rs"},
            {"id": "string", "label": "String", "source_file": ""},
            {"id": "src_lib_engine", "label": "Engine<'a>", "source_file": "src/lib.rs"},
            {"id": "src_lib_score", "label": ".score()", "source_file": "src/lib.rs"},
            {"id": "src_lib_helper", "label": "helper_mix()", "source_file": "src/lib.rs"}
        ],
        "edges": [
            {"source": "src_lib", "target": "src_lib_engine", "relation": "contains"},
            {"source": "src_lib_score", "target": "string", "relation": "references"},
            {"source": "src_lib_score", "target": "src_lib_helper", "relation": "calls"}
        ]
    }"#;
    let parsed = parse_graphify_json(sample_json).unwrap();
    assert_eq!(parsed.symbol_nodes().count(), 3);
    assert_eq!(parsed.edges.len(), 1);
    assert_eq!(parsed.edges[0].source_name, "score");
    assert_eq!(parsed.edges[0].target_name, "helper_mix");
    assert_eq!(
        canonicalize_symbol_label(".compute_bonus()"),
        "compute_bonus"
    );
    assert_eq!(
        canonicalize_symbol_label("SecretWeights<'a>"),
        "SecretWeights"
    );
}

#[test]
fn test_evaluate_reconstruction_dist_bundle_has_zero_nodes_and_is_non_destructive() {
    let tmp = tempfile::tempdir().unwrap();
    let orig = tmp.path().join("orig");
    let obf = tmp.path().join("obf");
    let dist = tmp.path().join("dist");
    std::fs::create_dir_all(orig.join("src")).unwrap();
    std::fs::create_dir_all(obf.join("src")).unwrap();
    std::fs::create_dir_all(&dist).unwrap();

    std::fs::write(
        orig.join("Cargo.toml"),
        "[package]\nname = \"demo_eval\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        orig.join("src/lib.rs"),
        "pub fn entry(v: u64) -> u64 { helper_calc(v) }\nfn helper_calc(x: u64) -> u64 { x + 1 }\n",
    )
    .unwrap();
    std::fs::write(
        obf.join("src/lib.rs"),
        "pub fn entry(v: u64) -> u64 { _obf_9988(v) }\nfn _obf_9988(x: u64) -> u64 { x + 1 }\n",
    )
    .unwrap();

    // Compile a clean stripped binary into dist_dir (0 source files)
    let bin_src = tmp.path().join("bin_main.rs");
    std::fs::write(&bin_src, "fn main() {}\n").unwrap();
    compile_rustc_binary(&bin_src, &dist.join("demo_eval"), true);

    let metrics = evaluate_reconstruction(&orig, &obf, Some(&dist), &[]).unwrap();
    assert_eq!(metrics.baseline_nodes, 2);
    assert_eq!(metrics.obf_src_nodes, 2);
    assert_eq!(metrics.dist_bundle_nodes, 0);
    assert_eq!(metrics.symbol_recovery_pct, 50.0);
    assert_eq!(metrics.filtered_symbol_recovery_pct, 50.0);
    assert_eq!(metrics.edge_recovery_pct, 0.0);
    assert_eq!(metrics.binary_nm_leaks, 0);
    assert_eq!(metrics.binary_string_leaks, 0);
    assert_eq!(metrics.leaked_doc_files, 0);
    assert_eq!(metrics.leaked_secrets, 0);

    // Input directories must remain completely untouched (no graphify-out pollution)
    assert!(!orig.join("graphify-out").exists());
    assert!(!obf.join("graphify-out").exists());
    assert!(!dist.join("graphify-out").exists());

    // Verify leaked documentation in dist_dir is detected by obf-artifact-scanner integration
    std::fs::write(dist.join("README.md"), "# Internal Architecture\n").unwrap();
    let metrics_leaked = evaluate_reconstruction(&orig, &obf, Some(&dist), &[]).unwrap();
    assert_eq!(metrics_leaked.leaked_doc_files, 1);
    assert_eq!(metrics_leaked.dist_bundle_nodes, 0);
}

#[test]
fn test_decompiler_parser_and_doc_leak_and_report_rendering() {
    assert_eq!(
        parse_rizin_aflj_count("[{\"name\":\"main\"},{\"name\":\"fn2\"}]"),
        Some(2)
    );
    assert_eq!(parse_rizin_aflj_count("not json"), None);
    assert_eq!(probe_decompiled_nodes(&[]), None);

    let entries = vec![
        ArtifactEntry {
            rel_path: "LICENSE".to_string(),
            category: ArtifactCategory::Documentation,
            sensitivity: SensitivityLevel::Public,
            copy_to_obf_tree: true,
            copy_to_dist: true,
        },
        ArtifactEntry {
            rel_path: "ARCHITECTURE.md".to_string(),
            category: ArtifactCategory::Documentation,
            sensitivity: SensitivityLevel::Internal,
            copy_to_obf_tree: false,
            copy_to_dist: false,
        },
        ArtifactEntry {
            rel_path: "src/lib.rs".to_string(),
            category: ArtifactCategory::RustSource,
            sensitivity: SensitivityLevel::Internal,
            copy_to_obf_tree: true,
            copy_to_dist: false,
        },
    ];
    assert_eq!(count_leaked_doc_files(&entries), 1);

    let metrics = ReconstructionMetrics {
        baseline_nodes: 10,
        obf_src_nodes: 14,
        dist_bundle_nodes: 0,
        symbol_recovery_pct: 40.0,
        filtered_symbol_recovery_pct: 66.7,
        edge_recovery_pct: 25.0,
        file_recovery_pct: 20.0,
        baseline_string_literals: 8,
        leaked_string_literals: 2,
        string_leak_pct: 25.0,
        leaked_doc_files: 0,
        leaked_secrets: 0,
        binary_nm_leaks: 0,
        binary_obf_symbol_leaks: 0,
        binary_string_leaks: 0,
        leak_score: 33.0,
        parse_errors: 0,
        critical_failure: false,
        decompiled_nodes: None,
    };
    let md = render_markdown_report_with_paths(
        &metrics,
        Some(Path::new("/tmp/orig")),
        Some(Path::new("/tmp/obf")),
        Some(Path::new("/tmp/dist")),
    );
    assert!(md.contains("# Anti-Reconstruction Evaluation Report"));
    assert!(md.contains("| Baseline AST Symbol Nodes | 10 |"));
    assert!(md.contains("| Release Dist Bundle AST Nodes | 0 |"));
    assert!(md.contains("| Raw Symbol Recovery | 40.0% |"));
    assert!(md.contains("| Module File Recovery | 20.0% |"));
    assert!(md.contains("| Plaintext String Literal Leaks | 2/8 (25.0%) |"));
    assert!(md.contains("| Overall Leak Score (lower is better) | 33.0 / 100.0 |"));
    assert!(md.contains("| Decompiled Function Nodes | N/A (decompiler unavailable) |"));
}

#[test]
fn test_source_leak_metrics_and_composite_leak_score() {
    use obf_evaluator::metrics::{compute_leak_score, compute_source_leak_metrics};

    let tmp = tempfile::tempdir().unwrap();
    let orig = tmp.path().join("orig");
    let obf = tmp.path().join("obf");
    std::fs::create_dir_all(orig.join("src")).unwrap();
    std::fs::create_dir_all(obf.join("src")).unwrap();

    std::fs::write(
        orig.join("src/lib.rs"),
        "mod secret_mod;\npub fn run() -> &'static str { secret_mod::msg() }\n",
    )
    .unwrap();
    std::fs::write(
        orig.join("src/secret_mod.rs"),
        "#[doc = \"internal doc\"]\npub fn msg() -> &'static str { \"super_secret_token\" }\n",
    )
    .unwrap();

    // Obfuscated version renamed `secret_mod.rs` and encrypted `"super_secret_token"`.
    std::fs::write(
        obf.join("src/lib.rs"),
        "mod m9a2;\npub fn run() -> &'static str { m9a2::f1() }\n",
    )
    .unwrap();
    std::fs::write(
        obf.join("src/m9a2.rs"),
        "pub fn f1() -> &'static str { \"\" }\n",
    )
    .unwrap();

    let src_metrics = compute_source_leak_metrics(&orig, &obf, &[]);
    assert_eq!(src_metrics.file_recovery_pct, 0.0);
    assert_eq!(src_metrics.baseline_string_literals, 1);
    assert_eq!(src_metrics.leaked_string_literals, 0);
    assert_eq!(src_metrics.string_leak_pct, 0.0);

    let zero_leak_score = compute_leak_score(0.0, 0.0, 0.0, 0.0, 0, 0, 0, 0, 0);
    assert_eq!(zero_leak_score, 0.0);

    let full_leak_score = compute_leak_score(100.0, 100.0, 100.0, 100.0, 1, 1, 1, 1, 1);
    assert_eq!(full_leak_score, 100.0);
}

#[test]
fn test_binary_audit_detects_obf_symbol_leaks_when_unstripped() {
    use obf_evaluator::binary_audit::audit_single_binary_detailed;

    let tmp = tempfile::tempdir().unwrap();
    let obf_leak_rs = tmp.path().join("obf_leak.rs");
    let unstripped_bin = tmp.path().join("obf_unstripped");
    let stripped_bin = tmp.path().join("obf_stripped");

    std::fs::write(
        &obf_leak_rs,
        r#"
#[inline(never)]
pub fn __obf_decrypt_1234(x: u64) -> u64 {
    x.wrapping_add(1)
}
fn main() {
    println!("{}", __obf_decrypt_1234(41));
}
"#,
    )
    .unwrap();

    compile_rustc_binary(&obf_leak_rs, &unstripped_bin, false);
    compile_rustc_binary(&obf_leak_rs, &stripped_bin, true);

    let (nm_unstripped, obf_nm_unstripped, _str) =
        audit_single_binary_detailed(&unstripped_bin, &[]);
    #[cfg(not(target_env = "msvc"))]
    {
        if cfg!(unix) {
            assert!(
                obf_nm_unstripped >= 1,
                "expected unstripped binary to expose __obf_ symbol leak, got {obf_nm_unstripped}"
            );
        } else {
            assert!(
                nm_unstripped >= 1 || obf_nm_unstripped >= 1,
                "expected unstripped binary to expose symbol leak, got nm={nm_unstripped}, obf={obf_nm_unstripped}"
            );
        }
    }
    #[cfg(target_env = "msvc")]
    {
        // MSVC executables do not store internal Rust function symbols in the PE file,
        // so verify PE export table detection via an unstripped cdylib export as well.
        let _ = (nm_unstripped, obf_nm_unstripped);
        let dll_rs = tmp.path().join("obf_leak_dll.rs");
        let dll_path = tmp.path().join("obf_leak_dll.dll");
        std::fs::write(
            &dll_rs,
            r#"
#[no_mangle]
pub extern "C" fn __obf_decrypt_1234(x: u64) -> u64 {
    x.wrapping_add(1)
}
"#,
        )
        .unwrap();
        let dll_out = Command::new("rustc")
            .args(["--edition", "2021", "--crate-type", "cdylib"])
            .arg(&dll_rs)
            .arg("-o")
            .arg(&dll_path)
            .output()
            .expect("invoke rustc for cdylib");
        assert!(
            dll_out.status.success(),
            "cdylib rustc failed: {}",
            String::from_utf8_lossy(&dll_out.stderr)
        );
        let (_nm_dll, obf_nm_dll, _str_dll) = audit_single_binary_detailed(&dll_path, &[]);
        assert!(
            obf_nm_dll >= 1,
            "expected PE cdylib export to expose __obf_ symbol leak, got {obf_nm_dll}"
        );
    }

    let (_nm_s, obf_nm_stripped, _str_s) = audit_single_binary_detailed(&stripped_bin, &[]);
    assert_eq!(
        obf_nm_stripped, 0,
        "stripped binary should have 0 __obf_ symbol leaks"
    );
}

#[test]
fn test_canonicalize_symbol_label_and_multi_file_graph_metrics_and_leak_score_weights() {
    assert_eq!(canonicalize_symbol_label("Foo::<T>::bar()"), "bar");
    assert_eq!(
        canonicalize_symbol_label("<Engine as Scorer>::score()"),
        "score"
    );
    assert_eq!(canonicalize_symbol_label("foo::bar::<T>()"), "bar");
    assert_eq!(
        canonicalize_symbol_label("<Foo<Bar> as Trait<Baz>>::method::<usize>()"),
        "method"
    );

    let orig = ExtractedGraph {
        nodes: vec![
            ExtractedNode {
                id: "a_new".into(),
                label: "new".into(),
                canonical_name: "new".into(),
                source_file: "src/a.rs".into(),
                is_file_node: false,
                is_external: false,
            },
            ExtractedNode {
                id: "b_new".into(),
                label: "new".into(),
                canonical_name: "new".into(),
                source_file: "src/b.rs".into(),
                is_file_node: false,
                is_external: false,
            },
            ExtractedNode {
                id: "c_new".into(),
                label: "new".into(),
                canonical_name: "new".into(),
                source_file: "src/c.rs".into(),
                is_file_node: false,
                is_external: false,
            },
        ],
        edges: Vec::new(),
        used_graphify: true,
    };
    let obf = ExtractedGraph {
        nodes: vec![
            ExtractedNode {
                id: "x_new".into(),
                label: "new".into(),
                canonical_name: "new".into(),
                source_file: "src/x.rs".into(),
                is_file_node: false,
                is_external: false,
            },
            ExtractedNode {
                id: "b_obf".into(),
                label: "_obf_11".into(),
                canonical_name: "_obf_11".into(),
                source_file: "src/b.rs".into(),
                is_file_node: false,
                is_external: false,
            },
        ],
        edges: Vec::new(),
        used_graphify: true,
    };
    let gm = compute_graph_metrics(&orig, &obf, None);
    assert!(
        (gm.symbol_recovery_pct - (100.0 / 3.0)).abs() < 0.01,
        "expected ~33.33% recovery across 3 files when 1 `new` survives, got {}",
        gm.symbol_recovery_pct
    );
    assert!((gm.filtered_symbol_recovery_pct - (100.0 / 3.0)).abs() < 0.01);

    // Normalized leak score weights must reach 100.0 even without hard leaks when all percentages are 100%.
    assert_eq!(
        compute_leak_score(100.0, 100.0, 100.0, 100.0, 0, 0, 0, 0, 0),
        100.0
    );
}

#[test]
fn test_eval_with_config_dual_audit_prohibited_dist_cstr_corrupt_elf_and_report() {
    let tmp = tempfile::tempdir().unwrap();
    let orig = tmp.path().join("orig");
    let obf = tmp.path().join("obf");
    let dist = tmp.path().join("dist");
    std::fs::create_dir_all(orig.join("src")).unwrap();
    std::fs::create_dir_all(obf.join("src")).unwrap();
    std::fs::create_dir_all(&dist).unwrap();

    std::fs::write(
        orig.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/db\"]\n",
    )
    .unwrap();
    std::fs::create_dir_all(orig.join("crates/db")).unwrap();
    std::fs::write(
        orig.join("crates/db/Cargo.toml"),
        "[package]\nname = \"db\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        orig.join("src/lib.rs"),
        "pub fn cmsg() -> &'static ::core::ffi::CStr { c\"secret_cstr_token\" }\n",
    )
    .unwrap();
    std::fs::write(
        obf.join("src/lib.rs"),
        "pub fn cmsg() -> &'static ::core::ffi::CStr { c\"secret_cstr_token\" }\n",
    )
    .unwrap();

    let markers = derive_crate_markers(&orig);
    assert!(markers.contains(&"db".to_string()));
    assert!(matches_marker("_ZN2db4initE", "db"));
    assert!(matches_marker("db::init", "db"));
    assert!(!matches_marker("stdlib", "db"));
    assert!(!matches_marker("debug", "db"));

    // Plaintext LitCStr must be tracked in baseline/leaked strings.
    let src_leaks = compute_source_leak_metrics(&orig, &obf, &[]);
    assert_eq!(src_leaks.baseline_string_literals, 1);
    assert_eq!(src_leaks.leaked_string_literals, 1);

    // 1. Public README in dist with allowlist passes; secret in obf is STILL audited when dist is Some.
    std::fs::write(dist.join("README.md"), "# Public Docs\n").unwrap();
    let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(1));
    cfg.artifacts.public_allowlist = vec!["README.md".to_string()];

    let clean_eval =
        evaluate_reconstruction_with_config(&orig, &obf, Some(&dist), &[], &cfg).unwrap();
    assert_eq!(clean_eval.leaked_doc_files, 0);
    assert!(!clean_eval.critical_failure);

    let md = render_markdown_report_with_paths(&clean_eval, None, None, Some(&dist));
    assert!(md.contains("| Parse Errors | 0 |"));
    assert!(md.contains("| Critical Failure | false |"));

    // Secret in obfuscated_dir must still fail even when `dist_dir` is `Some`.
    let synthetic_env_secret = ["DB_", "PASS", "WORD", "=", "r9K2mQ7x", "L4vN8pT1", "\n"].concat();
    std::fs::write(obf.join(".env"), synthetic_env_secret).unwrap();
    let obf_secret_eval =
        evaluate_reconstruction_with_config(&orig, &obf, Some(&dist), &[], &cfg).unwrap();
    assert!(obf_secret_eval.leaked_secrets >= 1);
    assert!(obf_secret_eval.critical_failure);
    std::fs::remove_file(obf.join(".env")).unwrap();

    // 2. Prohibited categories in dist must set has_prohibited_dist_artifact + critical_failure.
    for (fname, cat) in [
        ("dump.sql", ArtifactCategory::Database),
        ("app.sqlite", ArtifactCategory::Database),
        ("helper.py", ArtifactCategory::NonRustSource),
        ("openapi.json", ArtifactCategory::ApiSchema),
        ("app.pdb", ArtifactCategory::DebugSymbol),
    ] {
        assert!(has_prohibited_dist_artifact(&[ArtifactEntry {
            rel_path: fname.to_string(),
            category: cat,
            sensitivity: SensitivityLevel::Internal,
            copy_to_obf_tree: false,
            copy_to_dist: false,
        }]));
    }
    std::fs::write(dist.join("dump.sqlite"), b"SQLite format 3\0").unwrap();
    let db_eval = evaluate_reconstruction_with_config(&orig, &obf, Some(&dist), &[], &cfg).unwrap();
    assert!(db_eval.critical_failure);
    std::fs::remove_file(dist.join("dump.sqlite")).unwrap();

    // 3. Corrupt ELF binary in dist must fail closed (binary_nm_leaks >= 1, critical_failure = true).
    std::fs::write(dist.join("bad_elf"), b"\x7fELFcorrupt_truncated_binary").unwrap();
    let corrupt_eval =
        evaluate_reconstruction_with_config(&orig, &obf, Some(&dist), &[], &cfg).unwrap();
    assert!(corrupt_eval.binary_nm_leaks >= 1);
    assert!(corrupt_eval.critical_failure);
    std::fs::remove_file(dist.join("bad_elf")).unwrap();

    // 4. Target-triple release binary discovery `target/<triple>/release/<bin>`.
    let triple_bin = obf.join("target/x86_64-unknown-linux-gnu/release/app");
    std::fs::create_dir_all(triple_bin.parent().unwrap()).unwrap();
    let bin_src = tmp.path().join("triple_main.rs");
    std::fs::write(&bin_src, "fn main() {}\n").unwrap();
    compile_rustc_binary(&bin_src, &triple_bin, true);
    let found_bins = collect_compiled_binaries(None, &obf);
    assert!(
        found_bins.contains(&triple_bin),
        "expected target/<triple>/release binary in {:?}",
        found_bins
    );
}
