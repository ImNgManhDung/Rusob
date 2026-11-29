use obf_codegen::generate_rust_code;
use obf_config::{LevelPreset, ObfConfig, StringAlgorithm};
use obf_mapping::MappingStore;
use obf_parser::{parse_rust_file, resolve_symbols, PassContext};
use obf_passes::fuzzing::{
    fuzz_control_flow_and_numeric, fuzz_dead_code_pass, fuzz_pipeline_arbitrary, fuzz_rename_pass,
    fuzz_runtime_shield_pass, fuzz_server_split_pass, fuzz_string_encrypt_pass,
    fuzz_virtualize_pass,
};
use obf_passes::PassPipeline;
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use syn::visit_mut::VisitMut;

fn run_all_fuzz_targets(data: &[u8]) {
    fuzz_pipeline_arbitrary(data);
    fuzz_virtualize_pass(data);
    fuzz_string_encrypt_pass(data);
    fuzz_control_flow_and_numeric(data);
    fuzz_dead_code_pass(data);
    fuzz_rename_pass(data);
    fuzz_runtime_shield_pass(data);
    fuzz_server_split_pass(data);
}

#[test]
fn fuzz_smoke_adversarial_and_malformed_bytes() {
    let curated_edge_inputs: &[&[u8]] = &[
        b"",
        b"\x00\xff\xfe",
        b"\x0f\x01\x02\x03\xc3\x28\xff\xff",
        b"\xff\x11\x22\x33(((((((((((((((((((",
        b"\x7f\xaa\xbb\xcc#[obf(virtualize, =, ???)] fn broken( { \"unclosed",
        b"\x55\x10\x20\x30fn big() -> u128 { 99999999999999999999999999999999999999u128 }",
        b"\xff\x01\x02\x03const X: [u8; 99999999999999999999] = [];",
        b"\x0c\x01\x02\x03#![no_std]\n#![forbid(unsafe_code)]\nfn f() { let _ = \"abcdef\"; }",
        b"\x1c\xaa\xbb\xccfn g() { let _ = b\"\\x00\\xffhello\"; let _ = c\"cstring\"; }",
        b"\xfc\x01\x02\x03#[obf(virtualize)] impl S { fn m(self) -> Result<(), u32> { Ok(()) } }",
    ];
    for input in curated_edge_inputs {
        run_all_fuzz_targets(input);
    }

    let mut rng = ChaCha8Rng::seed_from_u64(0xF022_5EED_0001);
    for _ in 0..200 {
        let len = rng.gen_range(0..=512);
        let mut buf = vec![0u8; len];
        rng.fill(&mut buf[..]);
        run_all_fuzz_targets(&buf);
    }
}

#[test]
fn fuzz_smoke_mutated_valid_rust_corpus() {
    let corpus: &[&str] = &[
        r#"
        const KEY: &str = "CONST_KEY_123";
        #[obf(virtualize)]
        fn mix(x: i32, y: u8) -> i32 {
            let mut a = x.wrapping_add(y as i32);
            if a > 0 { a = a ^ 0x55; }
            a
        }
        "#,
        r#"
        struct Node { val: i64 }
        impl Node {
            #[obf(virtualize)]
            fn tick(&mut self, d: i32) -> i64 {
                self.val += d as i64;
                self.val
            }
        }
        "#,
        r#"
        fn text_ops(v: &mut Vec<String>) {
            let s = "ephemeral_secret_value";
            v.push(s.to_string());
            if v.is_empty() && "nested_short_circuit".len() > 2 {
                println!("printed_{}", "ok_str");
            }
        }
        "#,
        r#"
        #![no_std]
        #![forbid(unsafe_code)]
        #[obf(virtualize)]
        pub fn safe_crc(buf: &[u8]) -> u32 {
            let mut h = 0x811c_9dc5u32;
            let mut i = 0usize;
            while i < buf.len() {
                h ^= buf[i] as u32;
                h = h.wrapping_mul(0x0100_0193u32);
                i += 1;
            }
            h
        }
        "#,
        r#"
        async fn async_skipped(x: i32) -> i32 {
            x + 1
        }
        fn generic_skipped<T>(v: T) -> T { v }
        const fn const_skipped(a: u32) -> u32 { a * 2 + 1 }
        "#,
        r#"
        fn cfg_nested(n: i32) -> i32 {
            let mut res = 0;
            for i in 0..n {
                match i % 3 {
                    0 => {
                        if n > 4 {
                            res += i * 2;
                        } else {
                            res -= 1;
                        }
                    }
                    1 => res ^= i,
                    _ => res = res.wrapping_add(3),
                }
            }
            res
        }
        "#,
    ];

    let mut rng = ChaCha8Rng::seed_from_u64(0xF022_5EED_0002);
    for &seed_src in corpus {
        for _ in 0..24 {
            let header = [
                rng.gen::<u8>(),
                rng.gen::<u8>(),
                rng.gen::<u8>(),
                rng.gen::<u8>(),
            ];
            let mut bytes = Vec::with_capacity(4 + seed_src.len());
            bytes.extend_from_slice(&header);
            bytes.extend_from_slice(seed_src.as_bytes());
            run_all_fuzz_targets(&bytes);

            let mutations = rng.gen_range(1..=4);
            for _ in 0..mutations {
                if bytes.len() > 4 {
                    let idx = rng.gen_range(4..bytes.len());
                    match rng.gen_range(0..3) {
                        0 => bytes[idx] ^= rng.gen_range(1..=0x7f),
                        1 => {
                            let b = b"(){}[];\"\\0\n #[obf(virtualize)]"[rng.gen_range(0..28)];
                            bytes[idx] = b;
                        }
                        _ => {
                            bytes.remove(idx);
                        }
                    }
                }
            }
            run_all_fuzz_targets(&bytes);
        }
    }
}

fn strip_obf_attrs_for_rustc(file: &mut syn::File) {
    struct AttrStripper;
    impl VisitMut for AttrStripper {
        fn visit_item_fn_mut(&mut self, i: &mut syn::ItemFn) {
            i.attrs.retain(|a| !a.path().is_ident("obf"));
            syn::visit_mut::visit_item_fn_mut(self, i);
        }
        fn visit_impl_item_fn_mut(&mut self, i: &mut syn::ImplItemFn) {
            i.attrs.retain(|a| !a.path().is_ident("obf"));
            syn::visit_mut::visit_impl_item_fn_mut(self, i);
        }
    }
    AttrStripper.visit_file_mut(file);
}

#[test]
fn fuzz_smoke_rustc_oracle_valid_corpus_compiles_with_deny_warnings() {
    let std_corpus = r#"
pub fn oracle_mix(x: i32, arr: &[u32; 4]) -> (i32, u32, String) {
    let base: isize = -19;
    let idx = arr[2usize];
    let msg = "ORACLE_SECRET_TOKEN_VALID_V1";
    let total = x.wrapping_add(base as i32).wrapping_add(idx as i32);
    if (total & 1) == 0 && msg.len() > 4 {
        println!("dbg={total}");
    }
    (total, idx, format!("{msg}:{total}"))
}
"#;
    let nostd_corpus = r#"
#![no_std]
#![forbid(unsafe_code)]

pub fn oracle_crc(buf: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5u32;
    let mut i: usize = 0usize;
    while i < buf.len() {
        h ^= buf[i] as u32;
        h = h.wrapping_mul(0x0100_0193u32);
        i += 1;
    }
    h
}
"#;

    let mut rng = ChaCha8Rng::seed_from_u64(0xF022_0BAC_1E01);
    let tmp_dir = std::env::temp_dir().join(format!("rusob_fuzz_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let pipeline = PassPipeline::new();
    for (case_idx, (src, is_no_std)) in [
        (std_corpus, false),
        (std_corpus, false),
        (std_corpus, false),
        (nostd_corpus, true),
        (nostd_corpus, true),
        (nostd_corpus, true),
    ]
    .into_iter()
    .enumerate()
    {
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(rng.gen::<u64>()));
        cfg.rename.stealth_names = (case_idx % 2) == 0;
        cfg.numeric.mba_depth = if case_idx % 3 == 0 { 3 } else { 2 };
        cfg.runtime_shield.key_coupling = (case_idx & 1) == 1;
        cfg.strings.cache_strings = (case_idx & 2) != 0;
        cfg.strings.algorithm = if (case_idx % 2) == 0 {
            StringAlgorithm::Xor
        } else {
            StringAlgorithm::ChaCha20
        };
        cfg.virtualize.enabled = case_idx == 2 || case_idx == 5;
        cfg.virtualize.obfuscate_interpreter = true;
        cfg.virtualize.strict = false;

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs")
            .with_no_std(is_no_std)
            .with_allow_unsafe_code(!is_no_std);
        pipeline.run_all(&mut ast, &mut ctx).unwrap();
        strip_obf_attrs_for_rustc(&mut ast);
        let out_code = generate_rust_code(&ast);

        let rs_path = tmp_dir.join(format!("oracle_{case_idx}.rs"));
        let rlib_path = tmp_dir.join(format!("liboracle_{case_idx}.rlib"));
        std::fs::write(&rs_path, &out_code).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021", "--crate-type", "lib", "-D", "warnings"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&rlib_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "fuzz oracle rustc failed for case {case_idx}:\n{}\n--- code ---\n{out_code}",
            String::from_utf8_lossy(&compile.stderr)
        );
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
