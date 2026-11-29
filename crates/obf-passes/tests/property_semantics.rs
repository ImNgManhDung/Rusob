use obf_codegen::generate_rust_code;
use obf_config::{LevelPreset, ObfConfig, StringAlgorithm};
use obf_mapping::MappingStore;
use obf_parser::{parse_rust_file, resolve_symbols, PassContext};
use obf_passes::PassPipeline;
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use std::process::Command;

fn run_full_pipeline(src: &str, cfg: &ObfConfig) -> (String, String) {
    let mut ast = parse_rust_file(src).expect("generated source must parse");
    let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
    let mut mapping = MappingStore::new(cfg.general.seed);
    let mut ctx = PassContext::new(cfg, &mut symbols, &mut mapping, "src/main.rs");
    PassPipeline::new()
        .run_all(&mut ast, &mut ctx)
        .expect("pipeline must succeed on generated valid program");
    let out = generate_rust_code(&ast);
    assert!(
        parse_rust_file(&out).is_ok(),
        "obfuscated output failed to re-parse:\n{out}"
    );
    let map_json = mapping.to_json().expect("serialize mapping");
    (out, map_json)
}

fn compile_and_run_differential(plain_src: &str, obf_src: &str, opt_release: bool, tag: &str) {
    let dir = tempfile::tempdir().expect("tempdir");
    let plain_rs = dir.path().join("plain.rs");
    let plain_bin = dir.path().join("plain_bin");
    let obf_rs = dir.path().join("obf.rs");
    let obf_bin = dir.path().join("obf_bin");
    std::fs::write(&plain_rs, plain_src).expect("write plain.rs");
    std::fs::write(&obf_rs, obf_src).expect("write obf.rs");

    let mut plain_cmd = Command::new("rustc");
    plain_cmd.args(["--edition", "2021"]);
    if opt_release {
        plain_cmd.args(["-C", "opt-level=2"]);
    }
    let plain_comp = plain_cmd
        .arg(&plain_rs)
        .arg("-o")
        .arg(&plain_bin)
        .output()
        .expect("compile plain");
    assert!(
        plain_comp.status.success(),
        "[{tag}] generated plain source failed to compile:\n{}\nsource:\n{plain_src}",
        String::from_utf8_lossy(&plain_comp.stderr)
    );

    let mut obf_cmd = Command::new("rustc");
    obf_cmd.args(["--edition", "2021"]);
    if opt_release {
        obf_cmd.args(["-C", "opt-level=2"]);
    }
    let obf_comp = obf_cmd
        .arg(&obf_rs)
        .arg("-o")
        .arg(&obf_bin)
        .output()
        .expect("compile obf");
    assert!(
        obf_comp.status.success(),
        "[{tag}] obfuscated output failed to compile:\n{}\nsource:\n{obf_src}",
        String::from_utf8_lossy(&obf_comp.stderr)
    );

    let plain_out = Command::new(&plain_bin).output().expect("run plain");
    let obf_out = Command::new(&obf_bin).output().expect("run obf");
    assert!(
        plain_out.status.success(),
        "[{tag}] plain binary failed: {:?}",
        plain_out.status
    );
    assert!(
        obf_out.status.success(),
        "[{tag}] obf binary failed: {:?}\nstderr: {}",
        obf_out.status,
        String::from_utf8_lossy(&obf_out.stderr)
    );
    assert_eq!(
        obf_out.stdout,
        plain_out.stdout,
        "[{tag}] differential stdout mismatch!\nplain:\n{}\nobf:\n{}",
        String::from_utf8_lossy(&plain_out.stdout),
        String::from_utf8_lossy(&obf_out.stdout)
    );
}

#[derive(Clone, Copy)]
struct IntWidthSpec {
    ty: &'static str,
    signed: bool,
    bits: u32,
}

const INT_WIDTHS: &[IntWidthSpec] = &[
    IntWidthSpec {
        ty: "i8",
        signed: true,
        bits: 8,
    },
    IntWidthSpec {
        ty: "u8",
        signed: false,
        bits: 8,
    },
    IntWidthSpec {
        ty: "i16",
        signed: true,
        bits: 16,
    },
    IntWidthSpec {
        ty: "u16",
        signed: false,
        bits: 16,
    },
    IntWidthSpec {
        ty: "i32",
        signed: true,
        bits: 32,
    },
    IntWidthSpec {
        ty: "u32",
        signed: false,
        bits: 32,
    },
    IntWidthSpec {
        ty: "i64",
        signed: true,
        bits: 64,
    },
    IntWidthSpec {
        ty: "u64",
        signed: false,
        bits: 64,
    },
    IntWidthSpec {
        ty: "isize",
        signed: true,
        bits: 64,
    },
    IntWidthSpec {
        ty: "usize",
        signed: false,
        bits: 64,
    },
];

fn gen_lit(rng: &mut ChaCha8Rng, spec: IntWidthSpec) -> String {
    let ty = spec.ty;
    let choice = rng.gen_range(0..6);
    match choice {
        0 => format!("0{ty}"),
        1 => format!("1{ty}"),
        2 if spec.signed => format!("(-1{ty})"),
        3 => {
            let max_small = if spec.bits == 8 { 63 } else { 127 };
            let v = rng.gen_range(2..=max_small);
            format!("{v}{ty}")
        }
        4 => {
            let v: u32 = match spec.bits {
                8 => rng.gen_range(1..=100),
                16 => rng.gen_range(1..=20_000),
                _ => rng.gen_range(1..=500_000),
            };
            if spec.signed && rng.gen_bool(0.5) {
                format!("(-{v}{ty})")
            } else {
                format!("{v}{ty}")
            }
        }
        _ => {
            if spec.signed {
                format!("({ty}::MAX / 2{ty})")
            } else {
                format!("({ty}::MAX / 3{ty})")
            }
        }
    }
}

fn gen_int_expr(rng: &mut ChaCha8Rng, spec: IntWidthSpec, depth: usize, allow_acc: bool) -> String {
    if depth == 0 {
        let limit = if allow_acc { 4 } else { 3 };
        return match rng.gen_range(0..limit) {
            0 => "a".to_string(),
            1 => "b".to_string(),
            2 => gen_lit(rng, spec),
            _ => "acc".to_string(),
        };
    }
    let lhs = gen_int_expr(rng, spec, depth - 1, allow_acc);
    let rhs = gen_int_expr(rng, spec, depth - 1, allow_acc);
    match rng.gen_range(0..10) {
        0 => format!("({lhs}).wrapping_add({rhs})"),
        1 => format!("({lhs}).wrapping_sub({rhs})"),
        2 => format!("({lhs}).wrapping_mul({rhs})"),
        3 => format!("(({lhs}) ^ ({rhs}))"),
        4 => format!("(({lhs}) & ({rhs}))"),
        5 => format!("(({lhs}) | ({rhs}))"),
        6 => {
            let sh = rng.gen_range(1..7);
            format!("(({lhs}).rotate_left({sh}u32))")
        }
        7 => {
            let sh = rng.gen_range(1..7);
            format!("(({lhs}).rotate_right({sh}u32))")
        }
        8 => format!("({lhs}).wrapping_add(({rhs}).wrapping_neg())"),
        _ => {
            let ty = spec.ty;
            // Divisor `((rhs & 7) | 1)` is always in 1..=7, avoiding division by 0 or MIN/-1 overflow.
            format!("(({lhs}) / ((({rhs}) & 7{ty}) | 1{ty}))")
        }
    }
}

fn generate_arithmetic_program(rng: &mut ChaCha8Rng) -> String {
    let mut defs = String::new();
    let mut calls = String::new();

    defs.push_str(
        r#"
struct Acc {
    state: i64,
    step: u32,
}

impl Acc {
    #[obf(virtualize)]
    fn mix_read(&self, v: i32) -> i64 {
        let base = self.state.wrapping_add((v as i64) * 7);
        base ^ ((self.step as i64).rotate_left(3))
    }

    #[obf(virtualize)]
    fn advance(&mut self, delta: i32, buf: &mut [u8]) -> i64 {
        let cur = self.mix_read(delta);
        self.state = self.state.wrapping_mul(3).wrapping_add(cur);
        self.step = self.step.wrapping_add(1);
        if !buf.is_empty() {
            buf[0] ^= (self.state & 0xff) as u8;
        }
        self.state
    }
}
"#,
    );

    calls.push_str(
        r#"
    let mut acc_obj = Acc { state: 19, step: 2 };
    let mut sbuf = [11u8, 22u8, 33u8];
    let r_a = acc_obj.advance(5, &mut sbuf);
    let r_b = acc_obj.advance(-9, &mut sbuf);
    out_vals.push(format!("{}:{}:{}:{}", r_a, r_b, sbuf[0], acc_obj.step));
"#,
    );

    for k in 0..8usize {
        let spec = INT_WIDTHS[(k + rng.gen_range(0..INT_WIDTHS.len())) % INT_WIDTHS.len()];
        let ty = spec.ty;
        let use_vm = (k % 2) == 0;
        let attr = if use_vm { "#[obf(virtualize)]" } else { "" };
        let e1 = gen_int_expr(rng, spec, 3, false);
        let e2 = gen_int_expr(rng, spec, 3, true);
        let e3 = gen_int_expr(rng, spec, 2, true);
        let iters = rng.gen_range(2..=5);
        let threshold = rng.gen_range(0..=3);

        defs.push_str(&format!(
            r#"
{attr}
fn prop_fn_{k}(a: {ty}, b: {ty}) -> {ty} {{
    let mut acc: {ty} = ({e1});
    let mut i: usize = 0;
    while i < {iters}usize {{
        if ((acc ^ b) & 1{ty}) == 0{ty} {{
            if i < {threshold}usize {{
                acc = ({e2});
            }} else {{
                acc = acc.wrapping_add({e3});
            }}
        }} else {{
            acc = acc.wrapping_sub({e3}).rotate_left(1u32);
        }}
        i += 1;
    }}
    acc
}}
"#
        ));

        for sample in 0..3 {
            let (av, bv) = match sample {
                0 => (gen_lit(rng, spec), gen_lit(rng, spec)),
                1 => (format!("0{ty}"), format!("1{ty}")),
                _ => {
                    if spec.signed {
                        (format!("(-7{ty})"), format!("5{ty}"))
                    } else {
                        (format!("17{ty}"), format!("9{ty}"))
                    }
                }
            };
            calls.push_str(&format!(
                "    out_vals.push(format!(\"{{:?}}\", prop_fn_{k}({av}, {bv})));\n"
            ));
        }
    }

    format!(
        "{defs}\nfn main() {{\n    let mut out_vals: Vec<String> = Vec::new();\n{calls}\n    println!(\"{{}}\", out_vals.join(\"|\"));\n}}\n"
    )
}

#[test]
fn prop_numeric_virtualize_control_flow_multiwidth_semantics() {
    let mut master = ChaCha8Rng::seed_from_u64(0x2026_1124_0001);
    for batch in 0..8usize {
        let seed: u64 = master.gen();
        let src = generate_arithmetic_program(&mut master);
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(seed));
        cfg.numeric.mba_depth = (batch % 3) + 1;
        cfg.control_flow.max_nesting_depth = 3 + (batch % 2);
        cfg.rename.stealth_names = (batch % 2) == 0;
        cfg.dead_code.anti_llm_decoys = (batch % 3) == 0;
        cfg.runtime_shield.anti_debug_guard = true;
        cfg.runtime_shield.timing_check = batch == 0;
        cfg.runtime_shield.key_coupling = (batch % 2) == 1;

        let plain_src = src.replace("#[obf(virtualize)]", "");
        let (obf_src, _) = run_full_pipeline(&src, &cfg);
        let expected_vm_arg_prefix = if cfg.rename.stealth_names {
            "rt_args_"
        } else {
            "__vm_args_"
        };
        assert!(
            obf_src.matches(expected_vm_arg_prefix).count() >= 6,
            "expected at least 6 VM-compiled functions/methods ({expected_vm_arg_prefix}) in batch {batch}"
        );
        let tag = format!("arith_vm_batch_{batch}_seed_{seed:#x}");
        // Run batch 0 & 1 with LLVM optimization `-C opt-level=2` too.
        compile_and_run_differential(&plain_src, &obf_src, batch < 2, &tag);
    }
}

fn gen_random_utf8_string(rng: &mut ChaCha8Rng, allow_nul: bool) -> String {
    const TOKENS: &[&str] = &[
        "alpha",
        "SECRET_42",
        "Tiếng_Việt",
        "🔐",
        "αβγ",
        "quote\"here",
        "slash\\here",
        "line\nbreak",
        "tab\tsep",
        "{braces}",
        " ",
    ];
    let target_tokens = rng.gen_range(0..=4);
    let mut s = String::new();
    for _ in 0..target_tokens {
        s.push_str(TOKENS[rng.gen_range(0..TOKENS.len())]);
    }
    if allow_nul && rng.gen_bool(0.2) {
        s.push('\0');
        s.push_str("tail");
    }
    s
}

fn generate_string_property_program(rng: &mut ChaCha8Rng) -> String {
    let s_const = gen_random_utf8_string(rng, false);
    let s1 = gen_random_utf8_string(rng, false);
    let s2 = gen_random_utf8_string(rng, false);
    let s3 = gen_random_utf8_string(rng, true);
    let s4 = gen_random_utf8_string(rng, false);
    let s5 = gen_random_utf8_string(rng, false);
    let s6 = gen_random_utf8_string(rng, false);
    let b_raw = format!("byte_{}_tail", rng.gen_range(10..999));
    let c_raw = format!("cstr_{}_ok", rng.gen_range(10..999));
    let fmt_prefix = format!("pref_{}", rng.gen_range(100..999));

    format!(
        r#"
const CONST_LABEL: &str = {s_const:?};
const CONST_LEN: usize = CONST_LABEL.len();

struct Bundle<'a> {{
    tag: &'a str,
    note: String,
}}

fn helper_opt(flag: bool) -> Option<&'static str> {{
    if flag {{
        Some({s1:?})
    }} else {{
        None
    }}
}}

fn exercise_branch_and_borrow(sel: i32, cond: bool) -> String {{
    let table_buf = [0u8; CONST_LEN];
    let mut collected: Vec<String> = Vec::new();
    collected.push({s2:?}.to_string());

    let pick = if sel == 0 {{
        {s3:?}
    }} else if sel == 1 && cond {{
        {s4:?}
    }} else {{
        {s5:?}
    }};

    let matched = match sel {{
        0 if cond => {s1:?},
        1 => {s6:?},
        _ => "fallback_arm",
    }};

    let sc = if cond || {s4:?}.is_empty() {{
        "short_ok"
    }} else {{
        {s5:?}
    }};

    let bundle = Bundle {{
        tag: pick,
        note: format!("{fmt_prefix}={{}}", matched),
    }};
    let b_arr = b{b_raw:?};
    let c_lit = c{c_raw:?};
    let mut acc = format!(
        "{{}}|{{}}|{{}}|{{}}|{{}}|{{}}|{{}}|{{:?}}|{{}}",
        CONST_LABEL,
        table_buf.len(),
        collected.join(","),
        bundle.tag,
        bundle.note,
        sc,
        b_arr.len(),
        c_lit.to_bytes(),
        helper_opt(cond).unwrap_or("none")
    );
    acc.push_str({s2:?});
    acc
}}

fn main() {{
    let mut out = Vec::new();
    for sel in 0..3 {{
        for cond in [false, true] {{
            out.push(exercise_branch_and_borrow(sel, cond));
        }}
    }}
    println!("{{}}", out.join("||"));
}}
"#
    )
}

#[test]
fn prop_string_encrypt_control_flow_utf8_and_scoping_semantics() {
    let mut master = ChaCha8Rng::seed_from_u64(0x2026_1124_0002);
    for batch in 0..6usize {
        let seed: u64 = master.gen();
        let src = generate_string_property_program(&mut master);
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(seed));
        cfg.strings.algorithm = if (batch % 2) == 0 {
            StringAlgorithm::ChaCha20
        } else {
            StringAlgorithm::Xor
        };
        cfg.strings.cache_strings = (batch % 2) == 1;
        cfg.strings.split_chunks = true;
        cfg.strings.chunk_size = 2 + (batch % 5);
        cfg.strings.min_length = 1 + (batch % 4);
        cfg.strings.wrapper_layers = batch % 3;
        cfg.strings.macro_strings = (batch % 2) == 0;
        cfg.rename.stealth_names = (batch % 2) == 0;
        cfg.dead_code.anti_llm_decoys = (batch % 2) == 1;
        cfg.runtime_shield.anti_debug_guard = true;

        let (obf_src, _) = run_full_pipeline(&src, &cfg);
        let tag = format!("strings_cfg_batch_{batch}_seed_{seed:#x}");
        compile_and_run_differential(&src, &obf_src, false, &tag);
    }
}

#[test]
fn prop_pipeline_determinism_and_parse_roundtrip() {
    let sample = r#"
const HEADER: &str = "LICENSE_V2_HEADER";

#[obf(virtualize)]
fn score(x: u32, y: i16) -> i32 {
    let mut s = (x.rotate_left(3) & 0xff) as i32;
    let d = (y as i32) | 1;
    s = s.wrapping_add(1234 / d);
    s
}

pub fn run_check(x: u32, y: i16) -> String {
    let v = score(x, y);
    let banner = if v > 10 {
        "ACCESS_GRANTED_LONG"
    } else {
        "ACCESS_DENIED_LONG"
    };
    format!("{}:{}:{}", HEADER, banner, v)
}

fn main() {
    println!("{}|{}", run_check(7, 3), run_check(999, -5));
}
"#;
    let plain_sample = sample.replace("#[obf(virtualize)]", "");
    let mut rng = ChaCha8Rng::seed_from_u64(0x2026_1124_0003);
    for i in 0..16usize {
        let seed: u64 = rng.gen();
        let preset = match i % 4 {
            0 => LevelPreset::Low,
            1 => LevelPreset::Medium,
            2 => LevelPreset::High,
            _ => LevelPreset::Library,
        };
        let mut cfg = ObfConfig::from_preset(preset, Some(seed));
        cfg.strings.cache_strings = (i % 2) == 0;
        cfg.control_flow.max_nesting_depth = 1 + (i % 4);
        cfg.dead_code.anti_llm_decoys = (i % 2) == 1;

        let (out_a, map_a) = run_full_pipeline(sample, &cfg);
        let (out_b, map_b) = run_full_pipeline(sample, &cfg);
        assert_eq!(out_a, out_b, "determinism failed for seed {seed}");
        assert_eq!(map_a, map_b, "mapping determinism failed for seed {seed}");
        if i < 4 {
            compile_and_run_differential(
                &plain_sample,
                &out_a,
                false,
                &format!("determinism_preset_{i}"),
            );
        }

        let mut cfg_other = cfg.clone();
        cfg_other.general.seed = seed.wrapping_add(1);
        let (out_c, _) = run_full_pipeline(sample, &cfg_other);
        assert_ne!(
            out_a, out_c,
            "different seeds {seed} vs {} unexpectedly produced identical code",
            cfg_other.general.seed
        );
    }
}

#[test]
fn prop_wide_int_float_library_and_server_split_semantics() {
    let src = r#"
#[obf(server)]
fn server_gate_mix(x: u128, y: i128) -> u128 {
    let signed_mix = y.wrapping_mul(17).wrapping_add(-99);
    x.wrapping_add((signed_mix as u128) & 0xFFFF_FFFF) ^ 0x1234_5678_9ABC_DEF0u128
}

fn compute_wide(a: i128, b: u128) -> (i128, u128) {
    let mut acc_i: i128 = a.wrapping_mul(13).wrapping_sub(7);
    let mut acc_u: u128 = b.wrapping_add(0xDEAD_BEEFu128);
    let mut idx = 0usize;
    while idx < 4usize {
        if (acc_i & 1) == 0 {
            acc_i = acc_i.wrapping_add((idx as i128) * 19);
            acc_u = acc_u.rotate_left(3);
        } else {
            acc_i = acc_i.wrapping_sub(23);
            acc_u = acc_u.wrapping_add(0x55AAu128);
        }
        idx += 1;
    }
    (acc_i, acc_u)
}

fn compute_floats(x: f32, y: f64) -> String {
    let fx = (x * 1.5f32) - 0.25f32;
    let fy = (y * 2.5f64) + 3.125f64;
    format!("{:.2}:{:.3}", fx, fy)
}

fn main() {
    let (wi, wu) = compute_wide(-1234567890123i128, 9876543210987u128);
    let gated = server_gate_mix(wu, wi);
    let flt = compute_floats(4.5f32, -1.75f64);
    println!("{}|{}|{}|{}", wi, wu, gated, flt);
}
"#;
    let plain_src = src
        .replace("#[obf(server)]", "")
        .replace("#[obf(virtualize)]", "");

    let src_no_srv = src.replace("#[obf(server)]\n", "");

    let mut cfg_high = ObfConfig::from_preset(LevelPreset::High, Some(0x2026_AA01));
    cfg_high.runtime_shield.anti_debug_guard = true;
    let (out_high, _) = run_full_pipeline(&src_no_srv, &cfg_high);
    compile_and_run_differential(&plain_src, &out_high, false, "wide_high_guard");

    let cfg_lib = ObfConfig::from_preset(LevelPreset::Library, Some(0x2026_AA02));
    let (out_lib, _) = run_full_pipeline(&src_no_srv, &cfg_lib);
    compile_and_run_differential(&plain_src, &out_lib, false, "wide_library");

    let tmp = tempfile::tempdir().expect("tempdir");
    let manifest_path = tmp.path().join("srv-manifest.json");
    let mut cfg_srv = ObfConfig::from_preset(LevelPreset::Medium, Some(0x2026_AA03));
    cfg_srv.server_split.enabled = true;
    cfg_srv.server_split.allow_dev_fallback = true;
    cfg_srv.server_split.manifest_output = manifest_path.to_string_lossy().into_owned();
    let (out_srv, _) = run_full_pipeline(src, &cfg_srv);
    assert!(
        manifest_path.is_file(),
        "expected server_split manifest to be written at {}",
        manifest_path.display()
    );
    let manifest_json = std::fs::read_to_string(&manifest_path).expect("read srv manifest");
    assert!(manifest_json.contains("server_gate_mix"));
    compile_and_run_differential(&plain_src, &out_srv, false, "wide_server_split");
}
