use super::*;
use obf_codegen::generate_rust_code;
use obf_config::{LevelPreset, ObfConfig, VirtualizeConfig};
use obf_mapping::MappingStore;
use obf_parser::{parse_rust_file, resolve_symbols};
use rand::SeedableRng;
use std::process::Command;
use tempfile::tempdir;

fn run_virtualize(src: &str, vcfg: VirtualizeConfig, seed: u64) -> String {
    let mut cfg = ObfConfig::from_preset(LevelPreset::Medium, Some(seed));
    cfg.rename.stealth_names = false;
    cfg.virtualize = vcfg;

    let mut ast = parse_rust_file(src).expect("parse input source");
    let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
    let mut mapping = MappingStore::new(cfg.general.seed);
    let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
    VirtualizePass
        .run(&mut ast, &mut ctx)
        .expect("run VirtualizePass");
    generate_rust_code(&ast)
}

fn compile_and_run_bin(code: &str, name: &str) -> String {
    let dir = tempdir().expect("tempdir");
    let rs_path = dir.path().join(format!("{name}.rs"));
    let bin_path = dir.path().join(name);
    std::fs::write(&rs_path, code).expect("write rs");

    let compile = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("invoke rustc");
    assert!(
        compile.status.success(),
        "rustc failed for {name}:\n{}\n--- code ---\n{}",
        String::from_utf8_lossy(&compile.stderr),
        code
    );

    let run = Command::new(&bin_path).output().expect("run compiled bin");
    assert!(
        run.status.success(),
        "binary {name} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    String::from_utf8_lossy(&run.stdout).into_owned()
}

#[test]
fn test_opcode_table_deterministic_per_seed_and_bijective() {
    let mut r1 = ChaCha8Rng::seed_from_u64(42);
    let mut r2 = ChaCha8Rng::seed_from_u64(42);
    let mut r3 = ChaCha8Rng::seed_from_u64(99);

    let t1 = OpcodeTable::generate(&mut r1);
    let t2 = OpcodeTable::generate(&mut r2);
    let t3 = OpcodeTable::generate(&mut r3);

    let mut seen = std::collections::HashSet::new();
    for &op in &isa::Opcode::ALL {
        assert_eq!(t1.encode(op), t2.encode(op));
        assert_eq!(t1.decode(t1.encode(op)), Some(op));
        assert!(seen.insert(t1.encode(op)));
    }
    assert_eq!(seen.len(), isa::Opcode::COUNT);
    assert!(isa::Opcode::ALL
        .iter()
        .any(|&op| t1.encode(op) != t3.encode(op)));
}

#[test]
fn test_virtualize_end_to_end_control_flow_ints_slices_hostcalls() {
    let src = r#"
        fn mix_host(x: u32, y: u8) -> u32 {
            x.wrapping_mul(31u32) ^ (y as u32)
        }

        fn side_effect(v: u64) -> u64 {
            v ^ 0x55aa
        }

        #[obf(virtualize)]
        fn check_license(tag: &str, key: &[u8], rounds: u8, signed_bias: i16) -> u64 {
            let mut acc: u32 = (signed_bias as i32).wrapping_add(0x1234i32) as u32;
            let n = key.len();
            for i in 0..rounds {
                let b = key[(i as usize) % n];
                acc = mix_host(acc, b);
                if (i & 1u8) == 0u8 {
                    acc = acc.rotate_left(3);
                } else {
                    acc = acc.rotate_right(1);
                }
                if acc == 0u32 {
                    continue;
                }
            }
            let mut j = 0usize;
            let mut sum_t: u64 = 0u64;
            'outer: loop {
                if j >= tag.as_bytes().len() {
                    break 'outer;
                }
                let ch = tag.as_bytes()[j];
                sum_t = sum_t.wrapping_add(ch as u64);
                j += 1usize;
            }
            let tag_score = match signed_bias {
                -10 => 11u64,
                0 | 1 => 22u64,
                _ => 33u64,
            };
            let _ = side_effect(sum_t);
            (acc as u64) ^ sum_t ^ (sum_t.count_ones() as u64) ^ ((signed_bias.swap_bytes() as i64) as u64) ^ tag_score
        }

        #[obf(virtualize)]
        fn edge_cases(a: i64, x: i8) -> i64 {
            let min_v = -9223372036854775808i64;
            let mut total: u64 = 0u64;
            for c in 0u8..=255u8 {
                total = total.wrapping_add(c as u64);
            }
            let shadowed = 5i64;
            let inner_val = {
                let shadowed = 9i64;
                shadowed + 1i64
            };
            let neg_x = -x;
            let loop_val = loop {
                break inner_val + shadowed;
            };
            let _unused = a;
            let res = (min_v ^ 1i64).wrapping_add(total as i64).wrapping_add(neg_x as i64).wrapping_add(loop_val);
            if a > 0 { res } else { -res }
        }

        fn main() {
            assert_eq!(check_license("VIP", b"AB12", 4u8, -10i16), check_license("VIP", b"AB12", 4u8, -10i16));
            let r1 = check_license("RUSOB", &[9u8, 8u8, 7u8], 5u8, 1i16);
            let r2 = check_license("RUSOB", &[9u8, 8u8, 7u8], 5u8, -10i16);
            assert_ne!(r1, r2);
            let e1 = edge_cases(1i64, -128i8);
            let mut total = 0u64;
            for c in 0u8..=255u8 {
                total = total.wrapping_add(c as u64);
            }
            let expected = ((-9223372036854775808i64) ^ 1i64)
                .wrapping_add(total as i64)
                .wrapping_add((-128i8).wrapping_neg() as i64)
                .wrapping_add(15i64);
            assert_eq!(e1, expected);
            println!("OK:{r1}:{e1}");
        }
    "#;

    let vcfg = VirtualizeConfig {
        enabled: false,
        suppressed: false,
        targets: vec![],
        encrypt_bytecode: true,
        encrypt_immediates: true,
        integrity_check: true,
        obfuscate_interpreter: false,
        anti_debug_hook: true, // exercises host platform debugger probe (false/0 normally)
        max_stack_depth: 64,
        max_locals: 64,
        strict: false,
    };
    let out = run_virtualize(src, vcfg, 0x1234_5678);

    assert!(
        !out.contains("0x1234i32"),
        "original logic constant leaked in stub:\n{out}"
    );
    assert!(out.contains("__OBF_VM_ARENA_"));
    assert!(out.contains("__obf_vm_exec_"));

    let stdout = compile_and_run_bin(&out, "vm_e2e");
    assert!(stdout.starts_with("OK:"));
}

#[test]
fn test_virtualize_no_std_and_forbid_unsafe() {
    let src = r#"
        #![no_std]
        #![forbid(unsafe_code)]

        #[obf(virtualize)]
        pub fn compute_token(a: u64, b: u32, flag: bool) -> u64 {
            let mut x = a ^ (b as u64);
            if flag {
                x = x.wrapping_mul(0x9e37_79b9_7f4a_7c15u64);
            } else {
                x = x.rotate_left(13);
            }
            x ^ (x >> 17)
        }
    "#;

    let vcfg = VirtualizeConfig {
        enabled: false,
        suppressed: false,
        targets: vec![],
        encrypt_bytecode: true,
        encrypt_immediates: true,
        integrity_check: true,
        obfuscate_interpreter: true,
        anti_debug_hook: true, // must emit zero `unsafe` because `#![forbid(unsafe_code)]` + `#![no_std]`!
        max_stack_depth: 64,
        max_locals: 64,
        strict: false,
    };
    let out = run_virtualize(src, vcfg, 999);
    assert!(
        !out.contains("unsafe {") && !out.contains("unsafe fn") && !out.contains("extern \""),
        "forbid(unsafe_code) violated:\n{out}"
    );
    assert!(out.contains("_vm_core_exec_"));

    let dir = tempdir().expect("tempdir");
    let lib_path = dir.path().join("nostd_vm.rs");
    std::fs::write(&lib_path, &out).expect("write no_std lib");
    let status = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg("--crate-type")
        .arg("lib")
        .arg(&lib_path)
        .arg("-o")
        .arg(dir.path().join("libnostd_vm.rlib"))
        .output()
        .expect("rustc no_std lib");
    assert!(
        status.status.success(),
        "no_std compile failed:\n{}\n--- code ---\n{}",
        String::from_utf8_lossy(&status.stderr),
        out
    );
}

#[test]
fn test_virtualize_nested_module_and_impl_fn() {
    let src = r#"
        pub struct Checker;
        impl Checker {
            #[obf(virtualize)]
            pub fn eval(x: u32, y: u32) -> u32 {
                if x > y { x - y } else { y - x }
            }
        }

        mod outer {
            pub mod inner {
                #[obf(virtualize)]
                pub fn deep_fn(v: u64) -> u64 {
                    v.wrapping_add(77u64)
                }
            }
        }

        fn main() {
            assert_eq!(Checker::eval(10, 3), 7);
            assert_eq!(Checker::eval(3, 10), 7);
            assert_eq!(outer::inner::deep_fn(23), 100);
            println!("NESTED_OK");
        }
    "#;

    let out = run_virtualize(src, VirtualizeConfig::default(), 77);
    let stdout = compile_and_run_bin(&out, "nested_vm");
    assert_eq!(stdout.trim(), "NESTED_OK");
}

#[test]
fn test_virtualize_targets_global_and_all_integer_widths() {
    let src = r#"
        #[obf(skip)]
        fn ref_widths(a: i8, b: u8, c: i16, d: u32, e: isize, f: usize) -> i64 {
            let s1 = (a >> 2i8) as i64;
            let s2 = (b.wrapping_shl(3) as u16).wrapping_add(c as u16) as i16;
            let lz = d.leading_zeros() as i64;
            let tz = d.trailing_zeros() as i64;
            let dv = (-19i32 / 4i32) as i64 + (-19i32 % 4i32) as i64;
            let sw = (c.swap_bytes() as i64);
            s1 + (s2 as i64) + lz + tz + dv + sw + (e as i64) - (f as i64)
        }

        fn widths_target(a: i8, b: u8, c: i16, d: u32, e: isize, f: usize) -> i64 {
            let s1 = (a >> 2i8) as i64;
            let s2 = (b.wrapping_shl(3) as u16).wrapping_add(c as u16) as i16;
            let lz = d.leading_zeros() as i64;
            let tz = d.trailing_zeros() as i64;
            let dv = (-19i32 / 4i32) as i64 + (-19i32 % 4i32) as i64;
            let sw = (c.swap_bytes() as i64);
            let magic = 0x1357_2468i64 ^ 0x1357_2468i64;
            s1 + (s2 as i64) + lz + tz + dv + sw + (e as i64) - (f as i64) + magic
        }

        fn untouched_helper(k: u64) -> u64 {
            k.wrapping_add(987654u64)
        }

        fn main() {
            assert_eq!(widths_target(-20, 0xab, -300, 0x00ff_0010, -5, 9), ref_widths(-20, 0xab, -300, 0x00ff_0010, -5, 9));
            assert_eq!(untouched_helper(1), 987655u64);
            println!("WIDTHS_OK");
        }
    "#;

    let out = run_virtualize(
        src,
        VirtualizeConfig {
            targets: vec!["widths_target".to_string()],
            encrypt_immediates: true,
            ..VirtualizeConfig::default()
        },
        31415,
    );
    // Only `widths_target` should be virtualized; `untouched_helper` must retain its constant.
    assert!(out.contains("987654u64"));
    assert!(!out.contains("0x1357_2468"));
    assert_eq!(compile_and_run_bin(&out, "widths_vm").trim(), "WIDTHS_OK");
}

#[test]
fn test_virtualize_suppressed_and_tamper_detection() {
    let src = r#"
        #[obf(virtualize)]
        pub fn secret_calc(x: u64) -> u64 {
            x.wrapping_mul(13u64).wrapping_add(7777u64)
        }

        fn main() {
            assert_eq!(secret_calc(10), 7907);
            println!("OK");
        }
    "#;

    let suppressed_out = run_virtualize(
        src,
        VirtualizeConfig {
            suppressed: true,
            enabled: true,
            encrypt_immediates: true,
            ..VirtualizeConfig::default()
        },
        11,
    );
    assert!(suppressed_out.contains("7777u64"));
    assert!(!suppressed_out.contains("__OBF_VM_ARENA_"));

    let out_a1 = run_virtualize(src, VirtualizeConfig::default(), 1001);
    let out_a2 = run_virtualize(src, VirtualizeConfig::default(), 1001);
    let out_b = run_virtualize(src, VirtualizeConfig::default(), 2002);
    assert_eq!(out_a1, out_a2);
    assert_ne!(out_a1, out_b);

    // 3. Anti-tamper corruption: flipping a byte in __OBF_VM_ARENA_* must break execution!
    let arena_marker = "__OBF_VM_ARENA_";
    assert!(out_a1.contains(arena_marker));
    let tampered_src = corrupt_first_arena_byte(&out_a1);
    let dir = tempdir().expect("tempdir");
    let rs_path = dir.path().join("tampered.rs");
    let bin_path = dir.path().join("tampered");
    std::fs::write(&rs_path, &tampered_src).expect("write tampered");
    let comp = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("compile tampered");
    assert!(
        comp.status.success(),
        "{}",
        String::from_utf8_lossy(&comp.stderr)
    );
    let run = Command::new(&bin_path).output().expect("run tampered");
    assert!(
        !run.status.success(),
        "tampered bytecode should fail assertion or panic"
    );
}

fn corrupt_first_arena_byte(code: &str) -> String {
    let idx = code.find("static __OBF_VM_ARENA_").expect("arena present");
    let eq = idx + code[idx..].find("= [").expect("array start");
    let num_start = eq + 3;
    let comma = num_start + code[num_start..].find(',').expect("first comma");
    let first_val: u8 = code[num_start..comma]
        .trim()
        .trim_end_matches("u8")
        .parse()
        .expect("u8 byte");
    let flipped = first_val ^ 0xff;
    format!("{}{flipped}u8{}", &code[..num_start], &code[comma..])
}

fn parse_arena_bytes(code: &str) -> Vec<u8> {
    let idx = code.find("static __OBF_VM_ARENA_").expect("arena present");
    let eq = idx + code[idx..].find("= [").expect("array start");
    let start = eq + 3;
    let end = start + code[start..].find("];").expect("array end");
    code[start..end]
        .split(',')
        .filter_map(|tok| {
            let t = tok.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.trim_end_matches("u8").parse::<u8>().expect("u8 literal"))
            }
        })
        .collect()
}

fn arena_contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn test_virtualize_mut_byte_slice_and_shield_preservation() {
    let src = r#"
        #![deny(unsafe_code)]

        #[doc(hidden)]
        #[inline(never)]
        pub fn __obf_env_shield_deadbeef() -> u64 {
            0u64
        }

        #[obf(virtualize)]
        fn xor_buf(buf: &mut [u8], key: &[u8]) -> u64 {
            let _ = ::core::hint::black_box(__obf_env_shield_deadbeef());
            let n = buf.len();
            let klen = key.len();
            let mut i = 0usize;
            let mut sum = 0u64;
            while i < n {
                let orig = buf[i];
                let k = key[i % klen];
                buf[i] = orig ^ k;
                sum = sum.wrapping_add(buf[i] as u64);
                i += 1usize;
            }
            buf[0] ^= 0x55u8;
            sum.wrapping_add(buf[0] as u64)
        }

        #[obf(virtualize)]
        fn scalar_only(x: u64) -> u64 {
            x.wrapping_add(77u64)
        }

        fn main() {
            let mut data = [0x10u8, 0x21u8, 0x32u8, 0x43u8];
            let key = [0x01u8, 0x02u8];
            let cs = xor_buf(&mut data, &key);
            assert_eq!(data, [0x10u8 ^ 0x01u8 ^ 0x55u8, 0x21 ^ 0x02, 0x32 ^ 0x01, 0x43 ^ 0x02]);
            let expected_sum = (0x10u8 ^ 0x01u8) as u64
                + (0x21u8 ^ 0x02u8) as u64
                + (0x32u8 ^ 0x01u8) as u64
                + (0x43u8 ^ 0x02u8) as u64
                + (0x10u8 ^ 0x01u8 ^ 0x55u8) as u64;
            assert_eq!(cs, expected_sum);
            assert_eq!(scalar_only(23u64), 100u64);
            println!("MUT_SLICE_OK");
        }
    "#;

    let out = run_virtualize(src, VirtualizeConfig::default(), 0xCAFE_0001);
    let before_main = out.split("fn main()").next().expect("fn main present");
    assert!(
        !before_main.contains("0x55u8"),
        "xor_buf was not virtualized (0x55u8 still present in stub):\n{before_main}"
    );
    assert!(
        out.contains("__obf_env_shield_deadbeef"),
        "shield statement was stripped from virtualized stub:\n{out}"
    );
    assert!(
        out.contains("mut_slices: &mut [&mut [u8]]"),
        "VM executor signature missing mut_slices:\n{out}"
    );
    assert!(
        out.contains("&mut []"),
        "scalar_only stub should pass &mut [] for unused mut_slices:\n{out}"
    );
    assert!(
        !out.contains("unsafe {") && !out.contains("unsafe fn") && !out.contains("extern \""),
        "deny(unsafe_code) violated:\n{out}"
    );

    let stdout = compile_and_run_bin(&out, "mut_slice_vm");
    assert_eq!(stdout.trim(), "MUT_SLICE_OK");

    // Also check #![no_std] + #![deny(unsafe_code)] lib compilation with &mut [u8].
    let nostd_src = r#"
        #![no_std]
        #![deny(unsafe_code)]

        #[obf(virtualize)]
        pub fn transform_mut_nostd(buf: &mut [u8], mask: u8) -> usize {
            let mut i = 0usize;
            while i < buf.len() {
                buf[i] = buf[i] ^ mask;
                i += 1usize;
            }
            buf.len()
        }
    "#;
    let nostd_out = run_virtualize(nostd_src, VirtualizeConfig::default(), 0xCAFE_0002);
    assert!(nostd_out.contains("mut_slices: &mut [&mut [u8]]"));
    assert!(
        !nostd_out.contains("unsafe {")
            && !nostd_out.contains("unsafe fn")
            && !nostd_out.contains("extern \"")
    );

    let dir = tempdir().expect("tempdir");
    let lib_path = dir.path().join("nostd_mut_slice.rs");
    std::fs::write(&lib_path, &nostd_out).expect("write no_std mut slice lib");
    let comp = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg("--crate-type")
        .arg("lib")
        .arg("-D")
        .arg("warnings")
        .arg(&lib_path)
        .arg("-o")
        .arg(dir.path().join("libnostd_mut_slice.rlib"))
        .output()
        .expect("rustc no_std mut slice lib");
    assert!(
        comp.status.success(),
        "no_std &mut [u8] compile failed:\n{}\n--- code ---\n{}",
        String::from_utf8_lossy(&comp.stderr),
        nostd_out
    );

    // Immutable slice assignment and local slice binding must be rejected cleanly by compiler.
    let bad_ro_assign = parse_rust_file("fn bad(k: &[u8]) { k[0] = 1u8; }").expect("parse");
    let Item::Fn(bad_ro_fn) = &bad_ro_assign.items[0] else {
        panic!("fn");
    };
    let empty_sigs = FileFnSigMap::collect(&bad_ro_assign);
    let tbl = OpcodeTable::generate(&mut ChaCha8Rng::seed_from_u64(1));
    assert!(compile_item_fn(0, bad_ro_fn, &empty_sigs, &[], &tbl, 64).is_err());

    let bad_local_slice =
        parse_rust_file("fn bad(buf: &mut [u8]) { let alias = buf; alias[0] = 1u8; }")
            .expect("parse");
    let Item::Fn(bad_local_fn) = &bad_local_slice.items[0] else {
        panic!("fn");
    };
    assert!(compile_item_fn(0, bad_local_fn, &empty_sigs, &[], &tbl, 64).is_err());
}

#[test]
fn test_encrypt_immediates_masks_constants_and_jumps() {
    let src = r#"
        #[obf(virtualize)]
        fn imm_and_branch(x: u64, flag: bool) -> u64 {
            let mut acc: u64 = 0xDEAD_BEEF_CAFE_1234u64;
            let bias: i32 = 0x1357_9BDFi32;
            if flag {
                acc ^= x.wrapping_add(bias as u64);
            } else {
                acc = acc.wrapping_sub(bias as u64);
            }
            let mut i: u32 = 0u32;
            while i < 3u32 {
                acc = acc.rotate_left(1u32);
                i += 1u32;
            }
            acc
        }

        fn main() {
            let a = imm_and_branch(42u64, true);
            let b = imm_and_branch(42u64, false);
            let mut exp_a: u64 = 0xDEAD_BEEF_CAFE_1234u64 ^ 42u64.wrapping_add(0x1357_9BDFi32 as u64);
            let mut exp_b: u64 = 0xDEAD_BEEF_CAFE_1234u64.wrapping_sub(0x1357_9BDFi32 as u64);
            for _ in 0..3 {
                exp_a = exp_a.rotate_left(1);
                exp_b = exp_b.rotate_left(1);
            }
            assert_eq!(a, exp_a);
            assert_eq!(b, exp_b);
            println!("IMM_ENC_OK");
        }
    "#;

    // Even with outer stream `encrypt_bytecode = false`, `encrypt_immediates = true` must mask
    // PushImm64 / PushImm32 operands inside the arena bytecode!
    let vcfg = VirtualizeConfig {
        encrypt_bytecode: false,
        encrypt_immediates: true,
        integrity_check: true,
        ..VirtualizeConfig::default()
    };
    let out = run_virtualize(src, vcfg, 0x5566_7788);
    let arena = parse_arena_bytes(&out);
    assert!(
        !arena_contains_subslice(&arena, &0xDEAD_BEEF_CAFE_1234u64.to_le_bytes()),
        "raw 64-bit magic constant leaked into arena with encrypt_immediates=true"
    );
    assert!(
        !arena_contains_subslice(&arena, &0x1357_9BDFi32.to_le_bytes()),
        "raw 32-bit immediate constant leaked into arena with encrypt_immediates=true"
    );
    assert!(
        out.contains("__obf_vm_imask_"),
        "expected immediate operand mask helper in generated VM:\n{out}"
    );
    assert_eq!(compile_and_run_bin(&out, "imm_enc_vm").trim(), "IMM_ENC_OK");

    let full_out = run_virtualize(src, VirtualizeConfig::default(), 0x5566_7788);
    assert_eq!(
        compile_and_run_bin(&full_out, "imm_enc_full_vm").trim(),
        "IMM_ENC_OK"
    );

    // Tampering the expected SipHash-2-4 MAC corrupts `__rtag`, which must break immediate/jump decoding even
    // when outer stream `encrypt_bytecode` is false!
    let tampered_meta = corrupt_expected_fnv(&out);
    let dir = tempdir().expect("tempdir");
    let rs_path = dir.path().join("tampered_rtag.rs");
    let bin_path = dir.path().join("tampered_rtag");
    std::fs::write(&rs_path, &tampered_meta).expect("write tampered_rtag");
    let comp = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("compile tampered_rtag");
    assert!(
        comp.status.success(),
        "{}",
        String::from_utf8_lossy(&comp.stderr)
    );
    let run = Command::new(&bin_path).output().expect("run tampered_rtag");
    assert!(
        !run.status.success(),
        "tampered __rtag must corrupt execution and fail"
    );
}

fn corrupt_expected_fnv(code: &str) -> String {
    let meta_start = code
        .find("static __OBF_VM_META_")
        .expect("meta array present");
    let marker = "expected_mac: ";
    let idx = meta_start
        + code[meta_start..]
            .find(marker)
            .expect("expected_mac present")
        + marker.len();
    let u64_end = idx + code[idx..].find("u64").expect("u64 suffix");
    let val: u64 = code[idx..u64_end].trim().parse().expect("u64 value");
    let flipped = val ^ 1u64;
    format!("{}{flipped}{}", &code[..idx], &code[u64_end..])
}

#[test]
fn test_tampered_rtag_corrupts_immediate_and_jump_operands() {
    let src = r#"
        fn imm_and_branch(x: u64, flag: bool) -> u64 {
            let mut acc: u64 = 0xDEAD_BEEF_CAFE_1234u64;
            let bias: i32 = 0x1357_9BDFi32;
            if flag {
                acc ^= x.wrapping_add(bias as u64);
            } else {
                acc = acc.wrapping_sub(bias as u64);
            }
            for k in 0u8..=2u8 {
                acc = acc.wrapping_add(k as u64);
            }
            let mut i: u32 = 0u32;
            while i < 3u32 {
                acc = acc.rotate_left(1u32);
                i += 1u32;
            }
            acc
        }
    "#;
    let ast = parse_rust_file(src).expect("parse");
    let Item::Fn(func) = &ast.items[0] else {
        panic!("expected fn");
    };
    let sigs = FileFnSigMap::collect(&ast);
    let mut rng = ChaCha8Rng::seed_from_u64(0x1122_3344);
    let table = OpcodeTable::generate(&mut rng);
    let profile = VmCipherProfile::generate(&mut rng);
    let unit = compile_item_fn(0, func, &sigs, &[], &table, 64).expect("compile unit");
    let blob = protect_unit(&unit, true, true, 64, &profile, &mut rng);

    let key_mask = protect::derive_key_mask_words(unit.id, blob.base_tag, &profile);
    let key_words = [
        blob.masked_key_words[0] ^ key_mask[0],
        blob.masked_key_words[1] ^ key_mask[1],
        blob.masked_key_words[2] ^ key_mask[2],
        blob.masked_key_words[3] ^ key_mask[3],
    ];

    // Strip only the outer byte stream with the clean tag; inner immediate/jump operands
    // must remain masked and require matching (key_words, unit_id, ip, __rtag).
    let unstreamed: Vec<u8> = blob
        .encrypted_bytes
        .iter()
        .enumerate()
        .map(|(idx, &b)| {
            b ^ protect::keystream_byte(key_words, unit.id, idx, blob.base_tag, &profile)
        })
        .collect();

    let mut ip = 0usize;
    let mut checked = (false, false, false, false, false);
    for instr in &unit.instrs {
        let op_ip = ip + 1;
        let clean_mask =
            protect::imm_operand_mask64(key_words, unit.id, op_ip, blob.base_tag, &profile);
        let tam_mask_integrity =
            protect::imm_operand_mask64(key_words, unit.id, op_ip, blob.base_tag ^ 0x01, &profile);
        let tam_mask_debug =
            protect::imm_operand_mask64(key_words, unit.id, op_ip, blob.base_tag ^ 0x02, &profile);

        match *instr {
            isa::Instruction::PushImm32(v) => {
                checked.0 = true;
                let enc =
                    u32::from_le_bytes(unstreamed[op_ip..op_ip + 4].try_into().expect("4 bytes"));
                assert_ne!(
                    enc, v as u32,
                    "PushImm32 must stay masked after stream peel"
                );
                assert_eq!(enc ^ (clean_mask as u32), v as u32);
                assert_ne!(enc ^ (tam_mask_integrity as u32), v as u32);
                assert_ne!(enc ^ (tam_mask_debug as u32), v as u32);
            }
            isa::Instruction::PushImm64(v) => {
                checked.1 = true;
                let enc =
                    u64::from_le_bytes(unstreamed[op_ip..op_ip + 8].try_into().expect("8 bytes"));
                assert_ne!(enc, v, "PushImm64 must stay masked after stream peel");
                assert_eq!(enc ^ clean_mask, v);
                assert_ne!(enc ^ tam_mask_integrity, v);
                assert_ne!(enc ^ tam_mask_debug, v);
            }
            isa::Instruction::Jz(addr) => {
                checked.2 = true;
                let enc =
                    u32::from_le_bytes(unstreamed[op_ip..op_ip + 4].try_into().expect("4 bytes"));
                assert_ne!(enc, addr, "Jz target must stay masked after stream peel");
                assert_eq!(enc ^ (clean_mask as u32), addr);
                assert_ne!(enc ^ (tam_mask_integrity as u32), addr);
                assert_ne!(enc ^ (tam_mask_debug as u32), addr);
            }
            isa::Instruction::Jmp(addr) => {
                checked.3 = true;
                let enc =
                    u32::from_le_bytes(unstreamed[op_ip..op_ip + 4].try_into().expect("4 bytes"));
                assert_ne!(enc, addr, "Jmp target must stay masked after stream peel");
                assert_eq!(enc ^ (clean_mask as u32), addr);
                assert_ne!(enc ^ (tam_mask_integrity as u32), addr);
                assert_ne!(enc ^ (tam_mask_debug as u32), addr);
            }
            isa::Instruction::Jnz(addr) => {
                checked.4 = true;
                let enc =
                    u32::from_le_bytes(unstreamed[op_ip..op_ip + 4].try_into().expect("4 bytes"));
                assert_ne!(enc, addr, "Jnz target must stay masked after stream peel");
                assert_eq!(enc ^ (clean_mask as u32), addr);
                assert_ne!(enc ^ (tam_mask_integrity as u32), addr);
                assert_ne!(enc ^ (tam_mask_debug as u32), addr);
            }
            _ => {}
        }
        ip += instr.encoded_len();
    }
    assert!(
        checked.0 && checked.1 && checked.2 && checked.3 && checked.4,
        "expected PushImm32, PushImm64, Jz, Jmp, Jnz in compiled unit: {checked:?}"
    );
}

#[test]
fn test_obfuscate_interpreter_mba_and_edge_cases() {
    let src = r#"
        #![deny(unsafe_code)]

        #[obf(virtualize)]
        fn arith_cmp_edges(a: i64, b: i64, u: u64) -> u64 {
            let sum = a.wrapping_add(b);
            let diff = a.wrapping_sub(b);
            let x = (sum as u64) ^ (diff as u64) ^ u;
            let eq = if a == b { 101u64 } else { 202u64 };
            let lt = if a < b { 303u64 } else { 404u64 };
            x ^ eq ^ lt
        }

        fn ref_calc(a: i64, b: i64, u: u64) -> u64 {
            let sum = a.wrapping_add(b);
            let diff = a.wrapping_sub(b);
            let x = (sum as u64) ^ (diff as u64) ^ u;
            let eq = if a == b { 101u64 } else { 202u64 };
            let lt = if a < b { 303u64 } else { 404u64 };
            x ^ eq ^ lt
        }

        fn main() {
            let cases = [
                (i64::MIN, i64::MAX, u64::MAX),
                (i64::MAX, i64::MIN, 0u64),
                (i64::MIN, i64::MIN, 1u64),
                (-1i64, 0i64, 0xABCDu64),
                (0i64, -1i64, 0x1234u64),
                (-5i64, -2i64, 99u64),
                (-2i64, -5i64, 99u64),
                (42i64, 42i64, 7u64),
            ];
            for &(a, b, u) in &cases {
                assert_eq!(arith_cmp_edges(a, b, u), ref_calc(a, b, u), "failed for ({a}, {b}, {u})");
            }
            println!("OBF_INTERP_OK");
        }
    "#;

    let vcfg = VirtualizeConfig {
        obfuscate_interpreter: true,
        encrypt_bytecode: true,
        encrypt_immediates: true,
        integrity_check: true,
        ..VirtualizeConfig::default()
    };
    let out = run_virtualize(src, vcfg, 0x9988_7766);
    assert!(
        out.contains("__rtag ^ __meta.base_tag"),
        "expected opaque __rtag ^ __meta.base_tag blending in obfuscated interpreter:\n{out}"
    );
    assert!(
        out.contains("black_box"),
        "expected black_box in MBA interpreter handlers:\n{out}"
    );
    assert!(
        !out.contains(".unwrap()"),
        "generated VM must contain zero .unwrap():\n{out}"
    );
    assert!(!out.contains("unsafe {") && !out.contains("unsafe fn") && !out.contains("extern \""));
    assert_eq!(
        compile_and_run_bin(&out, "obf_interp_vm").trim(),
        "OBF_INTERP_OK"
    );

    // Also compile #![no_std] + #![deny(unsafe_code)] with obfuscate_interpreter + encrypt_immediates.
    let nostd_src = r#"
        #![no_std]
        #![deny(unsafe_code)]

        #[obf(virtualize)]
        pub fn nostd_mba_vm(a: i64, b: i64, buf: &mut [u8]) -> u64 {
            let sum = a.wrapping_add(b);
            let diff = a.wrapping_sub(b);
            let res = (sum as u64) ^ (diff as u64) ^ 0xDEAD_BEEF_CAFE_1234u64;
            if a == b || a < b {
                if !buf.is_empty() {
                    buf[0] ^= 0x33u8;
                }
                res
            } else {
                res.rotate_left(7u32)
            }
        }
    "#;
    let nostd_out = run_virtualize(
        nostd_src,
        VirtualizeConfig {
            obfuscate_interpreter: true,
            encrypt_bytecode: true,
            encrypt_immediates: true,
            integrity_check: true,
            ..VirtualizeConfig::default()
        },
        0x7766_5544,
    );
    assert!(!nostd_out.contains(".unwrap()"));
    assert!(
        !nostd_out.contains("unsafe {")
            && !nostd_out.contains("unsafe fn")
            && !nostd_out.contains("extern \"")
    );
    let dir = tempdir().expect("tempdir");
    let lib_path = dir.path().join("nostd_mba_vm.rs");
    std::fs::write(&lib_path, &nostd_out).expect("write nostd_mba_vm");
    let comp = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg("--crate-type")
        .arg("lib")
        .arg(&lib_path)
        .arg("-o")
        .arg(dir.path().join("libnostd_mba_vm.rlib"))
        .output()
        .expect("rustc nostd_mba_vm");
    assert!(
        comp.status.success(),
        "no_std obfuscated interpreter compile failed:\n{}\n--- code ---\n{}",
        String::from_utf8_lossy(&comp.stderr),
        nostd_out
    );
}

#[test]
fn test_virtualize_option_return_and_control_flow() {
    let src = r#"
        #[obf(virtualize)]
        fn opt_u64_ops(x: u64, flag: bool) -> Option<u64> {
            if !flag {
                return None;
            }
            if x == 0u64 {
                return ::core::option::Option::None;
            }
            if x == 7u64 {
                return Option::Some(777u64);
            }
            let a = Some(x + 10u64);
            let val = a?;
            Some(val.wrapping_mul(2u64))
        }

        #[obf(virtualize)]
        fn opt_bool_distinguish(code: u8) -> Option<bool> {
            match code {
                0u8 => Some(false),
                1u8 => Some(true),
                2u8 => None,
                3u8 => return Option::Some(false),
                _ => ::core::option::Option::None,
            }
        }

        #[obf(virtualize)]
        fn opt_unit_and_signed(x: i8, ch: char) -> Option<()> {
            if x < 0i8 || ch == 'X' {
                return None;
            }
            Some(())
        }

        #[obf(virtualize)]
        fn opt_narrow_and_char(mode: u8) -> Option<i8> {
            match mode {
                0u8 => Some(-128i8),
                1u8 => Some(-1i8),
                2u8 => Some(127i8),
                _ => None,
            }
        }

        #[obf(virtualize)]
        fn opt_char_roundtrip(ok: bool) -> Option<char> {
            if ok {
                Some('Z')
            } else {
                None
            }
        }

        #[obf(virtualize)]
        fn opt_size_types(flag: bool) -> Option<isize> {
            if flag {
                Some(-42isize)
            } else {
                None
            }
        }

        #[obf(virtualize)]
        fn opt_matching_and_methods(a: Option<u64>, b: Option<bool>, mut limit: u32) -> Option<u64> {
            let mut acc: u64 = 0u64;
            if a == None {
                return None;
            }
            if b == Some(true) {
                acc += 100u64;
            } else if b != None {
                acc += 50u64;
            }
            let base = match b {
                Some(true) => 1u64,
                Some(false) => 2u64,
                None => 3u64,
            };
            acc += base;

            let mut probe: Option<u32> = Some(limit);
            while let Some(step) = probe {
                acc += step as u64;
                if step <= 1u32 {
                    probe = None;
                } else {
                    limit -= 1u32;
                    probe = Some(limit);
                }
            }

            let inner = if let Some(v) = a {
                v.wrapping_add(a.unwrap_or(0u64))
            } else {
                0u64
            };

            let Some(extracted) = a else {
                return None;
            };
            if a.is_some() && !a.is_none() {
                Some(acc + inner + extracted)
            } else {
                None
            }
        }

        fn main() {
            assert_eq!(opt_u64_ops(5, false), None);
            assert_eq!(opt_u64_ops(0, true), None);
            assert_eq!(opt_u64_ops(7, true), Some(777));
            assert_eq!(opt_u64_ops(5, true), Some(30));

            assert_eq!(opt_bool_distinguish(0), Some(false));
            assert_eq!(opt_bool_distinguish(1), Some(true));
            assert_eq!(opt_bool_distinguish(2), None);
            assert_eq!(opt_bool_distinguish(3), Some(false));
            assert_eq!(opt_bool_distinguish(9), None);

            assert_eq!(opt_unit_and_signed(1, 'a'), Some(()));
            assert_eq!(opt_unit_and_signed(-1, 'a'), None);
            assert_eq!(opt_unit_and_signed(1, 'X'), None);

            assert_eq!(opt_narrow_and_char(0), Some(-128));
            assert_eq!(opt_narrow_and_char(1), Some(-1));
            assert_eq!(opt_narrow_and_char(2), Some(127));
            assert_eq!(opt_narrow_and_char(3), None);

            assert_eq!(opt_char_roundtrip(true), Some('Z'));
            assert_eq!(opt_char_roundtrip(false), None);
            assert_eq!(opt_size_types(true), Some(-42));
            assert_eq!(opt_size_types(false), None);

            assert_eq!(opt_matching_and_methods(None, Some(true), 3), None);
            assert_eq!(opt_matching_and_methods(Some(10), Some(true), 3), Some(100 + 1 + 6 + 20 + 10));
            assert_eq!(opt_matching_and_methods(Some(4), Some(false), 2), Some(50 + 2 + 3 + 8 + 4));
            assert_eq!(opt_matching_and_methods(Some(4), None, 0), Some(3 + 8 + 4));
            println!("OPTION_VM_OK");
        }
    "#;

    let out = run_virtualize(
        src,
        VirtualizeConfig {
            obfuscate_interpreter: true,
            encrypt_bytecode: true,
            encrypt_immediates: true,
            integrity_check: true,
            ..VirtualizeConfig::default()
        },
        0xABCD_1234,
    );
    assert!(!out.contains(".unwrap()"));
    assert!(!out.contains("unsafe {") && !out.contains("unsafe fn"));
    assert_eq!(
        compile_and_run_bin(&out, "virtualize_option_vm").trim(),
        "OPTION_VM_OK"
    );
}

#[test]
fn test_virtualize_result_return_and_control_flow() {
    let src = r#"
        #[obf(virtualize)]
        fn res_u64_u32(x: u64, err_at: u64) -> Result<u64, u32> {
            if x == err_at {
                return Err(404u32);
            }
            if x == 99u64 {
                return ::core::result::Result::Ok(999u64);
            }
            let step1 = if x > 10u64 {
                Result::Ok(x - 10u64)
            } else {
                Result::Err(12u32)
            };
            let ok_v = step1?;
            Ok(ok_v.wrapping_mul(3u64))
        }

        #[obf(virtualize)]
        fn res_unit_i32(x: i32, buf: &mut [u8]) -> Result<(), i32> {
            if buf.is_empty() {
                return Err(-1i32);
            }
            if x < 0i32 {
                return ::core::result::Result::Err(x);
            }
            if x == 42i32 {
                buf[0] = 0x5Au8;
                return Ok(());
            }
            let checked: Result<(), i32> = if buf[0] == 0u8 {
                Err(i32::MIN)
            } else {
                Ok(())
            };
            checked?;
            buf[0] ^= (x as u8);
            Ok(())
        }

        #[obf(virtualize)]
        fn res_match_let_else_and_methods(
            a: Result<u32, i8>,
            opt: Option<u32>,
        ) -> Result<u32, i8> {
            let converted = opt.ok_or(-7i8);
            let conv_val = converted?;
            if a == Err(-1i8) {
                return Err(-10i8);
            }
            let mut sum = a.unwrap_or(100u32) + conv_val;
            if a.is_ok() && !a.is_err() {
                sum += 1u32;
            }
            let from_opt = a.ok().unwrap_or(5u32);
            let err_val = a.err().unwrap_or(0i8);
            let matched = match a {
                Ok(0u32) => 50u32,
                Ok(v) => v + 1u32,
                Err(_) => (err_val as i32 + 20i32) as u32,
            };
            let Ok(guaranteed) = a else {
                return Err(-2i8);
            };
            if let Err(e) = converted {
                return Err(e);
            }
            Ok(sum + from_opt + matched + guaranteed)
        }

        #[obf(virtualize)]
        fn res_or_pattern_eval(r: Result<i16, i16>) -> i16 {
            match r {
                Ok(v) | Err(v) => v.wrapping_add(1i16),
            }
        }

        fn main() {
            assert_eq!(res_u64_u32(5, 5), Err(404));
            assert_eq!(res_u64_u32(99, 5), Ok(999));
            assert_eq!(res_u64_u32(4, 99), Err(12));
            assert_eq!(res_u64_u32(15, 99), Ok(15));

            let mut empty: [u8; 0] = [];
            assert_eq!(res_unit_i32(1, &mut empty), Err(-1));
            let mut buf = [0u8, 1u8];
            assert_eq!(res_unit_i32(-77, &mut buf), Err(-77));
            assert_eq!(res_unit_i32(1, &mut buf), Err(i32::MIN));
            assert_eq!(res_unit_i32(42, &mut buf), Ok(()));
            assert_eq!(buf[0], 0x5A);
            assert_eq!(res_unit_i32(3, &mut buf), Ok(()));
            assert_eq!(buf[0], 0x5A ^ 3);

            assert_eq!(res_match_let_else_and_methods(Ok(10), None), Err(-7));
            assert_eq!(res_match_let_else_and_methods(Err(-1), Some(3)), Err(-10));
            assert_eq!(res_match_let_else_and_methods(Err(-5), Some(3)), Err(-2));
            assert_eq!(
                res_match_let_else_and_methods(Ok(10), Some(3)),
                Ok((10 + 3 + 1) + 10 + 11 + 10)
            );
            assert_eq!(
                res_match_let_else_and_methods(Ok(0), Some(2)),
                Ok((0 + 2 + 1) + 0 + 50 + 0)
            );

            assert_eq!(res_or_pattern_eval(Ok(10)), 11);
            assert_eq!(res_or_pattern_eval(Err(-5)), -4);
            println!("RESULT_VM_OK");
        }
    "#;

    let out = run_virtualize(
        src,
        VirtualizeConfig {
            obfuscate_interpreter: true,
            encrypt_bytecode: true,
            encrypt_immediates: true,
            integrity_check: true,
            ..VirtualizeConfig::default()
        },
        0xCAFE_BEEF,
    );
    assert!(!out.contains(".unwrap()"));
    assert!(!out.contains("unsafe {") && !out.contains("unsafe fn"));
    assert_eq!(
        compile_and_run_bin(&out, "virtualize_result_vm").trim(),
        "RESULT_VM_OK"
    );
}

#[test]
fn test_virtualize_option_result_no_std_forbid_unsafe_and_tamper() {
    let nostd_src = r#"
        #![no_std]
        #![forbid(unsafe_code)]

        #[obf(virtualize)]
        pub fn nostd_opt_u64(x: u64) -> Option<u64> {
            if x == 0u64 {
                None
            } else {
                Some(x.wrapping_mul(3u64))
            }
        }

        #[obf(virtualize)]
        pub fn nostd_res_unit(x: i32, buf: &mut [u8]) -> Result<(), i32> {
            if buf.is_empty() {
                return Err(-1i32);
            }
            if x < 0i32 {
                return Err(x);
            }
            buf[0] ^= x as u8;
            Ok(())
        }

        #[obf(virtualize)]
        pub fn nostd_opt_bool(a: Option<bool>, b: Result<u32, i8>) -> Result<bool, u16> {
            let flag = a.unwrap_or(false);
            match b {
                Ok(v) => Ok(flag ^ (v > 5u32)),
                Err(e) => Err((e as i32 + 100i32) as u16),
            }
        }
    "#;

    let out = run_virtualize(
        nostd_src,
        VirtualizeConfig {
            obfuscate_interpreter: true,
            encrypt_bytecode: true,
            encrypt_immediates: true,
            integrity_check: true,
            ..VirtualizeConfig::default()
        },
        0x55AA_33CC,
    );
    assert!(
        out.contains("_vm_core_exec_"),
        "expected obfuscated interpreter function in:\n{out}"
    );
    assert!(
        out.contains("0usize,"),
        "expected 0usize unit_id passed to _vm_core_exec_:\n{out}"
    );
    assert!(!out.contains(".unwrap()"));
    assert!(
        !out.contains("std::"),
        "generated #![no_std] code must not leak std:::\n{out}"
    );
    assert!(
        !out.contains("unsafe {") && !out.contains("unsafe fn") && !out.contains("extern \""),
        "generated #![no_std] code must not contain unsafe blocks/fns:\n{out}"
    );

    let dir = tempdir().expect("tempdir");
    let lib_path = dir.path().join("nostd_opt_res.rs");
    std::fs::write(&lib_path, &out).expect("write nostd_opt_res.rs");
    let comp = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg("--crate-type")
        .arg("lib")
        .arg("-D")
        .arg("unsafe-code")
        .arg("-D")
        .arg("warnings")
        .arg(&lib_path)
        .arg("-o")
        .arg(dir.path().join("libnostd_opt_res.rlib"))
        .output()
        .expect("rustc nostd_opt_res");
    assert!(
        comp.status.success(),
        "#![no_std] + #![forbid(unsafe_code)] failed:\n{}\n--- code ---\n{}",
        String::from_utf8_lossy(&comp.stderr),
        out
    );

    let tamper_src = r#"
        #[obf(virtualize)]
        fn guarded_div(a: u64, b: u64) -> Result<u64, u32> {
            if b == 0u64 {
                return Err(1u32);
            }
            Ok((a / b) + 123u64)
        }

        fn main() {
            if guarded_div(100u64, 5u64) == Ok(143u64) {
                println!("VALID");
            } else {
                println!("TAMPERED");
            }
        }
    "#;
    let guarded_out = run_virtualize(
        tamper_src,
        VirtualizeConfig {
            integrity_check: true,
            encrypt_bytecode: true,
            ..VirtualizeConfig::default()
        },
        0x2244_6688,
    );
    assert_eq!(
        compile_and_run_bin(&guarded_out, "guarded_valid").trim(),
        "VALID"
    );

    let tampered_out = corrupt_first_arena_byte(&guarded_out);
    let rs_tampered = dir.path().join("guarded_tampered.rs");
    let bin_tampered = dir.path().join("guarded_tampered");
    std::fs::write(&rs_tampered, &tampered_out).expect("write guarded_tampered");
    let comp_t = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg(&rs_tampered)
        .arg("-o")
        .arg(&bin_tampered)
        .output()
        .expect("compile guarded_tampered");
    assert!(
        comp_t.status.success(),
        "{}",
        String::from_utf8_lossy(&comp_t.stderr)
    );
    let run_t = Command::new(&bin_tampered)
        .output()
        .expect("run guarded_tampered");
    assert!(
        !run_t.status.success() || String::from_utf8_lossy(&run_t.stdout).trim() != "VALID",
        "tampered Option/Result VM bytecode must fail or return corrupted value"
    );
}

#[test]
fn test_virtualize_option_result_unsupported_fallbacks() {
    let src = r#"
        struct Pair(u64);

        #[obf(virtualize)]
        fn bad_opt_string() -> Option<String> {
            None
        }

        #[obf(virtualize)]
        fn bad_res_string() -> Result<u64, String> {
            Ok(1u64)
        }

        #[obf(virtualize)]
        fn bad_nested_opt() -> Option<Option<u64>> {
            None
        }

        #[obf(virtualize)]
        fn bad_opt_slice(b: &[u8]) -> Option<&[u8]> {
            Some(b)
        }

        #[obf(virtualize)]
        fn bad_custom_result() -> anyhow::Result<u64> {
            Ok(1u64)
        }

        #[obf(virtualize)]
        async fn bad_async_opt() -> Option<u64> {
            Some(1u64)
        }

        #[obf(virtualize)]
        fn bad_struct() -> Pair {
            Pair(7u64)
        }

        #[obf(virtualize)]
        fn bad_opt_arith(a: Option<u64>, b: Option<u64>) -> Option<u64> {
            a + b
        }

        struct S;
        impl S {
            #[obf(virtualize)]
            fn bad_self_res(self) -> Result<(), u32> {
                Ok(())
            }
        }
    "#;

    let file = syn::parse_file(src).expect("parse fallback test file");
    let file_sigs = compiler::FileFnSigMap::collect(&file);
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x1111_2222);
    let table = crate::isa::opcode_table::OpcodeTable::generate(&mut rng);
    for item in &file.items {
        match item {
            syn::Item::Fn(func) => {
                let res = compiler::compile_item_fn(0, func, &file_sigs, &[], &table, 32);
                assert!(
                    res.is_err(),
                    "expected UnsupportedReason for `{}`",
                    func.sig.ident
                );
            }
            syn::Item::Impl(imp) => {
                for imp_item in &imp.items {
                    if let syn::ImplItem::Fn(m) = imp_item {
                        let res = compiler::compile_impl_item_fn(0, m, &file_sigs, &[], &table, 32);
                        assert!(
                            res.is_err(),
                            "expected UnsupportedReason for impl `{}`",
                            m.sig.ident
                        );
                    }
                }
            }
            _ => {}
        }
    }

    // VirtualizePass must gracefully skip unsupported functions without injecting a broken VM.
    let out = run_virtualize(src, VirtualizeConfig::default(), 0x1111_2222);
    assert!(
        !out.contains("__OBF_VM_ARENA_"),
        "no VM runtime should be emitted when all annotated functions are unsupported:\n{out}"
    );
    assert!(out.contains("fn bad_opt_string"));
    assert!(out.contains("fn bad_self_res"));
}

#[test]
fn test_i128_u128_literal_rejected_without_silent_truncation() {
    let src = r#"
        #[obf(virtualize)]
        fn big_u128_add(x: u64) -> u64 {
            let v = 1_000_000_000_000u128 + (x as u128);
            (v & 0xffff_ffff_ffff_ffffu128) as u64
        }

        #[obf(virtualize)]
        fn lit_u128_only() -> u64 {
            let _ = 1_000_000_000_000u128;
            42u64
        }
    "#;

    let file = syn::parse_file(src).expect("parse 128-bit literal test");
    let file_sigs = compiler::FileFnSigMap::collect(&file);
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xDEAD_BEEF);
    let table = crate::isa::opcode_table::OpcodeTable::generate(&mut rng);
    for item in &file.items {
        if let syn::Item::Fn(func) = item {
            let res = compiler::compile_item_fn(0, func, &file_sigs, &[], &table, 32);
            assert!(
                res.is_err(),
                "expected UnsupportedReason for 128-bit literal in `{}`",
                func.sig.ident
            );
        }
    }

    let out = run_virtualize(src, VirtualizeConfig::default(), 0xDEAD_BEEF);
    assert!(
        !out.contains("__OBF_VM_ARENA_"),
        "functions with 128-bit literals must fall back to original code:\n{out}"
    );
    assert!(
        out.contains("1_000_000_000_000u128"),
        "original 128-bit literal must be preserved:\n{out}"
    );
}

#[test]
fn test_stealth_shield_probe_recognized_and_preserved() {
    let stealth_ident =
        obf_parser::guard_contract::runtime_guard_ident_for(0xCAFE_0002, "src/lib.rs", true);
    let src = format!(
        r#"
        #[doc(hidden)]
        #[inline(never)]
        pub fn {stealth_ident}() -> u64 {{
            0u64
        }}

        #[obf(virtualize)]
        fn compute_with_stealth_shield(x: u64) -> u64 {{
            let _ = ::core::hint::black_box({stealth_ident}());
            x.wrapping_mul(3u64).wrapping_add(7u64)
        }}
        "#
    );

    let file = syn::parse_file(&src).expect("parse stealth shield test");
    let target_fn = match &file.items[1] {
        syn::Item::Fn(f) => f,
        _ => panic!("expected fn item"),
    };
    assert!(
        compiler::is_shield_injected_stmt(&target_fn.block.stmts[0]),
        "stealth guard probe `{stealth_ident}` should be recognized as shield stmt"
    );

    let non_shield: syn::Stmt = syn::parse_quote! {
        let _ = ::core::hint::black_box(regular_helper_fn());
    };
    assert!(!compiler::is_shield_injected_stmt(&non_shield));

    let out = run_virtualize(&src, VirtualizeConfig::default(), 0xCAFE_0002);
    assert!(
        out.contains("__OBF_VM_ARENA_"),
        "function with stealth shield probe should be virtualized:\n{out}"
    );
    assert!(
        out.contains(&stealth_ident),
        "stealth shield probe `{stealth_ident}` must be preserved in stub:\n{out}"
    );
}

#[test]
fn test_is_test_annotated_cfg_matching() {
    let f_not_test: syn::ItemFn = syn::parse_quote! {
        #[cfg(not(test))]
        fn prod_only() {}
    };
    assert!(!is_test_annotated(&f_not_test.attrs));

    let f_feature_test: syn::ItemFn = syn::parse_quote! {
        #[cfg(feature = "test_mode")]
        fn feature_gated() {}
    };
    assert!(!is_test_annotated(&f_feature_test.attrs));

    let f_cfg_test: syn::ItemFn = syn::parse_quote! {
        #[cfg(test)]
        fn test_helper() {}
    };
    assert!(is_test_annotated(&f_cfg_test.attrs));

    let f_attr_test: syn::ItemFn = syn::parse_quote! {
        #[test]
        fn unit_test() {}
    };
    assert!(is_test_annotated(&f_attr_test.attrs));

    let f_cfg_all_test: syn::ItemFn = syn::parse_quote! {
        #[cfg(all(test, unix))]
        fn unix_test_helper() {}
    };
    assert!(is_test_annotated(&f_cfg_all_test.attrs));
}

#[test]
fn test_p1_strict_mode_fails_on_unsupported_explicit_virtualize_and_narrow_sdiv_panics() {
    // 1. strict = true must return Err when explicit #[obf(virtualize)] fails VM compilation.
    let unsupported_src = r#"
        #[obf(virtualize)]
        pub fn unsupported_async() -> String {
            String::from("unsupported heap type")
        }
    "#;
    let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(1234));
    cfg.virtualize.strict = true;
    let mut ast = parse_rust_file(unsupported_src).unwrap();
    let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
    let mut map = MappingStore::new(cfg.general.seed);
    let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/lib.rs");
    let res = VirtualizePass.run(&mut ast, &mut ctx);
    assert!(
        res.is_err(),
        "virtualize.strict = true must fail on unsupported #[obf(virtualize)] fn"
    );

    // 2. Narrow signed i32::MIN / -1 must panic with overflow (not silently wrap).
    let div_src = r#"
        #[obf(virtualize)]
        pub fn div_i32(a: i32, b: i32) -> i32 {
            a / b
        }
        fn main() {
            let r = std::panic::catch_unwind(|| div_i32(i32::MIN, -1));
            assert!(r.is_err(), "i32::MIN / -1 must panic");
            assert_eq!(div_i32(-20, 4), -5);
            println!("NARROW_SDIV_OK");
        }
    "#;
    let vcfg = VirtualizeConfig::default();
    let out = run_virtualize(div_src, vcfg, 4242);
    let stdout = compile_and_run_bin(&out, "vm_narrow_sdiv");
    assert_eq!(stdout.trim(), "NARROW_SDIV_OK");
}

#[test]
fn test_e2e_regressions_m1_m2_m4_m5_shadow_and_cfg_test_impl() {
    // 1. M1 (for mut i with continue), M2 (single-eval buf[next_idx()] += rhs),
    //    M4 (for char surrogate gap stays sound), M5 (#[cfg] fn sig conflict), shadow __vm_args
    let src = r#"
        use std::sync::atomic::{AtomicUsize, Ordering};

        static IDX_CALLS: AtomicUsize = AtomicUsize::new(0);
        #[inline(never)]
        fn next_idx() -> usize {
            IDX_CALLS.fetch_add(1, Ordering::Relaxed)
        }

        #[cfg(target_os = "__nonexistent_os_cfg__")]
        fn dup_helper(_s: String) -> String {
            String::new()
        }

        #[cfg(not(target_os = "__nonexistent_os_cfg__"))]
        #[inline(never)]
        fn dup_helper(v: i32) -> i32 {
            v * 3
        }

        #[obf(virtualize)]
        pub fn test_m1_for_mut_continue() -> i32 {
            let mut acc = 0i32;
            for mut i in 0i32..5i32 {
                if i == 2 {
                    i += 10;
                    acc += i;
                    continue;
                }
                i += 1;
                acc += i;
            }
            acc
        }

        #[obf(virtualize)]
        pub fn test_m2_compound_assign() -> i32 {
            let mut x = 5i32;
            x += 7;
            let mut buf = [1i32, 2, 3, 4];
            buf[next_idx()] += 10;
            buf[next_idx()] += 20;
            x + buf[0] + buf[1]
        }

        #[obf(virtualize)]
        pub fn test_m4_for_char_surrogate_gap() -> i32 {
            let mut count = 0i32;
            for _ch in '\u{D7FE}'..='\u{E001}' {
                count += 1;
            }
            count
        }

        #[obf(virtualize)]
        pub fn test_m5_cfg_dup_call(v: i32) -> i32 {
            dup_helper(v) + 1
        }

        #[obf(virtualize)]
        pub fn shadow_args(__vm_args: i32) -> i32 {
            __vm_args + 7
        }

        fn main() {
            assert_eq!(test_m1_for_mut_continue(), 24);
            assert_eq!(test_m2_compound_assign(), 45);
            assert_eq!(IDX_CALLS.load(Ordering::Relaxed), 2);
            assert_eq!(test_m4_for_char_surrogate_gap(), 4);
            assert_eq!(test_m5_cfg_dup_call(10), 31);
            assert_eq!(shadow_args(35), 42);
            println!("VM_REGRESSIONS_OK");
        }
    "#;
    let out = run_virtualize(src, VirtualizeConfig::default(), 9876);
    let stdout = compile_and_run_bin(&out, "vm_e2e_regressions");
    assert_eq!(stdout.trim(), "VM_REGRESSIONS_OK");

    let cfg_test_impl_src = r#"
        struct Dummy;
        #[cfg(test)]
        impl Dummy {
            #[obf(virtualize)]
            fn only_in_tests(a: i32) -> i32 {
                a + 1
            }
        }
    "#;
    let cfg_out = run_virtualize(cfg_test_impl_src, VirtualizeConfig::default(), 1111);
    assert!(
        !cfg_out.contains("_vm_core_exec_"),
        "#[cfg(test)] impl must never be virtualized:\n{cfg_out}"
    );
}

#[test]
fn test_virtualize_assoc_fn_sigs_and_readonly_slice_aliases() {
    let src = r#"
        struct Mixer;
        impl Mixer {
            #[obf(skip)]
            fn mix_assoc(a: i32, b: u8) -> u64 {
                ((a as u64).wrapping_mul(131)) ^ (b as u64)
            }

            #[obf(virtualize)]
            fn run_self_assoc(x: i32) -> u64 {
                Self::mix_assoc(x, 7)
            }
        }

        #[obf(virtualize)]
        fn check_assoc_and_slices(tag: &str, extra: &[u8], mut_buf: &mut [u8], x: i32) -> u64 {
            let s_alias = tag;
            let bytes = s_alias.as_bytes();
            let alias2 = bytes;
            let first = if !alias2.is_empty() { alias2[0] } else { 0u8 };
            let inner_first = {
                let bytes = extra;
                if !bytes.is_empty() { bytes[0] } else { 0u8 }
            };
            if !mut_buf.is_empty() {
                mut_buf[0] = bytes.len() as u8;
            }
            let a = Mixer::mix_assoc(x, first);
            let b = Mixer::run_self_assoc(x);
            a.wrapping_add(b)
                .wrapping_add(inner_first as u64)
                .wrapping_add(bytes.len() as u64)
        }

        fn main() {
            let mut out_buf = [0u8; 4];
            let res = check_assoc_and_slices("AB", &[9u8, 8u8], &mut out_buf, 5);
            println!("{}|{}", res, out_buf[0]);
        }
    "#;
    let out = run_virtualize(src, VirtualizeConfig::default(), 5566);
    assert!(
        (out.contains("__obf_vm_exec_") || out.contains("_vm_core_exec_"))
            && out.matches("let mut __vm_host_").count() == 2,
        "expected VM virtualization stubs for both fns in:\n{out}"
    );
    let plain_src = src
        .replace("#[obf(skip)]", "")
        .replace("#[obf(virtualize)]", "");
    let expected = compile_and_run_bin(&plain_src, "ref_assoc_slice_aliases");
    let stdout = compile_and_run_bin(&out, "vm_assoc_slice_aliases");
    assert_eq!(stdout, expected);
    assert_eq!(stdout.trim(), "1377|2");

    // Mutable slice aliasing and `let mut s = ...` must still be rejected cleanly.
    for bad_src in [
        "fn bad_mut(buf: &mut [u8]) -> u8 { let alias = buf; alias[0] }",
        "fn bad_mut_bind(tag: &str) -> usize { let mut b = tag.as_bytes(); b.len() }",
    ] {
        let file: syn::File = syn::parse_str(bad_src).unwrap();
        let sigs = FileFnSigMap::collect(&file);
        let func = match &file.items[0] {
            Item::Fn(f) => f,
            _ => panic!("expected fn"),
        };
        let err = crate::compiler::type_infer::validate_and_infer(func, &sigs, &[])
            .expect_err("mutable slice alias must be rejected");
        assert!(
            err.0.contains("slice") || err.0.contains("mut"),
            "unexpected error: {}",
            err.0
        );
    }
}

#[test]
fn test_virtualize_self_and_mut_self_receiver_methods() {
    let src = r#"
trait CounterTrait {
fn step_trait(&mut self, delta: i32) -> i64;
}

struct Counter {
acc: i64,
bias: i32,
steps: u32,
}

impl Counter {
fn new(acc: i64, bias: i32) -> Self {
    Self { acc, bias, steps: 0 }
}

#[obf(skip)]
fn scale_helper(&self, x: i32) -> i64 {
    (x as i64) * 3 + (self.bias as i64)
}

#[obf(skip)]
fn tick(&mut self, delta: i32) -> u32 {
    self.steps = self.steps.wrapping_add(1);
    self.acc = self.acc.wrapping_add(delta as i64);
    self.steps
}

#[obf(virtualize)]
fn bonus(&self, factor: i64) -> i64 {
    (self.bias as i64) * factor + self.scale_helper(self.bias)
}

#[obf(virtualize)]
fn compute_read(&self, data: &[u8], salt: i32) -> i64 {
    let mut sum: i64 = (self.bias as i64) + (salt as i64);
    let mut i: usize = 0;
    while i < data.len() {
        sum += (data[i] as i64) + self.scale_helper(i as i32);
        i += 1;
    }
    sum
}

#[obf(virtualize)]
fn step_and_mutate(&mut self, buf: &mut [u8], factor: i64) -> i64 {
    let cur = self.bonus(factor);
    self.acc = self.acc.wrapping_mul(factor) + cur;
    self.acc += 5;
    let t = self.tick(self.bias);
    if !buf.is_empty() {
        buf[0] = ((self.acc & 0xff) as u8) ^ (t as u8);
    }
    self.acc
}
}

impl CounterTrait for Counter {
#[obf(virtualize)]
fn step_trait(&mut self, delta: i32) -> i64 {
    self.acc += (delta as i64) * 2 + (self.bias as i64);
    self.steps = self.steps.wrapping_add(1);
    self.acc
}
}

fn main() {
let mut c = Counter::new(10, 4);
let r1 = c.compute_read(&[1, 2, 3], 7);
let mut buf = [5u8, 9u8, 12u8];
let r2 = c.step_and_mutate(&mut buf, 2);
let r3 = c.step_trait(11);
let r4 = c.compute_read(&buf, -3);
println!("{}|{}|{}|{}|{}|{}|{}", r1, r2, r3, r4, buf[0], c.acc, c.steps);
}
"#;

    let out = run_virtualize(src, VirtualizeConfig::default(), 0x000A_11CE_001A);
    let host_count = out.matches("__vm_host_").count();
    assert!(
        host_count >= 4,
        "expected all 4 virtualized receiver methods to emit VM stubs, got {host_count}:\n{out}"
    );

    let plain_src = src
        .replace("#[obf(skip)]", "")
        .replace("#[obf(virtualize)]", "");
    let expected = compile_and_run_bin(&plain_src, "ref_self_mut_self");
    let actual = compile_and_run_bin(&out, "vm_self_mut_self");
    assert_eq!(actual, expected);

    let nostd_src = r#"#![no_std]
#![forbid(unsafe_code)]

pub struct Accum {
val: i64,
step: i32,
}

impl Accum {
#[obf(skip)]
pub fn helper(&self, x: i32) -> i64 {
    self.val + (x as i64)
}

#[obf(virtualize)]
pub fn read_sum(&self, slice: &[u8]) -> i64 {
    let mut s = (self.step as i64) + self.helper(2);
    let mut i: usize = 0;
    while i < slice.len() {
        s += slice[i] as i64;
        i += 1;
    }
    s
}

#[obf(virtualize)]
pub fn bump(&mut self, buf: &mut [u8], x: i32) -> i64 {
    self.val = self.val.wrapping_mul(3) + (x as i64);
    self.val += self.helper(x);
    if !buf.is_empty() {
        buf[0] ^= (self.val & 0xff) as u8;
    }
    self.val
}
}
"#;
    let out_ns = run_virtualize(nostd_src, VirtualizeConfig::default(), 0xBEEF_001A);
    let ns_host_count = out_ns.matches("__vm_host_").count();
    assert!(
        ns_host_count >= 2,
        "expected both no_std receiver methods to virtualize, got {ns_host_count}:\n{out_ns}"
    );
    assert!(
        !out_ns.contains("unsafe {") && !out_ns.contains("unsafe fn"),
        "must not emit unsafe code:\n{out_ns}"
    );
    assert!(
        !out_ns.contains("::std::"),
        "must not emit ::std:: in #![no_std]:\n{out_ns}"
    );
    let ns_rs = std::env::temp_dir().join("rusob_vm_nostd_receiver.rs");
    let ns_rlib = std::env::temp_dir().join("librusob_vm_nostd_receiver.rlib");
    std::fs::write(&ns_rs, &out_ns).expect("write nostd receiver source");
    let status = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "-o"])
        .arg(&ns_rlib)
        .arg(&ns_rs)
        .output()
        .expect("invoke rustc for nostd check");
    let _ = std::fs::remove_file(&ns_rs);
    let _ = std::fs::remove_file(&ns_rlib);
    assert!(
        status.status.success(),
        "no_std + forbid(unsafe_code) receiver build failed:\n{}\nsource:\n{}",
        String::from_utf8_lossy(&status.stderr),
        out_ns
    );

    let reject_src = r#"
struct Boxed {
x: i32,
}

impl Boxed {
fn slice_helper(&self, data: &[u8]) -> usize {
    data.len()
}

fn call_slice_host_arg(&mut self, buf: &mut [u8]) -> usize {
    self.slice_helper(buf)
}

fn mutate_in_shared(&self) -> i32 {
    self.x = 10;
    self.x
}

fn mut_helper(&mut self) -> i32 {
    self.x += 1;
    self.x
}

fn call_mut_in_shared(&self) -> i32 {
    self.mut_helper()
}

fn by_value(self) -> i32 {
    self.x
}

fn bare_self_val(&self) -> i32 {
    let a = self;
    a.x
}
}
"#;
    let reject_file: syn::File = syn::parse_str(reject_src).expect("parse reject_src");
    let sigs = crate::compiler::type_infer::FileFnSigMap::collect(&reject_file);
    let methods = match &reject_file.items[1] {
        syn::Item::Impl(imp) => &imp.items,
        _ => panic!("expected impl item"),
    };
    for item in methods {
        let syn::ImplItem::Fn(m) = item else {
            continue;
        };
        if m.sig.ident == "slice_helper" || m.sig.ident == "mut_helper" {
            continue;
        }
        let err = crate::compiler::type_infer::validate_impl_fn_in_type_and_infer(
            m,
            &sigs,
            &[],
            Some("Boxed"),
        )
        .expect_err(&format!(
            "expected receiver case `{}` to be rejected safely",
            m.sig.ident
        ));
        assert!(!err.0.is_empty());
    }
}

#[test]
fn test_virtualize_vm_trap_never_coerces_to_result_ok_or_option_some() {
    fn zero_first_meta_len(code: &str) -> String {
        let meta_start = code
            .find("static __OBF_VM_META_")
            .expect("meta array present");
        let marker = "len: ";
        let idx =
            meta_start + code[meta_start..].find(marker).expect("len field present") + marker.len();
        let usize_end = idx + code[idx..].find("usize").expect("usize suffix");
        format!(
            "{}0usize{}",
            &code[..idx],
            &code[usize_end + "usize".len()..]
        )
    }

    fn compile_and_expect_trap(code: &str, name: &str) {
        let dir = tempdir().expect("tempdir");
        let rs_path = dir.path().join(format!("{name}.rs"));
        let bin_path = dir.path().join(name);
        std::fs::write(&rs_path, code).expect("write trap source");
        let comp = Command::new("rustc")
            .arg("--edition")
            .arg("2021")
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .expect("compile trap binary");
        assert!(
            comp.status.success(),
            "rustc failed for {name}:\n{}",
            String::from_utf8_lossy(&comp.stderr)
        );
        let run = Command::new(&bin_path).output().expect("run trap binary");
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(
            !stdout.contains("BYPASS"),
            "{name} silently coerced VM trap into success!\nstdout: {stdout}"
        );
        assert!(
            !run.status.success(),
            "{name} should panic/abort on VM trap instead of exiting cleanly"
        );
    }

    let clean_src = r#"
        #[obf(virtualize)]
        pub fn verify_token(x: u64) -> Result<(), u32> {
            if x == 0xDEAD_BEEFu64 {
                Ok(())
            } else {
                Err(1u32)
            }
        }

        #[obf(virtualize)]
        pub fn lookup_flag(x: u64) -> Option<()> {
            if x == 0xDEAD_BEEFu64 {
                Some(())
            } else {
                None
            }
        }

        fn main() {
            assert_eq!(verify_token(0xDEAD_BEEFu64), Ok(()));
            assert_eq!(verify_token(0u64), Err(1u32));
            assert_eq!(lookup_flag(0xDEAD_BEEFu64), Some(()));
            assert_eq!(lookup_flag(0u64), None);
            println!("CLEAN_OK");
        }
    "#;

    let vcfg = VirtualizeConfig {
        encrypt_bytecode: true,
        integrity_check: true,
        ..VirtualizeConfig::default()
    };
    let clean_out = run_virtualize(clean_src, vcfg.clone(), 0xFEED_1234);
    assert!(
        !clean_out.contains("return 0u64;"),
        "VM runtime must not contain silent `return 0u64;` traps:\n{clean_out}"
    );
    assert!(
        clean_out.contains("18446744073709551615u64"),
        "Option/Result stubs must initialize __vm_out with PAIR_TAG_UNINIT:\n{clean_out}"
    );
    assert_eq!(
        compile_and_run_bin(&clean_out, "vm_trap_clean").trim(),
        "CLEAN_OK"
    );

    let result_bypass_probe_src = r#"
        #[obf(virtualize)]
        pub fn verify_token(x: u64) -> Result<(), u32> {
            if x == 0xDEAD_BEEFu64 {
                Ok(())
            } else {
                Err(1u32)
            }
        }

        fn main() {
            if verify_token(0u64).is_ok() {
                println!("BYPASS");
            }
        }
    "#;
    let res_out = run_virtualize(result_bypass_probe_src, vcfg.clone(), 0xFEED_1235);
    compile_and_expect_trap(&zero_first_meta_len(&res_out), "vm_trap_result_fallthrough");
    compile_and_expect_trap(
        &corrupt_first_arena_byte(&res_out),
        "vm_trap_result_corrupt",
    );

    let option_bypass_probe_src = r#"
        #[obf(virtualize)]
        pub fn lookup_flag(x: u64) -> Option<()> {
            if x == 0xDEAD_BEEFu64 {
                Some(())
            } else {
                None
            }
        }

        fn main() {
            if lookup_flag(0u64).is_some() {
                println!("BYPASS");
            }
        }
    "#;
    let opt_out = run_virtualize(option_bypass_probe_src, vcfg, 0xFEED_1236);
    compile_and_expect_trap(&zero_first_meta_len(&opt_out), "vm_trap_option_fallthrough");

    // Also ensure #![no_std] + #![forbid(unsafe_code)] + obfuscate_interpreter compiles cleanly with -D warnings.
    let nostd_src = r#"
        #![no_std]
        #![forbid(unsafe_code)]

        #[obf(virtualize)]
        pub fn verify_token(x: u64) -> Result<(), u32> {
            if x == 0xDEAD_BEEFu64 {
                Ok(())
            } else {
                Err(1u32)
            }
        }

        #[obf(virtualize)]
        pub fn lookup_flag(x: u64) -> Option<()> {
            if x == 0xDEAD_BEEFu64 {
                Some(())
            } else {
                None
            }
        }
    "#;
    let nostd_out = run_virtualize(
        nostd_src,
        VirtualizeConfig {
            obfuscate_interpreter: true,
            encrypt_bytecode: true,
            integrity_check: true,
            ..VirtualizeConfig::default()
        },
        0xFEED_1237,
    );
    let dir = tempdir().expect("tempdir");
    let lib_rs = dir.path().join("nostd_trap_guard.rs");
    std::fs::write(&lib_rs, &nostd_out).expect("write nostd lib");
    let comp_ns = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "-D", "warnings"])
        .arg(&lib_rs)
        .arg("-o")
        .arg(dir.path().join("libnostd_trap_guard.rlib"))
        .output()
        .expect("compile nostd lib");
    assert!(
        comp_ns.status.success(),
        "#![no_std] + #![forbid(unsafe_code)] failed -D warnings:\n{}",
        String::from_utf8_lossy(&comp_ns.stderr)
    );
}

#[test]
fn test_virtualize_large_unsuffixed_cast_target_sdiv_and_compound_slice_order() {
    let src = r#"
        #[obf(virtualize)]
        pub fn cast_large_literals() -> u64 {
            let a = 0x8000_0000 as u64;
            let b = 0x1_0000_0001 as u64;
            let c = 0xFFFF_FFFF_FFFF_FFFF as u64;
            let d = (-0x8000_0001) as i64;
            let e = (-1i32) as u64;
            let f = 0x8000_0000 as i64;
            let g = 0x8000_0000 as usize;
            let h = 0x8000_0000 as u32;
            let i = (0x8000_0000) as u64;
            let j = 65 as char;
            let k = (0x1_0000_0001u64) as u32;
            let z = 0xFFFF_FFFF as u64;
            let l = 10;
            let m = l as u64;
            let n: i8 = l;
            a.wrapping_add(b)
                ^ c
                ^ (d as u64)
                ^ e
                ^ (f as u64)
                ^ (g as u64)
                ^ (h as u64)
                ^ i
                ^ (j as u32 as u64)
                ^ (k as u64)
                ^ z
                ^ m
                ^ (n as u64)
        }

        #[obf(virtualize)]
        pub fn div_isize(a: isize, b: isize) -> isize {
            a / b
        }

        #[obf(virtualize)]
        pub fn rem_isize(a: isize, b: isize) -> isize {
            a % b
        }

        #[obf(virtualize)]
        pub fn div_i8(a: i8, b: i8) -> i8 {
            a / b
        }

        struct Stepper {
            idx: usize,
        }

        impl Stepper {
            #[obf(skip)]
            fn step(&mut self) -> usize {
                let cur = self.idx;
                self.idx += 1;
                cur
            }

            #[obf(virtualize)]
            fn run_compound(&mut self, buf: &mut [u8]) {
                buf[self.step()] ^= self.step() as u8;
            }
        }

        fn main() {
            let c = cast_large_literals();
            let d_ok = div_isize(-21, 4);
            let r_ok = rem_isize(-21, 4);
            let d8 = div_i8(-21, 4);
            let mut st = Stepper { idx: 0 };
            let mut buf = [0x10u8, 0x20u8];
            st.run_compound(&mut buf);
            let div_ovf = std::panic::catch_unwind(|| div_isize(isize::MIN, -1)).is_err();
            let rem_ovf = std::panic::catch_unwind(|| rem_isize(isize::MIN, -1)).is_err();
            let i8_ovf = std::panic::catch_unwind(|| div_i8(i8::MIN, -1)).is_err();
            println!(
                "{c:#x}|{d_ok}|{r_ok}|{d8}|{:02x?}|{div_ovf}|{rem_ovf}|{i8_ovf}|{}",
                buf, st.idx
            );
        }
    "#;

    let out = run_virtualize(src, VirtualizeConfig::default(), 0x2026_0304);
    assert!(
        out.contains("isize::MIN as i64") && out.contains("i8::MIN as i64"),
        "VM runtime must enforce target-width SDiv/SMod overflow bounds:\n{out}"
    );
    let plain_src = src
        .replace("#[obf(virtualize)]", "")
        .replace("#[obf(skip)]", "");
    let expected = compile_and_run_bin(&plain_src, "plain_cast_sdiv_order");
    let actual = compile_and_run_bin(&out, "vm_cast_sdiv_order");
    assert_eq!(actual.trim(), expected.trim());
    assert!(actual.trim().ends_with("|true|true|true|2"));
}

#[test]
fn test_virtualize_item_mod_impl_skip_inherit_and_submodule_super_guard() {
    let stmt_super: syn::Stmt =
        syn::parse_str("let _ = ::core::hint::black_box(super::__obf_env_shield_deadbeef());")
            .unwrap();
    assert!(compiler::is_shield_injected_stmt(&stmt_super));
    let stealth_g = obf_parser::runtime_guard_ident_for(777, "src/lib.rs", true);
    let stmt_nested: syn::Stmt = syn::parse_str(&format!(
        "let _ = ::core::hint::black_box(super::super::{stealth_g}());"
    ))
    .unwrap();
    assert!(compiler::is_shield_injected_stmt(&stmt_nested));

    let src = r#"
#[obf(skip)]
mod skipped_mod {
pub fn a(x: i32) -> i32 { x + 1 }
}

struct SkipSvc;
#[obf(skip)]
impl SkipSvc {
pub fn b(x: i32) -> i32 { x + 2 }
}

#[obf(virtualize)]
pub mod virt_mod {
pub fn inside_mod(x: i32) -> i32 {
    let _ = ::core::hint::black_box(super::__obf_env_shield_deadbeef());
    x.wrapping_mul(3) + 5
}
}

struct VirtSvc;
#[obf(virtualize)]
impl VirtSvc {
pub fn inside_impl(x: i32) -> i32 {
    x.wrapping_add(9)
}
}

pub(crate) fn __obf_env_shield_deadbeef() -> u64 { 0u64 }

fn main() {
println!("{}|{}|{}|{}", skipped_mod::a(1), SkipSvc::b(1), virt_mod::inside_mod(4), VirtSvc::inside_impl(5));
}
"#;
    let cfg = VirtualizeConfig {
        enabled: false,
        strict: true,
        ..VirtualizeConfig::default()
    };
    let out = run_virtualize(src, cfg, 9090);
    let skipped_a = out
        .split("pub fn a")
        .nth(1)
        .unwrap()
        .split("struct SkipSvc")
        .next()
        .unwrap();
    assert!(!skipped_a.contains("_vm_core_exec_") && !skipped_a.contains("__vm_host_"));
    let skipped_b = out
        .split("pub fn b")
        .nth(1)
        .unwrap()
        .split("#[obf")
        .next()
        .unwrap_or(out.as_str());
    assert!(!skipped_b
        .split("virt_mod")
        .next()
        .unwrap()
        .contains("__vm_host_"));
    assert!(
        out.matches("let mut __vm_host_").count() == 2,
        "expected virt_mod + virt_impl stubs:\n{out}"
    );
    let stdout = compile_and_run_bin(&out, "vm_mod_impl_skip_inherit");
    assert_eq!(stdout.trim(), "2|3|17|14");
}

#[test]
fn test_virtualize_target_lookup_per_file_and_renamed_inline_mod() {
    let src = r#"
mod _obf_mod_auth {
pub fn _obf_fn_check(x: i32) -> i32 {
    x.wrapping_mul(2).wrapping_add(3)
}
}
fn _obf_fn_other(x: i32) -> i32 {
x.wrapping_add(1)
}
fn main() {
println!("{}|{}", _obf_mod_auth::_obf_fn_check(5), _obf_fn_other(5));
}
"#;
    let mut cfg = obf_config::ObfConfig::from_preset(obf_config::LevelPreset::Low, Some(77));
    cfg.virtualize.enabled = true;
    cfg.virtualize.targets = vec!["auth::check".to_string()];

    let mut ast = obf_parser::parse_rust_file(src).unwrap();
    let mut syms = obf_parser::resolve_symbols(&ast, &cfg.rename.keep);
    let mut map = obf_mapping::MappingStore::new(cfg.general.seed);
    map.record("auth", "_obf_mod_auth", SymbolKind::Mod, "src/main.rs", 2);
    map.record("check", "_obf_fn_check", SymbolKind::Fn, "src/main.rs", 3);
    // Same renamed fn name in ANOTHER file must not trigger virtualization of `_obf_fn_other`.
    map.record(
        "auth::check",
        "_obf_fn_other",
        SymbolKind::Fn,
        "src/unrelated.rs",
        1,
    );

    let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/main.rs");
    VirtualizePass.run(&mut ast, &mut ctx).unwrap();
    let out = obf_codegen::generate_rust_code(&ast);

    let check_body = out
        .split("fn _obf_fn_check")
        .nth(1)
        .unwrap()
        .split("fn _obf_fn_other")
        .next()
        .unwrap();
    assert!(
        check_body.contains("__vm_host_"),
        "renamed inline mod target `auth::check` must be virtualized:\n{out}"
    );
    let other_body = out
        .split("fn _obf_fn_other")
        .nth(1)
        .unwrap()
        .split("fn main")
        .next()
        .unwrap();
    assert!(
        !other_body.contains("__vm_host_"),
        "foreign-file mapping entry must not match `src/main.rs` fn:\n{out}"
    );
    let stdout = compile_and_run_bin(&out, "vm_renamed_mod_target");
    assert_eq!(stdout.trim(), "13|6");
}

#[test]
fn test_virtualize_stealth_names_emits_zero_obf_markers() {
    let src = r#"
#[obf(virtualize)]
pub fn compute_secret(x: i32) -> i32 {
x.wrapping_mul(7).wrapping_add(11)
}
fn main() {
println!("{}", compute_secret(5));
}
"#;
    let mut cfg = obf_config::ObfConfig::from_preset(obf_config::LevelPreset::High, Some(8080));
    cfg.rename.stealth_names = true;
    cfg.virtualize.enabled = true;

    let mut ast = obf_parser::parse_rust_file(src).unwrap();
    let mut syms = obf_parser::resolve_symbols(&ast, &cfg.rename.keep);
    let mut map = obf_mapping::MappingStore::new(cfg.general.seed);
    let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/main.rs");
    VirtualizePass.run(&mut ast, &mut ctx).unwrap();
    let out = obf_codegen::generate_rust_code(&ast);

    for forbidden in [
        "__OBF_VM_",
        "__ObfVmMeta_",
        "__obf_vm_",
        "_vm_core_exec_",
        "__vm_host_",
        "__vm_args_",
    ] {
        assert!(
            !out.contains(forbidden),
            "stealth mode must not emit `{forbidden}`:\n{out}"
        );
    }
    assert!(out.contains("BYTE_POOL_"));
    assert!(out.contains("dispatch_frame_"));
    assert!(!syms.vm_exec_fns.is_empty());

    let stdout = compile_and_run_bin(&out, "vm_stealth_zero_markers");
    assert_eq!(stdout.trim(), "46");
}

#[test]
fn test_vm_key_derivation_mba_no_inline_and_mac_bound() {
    let src = r#"
#[obf(virtualize)]
pub fn compute_key_bound(x: u64) -> u64 {
x.wrapping_mul(13u64).wrapping_add(0x1337_55AAu64)
}
fn main() {
println!("{}", compute_key_bound(7));
}
"#;
    let mut cfg = obf_config::ObfConfig::from_preset(obf_config::LevelPreset::High, Some(9090));
    cfg.rename.stealth_names = false;
    let mut ast = obf_parser::parse_rust_file(src).unwrap();
    let mut syms = obf_parser::resolve_symbols(&ast, &cfg.rename.keep);
    let mut map = obf_mapping::MappingStore::new(cfg.general.seed);
    let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/main.rs");
    VirtualizePass.run(&mut ast, &mut ctx).unwrap();
    let out = obf_codegen::generate_rust_code(&ast);

    let kd_part = out
        .split("fn __obf_vm_kd_")
        .nth(1)
        .expect("kd helper")
        .split("fn __obf_vm_mix_")
        .next()
        .unwrap();
    assert!(out.contains("#[inline(never)]\nfn __obf_vm_kd_"));
    assert!(kd_part.contains("::core::hint::black_box"));
    assert!(kd_part.contains("mac_bind"));

    let stdout = compile_and_run_bin(&out, "vm_mac_bound_clean");
    assert_eq!(stdout.trim(), "322393605");

    // Flip a bytecode byte AND neutralize `__tam_byte` to 0: MAC binding in `mac_bind`
    // still corrupts the 256-bit unit key and prevents clean execution.
    let flipped_vm = corrupt_first_arena_byte(&out).replace(
        "let __tam_byte: u8 = __inz.wrapping_mul((__ifold & 0xfcu8) | 0x01u8);",
        "let __tam_byte: u8 = 0u8;",
    );
    let dir = tempfile::tempdir().unwrap();
    let rs_path = dir.path().join("main.rs");
    let bin_path = dir.path().join("bin");
    std::fs::write(&rs_path, &flipped_vm).unwrap();
    let compile = std::process::Command::new("rustc")
        .args(["--edition", "2021"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .unwrap();
    assert!(compile.status.success());
    let tampered_run = std::process::Command::new(&bin_path).output().unwrap();
    assert!(
        !tampered_run.status.success()
            || String::from_utf8_lossy(&tampered_run.stdout).trim() != "322393605",
        "MAC-bound VM key derivation must fail/corrupt on bytecode tamper even with __tam_byte=0"
    );
}

#[test]
fn test_antidebug_branchless_stack_strings_and_no_std_strict_fail_closed() {
    let src_ok = r#"
#[obf(virtualize)]
pub fn guarded_fn(x: i32) -> i32 {
x.wrapping_mul(7).wrapping_add(13)
}
fn main() {
println!("{}", guarded_fn(5));
}
"#;
    let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(8181));
    cfg.virtualize.enabled = true;
    cfg.virtualize.anti_debug_hook = true;
    cfg.rename.stealth_names = false;
    let mut ast = obf_parser::parse_rust_file(src_ok).unwrap();
    let mut syms = obf_parser::resolve_symbols(&ast, &cfg.rename.keep);
    let mut map = obf_mapping::MappingStore::new(cfg.general.seed);
    let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/main.rs");
    VirtualizePass.run(&mut ast, &mut ctx).unwrap();
    let out = obf_codegen::generate_rust_code(&ast);
    assert!(
        !out.contains("\"/proc/self/status\""),
        "must not emit plaintext /proc/self/status literal:\n{out}"
    );
    assert!(
        !out.contains("\"TracerPid:\""),
        "must not emit plaintext TracerPid: literal:\n{out}"
    );
    assert!(
        out.contains("__traced") && out.contains("wrapping_mul"),
        "expected branchless OS anti-debug mask mixing:\n{out}"
    );
    assert_eq!(compile_and_run_bin(&out, "vm_branchless_ad").trim(), "48");

    let src_nostd_forbid = r#"
#![no_std]
#![forbid(unsafe_code)]
#[obf(virtualize)]
pub fn guarded_nostd(x: i32) -> i32 { x + 1 }
"#;
    let mut cfg_strict = ObfConfig::from_preset(LevelPreset::High, Some(8182));
    cfg_strict.virtualize.enabled = true;
    cfg_strict.virtualize.anti_debug_hook = true;
    cfg_strict.virtualize.strict = true;
    let mut ast2 = obf_parser::parse_rust_file(src_nostd_forbid).unwrap();
    let mut syms2 = obf_parser::resolve_symbols(&ast2, &cfg_strict.rename.keep);
    let mut map2 = obf_mapping::MappingStore::new(cfg_strict.general.seed);
    let mut ctx2 = PassContext::new(&cfg_strict, &mut syms2, &mut map2, "src/lib.rs");
    let err = VirtualizePass.run(&mut ast2, &mut ctx2).unwrap_err();
    assert!(
        err.to_string().contains("anti_debug_hook"),
        "strict mode must reject no_std + forbid(unsafe_code) with anti_debug_hook: {err}"
    );
}

#[test]
fn test_infinite_loop_divergence_and_dead_tail_under_strict_mode() {
    let src = r#"
#[obf(virtualize)]
fn inf_branch(c: bool) -> i32 {
if c { loop {} } else { 42 }
}

#[obf(virtualize)]
#[allow(unreachable_code)]
fn dead_after_ret(x: i32) -> i32 {
return x + 1;
let _dead = x + 99;
}

#[obf(virtualize)]
fn let_else_inf(opt: Option<i32>) -> i32 {
let Some(v) = opt else { loop {} };
v + 10
}

fn main() {
println!("{}|{}|{}", inf_branch(false), dead_after_ret(5), let_else_inf(Some(7)));
}
"#;
    let vcfg = VirtualizeConfig {
        strict: true,
        ..VirtualizeConfig::default()
    };
    let out = run_virtualize(src, vcfg, 0xA1B2_C3D4);
    assert_eq!(
        compile_and_run_bin(&out, "vm_inf_diverge").trim(),
        "42|6|17"
    );
}

#[test]
fn test_global_mode_keeps_active_with_per_item_attr_and_honors_skip_and_fast() {
    let src = r#"
#[obf(virtualize)]
fn tagged_fn(x: i32) -> i32 { x + 1 }

fn normal_global_fn(x: i32) -> i32 { x + 2 }

#[obf(fast)]
fn fast_fn(x: i32) -> i32 { x + 3 }

#[obf(fast)]
mod fast_mod {
pub fn inner_fast(x: i32) -> i32 { x + 4 }
}

fn main() {
println!("{}|{}|{}|{}", tagged_fn(1), normal_global_fn(1), fast_fn(1), fast_mod::inner_fast(1));
}
"#;
    let vcfg = VirtualizeConfig {
        enabled: true,
        strict: true,
        ..VirtualizeConfig::default()
    };
    let out = run_virtualize(src, vcfg, 0xCAFE_1111);
    assert_eq!(
        compile_and_run_bin(&out, "vm_global_skip_fast").trim(),
        "2|3|4|5"
    );

    // Verify `normal_global_fn` was virtualized even though `tagged_fn` had `#[obf(virtualize)]`,
    // while `fast_fn` and `fast_mod::inner_fast` were left intact.
    let normal_body = out
        .split("fn normal_global_fn")
        .nth(1)
        .unwrap()
        .split("fn fast_fn")
        .next()
        .unwrap();
    let fast_body = out
        .split("fn fast_fn")
        .nth(1)
        .unwrap()
        .split("mod fast_mod")
        .next()
        .unwrap();
    assert!(
        normal_body.contains("__obf_vm_exec_"),
        "global_mode must virtualize normal_global_fn:\n{out}"
    );
    assert!(
        !fast_body.contains("__obf_vm_exec_"),
        "#[obf(fast)] fn must stay unvirtualized:\n{out}"
    );

    // File-level #![obf(skip)] / #![obf(fast)] must skip the entire file even with vcfg.enabled=true
    let skipped_file_out = run_virtualize(
        "#![obf(skip)]\nfn f(x: i32) -> i32 { x + 1 }\n",
        VirtualizeConfig {
            enabled: true,
            ..VirtualizeConfig::default()
        },
        1,
    );
    assert!(!skipped_file_out.contains("__obf_vm_exec_"));
}

#[test]
fn test_obfuscate_interpreter_all_20_handlers_and_edge_values() {
    let src = r#"
#[obf(virtualize)]
fn exercise_ops(a: i64, b: i64, ua: u64, ub: u64, flag: bool) -> i64 {
let m: i64 = a.wrapping_mul(b);
let n: i64 = m.wrapping_neg();
let ba: u64 = (ua & ub) | (!ua ^ ub);
let mut acc: i64 = n ^ (ba as i64);
if ua != ub {
    acc = acc.wrapping_add(1);
}
if ua < ub {
    acc = acc.wrapping_add(2);
}
if ua <= ub {
    acc = acc.wrapping_add(4);
}
if ua > ub {
    acc = acc.wrapping_add(8);
}
if ua >= ub {
    acc = acc.wrapping_add(16);
}
if a <= b {
    acc = acc.wrapping_add(32);
}
if a > b {
    acc = acc.wrapping_add(64);
}
if a >= b {
    acc = acc.wrapping_add(128);
}
if flag {
    acc = acc.wrapping_add(256);
}
acc
}

fn main() {
let r1 = exercise_ops(i64::MIN, -3, u64::MAX, 5, true);
let r2 = exercise_ops(-10, -10, 42, 42, false);
let r3 = exercise_ops(7, i64::MAX, 0, u64::MAX, true);
println!("{r1}|{r2}|{r3}");
}
"#;
    let mut vcfg = VirtualizeConfig {
        obfuscate_interpreter: true,
        strict: true,
        ..VirtualizeConfig::default()
    };
    let out = run_virtualize(src, vcfg.clone(), 0x7777_8888);
    assert_eq!(
        compile_and_run_bin(&out, "vm_20_obf_ops").trim(),
        "-9223372036854775490|279|-9223372036854775506"
    );

    vcfg.obfuscate_interpreter = false;
    let plain_out = run_virtualize(src, vcfg, 0x7777_8888);
    assert_eq!(
        compile_and_run_bin(&out, "vm_20_obf_cmp").trim(),
        compile_and_run_bin(&plain_out, "vm_20_plain_cmp").trim()
    );
}

#[test]
fn test_vm_keystream_block_cache_and_antidebug_backoff() {
    let profile = protect::VmCipherProfile {
        mask_consts: [
            0x1111_2222_3333_4445,
            0x5555_6666_7777_8889,
            0x9999_AAAA_BBBB_CCCD,
            0xDDDD_EEEE_FFFF_0001,
        ],
        arx_rots: [13, 7, 19, 11],
        domain_stream: 0x1234_5678_9ABC_DEF1,
        domain_imm: 0x0FED_CBA9_8765_4323,
        sip_key: [0x9999_AAAA_BBBB_CCCC, 0xDDDD_EEEE_FFFF_0001],
        sip_mask: [0x1357_2468_ACE0_0001, 0x2468_1357_BDF0_0003],
    };
    let key_words = [1u64, 2, 3, 4];
    for i in 0..8usize {
        let expected =
            ((protect::arx_vm_mix(key_words, 7, 0, 0x42, profile.domain_stream, &profile)
                >> ((i * 8) as u32))
                & 0xFF) as u8;
        assert_eq!(
            protect::keystream_byte(key_words, 7, i, 0x42, &profile),
            expected
        );
    }
    for i in 8..16usize {
        let expected =
            ((protect::arx_vm_mix(key_words, 7, 1, 0x42, profile.domain_stream, &profile)
                >> (((i - 8) * 8) as u32))
                & 0xFF) as u8;
        assert_eq!(
            protect::keystream_byte(key_words, 7, i, 0x42, &profile),
            expected
        );
    }

    let src = r#"
#[obf(virtualize)]
pub fn vm_sum(n: u64) -> u64 {
let mut acc = 0u64;
let mut i = 0u64;
while i < n {
    acc = acc.wrapping_add(i.wrapping_mul(3));
    i += 1;
}
acc
}

fn main() {
println!("{}", vm_sum(10));
}
"#;
    let vcfg = VirtualizeConfig {
        enabled: true,
        encrypt_bytecode: true,
        encrypt_immediates: true,
        anti_debug_hook: true,
        strict: true,
        ..VirtualizeConfig::default()
    };
    let out = run_virtualize(src, vcfg, 0x8888_9999);
    assert!(
        out.contains("__ks_blk"),
        "expected 8-byte keystream block cache:\n{out}"
    );
    assert!(
        out.contains("__ad2_next"),
        "expected exponential anti-debug backoff:\n{out}"
    );
    assert_eq!(compile_and_run_bin(&out, "vm_cached_backoff").trim(), "135");
}

#[test]
fn test_virtualize_loop_with_break_inside_try_and_range_preserves_post_loop_code() {
    let src = r#"
#[obf(virtualize)]
pub fn try_loop_break(x: Option<u32>) -> Option<u32> {
let mut ans = 0u32;
loop {
    let _ = (if x.is_some() { ans = 42; break; } else { x })?;
}
Some(ans)
}

#[obf(virtualize)]
pub fn range_loop_break(n: u32) -> u32 {
let mut out = 0u32;
'outer: loop {
    for _ in 0u32..({ if n == 0 { out = 42; break 'outer; } n }) {
        out += 1;
    }
    break;
}
out
}

fn main() {
println!("{}|{}", try_loop_break(Some(1)).unwrap(), range_loop_break(0));
}
"#;
    let vcfg = VirtualizeConfig {
        enabled: true,
        strict: true,
        ..VirtualizeConfig::default()
    };
    let out = run_virtualize(src, vcfg, 0xCAFE_1234);
    assert_eq!(
        compile_and_run_bin(&out, "vm_try_range_break").trim(),
        "42|42"
    );
}

#[test]
fn test_virtualize_strict_targets_and_independent_encrypt_bytecode_flag() {
    let src_fail = r#"
pub async fn async_target(x: u32) -> u32 {
x + 1
}
"#;
    let ast_fail = syn::parse_file(src_fail).unwrap();
    let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(1234));
    cfg.virtualize = VirtualizeConfig {
        enabled: true,
        strict: true,
        targets: vec!["async_target".to_string()],
        ..VirtualizeConfig::default()
    };
    let mut ast_target = ast_fail.clone();
    let mut symbols = obf_parser::resolve_symbols(&ast_target, &[]);
    let mut mapping = obf_mapping::MappingStore::new(1234);
    let mut ctx = obf_parser::PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
    let err = VirtualizePass.run(&mut ast_target, &mut ctx).unwrap_err();
    assert!(
        err.to_string().contains("strict mode"),
        "strict mode must fail for unsupported fn matched via `targets`: {err}"
    );

    let src_mod = r#"
#[obf(virtualize)]
mod inner {
pub async fn async_in_mod(x: u32) -> u32 {
    x + 1
}
}
"#;
    let mut ast_mod = syn::parse_file(src_mod).unwrap();
    cfg.virtualize.targets.clear();
    let mut symbols2 = obf_parser::resolve_symbols(&ast_mod, &[]);
    let mut mapping2 = obf_mapping::MappingStore::new(1234);
    let mut ctx2 = obf_parser::PassContext::new(&cfg, &mut symbols2, &mut mapping2, "src/lib.rs");
    let err_mod = VirtualizePass.run(&mut ast_mod, &mut ctx2).unwrap_err();
    assert!(
        err_mod.to_string().contains("strict mode"),
        "strict mode must fail for unsupported fn inside `#[obf(virtualize)] mod`: {err_mod}"
    );

    let src_ok = r#"
#[obf(virtualize)]
pub fn add_one(x: u64) -> u64 {
x.wrapping_add(0xDEAD_BEEF_CAFE_0001u64)
}
"#;
    let vcfg = VirtualizeConfig {
        enabled: true,
        encrypt_bytecode: false,
        encrypt_immediates: true,
        ..VirtualizeConfig::default()
    };
    let out = run_virtualize(src_ok, vcfg, 0x7777);
    assert!(
        out.contains("encrypted: 0u8") || out.contains("encrypted: 0,"),
        "encrypt_bytecode=false must emit encrypted: 0 even when encrypt_immediates=true:\n{out}"
    );
}
