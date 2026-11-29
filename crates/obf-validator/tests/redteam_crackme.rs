use obf_config::{CliOverrides, LevelPreset, ObfConfig};
use obf_parser::runtime_guard_ident_for;
use obf_validator::{obfuscate_target, run_cargo_release_build, run_cargo_validation};
use std::path::Path;
use std::process::Command;
use syn::visit::Visit;
use tempfile::tempdir;

const SECRET_HMAC: &str = "RUSOB_MASTER_LICENSE_HMAC_KEY_9981";
const SECRET_SALT: &str = "INTERNAL_ROOT_ATTESTATION_SALT_V7";
const SECRET_ERR: &str = "ERR_INVALID_ENCLAVE_SIGNATURE_0x99";
const SECRET_EPHEMERAL: &str = "EPHEMERAL_SESSION_SECRET_TOKEN_XYZ";
const SECRET_UNCOUPLED: &str = "UNCOUPLED_BOUNDARY_BANNER_VALUE_123";
const HEADER_STR: &str = "SESSION_AUDIT_HDR:";

const DECOY_CANARIES: [&str; 4] = [
    "ENCLAVE_ATTESTATION_MASTER_SEED_V4",
    "TPM_QUOTE_DIGEST_VALIDATION_ERROR_0X4F",
    "SESSION_ENVELOPE_HMAC_CHECK_FAILED_V3",
    "LICENSE_SIGNATURE_FALLBACK_KEY_REV2",
];

const MAGIC_SEED_U64: u64 = 0x5EED_C0DE_7711_9922u64;
const VM_MAGIC_U64: u64 = 0xCAFE_BABE_1337_9001u64;
const UNCOUPLED_MAGIC_U64: u64 = 0x4142_4344_4546_4748u64;

fn bin_name(stem: &str) -> String {
    format!("{stem}{}", std::env::consts::EXE_SUFFIX)
}

fn write_crackme_project(dir: &Path, deny_unsafe: bool, with_obf_attrs: bool) {
    let lint_block = if deny_unsafe {
        "\n[lints.rust]\nunsafe_code = \"deny\"\n"
    } else {
        ""
    };
    let cargo_toml = format!(
        "[package]\nname = \"crackme_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{lint_block}"
    );
    let deny_attr = if deny_unsafe {
        "#![deny(unsafe_code)]\n\n"
    } else {
        ""
    };
    let attr_virt = if with_obf_attrs {
        "#[obf(virtualize)]\n"
    } else {
        ""
    };
    let attr_fast = if with_obf_attrs { "#[obf(fast)]\n" } else { "" };
    let attr_ephem = if with_obf_attrs {
        "#[obf(ephemeral)]\n"
    } else {
        ""
    };
    let attr_nc = if with_obf_attrs {
        "#[obf(no_shield_coupling)]\n"
    } else {
        ""
    };

    let lib_rs = format!(
        r#"{deny_attr}#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrackMeSummary {{
    pub seal: u64,
    pub fast_hash: u64,
    pub ticket_score: u64,
    pub ephemeral_ok: bool,
    pub uncoupled: u64,
    pub banner: String,
    pub sealed_bytes: Vec<u8>,
}}

struct SessionEnvelope {{
    owner: String,
    shards: Vec<u64>,
    tag: u64,
}}

{attr_virt}pub fn vm_seal_payload(key: &[u8], out_buf: &mut [u8]) -> u64 {{
    let klen = key.len();
    let blen = out_buf.len();
    if klen == 0 || blen == 0 {{
        return 0u64;
    }}
    let mut acc: u64 = 0xCAFE_BABE_1337_9001u64;
    let mut i: usize = 0;
    while i < blen {{
        let k = key[i % klen];
        let cur = out_buf[i];
        let mixed = cur ^ k ^ ((i as u8).wrapping_mul(17));
        out_buf[i] = mixed;
        acc = acc.rotate_left(7).wrapping_add((mixed as u64) ^ 0xA55Au64);
        i += 1;
    }}
    acc ^ (blen as u64)
}}

{attr_fast}pub fn hot_fnv_checksum(data: &[u8]) -> u64 {{
    let mut h: u64 = 0x1020_3040_5060_7080u64;
    for &b in data {{
        h = h.wrapping_mul(16777619u64).wrapping_add(b as u64);
    }}
    h
}}

{attr_ephem}pub fn ephemeral_secret_probe(candidate: &str) -> bool {{
    let secret_tok = "EPHEMERAL_SESSION_SECRET_TOKEN_XYZ";
    candidate == secret_tok
}}

{attr_nc}pub fn uncoupled_boundary_probe(code: u64) -> u64 {{
    let boundary_tag = "UNCOUPLED_BOUNDARY_BANNER_VALUE_123";
    let base: u64 = 0x4142_4344_4546_4748u64;
    code ^ base ^ (boundary_tag.len() as u64)
}}

{attr_nc}pub fn uncoupled_self_check() -> u64 {{
    uncoupled_boundary_probe(0x1122_3344_5566_7788u64)
}}

pub fn evaluate_crackme(
    user: &str,
    key_in: &[u8],
    seed_buf: &[u8],
    probe_candidate: &str,
) -> CrackMeSummary {{
    let mut transcript = String::from("SESSION_AUDIT_HDR:");
    let mut ledger: Vec<u64> = Vec::new();
    let magic_seed: u64 = 0x5EED_C0DE_7711_9922u64;
    let secret_hmac = "RUSOB_MASTER_LICENSE_HMAC_KEY_9981";
    let secret_salt = "INTERNAL_ROOT_ATTESTATION_SALT_V7";
    let err_tag = "ERR_INVALID_ENCLAVE_SIGNATURE_0x99";
    transcript.push_str(user);
    transcript.push(':');
    let mut env = SessionEnvelope {{
        owner: transcript,
        shards: Vec::new(),
        tag: magic_seed ^ (secret_hmac.len() as u64),
    }};
    let mut work_buf = seed_buf.to_vec();
    let seal = vm_seal_payload(key_in, &mut work_buf);
    let fast_hash = hot_fnv_checksum(&work_buf);
    ledger.push(seal ^ fast_hash);
    ledger.push(env.tag.wrapping_add(secret_salt.len() as u64));
    env.shards.extend_from_slice(&ledger);
    let mut ticket_score: u64 = env.tag;
    for s in &env.shards {{
        ticket_score = ticket_score.rotate_left(3) ^ *s;
    }}
    if key_in.is_empty() {{
        env.owner.push_str(err_tag);
    }} else {{
        env.owner.push_str(secret_salt);
    }}
    let ephemeral_ok = ephemeral_secret_probe(probe_candidate);
    let uncoupled = uncoupled_boundary_probe(0x1122_3344_5566_7788u64);
    CrackMeSummary {{
        seal,
        fast_hash,
        ticket_score,
        ephemeral_ok,
        uncoupled,
        banner: env.owner,
        sealed_bytes: work_buf,
    }}
}}

#[cfg(test)]
mod tests {{
    use super::*;

    #[test]
    fn test_crackme_equivalence() {{
        let candidate = [
            "EPHEMERAL_SESSION",
            "_SECRET_TOKEN_XYZ",
        ]
        .concat();
        let s = evaluate_crackme("alice", b"K3Y-99", &[1, 2, 3, 4, 5, 6, 7, 8], &candidate);
        assert!(s.ephemeral_ok);
        assert_ne!(s.seal, 0);
        assert_ne!(s.fast_hash, 0);
        assert_ne!(s.ticket_score, 0);
        assert_eq!(s.uncoupled, 0x1122_3344_5566_7788u64 ^ 0x4142_4344_4546_4748u64 ^ 35u64);
        assert!(s.banner.starts_with(&["SESSION_AUDIT_", "HDR:alice:"].concat()));
        let empty = evaluate_crackme("bob", b"", &[9, 10], "wrong");
        assert!(!empty.ephemeral_ok);
        assert_eq!(empty.seal, 0);
        assert!(empty.banner.ends_with("0x99"));
    }}
}}
"#
    );

    let enc_elems = SECRET_EPHEMERAL
        .bytes()
        .map(|b| format!("0x{:02x}u8", b ^ 0x5Au8))
        .collect::<Vec<_>>()
        .join(", ");
    let enc_len = SECRET_EPHEMERAL.len();

    let main_rs = format!(
        r#"{deny_attr}use crackme_bin::{{evaluate_crackme, uncoupled_self_check}};

fn main() {{
    let cand_enc: [u8; {enc_len}] = [{enc_elems}];
    let mut cand_dec = Vec::with_capacity(cand_enc.len());
    for &b in &cand_enc {{
        cand_dec.push(b ^ 0x5Au8);
    }}
    let cand = core::str::from_utf8(&cand_dec).unwrap_or("");
    let s = evaluate_crackme("alice", b"K3Y-99", &[1, 2, 3, 4, 5, 6, 7, 8], cand);
    let uncoupled = uncoupled_self_check();
    println!(
        "SEAL={{}}:FAST={{}}:SCORE={{}}:EPH={{}}:UNCOUPLED={{}}:BYTES={{:?}}:BANNER_LEN={{}}",
        s.seal,
        s.fast_hash,
        s.ticket_score,
        s.ephemeral_ok,
        uncoupled,
        s.sealed_bytes,
        s.banner.len()
    );
}}
"#
    );

    std::fs::create_dir_all(dir.join("src")).expect("create crackme src");
    std::fs::write(dir.join("Cargo.toml"), cargo_toml).expect("write crackme Cargo.toml");
    std::fs::write(dir.join("src/lib.rs"), lib_rs).expect("write crackme lib.rs");
    std::fs::write(dir.join("src/main.rs"), main_rs).expect("write crackme main.rs");
}

fn has_raw_u8_array_32_in_fns(file: &syn::File) -> bool {
    fn is_raw_key_array(arr: &syn::ExprArray) -> bool {
        let len = arr.elems.len();
        if len == 32
            && arr.elems.iter().all(|e| {
                matches!(
                    e,
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Int(lit),
                        ..
                    }) if lit.suffix() == "u8" || lit.suffix().is_empty()
                )
            })
        {
            return true;
        }
        if matches!(len, 4 | 8) {
            let expected_suffix = if len == 8 { "u32" } else { "u64" };
            let mut parsed_vals = Vec::with_capacity(len);
            for e in &arr.elems {
                let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Int(lit),
                    ..
                }) = e
                else {
                    return false;
                };
                if !(lit.suffix() == expected_suffix || lit.suffix().is_empty()) {
                    return false;
                }
                let Ok(v) = lit.base10_parse::<u64>() else {
                    return false;
                };
                parsed_vals.push(v);
            }
            if parsed_vals.iter().filter(|&&v| v > 0xFFFF).count() >= 4 {
                return true;
            }
        }
        false
    }

    struct Visitor {
        found: bool,
    }
    impl<'ast> Visit<'ast> for Visitor {
        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            self.visit_block(&node.block);
        }
        fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
            self.visit_block(&node.block);
        }
        fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
            self.visit_expr(&node.expr);
        }
        fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
            self.visit_expr(&node.expr);
        }
        fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
            // `vm_codegen`'s static metadata struct embeds `masked_key` (XOR-masked with
            // `derive_key_mask_words` and `expected_mac`), not raw plaintext key material.
            let is_vm_meta_struct = node
                .fields
                .iter()
                .any(|f| matches!(&f.member, syn::Member::Named(id) if id == "expected_mac"))
                && node
                    .fields
                    .iter()
                    .any(|f| matches!(&f.member, syn::Member::Named(id) if id == "base_tag"));
            for field in &node.fields {
                if is_vm_meta_struct
                    && matches!(&field.member, syn::Member::Named(id) if id == "masked_key")
                {
                    continue;
                }
                self.visit_expr(&field.expr);
            }
            if let Some(rest) = &node.rest {
                self.visit_expr(rest);
            }
        }
        fn visit_expr_array(&mut self, arr: &'ast syn::ExprArray) {
            if is_raw_key_array(arr) {
                self.found = true;
            }
            syn::visit::visit_expr_array(self, arr);
        }
    }
    let mut v = Visitor { found: false };
    for item in &file.items {
        match item {
            syn::Item::Fn(f) => v.visit_item_fn(f),
            syn::Item::Static(st) => v.visit_item_static(st),
            syn::Item::Const(c) => v.visit_item_const(c),
            syn::Item::Impl(imp) => {
                for it in &imp.items {
                    if let syn::ImplItem::Fn(m) = it {
                        v.visit_impl_item_fn(m);
                    }
                }
            }
            syn::Item::Mod(m) => {
                if let Some((_, items)) = &m.content {
                    let sub = syn::File {
                        shebang: None,
                        attrs: Vec::new(),
                        items: items.clone(),
                    };
                    if has_raw_u8_array_32_in_fns(&sub) {
                        v.found = true;
                    }
                }
            }
            _ => {}
        }
    }
    v.found
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn copy_dir_all(src: &Path, dst: &Path) {
    for entry in walkdir::WalkDir::new(src)
        .into_iter()
        .filter_entry(|e| e.file_name().to_str() != Some("target"))
    {
        let entry = entry.expect("walkdir entry");
        let rel = entry.path().strip_prefix(src).expect("strip prefix");
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(&target).expect("mkdir");
        } else {
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p).expect("mkdir parent");
            }
            std::fs::copy(entry.path(), &target).expect("copy file");
        }
    }
}

fn replace_fn_body_with_const(src: &str, fn_name: &str, replacement_body: &str) -> String {
    let needle = format!("fn {fn_name}(");
    let idx = src
        .find(&needle)
        .unwrap_or_else(|| panic!("expected `{needle}` in source"));
    let brace_start = src[idx..]
        .find('{')
        .map(|off| idx + off)
        .expect("opening brace for fn");
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut brace_end = None;
    for (i, &b) in bytes.iter().enumerate().skip(brace_start) {
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                brace_end = Some(i);
                break;
            }
        }
    }
    let end = brace_end.expect("closing brace for fn");
    format!(
        "{}{{ {} }}{}",
        &src[..brace_start],
        replacement_body,
        &src[end + 1..]
    )
}

fn flip_first_byte_in_vm_arena(src: &str) -> String {
    let start = src
        .find("BYTE_POOL_")
        .or_else(|| src.find("__OBF_VM_ARENA_"))
        .expect("expected VM arena in obfuscated source");
    let eq_idx = src[start..]
        .find("= [")
        .map(|o| start + o + 3)
        .expect("arena array start");
    let end_idx = src[eq_idx..]
        .find("];")
        .map(|o| eq_idx + o)
        .expect("arena array end");
    let body = &src[eq_idx..end_idx];
    let mut elems: Vec<String> = body
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    assert!(elems.len() > 8, "expected non-trivial VM arena");
    let mid = elems.len() / 2;
    let tok = elems[mid].trim_end_matches("u8").trim();
    let val: u8 = if let Some(hex) = tok.strip_prefix("0x") {
        u8::from_str_radix(hex, 16).expect("parse hex arena byte")
    } else {
        tok.parse::<u8>().expect("parse dec arena byte")
    };
    elems[mid] = format!("{}u8", val ^ 0xFF);
    format!("{}{}{}", &src[..eq_idx], elems.join(", "), &src[end_idx..])
}

fn rusob_arena_byte_len(file: &syn::File) -> usize {
    for item in &file.items {
        if let syn::Item::Static(st) = item {
            let name = st.ident.to_string();
            let is_string_arena = name == "__RUSOB_ARENA"
                || (!name.starts_with("__OBF_VM_ARENA_")
                    && !name.starts_with("BYTE_POOL_")
                    && matches!(st.vis, syn::Visibility::Restricted(_))
                    && matches!(&*st.ty, syn::Type::Array(_)));
            if is_string_arena {
                if let syn::Expr::Array(arr) = &*st.expr {
                    return arr.elems.len();
                }
            }
        }
    }
    0
}

fn find_fn_source(file: &syn::File, fn_name: &str) -> String {
    for item in &file.items {
        if let syn::Item::Fn(f) = item {
            if f.sig.ident == fn_name {
                let single = syn::File {
                    shebang: None,
                    attrs: Vec::new(),
                    items: vec![syn::Item::Fn(f.clone())],
                };
                return obf_codegen::generate_rust_code(&single);
            }
        }
    }
    panic!("expected function `{fn_name}` in AST");
}

fn vm_stub_passes_raw_unit_id(file: &syn::File, fn_name: &str) -> bool {
    struct CallFinder {
        ok: bool,
    }
    impl<'ast> Visit<'ast> for CallFinder {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if let syn::Expr::Path(ep) = call.func.as_ref() {
                if ep.path.segments.last().is_some_and(|s| {
                    let n = s.ident.to_string();
                    n.starts_with("dispatch_frame_")
                        || n.starts_with("_vm_core_exec_")
                        || n.starts_with("__obf_vm_exec_")
                }) {
                    if let Some(syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Int(li),
                        ..
                    })) = call.args.first()
                    {
                        if li.suffix() == "usize" && li.base10_digits() == "0" {
                            self.ok = true;
                        }
                    }
                }
            }
            syn::visit::visit_expr_call(self, call);
        }
    }
    for item in &file.items {
        if let syn::Item::Fn(f) = item {
            if f.sig.ident == fn_name {
                let mut v = CallFinder { ok: false };
                v.visit_block(&f.block);
                return v.ok;
            }
        }
    }
    false
}

#[test]
fn redteam_crackme_layer1_and_layer2_high_virtualize_tiny() {
    let tmp = tempdir().expect("tempdir");
    let ref_dir = tmp.path().join("crackme_ref");
    let src_dir = tmp.path().join("crackme_src");
    let out_dir = tmp.path().join("crackme_obf");
    let out_no_decoys = tmp.path().join("crackme_no_decoys");
    let guard_check_dir = tmp.path().join("crackme_guard_check");
    write_crackme_project(&ref_dir, false, false);
    write_crackme_project(&src_dir, false, true);

    // Reference unobfuscated build & output
    let ref_release_dir = run_cargo_release_build(&ref_dir).expect("reference release build");
    let ref_bin = ref_release_dir.join(bin_name("crackme_bin"));
    let ref_out = Command::new(&ref_bin).output().expect("run ref binary");
    assert!(ref_out.status.success(), "reference binary failed");
    let ref_stdout = String::from_utf8_lossy(&ref_out.stdout).to_string();

    // Obfuscate with --level high --virtualize --tiny (timing_check defaults to false)
    let cli = CliOverrides {
        level: Some(LevelPreset::High),
        seed: Some(20261115),
        enable_virtualize: Some(true),
        strip_debug: Some(true),
        ..Default::default()
    };
    let cfg = ObfConfig::resolve(None, &cli).expect("resolve high+virtualize+tiny config");
    assert!(!cfg.runtime_shield.timing_check);
    assert!(cfg.runtime_shield.key_coupling);
    assert!(cfg.dead_code.anti_llm_decoys);
    assert!(cfg.virtualize.obfuscate_interpreter);
    assert!(cfg.virtualize.encrypt_immediates);

    let rep = obfuscate_target(&src_dir, &out_dir, &cfg, false, true, true)
        .expect("obfuscate high+virtualize+tiny");
    assert!(
        rep.rolled_back_passes.is_empty(),
        "no passes should roll back: {:?}",
        rep.rolled_back_passes
    );

    // Layer 1 (Static source inspection)
    let obf_lib = std::fs::read_to_string(out_dir.join("src/lib.rs")).expect("read obf lib.rs");
    let obf_main = std::fs::read_to_string(out_dir.join("src/main.rs")).expect("read obf main.rs");

    for secret in [
        SECRET_HMAC,
        SECRET_SALT,
        SECRET_ERR,
        SECRET_EPHEMERAL,
        SECRET_UNCOUPLED,
        HEADER_STR,
    ]
    .into_iter()
    .chain(DECOY_CANARIES)
    {
        assert!(
            !obf_lib.contains(secret) && !obf_main.contains(secret),
            "plaintext secret/canary `{secret}` leaked into generated source"
        );
    }

    let parsed_lib = syn::parse_file(&obf_lib).expect("parse obf lib.rs");
    assert!(
        !has_raw_u8_array_32_in_fns(&parsed_lib),
        "raw 32-byte key array literal found in generated function body"
    );
    assert!(
        obf_lib.contains("fsm_slot_") && !obf_lib.contains("__obf_slot_"),
        "expected stealth non-Copy local flattening via fsm_slot_* under High preset\n{obf_lib}"
    );
    assert!(
        !obf_lib.contains("__RUSOB_ARENA"),
        "expected stealth arena name (no __RUSOB_ARENA) under High preset in lib.rs"
    );
    assert!(
        obf_lib.contains("BYTE_POOL_")
            && !obf_lib.contains("__OBF_VM_")
            && !obf_lib.contains("_vm_core_exec_")
            && !obf_lib.contains("__OBF_PROBE_")
            && !obf_lib.contains("__obf_es_"),
        "expected stealth VM arena without classic markers in lib.rs:\n{obf_lib}"
    );
    assert!(
        !obf_lib.contains("__ObfTempStr") && obf_lib.contains("impl ::core::ops::Drop for"),
        "expected #[obf(ephemeral)] to emit stealth ephemeral Drop wrapper"
    );
    assert!(
        !obf_lib.contains(&MAGIC_SEED_U64.to_string())
            && !obf_lib.contains(&VM_MAGIC_U64.to_string())
            && !obf_lib.contains(&UNCOUPLED_MAGIC_U64.to_string()),
        "raw 64-bit integer magic constants leaked into generated source"
    );

    // Verify #[obf(fast)] loop bypassed flattening, shield coupling, and dead-code weaving
    let fast_fn_src = find_fn_source(&parsed_lib, "hot_fnv_checksum");
    let guard_name = runtime_guard_ident_for(20261115, "src/lib.rs", true);
    assert!(
        !fast_fn_src.contains("__obf_state")
            && !fast_fn_src.contains("fsm_state_")
            && !fast_fn_src.contains(&guard_name)
            && !fast_fn_src.contains("__obf_dead_"),
        "#[obf(fast)] fn must bypass heavy CFG/shield/dead-code transforms:\n{fast_fn_src}"
    );
    assert!(
        vm_stub_passes_raw_unit_id(&parsed_lib, "vm_seal_payload"),
        "expected virtualized stub to pass uncorrupted 0usize unit_id to _vm_core_exec_*"
    );

    // Compare __RUSOB_ARENA byte length with anti_llm_decoys = false to verify dead-code canary strings were encrypted into __RUSOB_ARENA
    let mut cfg_no_decoys = cfg.clone();
    cfg_no_decoys.dead_code.anti_llm_decoys = false;
    obfuscate_target(&src_dir, &out_no_decoys, &cfg_no_decoys, false, true, false)
        .expect("obfuscate without anti_llm_decoys");
    let obf_lib_no_decoys =
        std::fs::read_to_string(out_no_decoys.join("src/lib.rs")).expect("read no_decoys lib.rs");
    let parsed_no_decoys = syn::parse_file(&obf_lib_no_decoys).expect("parse no_decoys lib.rs");
    assert!(
        rusob_arena_byte_len(&parsed_lib) > rusob_arena_byte_len(&parsed_no_decoys),
        "expected anti_llm_decoys=true to sweep dead-code canary strings into __RUSOB_ARENA ({} vs {})",
        rusob_arena_byte_len(&parsed_lib),
        rusob_arena_byte_len(&parsed_no_decoys),
    );

    // Layer 1 (Binary inspection under --release --tiny)
    let obf_release_dir =
        run_cargo_release_build(&out_dir).expect("obfuscated release --tiny build");
    let obf_bin = obf_release_dir.join(bin_name("crackme_bin"));
    let bin_bytes = std::fs::read(&obf_bin).expect("read compiled release binary");
    for secret in [
        SECRET_HMAC,
        SECRET_SALT,
        SECRET_ERR,
        SECRET_EPHEMERAL,
        SECRET_UNCOUPLED,
        HEADER_STR,
    ]
    .into_iter()
    .chain(DECOY_CANARIES)
    {
        assert!(
            !contains_bytes(&bin_bytes, secret.as_bytes()),
            "plaintext secret/canary `{secret}` found in compiled --release --tiny binary"
        );
    }
    for magic in [MAGIC_SEED_U64, VM_MAGIC_U64, UNCOUPLED_MAGIC_U64] {
        assert!(
            !contains_bytes(&bin_bytes, &magic.to_le_bytes())
                && !contains_bytes(&bin_bytes, &magic.to_be_bytes()),
            "raw 64-bit magic constant {magic:#x} found in compiled --release --tiny binary"
        );
    }

    let audit_markers: Vec<String> = [
        SECRET_HMAC,
        SECRET_SALT,
        SECRET_ERR,
        SECRET_EPHEMERAL,
        SECRET_UNCOUPLED,
        HEADER_STR,
        "SessionEnvelope",
    ]
    .into_iter()
    .chain(DECOY_CANARIES)
    .map(str::to_string)
    .collect();
    let (nm_leaks, obf_symbol_leaks, string_leaks) =
        obf_evaluator::binary_audit::audit_single_binary_detailed(&obf_bin, &audit_markers);
    assert_eq!(
        nm_leaks, 0,
        "symbol table must not leak sensitive identifiers under --release --tiny"
    );
    assert_eq!(
        obf_symbol_leaks, 0,
        "symbol table must not leak __obf_/__RUSOB_ artifacts under --release --tiny"
    );
    assert_eq!(
        string_leaks, 0,
        "binary strings audit must not leak secrets, decoy canaries, or project src/*.rs paths"
    );

    if let Ok(strings_out) = Command::new("strings").arg(&obf_bin).output() {
        if strings_out.status.success() {
            let stdout_str = String::from_utf8_lossy(&strings_out.stdout);
            for marker in &audit_markers {
                assert!(
                    !stdout_str.contains(marker.as_str()),
                    "POSIX `strings` leaked marker `{marker}`"
                );
            }
            for line in stdout_str.lines() {
                assert!(
                    !line.contains("__obf_") && !line.contains("__RUSOB_"),
                    "POSIX `strings` leaked obfuscator marker line `{line}`"
                );
                if line.contains("src/lib.rs") || line.contains("src/main.rs") {
                    assert!(
                        line.contains("/cargo/registry")
                            || line.contains(".cargo/registry")
                            || line.contains(".rustup")
                            || line.contains("/rustc/"),
                        "POSIX `strings` leaked project source path `{line}`"
                    );
                }
            }
        }
    }

    // Layer 2 (Dynamic clean execution equivalence under High + Virtualize + Tiny + direct guard() == 0 check)
    let obf_out = Command::new(&obf_bin).output().expect("run obf binary");
    assert!(
        obf_out.status.success(),
        "obfuscated binary failed: stderr={}",
        String::from_utf8_lossy(&obf_out.stderr)
    );
    let obf_stdout = String::from_utf8_lossy(&obf_out.stdout).to_string();
    assert_eq!(
        obf_stdout, ref_stdout,
        "clean runtime equivalence failed!\nref: {ref_stdout}\nobf: {obf_stdout}"
    );

    copy_dir_all(&out_dir, &guard_check_dir);
    let appended = format!(
        "{obf_lib}\n#[cfg(test)]\n#[test]\nfn verify_clean_guard_returns_zero() {{\n    assert_eq!(crate::{guard_name}(), 0u64);\n}}\n"
    );
    std::fs::write(guard_check_dir.join("src/lib.rs"), appended).expect("write guard test");
    run_cargo_validation(&guard_check_dir, true).expect("guard() == 0u64 clean check");
}

#[test]
fn redteam_crackme_layer2_tamper_simulation_silent_corruption() {
    let tmp = tempdir().expect("tempdir");
    let src_dir = tmp.path().join("tamper_src");
    let obf_dir = tmp.path().join("tamper_obf");
    let obf_nocfg_dir = tmp.path().join("tamper_nocfg_obf");
    write_crackme_project(&src_dir, false, true);

    // (A) Silent non-crashing output corruption via StringEncrypt + Numeric coupling (control_flow/virtualize disabled)
    let mut cfg_nocfg = ObfConfig::from_preset(LevelPreset::High, Some(665544));
    cfg_nocfg.control_flow.enabled = false;
    cfg_nocfg.virtualize.suppressed = true;
    cfg_nocfg.build.strip_debug = true;
    let rep_nocfg = obfuscate_target(&src_dir, &obf_nocfg_dir, &cfg_nocfg, false, true, true)
        .expect("obfuscate non-cfg tamper baseline");
    assert!(rep_nocfg.rolled_back_passes.is_empty());

    let clean_nocfg_rel =
        run_cargo_release_build(&obf_nocfg_dir).expect("clean nocfg release build");
    let clean_nocfg_out = Command::new(clean_nocfg_rel.join(bin_name("crackme_bin")))
        .output()
        .expect("run clean nocfg binary");
    assert!(clean_nocfg_out.status.success());
    let clean_nocfg_stdout = String::from_utf8_lossy(&clean_nocfg_out.stdout).to_string();

    let nocfg_tamper_dir = tmp.path().join("tamper_nocfg_guard");
    copy_dir_all(&obf_nocfg_dir, &nocfg_tamper_dir);
    let nocfg_guard_name = runtime_guard_ident_for(665544, "src/lib.rs", true);
    let obf_nocfg_lib =
        std::fs::read_to_string(obf_nocfg_dir.join("src/lib.rs")).expect("read nocfg lib.rs");
    let tampered_nocfg_lib =
        replace_fn_body_with_const(&obf_nocfg_lib, &nocfg_guard_name, "0xA5A5_0001u64");
    std::fs::write(nocfg_tamper_dir.join("src/lib.rs"), tampered_nocfg_lib)
        .expect("write tampered nocfg lib.rs");

    let nocfg_tamper_rel =
        run_cargo_release_build(&nocfg_tamper_dir).expect("build tampered nocfg binary");
    let nocfg_tamper_out = Command::new(nocfg_tamper_rel.join(bin_name("crackme_bin")))
        .output()
        .expect("run tampered nocfg binary");
    assert!(
        nocfg_tamper_out.status.success(),
        "expected silent exit 0 output corruption without CFG/VM divergence; status={:?}, stdout={:?}, stderr={:?}",
        nocfg_tamper_out.status,
        String::from_utf8_lossy(&nocfg_tamper_out.stdout),
        String::from_utf8_lossy(&nocfg_tamper_out.stderr),
    );
    let nocfg_tamper_stdout = String::from_utf8_lossy(&nocfg_tamper_out.stdout).to_string();
    let nocfg_tamper_stderr = String::from_utf8_lossy(&nocfg_tamper_out.stderr).to_string();
    assert!(
        nocfg_tamper_stderr.is_empty(),
        "expected zero stderr on silent corruption, got: {nocfg_tamper_stderr}"
    );
    assert_ne!(
        nocfg_tamper_stdout, clean_nocfg_stdout,
        "non-zero guard must silently corrupt coupled numeric/string outputs"
    );
    let extract_uncoupled = |s: &str| {
        s.split("UNCOUPLED=")
            .nth(1)
            .and_then(|rest| rest.split(':').next())
            .map(str::to_string)
    };
    assert_eq!(
        extract_uncoupled(&nocfg_tamper_stdout),
        extract_uncoupled(&clean_nocfg_stdout),
        "#[obf(no_shield_coupling)] output must remain exact under guard tamper"
    );

    // (B) Full High + selective #[obf(virtualize)] guard tamper & VM bytecode flip
    let cli = CliOverrides {
        level: Some(LevelPreset::High),
        seed: Some(778899),
        strip_debug: Some(true),
        ..Default::default()
    };
    let cfg = ObfConfig::resolve(None, &cli).expect("resolve high config");
    let rep = obfuscate_target(&src_dir, &obf_dir, &cfg, false, true, true)
        .expect("obfuscate tamper baseline");
    assert!(rep.rolled_back_passes.is_empty());

    let clean_rel = run_cargo_release_build(&obf_dir).expect("clean release build");
    let clean_out = Command::new(clean_rel.join(bin_name("crackme_bin")))
        .output()
        .expect("run clean binary");
    assert!(clean_out.status.success());
    let clean_stdout = String::from_utf8_lossy(&clean_out.stdout).to_string();

    // (1) Simulate non-zero debugger guard return 0xA5A5_0001u64
    let guard_tamper_dir = tmp.path().join("tamper_guard");
    copy_dir_all(&obf_dir, &guard_tamper_dir);
    let guard_name = runtime_guard_ident_for(778899, "src/lib.rs", true);
    let obf_lib = std::fs::read_to_string(obf_dir.join("src/lib.rs")).expect("read lib.rs");
    let tampered_lib = replace_fn_body_with_const(&obf_lib, &guard_name, "0xA5A5_0001u64");
    std::fs::write(guard_tamper_dir.join("src/lib.rs"), tampered_lib)
        .expect("write tampered guard lib.rs");

    let guard_rel =
        run_cargo_release_build(&guard_tamper_dir).expect("build tampered guard binary");
    let guard_out = Command::new(guard_rel.join(bin_name("crackme_bin")))
        .output()
        .expect("run tampered guard binary");
    let guard_stdout = String::from_utf8_lossy(&guard_out.stdout).to_string();
    let guard_stderr = String::from_utf8_lossy(&guard_out.stderr).to_string();
    for leak in [
        "debugger",
        "ptrace",
        "TracerPid",
        "tamper",
        "P_TRACED",
        "attached",
        "integrity",
        "checksum",
    ] {
        assert!(
            !guard_stdout.contains(leak) && !guard_stderr.contains(leak),
            "tampered guard leaked diagnostic string `{leak}`"
        );
    }
    assert_ne!(
        guard_stdout, clean_stdout,
        "non-zero guard must silently corrupt or abort coupled execution"
    );

    // (2) Simulate VM bytecode byte flip in __OBF_VM_ARENA_
    let vm_tamper_dir = tmp.path().join("tamper_vm");
    copy_dir_all(&obf_dir, &vm_tamper_dir);
    let flipped_lib = flip_first_byte_in_vm_arena(&obf_lib);
    std::fs::write(vm_tamper_dir.join("src/lib.rs"), flipped_lib).expect("write flipped vm lib.rs");

    let vm_rel = run_cargo_release_build(&vm_tamper_dir).expect("build flipped vm binary");
    let vm_out = Command::new(vm_rel.join(bin_name("crackme_bin")))
        .output()
        .expect("run flipped vm binary");
    let vm_stdout = String::from_utf8_lossy(&vm_out.stdout).to_string();
    let vm_stderr = String::from_utf8_lossy(&vm_out.stderr).to_string();
    for leak in [
        "debugger",
        "ptrace",
        "TracerPid",
        "tamper",
        "P_TRACED",
        "integrity",
        "checksum",
    ] {
        assert!(
            !vm_stdout.contains(leak) && !vm_stderr.contains(leak),
            "flipped VM leaked diagnostic string `{leak}`"
        );
    }
    assert_ne!(
        vm_stdout, clean_stdout,
        "flipped VM bytecode must corrupt output or abort silently"
    );
}

#[test]
fn redteam_crackme_nostd_and_deny_unsafe_code_targets() {
    let tmp = tempdir().expect("tempdir");

    // 1) #![no_std] + #![deny(unsafe_code)] crate
    let nostd_src = tmp.path().join("nostd_crackme");
    let nostd_obf = tmp.path().join("nostd_crackme_obf");
    std::fs::create_dir_all(nostd_src.join("src")).expect("mkdir");
    std::fs::write(
        nostd_src.join("Cargo.toml"),
        "[package]\nname = \"nostd_crackme\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lints.rust]\nunsafe_code = \"deny\"\n",
    )
    .expect("write Cargo.toml");
    std::fs::write(
        nostd_src.join("src/lib.rs"),
        r#"#![no_std]
#![deny(unsafe_code)]

struct Frame {
    lo: u64,
    hi: u64,
}

#[obf(virtualize)]
pub fn nostd_vm_seal(key: &[u8], out_buf: &mut [u8]) -> u64 {
    let klen = key.len();
    let blen = out_buf.len();
    if klen == 0 || blen == 0 {
        return 0u64;
    }
    let mut acc: u64 = 0x1357_2468_ABCD_EF01u64;
    let mut i: usize = 0;
    while i < blen {
        let v = out_buf[i] ^ key[i % klen];
        out_buf[i] = v;
        acc = acc.wrapping_add(v as u64).rotate_left(3);
        i += 1;
    }
    acc
}

#[obf(fast)]
pub fn nostd_fast_loop(n: u64) -> u64 {
    let mut s = 0u64;
    let mut i = 0u64;
    while i < n {
        s = s.wrapping_add(i.wrapping_mul(3));
        i += 1;
    }
    s
}

pub fn nostd_entry(key: &[u8], out_buf: &mut [u8], x: u64) -> u64 {
    let mut frame = Frame { lo: x ^ 0xDEAD_BEEF_1234_5678u64, hi: 99u64 };
    let seal = nostd_vm_seal(key, out_buf);
    let fast = nostd_fast_loop(8);
    frame.hi = frame.hi.wrapping_add(seal ^ fast);
    frame.lo ^ frame.hi
}
"#,
    )
    .expect("write nostd lib.rs");

    let cfg = ObfConfig::from_preset(LevelPreset::High, Some(9090));
    let rep = obfuscate_target(&nostd_src, &nostd_obf, &cfg, false, true, false)
        .expect("obfuscate #![no_std] + deny(unsafe_code)");
    assert!(
        rep.rolled_back_passes.is_empty(),
        "unexpected rollbacks on #![no_std]: {:?}",
        rep.rolled_back_passes
    );

    let obf_nostd = std::fs::read_to_string(nostd_obf.join("src/lib.rs")).expect("read obf nostd");
    assert!(!obf_nostd.contains("::std::"), "no_std leaked ::std::");
    assert!(
        !obf_nostd.contains("unsafe {"),
        "deny(unsafe_code) leaked unsafe"
    );

    let rustc_out = Command::new("rustc")
        .args([
            "--edition",
            "2021",
            "--crate-type",
            "lib",
            "-D",
            "unsafe_code",
        ])
        .arg(nostd_obf.join("src/lib.rs"))
        .arg("-o")
        .arg(tmp.path().join("libnostd_crackme.rlib"))
        .output()
        .expect("run rustc on #![no_std]");
    assert!(
        rustc_out.status.success(),
        "rustc #![no_std] failed:\n{}",
        String::from_utf8_lossy(&rustc_out.stderr)
    );

    // 2) Full std + #![deny(unsafe_code)] CrackMe crate
    let std_deny_src = tmp.path().join("std_deny_src");
    let std_deny_obf = tmp.path().join("std_deny_obf");
    write_crackme_project(&std_deny_src, true, true);
    let cli_tiny = CliOverrides {
        level: Some(LevelPreset::High),
        seed: Some(314159),
        enable_virtualize: Some(true),
        strip_debug: Some(true),
        ..Default::default()
    };
    let cfg_deny = ObfConfig::resolve(None, &cli_tiny).expect("resolve std_deny cfg");
    let rep_deny = obfuscate_target(&std_deny_src, &std_deny_obf, &cfg_deny, false, true, true)
        .expect("obfuscate std + deny(unsafe_code)");
    assert!(
        rep_deny.rolled_back_passes.is_empty(),
        "unexpected rollbacks on std + deny(unsafe_code): {:?}",
        rep_deny.rolled_back_passes
    );
    let obf_deny_lib =
        std::fs::read_to_string(std_deny_obf.join("src/lib.rs")).expect("read obf deny lib.rs");
    assert!(!obf_deny_lib.contains("unsafe {"));
    assert!(!obf_deny_lib.contains("unsafe extern"));
}

#[test]
fn redteam_crackme_escape_hatches() {
    let tmp = tempdir().expect("tempdir");
    let ref_dir = tmp.path().join("escape_ref");
    let src_dir = tmp.path().join("escape_src");
    let no_coupling_dir = tmp.path().join("escape_no_coupling");
    let no_cache_dir = tmp.path().join("escape_no_cache");
    write_crackme_project(&ref_dir, false, false);
    write_crackme_project(&src_dir, false, true);

    let ref_rel = run_cargo_release_build(&ref_dir).expect("build escape ref");
    let ref_out = Command::new(ref_rel.join(bin_name("crackme_bin")))
        .output()
        .expect("run escape ref");
    assert!(ref_out.status.success());

    let cli_nc = CliOverrides {
        level: Some(LevelPreset::High),
        seed: Some(424242),
        no_shield_coupling: true,
        ..Default::default()
    };
    let cfg_nc = ObfConfig::resolve(None, &cli_nc).expect("resolve --no-shield-coupling");
    assert!(!cfg_nc.runtime_shield.key_coupling);
    let rep_nc = obfuscate_target(&src_dir, &no_coupling_dir, &cfg_nc, false, true, true)
        .expect("obfuscate --no-shield-coupling");
    assert!(rep_nc.rolled_back_passes.is_empty());

    // Clean --no-shield-coupling output matches reference; tampering standalone anti-debug guard traps instead of no-op
    let clean_rel = run_cargo_release_build(&no_coupling_dir).expect("build --no-shield-coupling");
    let clean_out = Command::new(clean_rel.join(bin_name("crackme_bin")))
        .output()
        .expect("run clean no-coupling");
    assert!(clean_out.status.success());
    assert_eq!(clean_out.stdout, ref_out.stdout);
    let guard_name = runtime_guard_ident_for(424242, "src/lib.rs", true);
    let lib_nc = std::fs::read_to_string(no_coupling_dir.join("src/lib.rs")).expect("read lib");
    assert!(
        lib_nc.contains(&guard_name),
        "expected runtime guard `{guard_name}` in --no-shield-coupling output"
    );
    assert!(
        lib_nc.contains("::core::panic!()"),
        "expected standalone anti-debug enforcement trap when key_coupling=false"
    );
    let tampered = replace_fn_body_with_const(&lib_nc, &guard_name, "0xA5A5_0001u64");
    std::fs::write(no_coupling_dir.join("src/lib.rs"), tampered).expect("write tampered");
    let tam_rel = run_cargo_release_build(&no_coupling_dir).expect("rebuild tampered");
    let tam_out = Command::new(tam_rel.join(bin_name("crackme_bin")))
        .output()
        .expect("run tampered no-coupling");
    assert!(
        !tam_out.status.success(),
        "tampering standalone anti-debug guard under --no-shield-coupling must trap/abort"
    );
    assert_ne!(
        tam_out.stdout, ref_out.stdout,
        "tampered standalone guard must not produce clean reference output"
    );

    let cli_ephem = CliOverrides {
        level: Some(LevelPreset::High),
        seed: Some(535353),
        no_string_cache: true,
        ..Default::default()
    };
    let cfg_ephem = ObfConfig::resolve(None, &cli_ephem).expect("resolve --no-string-cache");
    assert!(!cfg_ephem.strings.cache_strings);
    let rep_ephem = obfuscate_target(&src_dir, &no_cache_dir, &cfg_ephem, false, true, true)
        .expect("obfuscate --no-string-cache");
    assert!(rep_ephem.rolled_back_passes.is_empty());
    let lib_ephem = std::fs::read_to_string(no_cache_dir.join("src/lib.rs")).expect("read ephem");
    assert!(!lib_ephem.contains("__ObfTempStr"));
    assert!(lib_ephem.contains("impl ::core::ops::Drop for"));
    run_cargo_validation(&no_cache_dir, true).expect("test --no-string-cache");
    let ephem_rel = run_cargo_release_build(&no_cache_dir).expect("build --no-string-cache");
    let ephem_out = Command::new(ephem_rel.join(bin_name("crackme_bin")))
        .output()
        .expect("run --no-string-cache");
    assert!(ephem_out.status.success());
    assert_eq!(ephem_out.stdout, ref_out.stdout);
}

fn flip_first_byte_in_string_vault(src: &str) -> String {
    let parsed = syn::parse_file(src).expect("parse obf source for vault tamper");
    let arena_name = parsed
        .items
        .iter()
        .find_map(|item| {
            let syn::Item::Static(st) = item else {
                return None;
            };
            let name = st.ident.to_string();
            let is_string_arena = name == "__RUSOB_ARENA"
                || (!name.starts_with("__OBF_VM_ARENA_")
                    && !name.starts_with("BYTE_POOL_")
                    && matches!(st.vis, syn::Visibility::Restricted(_))
                    && matches!(&*st.ty, syn::Type::Array(_)));
            if is_string_arena {
                if let syn::Expr::Array(arr) = &*st.expr {
                    if arr.elems.len() > 8 {
                        return Some(name);
                    }
                }
            }
            None
        })
        .expect("expected non-trivial string vault static array in obfuscated source");

    let start = src.find(&arena_name).expect("locate string vault static");
    let eq_idx = src[start..]
        .find("= [")
        .map(|o| start + o + 3)
        .expect("string vault array start");
    let end_idx = src[eq_idx..]
        .find("];")
        .map(|o| eq_idx + o)
        .expect("string vault array end");
    let body = &src[eq_idx..end_idx];
    let mut elems: Vec<String> = body
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mid = elems.len() / 2;
    let tok = elems[mid].trim_end_matches("u8").trim();
    let val: u8 = if let Some(hex) = tok.strip_prefix("0x") {
        u8::from_str_radix(hex, 16).expect("parse hex string vault byte")
    } else {
        tok.parse::<u8>().expect("parse dec string vault byte")
    };
    elems[mid] = format!("{}u8", val ^ 0xFF);
    format!("{}{}{}", &src[..eq_idx], elems.join(", "), &src[end_idx..])
}

fn extract_json_string_field(json: &str, field: &str) -> String {
    let key = format!("\"{field}\"");
    let key_idx = json
        .find(&key)
        .unwrap_or_else(|| panic!("expected field `{field}` in json:\n{json}"));
    let after_colon = &json[key_idx + key.len()..];
    let colon_idx = after_colon.find(':').expect("json colon");
    let rest = after_colon[colon_idx + 1..].trim_start();
    let quoted = rest.strip_prefix('"').expect("json string opening quote");
    let end_quote = quoted.find('"').expect("json string closing quote");
    quoted[..end_quote].to_string()
}

#[test]
fn redteam_crackme_vault_tamper_timing_library_forbid_unsafe_and_server_split() {
    let tmp = tempdir().expect("tempdir");

    // (A) String-vault integrity tamper + timing_check = true
    let ref_dir = tmp.path().join("vault_ref");
    let src_dir = tmp.path().join("vault_src");
    let obf_dir = tmp.path().join("vault_obf");
    let tamper_dir = tmp.path().join("vault_tamper");
    write_crackme_project(&ref_dir, false, false);
    write_crackme_project(&src_dir, false, true);

    let ref_rel = run_cargo_release_build(&ref_dir).expect("ref release build");
    let ref_out = Command::new(ref_rel.join(bin_name("crackme_bin")))
        .output()
        .expect("run ref");
    assert!(ref_out.status.success());
    let ref_stdout = String::from_utf8_lossy(&ref_out.stdout).to_string();

    let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(2026_1901));
    cfg.control_flow.enabled = false;
    cfg.virtualize.suppressed = true;
    cfg.runtime_shield.timing_check = true;
    cfg.strings.vault_integrity_check = true;
    cfg.strings.vault_pool = true;

    let rep = obfuscate_target(&src_dir, &obf_dir, &cfg, false, true, true)
        .expect("obfuscate vault + timing_check");
    assert!(
        rep.rolled_back_passes.is_empty(),
        "unexpected rollbacks: {:?}",
        rep.rolled_back_passes
    );

    let clean_rel = run_cargo_release_build(&obf_dir).expect("clean release build");
    let clean_out = Command::new(clean_rel.join(bin_name("crackme_bin")))
        .output()
        .expect("run clean vault/timing binary");
    assert!(clean_out.status.success());
    let clean_stdout = String::from_utf8_lossy(&clean_out.stdout).to_string();
    assert_eq!(clean_stdout, ref_stdout);

    copy_dir_all(&obf_dir, &tamper_dir);
    let obf_lib = std::fs::read_to_string(obf_dir.join("src/lib.rs")).expect("read obf lib.rs");
    let tampered_lib = flip_first_byte_in_string_vault(&obf_lib);
    std::fs::write(tamper_dir.join("src/lib.rs"), tampered_lib).expect("write tampered lib.rs");

    let tam_rel = run_cargo_release_build(&tamper_dir).expect("build tampered vault binary");
    let tam_out = Command::new(tam_rel.join(bin_name("crackme_bin")))
        .output()
        .expect("run tampered vault binary");
    let tam_stdout = String::from_utf8_lossy(&tam_out.stdout).to_string();
    let tam_stderr = String::from_utf8_lossy(&tam_out.stderr).to_string();
    for leak in ["tamper", "integrity", "checksum", "arena", "vault"] {
        assert!(
            !tam_stdout.to_ascii_lowercase().contains(leak)
                && !tam_stderr.to_ascii_lowercase().contains(leak),
            "tampered vault output leaked `{leak}`"
        );
    }
    assert_ne!(
        tam_stdout, clean_stdout,
        "flipping a byte in string vault with vault_integrity_check=true must corrupt/abort output"
    );

    // (B) LevelPreset::Library + #![forbid(unsafe_code)] submodule + server_split key-gated
    let lib_ref_dir = tmp.path().join("forbid_lib_ref");
    let lib_src_dir = tmp.path().join("forbid_lib_src");
    let lib_obf_dir = tmp.path().join("forbid_lib_obf");
    let srv_manifest = tmp.path().join("library_server_manifest.json");
    let sub_src = "#[obf(server)]\npub fn check_gate(x: i32) -> i32 {\n    ((x ^ 0x1357) * 5).wrapping_add(19)\n}\n\npub fn sub_banner() -> &'static str {\n    \"SUBMODULE_FORBID_UNSAFE_OK\"\n}\n";
    for (dir, with_attr) in [(&lib_ref_dir, false), (&lib_src_dir, true)] {
        std::fs::create_dir_all(dir.join("src")).expect("mkdir forbid src");
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"forbid_srv_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write forbid Cargo.toml");
        std::fs::write(
            dir.join("src/lib.rs"),
            "#![forbid(unsafe_code)]\n\npub mod sub;\n\npub fn entry_eval(v: i32) -> String {\n    let code = sub::check_gate(v);\n    format!(\"GATE={}:TAG={}\", code, sub::sub_banner())\n}\n",
        )
        .expect("write forbid lib.rs");
        let sub_text = if with_attr {
            sub_src.to_string()
        } else {
            sub_src.replace("#[obf(server)]\n", "")
        };
        std::fs::write(dir.join("src/sub.rs"), sub_text).expect("write forbid sub.rs");
        std::fs::write(
            dir.join("src/main.rs"),
            "fn main() {\n    println!(\"{}\", forbid_srv_app::entry_eval(77));\n}\n",
        )
        .expect("write forbid main.rs");
    }

    let lib_ref_rel = run_cargo_release_build(&lib_ref_dir).expect("build forbid ref");
    let lib_ref_out = Command::new(lib_ref_rel.join(bin_name("forbid_srv_app")))
        .output()
        .expect("run forbid ref");
    assert!(lib_ref_out.status.success());

    let mut cfg_lib = ObfConfig::from_preset(LevelPreset::Library, Some(2026_1902));
    cfg_lib.server_split.enabled = true;
    cfg_lib.server_split.allow_dev_fallback = false;
    cfg_lib.server_split.manifest_output = srv_manifest.to_string_lossy().into_owned();

    let rep_lib = obfuscate_target(&lib_src_dir, &lib_obf_dir, &cfg_lib, false, true, false)
        .expect("obfuscate Library + #![forbid(unsafe_code)] + server_split");
    assert!(
        rep_lib.rolled_back_passes.is_empty(),
        "unexpected rollbacks on Library + #![forbid(unsafe_code)]: {:?}",
        rep_lib.rolled_back_passes
    );

    let obf_root =
        std::fs::read_to_string(lib_obf_dir.join("src/lib.rs")).expect("read obf lib.rs");
    let obf_sub = std::fs::read_to_string(lib_obf_dir.join("src/sub.rs")).expect("read obf sub.rs");
    assert!(!obf_root.contains("unsafe {") && !obf_sub.contains("unsafe {"));
    assert!(
        !obf_sub.contains("SUBMODULE_FORBID_UNSAFE_OK"),
        "expected submodule string literal to be encrypted under Library preset"
    );

    let manifest_raw = std::fs::read_to_string(&srv_manifest).expect("read server manifest");
    let master_key = extract_json_string_field(&manifest_raw, "master_session_key");

    let lib_obf_rel = run_cargo_release_build(&lib_obf_dir).expect("build forbid obf release");
    let obf_bin = lib_obf_rel.join(bin_name("forbid_srv_app"));

    let ok_run = Command::new(&obf_bin)
        .env("RUSOB_SERVER_KEY", &master_key)
        .output()
        .expect("run forbid obf with valid RUSOB_SERVER_KEY");
    assert!(ok_run.status.success());
    assert_eq!(ok_run.stdout, lib_ref_out.stdout);

    let bad_run = Command::new(&obf_bin)
        .env("RUSOB_SERVER_KEY", "wrong-session-key")
        .output()
        .expect("run forbid obf with invalid RUSOB_SERVER_KEY");
    assert!(
        !bad_run.status.success(),
        "invalid RUSOB_SERVER_KEY must fail closed"
    );
}
