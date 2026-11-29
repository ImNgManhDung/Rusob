use crate::crypto::compute_key_masks;
use crate::model::{ArenaEntry, VaultCipherProfile, VaultNames};
use obf_parser::{ObfError, PassContext};
use rand::seq::SliceRandom;
use rand::Rng;
use syn::visit_mut::VisitMut;
use syn::Item;

pub(crate) fn obfuscate_u64_const(val: u64, rng: &mut impl Rng) -> String {
    let a: u64 = rng.gen();
    let m: u64 = rng.gen::<u64>() | 1u64;
    let c: u64 = rng.gen();
    let r: u32 = rng.gen_range(5..=59);
    let b = (val ^ c.rotate_left(r)).wrapping_sub(a.wrapping_mul(m));
    format!(
        "((::core::hint::black_box({a}u64).wrapping_mul({m}u64).wrapping_add(::core::hint::black_box({b}u64))) ^ ::core::hint::black_box({c}u64).rotate_left({r}u32))"
    )
}

pub(crate) fn obfuscate_usize_const(val: usize, rng: &mut impl Rng) -> String {
    let k: usize = rng.gen::<usize>() & 0xFFFF_FFFFusize;
    let masked = val ^ k;
    format!("(::core::hint::black_box({masked}usize) ^ ::core::hint::black_box({k}usize))")
}

pub(crate) fn obfuscate_u8_const(val: u8, rng: &mut impl Rng) -> String {
    let k: u8 = rng.gen();
    let masked = val ^ k;
    format!("(::core::hint::black_box({masked}u8) ^ ::core::hint::black_box({k}u8))")
}

struct OffsetPatcher {
    offsets: Vec<usize>,
    masked_key_exprs: Vec<[String; 4]>,
    offset_const_prefix: String,
}

impl OffsetPatcher {
    fn resolve_offset_ident(&self, s: &str) -> Option<usize> {
        let id = s
            .strip_prefix("__OBF_ARENA_OFFSET_")?
            .strip_suffix("usize")?
            .parse::<usize>()
            .ok()?;
        self.offsets.get(id).copied()
    }

    fn resolve_key_expr(&self, s: &str) -> Option<&str> {
        let (ws, isuf) = s.strip_prefix("__OBF_KEY_W")?.split_once('_')?;
        let w = ws.parse::<usize>().ok()?;
        let id = isuf.strip_suffix("u64")?.parse::<usize>().ok()?;
        self.masked_key_exprs
            .get(id)
            .and_then(|words| words.get(w).map(String::as_str))
    }

    fn patch_token_stream(&mut self, stream: proc_macro2::TokenStream) -> proc_macro2::TokenStream {
        let mut out = proc_macro2::TokenStream::new();
        for tt in stream {
            match tt {
                proc_macro2::TokenTree::Group(g) => {
                    let inner = self.patch_token_stream(g.stream());
                    let mut ng = proc_macro2::Group::new(g.delimiter(), inner);
                    ng.set_span(g.span());
                    out.extend([proc_macro2::TokenTree::Group(ng)]);
                }
                proc_macro2::TokenTree::Ident(id) => {
                    let s = id.to_string();
                    if let Some(actual_offset) = self.resolve_offset_ident(&s) {
                        let new_id = syn::Ident::new(
                            &format!("{}{actual_offset}", self.offset_const_prefix),
                            id.span(),
                        );
                        out.extend([proc_macro2::TokenTree::Ident(new_id)]);
                    } else if let Some(expr_src) = self.resolve_key_expr(&s) {
                        if let Ok(ts) = expr_src.parse::<proc_macro2::TokenStream>() {
                            out.extend(ts);
                        } else {
                            out.extend([proc_macro2::TokenTree::Ident(id)]);
                        }
                    } else {
                        out.extend([proc_macro2::TokenTree::Ident(id)]);
                    }
                }
                other => out.extend([other]),
            }
        }
        out
    }
}

impl VisitMut for OffsetPatcher {
    fn visit_macro_mut(&mut self, mac: &mut syn::Macro) {
        let stream = std::mem::take(&mut mac.tokens);
        mac.tokens = self.patch_token_stream(stream);
    }

    fn visit_ident_mut(&mut self, ident: &mut syn::Ident) {
        let s = ident.to_string();
        if let Some(actual_offset) = self.resolve_offset_ident(&s) {
            *ident = syn::Ident::new(
                &format!("{}{actual_offset}", self.offset_const_prefix),
                ident.span(),
            );
        }
    }

    fn visit_expr_mut(&mut self, expr: &mut syn::Expr) {
        if let syn::Expr::Path(ep) = expr {
            if ep.qself.is_none() && ep.path.segments.len() == 1 {
                let s = ep.path.segments[0].ident.to_string();
                if let Some(expr_src) = self.resolve_key_expr(&s) {
                    if let Ok(parsed) = syn::parse_str::<syn::Expr>(expr_src) {
                        *expr = parsed;
                        return;
                    }
                }
            }
        }
        syn::visit_mut::visit_expr_mut(self, expr);
    }
}

pub(crate) struct EmitVaultOptions {
    pub arena_tag: u8,
    pub seed_salt: u64,
    pub names: VaultNames,
    pub cipher: VaultCipherProfile,
    pub allow_unsafe: bool,
    pub used_cached: bool,
    pub used_ephemeral: bool,
    pub used_concat_temp: bool,
    pub used_raw_bytes: bool,
}

fn push_parsed_items(file: &mut syn::File, src: &str) -> Result<(), ObfError> {
    let parsed = syn::parse_file(src).map_err(|e| ObfError::PassFailed {
        pass: "string-encrypt",
        message: e.to_string(),
    })?;
    file.items.extend(parsed.items);
    Ok(())
}

fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

fn siphash_2_4(k0: u64, k1: u64, bytes: &[u8]) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let mut i = 0usize;
    while i + 8 <= bytes.len() {
        let m = u64::from_le_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
        i += 8;
    }

    let mut tail = ((bytes.len() as u64) & 0xffu64) << 56;
    let rem = bytes.len() - i;
    let mut j = 0usize;
    while j < rem {
        tail |= (bytes[i + j] as u64) << (j * 8);
        j += 1;
    }

    v3 ^= tail;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= tail;

    v2 ^= 0xffu64;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

pub(crate) fn emit_vault_and_helper(
    file: &mut syn::File,
    ctx: &mut PassContext,
    mut entries: Vec<ArenaEntry>,
    opts: &EmitVaultOptions,
) -> Result<(), ObfError> {
    let use_vault_pool = ctx.config.strings.vault_pool && !entries.is_empty();
    let integrity_check = ctx.config.strings.vault_integrity_check && use_vault_pool;

    // Never couple generated vault decoders/wrappers back into the runtime shield guard:
    // on Linux the guard itself decrypts `/proc/self/status` inside `OnceLock::get_or_init`,
    // so calling the guard inside any vault helper would re-enter that `OnceLock` and deadlock.
    for runtime_name in [
        opts.names.arena_static.as_str(),
        opts.names.decrypt_bytes_fn.as_str(),
        opts.names.decrypt_str_fn.as_str(),
        opts.names.concat_temp_fn.as_str(),
        opts.names.temp_str_struct.as_str(),
    ] {
        ctx.symbols
            .no_shield_coupling_items
            .insert(runtime_name.to_string());
        ctx.symbols.protected_names.insert(runtime_name.to_string());
    }
    if opts.used_cached || opts.used_raw_bytes {
        let (ref_cell_ident, cell_ident) = if ctx.config.rename.stealth_names {
            ("CACHED_REF_SLOT", "CACHED_SLOT_VAL")
        } else {
            ("__OBF_REF_CELL", "__OBF_CELL")
        };
        ctx.symbols
            .protected_names
            .insert(ref_cell_ident.to_string());
        ctx.symbols.protected_names.insert(cell_ident.to_string());
    }
    for (w_fn, _) in &opts.names.wrapper_layers {
        for name in [w_fn.clone(), format!("{w_fn}_raw")] {
            ctx.symbols.no_shield_coupling_items.insert(name.clone());
            ctx.symbols.protected_names.insert(name);
        }
    }
    if integrity_check {
        let int_cache_ident = if ctx.config.rename.stealth_names {
            "STATE_DIGEST_FLAG"
        } else {
            "__OBF_INT_CACHE"
        };
        ctx.symbols
            .protected_names
            .insert(int_cache_ident.to_string());
    }

    let mut sip_k0: u64 = 0;
    let mut sip_k1: u64 = 0;
    let mut expected_mac: u64 = 0;
    if use_vault_pool {
        if ctx.config.strings.shuffle_vault {
            entries.shuffle(&mut ctx.rng);
        }

        let mut offsets = vec![0usize; entries.len()];
        let mut lens = vec![0usize; entries.len()];
        let mut packed_bytes: Vec<u8> = Vec::new();
        for entry in &entries {
            // Insert random chaff padding before each entry so the first offset is non-zero and adjacent ciphertext boundaries are obscured.
            let pad_len: usize = ctx.rng.gen_range(4..=24);
            for _ in 0..pad_len {
                packed_bytes.push(ctx.rng.gen());
            }
            let actual_off = packed_bytes.len();
            offsets[entry.entry_id] = actual_off;
            lens[entry.entry_id] = entry.encrypted_bytes.len();
            packed_bytes.extend_from_slice(&entry.encrypted_bytes);
        }
        let tail_pad: usize = ctx.rng.gen_range(4..=16);
        for _ in 0..tail_pad {
            packed_bytes.push(ctx.rng.gen());
        }

        let mac_bind = if integrity_check {
            sip_k0 = ctx.rng.gen();
            sip_k1 = ctx.rng.gen();
            expected_mac = siphash_2_4(sip_k0, sip_k1, &packed_bytes);
            expected_mac
        } else {
            0u64
        };

        let mut masked_key_exprs: Vec<[String; 4]> =
            vec![[String::new(), String::new(), String::new(), String::new()]; entries.len()];
        for entry in &entries {
            let actual_off = offsets[entry.entry_id];
            let masks = compute_key_masks(
                actual_off,
                lens[entry.entry_id],
                opts.arena_tag,
                opts.seed_salt,
                &opts.cipher,
            );
            let words = [
                entry.raw_key_words[0] ^ masks[0] ^ mac_bind,
                entry.raw_key_words[1] ^ masks[1] ^ mac_bind.rotate_left(17),
                entry.raw_key_words[2] ^ masks[2] ^ mac_bind.rotate_left(33),
                entry.raw_key_words[3] ^ masks[3] ^ mac_bind.rotate_left(49),
            ];
            masked_key_exprs[entry.entry_id] = [
                obfuscate_u64_const(words[0], &mut ctx.rng),
                obfuscate_u64_const(words[1], &mut ctx.rng),
                obfuscate_u64_const(words[2], &mut ctx.rng),
                obfuscate_u64_const(words[3], &mut ctx.rng),
            ];
        }

        let mut patcher = OffsetPatcher {
            offsets: offsets.clone(),
            masked_key_exprs,
            offset_const_prefix: opts.names.offset_const_prefix.clone(),
        };
        patcher.visit_file_mut(file);

        let off_prefix = &opts.names.offset_const_prefix;
        let mut unique_offsets = offsets;
        unique_offsets.sort_unstable();
        unique_offsets.dedup();
        for off in unique_offsets {
            let const_ident = format!("{off_prefix}{off}");
            ctx.symbols.protected_names.insert(const_ident.clone());
            let const_item: Item = syn::parse_str(&format!(
                "#[allow(dead_code, non_upper_case_globals)] pub(crate) const {const_ident}: usize = {off}usize;"
            ))
            .map_err(|e| ObfError::PassFailed {
                pass: "string-encrypt",
                message: e.to_string(),
            })?;
            file.items.push(const_item);
        }

        let arena_len = packed_bytes.len();
        let arena_elems = packed_bytes
            .iter()
            .map(|b| format!("{b}u8"))
            .collect::<Vec<_>>()
            .join(", ");
        let arena_name = &opts.names.arena_static;
        let arena_item: Item = syn::parse_str(&format!(
            "#[allow(dead_code)] pub(crate) static {arena_name}: [u8; {arena_len}] = [{arena_elems}];"
        ))
        .map_err(|e| ObfError::PassFailed {
            pass: "string-encrypt",
            message: e.to_string(),
        })?;
        file.items.push(arena_item);

        let decrypt_str_fn = &opts.names.decrypt_str_fn;
        let decrypt_bytes_fn = &opts.names.decrypt_bytes_fn;
        let layers = &opts.names.wrapper_layers;
        for (idx, (w_fn, shift)) in layers.iter().enumerate() {
            let shift_expr = obfuscate_usize_const(*shift, &mut ctx.rng);
            if opts.used_cached {
                let body = if idx == 0 {
                    format!(
                        "{decrypt_str_fn}(&{arena_name}[real_off..(real_off + len)], real_off, key_words, mode, guard_mask)"
                    )
                } else {
                    let prev_fn = &layers[idx - 1].0;
                    format!("{prev_fn}(real_off, len, key_words, mode, guard_mask)")
                };
                let wrapper_src = format!(
                    r#"
#[allow(dead_code)]
#[inline(never)]
pub(crate) fn {w_fn}(shifted_off: usize, len: usize, key_words: [u64; 4], mode: u8, guard_mask: u64) -> ::std::string::String {{
    let real_off = shifted_off.wrapping_sub({shift_expr});
    {body}
}}
"#
                );
                push_parsed_items(file, &wrapper_src)?;
            }
            if opts.used_ephemeral || opts.used_raw_bytes {
                let body = if idx == 0 {
                    format!(
                        "{decrypt_bytes_fn}(&{arena_name}[real_off..(real_off + len)], real_off, key_words, mode, guard_mask)"
                    )
                } else {
                    let prev_fn = &layers[idx - 1].0;
                    format!("{prev_fn}_raw(real_off, len, key_words, mode, guard_mask)")
                };
                let raw_wrapper_src = format!(
                    r#"
#[allow(dead_code)]
#[inline(never)]
pub(crate) fn {w_fn}_raw(shifted_off: usize, len: usize, key_words: [u64; 4], mode: u8, guard_mask: u64) -> ::std::vec::Vec<u8> {{
    let real_off = shifted_off.wrapping_sub({shift_expr});
    {body}
}}
"#
                );
                push_parsed_items(file, &raw_wrapper_src)?;
            }
        }
    }

    let decrypt_bytes_fn = &opts.names.decrypt_bytes_fn;
    let decrypt_str_fn = &opts.names.decrypt_str_fn;
    let arena_name = &opts.names.arena_static;
    let temp_str_struct = &opts.names.temp_str_struct;
    let concat_temp_fn = &opts.names.concat_temp_fn;

    let bytes_helper_exists = file
        .items
        .iter()
        .any(|item| matches!(item, Item::Fn(f) if f.sig.ident == decrypt_bytes_fn));
    if !bytes_helper_exists {
        let arena_tag_mba = obfuscate_u8_const(opts.arena_tag, &mut ctx.rng);
        let seed_salt_mba = obfuscate_u64_const(opts.seed_salt, &mut ctx.rng);
        let mc0_mba = obfuscate_u64_const(opts.cipher.mask_consts[0], &mut ctx.rng);
        let mc1_mba = obfuscate_u64_const(opts.cipher.mask_consts[1], &mut ctx.rng);
        let mc2_mba = obfuscate_u64_const(opts.cipher.mask_consts[2], &mut ctx.rng);
        let mc3_mba = obfuscate_u64_const(opts.cipher.mask_consts[3], &mut ctx.rng);
        let mc4_mba = obfuscate_u64_const(opts.cipher.mask_consts[4], &mut ctx.rng);
        let mc5_mba = obfuscate_u64_const(opts.cipher.mask_consts[5], &mut ctx.rng);
        let sip_k0_mba = obfuscate_u64_const(sip_k0, &mut ctx.rng);
        let sip_k1_mba = obfuscate_u64_const(sip_k1, &mut ctx.rng);
        let expected_mac_mba = obfuscate_u64_const(expected_mac, &mut ctx.rng);
        let int_cache_ident = if ctx.config.rename.stealth_names {
            "STATE_DIGEST_FLAG"
        } else {
            "__OBF_INT_CACHE"
        };
        if integrity_check {
            ctx.symbols
                .protected_names
                .insert(int_cache_ident.to_string());
        }
        let sip_wipe_expr = if opts.allow_unsafe {
            r#"unsafe {
            ::core::ptr::write_volatile(&mut __k0, 0u64);
            ::core::ptr::write_volatile(&mut __k1, 0u64);
            ::core::ptr::write_volatile(&mut v0, 0u64);
            ::core::ptr::write_volatile(&mut v1, 0u64);
            ::core::ptr::write_volatile(&mut v2, 0u64);
            ::core::ptr::write_volatile(&mut v3, 0u64);
        }"#
        } else {
            r#"__k0 = 0u64;
        __k1 = 0u64;
        v0 = 0u64;
        v1 = 0u64;
        v2 = 0u64;
        v3 = 0u64;"#
        };
        let tag_expr = if integrity_check {
            format!(
                r#"{{
        static {int_cache_ident}: ::core::sync::atomic::AtomicU8 = ::core::sync::atomic::AtomicU8::new(0);
        let __prior_tamper = {int_cache_ident}.load(::core::sync::atomic::Ordering::Acquire) & 1u8;
        #[inline(always)]
        fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {{
            *v0 = v0.wrapping_add(*v1);
            *v1 = v1.rotate_left(13);
            *v1 ^= *v0;
            *v0 = v0.rotate_left(32);
            *v2 = v2.wrapping_add(*v3);
            *v3 = v3.rotate_left(16);
            *v3 ^= *v2;
            *v0 = v0.wrapping_add(*v3);
            *v3 = v3.rotate_left(21);
            *v3 ^= *v0;
            *v2 = v2.wrapping_add(*v1);
            *v1 = v1.rotate_left(17);
            *v1 ^= *v2;
            *v2 = v2.rotate_left(32);
        }}
        let bytes: &[u8] = &{arena_name};
        let mut __k0 = {sip_k0_mba};
        let mut __k1 = {sip_k1_mba};
        let mut v0 = 0x736f_6d65_7073_6575u64 ^ __k0;
        let mut v1 = 0x646f_7261_6e64_6f6du64 ^ __k1;
        let mut v2 = 0x6c79_6765_6e65_7261u64 ^ __k0;
        let mut v3 = 0x7465_6462_7974_6573u64 ^ __k1;
        let mut i = 0usize;
        while i + 8 <= bytes.len() {{
            let m = u64::from_le_bytes([
                bytes[i],
                bytes[i + 1],
                bytes[i + 2],
                bytes[i + 3],
                bytes[i + 4],
                bytes[i + 5],
                bytes[i + 6],
                bytes[i + 7],
            ]);
            v3 ^= m;
            sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
            sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
            v0 ^= m;
            i += 8;
        }}
        let mut tail = ((bytes.len() as u64) & 0xffu64) << 56;
        let rem = bytes.len() - i;
        let mut j = 0usize;
        while j < rem {{
            tail |= (bytes[i + j] as u64) << (j * 8);
            j += 1;
        }}
        v3 ^= tail;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= tail;
        v2 ^= 0xffu64;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        let h = v0 ^ v1 ^ v2 ^ v3;
        {sip_wipe_expr}
        ::core::sync::atomic::compiler_fence(::core::sync::atomic::Ordering::SeqCst);
        let _ = ::core::hint::black_box((&mut __k0, &mut __k1, &mut v0, &mut v1, &mut v2, &mut v3));
        let __exp = {expected_mac_mba};
        let __diff = h ^ __exp;
        let mut __bad: u8 = ((__diff | __diff.wrapping_neg()) >> 63) as u8;
        if __bad != 0u8 {{
            {int_cache_ident}.store(1u8, ::core::sync::atomic::Ordering::Release);
        }} else {{
            __bad |= __prior_tamper;
        }}
        let __effective_mac = h ^ ((__prior_tamper as u64).wrapping_mul(0x5A5A_5A5A_5A5A_5A5Au64));
        ({arena_tag_mba} ^ __bad.wrapping_mul(0x5Au8), ::core::hint::black_box(__effective_mac))
    }}"#
            )
        } else {
            format!("({arena_tag_mba}, 0u64)")
        };

        let kr0 = opts.cipher.key_rots[0];
        let kr1 = opts.cipher.key_rots[1];
        let kr2 = opts.cipher.key_rots[2];
        let ar0 = opts.cipher.arx_rots[0];
        let ar1 = opts.cipher.arx_rots[1];
        let ar2 = opts.cipher.arx_rots[2];
        let ar3 = opts.cipher.arx_rots[3];
        let mr0 = opts.cipher.mix_rots[0];
        let mr1 = opts.cipher.mix_rots[1];
        let dec_byte = opts.cipher.decrypt_byte_expr();
        let bytes_allow_attr = if opts.allow_unsafe {
            "#[allow(dead_code, unsafe_code)]"
        } else {
            "#[allow(dead_code)]"
        };
        let (cc_wipe_expr, arx_wipe_expr, key_wipe_expr) = if opts.allow_unsafe {
            (
                r#"unsafe {
            for w in init.iter_mut() { ::core::ptr::write_volatile(w, 0u32); }
            for w in cc_words.iter_mut() { ::core::ptr::write_volatile(w, 0u32); }
        }"#,
                r#"unsafe {
            for w in block_words.iter_mut() { ::core::ptr::write_volatile(w, 0u64); }
        }"#,
                r#"unsafe {
        for w in k.iter_mut() { ::core::ptr::write_volatile(w, 0u64); }
    }"#,
            )
        } else {
            (
                r#"for w in init.iter_mut() { *w = 0u32; }
        for w in cc_words.iter_mut() { *w = 0u32; }"#,
                r#"for w in block_words.iter_mut() { *w = 0u64; }"#,
                r#"for w in k.iter_mut() { *w = 0u64; }"#,
            )
        };

        let bytes_helper_src = format!(
            r#"
{bytes_allow_attr}
#[inline(never)]
pub(crate) fn {decrypt_bytes_fn}(
    data: &[u8],
    off: usize,
    key_words: [u64; 4],
    mode: u8,
    guard_mask: u64,
) -> ::std::vec::Vec<u8> {{
    let (arena_tag, mac_bind): (u8, u64) = {tag_expr};
    let __mc0: u64 = {mc0_mba};
    let __mc4: u64 = {mc4_mba};
    let __mc5: u64 = {mc5_mba};
    let base = (off as u64)
        .wrapping_mul(__mc0)
        ^ ((data.len() as u64).wrapping_shl(16))
        ^ {seed_salt_mba}
        ^ ((arena_tag as u64).wrapping_mul(0x0101_0101_0101_0101u64));
    let mut k = [
        ::core::hint::black_box(key_words[0]) ^ (base ^ {mc1_mba}) ^ mac_bind,
        ::core::hint::black_box(key_words[1]) ^ (base.rotate_left({kr0}u32) ^ {mc2_mba}) ^ mac_bind.rotate_left(17u32),
        ::core::hint::black_box(key_words[2]) ^ (base.rotate_left({kr1}u32).wrapping_add(off as u64) ^ {mc3_mba}) ^ mac_bind.rotate_left(33u32),
        ::core::hint::black_box(key_words[3]) ^ (base.rotate_left({kr2}u32) ^ ((data.len() as u64).wrapping_mul(__mc4))) ^ mac_bind.rotate_left(49u32),
    ];
    let mut out = ::std::vec::Vec::with_capacity(data.len());
    let mut idx = 0usize;
    if mode == 1u8 {{
        #[inline(always)]
        fn cc_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {{
            s[a] = s[a].wrapping_add(s[b]);
            s[d] ^= s[a];
            s[d] = s[d].rotate_left(16);
            s[c] = s[c].wrapping_add(s[d]);
            s[b] ^= s[c];
            s[b] = s[b].rotate_left(12);
            s[a] = s[a].wrapping_add(s[b]);
            s[d] ^= s[a];
            s[d] = s[d].rotate_left(8);
            s[c] = s[c].wrapping_add(s[d]);
            s[b] ^= s[c];
            s[b] = s[b].rotate_left(7);
        }}
        let n0 = (guard_mask as u32) ^ (__mc0 as u32);
        let n1 = ((guard_mask >> 32) as u32) ^ ((__mc0 >> 32) as u32);
        let n2 = (arena_tag as u32).wrapping_mul(0x0101_0101u32) ^ (__mc5 as u32);
        let mut init = [0u32; 16];
        let mut cc_words = [0u32; 16];
        while idx < data.len() {{
            if idx % 64 == 0 {{
                init = [
                    0x6170_7865u32,
                    0x3320_646eu32,
                    0x7962_2d32u32,
                    0x6b20_6574u32,
                    k[0] as u32,
                    (k[0] >> 32) as u32,
                    k[1] as u32,
                    (k[1] >> 32) as u32,
                    k[2] as u32,
                    (k[2] >> 32) as u32,
                    k[3] as u32,
                    (k[3] >> 32) as u32,
                    (idx / 64) as u32,
                    n0,
                    n1,
                    n2,
                ];
                cc_words = init;
                let mut r = 0usize;
                while r < 10 {{
                    cc_qr(&mut cc_words, 0, 4, 8, 12);
                    cc_qr(&mut cc_words, 1, 5, 9, 13);
                    cc_qr(&mut cc_words, 2, 6, 10, 14);
                    cc_qr(&mut cc_words, 3, 7, 11, 15);
                    cc_qr(&mut cc_words, 0, 5, 10, 15);
                    cc_qr(&mut cc_words, 1, 6, 11, 12);
                    cc_qr(&mut cc_words, 2, 7, 8, 13);
                    cc_qr(&mut cc_words, 3, 4, 9, 14);
                    r += 1;
                }}
                let mut w = 0usize;
                while w < 16 {{
                    cc_words[w] = cc_words[w].wrapping_add(init[w]);
                    w += 1;
                }}
            }}
            let word = cc_words[(idx % 64) / 4];
            let byte_shift = ((idx % 4) * 8) as u32;
            let ks = ((word >> byte_shift) & 0xFF) as u8;
            out.push({dec_byte});
            idx += 1;
        }}
        {cc_wipe_expr}
        ::core::sync::atomic::compiler_fence(::core::sync::atomic::Ordering::SeqCst);
        let _ = ::core::hint::black_box((&mut init, &mut cc_words));
    }} else {{
        let mut block_words = [0u64; 4];
        while idx < data.len() {{
            if idx % 32 == 0 {{
                let block_ctr = (idx / 32) as u64;
                let mut v0 = k[0] ^ block_ctr.wrapping_mul(__mc0);
                let mut v1 = k[1] ^ ((arena_tag as u64).wrapping_mul(__mc5));
                let mut v2 = k[2] ^ guard_mask ^ ((mode as u64).wrapping_mul(__mc4));
                let mut v3 = k[3] ^ guard_mask.rotate_left(23) ^ block_ctr.rotate_left(31);
                let mut r = 0usize;
                while r < 4 {{
                    v0 = v0.wrapping_add(v1);
                    v3 ^= v0;
                    v3 = v3.rotate_left({ar0}u32);

                    v2 = v2.wrapping_add(v3);
                    v1 ^= v2;
                    v1 = v1.rotate_left({ar1}u32);

                    v0 = v0.wrapping_add(v1);
                    v3 ^= v0;
                    v3 = v3.rotate_left({ar2}u32);

                    v2 = v2.wrapping_add(v3);
                    v1 ^= v2;
                    v1 = v1.rotate_left({ar3}u32);

                    v0 ^= v2.rotate_left({mr0}u32).wrapping_add(r as u64);
                    v1 = v1.wrapping_add(v3.rotate_left({mr1}u32));
                    r += 1;
                }}
                block_words = [
                    v0.wrapping_add(k[0]),
                    v1.wrapping_add(k[1]),
                    v2.wrapping_add(k[2]),
                    v3.wrapping_add(k[3] ^ guard_mask),
                ];
            }}
            let lane = (idx % 32) / 8;
            let byte_shift = ((idx % 8) * 8) as u32;
            let ks = ((block_words[lane] >> byte_shift) & 0xFF) as u8;
            out.push({dec_byte});
            idx += 1;
        }}
        {arx_wipe_expr}
        ::core::sync::atomic::compiler_fence(::core::sync::atomic::Ordering::SeqCst);
        let _ = ::core::hint::black_box(&mut block_words);
    }}
    {key_wipe_expr}
    ::core::sync::atomic::compiler_fence(::core::sync::atomic::Ordering::SeqCst);
    let _ = ::core::hint::black_box(&mut k);
    out
}}
"#
        );
        push_parsed_items(file, &bytes_helper_src)?;
    }

    if opts.used_cached {
        let str_helper_exists = file
            .items
            .iter()
            .any(|item| matches!(item, Item::Fn(f) if f.sig.ident == decrypt_str_fn));
        if !str_helper_exists {
            let str_helper_src = format!(
                r#"
#[allow(dead_code)]
#[inline(never)]
pub(crate) fn {decrypt_str_fn}(
    data: &[u8],
    off: usize,
    key_words: [u64; 4],
    mode: u8,
    guard_mask: u64,
) -> ::std::string::String {{
    let out = {decrypt_bytes_fn}(data, off, key_words, mode, guard_mask);
    match ::std::string::String::from_utf8(out) {{
        ::core::result::Result::Ok(s) => s,
        ::core::result::Result::Err(e) => {{
            let raw = e.into_bytes();
            let mut garbled = ::std::string::String::with_capacity(raw.len());
            for b in raw {{
                garbled.push((0x21u8 + (b % 93u8)) as char);
            }}
            garbled
        }}
    }}
}}
"#
            );
            push_parsed_items(file, &str_helper_src)?;
        }
    }

    if opts.used_ephemeral {
        let temp_struct_exists = file
            .items
            .iter()
            .any(|item| matches!(item, Item::Struct(s) if s.ident == temp_str_struct));
        if !temp_struct_exists {
            let temp_str_src = if opts.allow_unsafe {
                format!(
                    r#"
/// Best-effort ephemeral string buffer cleared on [`Drop`].
#[allow(dead_code)]
pub(crate) struct {temp_str_struct}(::std::vec::Vec<u8>);

impl {temp_str_struct} {{
    #[allow(dead_code)]
    pub(crate) fn new(mut bytes: ::std::vec::Vec<u8>) -> Self {{
        if ::core::str::from_utf8(&bytes).is_err() {{
            for b in bytes.iter_mut() {{
                *b = 0x21u8 + (*b % 93u8);
            }}
        }}
        Self(bytes)
    }}
}}

impl ::core::ops::Deref for {temp_str_struct} {{
    type Target = str;

    #[allow(unsafe_code)]
    fn deref(&self) -> &Self::Target {{
        // SAFETY: `new()` validates or sanitizes bytes to valid UTF-8 before constructing `Self`.
        unsafe {{ ::core::str::from_utf8_unchecked(&self.0) }}
    }}
}}

#[allow(unsafe_code)]
impl ::core::ops::Drop for {temp_str_struct} {{
    fn drop(&mut self) {{
        for b in self.0.iter_mut() {{
            unsafe {{
                ::core::ptr::write_volatile(b, 0u8);
            }}
        }}
        ::core::sync::atomic::compiler_fence(::core::sync::atomic::Ordering::SeqCst);
        ::core::hint::black_box(&mut self.0);
    }}
}}
"#
                )
            } else {
                format!(
                    r#"
/// Best-effort ephemeral string buffer cleared on [`Drop`].
///
/// Safe in-place `clear()` + `push('\0')` overwriting with `compiler_fence` and
/// `::core::hint::black_box` is a best-effort mitigation when `unsafe_code` is disallowed.
#[allow(dead_code)]
pub(crate) struct {temp_str_struct}(::std::string::String);

impl {temp_str_struct} {{
    #[allow(dead_code)]
    pub(crate) fn new(bytes: ::std::vec::Vec<u8>) -> Self {{
        let s = match ::std::string::String::from_utf8(bytes) {{
            ::core::result::Result::Ok(s) => s,
            ::core::result::Result::Err(e) => {{
                let raw = e.into_bytes();
                let mut garbled = ::std::string::String::with_capacity(raw.len());
                for b in raw {{
                    garbled.push((0x21u8 + (b % 93u8)) as char);
                }}
                garbled
            }}
        }};
        Self(s)
    }}
}}

impl ::core::ops::Deref for {temp_str_struct} {{
    type Target = str;

    fn deref(&self) -> &Self::Target {{
        self.0.as_str()
    }}
}}

impl ::core::ops::Drop for {temp_str_struct} {{
    fn drop(&mut self) {{
        let len = self.0.len();
        self.0.clear();
        for _ in 0..len {{
            self.0.push('\0');
        }}
        ::core::sync::atomic::compiler_fence(::core::sync::atomic::Ordering::SeqCst);
        ::core::hint::black_box(&mut self.0);
    }}
}}
"#
                )
            };
            push_parsed_items(file, &temp_str_src)?;
        }

        if opts.used_concat_temp {
            let concat_exists = file
                .items
                .iter()
                .any(|item| matches!(item, Item::Fn(f) if f.sig.ident == concat_temp_fn));
            if !concat_exists {
                let wipe_chunk = if opts.allow_unsafe {
                    r#"
        unsafe {
            for b in p.iter_mut() {
                ::core::ptr::write_volatile(b, 0u8);
            }
        }"#
                } else {
                    r#"
        for b in p.iter_mut() {
            *b = 0u8;
        }"#
                };
                let allow_attr = if opts.allow_unsafe {
                    "#[allow(dead_code, unsafe_code)]"
                } else {
                    "#[allow(dead_code)]"
                };
                let concat_src = format!(
                    r#"
{allow_attr}
#[inline(never)]
pub(crate) fn {concat_temp_fn}(parts: &mut [::std::vec::Vec<u8>]) -> {temp_str_struct} {{
    let mut total = 0usize;
    for p in parts.iter() {{
        total = total.saturating_add(p.len());
    }}
    let mut out = ::std::vec::Vec::with_capacity(total);
    for p in parts.iter_mut() {{
        out.extend_from_slice(p.as_slice());{wipe_chunk}
        ::core::sync::atomic::compiler_fence(::core::sync::atomic::Ordering::SeqCst);
        ::core::hint::black_box(p);
    }}
    {temp_str_struct}::new(out)
}}
"#
                );
                push_parsed_items(file, &concat_src)?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::siphash_2_4;

    #[test]
    fn test_siphash_2_4_vectors_and_tamper_sensitivity() {
        let k0 = u64::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7]);
        let k1 = u64::from_le_bytes([8, 9, 10, 11, 12, 13, 14, 15]);
        assert_eq!(siphash_2_4(k0, k1, &[]), 0x726f_db47_dd0e_0e31u64);

        let msg: Vec<u8> = (0u8..15u8).collect();
        let mac = siphash_2_4(k0, k1, &msg);
        assert_eq!(mac, 0xa129_ca61_49be_45e5u64);

        let mut tampered = msg.clone();
        tampered[7] ^= 0x01;
        assert_ne!(siphash_2_4(k0, k1, &tampered), mac);
        assert_ne!(siphash_2_4(k0 ^ 1, k1, &msg), mac);
    }
}
