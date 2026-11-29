use proc_macro2::{Ident, Span, TokenStream};
use quote::quote;
use rand::seq::SliceRandom;
use rand::Rng;

use crate::isa::opcode::Opcode;
use crate::isa::opcode_table::OpcodeTable;
use crate::protect::{ProtectedBlob, VmCipherProfile};
use crate::runtime_emit::antidebug_emit::emit_inline_antidebug_probes;

/// Generated runtime symbol names shared between the embedded VM and virtualized stubs.
#[derive(Debug, Clone)]
pub struct VmRuntimeNames {
    pub arena_ident: Ident,
    pub meta_struct_ident: Ident,
    pub meta_array_ident: Ident,
    pub fetch_ident: Ident,
    pub imask_ident: Ident,
    pub key_derive_ident: Ident,
    pub mix_ident: Ident,
    pub exec_ident: Ident,
}

impl VmRuntimeNames {
    pub fn generate<R: Rng>(obfuscate_interpreter: bool, stealth_names: bool, rng: &mut R) -> Self {
        let tag: u32 = rng.gen();
        let hex = format!("{tag:08x}");
        if stealth_names {
            return Self {
                arena_ident: Ident::new(&format!("BYTE_POOL_{hex}"), Span::call_site()),
                meta_struct_ident: Ident::new(&format!("FrameDesc{hex}"), Span::call_site()),
                meta_array_ident: Ident::new(&format!("FRAME_TABLE_{hex}"), Span::call_site()),
                fetch_ident: Ident::new(&format!("read_slot_{hex}"), Span::call_site()),
                imask_ident: Ident::new(&format!("mask_word_{hex}"), Span::call_site()),
                key_derive_ident: Ident::new(&format!("derive_slot_{hex}"), Span::call_site()),
                mix_ident: Ident::new(&format!("mix_word_{hex}"), Span::call_site()),
                exec_ident: Ident::new(&format!("dispatch_frame_{hex}"), Span::call_site()),
            };
        }
        let exec_name = if obfuscate_interpreter {
            format!("_vm_core_exec_{hex}")
        } else {
            format!("__obf_vm_exec_{hex}")
        };
        Self {
            arena_ident: Ident::new(&format!("__OBF_VM_ARENA_{hex}"), Span::call_site()),
            meta_struct_ident: Ident::new(&format!("__ObfVmMeta_{hex}"), Span::call_site()),
            meta_array_ident: Ident::new(&format!("__OBF_VM_META_{hex}"), Span::call_site()),
            fetch_ident: Ident::new(&format!("__obf_vm_fetch_{hex}"), Span::call_site()),
            imask_ident: Ident::new(&format!("__obf_vm_imask_{hex}"), Span::call_site()),
            key_derive_ident: Ident::new(&format!("__obf_vm_kd_{hex}"), Span::call_site()),
            mix_ident: Ident::new(&format!("__obf_vm_mix_{hex}"), Span::call_site()),
            exec_ident: Ident::new(&exec_name, Span::call_site()),
        }
    }
}

pub struct VmEmitOptions {
    pub integrity_check: bool,
    pub obfuscate_interpreter: bool,
    pub encrypt_immediates: bool,
    pub anti_debug_hook: bool,
    pub can_use_unsafe: bool,
    pub is_no_std: bool,
    pub max_stack_depth: usize,
    pub max_locals: usize,
}

fn mba_u64_expr<R: Rng>(val: u64, rng: &mut R) -> TokenStream {
    let a: u64 = rng.gen();
    let m: u64 = rng.gen::<u64>() | 1u64;
    let c: u64 = rng.gen();
    let r: u32 = rng.gen_range(5..=59);
    let b = (val ^ c.rotate_left(r)).wrapping_sub(a.wrapping_mul(m));
    quote! {
        ((::core::hint::black_box(#a).wrapping_mul(#m).wrapping_add(::core::hint::black_box(#b)))
            ^ ::core::hint::black_box(#c).rotate_left(#r))
    }
}

/// Generates static arena/meta items and the `#![no_std]`/`#![forbid(unsafe_code)]`-compatible VM interpreter.
pub fn emit_vm_runtime_items<R: Rng>(
    blobs: &[ProtectedBlob],
    table: &OpcodeTable,
    names: &VmRuntimeNames,
    profile: &VmCipherProfile,
    opts: &VmEmitOptions,
    rng: &mut R,
) -> Vec<syn::Item> {
    let mut arena_bytes = Vec::new();
    let mut meta_entries = Vec::with_capacity(blobs.len());
    let mut needed_locals = opts.max_locals.max(16);
    let mac_mask: u64 = rng.gen();

    for blob in blobs {
        let offset = arena_bytes.len();
        arena_bytes.extend_from_slice(&blob.encrypted_bytes);
        needed_locals = needed_locals.max(blob.local_slots);

        let len = blob.plain_len;
        let expected_mac = if opts.integrity_check {
            blob.expected_mac ^ mac_mask
        } else {
            blob.expected_mac
        };
        let mac_bind = if opts.integrity_check {
            blob.expected_mac
        } else {
            0u64
        };
        let base_tag = blob.base_tag;
        let encrypted_flag: u8 = if blob.encrypted { 1 } else { 0 };
        let masked_key = [
            blob.masked_key_words[0] ^ mac_bind,
            blob.masked_key_words[1] ^ mac_bind.rotate_left(17),
            blob.masked_key_words[2] ^ mac_bind.rotate_left(33),
            blob.masked_key_words[3] ^ mac_bind.rotate_left(49),
        ];

        let meta_struct = &names.meta_struct_ident;
        meta_entries.push(quote! {
            #meta_struct {
                offset: #offset,
                len: #len,
                expected_mac: #expected_mac,
                base_tag: #base_tag,
                encrypted: #encrypted_flag,
                masked_key: [ #(#masked_key),* ],
            }
        });
    }

    let arena_ident = &names.arena_ident;
    let arena_len = arena_bytes.len().max(1);
    if arena_bytes.is_empty() {
        arena_bytes.push(0);
    }
    let meta_struct = &names.meta_struct_ident;
    let meta_array = &names.meta_array_ident;
    let unit_count = blobs.len();
    let fetch_ident = &names.fetch_ident;
    let imask_ident = &names.imask_ident;
    let kd_ident = &names.key_derive_ident;
    let mix_ident = &names.mix_ident;
    let exec_ident = &names.exec_ident;

    let stack_cap = opts.max_stack_depth.max(32);
    let locals_cap = needed_locals;

    let ar0 = profile.arx_rots[0];
    let ar1 = profile.arx_rots[1];
    let ar2 = profile.arx_rots[2];
    let ar3 = profile.arx_rots[3];
    let mc0_kd = mba_u64_expr(profile.mask_consts[0], rng);
    let mc1_kd = mba_u64_expr(profile.mask_consts[1], rng);
    let mc2_kd = mba_u64_expr(profile.mask_consts[2], rng);
    let mc3_kd = mba_u64_expr(profile.mask_consts[3], rng);
    let mc0_mix = mba_u64_expr(profile.mask_consts[0], rng);
    let mc1_mix = mba_u64_expr(profile.mask_consts[1], rng);
    let dom_stream_mba = mba_u64_expr(profile.domain_stream, rng);
    let dom_imm_mba = mba_u64_expr(profile.domain_imm, rng);

    let arena_item = quote! {
        #[doc(hidden)]
        static #arena_ident: [u8; #arena_len] = [ #(#arena_bytes),* ];
    };

    let meta_struct_item = quote! {
        #[doc(hidden)]
        #[derive(Clone, Copy)]
        struct #meta_struct {
            offset: usize,
            len: usize,
            expected_mac: u64,
            base_tag: u8,
            encrypted: u8,
            masked_key: [u64; 4],
        }
    };

    let meta_array_item = quote! {
        #[doc(hidden)]
        static #meta_array: [#meta_struct; #unit_count] = [ #(#meta_entries),* ];
    };

    let kd_item = quote! {
        #[doc(hidden)]
        #[inline(never)]
        fn #kd_ident(meta: &#meta_struct, unit_id: usize, mac_bind: u64) -> [u64; 4] {
            let __mc0: u64 = #mc0_kd;
            let __mc1: u64 = #mc1_kd;
            let __mc2: u64 = #mc2_kd;
            let __mc3: u64 = #mc3_kd;
            let base: u64 = (unit_id as u64)
                .wrapping_mul(__mc0)
                ^ ((meta.base_tag as u64).wrapping_mul(0x0101_0101_0101_0101u64))
                ^ __mc1;
            let m0: u64 = base.rotate_left(#ar0) ^ __mc2;
            let m1: u64 = m0.wrapping_add(__mc3).rotate_left(#ar1);
            let m2: u64 = m1 ^ base.wrapping_mul(__mc2).rotate_left(#ar2);
            let m3: u64 = m2.wrapping_add(m0).rotate_left(#ar3) ^ __mc0;
            [
                ::core::hint::black_box(meta.masked_key[0]) ^ m0 ^ mac_bind,
                ::core::hint::black_box(meta.masked_key[1]) ^ m1 ^ mac_bind.rotate_left(17u32),
                ::core::hint::black_box(meta.masked_key[2]) ^ m2 ^ mac_bind.rotate_left(33u32),
                ::core::hint::black_box(meta.masked_key[3]) ^ m3 ^ mac_bind.rotate_left(49u32),
            ]
        }
    };

    let mix_item = quote! {
        #[doc(hidden)]
        #[inline(always)]
        fn #mix_ident(k: [u64; 4], unit_id: usize, ip: usize, runtime_tag: u8, domain: u64) -> u64 {
            let __mc0: u64 = #mc0_mix;
            let __mc1: u64 = #mc1_mix;
            let tag_lane: u64 = (runtime_tag as u64).wrapping_mul(0x0101_0101_0101_0101u64);
            let mut v0: u64 = k[0] ^ (ip as u64).wrapping_mul(__mc0);
            let mut v1: u64 = k[1] ^ ((unit_id as u64).wrapping_mul(__mc1));
            let mut v2: u64 = k[2] ^ tag_lane ^ domain;
            let mut v3: u64 = k[3] ^ (ip as u64).rotate_left(19u32) ^ tag_lane.rotate_left(7u32);
            let mut r: usize = 0usize;
            while r < 4usize {
                v0 = v0.wrapping_add(v1);
                v3 ^= v0;
                v3 = v3.rotate_left(#ar0);

                v2 = v2.wrapping_add(v3);
                v1 ^= v2;
                v1 = v1.rotate_left(#ar1);

                v0 = v0.wrapping_add(v1);
                v3 ^= v0;
                v3 = v3.rotate_left(#ar2);

                v2 = v2.wrapping_add(v3);
                v1 ^= v2;
                v1 = v1.rotate_left(#ar3);

                v0 ^= v2.rotate_left(13u32).wrapping_add(r as u64);
                v1 = v1.wrapping_add(v3.rotate_left(29u32));
                r += 1usize;
            }
            v0.wrapping_add(k[0])
                ^ v1.wrapping_add(k[1])
                ^ v2.wrapping_add(k[2])
                ^ v3.wrapping_add(k[3] ^ tag_lane)
        }
    };

    let fetch_item = quote! {
        #[doc(hidden)]
        #[inline(always)]
        fn #fetch_ident(
            meta: &#meta_struct,
            k: [u64; 4],
            unit_id: usize,
            byte: u8,
            ip: usize,
            runtime_tag: u8,
            ks_blk: &mut usize,
            ks_tag: &mut u8,
            ks_word: &mut u64,
        ) -> u8 {
            if meta.encrypted != 0u8 {
                let blk: usize = ip >> 3usize;
                if blk != *ks_blk || runtime_tag != *ks_tag {
                    *ks_word = #mix_ident(k, unit_id, blk, runtime_tag, #dom_stream_mba);
                    *ks_blk = blk;
                    *ks_tag = runtime_tag;
                }
                let ks: u8 = ((*ks_word >> (((ip & 7usize) * 8usize) as u32)) & 0xFFu64) as u8;
                byte ^ ks
            } else {
                byte ^ (runtime_tag ^ meta.base_tag)
            }
        }
    };

    let imask_item = if opts.encrypt_immediates {
        quote! {
            #[doc(hidden)]
            #[inline(always)]
            fn #imask_ident(k: [u64; 4], unit_id: usize, ip: usize, runtime_tag: u8) -> u64 {
                #mix_ident(k, unit_id, ip, runtime_tag, #dom_imm_mba)
            }
        }
    } else {
        TokenStream::new()
    };

    let probes = emit_inline_antidebug_probes(
        opts.anti_debug_hook,
        opts.can_use_unsafe,
        opts.is_no_std,
        rng,
    );
    let ad_prologue = probes.prologue_stmt;
    let ad_loop = probes.loop_stmt;

    let integrity_expr = if opts.integrity_check {
        let sk0_mba = mba_u64_expr(profile.sip_key[0], rng);
        let sk1_mba = mba_u64_expr(profile.sip_key[1], rng);
        let mac_mask_mba = mba_u64_expr(mac_mask, rng);
        quote! {
            let __sk0: u64 = #sk0_mba;
            let __sk1: u64 = #sk1_mba;
            let mut __sv0: u64 = 0x736f_6d65_7073_6575u64 ^ __sk0;
            let mut __sv1: u64 = 0x646f_7261_6e64_6f6du64 ^ __sk1;
            let mut __sv2: u64 = 0x6c79_6765_6e65_7261u64 ^ __sk0;
            let mut __sv3: u64 = 0x7465_6462_7974_6573u64 ^ __sk1;
            let __meta_words: [u64; 3] = [unit_id as u64, __len as u64, __meta.base_tag as u64];
            let mut __mi: usize = 0usize;
            while __mi < 3usize {
                let __mm: u64 = __meta_words[__mi];
                __sv3 ^= __mm;
                let mut __sr: usize = 0usize;
                while __sr < 2usize {
                    __sv0 = __sv0.wrapping_add(__sv1); __sv1 = __sv1.rotate_left(13u32); __sv1 ^= __sv0; __sv0 = __sv0.rotate_left(32u32);
                    __sv2 = __sv2.wrapping_add(__sv3); __sv3 = __sv3.rotate_left(16u32); __sv3 ^= __sv2;
                    __sv0 = __sv0.wrapping_add(__sv3); __sv3 = __sv3.rotate_left(21u32); __sv3 ^= __sv0;
                    __sv2 = __sv2.wrapping_add(__sv1); __sv1 = __sv1.rotate_left(17u32); __sv1 ^= __sv2; __sv2 = __sv2.rotate_left(32u32);
                    __sr += 1usize;
                }
                __sv0 ^= __mm;
                __mi += 1usize;
            }
            let mut __k: usize = 0usize;
            while __k + 8usize <= __len {
                let __mm: u64 = u64::from_le_bytes([
                    #arena_ident[__base + __k],
                    #arena_ident[__base + __k + 1usize],
                    #arena_ident[__base + __k + 2usize],
                    #arena_ident[__base + __k + 3usize],
                    #arena_ident[__base + __k + 4usize],
                    #arena_ident[__base + __k + 5usize],
                    #arena_ident[__base + __k + 6usize],
                    #arena_ident[__base + __k + 7usize],
                ]);
                __sv3 ^= __mm;
                let mut __sr: usize = 0usize;
                while __sr < 2usize {
                    __sv0 = __sv0.wrapping_add(__sv1); __sv1 = __sv1.rotate_left(13u32); __sv1 ^= __sv0; __sv0 = __sv0.rotate_left(32u32);
                    __sv2 = __sv2.wrapping_add(__sv3); __sv3 = __sv3.rotate_left(16u32); __sv3 ^= __sv2;
                    __sv0 = __sv0.wrapping_add(__sv3); __sv3 = __sv3.rotate_left(21u32); __sv3 ^= __sv0;
                    __sv2 = __sv2.wrapping_add(__sv1); __sv1 = __sv1.rotate_left(17u32); __sv1 ^= __sv2; __sv2 = __sv2.rotate_left(32u32);
                    __sr += 1usize;
                }
                __sv0 ^= __mm;
                __k += 8usize;
            }
            let mut __tail: u64 = (((24usize + __len) as u64) & 0xffu64) << 56u32;
            let __rem: usize = __len - __k;
            let mut __rj: usize = 0usize;
            while __rj < __rem {
                __tail |= (#arena_ident[__base + __k + __rj] as u64) << (__rj * 8usize);
                __rj += 1usize;
            }
            __sv3 ^= __tail;
            let mut __sr: usize = 0usize;
            while __sr < 2usize {
                __sv0 = __sv0.wrapping_add(__sv1); __sv1 = __sv1.rotate_left(13u32); __sv1 ^= __sv0; __sv0 = __sv0.rotate_left(32u32);
                __sv2 = __sv2.wrapping_add(__sv3); __sv3 = __sv3.rotate_left(16u32); __sv3 ^= __sv2;
                __sv0 = __sv0.wrapping_add(__sv3); __sv3 = __sv3.rotate_left(21u32); __sv3 ^= __sv0;
                __sv2 = __sv2.wrapping_add(__sv1); __sv1 = __sv1.rotate_left(17u32); __sv1 ^= __sv2; __sv2 = __sv2.rotate_left(32u32);
                __sr += 1usize;
            }
            __sv0 ^= __tail;
            __sv2 ^= 0xffu64;
            let mut __fr: usize = 0usize;
            while __fr < 4usize {
                __sv0 = __sv0.wrapping_add(__sv1); __sv1 = __sv1.rotate_left(13u32); __sv1 ^= __sv0; __sv0 = __sv0.rotate_left(32u32);
                __sv2 = __sv2.wrapping_add(__sv3); __sv3 = __sv3.rotate_left(16u32); __sv3 ^= __sv2;
                __sv0 = __sv0.wrapping_add(__sv3); __sv3 = __sv3.rotate_left(21u32); __sv3 ^= __sv0;
                __sv2 = __sv2.wrapping_add(__sv1); __sv1 = __sv1.rotate_left(17u32); __sv1 ^= __sv2; __sv2 = __sv2.rotate_left(32u32);
                __fr += 1usize;
            }
            let __h: u64 = __sv0 ^ __sv1 ^ __sv2 ^ __sv3;
            let __exp_mac: u64 = ::core::hint::black_box(__meta.expected_mac) ^ #mac_mask_mba;
            let __idiff: u64 = __h ^ __exp_mac;
            let __ifold: u8 = (__idiff ^ (__idiff >> 8usize) ^ (__idiff >> 16usize) ^ (__idiff >> 32usize)) as u8;
            let __inz: u8 = ((__idiff | __idiff.wrapping_neg()) >> 63usize) as u8;
            // Odd non-zero mask on bit 0 when tampered; zero when clean.
            let __tam_byte: u8 = __inz.wrapping_mul((__ifold & 0xfcu8) | 0x01u8);
            let __mac_bind: u64 = ::core::hint::black_box(__h);
        }
    } else {
        quote! {
            let __tam_byte: u8 = 0u8;
            let __mac_bind: u64 = 0u64;
        }
    };

    let arms = build_shuffled_opcode_arms(
        table,
        arena_ident,
        fetch_ident,
        imask_ident,
        opts.encrypt_immediates,
        opts.obfuscate_interpreter,
        rng,
    );
    let allow_unsafe_attr = if opts.can_use_unsafe && opts.anti_debug_hook {
        quote! { #[allow(unsafe_code)] }
    } else {
        TokenStream::new()
    };
    let exec_attr = if opts.obfuscate_interpreter {
        quote! {
            #[doc(hidden)]
            #[inline(never)]
            #[allow(unused_variables, unused_assignments)]
            #allow_unsafe_attr
        }
    } else {
        quote! {
            #[doc(hidden)]
            #[obf(skip)]
            #[inline(never)]
            #[allow(unused_variables, unused_assignments)]
            #allow_unsafe_attr
        }
    };

    let exec_item = quote! {
        #exec_attr
        fn #exec_ident(
            unit_id: usize,
            args: &[u64],
            slices: &[&[u8]],
            mut_slices: &mut [&mut [u8]],
            out_pair: &mut [u64],
            host: &mut dyn ::core::ops::FnMut(u16, &[u64]) -> u64,
        ) -> u64 {
            let __meta = &#meta_array[unit_id];
            let __base: usize = __meta.offset;
            let __len: usize = __meta.len;

            #integrity_expr
            #ad_prologue
            let mut __rtag: u8 = __meta.base_tag ^ __tam_byte ^ __ad_byte;

            let mut __stack: [u64; #stack_cap] = [0u64; #stack_cap];
            let mut __sp: usize = 0usize;
            let mut __locals: [u64; #locals_cap] = [0u64; #locals_cap];

            let mut __ai: usize = 0usize;
            while __ai < args.len() && __ai < __locals.len() {
                __locals[__ai] = args[__ai];
                __ai += 1usize;
            }

            let __k: [u64; 4] = #kd_ident(__meta, unit_id, __mac_bind);

            let mut __ip: usize = 0usize;
            let mut __step: usize = 0usize;
            let mut __ks_blk: usize = usize::MAX;
            let mut __ks_tag: u8 = 0u8;
            let mut __ks_word: u64 = 0u64;
            while __ip < __len {
                #ad_loop
                __step = __step.wrapping_add(1usize);
                let __op: u8 = #fetch_ident(
                    __meta,
                    __k,
                    unit_id,
                    #arena_ident[__base + __ip],
                    __ip,
                    __rtag,
                    &mut __ks_blk,
                    &mut __ks_tag,
                    &mut __ks_word,
                );
                __ip += 1usize;

                match __op {
                    #(#arms)*
                    _ => ::core::panic!(),
                }
            }

            ::core::panic!()
        }
    };

    let mut items = Vec::new();
    for ts in [
        arena_item,
        meta_struct_item,
        meta_array_item,
        kd_item,
        mix_item,
        fetch_item,
        imask_item,
        exec_item,
    ] {
        if ts.is_empty() {
            continue;
        }
        let item: syn::Item = syn::parse2(ts).expect("generated valid VM runtime item");
        items.push(item);
    }
    items
}

fn build_shuffled_opcode_arms<R: Rng>(
    table: &OpcodeTable,
    arena_ident: &Ident,
    fetch_ident: &Ident,
    imask_ident: &Ident,
    encrypt_immediates: bool,
    obfuscate_interpreter: bool,
    rng: &mut R,
) -> Vec<TokenStream> {
    let read_u8 = |dst: &Ident| {
        quote! {
            if __ip >= __len { ::core::panic!(); }
            let #dst: u8 = #fetch_ident(
                __meta,
                __k,
                unit_id,
                #arena_ident[__base + __ip],
                __ip,
                __rtag,
                &mut __ks_blk,
                &mut __ks_tag,
                &mut __ks_word,
            );
            __ip += 1usize;
        }
    };
    let b0 = Ident::new("__b0", Span::call_site());
    let b1 = Ident::new("__b1", Span::call_site());
    let b2 = Ident::new("__b2", Span::call_site());
    let b3 = Ident::new("__b3", Span::call_site());
    let b4 = Ident::new("__b4", Span::call_site());
    let b5 = Ident::new("__b5", Span::call_site());
    let b6 = Ident::new("__b6", Span::call_site());
    let b7 = Ident::new("__b7", Span::call_site());

    let read_u16 = |dst: &Ident| {
        let r0 = read_u8(&b0);
        let r1 = read_u8(&b1);
        quote! {
            #r0
            #r1
            let #dst: u16 = u16::from_le_bytes([#b0, #b1]);
        }
    };
    let read_u32 = |dst: &Ident| {
        let r0 = read_u8(&b0);
        let r1 = read_u8(&b1);
        let r2 = read_u8(&b2);
        let r3 = read_u8(&b3);
        quote! {
            #r0
            #r1
            #r2
            #r3
            let #dst: u32 = u32::from_le_bytes([#b0, #b1, #b2, #b3]);
        }
    };
    let read_u64 = |dst: &Ident| {
        let r0 = read_u8(&b0);
        let r1 = read_u8(&b1);
        let r2 = read_u8(&b2);
        let r3 = read_u8(&b3);
        let r4 = read_u8(&b4);
        let r5 = read_u8(&b5);
        let r6 = read_u8(&b6);
        let r7 = read_u8(&b7);
        quote! {
            #r0 #r1 #r2 #r3 #r4 #r5 #r6 #r7
            let #dst: u64 = u64::from_le_bytes([#b0, #b1, #b2, #b3, #b4, #b5, #b6, #b7]);
        }
    };

    let imm8 = Ident::new("__imm8", Span::call_site());
    let imm32 = Ident::new("__imm32", Span::call_site());
    let imm64 = Ident::new("__imm64", Span::call_site());
    let op_arg = Ident::new("__arg", Span::call_site());
    let target_off = Ident::new("__target", Span::call_site());
    let call_id = Ident::new("__cid", Span::call_site());
    let argc_v = Ident::new("__argc", Span::call_site());

    let fetch_imm8 = read_u8(&imm8);
    let fetch_imm32 = read_u32(&imm32);
    let fetch_imm64 = read_u64(&imm64);
    let fetch_arg = read_u8(&op_arg);
    let fetch_target = read_u32(&target_off);
    let fetch_call_id = read_u16(&call_id);
    let fetch_argc = read_u8(&argc_v);

    let decode_u32 = |raw_ident: &Ident, fetch_ts: &TokenStream, out_ident: &Ident| {
        if encrypt_immediates {
            quote! {
                let __imm_ip: usize = __ip;
                #fetch_ts
                let __imask: u32 = #imask_ident(__k, unit_id, __imm_ip, __rtag) as u32;
                let #out_ident: u32 = #raw_ident ^ __imask;
            }
        } else {
            quote! {
                #fetch_ts
                let #out_ident: u32 = #raw_ident;
            }
        }
    };
    let decode_u64 = |raw_ident: &Ident, fetch_ts: &TokenStream, out_ident: &Ident| {
        if encrypt_immediates {
            quote! {
                let __imm_ip: usize = __ip;
                #fetch_ts
                let __imask: u64 = #imask_ident(__k, unit_id, __imm_ip, __rtag);
                let #out_ident: u64 = #raw_ident ^ __imask;
            }
        } else {
            quote! {
                #fetch_ts
                let #out_ident: u64 = #raw_ident;
            }
        }
    };
    let decoded32 = Ident::new("__decoded32", Span::call_site());
    let decoded64 = Ident::new("__decoded64", Span::call_site());
    let decoded_target = Ident::new("__decoded_target", Span::call_site());
    let fetch_dec_imm32 = decode_u32(&imm32, &fetch_imm32, &decoded32);
    let fetch_dec_imm64 = decode_u64(&imm64, &fetch_imm64, &decoded64);
    let fetch_dec_target = decode_u32(&target_off, &fetch_target, &decoded_target);
    let oz_stmt = quote! {
        let __oz: u64 = ::core::hint::black_box((__rtag ^ __meta.base_tag) as u64);
    };
    let check_push = quote! {
        if __sp >= __stack.len() { ::core::panic!(); }
    };
    let check_pop1 = quote! {
        if __sp < 1usize { ::core::panic!(); }
    };
    let check_pop2 = quote! {
        if __sp < 2usize { ::core::panic!(); }
    };

    let mut pairs: Vec<(Opcode, TokenStream)> = Vec::with_capacity(Opcode::COUNT);

    for &op in &Opcode::ALL {
        let body = match op {
            Opcode::PushImm8 => quote! {
                #fetch_imm8
                #check_push
                __stack[__sp] = ((#imm8 as i8) as i64) as u64;
                __sp += 1usize;
            },
            Opcode::PushImm32 => quote! {
                #fetch_dec_imm32
                #check_push
                __stack[__sp] = ((#decoded32 as i32) as i64) as u64;
                __sp += 1usize;
            },
            Opcode::PushImm64 => quote! {
                #fetch_dec_imm64
                #check_push
                __stack[__sp] = #decoded64;
                __sp += 1usize;
            },
            Opcode::PushLocal => quote! {
                #fetch_arg
                let __lidx: usize = #op_arg as usize;
                if __sp >= __stack.len() || __lidx >= __locals.len() { ::core::panic!(); }
                __stack[__sp] = __locals[__lidx];
                __sp += 1usize;
            },
            Opcode::StoreLocal => quote! {
                #fetch_arg
                let __lidx: usize = #op_arg as usize;
                if __sp < 1usize || __lidx >= __locals.len() { ::core::panic!(); }
                __sp -= 1usize;
                __locals[__lidx] = __stack[__sp];
            },
            Opcode::Pop => quote! {
                #check_pop1
                __sp -= 1usize;
            },
            Opcode::Dup => quote! {
                if __sp < 1usize || __sp >= __stack.len() { ::core::panic!(); }
                let __v: u64 = __stack[__sp - 1usize];
                __stack[__sp] = __v;
                __sp += 1usize;
            },
            Opcode::Swap => quote! {
                #check_pop2
                let __b: u64 = __stack[__sp - 1usize];
                let __a: u64 = __stack[__sp - 2usize];
                __stack[__sp - 2usize] = __b;
                __stack[__sp - 1usize] = __a;
            },
            Opcode::Add => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __t0: u64 = __l ^ __r ^ __oz;
                        let __t1: u64 = (__l & __r).wrapping_mul(2u64);
                        __stack[__sp - 1usize] = __t0.wrapping_add(__t1);
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = __l.wrapping_add(__r);
                    }
                }
            }
            Opcode::Sub => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __t0: u64 = (__l ^ __r).wrapping_add(__oz);
                        let __t1: u64 = ((!__l) & __r).wrapping_mul(2u64);
                        __stack[__sp - 1usize] = __t0.wrapping_sub(__t1);
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = __l.wrapping_sub(__r);
                    }
                }
            }
            Opcode::Mul => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __lo: u64 = (__l & 0xFFFF_FFFFu64).wrapping_mul(__r);
                        let __hi: u64 = ((__l >> 32u32).wrapping_mul(__r)) << 32u32;
                        __stack[__sp - 1usize] = __lo.wrapping_add(__hi) ^ __oz;
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = __l.wrapping_mul(__r);
                    }
                }
            }
            Opcode::Neg => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop1
                        let __v: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        __stack[__sp - 1usize] = (!__v).wrapping_add(1u64 ^ __oz);
                    }
                } else {
                    quote! {
                        #check_pop1
                        let __v: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = __v.wrapping_neg();
                    }
                }
            }
            Opcode::SDiv => quote! {
                #fetch_arg
                #check_pop2
                __sp -= 1usize;
                let __r: i64 = __stack[__sp] as i64;
                let __l: i64 = __stack[__sp - 1usize] as i64;
                if __r == 0i64 {
                    ::core::panic!("attempt to divide by zero");
                }
                let __min: i64 = match #op_arg {
                    8u8 => i8::MIN as i64,
                    16u8 => i16::MIN as i64,
                    32u8 => i32::MIN as i64,
                    64u8 => i64::MIN,
                    _ => isize::MIN as i64,
                };
                if __l == __min && __r == -1i64 {
                    ::core::panic!("attempt to divide with overflow");
                }
                __stack[__sp - 1usize] = (__l.wrapping_div(__r)) as u64;
            },
            Opcode::UDiv => quote! {
                #check_pop2
                __sp -= 1usize;
                let __r: u64 = __stack[__sp];
                let __l: u64 = __stack[__sp - 1usize];
                if __r == 0u64 { ::core::panic!("attempt to divide by zero"); }
                __stack[__sp - 1usize] = __l / __r;
            },
            Opcode::SMod => quote! {
                #fetch_arg
                #check_pop2
                __sp -= 1usize;
                let __r: i64 = __stack[__sp] as i64;
                let __l: i64 = __stack[__sp - 1usize] as i64;
                if __r == 0i64 {
                    ::core::panic!("attempt to calculate the remainder with a divisor of zero");
                }
                let __min: i64 = match #op_arg {
                    8u8 => i8::MIN as i64,
                    16u8 => i16::MIN as i64,
                    32u8 => i32::MIN as i64,
                    64u8 => i64::MIN,
                    _ => isize::MIN as i64,
                };
                if __l == __min && __r == -1i64 {
                    ::core::panic!("attempt to calculate the remainder with overflow");
                }
                __stack[__sp - 1usize] = (__l.wrapping_rem(__r)) as u64;
            },
            Opcode::UMod => quote! {
                #check_pop2
                __sp -= 1usize;
                let __r: u64 = __stack[__sp];
                let __l: u64 = __stack[__sp - 1usize];
                if __r == 0u64 { ::core::panic!("attempt to calculate the remainder with a divisor of zero"); }
                __stack[__sp - 1usize] = __l % __r;
            },
            Opcode::BitAnd => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __or: u64 = __l | __r;
                        let __xor: u64 = __l ^ __r;
                        __stack[__sp - 1usize] = __or.wrapping_sub(__xor) ^ __oz;
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = __l & __r;
                    }
                }
            }
            Opcode::BitOr => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        __stack[__sp - 1usize] =
                            (__l.wrapping_add(__r)).wrapping_sub(__l & __r) ^ __oz;
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = __l | __r;
                    }
                }
            }
            Opcode::BitXor => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __sum: u64 = __l.wrapping_add(__r);
                        let __and2: u64 = (__l & __r).wrapping_mul(2u64);
                        __stack[__sp - 1usize] = __sum.wrapping_sub(__and2).wrapping_add(__oz);
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = __l ^ __r;
                    }
                }
            }
            Opcode::BitNot => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop1
                        let __v: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        __stack[__sp - 1usize] = (__v ^ u64::MAX).wrapping_add(__oz);
                    }
                } else {
                    quote! {
                        #check_pop1
                        let __v: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = !__v;
                    }
                }
            }
            Opcode::Shl => quote! {
                #fetch_arg
                #check_pop2
                __sp -= 1usize;
                let __r: u32 = __stack[__sp] as u32;
                let __l: u64 = __stack[__sp - 1usize];
                __stack[__sp - 1usize] = match #op_arg {
                    8u8 => (__l as u8).wrapping_shl(__r) as u64,
                    16u8 => (__l as u16).wrapping_shl(__r) as u64,
                    32u8 => (__l as u32).wrapping_shl(__r) as u64,
                    64u8 => __l.wrapping_shl(__r),
                    _ => (__l as usize).wrapping_shl(__r) as u64,
                };
            },
            Opcode::SShr => quote! {
                #fetch_arg
                #check_pop2
                __sp -= 1usize;
                let __r: u32 = __stack[__sp] as u32;
                let __l: u64 = __stack[__sp - 1usize];
                __stack[__sp - 1usize] = match #op_arg {
                    8u8 => ((__l as i8).wrapping_shr(__r) as i64) as u64,
                    16u8 => ((__l as i16).wrapping_shr(__r) as i64) as u64,
                    32u8 => ((__l as i32).wrapping_shr(__r) as i64) as u64,
                    64u8 => ((__l as i64).wrapping_shr(__r)) as u64,
                    _ => ((__l as isize).wrapping_shr(__r) as i64) as u64,
                };
            },
            Opcode::UShr => quote! {
                #fetch_arg
                #check_pop2
                __sp -= 1usize;
                let __r: u32 = __stack[__sp] as u32;
                let __l: u64 = __stack[__sp - 1usize];
                __stack[__sp - 1usize] = match #op_arg {
                    8u8 => (__l as u8).wrapping_shr(__r) as u64,
                    16u8 => (__l as u16).wrapping_shr(__r) as u64,
                    32u8 => (__l as u32).wrapping_shr(__r) as u64,
                    64u8 => __l.wrapping_shr(__r),
                    _ => (__l as usize).wrapping_shr(__r) as u64,
                };
            },
            Opcode::RotL => quote! {
                #fetch_arg
                #check_pop2
                __sp -= 1usize;
                let __r: u32 = __stack[__sp] as u32;
                let __l: u64 = __stack[__sp - 1usize];
                __stack[__sp - 1usize] = match #op_arg {
                    8u8 => (__l as u8).rotate_left(__r) as u64,
                    16u8 => (__l as u16).rotate_left(__r) as u64,
                    32u8 => (__l as u32).rotate_left(__r) as u64,
                    64u8 => __l.rotate_left(__r),
                    _ => (__l as usize).rotate_left(__r) as u64,
                };
            },
            Opcode::RotR => quote! {
                #fetch_arg
                #check_pop2
                __sp -= 1usize;
                let __r: u32 = __stack[__sp] as u32;
                let __l: u64 = __stack[__sp - 1usize];
                __stack[__sp - 1usize] = match #op_arg {
                    8u8 => (__l as u8).rotate_right(__r) as u64,
                    16u8 => (__l as u16).rotate_right(__r) as u64,
                    32u8 => (__l as u32).rotate_right(__r) as u64,
                    64u8 => __l.rotate_right(__r),
                    _ => (__l as usize).rotate_right(__r) as u64,
                };
            },
            Opcode::BitUnary => quote! {
                #fetch_arg
                #check_pop1
                let __v: u64 = __stack[__sp - 1usize];
                let __kind: u8 = #op_arg >> 4u8;
                let __w: u8 = #op_arg & 0x0fu8;
                __stack[__sp - 1usize] = match __kind {
                    0u8 => match __w {
                        0u8 => (__v as u8).count_ones() as u64,
                        1u8 => (__v as u16).count_ones() as u64,
                        2u8 => (__v as u32).count_ones() as u64,
                        3u8 => __v.count_ones() as u64,
                        _ => (__v as usize).count_ones() as u64,
                    },
                    1u8 => match __w {
                        0u8 => (__v as u8).leading_zeros() as u64,
                        1u8 => (__v as u16).leading_zeros() as u64,
                        2u8 => (__v as u32).leading_zeros() as u64,
                        3u8 => __v.leading_zeros() as u64,
                        _ => (__v as usize).leading_zeros() as u64,
                    },
                    2u8 => match __w {
                        0u8 => (__v as u8).trailing_zeros() as u64,
                        1u8 => (__v as u16).trailing_zeros() as u64,
                        2u8 => (__v as u32).trailing_zeros() as u64,
                        3u8 => __v.trailing_zeros() as u64,
                        _ => (__v as usize).trailing_zeros() as u64,
                    },
                    3u8 => match __w {
                        0u8 => (__v as u8).swap_bytes() as u64,
                        1u8 => (__v as u16).swap_bytes() as u64,
                        2u8 => (__v as u32).swap_bytes() as u64,
                        3u8 => __v.swap_bytes(),
                        _ => (__v as usize).swap_bytes() as u64,
                    },
                    _ => ::core::panic!(),
                };
            },
            Opcode::Cast => quote! {
                #fetch_arg
                #check_pop1
                let __v: u64 = __stack[__sp - 1usize];
                __stack[__sp - 1usize] = match #op_arg {
                    0u8 => u64::from(__v != 0u64),
                    1u8 => (__v as u8) as u64,
                    2u8 => ((__v as i8) as i64) as u64,
                    3u8 => (__v as u16) as u64,
                    4u8 => ((__v as i16) as i64) as u64,
                    5u8 => (__v as u32) as u64,
                    6u8 => ((__v as i32) as i64) as u64,
                    7u8 | 8u8 => __v,
                    9u8 => (__v as usize) as u64,
                    10u8 => ((__v as isize) as i64) as u64,
                    11u8 => ::core::char::from_u32(__v as u32).unwrap_or('\0') as u32 as u64,
                    _ => ::core::panic!(),
                };
            },
            Opcode::CmpEq => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __diff: u64 = ((__l | __r).wrapping_sub(__l & __r)) | __oz;
                        let __nz: u64 = (__diff | __diff.wrapping_neg()) >> 63u32;
                        __stack[__sp - 1usize] = 1u64 ^ __nz;
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = u64::from(__l == __r);
                    }
                }
            }
            Opcode::CmpNe => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __diff: u64 = ((__l | __r).wrapping_sub(__l & __r)) | __oz;
                        __stack[__sp - 1usize] = (__diff | __diff.wrapping_neg()) >> 63u32;
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = u64::from(__l != __r);
                    }
                }
            }
            Opcode::SCmpLt => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __oz_nz: u64 = (__oz | __oz.wrapping_neg()) >> 63u32;
                        let __xor: u64 = (__l | __r).wrapping_sub(__l & __r);
                        let __sub: u64 = __xor.wrapping_sub(((!__l) & __r).wrapping_mul(2u64));
                        let __lt_bits: u64 = (__l & (!__r)) | ((!__xor) & __sub);
                        __stack[__sp - 1usize] = (__lt_bits >> 63u32) ^ __oz_nz;
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: i64 = __stack[__sp] as i64;
                        let __l: i64 = __stack[__sp - 1usize] as i64;
                        __stack[__sp - 1usize] = u64::from(__l < __r);
                    }
                }
            }
            Opcode::UCmpLt => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __oz_nz: u64 = (__oz | __oz.wrapping_neg()) >> 63u32;
                        let __sub: u64 = __l.wrapping_sub(__r);
                        let __borrow: u64 = ((!__l) & __r) | ((!(__l ^ __r)) & __sub);
                        __stack[__sp - 1usize] = (__borrow >> 63u32) ^ __oz_nz;
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = u64::from(__l < __r);
                    }
                }
            }
            Opcode::SCmpLe => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __oz_nz: u64 = (__oz | __oz.wrapping_neg()) >> 63u32;
                        let __xor: u64 = (__r | __l).wrapping_sub(__r & __l);
                        let __sub: u64 = __xor.wrapping_sub(((!__r) & __l).wrapping_mul(2u64));
                        let __gt_bits: u64 = (__r & (!__l)) | ((!__xor) & __sub);
                        __stack[__sp - 1usize] = 1u64 ^ (__gt_bits >> 63u32) ^ __oz_nz;
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: i64 = __stack[__sp] as i64;
                        let __l: i64 = __stack[__sp - 1usize] as i64;
                        __stack[__sp - 1usize] = u64::from(__l <= __r);
                    }
                }
            }
            Opcode::UCmpLe => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __oz_nz: u64 = (__oz | __oz.wrapping_neg()) >> 63u32;
                        let __sub: u64 = __r.wrapping_sub(__l);
                        let __borrow: u64 = ((!__r) & __l) | ((!(__r ^ __l)) & __sub);
                        __stack[__sp - 1usize] = 1u64 ^ (__borrow >> 63u32) ^ __oz_nz;
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = u64::from(__l <= __r);
                    }
                }
            }
            Opcode::SCmpGt => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __oz_nz: u64 = (__oz | __oz.wrapping_neg()) >> 63u32;
                        let __xor: u64 = (__r | __l).wrapping_sub(__r & __l);
                        let __sub: u64 = __xor.wrapping_sub(((!__r) & __l).wrapping_mul(2u64));
                        let __gt_bits: u64 = (__r & (!__l)) | ((!__xor) & __sub);
                        __stack[__sp - 1usize] = (__gt_bits >> 63u32) ^ __oz_nz;
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: i64 = __stack[__sp] as i64;
                        let __l: i64 = __stack[__sp - 1usize] as i64;
                        __stack[__sp - 1usize] = u64::from(__l > __r);
                    }
                }
            }
            Opcode::UCmpGt => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __oz_nz: u64 = (__oz | __oz.wrapping_neg()) >> 63u32;
                        let __sub: u64 = __r.wrapping_sub(__l);
                        let __borrow: u64 = ((!__r) & __l) | ((!(__r ^ __l)) & __sub);
                        __stack[__sp - 1usize] = (__borrow >> 63u32) ^ __oz_nz;
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = u64::from(__l > __r);
                    }
                }
            }
            Opcode::SCmpGe => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __oz_nz: u64 = (__oz | __oz.wrapping_neg()) >> 63u32;
                        let __xor: u64 = (__l | __r).wrapping_sub(__l & __r);
                        let __sub: u64 = __xor.wrapping_sub(((!__l) & __r).wrapping_mul(2u64));
                        let __lt_bits: u64 = (__l & (!__r)) | ((!__xor) & __sub);
                        __stack[__sp - 1usize] = 1u64 ^ (__lt_bits >> 63u32) ^ __oz_nz;
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: i64 = __stack[__sp] as i64;
                        let __l: i64 = __stack[__sp - 1usize] as i64;
                        __stack[__sp - 1usize] = u64::from(__l >= __r);
                    }
                }
            }
            Opcode::UCmpGe => {
                if obfuscate_interpreter {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        #oz_stmt
                        let __oz_nz: u64 = (__oz | __oz.wrapping_neg()) >> 63u32;
                        let __sub: u64 = __l.wrapping_sub(__r);
                        let __borrow: u64 = ((!__l) & __r) | ((!(__l ^ __r)) & __sub);
                        __stack[__sp - 1usize] = 1u64 ^ (__borrow >> 63u32) ^ __oz_nz;
                    }
                } else {
                    quote! {
                        #check_pop2
                        __sp -= 1usize;
                        let __r: u64 = __stack[__sp];
                        let __l: u64 = __stack[__sp - 1usize];
                        __stack[__sp - 1usize] = u64::from(__l >= __r);
                    }
                }
            }
            Opcode::Jmp => quote! {
                #fetch_dec_target
                if (#decoded_target as usize) > __len { ::core::panic!(); }
                __ip = #decoded_target as usize;
            },
            Opcode::Jz => {
                if obfuscate_interpreter {
                    quote! {
                        #fetch_dec_target
                        #check_pop1
                        __sp -= 1usize;
                        let __c: u64 = __stack[__sp];
                        #oz_stmt
                        let __oz_nz: usize = ((__oz | __oz.wrapping_neg()) >> 63u32) as usize;
                        let __c_nz: usize = ((__c | __c.wrapping_neg()) >> 63u32) as usize;
                        let __take: usize = (1usize ^ __c_nz) ^ __oz_nz;
                        if __take != 0usize && (#decoded_target as usize) > __len {
                            ::core::panic!();
                        }
                        let __m: usize = 0usize.wrapping_sub(__take);
                        __ip = (__ip & !__m) | ((#decoded_target as usize) & __m);
                    }
                } else {
                    quote! {
                        #fetch_dec_target
                        #check_pop1
                        __sp -= 1usize;
                        let __c: u64 = __stack[__sp];
                        if __c == 0u64 {
                            if (#decoded_target as usize) > __len { ::core::panic!(); }
                            __ip = #decoded_target as usize;
                        }
                    }
                }
            }
            Opcode::Jnz => {
                if obfuscate_interpreter {
                    quote! {
                        #fetch_dec_target
                        #check_pop1
                        __sp -= 1usize;
                        let __c: u64 = __stack[__sp];
                        #oz_stmt
                        let __oz_nz: usize = ((__oz | __oz.wrapping_neg()) >> 63u32) as usize;
                        let __c_nz: usize = ((__c | __c.wrapping_neg()) >> 63u32) as usize;
                        let __take: usize = __c_nz ^ __oz_nz;
                        if __take != 0usize && (#decoded_target as usize) > __len {
                            ::core::panic!();
                        }
                        let __m: usize = 0usize.wrapping_sub(__take);
                        __ip = (__ip & !__m) | ((#decoded_target as usize) & __m);
                    }
                } else {
                    quote! {
                        #fetch_dec_target
                        #check_pop1
                        __sp -= 1usize;
                        let __c: u64 = __stack[__sp];
                        if __c != 0u64 {
                            if (#decoded_target as usize) > __len { ::core::panic!(); }
                            __ip = #decoded_target as usize;
                        }
                    }
                }
            }
            Opcode::SliceLen => quote! {
                #fetch_arg
                let __sidx: usize = #op_arg as usize;
                if __sp >= __stack.len() || __sidx >= slices.len() { ::core::panic!(); }
                __stack[__sp] = slices[__sidx].len() as u64;
                __sp += 1usize;
            },
            Opcode::SliceLoadU8 => quote! {
                #fetch_arg
                let __sidx: usize = #op_arg as usize;
                if __sp < 1usize || __sidx >= slices.len() { ::core::panic!(); }
                let __idx: usize = __stack[__sp - 1usize] as usize;
                if __idx >= slices[__sidx].len() { ::core::panic!(); }
                __stack[__sp - 1usize] = slices[__sidx][__idx] as u64;
            },
            Opcode::MutSliceLen => quote! {
                #fetch_arg
                let __sidx: usize = #op_arg as usize;
                if __sp >= __stack.len() || __sidx >= mut_slices.len() { ::core::panic!(); }
                __stack[__sp] = mut_slices[__sidx].len() as u64;
                __sp += 1usize;
            },
            Opcode::MutSliceLoadU8 => quote! {
                #fetch_arg
                let __sidx: usize = #op_arg as usize;
                if __sp < 1usize || __sidx >= mut_slices.len() { ::core::panic!(); }
                let __idx: usize = __stack[__sp - 1usize] as usize;
                if __idx >= mut_slices[__sidx].len() { ::core::panic!(); }
                __stack[__sp - 1usize] = mut_slices[__sidx][__idx] as u64;
            },
            Opcode::MutSliceStoreU8 => quote! {
                #fetch_arg
                let __sidx: usize = #op_arg as usize;
                if __sp < 2usize || __sidx >= mut_slices.len() { ::core::panic!(); }
                __sp -= 1usize;
                let __val: u8 = __stack[__sp] as u8;
                __sp -= 1usize;
                let __idx: usize = __stack[__sp] as usize;
                if __idx >= mut_slices[__sidx].len() { ::core::panic!(); }
                mut_slices[__sidx][__idx] = __val;
            },
            Opcode::HostCall => quote! {
                #fetch_call_id
                #fetch_argc
                let mut __hargs: [u64; 32] = [0u64; 32];
                let __ac: usize = #argc_v as usize;
                if __ac > 32usize || __sp < __ac {
                    ::core::panic!();
                }
                let mut __hi: usize = __ac;
                while __hi > 0usize {
                    __hi -= 1usize;
                    __sp -= 1usize;
                    __hargs[__hi] = __stack[__sp];
                }
                let __hres: u64 = host(#call_id, &__hargs[..__ac]);
                #check_push
                __stack[__sp] = __hres;
                __sp += 1usize;
            },
            Opcode::Ret => quote! {
                #check_pop1
                __sp -= 1usize;
                return __stack[__sp];
            },
            Opcode::RetPair => quote! {
                #check_pop2
                __sp -= 1usize;
                let __payload: u64 = __stack[__sp];
                __sp -= 1usize;
                let __tag: u64 = __stack[__sp];
                if out_pair.len() < 2usize {
                    ::core::panic!();
                }
                out_pair[0usize] = __tag;
                out_pair[1usize] = __payload;
                return __payload;
            },
            Opcode::Nop => quote! {},
        };
        pairs.push((op, body));
    }

    pairs.shuffle(rng);
    pairs
        .into_iter()
        .map(|(op, body)| {
            let code = table.encode(op);
            quote! {
                #code => { #body }
            }
        })
        .collect()
}
