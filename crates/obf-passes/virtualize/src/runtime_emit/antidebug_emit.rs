use proc_macro2::TokenStream;
use quote::quote;
use rand::Rng;

/// Two inline anti-debug probes embedded directly inside the VM interpreter:
/// - `prologue_stmt`: initializes `__ad_byte: u8` (`0` when clean, non-zero bitmask when debugged).
/// - `loop_stmt`: periodic inline check mixed directly into `__rtag` inside the dispatch loop.
///
/// Both use a randomized `clean_magic` split as `(m_a ^ m_b)` so patching a probe body to return `0`
/// corrupts `__rtag` instead of bypassing the check.
pub struct InlineProbeTokens {
    pub prologue_stmt: TokenStream,
    pub loop_stmt: TokenStream,
}

fn emit_stack_decoded_ascii<R: Rng>(
    buf_ident: &proc_macro2::Ident,
    bytes: &[u8],
    rng: &mut R,
) -> TokenStream {
    let dec_elems: Vec<TokenStream> = bytes
        .iter()
        .map(|&b| {
            let mask: u8 = rng.gen::<u8>() | 0x21u8;
            let enc: u8 = b ^ mask;
            quote! { ::core::hint::black_box(#enc) ^ #mask }
        })
        .collect();
    let len = bytes.len();
    quote! {
        let #buf_ident: [u8; #len] = [#(#dec_elems),*];
    }
}

fn emit_os_debugger_check<R: Rng>(
    probe_var: &proc_macro2::Ident,
    tamper_delta: u64,
    can_use_unsafe: bool,
    is_no_std: bool,
    rng: &mut R,
) -> TokenStream {
    let linux_check = if !is_no_std {
        let path_ident = quote::format_ident!("__ad_pbuf_{}", probe_var);
        let pref_ident = quote::format_ident!("__ad_tbuf_{}", probe_var);
        let path_init = emit_stack_decoded_ascii(&path_ident, b"/proc/self/status", rng);
        let pref_init = emit_stack_decoded_ascii(&pref_ident, b"TracerPid:", rng);
        quote! {
            #[cfg(target_os = "linux")]
            {
                #path_init
                #pref_init
                if let (::core::result::Result::Ok(__pstr), ::core::result::Result::Ok(__kstr)) = (
                    ::core::str::from_utf8(&#path_ident),
                    ::core::str::from_utf8(&#pref_ident),
                ) {
                    if let ::core::result::Result::Ok(status) =
                        ::std::fs::read_to_string(__pstr)
                    {
                        let mut __traced: u64 = 0u64;
                        for line in status.lines() {
                            if let ::core::option::Option::Some(rest) = line.strip_prefix(__kstr) {
                                let mut __pid_nz: u64 = 0u64;
                                for &__b in rest.trim().as_bytes() {
                                    __pid_nz |= (__b ^ b'0') as u64;
                                }
                                __traced |= (__pid_nz | __pid_nz.wrapping_neg()) >> 63usize;
                            }
                        }
                        #probe_var ^= (__traced & 1u64).wrapping_mul(#tamper_delta);
                    }
                }
            }
        }
    } else {
        TokenStream::new()
    };

    let windows_check = if can_use_unsafe {
        quote! {
            #[cfg(target_os = "windows")]
            {
                #[link(name = "kernel32")]
                extern "system" {
                    fn IsDebuggerPresent() -> i32;
                }
                let __dbg: u64 = (unsafe { IsDebuggerPresent() } as i64) as u64;
                let __hit: u64 = (__dbg | __dbg.wrapping_neg()) >> 63usize;
                #probe_var ^= __hit.wrapping_mul(#tamper_delta);
            }
        }
    } else {
        TokenStream::new()
    };

    let macos_check = if can_use_unsafe {
        quote! {
            #[cfg(all(target_os = "macos", target_pointer_width = "64"))]
            {
                extern "C" {
                    fn getpid() -> i32;
                    fn sysctl(
                        name: *const i32,
                        namelen: u32,
                        oldp: *mut ::core::ffi::c_void,
                        oldlenp: *mut usize,
                        newp: *const ::core::ffi::c_void,
                        newlen: usize,
                    ) -> i32;
                }
                let mut buf = [0u64; 128];
                let mut size = ::core::mem::size_of_val(&buf);
                let mib = [1i32, 14i32, 1i32, unsafe { getpid() }];
                let rc = unsafe {
                    sysctl(
                        mib.as_ptr(),
                        4u32,
                        buf.as_mut_ptr() as *mut ::core::ffi::c_void,
                        &mut size as *mut usize,
                        ::core::ptr::null(),
                        0usize,
                    )
                };
                let raw = buf[4].to_ne_bytes();
                let p_flag = i32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let __rc_nz: u64 = ((rc as i64) as u64);
                let __rc_ok: u64 = ((__rc_nz | __rc_nz.wrapping_neg()) >> 63usize) ^ 1u64;
                let __sz_diff: u64 = size.saturating_sub(35usize) as u64;
                let __sz_ok: u64 = (__sz_diff | __sz_diff.wrapping_neg()) >> 63usize;
                let __traced: u64 = (((p_flag & 0x0800i32) as u64) >> 11usize) & 1u64;
                let __hit: u64 = __rc_ok & __sz_ok & __traced;
                #probe_var ^= __hit.wrapping_mul(#tamper_delta);
            }
        }
    } else {
        TokenStream::new()
    };

    quote! {
        #linux_check
        #windows_check
        #macos_check
    }
}

/// Emits distributed inline anti-debug probes with split `clean_magic` masking.
pub fn emit_inline_antidebug_probes<R: Rng>(
    anti_debug_hook: bool,
    can_use_unsafe: bool,
    is_no_std: bool,
    rng: &mut R,
) -> InlineProbeTokens {
    if !anti_debug_hook {
        return InlineProbeTokens {
            prologue_stmt: quote! { let __ad_byte: u8 = 0u8; },
            loop_stmt: TokenStream::new(),
        };
    }

    let m1_a: u64 = rng.gen::<u64>() | 1u64;
    let m1_b: u64 = rng.gen::<u64>() | 1u64;
    let d1: u64 = (rng.gen::<u64>() & 0xFFFF_FFFF_FFFF_FFFCu64) | 0x00A5_0002u64;

    let m2_a: u64 = rng.gen::<u64>() | 1u64;
    let m2_b: u64 = rng.gen::<u64>() | 1u64;
    let d2: u64 = (rng.gen::<u64>() & 0xFFFF_FFFF_FFFF_FFF8u64) | 0x005A_0004u64;

    let p1_ident = quote::format_ident!("__p1");
    let p2_ident = quote::format_ident!("__p2");

    let os_checks_1 = emit_os_debugger_check(&p1_ident, d1, can_use_unsafe, is_no_std, rng);
    let os_checks_2 = emit_os_debugger_check(&p2_ident, d2, can_use_unsafe, is_no_std, rng);

    let prologue_stmt = quote! {
        let mut #p1_ident: u64 = ::core::hint::black_box(#m1_a ^ #m1_b);
        #os_checks_1
        let __ad_diff: u64 = ::core::hint::black_box(#p1_ident) ^ (#m1_a ^ #m1_b);
        let __ad_nz: u8 = ((__ad_diff | __ad_diff.wrapping_neg()) >> 63usize) as u8;
        // Disjoint bit 1 mask when debugger attached; cannot cancel `__tam_byte`.
        let __ad_byte: u8 = __ad_nz.wrapping_mul(((__ad_diff as u8) & 0xfcu8) | 0x02u8);
        let mut __ad2_latch: u8 = 0u8;
        let mut __ad2_next: usize = 65535usize;
    };

    let loop_stmt = quote! {
        if __step == __ad2_next {
            let __ad2_delta: usize = __ad2_next.saturating_add(1usize).min(4_194_304usize);
            __ad2_next = __step.saturating_add(__ad2_delta);
            let mut #p2_ident: u64 = ::core::hint::black_box(#m2_a ^ #m2_b);
            #os_checks_2
            let __ad2_diff: u64 = ::core::hint::black_box(#p2_ident) ^ (#m2_a ^ #m2_b);
            let __ad2_nz: u8 = ((__ad2_diff | __ad2_diff.wrapping_neg()) >> 63usize) as u8;
            // Sticky XOR latch: flips bit 2 of `__rtag` on first detection regardless of `base_tag`,
            // and never flips latched bits back on subsequent detections.
            let __ad2_hit: u8 = __ad2_nz.wrapping_mul(((__ad2_diff as u8) & 0xf8u8) | 0x04u8);
            let __ad2_new: u8 = __ad2_hit & !__ad2_latch;
            __ad2_latch |= __ad2_hit;
            __rtag ^= __ad2_new;
        }
    };

    InlineProbeTokens {
        prologue_stmt,
        loop_stmt,
    }
}
