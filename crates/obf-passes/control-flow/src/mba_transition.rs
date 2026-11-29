use proc_macro2::TokenStream;
use quote::quote;
use rand::Rng;

/// Computes the modular multiplicative inverse of an odd `u32` modulo `2^32`
/// via Hensel lifting.
pub fn odd_inverse_u32(a: u32) -> u32 {
    debug_assert!(a & 1 == 1, "odd_inverse_u32 requires an odd multiplier");
    obf_parser::odd_inverse(a as u64, 32) as u32
}

/// Builds a non-linear MBA state transition expression using invertible odd multipliers,
/// bit rotation, XOR masking, and `black_box` to prevent LLVM constant folding.
pub fn build_mba_transition(
    cur_state: u32,
    next_state: u32,
    use_dispatch_table: bool,
    table_idx: usize,
    rng: &mut impl Rng,
) -> (TokenStream, u32) {
    build_mba_transition_with_guard(
        cur_state,
        next_state,
        use_dispatch_table,
        table_idx,
        None,
        rng,
    )
}

/// Builds a non-linear MBA state transition expression, optionally XORed with
/// `(guard_path() as u32)` for runtime shield key-coupling.
pub fn build_mba_transition_with_guard(
    cur_state: u32,
    next_state: u32,
    use_dispatch_table: bool,
    table_idx: usize,
    guard_path: Option<&syn::Path>,
    rng: &mut impl Rng,
) -> (TokenStream, u32) {
    let state_ident = syn::Ident::new("__obf_state", proc_macro2::Span::call_site());
    let table_ident = syn::Ident::new("__obf_table", proc_macro2::Span::call_site());
    build_mba_transition_with_names(
        cur_state,
        next_state,
        use_dispatch_table,
        table_idx,
        &state_ident,
        &table_ident,
        guard_path,
        rng,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_mba_transition_with_names(
    cur_state: u32,
    next_state: u32,
    use_dispatch_table: bool,
    table_idx: usize,
    state_ident: &syn::Ident,
    table_ident: &syn::Ident,
    guard_path: Option<&syn::Path>,
    rng: &mut impl Rng,
) -> (TokenStream, u32) {
    let k1: u32 = rng.gen_range(0x0101_0001u32..=0x7FFF_FFFFu32) | 1;
    let k2: u32 = rng.gen_range(0x0101_0001u32..=0x7FFF_FFFFu32) | 1;
    let inv_k2: u32 = odd_inverse_u32(k2);
    let rot: u32 = rng.gen_range(3..=29);
    let mask1: u32 = rng.gen_range(0x1001_0000u32..=0xFFFF_FFFFu32);
    let mask2: u32 = rng.gen_range(0x1001_0000u32..=0xFFFF_FFFFu32);

    let mixed: u32 = cur_state.wrapping_mul(k1).rotate_left(rot) ^ mask1;
    let target_unmasked: u32 = (next_state ^ mask2).wrapping_mul(inv_k2);
    let delta: u32 = target_unmasked.wrapping_sub(mixed);

    let delta_tok = if use_dispatch_table {
        quote! { ::core::hint::black_box(#table_ident[#table_idx]) }
    } else {
        quote! { #delta }
    };

    let core_expr = quote! {
        (::core::hint::black_box(#state_ident)
            .wrapping_mul(#k1)
            .rotate_left(#rot)
            ^ #mask1)
            .wrapping_add(#delta_tok)
            .wrapping_mul(#k2)
            ^ #mask2
    };

    let expr = if let Some(guard) = guard_path {
        quote! {
            (#core_expr) ^ ::core::hint::black_box(#guard() as u32)
        }
    } else {
        core_expr
    };

    (expr, delta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn test_odd_inverse_u32_exact_for_edge_and_random_odds() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        for a in [1u32, 3, 5, 0x1337, 0x7FFF_FFFF, u32::MAX] {
            let inv = odd_inverse_u32(a);
            assert_eq!(a.wrapping_mul(inv), 1u32);
        }
        for _ in 0..256 {
            let a = rng.gen::<u32>() | 1;
            let inv = odd_inverse_u32(a);
            assert_eq!(a.wrapping_mul(inv), 1u32);
        }
    }

    #[test]
    fn test_build_mba_transition_with_guard_tokens() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(99);
        let guard: syn::Path = syn::parse_str("super::__obf_env_shield_00000001").unwrap();
        let (ts, _delta) =
            build_mba_transition_with_guard(0x1000, 0x2337, true, 0, Some(&guard), &mut rng);
        let s = ts.to_string();
        assert!(s.contains("rotate_left"), "missing rotate_left: {s}");
        assert!(s.contains("wrapping_mul"), "missing wrapping_mul: {s}");
        assert!(s.contains("black_box"), "missing black_box: {s}");
        assert!(
            s.contains("__obf_env_shield_00000001 () as u32"),
            "missing guard cast: {s}"
        );
    }
}
