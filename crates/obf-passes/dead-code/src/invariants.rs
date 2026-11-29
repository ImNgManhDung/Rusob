use rand::Rng;
use syn::{Expr, FnArg, Pat, PatType, Signature, Type};

/// Mathematical invariants that always evaluate to `false` (opaque false predicates).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvariantKind {
    BitIdentity,
    ConsecutiveParity,
    SquareMod4,
    FermatLittleMod17,
    QuadraticNonResidueMod7,
    SquareMod8,
    SumOfSquaresMod4,
    OddSquareMinusOneMod8,
}

impl InvariantKind {
    pub fn from_index(idx: usize) -> Self {
        match idx % 8 {
            0 => InvariantKind::BitIdentity,
            1 => InvariantKind::ConsecutiveParity,
            2 => InvariantKind::SquareMod4,
            3 => InvariantKind::FermatLittleMod17,
            4 => InvariantKind::QuadraticNonResidueMod7,
            5 => InvariantKind::SquareMod8,
            6 => InvariantKind::SumOfSquaresMod4,
            _ => InvariantKind::OddSquareMinusOneMod8,
        }
    }
}

/// Live integer variable tracked in scope for state-entangled dead-code weaving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveIntVar {
    pub name: String,
    pub ty: String,
    pub is_mut: bool,
}

/// Extracts the single-segment integer primitive type name (`"i32"`, `"u64"`, etc.) if applicable.
pub fn extract_integer_type_name(ty: &Type) -> Option<String> {
    if let Type::Path(tp) = ty {
        if tp.qself.is_none() && tp.path.segments.len() == 1 {
            let ident = tp.path.segments[0].ident.to_string();
            if matches!(
                ident.as_str(),
                "i8" | "i16"
                    | "i32"
                    | "i64"
                    | "i128"
                    | "isize"
                    | "u8"
                    | "u16"
                    | "u32"
                    | "u64"
                    | "u128"
                    | "usize"
            ) {
                return Some(ident);
            }
        }
    }
    None
}

/// Extracts integer parameter names from a function signature to anchor opaque predicates.
pub fn extract_integer_vars_from_sig(sig: &Signature) -> Vec<String> {
    extract_live_int_vars_from_sig(sig)
        .into_iter()
        .map(|v| v.name)
        .collect()
}

/// Extracts integer parameter metadata (name, type, mutability) from a function signature.
pub fn extract_live_int_vars_from_sig(sig: &Signature) -> Vec<LiveIntVar> {
    let mut vars = Vec::new();
    for arg in &sig.inputs {
        if let FnArg::Typed(PatType { pat, ty, .. }) = arg {
            if let Some(ty_name) = extract_integer_type_name(ty) {
                if let Pat::Ident(pat_ident) = pat.as_ref() {
                    if pat_ident.by_ref.is_none() {
                        let name = pat_ident.ident.to_string();
                        if name != "self" && !name.starts_with('_') {
                            vars.push(LiveIntVar {
                                name,
                                ty: ty_name,
                                is_mut: pat_ident.mutability.is_some(),
                            });
                        }
                    }
                }
            }
        }
    }
    vars
}

pub fn is_integer_type(ty: &Type) -> bool {
    extract_integer_type_name(ty).is_some()
}

fn build_anchored_expr(scope_vars: &[String], idx: usize, k_enc: u64, mba_mask: u64) -> String {
    if !scope_vars.is_empty() {
        let chosen = &scope_vars[idx % scope_vars.len()];
        format!(
            "::core::hint::black_box(({chosen} as u64).wrapping_add(({k_enc}u64) ^ ({mba_mask}u64)))"
        )
    } else {
        format!("::core::hint::black_box(({k_enc}u64) ^ ({mba_mask}u64))")
    }
}

/// Builds an opaque `false` boolean expression anchored to runtime vars and `black_box`.
pub fn random_false_predicate(
    scope_vars: &[String],
    counter: usize,
    rng: &mut impl Rng,
) -> Option<Expr> {
    random_false_predicate_with_guard(scope_vars, counter, None, rng)
}

/// Builds an opaque `false` boolean expression anchored to runtime vars, `black_box`,
/// and optionally the runtime-shield guard (returning `0u64` in clean runs).
pub fn random_false_predicate_with_guard(
    scope_vars: &[String],
    counter: usize,
    guard_call: Option<&str>,
    rng: &mut impl Rng,
) -> Option<Expr> {
    let kind = InvariantKind::from_index(counter.wrapping_add(rng.gen_range(0..8)));
    let k1: u64 = rng.gen_range(0x101..=0x7FFF_FFFF);
    let k2: u64 = rng.gen_range(0x101..=0x7FFF_FFFF);
    let mba_mask1: u64 = rng.gen_range(0x11..=0xFFFF);
    let mba_mask2: u64 = rng.gen_range(0x11..=0xFFFF);
    let k1_enc = k1 ^ mba_mask1;
    let k2_enc = k2 ^ mba_mask2;

    let idx1 = if scope_vars.is_empty() {
        0
    } else {
        rng.gen_range(0..scope_vars.len())
    };
    let idx2 = if scope_vars.len() > 1 {
        (idx1 + 1) % scope_vars.len()
    } else {
        idx1
    };

    let x_expr = build_anchored_expr(scope_vars, idx1, k1_enc, mba_mask1);
    let y_expr = if scope_vars.len() > 1 {
        build_anchored_expr(scope_vars, idx2, k2_enc, mba_mask2)
    } else {
        format!("::core::hint::black_box(({k2_enc}u64) ^ ({mba_mask2}u64))")
    };

    if let Some(g) = guard_call {
        if counter % 3 == 0 || rng.gen_bool(0.35) {
            let salt: u64 = rng.gen_range(0x101..=0x7FFF_FFFF);
            let pred_src = format!(
                "{{ let __g: u64 = ::core::hint::black_box({g}); let __x: u64 = {x_expr}; ::core::hint::black_box(__g.wrapping_mul(__x | 1u64)).wrapping_add({salt}u64) != {salt}u64 }}"
            );
            return syn::parse_str::<Expr>(&pred_src).ok();
        }
    }

    let pred_src = match kind {
        InvariantKind::BitIdentity => {
            format!(
                "{{ let __x: u64 = {x_expr}; let __y: u64 = {y_expr}; (::core::hint::black_box(__x & __y).wrapping_add(__x | __y)) != __x.wrapping_add(__y) }}"
            )
        }
        InvariantKind::ConsecutiveParity => {
            format!(
                "{{ let __x: u64 = {x_expr}; (::core::hint::black_box(__x.wrapping_mul(::core::hint::black_box(__x.wrapping_add(1u64)))) & 1u64) != 0u64 }}"
            )
        }
        InvariantKind::SquareMod4 => {
            format!("{{ let __x: u64 = {x_expr}; (::core::hint::black_box(__x.wrapping_mul(__x)) & 3u64) == 2u64 }}")
        }
        InvariantKind::FermatLittleMod17 => {
            format!(
                "{{ let __a: u64 = ({x_expr} % 16u64) + 1u64; let __a2 = (__a * __a) % 17u64; let __a4 = (__a2 * __a2) % 17u64; let __a8 = (__a4 * __a4) % 17u64; let __a16 = (__a8 * __a8) % 17u64; ::core::hint::black_box(__a16) != 1u64 }}"
            )
        }
        InvariantKind::QuadraticNonResidueMod7 => {
            format!(
                "{{ let __y: u64 = ({x_expr}) % 7u64; (::core::hint::black_box(__y.wrapping_mul(__y)) % 7u64) == 6u64 }}"
            )
        }
        InvariantKind::SquareMod8 => {
            format!(
                "{{ let __r: u64 = ({x_expr}) & 7u64; (::core::hint::black_box(__r.wrapping_mul(__r)) & 7u64) > 4u64 }}"
            )
        }
        InvariantKind::SumOfSquaresMod4 => {
            format!(
                "{{ let __a: u64 = ({x_expr}) & 3u64; let __b: u64 = ({y_expr}) & 3u64; (::core::hint::black_box((__a.wrapping_mul(__a)).wrapping_add(__b.wrapping_mul(__b))) & 3u64) == 3u64 }}"
            )
        }
        InvariantKind::OddSquareMinusOneMod8 => {
            format!(
                "{{ let __o: u64 = (({x_expr}) << 1) | 1u64; (::core::hint::black_box(__o.wrapping_mul(__o).wrapping_sub(1u64)) & 7u64) != 0u64 }}"
            )
        }
    };

    syn::parse_str::<Expr>(&pred_src).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    #[test]
    fn test_invariants_include_quadratic_mod7_mod8_and_sum_of_squares_mod4() {
        let _ = (
            InvariantKind::QuadraticNonResidueMod7,
            InvariantKind::SquareMod8,
            InvariantKind::SumOfSquaresMod4,
        );
        let mut rng = StdRng::seed_from_u64(12345);
        let vars = vec!["a".to_string(), "b".to_string()];
        let mut saw_mod7 = false;
        let mut saw_mod8 = false;
        let mut saw_sum4 = false;
        for i in 0..64 {
            let expr = random_false_predicate(&vars, i, &mut rng).unwrap();
            let s = quote::quote!(#expr).to_string();
            if s.contains("% 7u64") {
                saw_mod7 = true;
            }
            if s.contains("& 7u64") {
                saw_mod8 = true;
            }
            if s.contains("& 3u64) == 3u64") {
                saw_sum4 = true;
            }
        }
        assert!(saw_mod7, "expected QuadraticNonResidueMod7 predicate");
        assert!(saw_mod8, "expected SquareMod8 predicate");
        assert!(saw_sum4, "expected SumOfSquaresMod4 predicate");
    }

    #[test]
    fn test_all_opaque_predicates_brute_force_false_on_boundaries_without_overflow() {
        let mut samples: Vec<u64> = (0u64..=512).collect();
        samples.extend([
            u64::MAX,
            u64::MAX - 1,
            u64::MAX - 7,
            i64::MAX as u64,
            i64::MIN as u64,
            0xDEAD_BEEF_CAFE_BABEu64,
            65537,
            0xFFFF_FFFB,
        ]);

        for &x in &samples {
            let y = x.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(13);

            // BitIdentity
            assert_ne!(
                (x & y).wrapping_add(x | y),
                x.wrapping_add(y).wrapping_add(1)
            );
            assert_eq!((x & y).wrapping_add(x | y), x.wrapping_add(y));

            // ConsecutiveParity
            assert_eq!(x.wrapping_mul(x.wrapping_add(1)) & 1, 0);

            // SquareMod4
            assert_ne!(x.wrapping_mul(x) & 3, 2);

            // FermatLittleMod17
            let a = (x % 16) + 1;
            let a2 = (a * a) % 17;
            let a4 = (a2 * a2) % 17;
            let a8 = (a4 * a4) % 17;
            let a16 = (a8 * a8) % 17;
            assert_eq!(a16, 1);

            // QuadraticNonResidueMod7
            let m7 = x % 7;
            assert_ne!(m7.wrapping_mul(m7) % 7, 6);

            // SquareMod8
            let m8 = x & 7;
            assert!(m8.wrapping_mul(m8) & 7 <= 4);

            // SumOfSquaresMod4
            let a4s = x & 3;
            let b4s = y & 3;
            assert_ne!(
                (a4s.wrapping_mul(a4s)).wrapping_add(b4s.wrapping_mul(b4s)) & 3,
                3
            );

            // OddSquareMinusOneMod8
            let odd = (x << 1) | 1;
            assert_eq!(odd.wrapping_mul(odd).wrapping_sub(1) & 7, 0);
        }
    }

    #[test]
    fn test_fermat_little_mod17_wraps_result_in_black_box() {
        let mut rng = StdRng::seed_from_u64(42);
        let vars = vec!["v".to_string()];
        let mut saw_fermat = false;
        for i in 0..32 {
            let expr = random_false_predicate(&vars, i, &mut rng).unwrap();
            let s = quote::quote!(#expr).to_string();
            if s.contains("% 17u64") {
                saw_fermat = true;
                assert!(
                    s.contains("black_box (__a16) != 1u64")
                        || s.contains("black_box(__a16) != 1u64"),
                    "FermatLittleMod17 must wrap __a16 in black_box:\n{s}"
                );
            }
        }
        assert!(saw_fermat, "expected FermatLittleMod17 predicate");
    }
}
