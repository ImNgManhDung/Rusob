use crate::ast_utils::{collect_effective_metas_with_options, is_test_macro_path};
use syn::{Attribute, Item, Meta, ReturnType, Type};

const STEALTH_VERBS: &[&str] = &[
    "verify",
    "reconcile",
    "probe",
    "resolve",
    "align",
    "check",
    "compute",
    "sample",
    "track",
    "clamp",
    "audit",
    "validate",
    "fold",
    "sync",
    "meter",
    "inspect",
];

const STEALTH_NOUNS: &[&str] = &[
    "frame", "slot", "state", "clock", "lease", "cursor", "buffer", "cache", "window", "token",
    "header", "ledger", "ticket", "index", "handle", "session",
];

const STEALTH_SUFFIXES: &[&str] = &[
    "epoch", "digest", "marker", "offset", "nonce", "stamp", "guard", "delta", "budget", "limit",
    "pulse", "bound", "anchor", "tally", "signal", "checksum",
];

/// Returns `true` if `name` matches the stealth runtime guard naming grammar
/// (`<verb>_<noun>_<suffix>_<hex4>`).
pub fn is_stealth_guard_ident(name: &str) -> bool {
    let mut parts = name.split('_');
    let (Some(verb), Some(noun), Some(suffix), Some(hex4), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    STEALTH_VERBS.contains(&verb)
        && STEALTH_NOUNS.contains(&noun)
        && STEALTH_SUFFIXES.contains(&suffix)
        && hex4.len() == 4
        && hex4.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns `true` if `name` uses a reserved Rusob internal prefix (`__obf_`, `__RUSOB_`, or `__OBF_`)
/// that must never be renamed.
pub fn is_reserved_obf_ident(name: &str) -> bool {
    name.starts_with("__obf_") || name.starts_with("__RUSOB_") || name.starts_with("__OBF_")
}

fn normalize_rel_file(rel_file: &str) -> String {
    rel_file.replace('\\', "/")
}

fn fnv1a_stealth_mix(seed: u64, rel_file: &str, domain: u64) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ seed ^ domain;
    for &b in rel_file.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Deterministically generates the per-file runtime shield guard identifier from `(seed, rel_file)`.
/// Path separators are normalized (`\` -> `/`) so Windows and Unix produce identical identifiers.
///
/// When `stealth` is `false`, returns the classic `__obf_env_shield_{tag:08x}` identifier.
/// When `stealth` is `true`, returns a deterministic 3-token lowercase snake identifier
/// `<verb>_<noun>_<suffix>_<4hex>` from a >=16-entry seed-mixed pool that never starts with
/// `_obf_` or `__obf_`.
pub fn runtime_guard_ident_for(seed: u64, rel_file: &str, stealth: bool) -> String {
    let norm = normalize_rel_file(rel_file);
    if !stealth {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ seed;
        for &b in norm.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let tag = ((h ^ (h >> 32)) as u32) | 1;
        return format!("__obf_env_shield_{tag:08x}");
    }

    let h1 = fnv1a_stealth_mix(seed, &norm, 0x9e37_79b9_7f4a_7c15);
    let h2 = fnv1a_stealth_mix(seed, &norm, 0x517c_c1b7_2722_0a95);
    let verb = STEALTH_VERBS[(h1 as usize) % STEALTH_VERBS.len()];
    let noun = STEALTH_NOUNS[((h1 >> 16) as usize) % STEALTH_NOUNS.len()];
    let suffix = STEALTH_SUFFIXES[(h2 as usize) % STEALTH_SUFFIXES.len()];
    let hex4 = ((h2 >> 16) & 0xffff) as u16;
    format!("{verb}_{noun}_{suffix}_{hex4:04x}")
}

/// Deterministically generates the classic per-file runtime shield guard identifier
/// `__obf_env_shield_{tag:08x}` from an FNV-1a mix of `(seed, rel_file)`.
pub fn runtime_guard_ident(seed: u64, rel_file: &str) -> String {
    runtime_guard_ident_for(seed, rel_file, false)
}

/// Returns `true` if `name` is either a reserved Rusob internal identifier or the active
/// per-file runtime guard identifier for `(seed, rel_file, stealth)`.
pub fn is_runtime_guard_or_reserved(name: &str, seed: u64, rel_file: &str, stealth: bool) -> bool {
    is_reserved_obf_ident(name) || name == runtime_guard_ident_for(seed, rel_file, stealth)
}

/// Extracts the concrete type identifier of an `impl` block when its `Self` type is a path.
pub fn item_impl_type_ident(node: &syn::ItemImpl) -> Option<String> {
    let mut ty = node.self_ty.as_ref();
    loop {
        match ty {
            Type::Group(g) => ty = &g.elem,
            Type::Paren(p) => ty = &p.elem,
            Type::Path(tp) => return tp.path.segments.last().map(|s| s.ident.to_string()),
            _ => return None,
        }
    }
}

fn is_u64_return_type(ty: &Type) -> bool {
    let Type::Path(tp) = ty else {
        return false;
    };
    if tp.qself.is_some() {
        return false;
    }
    if tp.path.is_ident("u64") {
        return true;
    }
    let segs: Vec<String> = tp
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    matches!(
        segs.as_slice(),
        [a, b, c] if (a == "core" || a == "std") && b == "primitive" && c == "u64"
    )
}

/// Verifies that `file` defines a top-level, unconditional, non-generic, synchronous, safe
/// function matching `guard_ident` with zero parameters and a `-> u64` return type.
pub fn is_valid_guard_ident_in_file(file: &syn::File, guard_ident: &str) -> bool {
    file.items.iter().any(|item| {
        let Item::Fn(func) = item else {
            return false;
        };
        let has_cfg = func.attrs.iter().any(|a| a.path().is_ident("cfg"));
        if has_cfg
            || matches!(func.vis, syn::Visibility::Inherited)
            || func.sig.ident != guard_ident
            || !func.sig.inputs.is_empty()
            || !func.sig.generics.params.is_empty()
            || func.sig.generics.where_clause.is_some()
            || func.sig.asyncness.is_some()
            || func.sig.unsafety.is_some()
        {
            return false;
        }
        matches!(&func.sig.output, ReturnType::Type(_, ty) if is_u64_return_type(ty))
    })
}

/// Returns `true` ONLY when the `#[cfg(...)]` predicate is guaranteed to be active exclusively
/// under `cfg(test)` (i.e. `test` or `all(test, ...)`). `any(test, feature = "bench")` is NOT
/// strictly test-only because it is also compiled in production when `feature = "bench"` is set.
pub(crate) fn is_strictly_test_only_cfg_meta(meta: &Meta) -> bool {
    match meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::List(list) => {
            if list.path.is_ident("not") {
                return false;
            }
            if list.path.is_ident("all") {
                if let Ok(nested) = list.parse_args_with(
                    syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated,
                ) {
                    return nested.iter().any(is_strictly_test_only_cfg_meta);
                }
            }
            false
        }
        Meta::NameValue(_) => false,
    }
}

/// Returns `true` if `meta_tokens` (the inner token stream of `#[cfg(...)]`) represents a strictly
/// test-only configuration predicate (`test`, `all(test, ...)`), excluding `not(test)`,
/// `any(test, ...)`, and unrelated predicates such as `feature = "test_mode"`.
pub fn is_cfg_test_expr(meta_tokens: &proc_macro2::TokenStream) -> bool {
    syn::parse2::<Meta>(meta_tokens.clone())
        .map(|meta| is_strictly_test_only_cfg_meta(&meta))
        .unwrap_or(false)
}

/// Returns `true` if `attrs` marks a test-only context (`#[test]`, `#[tokio::test]`, `#[rstest]`,
/// `#[cfg(test)]`, `#[cfg(all(test, ...))]`, or via `#[cfg_attr(..., test)]`).
pub fn is_test_ctx_attrs(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        let p = attr.path();
        if p.is_ident("cfg") {
            if let Meta::List(list) = &attr.meta {
                if is_cfg_test_expr(&list.tokens) {
                    return true;
                }
            }
        }
    }
    collect_effective_metas_with_options(attrs, true)
        .iter()
        .any(|meta| is_test_macro_path(meta.path()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_test_ctx_attrs_cfg_expressions() {
        let file = syn::parse_str::<syn::File>(
            r#"
#[test]
fn unit_test_fn() {}

#[cfg(test)]
mod cfg_test_mod {}

#[cfg(all(test, unix))]
mod cfg_all_test_mod {}

#[cfg(any(test, feature = "bench"))]
fn cfg_any_test_fn() {}

#[cfg(not(test))]
fn cfg_not_test_fn() {}

#[cfg(feature = "test_mode")]
fn cfg_feature_test_mode_fn() {}

#[cfg(all(not(test), unix))]
fn cfg_all_not_test_fn() {}

#[tokio::test]
async fn async_test_fn() {}
"#,
        )
        .unwrap();

        let attrs_of = |idx: usize| -> &[Attribute] {
            match &file.items[idx] {
                Item::Fn(f) => &f.attrs,
                Item::Mod(m) => &m.attrs,
                _ => panic!("unexpected item"),
            }
        };

        assert!(is_test_ctx_attrs(attrs_of(0)));
        assert!(is_test_ctx_attrs(attrs_of(1)));
        assert!(is_test_ctx_attrs(attrs_of(2)));
        // `any(test, feature = "bench")` may be compiled in non-test builds, so NOT test-only
        assert!(!is_test_ctx_attrs(attrs_of(3)));
        assert!(!is_test_ctx_attrs(attrs_of(4)));
        assert!(!is_test_ctx_attrs(attrs_of(5)));
        assert!(!is_test_ctx_attrs(attrs_of(6)));
        assert!(is_test_ctx_attrs(attrs_of(7)));
    }

    #[test]
    fn test_guard_ident_normalizes_path_separators_and_rejects_cfg_guard() {
        assert_eq!(
            runtime_guard_ident_for(42, "src\\core\\mod.rs", true),
            runtime_guard_ident_for(42, "src/core/mod.rs", true)
        );
        assert_eq!(
            runtime_guard_ident_for(42, "src\\core\\mod.rs", false),
            runtime_guard_ident_for(42, "src/core/mod.rs", false)
        );

        let cfg_guard =
            syn::parse_str::<syn::File>("#[cfg(unix)] pub(crate) fn g() -> u64 { 0 }").unwrap();
        assert!(!is_valid_guard_ident_in_file(&cfg_guard, "g"));

        let core_u64 =
            syn::parse_str::<syn::File>("pub(crate) fn g() -> ::core::primitive::u64 { 0 }")
                .unwrap();
        assert!(is_valid_guard_ident_in_file(&core_u64, "g"));
    }
}
