use crate::error::ParseError;
use obf_config::RenameScope;
use std::collections::HashSet;
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::{Attribute, Meta, Pat, Token, Visibility};

#[allow(clippy::large_enum_variant)]
enum CfgPredicate {
    Bool(syn::LitBool),
    Meta(Meta),
}

#[allow(clippy::large_enum_variant)]
enum CfgAttrItem {
    Meta(Meta),
    Unsafe(proc_macro2::TokenStream),
}

impl syn::parse::Parse for CfgAttrItem {
    fn parse(input: syn::parse::ParseStream) -> syn::Result<Self> {
        if input.peek(Token![unsafe]) {
            let _kw: Token![unsafe] = input.parse()?;
            let content;
            syn::parenthesized!(content in input);
            let inner: proc_macro2::TokenStream = content.parse()?;
            Ok(CfgAttrItem::Unsafe(inner))
        } else {
            Ok(CfgAttrItem::Meta(input.parse()?))
        }
    }
}

fn parse_cfg_attr_list(
    list: &syn::MetaList,
) -> syn::Result<(CfgPredicate, Punctuated<CfgAttrItem, Token![,]>)> {
    (|input: syn::parse::ParseStream| -> syn::Result<(CfgPredicate, Punctuated<CfgAttrItem, Token![,]>)> {
        let cond = if input.peek(syn::LitBool) {
            CfgPredicate::Bool(input.parse()?)
        } else {
            CfgPredicate::Meta(input.parse()?)
        };
        if input.is_empty() {
            return Ok((cond, Punctuated::new()));
        }
        let _comma: Token![,] = input.parse()?;
        let rest = Punctuated::<CfgAttrItem, Token![,]>::parse_terminated(input)?;
        Ok((cond, rest))
    })
    .parse2(list.tokens.clone())
}

/// Collect all effective `Meta` items from `attrs`, recursively expanding `#[cfg_attr(pred, ...)]`
/// while skipping `false` and test-only predicates unless `include_cfg_test` is true.
pub(crate) fn collect_effective_metas_with_options(
    attrs: &[Attribute],
    include_cfg_test: bool,
) -> Vec<Meta> {
    let mut out = Vec::new();
    for attr in attrs {
        expand_meta(&attr.meta, include_cfg_test, &mut out);
    }
    out
}

/// Collect all effective `Meta` items from `attrs`, recursively expanding non-test `#[cfg_attr(pred, ...)]`.
pub(crate) fn collect_effective_metas(attrs: &[Attribute]) -> Vec<Meta> {
    collect_effective_metas_with_options(attrs, false)
}

fn expand_meta(meta: &Meta, include_cfg_test: bool, out: &mut Vec<Meta>) {
    if meta.path().is_ident("cfg_attr") {
        if let Meta::List(list) = meta {
            if let Ok((cond, rest)) = parse_cfg_attr_list(list) {
                match cond {
                    CfgPredicate::Bool(b) if !b.value => return,
                    CfgPredicate::Meta(ref m)
                        if !include_cfg_test
                            && crate::guard_contract::is_strictly_test_only_cfg_meta(m) =>
                    {
                        return;
                    }
                    _ => {}
                }
                for inner in rest {
                    match inner {
                        CfgAttrItem::Meta(m) => expand_meta(&m, include_cfg_test, out),
                        CfgAttrItem::Unsafe(inner_tokens) => {
                            out.push(Meta::List(syn::MetaList {
                                path: syn::Path::from(proc_macro2::Ident::new(
                                    "unsafe",
                                    proc_macro2::Span::call_site(),
                                )),
                                delimiter: syn::MacroDelimiter::Paren(syn::token::Paren::default()),
                                tokens: inner_tokens,
                            }));
                        }
                    }
                }
                return;
            }
        }
        // Fail-closed: if `#[cfg_attr(...)]` could not be parsed, emit a non-safe marker meta
        // so `has_protecting_attr` treats the item as protected rather than silently safe.
        if let Ok(marker) = syn::parse_str::<Meta>("__rusob_unparsed_cfg_attr") {
            out.push(marker);
            return;
        }
    }
    out.push(meta.clone());
}

/// Check whether the crate/file declares `#![no_std]` (including via `#![cfg_attr(..., no_std)]`).
pub fn file_has_no_std(file: &syn::File) -> bool {
    collect_effective_metas(&file.attrs)
        .iter()
        .any(|meta| meta.path().is_ident("no_std"))
}

/// Check whether attributes forbid or deny `unsafe_code` (directly or via `cfg_attr(...)`).
pub fn file_forbids_unsafe(attrs: &[Attribute]) -> bool {
    collect_effective_metas(attrs)
        .iter()
        .any(meta_forbids_unsafe)
}

fn meta_forbids_unsafe(meta: &Meta) -> bool {
    if !meta.path().is_ident("forbid") && !meta.path().is_ident("deny") {
        return false;
    }
    let Meta::List(list) = meta else {
        return false;
    };
    let Ok(nested) =
        list.parse_args_with(syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated)
    else {
        return false;
    };
    nested.iter().any(|item| {
        let path = item.path();
        path.is_ident("unsafe_code")
            || (path.segments.len() == 2
                && path.segments[0].ident == "rust"
                && path.segments[1].ident == "unsafe_code")
    })
}

/// Returns `true` if any attribute inside `file` contains `#[obf(<target_flag>)]`.
pub fn file_has_obf_flag(file: &syn::File, target_flag: &str) -> bool {
    struct AttrSearch<'a> {
        flag: &'a str,
        found: bool,
    }
    impl<'ast, 'a> Visit<'ast> for AttrSearch<'a> {
        fn visit_attribute(&mut self, attr: &'ast Attribute) {
            if self.found {
                return;
            }
            if has_obf_flag(std::slice::from_ref(attr), self.flag) {
                self.found = true;
            }
        }
    }
    let mut s = AttrSearch {
        flag: target_flag,
        found: false,
    };
    s.visit_file(file);
    s.found
}

/// Parses Rust source text into a `syn::File`, normalizing CR/CRLF line endings first.
pub fn parse_rust_file(src: &str) -> Result<syn::File, ParseError> {
    if src.contains('\r') {
        let normalized = src.replace("\r\n", "\n").replace('\r', "\n");
        Ok(syn::parse_file(&normalized)?)
    } else {
        Ok(syn::parse_file(src)?)
    }
}

pub(crate) fn is_vis_protected(vis: &Visibility, scope: RenameScope) -> bool {
    match vis {
        Visibility::Inherited => false,
        Visibility::Restricted(_) => matches!(scope, RenameScope::Private),
        Visibility::Public(_) => true,
    }
}

fn meta_has_obf_flag(meta: &Meta, target_flag: &str) -> bool {
    if !meta.path().is_ident("obf") {
        return false;
    }
    let Meta::List(list) = meta else {
        return false;
    };
    let mut found = false;
    let _ = list.parse_nested_meta(|nested| {
        if nested.path.is_ident(target_flag) {
            found = true;
        }
        // Consume any trailing `= expr` or `(...)` / `[...]` / `{...}` so parsing
        // does not abort early before reaching subsequent flags like `skip`.
        if nested.input.peek(syn::Token![=]) {
            let _: syn::Token![=] = nested.input.parse()?;
            let _: syn::Expr = nested.input.parse()?;
        } else if nested.input.peek(syn::token::Paren) {
            let content;
            syn::parenthesized!(content in nested.input);
            let _: proc_macro2::TokenStream = content.parse()?;
        } else if nested.input.peek(syn::token::Bracket) {
            let content;
            syn::bracketed!(content in nested.input);
            let _: proc_macro2::TokenStream = content.parse()?;
        } else if nested.input.peek(syn::token::Brace) {
            let content;
            syn::braced!(content in nested.input);
            let _: proc_macro2::TokenStream = content.parse()?;
        }
        Ok(())
    });
    found
}

/// Check if an attribute list contains `#[obf(<flag>)]`, e.g. `#[obf(skip)]` or `#[obf(flatten, encrypt_strings)]`
pub fn has_obf_flag(attrs: &[Attribute], target_flag: &str) -> bool {
    collect_effective_metas(attrs)
        .iter()
        .any(|meta| meta_has_obf_flag(meta, target_flag))
}

/// Known-safe built-in Rust compiler/lint attributes that never reflect on item/field names.
fn is_known_safe_builtin_attr(name: &str) -> bool {
    matches!(
        name,
        "allow"
            | "warn"
            | "deny"
            | "forbid"
            | "expect"
            | "cfg"
            | "cfg_attr"
            | "doc"
            | "inline"
            | "cold"
            | "must_use"
            | "deprecated"
            | "track_caller"
            | "obf"
            | "repr"
            | "automatically_derived"
            | "non_exhaustive"
            | "target_feature"
            | "should_panic"
            | "ignore"
            | "path"
            | "macro_use"
            | "macro_export"
            | "diagnostic"
    )
}

/// Standard library derives that do not rely on external schema/field-name contracts.
fn is_known_safe_derive(trait_name: &str) -> bool {
    matches!(
        trait_name,
        "Debug" | "Clone" | "Copy" | "PartialEq" | "Eq" | "PartialOrd" | "Ord" | "Hash" | "Default"
    )
}

pub(crate) fn is_test_macro_path(path: &syn::Path) -> bool {
    if path.is_ident("test") {
        return true;
    }
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    match segs.as_slice() {
        [a] => matches!(a.as_str(), "rstest" | "wasm_bindgen_test"),
        [a, b] => {
            (b == "test"
                && matches!(
                    a.as_str(),
                    "tokio" | "async_std" | "actix_rt" | "smol" | "core" | "std" | "test_log"
                ))
                || (a == "wasm_bindgen_test" && b == "wasm_bindgen_test")
                || (a == "rstest" && b == "rstest")
        }
        _ => segs.last().map(|s| s.as_str()) == Some("test") && segs.len() >= 2,
    }
}

pub(crate) fn has_protecting_attr(attrs: &[Attribute]) -> bool {
    for meta in collect_effective_metas(attrs) {
        let path = meta.path();
        if is_test_macro_path(path) {
            return true;
        }
        // Rust 2024 unsafe attributes: #[unsafe(no_mangle)], #[unsafe(export_name = "...")], #[unsafe(link_section = "...")]
        if path.is_ident("unsafe") {
            if let Meta::List(list) = &meta {
                let mut unsafe_prot = false;
                let _ = list.parse_nested_meta(|nested| {
                    if nested.path.is_ident("no_mangle")
                        || nested.path.is_ident("export_name")
                        || nested.path.is_ident("link_section")
                    {
                        unsafe_prot = true;
                    }
                    if nested.input.peek(syn::Token![=]) {
                        let _: syn::Token![=] = nested.input.parse()?;
                        let _: syn::Expr = nested.input.parse()?;
                    }
                    Ok(())
                });
                if unsafe_prot {
                    return true;
                }
            }
            return true;
        }
        if path.is_ident("no_mangle")
            || path.is_ident("export_name")
            || path.is_ident("link_section")
            || path.is_ident("bench")
            || path.is_ident("serde")
        {
            return true;
        }
        if path.is_ident("derive") {
            if let Meta::List(list) = &meta {
                let mut has_non_std_derive = false;
                let parse_res = list.parse_nested_meta(|nested| {
                    let segs: Vec<String> = nested
                        .path
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect();
                    let is_safe = match segs.as_slice() {
                        [single] => is_known_safe_derive(single),
                        [root, .., last] if matches!(root.as_str(), "core" | "std") => {
                            is_known_safe_derive(last)
                        }
                        _ => false,
                    };
                    if !is_safe {
                        has_non_std_derive = true;
                    }
                    Ok(())
                });
                if parse_res.is_err() || has_non_std_derive {
                    return true;
                }
            }
            continue;
        }
        if meta_has_obf_flag(&meta, "skip") {
            return true;
        }
        // Fail-closed for unknown proc-macro attributes (e.g. #[tauri::command], #[wasm_bindgen],
        // #[pyfunction], #[async_trait], #[sqlx(...)], #[clap(...)]): protect the item/field.
        let is_single_safe = path.segments.len() == 1
            && path
                .segments
                .first()
                .is_some_and(|seg| is_known_safe_builtin_attr(&seg.ident.to_string()));
        let is_tool_lint = path.segments.len() == 2
            && path.segments.first().is_some_and(|seg| {
                matches!(
                    seg.ident.to_string().as_str(),
                    "clippy" | "rust" | "diagnostic" | "rustfmt"
                )
            });
        if !is_single_safe && !is_tool_lint {
            return true;
        }
    }
    false
}

/// SplitMix64 64-bit avalanche mixer used by obfuscation passes.
pub fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Returns `true` when `attrs` (including non-test `cfg_attr`) contains `forbid(...)` mentioning `warnings` or any lint in `targets`.
pub fn attrs_forbid_lint(attrs: &[Attribute], targets: &[&str]) -> bool {
    for meta in collect_effective_metas(attrs) {
        if !meta.path().is_ident("forbid") {
            continue;
        }
        if let Meta::List(list) = meta {
            for tt in list.tokens.clone() {
                if let proc_macro2::TokenTree::Ident(id) = tt {
                    let s = id.to_string();
                    if s == "warnings" || targets.iter().any(|t| *t == s) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Appends `#[allow(<lint_name>)]` to `attrs` unless `outer_forbids`, `attrs` forbids `warnings`/`unused`/`<lint_name>`,
/// or `attrs` already carries `#[allow(... <lint_name> ...)]`.
pub fn ensure_allow_lint(attrs: &mut Vec<Attribute>, lint_name: &str, outer_forbids: bool) {
    let already_or_forbidden = outer_forbids
        || attrs_forbid_lint(attrs, &["warnings", "unused", lint_name])
        || attrs.iter().any(|attr| {
            attr.path().is_ident("allow")
                && attr
                    .meta
                    .require_list()
                    .ok()
                    .map(|list| list.tokens.to_string().contains(lint_name))
                    .unwrap_or(false)
        });
    if !already_or_forbidden {
        if let Ok(lint_path) = syn::parse_str::<syn::Path>(lint_name) {
            attrs.push(syn::parse_quote!(#[allow(#lint_path)]));
        }
    }
}

/// Computes the exact multiplicative inverse of an odd integer `a` modulo `2^bits`
/// via 6-step Hensel lifting (`inv = inv * (2 - a * inv)` mod `2^bits`), valid for `8, 16, 32, 64`.
pub fn odd_inverse(a: u64, bits: u32) -> u64 {
    debug_assert!(a & 1 == 1);
    debug_assert!(matches!(bits, 8 | 16 | 32 | 64));
    let mask: u128 = if bits >= 64 {
        u64::MAX as u128
    } else {
        (1u128 << bits) - 1
    };
    let a_m = (a as u128) & mask;
    let mut inv: u128 = 1;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u128.wrapping_sub(a_m.wrapping_mul(inv))) & mask;
    }
    inv as u64
}

/// Returns `true` when `mac` invokes a known diverging standard macro (`panic!`, `unreachable!`, `todo!`, `unimplemented!`).
pub fn is_diverging_macro(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|seg| {
        matches!(
            seg.ident.to_string().as_str(),
            "panic" | "unreachable" | "todo" | "unimplemented"
        )
    })
}

/// Collects all bound variable identifiers inside a `syn::Pat`.
pub fn collect_pat_idents(pat: &Pat, out: &mut Vec<String>) {
    match pat {
        Pat::Ident(pi) => {
            out.push(pi.ident.to_string());
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_idents(sub, out);
            }
        }
        Pat::Type(pt) => collect_pat_idents(&pt.pat, out),
        Pat::Tuple(t) => {
            for e in &t.elems {
                collect_pat_idents(e, out);
            }
        }
        Pat::TupleStruct(ts) => {
            for e in &ts.elems {
                collect_pat_idents(e, out);
            }
        }
        Pat::Struct(ps) => {
            for f in &ps.fields {
                collect_pat_idents(&f.pat, out);
            }
        }
        Pat::Slice(ps) => {
            for e in &ps.elems {
                collect_pat_idents(e, out);
            }
        }
        Pat::Reference(pr) => collect_pat_idents(&pr.pat, out),
        Pat::Or(po) => {
            for case in &po.cases {
                collect_pat_idents(case, out);
            }
        }
        Pat::Paren(pp) => collect_pat_idents(&pp.pat, out),
        _ => {}
    }
}

/// Extracts implicit format-argument identifiers (including `{var}`, `{var:?}`, `{v:width$}`) from a format literal string.
pub fn extract_format_captured_idents(s: &str, out: &mut HashSet<String>) {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if bytes[i] == b'{' {
            if i + 1 < len && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            let start = i + 1;
            let mut close = start;
            while close < len && bytes[close] != b'}' {
                close += 1;
            }
            if close < len {
                let inner = &bytes[start..close];
                let mut k = 0;
                while k < inner.len() {
                    if inner[k].is_ascii_alphabetic() || inner[k] == b'_' {
                        let id_start = k;
                        while k < inner.len()
                            && (inner[k].is_ascii_alphanumeric() || inner[k] == b'_')
                        {
                            k += 1;
                        }
                        let is_leading_arg =
                            id_start == 0 && (k == inner.len() || inner[k] == b':');
                        let is_dollar_param = k < inner.len() && inner[k] == b'$';
                        if is_leading_arg || is_dollar_param {
                            if let Ok(ident) = std::str::from_utf8(&inner[id_start..k]) {
                                out.insert(ident.to_string());
                            }
                        }
                    } else {
                        k += 1;
                    }
                }
                i = close + 1;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
}
