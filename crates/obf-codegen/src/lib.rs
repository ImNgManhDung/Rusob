use std::collections::HashSet;
use std::fmt;
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::visit_mut::{self, VisitMut};
use syn::{Attribute, Meta, Token};

const DEFAULT_ALLOW_LINTS: &[&str] = &[
    "non_camel_case_types",
    "non_snake_case",
    "non_upper_case_globals",
    "unused_parens",
    "unused_braces",
    "dead_code",
    "unused_variables",
    "unused_mut",
    "unused_assignments",
    "unreachable_code",
    "clippy::all",
];

const UNUSED_GROUP_LINTS: &[&str] = &[
    "dead_code",
    "unused_parens",
    "unused_braces",
    "unused_variables",
    "unused_mut",
    "unused_assignments",
];
const NONSTANDARD_STYLE_GROUP_LINTS: &[&str] = &[
    "non_camel_case_types",
    "non_snake_case",
    "non_upper_case_globals",
];

/// Configuration for Rust source code generation from AST.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CodegenOptions {
    /// Strip doc comments (`///`, `//!`, `#[doc = ...]`), `#[doc(alias ...)]`,
    /// and remove `missing_docs` from `warn`/`deny`/`forbid`/`expect` lints.
    /// Preserves `#[doc(hidden)]`.
    pub strip_docs: bool,
    /// Inject `#![allow(...)]` at the end of `file.attrs` to silence obfuscation-induced warnings.
    /// Automatically skips lints forbidden via `#![forbid(...)]` or `crate_forbidden_lints`.
    pub emit_allow_header: bool,
    /// Additional lints forbidden at crate/workspace level (e.g. `Cargo.toml [lints.rust]`).
    pub crate_forbidden_lints: HashSet<String>,
    /// Keep `#[obf(...)]` attributes (both direct and nested inside `cfg_attr` / `cfg_if!`)
    /// intact instead of stripping or failing verification. Used for intermediate pass handoffs.
    pub preserve_obf_attrs: bool,
}

impl Default for CodegenOptions {
    fn default() -> Self {
        Self {
            strip_docs: true,
            emit_allow_header: true,
            crate_forbidden_lints: HashSet::new(),
            preserve_obf_attrs: false,
        }
    }
}

impl CodegenOptions {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_strip_docs(mut self, strip_docs: bool) -> Self {
        self.strip_docs = strip_docs;
        self
    }

    #[must_use]
    pub fn with_emit_allow_header(mut self, emit_allow_header: bool) -> Self {
        self.emit_allow_header = emit_allow_header;
        self
    }

    #[must_use]
    pub fn with_crate_forbidden_lints(mut self, lints: HashSet<String>) -> Self {
        self.crate_forbidden_lints = lints;
        self
    }

    #[must_use]
    pub fn with_preserve_obf_attrs(mut self, preserve_obf_attrs: bool) -> Self {
        self.preserve_obf_attrs = preserve_obf_attrs;
        self
    }
}

/// Actual formatting strategy used to emit Rust code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Printer {
    /// Entire file formatted with `prettyplease`.
    Pretty,
    /// Items containing `Verbatim` (or causing panics) fell back to `quote!`,
    /// while remaining items still used `prettyplease`.
    ItemFallback,
    /// Entire file fell back to `quote!` (preserving any `shebang`).
    QuoteFallback,
}

/// Code generation output containing the formatted source and printer strategy used.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Generated {
    pub code: String,
    pub printer: Printer,
}

/// Error returned when code generation verification fails.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CodegenError {
    /// One or more `#[obf]` attributes remained after AST stripping.
    RemainingObfAttr { count: usize },
}

impl fmt::Display for CodegenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodegenError::RemainingObfAttr { count } => {
                write!(
                    f,
                    "obf-codegen verification failed: {count} `#[obf]` attribute(s) remained after stripping"
                )
            }
        }
    }
}

impl std::error::Error for CodegenError {}

#[allow(clippy::large_enum_variant)]
enum CfgPredicate {
    Bool(syn::LitBool),
    Meta(Meta),
}

/// An item inside `#[cfg_attr(cond, item1, item2, ...)]`, supporting both standard `Meta`
/// and Rust 2024 `unsafe(...)` attributes (e.g. `#[cfg_attr(unix, unsafe(no_mangle), obf(skip))]`).
#[allow(clippy::large_enum_variant)]
enum CfgAttrItem {
    Meta(Meta),
    Unsafe(proc_macro2::TokenStream),
}

impl syn::parse::Parse for CfgAttrItem {
    fn parse(input: syn::parse::ParseStream) -> syn::Result<Self> {
        if input.peek(Token![unsafe]) {
            let kw: Token![unsafe] = input.parse()?;
            let content;
            syn::parenthesized!(content in input);
            let inner: proc_macro2::TokenStream = content.parse()?;
            Ok(CfgAttrItem::Unsafe(quote::quote!(#kw(#inner))))
        } else {
            Ok(CfgAttrItem::Meta(input.parse()?))
        }
    }
}

impl quote::ToTokens for CfgAttrItem {
    fn to_tokens(&self, tokens: &mut proc_macro2::TokenStream) {
        match self {
            CfgAttrItem::Meta(m) => m.to_tokens(tokens),
            CfgAttrItem::Unsafe(ts) => ts.to_tokens(tokens),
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

fn extract_lint_name(path: &syn::Path) -> Option<String> {
    if let Some(ident) = path.get_ident() {
        return Some(ident.to_string());
    }
    if path.segments.len() == 2 && path.segments[0].ident == "rust" {
        return Some(path.segments[1].ident.to_string());
    }
    if path.segments.len() == 2 && path.segments[0].ident == "clippy" {
        return Some(format!("clippy::{}", path.segments[1].ident));
    }
    None
}

fn extract_rust_lint_name(path: &syn::Path) -> Option<String> {
    if let Some(ident) = path.get_ident() {
        return Some(ident.to_string());
    }
    if path.segments.len() == 2 && path.segments[0].ident == "rust" {
        return Some(path.segments[1].ident.to_string());
    }
    None
}

fn is_obf_meta(meta: &Meta) -> bool {
    meta.path().is_ident("obf")
}

fn is_doc_name_value(meta: &Meta) -> bool {
    meta.path().is_ident("doc") && matches!(meta, Meta::NameValue(_))
}

fn is_lint_level_attr(meta: &Meta) -> bool {
    let p = meta.path();
    p.is_ident("warn") || p.is_ident("deny") || p.is_ident("forbid") || p.is_ident("expect")
}

/// Strips `alias` from `doc(...)` while keeping other directives such as `doc(hidden)`.
/// Returns `None` if the `doc(...)` list becomes empty.
fn filter_doc_list_meta(list: &syn::MetaList) -> Option<(Meta, bool)> {
    let parser = Punctuated::<Meta, Token![,]>::parse_terminated;
    let Ok(nested) = parser.parse2(list.tokens.clone()) else {
        return Some((Meta::List(list.clone()), false));
    };
    let mut changed = false;
    let mut kept = Punctuated::<Meta, Token![,]>::new();
    for item in nested {
        if item.path().is_ident("alias") {
            changed = true;
            continue;
        }
        kept.push(item);
    }
    if !changed {
        return Some((Meta::List(list.clone()), false));
    }
    if kept.is_empty() {
        return None;
    }
    let mut updated = list.clone();
    updated.tokens = quote::quote!(#kept);
    Some((Meta::List(updated), true))
}

/// Strips `missing_docs` from `#[warn/deny/forbid/expect(...)]` when `strip_docs = true`.
/// If only `reason = "..."` (Rust 1.81+) remains with no lint names, removes the whole attribute
/// to avoid emitting invalid syntax such as `#[warn(reason = "...")]`.
fn filter_missing_docs_lint_meta(list: &syn::MetaList) -> Option<(Meta, bool)> {
    let parser = Punctuated::<Meta, Token![,]>::parse_terminated;
    let Ok(nested) = parser.parse2(list.tokens.clone()) else {
        return Some((Meta::List(list.clone()), false));
    };
    let mut changed = false;
    let mut kept = Punctuated::<Meta, Token![,]>::new();
    for item in nested {
        if extract_rust_lint_name(item.path()).as_deref() == Some("missing_docs") {
            changed = true;
            continue;
        }
        kept.push(item);
    }
    if !changed {
        return Some((Meta::List(list.clone()), false));
    }
    let has_any_lint = kept.iter().any(|m| !m.path().is_ident("reason"));
    if !has_any_lint {
        return None;
    }
    let mut updated = list.clone();
    updated.tokens = quote::quote!(#kept);
    Some((Meta::List(updated), true))
}

fn is_lint_forbidden(lint_name: &str, forbidden: &HashSet<String>) -> bool {
    if forbidden.contains("warnings") || forbidden.contains(lint_name) {
        return true;
    }
    if matches!(
        lint_name,
        "non_camel_case_types" | "non_snake_case" | "non_upper_case_globals"
    ) && (forbidden.contains("nonstandard_style") || forbidden.contains("bad_style"))
    {
        return true;
    }
    if matches!(
        lint_name,
        "dead_code"
            | "unused_variables"
            | "unused_mut"
            | "unused_assignments"
            | "unused_parens"
            | "unused_braces"
            | "unused_imports"
            | "unreachable_code"
    ) && forbidden.contains("unused")
    {
        return true;
    }
    if lint_name == "clippy::all" {
        return forbidden.iter().any(|f| f.starts_with("clippy::"));
    }
    lint_name.starts_with("clippy::") && forbidden.contains("clippy::all")
}

/// Strips forbidden lint names from `#[allow(...)]` attributes so pass-injected lint suppressions
/// never trigger `E0453` against crate/file `#![forbid(...)]` directives.
fn filter_allow_lint_meta(
    list: &syn::MetaList,
    forbidden: &HashSet<String>,
) -> Option<(Meta, bool)> {
    let parser = Punctuated::<Meta, Token![,]>::parse_terminated;
    let Ok(nested) = parser.parse2(list.tokens.clone()) else {
        return Some((Meta::List(list.clone()), false));
    };
    let mut changed = false;
    let mut kept = Punctuated::<Meta, Token![,]>::new();
    for item in nested {
        if extract_lint_name(item.path()).is_some_and(|n| is_lint_forbidden(&n, forbidden)) {
            changed = true;
            continue;
        }
        kept.push(item);
    }
    if !changed {
        return Some((Meta::List(list.clone()), false));
    }
    let has_any_lint = kept.iter().any(|m| !m.path().is_ident("reason"));
    if !has_any_lint {
        return None;
    }
    let mut updated = list.clone();
    updated.tokens = quote::quote!(#kept);
    Some((Meta::List(updated), true))
}

/// Filters a `Meta` (recursing into `cfg_attr`).
/// Returns `None` if the `Meta` should be removed entirely, or `Some((meta, changed))`.
fn filter_meta(
    meta: &Meta,
    strip_docs: bool,
    preserve_obf_attrs: bool,
    forbidden_lints: &HashSet<String>,
) -> Option<(Meta, bool)> {
    if !preserve_obf_attrs && is_obf_meta(meta) {
        return None;
    }
    if !preserve_obf_attrs && !forbidden_lints.is_empty() && meta.path().is_ident("allow") {
        if let Meta::List(list) = meta {
            return filter_allow_lint_meta(list, forbidden_lints);
        }
    }
    if strip_docs {
        if is_doc_name_value(meta) {
            return None;
        }
        if meta.path().is_ident("doc") {
            if let Meta::List(list) = meta {
                return filter_doc_list_meta(list);
            }
        }
        if is_lint_level_attr(meta) {
            if let Meta::List(list) = meta {
                return filter_missing_docs_lint_meta(list);
            }
        }
    }
    if meta.path().is_ident("cfg_attr") {
        if let Meta::List(list) = meta {
            return filter_cfg_attr_meta(list, strip_docs, preserve_obf_attrs, forbidden_lints);
        }
    }
    Some((meta.clone(), false))
}

fn filter_cfg_attr_meta(
    list: &syn::MetaList,
    strip_docs: bool,
    preserve_obf_attrs: bool,
    forbidden_lints: &HashSet<String>,
) -> Option<(Meta, bool)> {
    let Ok((cond, attrs)) = parse_cfg_attr_list(list) else {
        return Some((Meta::List(list.clone()), false));
    };

    if attrs.is_empty() {
        return Some((Meta::List(list.clone()), false));
    }

    let mut changed = false;
    let mut kept = Punctuated::<CfgAttrItem, Token![,]>::new();
    for inner in attrs {
        match inner {
            CfgAttrItem::Meta(m) => {
                match filter_meta(&m, strip_docs, preserve_obf_attrs, forbidden_lints) {
                    Some((filtered, inner_changed)) => {
                        changed |= inner_changed;
                        kept.push(CfgAttrItem::Meta(filtered));
                    }
                    None => {
                        changed = true;
                    }
                }
            }
            CfgAttrItem::Unsafe(ts) => {
                kept.push(CfgAttrItem::Unsafe(ts));
            }
        }
    }
    if !changed {
        return Some((Meta::List(list.clone()), false));
    }
    if kept.is_empty() {
        return None;
    }
    let mut updated = list.clone();
    updated.tokens = match cond {
        CfgPredicate::Bool(b) => quote::quote!(#b, #kept),
        CfgPredicate::Meta(m) => quote::quote!(#m, #kept),
    };
    Some((Meta::List(updated), true))
}

struct StripObfAttrsVisitor {
    strip_docs: bool,
    preserve_obf_attrs: bool,
    forbidden_lints: HashSet<String>,
}

impl StripObfAttrsVisitor {
    fn retain_attrs(&self, attrs: &mut Vec<Attribute>) {
        // Some proc-macro field/item attributes (e.g. `#[prop]`) require doc comments to expand.
        let keep_docs_for_proc_macro = attrs
            .iter()
            .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "prop"));
        let effective_strip_docs = self.strip_docs && !keep_docs_for_proc_macro;
        let mut new_attrs = Vec::with_capacity(attrs.len());
        for mut attr in std::mem::take(attrs) {
            if let Some((filtered_meta, changed)) = filter_meta(
                &attr.meta,
                effective_strip_docs,
                self.preserve_obf_attrs,
                &self.forbidden_lints,
            ) {
                if changed {
                    attr.meta = filtered_meta;
                }
                new_attrs.push(attr);
            }
        }
        *attrs = new_attrs;
    }

    fn strip_attrs_in_macro_tokens(
        &self,
        stream: proc_macro2::TokenStream,
    ) -> proc_macro2::TokenStream {
        let tokens: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
        let mut out: Vec<proc_macro2::TokenTree> = Vec::with_capacity(tokens.len());
        let mut i = 0usize;
        while i < tokens.len() {
            if let proc_macro2::TokenTree::Punct(p) = &tokens[i] {
                if p.as_char() == '#' {
                    let (is_inner, bracket_idx) = match tokens.get(i + 1) {
                        Some(proc_macro2::TokenTree::Punct(bang)) if bang.as_char() == '!' => {
                            (true, i + 2)
                        }
                        _ => (false, i + 1),
                    };
                    if let Some(proc_macro2::TokenTree::Group(g)) = tokens.get(bracket_idx) {
                        if g.delimiter() == proc_macro2::Delimiter::Bracket {
                            if let Ok(meta) = syn::parse2::<Meta>(g.stream()) {
                                match filter_meta(
                                    &meta,
                                    self.strip_docs,
                                    self.preserve_obf_attrs,
                                    &self.forbidden_lints,
                                ) {
                                    None => {
                                        i = bracket_idx + 1;
                                        continue;
                                    }
                                    Some((filtered_meta, true)) => {
                                        out.push(tokens[i].clone());
                                        if is_inner {
                                            out.push(tokens[i + 1].clone());
                                        }
                                        let mut new_group = proc_macro2::Group::new(
                                            proc_macro2::Delimiter::Bracket,
                                            quote::quote!(#filtered_meta),
                                        );
                                        new_group.set_span(g.span());
                                        out.push(proc_macro2::TokenTree::Group(new_group));
                                        i = bracket_idx + 1;
                                        continue;
                                    }
                                    Some((_, false)) => {}
                                }
                            }
                        }
                    }
                }
            }
            match &tokens[i] {
                proc_macro2::TokenTree::Group(g) => {
                    let inner = self.strip_attrs_in_macro_tokens(g.stream());
                    let mut ng = proc_macro2::Group::new(g.delimiter(), inner);
                    ng.set_span(g.span());
                    out.push(proc_macro2::TokenTree::Group(ng));
                }
                proc_macro2::TokenTree::Literal(lit) => {
                    let repr = lit.to_string();
                    if repr.ends_with('.')
                        && syn::parse2::<syn::LitFloat>(proc_macro2::TokenStream::from(
                            proc_macro2::TokenTree::Literal(lit.clone()),
                        ))
                        .is_ok()
                    {
                        let normalized = format!("{repr}0");
                        let lf = syn::LitFloat::new(&normalized, lit.span());
                        out.push(proc_macro2::TokenTree::Literal(lf.token()));
                    } else {
                        out.push(proc_macro2::TokenTree::Literal(lit.clone()));
                    }
                }
                other => out.push(other.clone()),
            }
            i += 1;
        }
        out.into_iter().collect()
    }
}

impl VisitMut for StripObfAttrsVisitor {
    fn visit_attributes_mut(&mut self, attrs: &mut Vec<Attribute>) {
        self.retain_attrs(attrs);
        for attr in attrs {
            self.visit_attribute_mut(attr);
        }
    }

    fn visit_macro_mut(&mut self, node: &mut syn::Macro) {
        let stream = std::mem::take(&mut node.tokens);
        node.tokens = self.strip_attrs_in_macro_tokens(stream);
        visit_mut::visit_macro_mut(self, node);
    }

    fn visit_lit_float_mut(&mut self, node: &mut syn::LitFloat) {
        let repr = node.to_string();
        if repr.ends_with('.') {
            let normalized = format!("{repr}0");
            *node = syn::LitFloat::new(&normalized, node.span());
        }
        visit_mut::visit_lit_float_mut(self, node);
    }
}

struct RemainingObfDetector {
    count: usize,
}

impl RemainingObfDetector {
    fn check_meta(&mut self, meta: &Meta) {
        if is_obf_meta(meta) {
            self.count += 1;
            return;
        }
        if meta.path().is_ident("cfg_attr") {
            if let Meta::List(list) = meta {
                if let Ok((_, rest)) = parse_cfg_attr_list(list) {
                    for inner in &rest {
                        if let CfgAttrItem::Meta(m) = inner {
                            self.check_meta(m);
                        }
                    }
                }
            }
        }
    }

    fn check_macro_tokens(&mut self, stream: proc_macro2::TokenStream) {
        let tokens: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
        let mut i = 0usize;
        while i < tokens.len() {
            if let proc_macro2::TokenTree::Punct(p) = &tokens[i] {
                if p.as_char() == '#' {
                    let bracket_idx = match tokens.get(i + 1) {
                        Some(proc_macro2::TokenTree::Punct(bang)) if bang.as_char() == '!' => i + 2,
                        _ => i + 1,
                    };
                    if let Some(proc_macro2::TokenTree::Group(g)) = tokens.get(bracket_idx) {
                        if g.delimiter() == proc_macro2::Delimiter::Bracket {
                            if let Ok(meta) = syn::parse2::<Meta>(g.stream()) {
                                self.check_meta(&meta);
                            } else {
                                self.check_macro_tokens(g.stream());
                            }
                            i = bracket_idx + 1;
                            continue;
                        }
                    }
                }
            }
            if let proc_macro2::TokenTree::Group(g) = &tokens[i] {
                self.check_macro_tokens(g.stream());
            }
            i += 1;
        }
    }
}

impl<'ast> Visit<'ast> for RemainingObfDetector {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        self.check_meta(&attr.meta);
        visit::visit_attribute(self, attr);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.check_macro_tokens(node.tokens.clone());
        visit::visit_macro(self, node);
    }
}

fn verify_no_remaining_obf_attrs(file: &syn::File) -> Result<(), CodegenError> {
    let mut detector = RemainingObfDetector { count: 0 };
    visit::visit_file(&mut detector, file);
    if detector.count > 0 {
        Err(CodegenError::RemainingObfAttr {
            count: detector.count,
        })
    } else {
        Ok(())
    }
}

struct VerbatimDetector {
    found: bool,
}

impl<'ast> Visit<'ast> for VerbatimDetector {
    fn visit_item(&mut self, i: &'ast syn::Item) {
        if matches!(i, syn::Item::Verbatim(_)) {
            self.found = true;
            return;
        }
        visit::visit_item(self, i);
    }

    fn visit_foreign_item(&mut self, i: &'ast syn::ForeignItem) {
        if matches!(i, syn::ForeignItem::Verbatim(_)) {
            self.found = true;
            return;
        }
        visit::visit_foreign_item(self, i);
    }

    fn visit_trait_item(&mut self, i: &'ast syn::TraitItem) {
        if matches!(i, syn::TraitItem::Verbatim(_)) {
            self.found = true;
            return;
        }
        visit::visit_trait_item(self, i);
    }

    fn visit_impl_item(&mut self, i: &'ast syn::ImplItem) {
        if matches!(i, syn::ImplItem::Verbatim(_)) {
            self.found = true;
            return;
        }
        visit::visit_impl_item(self, i);
    }

    fn visit_expr(&mut self, i: &'ast syn::Expr) {
        if let syn::Expr::Verbatim(ts) = i {
            // `syn` parses standalone empty `;` statements as `Expr::Verbatim(empty)`,
            // which `prettyplease` handles cleanly without falling back to `quote!`.
            if !ts.is_empty() {
                self.found = true;
            }
            return;
        }
        visit::visit_expr(self, i);
    }

    fn visit_type(&mut self, i: &'ast syn::Type) {
        if matches!(i, syn::Type::Verbatim(_)) {
            self.found = true;
            return;
        }
        visit::visit_type(self, i);
    }

    fn visit_pat(&mut self, i: &'ast syn::Pat) {
        if matches!(i, syn::Pat::Verbatim(_)) {
            self.found = true;
            return;
        }
        visit::visit_pat(self, i);
    }

    fn visit_type_param_bound(&mut self, i: &'ast syn::TypeParamBound) {
        if matches!(i, syn::TypeParamBound::Verbatim(_)) {
            self.found = true;
            return;
        }
        visit::visit_type_param_bound(self, i);
    }

    fn visit_lit(&mut self, i: &'ast syn::Lit) {
        if matches!(i, syn::Lit::Verbatim(_)) {
            self.found = true;
            return;
        }
        visit::visit_lit(self, i);
    }
}

fn has_verbatim_items(file: &syn::File) -> bool {
    let mut detector = VerbatimDetector { found: false };
    visit::visit_file(&mut detector, file);
    detector.found
}

fn item_has_verbatim(item: &syn::Item) -> bool {
    let mut detector = VerbatimDetector { found: false };
    visit::visit_item(&mut detector, item);
    detector.found
}

fn collect_lint_names_from_meta(
    meta: &Meta,
    attr_name: &str,
    recurse_cfg_attr: bool,
    out: &mut HashSet<String>,
) {
    if meta.path().is_ident(attr_name) {
        if let Meta::List(list) = meta {
            let parser = Punctuated::<Meta, Token![,]>::parse_terminated;
            if let Ok(nested) = parser.parse2(list.tokens.clone()) {
                for item in nested {
                    if let Some(name) = extract_lint_name(item.path()) {
                        out.insert(name);
                    }
                }
            }
        }
        return;
    }
    if recurse_cfg_attr && meta.path().is_ident("cfg_attr") {
        if let Meta::List(list) = meta {
            if let Ok((_, rest)) = parse_cfg_attr_list(list) {
                for inner in &rest {
                    if let CfgAttrItem::Meta(m) = inner {
                        collect_lint_names_from_meta(m, attr_name, true, out);
                    }
                }
            }
        }
    }
}

/// Returns inner `#![forbid(...)]` lint names (including `clippy::*` and `cfg_attr`-guarded forbids)
/// declared at file/crate scope.
#[must_use]
pub fn collect_file_forbidden_lints(file: &syn::File) -> HashSet<String> {
    collect_inner_lint_names(&file.attrs, "forbid", true)
}

fn collect_inner_lint_names(
    attrs: &[Attribute],
    attr_name: &str,
    recurse_cfg_attr: bool,
) -> HashSet<String> {
    let mut lints = HashSet::new();
    for attr in attrs {
        if !matches!(attr.style, syn::AttrStyle::Inner(_)) {
            continue;
        }
        collect_lint_names_from_meta(&attr.meta, attr_name, recurse_cfg_attr, &mut lints);
    }
    lints
}

fn expand_forbidden_lint_groups(forbidden: &mut HashSet<String>) {
    if forbidden.contains("unused") {
        for lint in UNUSED_GROUP_LINTS {
            forbidden.insert((*lint).to_string());
        }
    }
    if forbidden.contains("nonstandard_style") || forbidden.contains("bad_style") {
        for lint in NONSTANDARD_STYLE_GROUP_LINTS {
            forbidden.insert((*lint).to_string());
        }
    }
}

/// Appends `#![allow(...)]` at the end of `file.attrs` (after shebang and existing
/// `warn`/`deny` attributes so they are overridden, while skipping lints forbidden via
/// `#![forbid(...)]`, `cfg_attr`, lint groups, or `extra_forbidden`).
fn inject_allow_header_ast(file: &mut syn::File, extra_forbidden: &HashSet<String>) {
    let mut forbidden = collect_inner_lint_names(&file.attrs, "forbid", true);
    forbidden.extend(extra_forbidden.iter().cloned());
    if forbidden.contains("warnings") {
        return;
    }
    expand_forbidden_lint_groups(&mut forbidden);

    let already_allowed = collect_inner_lint_names(&file.attrs, "allow", false);

    let to_allow: Vec<syn::Path> = DEFAULT_ALLOW_LINTS
        .iter()
        .filter(|lint| !is_lint_forbidden(lint, &forbidden) && !already_allowed.contains(**lint))
        .filter_map(|lint| syn::parse_str::<syn::Path>(lint).ok())
        .collect();

    if to_allow.is_empty() {
        return;
    }

    let allow_attr: Attribute = syn::parse_quote!(#![allow(#(#to_allow),*)]);
    file.attrs.push(allow_attr);
}

fn try_prettyplease(file: &syn::File) -> Option<String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prettyplease::unparse(file))).ok()
}

fn quote_file_with_shebang(file: &syn::File) -> String {
    let body = quote::quote!(#file).to_string();
    match &file.shebang {
        Some(shebang) => format!("{shebang}\n{body}"),
        None => body,
    }
}

/// Per-item fallback: only items containing `Verbatim` (or causing `prettyplease` panics) use `quote!`;
/// all other items and the file header (shebang + inner attrs) stay pretty-printed.
fn unparse_per_item(file: &syn::File) -> Generated {
    let header_file = syn::File {
        shebang: file.shebang.clone(),
        attrs: file.attrs.clone(),
        items: Vec::new(),
    };

    let Some(mut out) = try_prettyplease(&header_file) else {
        return Generated {
            code: quote_file_with_shebang(file),
            printer: Printer::QuoteFallback,
        };
    };

    for item in &file.items {
        let rendered = if item_has_verbatim(item) {
            quote::quote!(#item).to_string()
        } else {
            let single = syn::File {
                shebang: None,
                attrs: Vec::new(),
                items: vec![item.clone()],
            };
            try_prettyplease(&single).unwrap_or_else(|| quote::quote!(#item).to_string())
        };

        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&rendered);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }

    Generated {
        code: out,
        printer: Printer::ItemFallback,
    }
}

/// Cleans the AST in place and generates formatted Rust source according to `opts`.
///
/// Note: `file` may be partially mutated even if verification returns `Err`.
pub fn generate_in_place(
    file: &mut syn::File,
    opts: &CodegenOptions,
) -> Result<Generated, CodegenError> {
    let effective_forbidden = if !opts.preserve_obf_attrs {
        let mut forbidden = collect_inner_lint_names(&file.attrs, "forbid", true);
        forbidden.extend(opts.crate_forbidden_lints.iter().cloned());
        if !forbidden.contains("warnings") {
            expand_forbidden_lint_groups(&mut forbidden);
        }
        forbidden
    } else {
        HashSet::new()
    };

    StripObfAttrsVisitor {
        strip_docs: opts.strip_docs,
        preserve_obf_attrs: opts.preserve_obf_attrs,
        forbidden_lints: effective_forbidden,
    }
    .visit_file_mut(file);

    if !opts.preserve_obf_attrs {
        verify_no_remaining_obf_attrs(file)?;
    }

    if opts.emit_allow_header {
        inject_allow_header_ast(file, &opts.crate_forbidden_lints);
    }

    if !has_verbatim_items(file) {
        if let Some(code) = try_prettyplease(file) {
            return Ok(Generated {
                code,
                printer: Printer::Pretty,
            });
        }
    }

    Ok(unparse_per_item(file))
}

/// Clones the AST and generates Rust source according to `opts` without mutating `file`.
pub fn generate(file: &syn::File, opts: &CodegenOptions) -> Result<Generated, CodegenError> {
    let mut cleaned = file.clone();
    generate_in_place(&mut cleaned, opts)
}

#[must_use]
pub fn generate_rust_code_in_place_full(
    file: &mut syn::File,
    strip_docs: bool,
    emit_allow_header: bool,
) -> String {
    let opts = CodegenOptions {
        strip_docs,
        emit_allow_header,
        ..CodegenOptions::default()
    };
    generate_in_place(file, &opts)
        .unwrap_or_else(|e| panic!("{e}"))
        .code
}

#[must_use]
pub fn generate_rust_code_in_place_with_options(file: &mut syn::File, strip_docs: bool) -> String {
    generate_rust_code_in_place_full(file, strip_docs, true)
}

#[must_use]
pub fn generate_rust_code_in_place(file: &mut syn::File) -> String {
    generate_rust_code_in_place_with_options(file, true)
}

#[must_use]
pub fn generate_rust_code_full(
    file: &syn::File,
    strip_docs: bool,
    emit_allow_header: bool,
) -> String {
    let mut cleaned = file.clone();
    generate_rust_code_in_place_full(&mut cleaned, strip_docs, emit_allow_header)
}

#[must_use]
pub fn generate_rust_code_with_options(file: &syn::File, strip_docs: bool) -> String {
    generate_rust_code_full(file, strip_docs, true)
}

#[must_use]
pub fn generate_rust_code(file: &syn::File) -> String {
    generate_rust_code_with_options(file, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_codegen_roundtrip_formats_valid_rust_and_strips_obf_attrs() {
        let src = r#"
#[obf(flatten, encrypt_strings)]
fn add(a:i32,b:i32)->i32{a+b}
"#;
        let ast: syn::File = syn::parse_str(src).unwrap();
        let res = generate(&ast, &CodegenOptions::default()).unwrap();
        assert_eq!(res.printer, Printer::Pretty);
        assert!(res.code.contains("fn add(a: i32, b: i32) -> i32"));
        assert!(!res.code.contains("#[obf"));
        let reparsed: Result<syn::File, _> = syn::parse_str(&res.code);
        assert!(reparsed.is_ok());
    }

    #[test]
    fn test_codegen_strips_obf_at_all_ast_positions_and_nested_cfg_attr() {
        let src = r#"
#![obf(module_level)]
#![cfg_attr(feature = "x", obf(inner_cfg))]
#![cfg_attr(feature = "y", obf(keep_sibling), allow(clippy::all))]
#![cfg_attr(true, obf(bool_true_cfg))]
#![cfg_attr(false, obf(bool_false_cfg), allow(unused_imports))]
#![cfg_attr(feature = "a", cfg_attr(feature = "b", obf(nested_obf)))]
#![cfg_attr(feature = "a", cfg_attr(feature = "b", obf(nested_obf), allow(unused_mut)))]

#[obf(struct_level)]
#[cfg_attr(debug_assertions, obf(only_obf))]
pub struct Demo<#[obf(generic_param)] T> {
    #[obf(field_level)]
    pub val: T,
}

#[obf(enum_level)]
pub enum Kind {
    #[obf(variant_level)]
    A,
}

#[obf(fn_level)]
fn work(#[obf(param_level)] x: i32) -> i32 {
    #[obf(stmt_level)]
    let y = x + 1;
    match y {
        #[obf(arm_level)]
        1 => 10,
        _ => y,
    }
}
"#;
        let ast: syn::File = syn::parse_str(src).unwrap();
        let res = generate(&ast, &CodegenOptions::default()).unwrap();
        assert!(!res.code.contains("obf("), "obf leaked:\n{}", res.code);
        assert!(res.code.contains("allow(clippy::all)"));
        assert!(res.code.contains("allow(unused_imports)"));
        assert!(res.code.contains("allow(unused_mut)"));
        assert!(!res.code.contains("feature = \"x\""));
        assert!(!res.code.contains("debug_assertions"));
        assert!(syn::parse_file(&res.code).is_ok());
    }

    #[test]
    fn test_codegen_strips_doc_comments_alias_cfg_attr_and_missing_docs_while_preserving_hidden() {
        let src = r#"
#![deny(missing_docs, unused_must_use)]
#![forbid(missing_docs)]
#![warn(missing_docs, reason = "public api must be documented")]
#![expect(missing_docs, unused_variables, reason = "temp")]
//! Secret module protocol
/// Secret struct doc
#[doc(hidden)]
#[doc(alias = "InternalSecretName")]
#[doc(alias("SecretA", "SecretB"))]
#[doc(hidden, alias = "AnotherSecret")]
#[cfg_attr(feature = "docs", doc = "Conditional secret doc")]
#[cfg_attr(feature = "docs", doc = "Conditional secret", allow(dead_code))]
#[warn(missing_docs)]
pub struct Foo {
    /// Secret field doc
    pub x: i32,
}
/// Secret fn doc
fn bar() {}
"#;
        let ast: syn::File = syn::parse_str(src).unwrap();
        let stripped = generate_rust_code(&ast);
        assert!(!stripped.contains("Secret module protocol"));
        assert!(!stripped.contains("Secret struct doc"));
        assert!(!stripped.contains("Secret field doc"));
        assert!(!stripped.contains("Secret fn doc"));
        assert!(!stripped.contains("InternalSecretName"));
        assert!(!stripped.contains("SecretA"));
        assert!(!stripped.contains("SecretB"));
        assert!(!stripped.contains("AnotherSecret"));
        assert!(!stripped.contains("Conditional secret"));
        assert!(!stripped.contains("missing_docs"));
        assert!(!stripped.contains("public api must be documented"));
        assert!(stripped.contains("unused_must_use"));
        assert!(stripped.contains("unused_variables"));
        assert!(stripped.contains("reason = \"temp\""));
        assert!(stripped.contains("#[doc(hidden)]"));
        assert!(stripped.contains("allow(dead_code)"));
        assert!(syn::parse_file(&stripped).is_ok());

        let kept = generate_rust_code_with_options(&ast, false);
        assert!(kept.contains("Secret module protocol"));
        assert!(kept.contains("InternalSecretName"));
        assert!(kept.contains("SecretA"));
        assert!(kept.contains("missing_docs"));
    }

    #[test]
    fn test_codegen_handles_rust2024_safe_extern_fn_with_per_item_fallback() {
        let src = r#"
fn normal_fn(a: i32, b: i32) -> i32 {
    a + b
}

unsafe extern "C" {
    safe fn OH_QoS_SetThreadQoS(level: i32) -> i32;
}
"#;
        let ast: syn::File = syn::parse_str(src).unwrap();
        let res = generate(&ast, &CodegenOptions::default()).unwrap();
        assert_eq!(res.printer, Printer::ItemFallback);
        assert!(res.code.contains("OH_QoS_SetThreadQoS"));
        assert!(res
            .code
            .contains("fn normal_fn(a: i32, b: i32) -> i32 {\n    a + b\n}"));
        assert!(syn::parse_file(&res.code).is_ok());
    }

    #[test]
    fn test_codegen_normalizes_trailing_dot_float_range_and_preserves_edge_cases() {
        let src = r#"
fn in_unit_interval(x: f64, t: ((i32, i32), i32)) -> bool {
    let _a = 1.0f32;
    let _b = 1e3;
    let _c = 1_000.;
    let _d = t.0.1;
    let _e = (1..2).contains(&0.max(1));
    if !(0. ..=1.).contains(&x) {
        return false;
    }
    match x {
        0. ..=1. => (0. ..1.).contains(&x),
        _ => false,
    }
}
"#;
        let ast: syn::File = syn::parse_str(src).unwrap();
        let code = generate_rust_code(&ast);
        assert!(!code.contains("...="), "unexpected '...=':\n{code}");
        assert!(!code.contains("0..."), "unexpected '0...':\n{code}");
        assert!(code.contains("0.0..=1.0"));
        assert!(code.contains("1_000.0"));
        assert!(code.contains("1.0f32"));
        assert!(code.contains("t.0.1"));
        assert!(code.contains("0.max(1)"));
        assert!(syn::parse_file(&code).is_ok());
    }

    #[test]
    fn test_codegen_emit_allow_header_false_omits_inner_allow_attr() {
        let src = r#"
fn helper_in_included_file(v: i32) -> i32 {
    v + 1
}
"#;
        let mut ast: syn::File = syn::parse_str(src).unwrap();
        let code = generate_rust_code_in_place_full(&mut ast, true, false);
        assert!(!code.contains("#![allow("));
        assert!(code.contains("fn helper_in_included_file"));
        assert!(syn::parse_file(&code).is_ok());
    }

    #[test]
    fn test_codegen_respects_forbid_groups_cfg_attr_and_preserves_shebang() {
        let src = r#"#!/usr/bin/env rust-script
#![deny(warnings)]
#![forbid(unused)]
#![cfg_attr(not(test), forbid(non_snake_case))]

fn main() {}
"#;
        let ast = syn::parse_file(src).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            code.starts_with("#!/usr/bin/env rust-script\n"),
            "shebang must remain on line 1:\n{code}"
        );
        let reparsed = syn::parse_file(&code).expect("generated code should parse");
        // `#![allow(...)]` must be placed AFTER `#![deny(warnings)]` so it overrides deny
        let deny_idx = reparsed
            .attrs
            .iter()
            .position(|a| a.path().is_ident("deny"))
            .unwrap();
        let allow_idx = reparsed
            .attrs
            .iter()
            .position(|a| a.path().is_ident("allow"))
            .unwrap();
        assert!(allow_idx > deny_idx);

        let allowed = collect_inner_lint_names(&reparsed.attrs, "allow", false);
        // Forbidden via `unused` group
        assert!(!allowed.contains("dead_code"));
        assert!(!allowed.contains("unused_parens"));
        assert!(!allowed.contains("unused_braces"));
        // Forbidden via `cfg_attr(..., forbid(non_snake_case))`
        assert!(!allowed.contains("non_snake_case"));
        assert!(allowed.contains("non_camel_case_types"));
        assert!(allowed.contains("non_upper_case_globals"));
    }

    #[test]
    fn test_codegen_forbid_warnings_and_deduplicate_already_allowed() {
        let forbid_warnings_src = r#"
#![forbid(warnings)]
fn main() {}
"#;
        let ast = syn::parse_file(forbid_warnings_src).unwrap();
        let code = generate_rust_code(&ast);
        assert!(!code.contains("#![allow("));

        let all_allowed_src = r#"
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals, unused_parens, unused_braces, dead_code, unused_variables, unused_mut, unused_assignments, unreachable_code, clippy::all)]
fn main() {}
"#;
        let ast2 = syn::parse_file(all_allowed_src).unwrap();
        let code2 = generate_rust_code(&ast2);
        let reparsed = syn::parse_file(&code2).unwrap();
        let allow_count = reparsed
            .attrs
            .iter()
            .filter(|a| a.path().is_ident("allow"))
            .count();
        assert_eq!(allow_count, 1, "should not inject duplicate allow header");
    }

    #[test]
    fn test_codegen_is_idempotent() {
        let src = r#"
#[obf(flatten)]
/// Secret doc
fn demo(x: f64) -> bool {
    (0. ..=1.).contains(&x)
}
"#;
        let ast1 = syn::parse_file(src).unwrap();
        let out1 = generate(&ast1, &CodegenOptions::default()).unwrap();
        let ast2 = syn::parse_file(&out1.code).unwrap();
        let out2 = generate(&ast2, &CodegenOptions::default()).unwrap();
        assert_eq!(out1.code, out2.code);
        assert_eq!(out1.printer, out2.printer);
    }

    #[test]
    fn test_empty_semicolon_stays_pretty_printed() {
        let src = r#"
fn with_empty_stmt() {
    ;
    let x = 1;
    let _ = x;
}
"#;
        let ast = syn::parse_file(src).unwrap();
        assert!(!has_verbatim_items(&ast));
        let res = generate(&ast, &CodegenOptions::default()).unwrap();
        assert_eq!(res.printer, Printer::Pretty);
        assert!(syn::parse_file(&res.code).is_ok());
    }

    #[test]
    fn test_verbatim_detector_covers_expr_type_pat() {
        let expr_verbatim = syn::File {
            shebang: None,
            attrs: Vec::new(),
            items: vec![syn::Item::Fn(syn::ItemFn {
                attrs: Vec::new(),
                vis: syn::Visibility::Inherited,
                sig: syn::parse_quote!(fn f()),
                block: Box::new(syn::Block {
                    brace_token: Default::default(),
                    stmts: vec![syn::Stmt::Expr(
                        syn::Expr::Verbatim(quote::quote!(1 + 2)),
                        None,
                    )],
                }),
            })],
        };
        assert!(has_verbatim_items(&expr_verbatim));
        let res = generate(&expr_verbatim, &CodegenOptions::default()).unwrap();
        assert_eq!(res.printer, Printer::ItemFallback);
        assert!(syn::parse_file(&res.code).is_ok());

        let type_verbatim = syn::File {
            shebang: None,
            attrs: Vec::new(),
            items: vec![syn::Item::Type(syn::ItemType {
                attrs: Vec::new(),
                vis: syn::Visibility::Inherited,
                type_token: Default::default(),
                ident: quote::format_ident!("Alias"),
                generics: Default::default(),
                eq_token: Default::default(),
                ty: Box::new(syn::Type::Verbatim(quote::quote!(i32))),
                semi_token: Default::default(),
            })],
        };
        assert!(has_verbatim_items(&type_verbatim));

        let pat_verbatim = syn::File {
            shebang: None,
            attrs: Vec::new(),
            items: vec![syn::Item::Fn(syn::ItemFn {
                attrs: Vec::new(),
                vis: syn::Visibility::Inherited,
                sig: syn::parse_quote!(fn g()),
                block: Box::new(syn::Block {
                    brace_token: Default::default(),
                    stmts: vec![syn::Stmt::Local(syn::Local {
                        attrs: Vec::new(),
                        let_token: Default::default(),
                        pat: syn::Pat::Verbatim(quote::quote!(_x)),
                        init: None,
                        semi_token: Default::default(),
                    })],
                }),
            })],
        };
        assert!(has_verbatim_items(&pat_verbatim));
    }

    #[test]
    fn test_remaining_obf_detector_reports_error_and_display() {
        let src = r#"
#[obf(a)]
#[cfg_attr(true, obf(b))]
fn f() {}
"#;
        let ast = syn::parse_file(src).unwrap();
        let err = verify_no_remaining_obf_attrs(&ast).unwrap_err();
        assert_eq!(err, CodegenError::RemainingObfAttr { count: 2 });
        assert!(err.to_string().contains("2 `#[obf]` attribute(s)"));
    }

    #[test]
    fn test_quote_file_with_shebang_preserves_shebang() {
        let ast = syn::parse_file("#!/usr/bin/env rust-script\nfn main() {}\n").unwrap();
        let quoted = quote_file_with_shebang(&ast);
        assert!(quoted.starts_with("#!/usr/bin/env rust-script\n"));
        assert!(syn::parse_file(&quoted).is_ok());
    }

    #[test]
    fn test_preserve_obf_attrs_keeps_cfg_attr_and_nested_obf_for_intermediate_passes() {
        let src = r#"
#[obf(virtualize)]
#[cfg_attr(not(debug_assertions), obf(virtualize))]
#[cfg_attr(feature = "a", cfg_attr(feature = "b", obf(skip)))]
fn work() -> i32 { 1 }
"#;
        let ast = syn::parse_file(src).unwrap();
        let preserved = generate(
            &ast,
            &CodegenOptions::new()
                .with_strip_docs(false)
                .with_emit_allow_header(false)
                .with_preserve_obf_attrs(true),
        )
        .unwrap();
        assert!(preserved.code.contains("#[obf(virtualize)]"));
        assert!(preserved.code.contains("obf(virtualize)"));
        assert!(preserved.code.contains("obf(skip)"));

        let stripped = generate(
            &syn::parse_file(&preserved.code).unwrap(),
            &CodegenOptions::default(),
        )
        .unwrap();
        assert!(!stripped.code.contains("obf("));
    }

    #[test]
    fn test_codegen_allows_unused_and_clippy_by_default_and_strips_forbidden_item_allows() {
        let default_ast = syn::parse_file("fn f() {}\n").unwrap();
        let default_out = generate(&default_ast, &CodegenOptions::default()).unwrap();
        let default_reparsed = syn::parse_file(&default_out.code).unwrap();
        let allowed = collect_inner_lint_names(&default_reparsed.attrs, "allow", false);
        for lint in [
            "unused_variables",
            "unused_mut",
            "unused_assignments",
            "unreachable_code",
            "clippy::all",
        ] {
            assert!(allowed.contains(lint), "expected {lint} in {allowed:?}");
        }

        // Forbidding a specific clippy lint skips `clippy::all`
        let clippy_forbid = syn::parse_file("fn g() {}\n").unwrap();
        let clippy_out = generate(
            &clippy_forbid,
            &CodegenOptions::default()
                .with_crate_forbidden_lints(HashSet::from(["clippy::unwrap_used".to_string()])),
        )
        .unwrap();
        let clippy_allowed = collect_inner_lint_names(
            &syn::parse_file(&clippy_out.code).unwrap().attrs,
            "allow",
            false,
        );
        assert!(!clippy_allowed.contains("clippy::all"));

        // Forbidding dead_code / unreachable_code strips pass-injected item #[allow(...)]
        let src = r#"
#![forbid(dead_code, unreachable_code)]
#[allow(dead_code, non_upper_case_globals)]
static VAL: i32 = 1;
#[allow(unreachable_code)]
fn helper() {}
"#;
        let ast = syn::parse_file(src).unwrap();
        let res = generate(&ast, &CodegenOptions::default()).unwrap();
        assert!(!res.code.contains("allow(dead_code"));
        assert!(!res.code.contains("allow(unreachable_code"));
        assert!(res.code.contains("allow(non_upper_case_globals)"));
    }

    #[test]
    fn test_codegen_strips_obf_docs_and_normalizes_floats_inside_macros_and_detects_remaining() {
        let src = r#"
macro_rules! make_fn {
    ($(#[$meta:meta])* $name:ident) => {
        #[doc = "secret macro doc"]
        #[obf(skip)]
        $(#[$meta])*
        pub fn $name() -> bool {
            let x = 1.0_f64;
            matches!(x, 0. ..=1.)
        }
    };
}

thread_local! {
    #[obf(skip)]
    static SECRET_SLOT: u32 = 1;
}

make_fn!(sample);
"#;
        let ast = syn::parse_file(src).unwrap();
        assert!(
            matches!(
                verify_no_remaining_obf_attrs(&ast),
                Err(CodegenError::RemainingObfAttr { count: 2 })
            ),
            "RemainingObfDetector must count `#[obf(...)]` inside macros"
        );

        let generated = generate(&ast, &CodegenOptions::default()).unwrap();
        assert!(
            !generated.code.contains("obf("),
            "must strip `#[obf(...)]` inside all macros:\n{}",
            generated.code
        );
        assert!(
            !generated.code.contains("secret macro doc"),
            "must strip `#[doc = ...]` inside macro_rules!:\n{}",
            generated.code
        );
        assert!(
            generated.code.contains("0.0") && generated.code.contains("1.0"),
            "must normalize trailing-dot float literals in macros:\n{}",
            generated.code
        );
        assert!(
            generated.code.contains("$name") && generated.code.contains("$meta"),
            "must preserve macro metavariable fragments:\n{}",
            generated.code
        );
    }

    #[test]
    fn test_normalizes_trailing_dot_floats_even_when_preserving_attrs_and_docs() {
        let src = r#"
/// Preserved doc comment
#[obf(skip)]
pub fn in_unit(x: f64) -> bool {
    let _ = (0., 1.);
    matches!(x, 0. ..= 1.)
}
"#;
        let ast = syn::parse_file(src).unwrap();
        let opts = CodegenOptions {
            preserve_obf_attrs: true,
            strip_docs: false,
            emit_allow_header: false,
            ..Default::default()
        };
        let generated = generate(&ast, &opts).unwrap();
        assert!(
            generated.code.contains("0.0") && generated.code.contains("1.0"),
            "trailing-dot floats must be normalized even with preserve_obf_attrs=true:\n{}",
            generated.code
        );
        assert!(
            generated.code.contains("obf(skip)")
                && generated.code.contains("Preserved doc comment"),
            "must keep #[obf(skip)] and docs when preserve_obf_attrs=true, strip_docs=false:\n{}",
            generated.code
        );
    }
}
