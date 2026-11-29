use obf_config::ObfConfig;
use obf_parser::{has_obf_flag, is_test_ctx_attrs};
use proc_macro2::Span;
use rand::Rng;
use std::collections::{HashMap, HashSet};
use syn::visit::{self, Visit};
use syn::visit_mut::{self, VisitMut};
use syn::{
    Attribute, Expr, GenericArgument, Item, ItemConst, ItemFn, ItemStatic, Lit, Member, Pat,
    PathArguments, Type, UseTree, Visibility,
};

const LOCK_PREFIXES: &[&str] = &[
    "INIT_SLOT",
    "TABLE_CELL",
    "CACHE_CELL",
    "STATE_SLOT",
    "ENTRY_CELL",
];

const GETTER_VERBS: &[&str] = &["load", "read", "fetch", "get", "resolve"];
const GETTER_NOUNS: &[&str] = &["table", "entries", "items", "slice", "config"];

/// Rewrites eligible private top-level `const` and `static` items containing string literals
/// into `OnceLock`-backed lazy getters so `StringVisitor` can encrypt their literals.
pub(crate) fn lift_eligible_consts_and_statics(
    file: &mut syn::File,
    cfg: &ObfConfig,
    symbols: &mut obf_parser::SymbolTable,
    rng: &mut impl Rng,
) {
    if !cfg.strings.enabled || cfg.strings.min_length == usize::MAX {
        return;
    }

    let (unsafe_idents, has_opaque_external_scope) = collect_unsafe_const_idents(file);
    if has_opaque_external_scope {
        return;
    }
    let min_len = cfg.strings.min_length;
    let stealth = cfg.rename.stealth_names;

    let mut used_names: HashSet<String> = symbols.protected_names.clone();
    used_names.extend(symbols.symbols.keys().cloned());
    for item in &file.items {
        match item {
            Item::Fn(f) => {
                used_names.insert(f.sig.ident.to_string());
            }
            Item::Const(c) => {
                used_names.insert(c.ident.to_string());
            }
            Item::Static(s) => {
                used_names.insert(s.ident.to_string());
            }
            Item::Struct(s) => {
                used_names.insert(s.ident.to_string());
            }
            Item::Enum(e) => {
                used_names.insert(e.ident.to_string());
            }
            Item::Type(t) => {
                used_names.insert(t.ident.to_string());
            }
            _ => {}
        }
    }

    let mut replacements: HashMap<String, String> = HashMap::new();
    let mut new_items: Vec<Item> = Vec::with_capacity(file.items.len());

    for item in std::mem::take(&mut file.items) {
        match item {
            Item::Const(ic) if is_eligible_const(&ic, &unsafe_idents, min_len) => {
                let ident_str = ic.ident.to_string();
                let (lock_name, getter_name) =
                    gen_lift_names(&ident_str, stealth, &mut used_names, rng);
                let static_ty = inject_static_lifetime(&ic.ty);
                let init_expr = (*ic.expr).clone();

                if let Ok((lock_item, getter_item)) =
                    build_oncelock_items(&lock_name, &getter_name, &static_ty, &init_expr)
                {
                    symbols.protected_names.insert(lock_name);
                    symbols.protected_names.insert(getter_name.clone());
                    symbols.no_shield_coupling_items.insert(getter_name.clone());
                    replacements.insert(ident_str, getter_name);
                    new_items.push(lock_item);
                    new_items.push(getter_item);
                } else {
                    new_items.push(Item::Const(ic));
                }
            }
            Item::Static(is) if is_eligible_static(&is, &unsafe_idents, min_len) => {
                let ident_str = is.ident.to_string();
                let (lock_name, getter_name) =
                    gen_lift_names(&ident_str, stealth, &mut used_names, rng);
                let static_ty = inject_static_lifetime(&is.ty);
                let init_expr = (*is.expr).clone();

                if let Ok((lock_item, getter_item)) =
                    build_oncelock_items(&lock_name, &getter_name, &static_ty, &init_expr)
                {
                    symbols.protected_names.insert(lock_name);
                    symbols.protected_names.insert(getter_name.clone());
                    symbols.no_shield_coupling_items.insert(getter_name.clone());
                    replacements.insert(ident_str, getter_name);
                    new_items.push(lock_item);
                    new_items.push(getter_item);
                } else {
                    new_items.push(Item::Static(is));
                }
            }
            other => new_items.push(other),
        }
    }

    file.items = new_items;

    if !replacements.is_empty() {
        let mut rewriter = ConstRefRewriter {
            replacements: &replacements,
            in_const_ctx: false,
            in_fn_depth: 0,
        };
        rewriter.visit_file_mut(file);
    }
}

fn gen_lift_names(
    orig: &str,
    stealth: bool,
    used: &mut HashSet<String>,
    rng: &mut impl Rng,
) -> (String, String) {
    loop {
        let tag: u16 = rng.gen();
        let (lock_name, getter_name) = if stealth {
            let lp = LOCK_PREFIXES[rng.gen_range(0..LOCK_PREFIXES.len())];
            let v = GETTER_VERBS[rng.gen_range(0..GETTER_VERBS.len())];
            let n = GETTER_NOUNS[rng.gen_range(0..GETTER_NOUNS.len())];
            (format!("{lp}_{tag:04x}"), format!("{v}_{n}_{tag:04x}"))
        } else {
            (
                format!("__OBF_CONST_LOCK_{orig}_{tag:04x}"),
                format!("__obf_const_get_{orig}_{tag:04x}"),
            )
        };
        if lock_name != getter_name && !used.contains(&lock_name) && !used.contains(&getter_name) {
            used.insert(lock_name.clone());
            used.insert(getter_name.clone());
            return (lock_name, getter_name);
        }
    }
}

fn build_oncelock_items(
    lock_name: &str,
    getter_name: &str,
    ty: &Type,
    init_expr: &Expr,
) -> Result<(Item, Item), syn::Error> {
    let lock_ident = syn::Ident::new(lock_name, Span::call_site());
    let getter_ident = syn::Ident::new(getter_name, Span::call_site());

    let lock_item: Item = syn::parse2(quote::quote! {
        #[allow(dead_code, non_upper_case_globals)]
        static #lock_ident: ::std::sync::OnceLock<#ty> = ::std::sync::OnceLock::new();
    })?;

    let getter_item: Item = syn::parse2(quote::quote! {
        #[allow(dead_code)]
        #[inline(never)]
        fn #getter_ident() -> &'static #ty {
            #lock_ident.get_or_init(|| #init_expr)
        }
    })?;

    Ok((lock_item, getter_item))
}

fn has_cfg_attr(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
}

fn has_linker_or_abi_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        let path = a.path();
        path.is_ident("no_mangle")
            || path.is_ident("export_name")
            || path.is_ident("link_section")
            || path.is_ident("used")
            || path.is_ident("thread_local")
            || path.is_ident("unsafe")
    })
}

fn is_eligible_const(ic: &ItemConst, unsafe_idents: &HashSet<String>, min_len: usize) -> bool {
    matches!(ic.vis, Visibility::Inherited)
        && !has_obf_flag(&ic.attrs, "skip")
        && !has_cfg_attr(&ic.attrs)
        && !unsafe_idents.contains(&ic.ident.to_string())
        && is_copy_sync_const_type(&ic.ty)
        && expr_has_encryptable_str(&ic.expr, min_len)
        && !expr_has_macro(&ic.expr)
}

fn is_eligible_static(is: &ItemStatic, unsafe_idents: &HashSet<String>, min_len: usize) -> bool {
    matches!(is.vis, Visibility::Inherited)
        && matches!(is.mutability, syn::StaticMutability::None)
        && !has_obf_flag(&is.attrs, "skip")
        && !has_cfg_attr(&is.attrs)
        && !has_linker_or_abi_attr(&is.attrs)
        && !unsafe_idents.contains(&is.ident.to_string())
        && is_copy_sync_const_type(&is.ty)
        && expr_has_encryptable_str(&is.expr, min_len)
        && !expr_has_macro(&is.expr)
}

/// Returns true only for types guaranteed to be `Copy + Send + Sync + 'static` after lifetime injection
/// and whose initializer won't take a reference to a non-const temporary after `OnceLock` lifting.
fn is_copy_sync_const_type(ty: &Type) -> bool {
    match ty {
        Type::Reference(tr) => {
            if tr.mutability.is_some() {
                return false;
            }
            matches!(
                &*tr.elem,
                Type::Path(tp) if tp.qself.is_none() && tp.path.is_ident("str")
            )
        }
        Type::Array(ta) => is_copy_sync_const_type(&ta.elem),
        Type::Tuple(tt) => tt.elems.iter().all(is_copy_sync_const_type),
        Type::Paren(tp) => is_copy_sync_const_type(&tp.elem),
        Type::Group(tg) => is_copy_sync_const_type(&tg.elem),
        Type::Path(tp) => is_primitive_or_option_copy_path(tp),
        _ => false,
    }
}

fn is_primitive_or_option_copy_path(tp: &syn::TypePath) -> bool {
    if tp.qself.is_some() {
        return false;
    }
    let Some(last) = tp.path.segments.last() else {
        return false;
    };
    let name = last.ident.to_string();
    if tp.path.segments.len() == 1 && is_primitive_name(&name) {
        return true;
    }
    if name == "Option" {
        if let PathArguments::AngleBracketed(ab) = &last.arguments {
            if ab.args.len() == 1 {
                if let GenericArgument::Type(inner) = &ab.args[0] {
                    return is_copy_sync_const_type(inner);
                }
            }
        }
    }
    false
}

fn is_primitive_name(name: &str) -> bool {
    matches!(
        name,
        "bool"
            | "char"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
    )
}

fn inject_static_lifetime(ty: &Type) -> Type {
    let mut cloned = ty.clone();
    inject_static_lifetime_mut(&mut cloned);
    cloned
}

fn inject_static_lifetime_mut(ty: &mut Type) {
    match ty {
        Type::Reference(tr) => {
            if tr.lifetime.is_none() {
                tr.lifetime = Some(syn::Lifetime::new("'static", Span::call_site()));
            }
            inject_static_lifetime_mut(&mut tr.elem);
        }
        Type::Slice(ts) => inject_static_lifetime_mut(&mut ts.elem),
        Type::Array(ta) => inject_static_lifetime_mut(&mut ta.elem),
        Type::Tuple(tt) => {
            for elem in &mut tt.elems {
                inject_static_lifetime_mut(elem);
            }
        }
        Type::Paren(tp) => inject_static_lifetime_mut(&mut tp.elem),
        Type::Group(tg) => inject_static_lifetime_mut(&mut tg.elem),
        Type::Path(tp) => {
            for seg in &mut tp.path.segments {
                if let PathArguments::AngleBracketed(ab) = &mut seg.arguments {
                    for arg in &mut ab.args {
                        if let GenericArgument::Type(inner) = arg {
                            inject_static_lifetime_mut(inner);
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

struct StrCheck {
    min_len: usize,
    found_str: bool,
    found_macro: bool,
}

impl<'ast> Visit<'ast> for StrCheck {
    fn visit_expr_lit(&mut self, node: &'ast syn::ExprLit) {
        if let Lit::Str(ls) = &node.lit {
            if ls.value().len() >= self.min_len {
                self.found_str = true;
            }
        }
    }

    fn visit_macro(&mut self, _node: &'ast syn::Macro) {
        self.found_macro = true;
    }
}

fn expr_has_encryptable_str(expr: &Expr, min_len: usize) -> bool {
    let mut chk = StrCheck {
        min_len,
        found_str: false,
        found_macro: false,
    };
    chk.visit_expr(expr);
    chk.found_str
}

fn expr_has_macro(expr: &Expr) -> bool {
    let mut chk = StrCheck {
        min_len: usize::MAX,
        found_str: false,
        found_macro: false,
    };
    chk.visit_expr(expr);
    chk.found_macro
}

/// Collects identifiers that must NOT be lifted because they are used in const contexts,
/// patterns, macros, `use` imports, qualified paths, `#[cfg(test)]` items, inline submodules,
/// or shadowed by local bindings. Also detects opaque external scopes (e.g. `mod sub;` or
/// `include!(...)`) that may reference private parent consts via `super::` or glob imports.
struct UnsafeConstCollector {
    unsafe_idents: HashSet<String>,
    has_opaque_external_scope: bool,
    in_const_depth: usize,
    in_pat_depth: usize,
    in_fn_depth: usize,
}

impl UnsafeConstCollector {
    fn mark_path_idents(&mut self, path: &syn::Path) {
        if let Some(first) = path.segments.first() {
            self.unsafe_idents.insert(first.ident.to_string());
        }
        if let Some(last) = path.segments.last() {
            self.unsafe_idents.insert(last.ident.to_string());
        }
    }
}

fn use_tree_has_glob(tree: &UseTree) -> bool {
    match tree {
        UseTree::Glob(_) => true,
        UseTree::Path(p) => use_tree_has_glob(&p.tree),
        UseTree::Group(g) => g.items.iter().any(use_tree_has_glob),
        UseTree::Name(_) | UseTree::Rename(_) => false,
    }
}

fn collect_use_tree_idents(tree: &UseTree, out: &mut HashSet<String>) {
    match tree {
        UseTree::Name(n) => {
            out.insert(n.ident.to_string());
        }
        UseTree::Rename(r) => {
            out.insert(r.ident.to_string());
        }
        UseTree::Path(p) => {
            collect_use_tree_idents(&p.tree, out);
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree_idents(item, out);
            }
        }
        UseTree::Glob(_) => {}
    }
}

impl<'ast> Visit<'ast> for UnsafeConstCollector {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if node.content.is_some() {
            // Inline submodules can reference parent consts via `super::` or `use super::*`.
            self.in_const_depth += 1;
            visit::visit_item_mod(self, node);
            self.in_const_depth -= 1;
        } else {
            // External submodule file (`mod sub;`) is outside this `syn::File` and may
            // import or access any private parent const/static via `super::CONST` or `use super::*`.
            self.has_opaque_external_scope = true;
        }
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if !matches!(node.vis, Visibility::Inherited) && use_tree_has_glob(&node.tree) {
            self.has_opaque_external_scope = true;
        }
        collect_use_tree_idents(&node.tree, &mut self.unsafe_idents);
        visit::visit_item_use(self, node);
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        if self.in_fn_depth > 0 {
            self.unsafe_idents.insert(node.ident.to_string());
        }
        self.in_const_depth += 1;
        visit::visit_expr(self, &node.expr);
        visit::visit_type(self, &node.ty);
        self.in_const_depth -= 1;
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if self.in_fn_depth > 0 {
            self.unsafe_idents.insert(node.ident.to_string());
        }
        self.in_const_depth += 1;
        visit::visit_expr(self, &node.expr);
        visit::visit_type(self, &node.ty);
        self.in_const_depth -= 1;
    }

    fn visit_generic_param(&mut self, node: &'ast syn::GenericParam) {
        if let syn::GenericParam::Const(cp) = node {
            self.unsafe_idents.insert(cp.ident.to_string());
        }
        visit::visit_generic_param(self, node);
    }

    fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
        self.in_const_depth += 1;
        visit::visit_impl_item_const(self, node);
        self.in_const_depth -= 1;
    }

    fn visit_trait_item_const(&mut self, node: &'ast syn::TraitItemConst) {
        self.in_const_depth += 1;
        visit::visit_trait_item_const(self, node);
        self.in_const_depth -= 1;
    }

    fn visit_variant(&mut self, node: &'ast syn::Variant) {
        if node.discriminant.is_some() {
            self.in_const_depth += 1;
            visit::visit_variant(self, node);
            self.in_const_depth -= 1;
        } else {
            visit::visit_variant(self, node);
        }
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let is_test_or_skip =
            is_test_ctx_attrs(&node.attrs) || obf_parser::has_obf_flag(&node.attrs, "skip");
        if is_test_or_skip {
            self.in_const_depth += 1;
        }
        visit::visit_item_impl(self, node);
        if is_test_or_skip {
            self.in_const_depth -= 1;
        }
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let is_const_or_test = node.sig.constness.is_some()
            || is_test_ctx_attrs(&node.attrs)
            || obf_parser::has_obf_flag(&node.attrs, "skip");
        if is_const_or_test {
            self.in_const_depth += 1;
        }
        self.in_fn_depth += 1;
        visit::visit_item_fn(self, node);
        self.in_fn_depth -= 1;
        if is_const_or_test {
            self.in_const_depth -= 1;
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let is_const_or_test = node.sig.constness.is_some()
            || is_test_ctx_attrs(&node.attrs)
            || obf_parser::has_obf_flag(&node.attrs, "skip");
        if is_const_or_test {
            self.in_const_depth += 1;
        }
        self.in_fn_depth += 1;
        visit::visit_impl_item_fn(self, node);
        self.in_fn_depth -= 1;
        if is_const_or_test {
            self.in_const_depth -= 1;
        }
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        let is_const_or_test = node.sig.constness.is_some()
            || is_test_ctx_attrs(&node.attrs)
            || obf_parser::has_obf_flag(&node.attrs, "skip");
        if is_const_or_test {
            self.in_const_depth += 1;
        }
        self.in_fn_depth += 1;
        visit::visit_trait_item_fn(self, node);
        self.in_fn_depth -= 1;
        if is_const_or_test {
            self.in_const_depth -= 1;
        }
    }

    fn visit_expr_const(&mut self, node: &'ast syn::ExprConst) {
        self.in_const_depth += 1;
        visit::visit_expr_const(self, node);
        self.in_const_depth -= 1;
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        self.in_const_depth += 1;
        if let syn::Meta::List(ml) = &node.meta {
            collect_macro_idents(ml.tokens.clone(), &mut self.unsafe_idents);
        }
        visit::visit_attribute(self, node);
        self.in_const_depth -= 1;
    }

    fn visit_expr_repeat(&mut self, node: &'ast syn::ExprRepeat) {
        visit::visit_expr(self, &node.expr);
        self.in_const_depth += 1;
        visit::visit_expr(self, &node.len);
        self.in_const_depth -= 1;
    }

    fn visit_type_array(&mut self, node: &'ast syn::TypeArray) {
        self.in_const_depth += 1;
        visit::visit_expr(self, &node.len);
        self.in_const_depth -= 1;
        visit::visit_type(self, &node.elem);
    }

    fn visit_generic_argument(&mut self, node: &'ast GenericArgument) {
        if matches!(node, GenericArgument::Const(_)) {
            self.in_const_depth += 1;
            visit::visit_generic_argument(self, node);
            self.in_const_depth -= 1;
        } else {
            visit::visit_generic_argument(self, node);
        }
    }

    fn visit_field_value(&mut self, node: &'ast syn::FieldValue) {
        if node.colon_token.is_none() {
            if let Member::Named(id) = &node.member {
                self.unsafe_idents.insert(id.to_string());
            }
        }
        visit::visit_field_value(self, node);
    }

    fn visit_pat(&mut self, node: &'ast Pat) {
        self.in_pat_depth += 1;
        if let Pat::Ident(pi) = node {
            if self.in_fn_depth > 0 {
                // Local binding or pattern matching with this ident — avoid shadowing/pattern conflicts.
                self.unsafe_idents.insert(pi.ident.to_string());
            }
        } else if let Pat::Path(pp) = node {
            self.mark_path_idents(&pp.path);
        }
        visit::visit_pat(self, node);
        self.in_pat_depth -= 1;
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if node.qself.is_some() || node.path.segments.len() > 1 {
            // Qualified/multi-segment paths (`self::X`, `super::X`, `crate::...::X`) are not
            // rewritten by `ConstRefRewriter`; keep the target const definition intact.
            if let Some(last) = node.path.segments.last() {
                self.unsafe_idents.insert(last.ident.to_string());
            }
        } else if self.in_const_depth > 0 || self.in_pat_depth > 0 || self.in_fn_depth == 0 {
            self.mark_path_idents(&node.path);
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if node
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "include")
        {
            self.has_opaque_external_scope = true;
        }
        // Conservatively mark idents mentioned in macro tokens or `{IDENT}` format captures.
        collect_macro_idents(node.tokens.clone(), &mut self.unsafe_idents);
        visit::visit_macro(self, node);
    }
}

fn collect_macro_idents(stream: proc_macro2::TokenStream, out: &mut HashSet<String>) {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Ident(id) => {
                out.insert(id.to_string());
            }
            proc_macro2::TokenTree::Group(g) => {
                collect_macro_idents(g.stream(), out);
            }
            proc_macro2::TokenTree::Literal(lit) => {
                let raw = lit.to_string();
                let mut rest = raw.as_str();
                while let Some(open) = rest.find('{') {
                    let after = &rest[open + 1..];
                    if let Some(stripped) = after.strip_prefix('{') {
                        rest = stripped;
                        continue;
                    }
                    let ident_len = after
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        .count();
                    if ident_len > 0 {
                        let candidate = &after[..ident_len];
                        let next_byte = after.as_bytes().get(ident_len).copied();
                        if matches!(next_byte, Some(b'}' | b':')) {
                            out.insert(candidate.to_string());
                        }
                    }
                    rest = after;
                }
            }
            proc_macro2::TokenTree::Punct(_) => {}
        }
    }
}

fn collect_unsafe_const_idents(file: &syn::File) -> (HashSet<String>, bool) {
    let mut collector = UnsafeConstCollector {
        unsafe_idents: HashSet::new(),
        has_opaque_external_scope: false,
        in_const_depth: 0,
        in_pat_depth: 0,
        in_fn_depth: 0,
    };
    collector.visit_file(file);
    (collector.unsafe_idents, collector.has_opaque_external_scope)
}

struct ConstRefRewriter<'a> {
    replacements: &'a HashMap<String, String>,
    in_const_ctx: bool,
    in_fn_depth: usize,
}

impl<'a> VisitMut for ConstRefRewriter<'a> {
    fn visit_item_mod_mut(&mut self, _node: &mut syn::ItemMod) {}

    fn visit_attribute_mut(&mut self, _node: &mut syn::Attribute) {}

    fn visit_type_array_mut(&mut self, node: &mut syn::TypeArray) {
        syn::visit_mut::visit_type_mut(self, &mut node.elem);
    }

    fn visit_expr_repeat_mut(&mut self, node: &mut syn::ExprRepeat) {
        syn::visit_mut::visit_expr_mut(self, &mut node.expr);
    }

    fn visit_generic_argument_mut(&mut self, node: &mut syn::GenericArgument) {
        if !matches!(node, syn::GenericArgument::Const(_)) {
            syn::visit_mut::visit_generic_argument_mut(self, node);
        }
    }

    fn visit_item_const_mut(&mut self, node: &mut ItemConst) {
        let prev = self.in_const_ctx;
        self.in_const_ctx = true;
        visit_mut::visit_item_const_mut(self, node);
        self.in_const_ctx = prev;
    }

    fn visit_item_static_mut(&mut self, node: &mut ItemStatic) {
        let prev = self.in_const_ctx;
        self.in_const_ctx = true;
        visit_mut::visit_item_static_mut(self, node);
        self.in_const_ctx = prev;
    }

    fn visit_impl_item_const_mut(&mut self, node: &mut syn::ImplItemConst) {
        let prev = self.in_const_ctx;
        self.in_const_ctx = true;
        visit_mut::visit_impl_item_const_mut(self, node);
        self.in_const_ctx = prev;
    }

    fn visit_trait_item_const_mut(&mut self, node: &mut syn::TraitItemConst) {
        let prev = self.in_const_ctx;
        self.in_const_ctx = true;
        visit_mut::visit_trait_item_const_mut(self, node);
        self.in_const_ctx = prev;
    }

    fn visit_expr_const_mut(&mut self, node: &mut syn::ExprConst) {
        let prev = self.in_const_ctx;
        self.in_const_ctx = true;
        visit_mut::visit_expr_const_mut(self, node);
        self.in_const_ctx = prev;
    }

    fn visit_item_impl_mut(&mut self, node: &mut syn::ItemImpl) {
        if is_test_ctx_attrs(&node.attrs) || obf_parser::has_obf_flag(&node.attrs, "skip") {
            return;
        }
        visit_mut::visit_item_impl_mut(self, node);
    }

    fn visit_item_fn_mut(&mut self, node: &mut ItemFn) {
        if node.sig.constness.is_some()
            || is_test_ctx_attrs(&node.attrs)
            || obf_parser::has_obf_flag(&node.attrs, "skip")
        {
            return;
        }
        self.in_fn_depth += 1;
        visit_mut::visit_item_fn_mut(self, node);
        self.in_fn_depth -= 1;
    }

    fn visit_impl_item_fn_mut(&mut self, node: &mut syn::ImplItemFn) {
        if node.sig.constness.is_some()
            || is_test_ctx_attrs(&node.attrs)
            || obf_parser::has_obf_flag(&node.attrs, "skip")
        {
            return;
        }
        self.in_fn_depth += 1;
        visit_mut::visit_impl_item_fn_mut(self, node);
        self.in_fn_depth -= 1;
    }

    fn visit_trait_item_fn_mut(&mut self, node: &mut syn::TraitItemFn) {
        if node.sig.constness.is_some()
            || is_test_ctx_attrs(&node.attrs)
            || obf_parser::has_obf_flag(&node.attrs, "skip")
        {
            return;
        }
        self.in_fn_depth += 1;
        visit_mut::visit_trait_item_fn_mut(self, node);
        self.in_fn_depth -= 1;
    }

    fn visit_expr_mut(&mut self, expr: &mut Expr) {
        if !self.in_const_ctx && self.in_fn_depth > 0 {
            if let Expr::Path(ep) = expr {
                if ep.qself.is_none() && ep.path.segments.len() == 1 {
                    let ident_str = ep.path.segments[0].ident.to_string();
                    if let Some(getter_name) = self.replacements.get(&ident_str) {
                        let getter_ident =
                            syn::Ident::new(getter_name, ep.path.segments[0].ident.span());
                        if let Ok(rewritten) = syn::parse2::<Expr>(quote::quote! {
                            (*#getter_ident())
                        }) {
                            *expr = rewritten;
                            return;
                        }
                    }
                }
            }
        }
        visit_mut::visit_expr_mut(self, expr);
    }
}
