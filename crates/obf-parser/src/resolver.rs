use crate::ast_utils::{has_obf_flag, has_protecting_attr, is_vis_protected};
use crate::guard_contract::is_test_ctx_attrs;
use crate::symbol_table::SymbolTable;
use obf_config::RenameScope;
use obf_mapping::SymbolKind;
use std::collections::HashSet;
use syn::visit::{self, Visit};
use syn::{Attribute, Fields, FnArg, ForeignItem, GenericParam, ImplItem, ImplItemFn, Item, Pat};

struct SymbolResolverVisitor {
    table: SymbolTable,
    scope: RenameScope,
    in_protected_scope: bool,
    in_inline_mod: bool,
    in_crate_internal_mod: bool,
    has_child_modules: bool,
    has_file_glob_import: bool,
    has_test_mod_glob_import: bool,
    pub_reexported_mods: HashSet<String>,
    pub_reexported_items: HashSet<String>,
    pub_api_referenced_types: HashSet<String>,
    local_type_names: HashSet<String>,
    called_free_fns: HashSet<String>,
    referenced_single_paths: HashSet<String>,
    test_mod_referenced_paths: HashSet<String>,
    inline_mod_names: HashSet<String>,
    external_mod_names: HashSet<String>,
    imported_paths: HashSet<String>,
    declared_fields: HashSet<String>,
    accessed_fields: HashSet<String>,
    accessed_struct_fields: Vec<(String, usize, Vec<String>)>,
    qualified_path_tails: Vec<(String, Vec<String>)>,
    external_value_vars: HashSet<String>,
}

fn collect_pat_bound_idents(pat: &Pat, out: &mut Vec<String>) {
    match pat {
        Pat::Ident(pi) => {
            out.push(pi.ident.to_string());
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_bound_idents(sub, out);
            }
        }
        Pat::Type(pt) => collect_pat_bound_idents(&pt.pat, out),
        Pat::Tuple(t) => {
            for e in &t.elems {
                collect_pat_bound_idents(e, out);
            }
        }
        Pat::TupleStruct(ts) => {
            for e in &ts.elems {
                collect_pat_bound_idents(e, out);
            }
        }
        Pat::Struct(ps) => {
            for fp in &ps.fields {
                collect_pat_bound_idents(&fp.pat, out);
            }
        }
        Pat::Reference(pr) => collect_pat_bound_idents(&pr.pat, out),
        Pat::Slice(ps) => {
            for e in &ps.elems {
                collect_pat_bound_idents(e, out);
            }
        }
        Pat::Or(po) => {
            for case in &po.cases {
                collect_pat_bound_idents(case, out);
            }
        }
        Pat::Paren(pp) => collect_pat_bound_idents(&pp.pat, out),
        _ => {}
    }
}

fn has_extra_protecting_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let p = attr.path();
        p.is_ident("used")
            || p.is_ident("link_section")
            || p.is_ident("proc_macro")
            || p.is_ident("proc_macro_derive")
            || p.is_ident("proc_macro_attribute")
            || p.is_ident("global_allocator")
            || p.is_ident("panic_handler")
    })
}

impl SymbolResolverVisitor {
    fn is_item_vis_protected(&self, vis: &syn::Visibility) -> bool {
        if self.in_crate_internal_mod
            && matches!(
                self.scope,
                RenameScope::CrateInternal | RenameScope::AllNonPub
            )
        {
            return false;
        }
        is_vis_protected(vis, self.scope)
    }

    fn item_has_protecting_attrs(attrs: &[Attribute]) -> bool {
        has_protecting_attr(attrs) || has_extra_protecting_attr(attrs) || is_test_ctx_attrs(attrs)
    }

    fn expr_is_external_source(&self, expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::Path(ep) => {
                if ep.qself.is_none() && ep.path.segments.len() == 1 {
                    let seg = ep.path.segments[0].ident.to_string();
                    return self.external_value_vars.contains(&seg)
                        || self.imported_paths.contains(&seg);
                }
                ep.path.segments.len() >= 2
                    && !ep.path.segments.first().is_some_and(|s| {
                        let seg = s.ident.to_string();
                        seg == "self"
                            || seg == "Self"
                            || self.inline_mod_names.contains(&seg)
                            || self.local_type_names.contains(&seg)
                    })
            }
            syn::Expr::Call(ec) => self.expr_is_external_source(&ec.func),
            syn::Expr::MethodCall(mc) => self.expr_is_external_source(&mc.receiver),
            syn::Expr::Field(ef) => self.expr_is_external_source(&ef.base),
            syn::Expr::Index(ei) => self.expr_is_external_source(&ei.expr),
            syn::Expr::Cast(ec) => self.expr_is_external_source(&ec.expr),
            syn::Expr::Try(et) => self.expr_is_external_source(&et.expr),
            syn::Expr::Await(ea) => self.expr_is_external_source(&ea.base),
            syn::Expr::Paren(ep) => self.expr_is_external_source(&ep.expr),
            syn::Expr::Group(eg) => self.expr_is_external_source(&eg.expr),
            syn::Expr::Reference(er) => self.expr_is_external_source(&er.expr),
            syn::Expr::Unary(eu) => self.expr_is_external_source(&eu.expr),
            _ => false,
        }
    }

    fn type_is_external(&self, ty: &syn::Type) -> bool {
        match ty {
            syn::Type::Reference(tr) => self.type_is_external(&tr.elem),
            syn::Type::Paren(tp) => self.type_is_external(&tp.elem),
            syn::Type::Group(tg) => self.type_is_external(&tg.elem),
            syn::Type::Ptr(tp) => self.type_is_external(&tp.elem),
            syn::Type::Slice(ts) => self.type_is_external(&ts.elem),
            syn::Type::Array(ta) => self.type_is_external(&ta.elem),
            syn::Type::Path(tp) => {
                if tp.qself.is_some() {
                    return true;
                }
                if tp.path.segments.len() >= 2 {
                    return !tp.path.segments.first().is_some_and(|s| {
                        let seg = s.ident.to_string();
                        seg == "self"
                            || seg == "Self"
                            || self.inline_mod_names.contains(&seg)
                            || self.local_type_names.contains(&seg)
                    });
                }
                if let Some(seg) = tp.path.segments.first() {
                    let name = seg.ident.to_string();
                    if self.imported_paths.contains(&name) {
                        return true;
                    }
                    if matches!(
                        name.as_str(),
                        "Option"
                            | "Result"
                            | "Box"
                            | "Arc"
                            | "Rc"
                            | "Vec"
                            | "Pin"
                            | "Cow"
                            | "Mutex"
                            | "RwLock"
                            | "RefCell"
                            | "Cell"
                    ) {
                        if let syn::PathArguments::AngleBracketed(ref args) = seg.arguments {
                            return args.args.iter().any(|arg| {
                                matches!(arg, syn::GenericArgument::Type(inner) if self.type_is_external(inner))
                            });
                        }
                        return false;
                    }
                    return !self.local_type_names.contains(&name)
                        && name != "Self"
                        && name.bytes().next().is_some_and(|b| b.is_ascii_uppercase());
                }
                false
            }
            _ => false,
        }
    }

    fn protect_generics(&mut self, generics: &syn::Generics) {
        for param in &generics.params {
            match param {
                GenericParam::Type(tp) => {
                    self.table.register_symbol(
                        tp.ident.to_string(),
                        SymbolKind::Struct,
                        true,
                        tp.ident.span().start().line,
                    );
                }
                GenericParam::Const(cp) => {
                    self.table.register_symbol(
                        cp.ident.to_string(),
                        SymbolKind::Const,
                        true,
                        cp.ident.span().start().line,
                    );
                }
                GenericParam::Lifetime(_) => {}
            }
        }
    }

    fn record_pat(&mut self, pat: &Pat, kind: SymbolKind, force_protect: bool) {
        match pat {
            Pat::Ident(pat_ident) => {
                let name = pat_ident.ident.to_string();
                let line = pat_ident.ident.span().start().line;
                let starts_upper = name
                    .bytes()
                    .next()
                    .map(|b| b.is_ascii_uppercase())
                    .unwrap_or(false);
                self.table
                    .register_symbol(name, kind, force_protect || starts_upper, line);
                if let Some((_, subpat)) = &pat_ident.subpat {
                    self.record_pat(subpat, kind, force_protect);
                }
            }
            Pat::Tuple(t) => {
                for elem in &t.elems {
                    self.record_pat(elem, kind, force_protect);
                }
            }
            Pat::TupleStruct(ts) => {
                for elem in &ts.elems {
                    self.record_pat(elem, kind, force_protect);
                }
            }
            Pat::Struct(ps) => {
                for field in &ps.fields {
                    // Shorthand struct destructuring `let Foo { bar } = ...` binds `bar` to field name,
                    // so protect the field/binding locally in this file
                    if field.colon_token.is_none() {
                        if let Pat::Ident(pi) = &*field.pat {
                            let name = pi.ident.to_string();
                            let line = pi.ident.span().start().line;
                            self.table
                                .register_symbol(name.clone(), SymbolKind::Field, true, line);
                            self.table.register_symbol(name, kind, true, line);
                            if let Some((_, subpat)) = &pi.subpat {
                                self.record_pat(subpat, kind, force_protect);
                            }
                        }
                    } else {
                        self.record_pat(&field.pat, kind, force_protect);
                    }
                }
            }
            Pat::Type(pt) => self.record_pat(&pt.pat, kind, force_protect),
            Pat::Reference(pr) => self.record_pat(&pr.pat, kind, force_protect),
            Pat::Slice(ps) => {
                for elem in &ps.elems {
                    self.record_pat(elem, kind, force_protect);
                }
            }
            Pat::Or(po) => {
                for case in &po.cases {
                    self.record_pat(case, kind, force_protect);
                }
            }
            Pat::Paren(pp) => self.record_pat(&pp.pat, kind, force_protect),
            _ => {}
        }
    }

    fn record_fields(&mut self, fields: &Fields, parent_protected: bool, protect_pub_fields: bool) {
        if let Fields::Named(named) = fields {
            for field in &named.named {
                if let Some(ident) = &field.ident {
                    let ident_str = ident.to_string();
                    self.declared_fields.insert(ident_str.clone());
                    let is_prot = parent_protected
                        || (protect_pub_fields && matches!(field.vis, syn::Visibility::Public(_)))
                        || self.is_item_vis_protected(&field.vis)
                        || has_protecting_attr(&field.attrs)
                        || is_std_common_field(&ident_str);
                    self.table.register_symbol(
                        ident_str,
                        SymbolKind::Field,
                        is_prot,
                        ident.span().start().line,
                    );
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for SymbolResolverVisitor {
    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Fn(item_fn) => {
                self.protect_generics(&item_fn.sig.generics);
                let name = item_fn.sig.ident.to_string();
                let line = item_fn.sig.ident.span().start().line;
                let skip_fn = has_obf_flag(&item_fn.attrs, "skip");
                let is_prot = self.in_protected_scope
                    || self.pub_reexported_items.contains(&name)
                    || self.is_item_vis_protected(&item_fn.vis)
                    || Self::item_has_protecting_attrs(&item_fn.attrs)
                    || item_fn.sig.abi.is_some()
                    || name == "main";
                self.table
                    .register_symbol(name, SymbolKind::Fn, is_prot, line);

                let prev_prot = self.in_protected_scope;
                let prev_ext = self.external_value_vars.clone();
                if skip_fn || is_test_ctx_attrs(&item_fn.attrs) {
                    self.in_protected_scope = true;
                }
                let param_prot =
                    self.in_protected_scope || Self::item_has_protecting_attrs(&item_fn.attrs);
                for input in &item_fn.sig.inputs {
                    if let FnArg::Typed(pat_type) = input {
                        self.record_pat(&pat_type.pat, SymbolKind::Param, param_prot);
                        let is_ext_param = self.type_is_external(&pat_type.ty);
                        let mut bound = Vec::new();
                        collect_pat_bound_idents(&pat_type.pat, &mut bound);
                        for id in bound {
                            if is_ext_param {
                                self.external_value_vars.insert(id);
                            } else {
                                self.external_value_vars.remove(&id);
                            }
                        }
                    }
                }
                visit::visit_item_fn(self, item_fn);
                self.external_value_vars = prev_ext;
                self.in_protected_scope = prev_prot;
            }
            Item::Struct(item_struct) => {
                self.protect_generics(&item_struct.generics);
                let name = item_struct.ident.to_string();
                self.local_type_names.insert(name.clone());
                let line = item_struct.ident.span().start().line;
                let is_pub_reexported_item = self.pub_reexported_items.contains(&name);
                let is_prot = self.in_protected_scope
                    || is_pub_reexported_item
                    || self.is_item_vis_protected(&item_struct.vis)
                    || Self::item_has_protecting_attrs(&item_struct.attrs);
                let protect_pub_fields = self.pub_api_referenced_types.contains(&name);
                self.table
                    .register_symbol(name, SymbolKind::Struct, is_prot, line);
                self.record_fields(
                    &item_struct.fields,
                    is_prot || self.has_child_modules,
                    protect_pub_fields,
                );
                visit::visit_item_struct(self, item_struct);
            }
            Item::Union(item_union) => {
                self.protect_generics(&item_union.generics);
                let name = item_union.ident.to_string();
                self.local_type_names.insert(name.clone());
                let line = item_union.ident.span().start().line;
                let is_pub_reexported_item = self.pub_reexported_items.contains(&name);
                let is_prot = self.in_protected_scope
                    || is_pub_reexported_item
                    || self.is_item_vis_protected(&item_union.vis)
                    || Self::item_has_protecting_attrs(&item_union.attrs);
                let protect_pub_fields = self.pub_api_referenced_types.contains(&name);
                self.table
                    .register_symbol(name, SymbolKind::Struct, is_prot, line);
                self.record_fields(
                    &Fields::Named(item_union.fields.clone()),
                    is_prot || self.has_child_modules,
                    protect_pub_fields,
                );
                visit::visit_item_union(self, item_union);
            }
            Item::Type(item_type) => {
                self.protect_generics(&item_type.generics);
                let name = item_type.ident.to_string();
                self.local_type_names.insert(name.clone());
                let line = item_type.ident.span().start().line;
                let is_pub_reexported_item = self.pub_reexported_items.contains(&name);
                let is_prot = self.in_protected_scope
                    || is_pub_reexported_item
                    || self.is_item_vis_protected(&item_type.vis)
                    || Self::item_has_protecting_attrs(&item_type.attrs);
                self.table
                    .register_symbol(name, SymbolKind::Struct, is_prot, line);
                visit::visit_item_type(self, item_type);
            }
            Item::Enum(item_enum) => {
                self.protect_generics(&item_enum.generics);
                let name = item_enum.ident.to_string();
                self.local_type_names.insert(name.clone());
                let line = item_enum.ident.span().start().line;
                let is_prot = self.in_protected_scope
                    || self.pub_reexported_items.contains(&name)
                    || self.is_item_vis_protected(&item_enum.vis)
                    || Self::item_has_protecting_attrs(&item_enum.attrs);
                self.table
                    .register_symbol(name, SymbolKind::Enum, is_prot, line);
                // Protect enum variant names to avoid colliding with external pattern matches
                for variant in &item_enum.variants {
                    self.table.register_symbol(
                        variant.ident.to_string(),
                        SymbolKind::Enum,
                        true,
                        variant.ident.span().start().line,
                    );
                    self.record_fields(&variant.fields, true, false);
                }
                visit::visit_item_enum(self, item_enum);
            }
            Item::Const(item_const) => {
                let name = item_const.ident.to_string();
                let line = item_const.ident.span().start().line;
                let is_prot = self.in_protected_scope
                    || self.pub_reexported_items.contains(&name)
                    || self.is_item_vis_protected(&item_const.vis)
                    || Self::item_has_protecting_attrs(&item_const.attrs);
                self.table
                    .register_symbol(name, SymbolKind::Const, is_prot, line);
                visit::visit_item_const(self, item_const);
            }
            Item::Static(item_static) => {
                let name = item_static.ident.to_string();
                let line = item_static.ident.span().start().line;
                let is_prot = self.in_protected_scope
                    || self.pub_reexported_items.contains(&name)
                    || self.is_item_vis_protected(&item_static.vis)
                    || Self::item_has_protecting_attrs(&item_static.attrs);
                self.table
                    .register_symbol(name, SymbolKind::Const, is_prot, line);
                visit::visit_item_static(self, item_static);
            }
            Item::Trait(item_trait) => {
                self.protect_generics(&item_trait.generics);
                let trait_name = item_trait.ident.to_string();
                self.local_type_names.insert(trait_name.clone());
                let is_prot = match self.scope {
                    RenameScope::Private => true,
                    RenameScope::CrateInternal | RenameScope::AllNonPub => {
                        self.in_protected_scope
                            || self.pub_reexported_items.contains(&trait_name)
                            || self.is_item_vis_protected(&item_trait.vis)
                            || Self::item_has_protecting_attrs(&item_trait.attrs)
                    }
                };
                self.table.register_symbol(
                    trait_name,
                    SymbolKind::Struct,
                    is_prot,
                    item_trait.ident.span().start().line,
                );
                for ti in &item_trait.items {
                    match ti {
                        syn::TraitItem::Fn(m) => {
                            self.protect_generics(&m.sig.generics);
                            self.table.register_symbol(
                                m.sig.ident.to_string(),
                                SymbolKind::Fn,
                                true,
                                m.sig.ident.span().start().line,
                            );
                        }
                        syn::TraitItem::Const(c) => {
                            self.table.register_symbol(
                                c.ident.to_string(),
                                SymbolKind::Const,
                                true,
                                c.ident.span().start().line,
                            );
                        }
                        syn::TraitItem::Type(t) => {
                            self.protect_generics(&t.generics);
                            self.table.register_symbol(
                                t.ident.to_string(),
                                SymbolKind::Struct,
                                true,
                                t.ident.span().start().line,
                            );
                        }
                        _ => {}
                    }
                }
                let prev = self.in_protected_scope;
                self.in_protected_scope = true;
                visit::visit_item_trait(self, item_trait);
                self.in_protected_scope = prev;
            }
            Item::TraitAlias(item_alias) => {
                self.protect_generics(&item_alias.generics);
                let name = item_alias.ident.to_string();
                self.local_type_names.insert(name.clone());
                let is_prot = match self.scope {
                    RenameScope::Private => true,
                    RenameScope::CrateInternal | RenameScope::AllNonPub => {
                        self.in_protected_scope
                            || self.pub_reexported_items.contains(&name)
                            || self.is_item_vis_protected(&item_alias.vis)
                            || Self::item_has_protecting_attrs(&item_alias.attrs)
                    }
                };
                self.table.register_symbol(
                    name,
                    SymbolKind::Struct,
                    is_prot,
                    item_alias.ident.span().start().line,
                );
                visit::visit_item_trait_alias(self, item_alias);
            }
            Item::Impl(item_impl) => {
                self.protect_generics(&item_impl.generics);
                let prev_prot = self.in_protected_scope;
                if let Some((_, trait_path, _)) = &item_impl.trait_ {
                    if trait_path.segments.len() > 1 {
                        for seg in &trait_path.segments {
                            self.table.protected_names.insert(seg.ident.to_string());
                        }
                    } else if let Some(seg) = trait_path.segments.first() {
                        let trait_name = seg.ident.to_string();
                        if is_std_prelude_trait(&trait_name) {
                            self.table.protected_names.insert(trait_name);
                        }
                    }
                }
                if Self::item_has_protecting_attrs(&item_impl.attrs) {
                    self.in_protected_scope = true;
                }
                for impl_item in &item_impl.items {
                    match impl_item {
                        ImplItem::Fn(method) => {
                            self.protect_generics(&method.sig.generics);
                            let method_name = method.sig.ident.to_string();
                            // Protect method names (RenamePass does not rename method calls;
                            // registering them protected prevents colliding free fns from breaking trait/impl calls).
                            self.table.register_symbol(
                                method_name,
                                SymbolKind::Fn,
                                true,
                                method.sig.ident.span().start().line,
                            );
                            let method_prot = self.in_protected_scope
                                || Self::item_has_protecting_attrs(&method.attrs)
                                || method.sig.abi.is_some();
                            for input in &method.sig.inputs {
                                if let FnArg::Typed(pat_type) = input {
                                    self.record_pat(&pat_type.pat, SymbolKind::Param, method_prot);
                                }
                            }
                        }
                        ImplItem::Const(c) => {
                            self.table.register_symbol(
                                c.ident.to_string(),
                                SymbolKind::Const,
                                true,
                                c.ident.span().start().line,
                            );
                        }
                        ImplItem::Type(t) => {
                            self.protect_generics(&t.generics);
                            self.table.register_symbol(
                                t.ident.to_string(),
                                SymbolKind::Struct,
                                true,
                                t.ident.span().start().line,
                            );
                        }
                        _ => {}
                    }
                }
                visit::visit_item_impl(self, item_impl);
                self.in_protected_scope = prev_prot;
            }
            Item::Macro(item_macro) => {
                if let Some(ref ident) = item_macro.ident {
                    self.table.register_symbol(
                        ident.to_string(),
                        SymbolKind::Fn,
                        true,
                        ident.span().start().line,
                    );
                }
                protect_macro_rules_tokens(item_macro.mac.tokens.clone(), &mut self.table);
            }
            Item::ForeignMod(foreign) => {
                for item in &foreign.items {
                    match item {
                        ForeignItem::Fn(f) => {
                            self.table.register_symbol(
                                f.sig.ident.to_string(),
                                SymbolKind::Fn,
                                true,
                                f.sig.ident.span().start().line,
                            );
                        }
                        ForeignItem::Static(s) => {
                            self.table.register_symbol(
                                s.ident.to_string(),
                                SymbolKind::Const,
                                true,
                                s.ident.span().start().line,
                            );
                        }
                        ForeignItem::Type(t) => {
                            self.table.register_symbol(
                                t.ident.to_string(),
                                SymbolKind::Struct,
                                true,
                                t.ident.span().start().line,
                            );
                        }
                        _ => {}
                    }
                }
                let prev = self.in_protected_scope;
                self.in_protected_scope = true;
                visit::visit_item_foreign_mod(self, foreign);
                self.in_protected_scope = prev;
            }
            Item::ExternCrate(ext_crate) => {
                let orig = ext_crate.ident.to_string();
                self.table.protected_names.insert(orig.clone());
                self.table.cross_file_protected.insert(orig);
                if let Some((_, ref alias)) = ext_crate.rename {
                    let alias_str = alias.to_string();
                    self.table.protected_names.insert(alias_str.clone());
                    self.table.cross_file_protected.insert(alias_str);
                }
            }
            Item::Mod(item_mod) => {
                let mod_name = item_mod.ident.to_string();
                let mod_line = item_mod.ident.span().start().line;
                let is_inline = item_mod.content.is_some();
                let is_skip_mod = has_protecting_attr(&item_mod.attrs)
                    || has_extra_protecting_attr(&item_mod.attrs);
                let is_test_mod = is_test_ctx_attrs(&item_mod.attrs);
                let is_pub_reexported = self.pub_reexported_mods.contains(&mod_name);

                if is_inline {
                    self.inline_mod_names.insert(mod_name.clone());
                    let mod_prot = match self.scope {
                        RenameScope::Private => true,
                        RenameScope::CrateInternal | RenameScope::AllNonPub => {
                            self.in_protected_scope
                                || self.is_item_vis_protected(&item_mod.vis)
                                || is_skip_mod
                                || is_test_mod
                                || is_pub_reexported
                        }
                    };
                    self.table
                        .register_symbol(mod_name, SymbolKind::Mod, mod_prot, mod_line);
                } else {
                    self.external_mod_names.insert(mod_name.clone());
                    self.table
                        .register_symbol(mod_name, SymbolKind::Mod, true, mod_line);
                }

                let prev_inline = self.in_inline_mod;
                let prev_prot = self.in_protected_scope;
                let prev_crate_mod = self.in_crate_internal_mod;
                if is_inline {
                    self.in_inline_mod = true;
                    if is_pub_reexported {
                        self.in_crate_internal_mod = false;
                    } else if matches!(
                        item_mod.vis,
                        syn::Visibility::Inherited | syn::Visibility::Restricted(_)
                    ) {
                        self.in_crate_internal_mod = true;
                    }
                }
                if is_skip_mod || is_test_mod {
                    self.in_protected_scope = true;
                }
                visit::visit_item_mod(self, item_mod);
                self.in_inline_mod = prev_inline;
                self.in_protected_scope = prev_prot;
                self.in_crate_internal_mod = prev_crate_mod;
            }
            Item::Use(item_use) => {
                // Protect imported identifiers so we never rename external imports
                let is_std_root = is_std_use_root(&item_use.tree);
                collect_use_tree_idents(
                    &item_use.tree,
                    &mut self.table,
                    (!is_std_root).then_some(&mut self.imported_paths),
                    None,
                );
                if use_tree_has_glob(&item_use.tree) {
                    if !self.in_inline_mod {
                        self.has_file_glob_import = true;
                    } else if self.in_protected_scope {
                        self.has_test_mod_glob_import = true;
                    }
                }
            }
            _ => visit::visit_item(self, item),
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        let prev_prot = self.in_protected_scope;
        let prev_ext = self.external_value_vars.clone();
        if Self::item_has_protecting_attrs(&node.attrs) || node.sig.abi.is_some() {
            self.in_protected_scope = true;
        }
        for input in &node.sig.inputs {
            if let FnArg::Typed(pat_type) = input {
                let is_ext_param = self.type_is_external(&pat_type.ty);
                let mut bound = Vec::new();
                collect_pat_bound_idents(&pat_type.pat, &mut bound);
                for id in bound {
                    if is_ext_param {
                        self.external_value_vars.insert(id);
                    } else {
                        self.external_value_vars.remove(&id);
                    }
                }
            }
        }
        visit::visit_impl_item_fn(self, node);
        self.external_value_vars = prev_ext;
        self.in_protected_scope = prev_prot;
    }

    fn visit_signature(&mut self, node: &'ast syn::Signature) {
        if sig_has_static_param(node) {
            self.table
                .cross_file_static_param_fns
                .insert(node.ident.to_string());
        }
        visit::visit_signature(self, node);
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        let prev_ext = self.external_value_vars.clone();
        visit::visit_block(self, node);
        self.external_value_vars = prev_ext;
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        self.record_pat(&local.pat, SymbolKind::Var, self.in_protected_scope);
        let is_ext_init = local
            .init
            .as_ref()
            .is_some_and(|init| self.expr_is_external_source(&init.expr));
        visit::visit_local(self, local);
        let mut bound = Vec::new();
        collect_pat_bound_idents(&local.pat, &mut bound);
        for id in bound {
            if is_ext_init {
                self.external_value_vars.insert(id);
            } else {
                self.external_value_vars.remove(&id);
            }
        }
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        self.record_pat(&arm.pat, SymbolKind::Var, self.in_protected_scope);
        visit::visit_arm(self, arm);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        for attr in &node.attrs {
            self.visit_attribute(attr);
        }
        self.visit_expr(&node.expr);
        let is_ext = self.expr_is_external_source(&node.expr);
        for arm in &node.arms {
            let prev_ext = self.external_value_vars.clone();
            let mut bound = Vec::new();
            collect_pat_bound_idents(&arm.pat, &mut bound);
            for id in bound {
                if is_ext {
                    self.external_value_vars.insert(id);
                } else {
                    self.external_value_vars.remove(&id);
                }
            }
            self.visit_arm(arm);
            self.external_value_vars = prev_ext;
        }
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        for attr in &node.attrs {
            self.visit_attribute(attr);
        }
        let prev_ext = self.external_value_vars.clone();
        self.visit_expr(&node.cond);
        self.visit_block(&node.then_branch);
        self.external_value_vars = prev_ext;
        if let Some((_, else_branch)) = &node.else_branch {
            self.visit_expr(else_branch);
        }
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        for attr in &node.attrs {
            self.visit_attribute(attr);
        }
        let prev_ext = self.external_value_vars.clone();
        self.visit_expr(&node.cond);
        self.visit_block(&node.body);
        self.external_value_vars = prev_ext;
    }

    fn visit_expr_let(&mut self, expr_let: &'ast syn::ExprLet) {
        let is_ext = self.expr_is_external_source(&expr_let.expr);
        self.record_pat(&expr_let.pat, SymbolKind::Var, self.in_protected_scope);
        let mut bound = Vec::new();
        collect_pat_bound_idents(&expr_let.pat, &mut bound);
        for id in bound {
            if is_ext {
                self.external_value_vars.insert(id);
            } else {
                self.external_value_vars.remove(&id);
            }
        }
        visit::visit_expr_let(self, expr_let);
    }

    fn visit_expr_for_loop(&mut self, for_loop: &'ast syn::ExprForLoop) {
        for attr in &for_loop.attrs {
            self.visit_attribute(attr);
        }
        self.visit_expr(&for_loop.expr);
        let is_ext = self.expr_is_external_source(&for_loop.expr);
        let prev_ext = self.external_value_vars.clone();
        self.record_pat(&for_loop.pat, SymbolKind::Var, self.in_protected_scope);
        self.visit_pat(&for_loop.pat);
        let mut bound = Vec::new();
        collect_pat_bound_idents(&for_loop.pat, &mut bound);
        for id in bound {
            if is_ext {
                self.external_value_vars.insert(id);
            } else {
                self.external_value_vars.remove(&id);
            }
        }
        self.visit_block(&for_loop.body);
        self.external_value_vars = prev_ext;
    }

    fn visit_expr_closure(&mut self, closure: &'ast syn::ExprClosure) {
        for input in &closure.inputs {
            self.record_pat(input, SymbolKind::Param, self.in_protected_scope);
        }
        visit::visit_expr_closure(self, closure);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(ep) = &*node.func {
            if ep.qself.is_none() && ep.path.segments.len() == 1 {
                self.called_free_fns
                    .insert(ep.path.segments[0].ident.to_string());
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        // Note: RenameVisitor never rewrites `ExprMethodCall::method`, so local variables
        // sharing a name with a method (e.g. `let file_name = path.file_name();`) remain safe to rename.
        for attr in &node.attrs {
            self.visit_attribute(attr);
        }
        self.visit_expr(&node.receiver);
        if let Some(turbofish) = &node.turbofish {
            self.visit_angle_bracketed_generic_arguments(turbofish);
        }
        let receiver_is_ext = self.expr_is_external_source(&node.receiver);
        for arg in &node.args {
            if receiver_is_ext {
                if let syn::Expr::Closure(closure) = arg {
                    let prev_ext = self.external_value_vars.clone();
                    for input in &closure.inputs {
                        let input_is_ext = match input {
                            Pat::Type(pt) => self.type_is_external(&pt.ty),
                            _ => true,
                        };
                        let mut bound = Vec::new();
                        collect_pat_bound_idents(input, &mut bound);
                        for id in bound {
                            if input_is_ext {
                                self.external_value_vars.insert(id);
                            } else {
                                self.external_value_vars.remove(&id);
                            }
                        }
                    }
                    self.visit_expr_closure(closure);
                    self.external_value_vars = prev_ext;
                    continue;
                }
            }
            self.visit_expr(arg);
        }
    }

    fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
        if let syn::Member::Named(ident) = &node.member {
            let name = ident.to_string();
            self.accessed_fields.insert(name.clone());
            // Conservative Field Soundness: if the receiver originates from an external path,
            // call, or local bound from an external value (`let v = ext::get(); v.x`), protect `x`
            // even if a local private struct also declares a field named `x`.
            if self.expr_is_external_source(&node.base) {
                self.table.protected_fields.insert(name.clone());
                if let Some(info) = self.table.field_symbols.get_mut(&name) {
                    info.is_protected = true;
                }
            }
        }
        visit::visit_expr_field(self, node);
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        let mut named = Vec::new();
        for fv in &node.fields {
            if let syn::Member::Named(ident) = &fv.member {
                let s = ident.to_string();
                named.push(s.clone());
                // Struct literal shorthand `Foo { bar }` couples field name and local binding name.
                if fv.colon_token.is_none() {
                    let line = ident.span().start().line;
                    self.table
                        .register_symbol(s.clone(), SymbolKind::Field, true, line);
                    self.table.register_symbol(s, SymbolKind::Var, true, line);
                }
            }
        }
        for f in &named {
            self.accessed_fields.insert(f.clone());
        }
        if let Some(first) = node.path.segments.first() {
            if !named.is_empty() {
                self.accessed_struct_fields.push((
                    first.ident.to_string(),
                    node.path.segments.len(),
                    named,
                ));
            }
        }
        visit::visit_expr_struct(self, node);
    }

    fn visit_pat_struct(&mut self, node: &'ast syn::PatStruct) {
        let named: Vec<String> = node
            .fields
            .iter()
            .filter_map(|fp| match &fp.member {
                syn::Member::Named(ident) => Some(ident.to_string()),
                syn::Member::Unnamed(_) => None,
            })
            .collect();
        for f in &named {
            self.accessed_fields.insert(f.clone());
        }
        if let Some(first) = node.path.segments.first() {
            if !named.is_empty() {
                self.accessed_struct_fields.push((
                    first.ident.to_string(),
                    node.path.segments.len(),
                    named,
                ));
            }
        }
        visit::visit_pat_struct(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        extract_format_captured_idents(&node.value(), &mut self.table);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let mac_name = node
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if node.path.segments.len() == 1 && !mac_name.is_empty() {
            self.called_free_fns.insert(mac_name.clone());
        }
        if !matches!(
            mac_name.as_str(),
            "vec"
                | "format"
                | "format_args"
                | "print"
                | "println"
                | "eprint"
                | "eprintln"
                | "write"
                | "writeln"
                | "panic"
                | "unreachable"
                | "unimplemented"
                | "todo"
                | "assert"
                | "assert_eq"
                | "assert_ne"
                | "debug_assert"
                | "debug_assert_eq"
                | "debug_assert_ne"
                | "matches"
                | "dbg"
        ) {
            protect_macro_rules_tokens(node.tokens.clone(), &mut self.table);
        }
        let target_paths = if self.in_protected_scope && self.in_inline_mod {
            &mut self.test_mod_referenced_paths
        } else {
            &mut self.referenced_single_paths
        };
        scan_macro_tokens_for_format_captures(
            node.tokens.clone(),
            &mut self.table,
            &mut self.called_free_fns,
            target_paths,
            &mut self.accessed_fields,
            false,
        );
        visit::visit_macro(self, node);
    }

    fn visit_attribute(&mut self, node: &'ast Attribute) {
        let attr_name = node
            .path()
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if !matches!(
            attr_name.as_str(),
            "doc" | "obf" | "allow" | "warn" | "deny" | "forbid" | "inline" | "repr"
        ) {
            if let syn::Meta::List(meta_list) = &node.meta {
                protect_macro_rules_tokens(meta_list.tokens.clone(), &mut self.table);
                scan_attr_tokens_for_ident_strings(meta_list.tokens.clone(), &mut self.table);
                if attr_name == "serde" && tokens_contain_ident(meta_list.tokens.clone(), "with") {
                    for implicit_fn in ["serialize", "deserialize"] {
                        self.table.protected_names.insert(implicit_fn.to_string());
                        self.table
                            .cross_file_protected
                            .insert(implicit_fn.to_string());
                    }
                }
            }
        }
        visit::visit_attribute(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        if let Some(first_seg) = node.segments.first() {
            let first = first_seg.ident.to_string();
            if matches!(first.as_str(), "super" | "crate" | "self") {
                for seg in node.segments.iter().skip(1) {
                    let s = seg.ident.to_string();
                    self.table.register_symbol(
                        s.clone(),
                        SymbolKind::Fn,
                        true,
                        seg.ident.span().start().line,
                    );
                    self.table.cross_file_protected.insert(s);
                }
            } else {
                if node.segments.len() >= 2 && first != "Self" {
                    let tails: Vec<String> = node
                        .segments
                        .iter()
                        .skip(1)
                        .map(|s| s.ident.to_string())
                        .collect();
                    self.qualified_path_tails.push((first.clone(), tails));
                }
                if self.in_inline_mod && self.in_protected_scope {
                    self.test_mod_referenced_paths.insert(first.clone());
                }
                self.referenced_single_paths.insert(first);
            }
        }
        visit::visit_path(self, node);
    }
}

fn is_std_prelude_trait(name: &str) -> bool {
    matches!(
        name,
        "Clone"
            | "Copy"
            | "Debug"
            | "Default"
            | "Display"
            | "Drop"
            | "Eq"
            | "PartialEq"
            | "Ord"
            | "PartialOrd"
            | "Hash"
            | "From"
            | "Into"
            | "TryFrom"
            | "TryInto"
            | "AsRef"
            | "AsMut"
            | "Deref"
            | "DerefMut"
            | "Iterator"
            | "IntoIterator"
            | "Send"
            | "Sync"
            | "Sized"
            | "Unpin"
            | "Fn"
            | "FnMut"
            | "FnOnce"
            | "Error"
    )
}

fn is_std_common_field(name: &str) -> bool {
    matches!(
        name,
        "stdout"
            | "stderr"
            | "status"
            | "start"
            | "end"
            | "line"
            | "column"
            | "source"
            | "message"
            | "code"
    )
}

fn protect_macro_rules_tokens(stream: proc_macro2::TokenStream, table: &mut SymbolTable) {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Ident(ident) => {
                let s = ident.to_string();
                table.protected_names.insert(s.clone());
                table.protected_fields.insert(s);
            }
            proc_macro2::TokenTree::Group(g) => {
                protect_macro_rules_tokens(g.stream(), table);
            }
            _ => {}
        }
    }
}

fn tokens_contain_ident(stream: proc_macro2::TokenStream, target: &str) -> bool {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Ident(ident) if ident == target => return true,
            proc_macro2::TokenTree::Group(g) if tokens_contain_ident(g.stream(), target) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn scan_attr_tokens_for_ident_strings(stream: proc_macro2::TokenStream, table: &mut SymbolTable) {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Literal(lit) => {
                let ts = proc_macro2::TokenStream::from(proc_macro2::TokenTree::Literal(lit));
                if let Ok(lit_str) = syn::parse2::<syn::LitStr>(ts) {
                    let val = lit_str.value();
                    for seg in val.split("::") {
                        let seg = seg.trim();
                        if !seg.is_empty()
                            && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        {
                            table.register_symbol(seg.to_string(), SymbolKind::Fn, true, 0);
                            table.cross_file_protected.insert(seg.to_string());
                        }
                    }
                }
            }
            proc_macro2::TokenTree::Group(g) => {
                scan_attr_tokens_for_ident_strings(g.stream(), table);
            }
            _ => {}
        }
    }
}

fn for_each_format_captured_ident(s: &str, mut f: impl FnMut(&str)) {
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
                // Scan `{...}` for leading `ident` (before `}` or `:`) and width/precision `ident$`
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
                                f(ident);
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

fn extract_format_captured_idents(s: &str, table: &mut SymbolTable) {
    for_each_format_captured_ident(s, |ident| {
        table.register_symbol(ident.to_string(), SymbolKind::Var, true, 0);
        // A format string capture like `"{EXT_X14_PIVOT_TABLE}"` may reference a `pub(crate)`
        // / `pub(super)` const or static defined in another file, so protect it cross-file too.
        table.cross_file_protected.insert(ident.to_string());
    });
}

fn scan_macro_tokens_for_format_captures(
    stream: proc_macro2::TokenStream,
    table: &mut SymbolTable,
    called_free_fns: &mut HashSet<String>,
    referenced_single_paths: &mut HashSet<String>,
    accessed_fields: &mut HashSet<String>,
    in_brace_group: bool,
) {
    let tokens: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    for i in 0..tokens.len() {
        let prev_is_colon = i >= 2
            && matches!(&tokens[i - 1], proc_macro2::TokenTree::Punct(p) if p.as_char() == ':')
            && matches!(&tokens[i - 2], proc_macro2::TokenTree::Punct(p) if p.as_char() == ':');
        let prev_is_single_dot = i > 0
            && matches!(&tokens[i - 1], proc_macro2::TokenTree::Punct(p) if p.as_char() == '.')
            && !(i >= 2
                && matches!(&tokens[i - 2], proc_macro2::TokenTree::Punct(p) if p.as_char() == '.'));
        let prev_is_dollar = i > 0
            && matches!(&tokens[i - 1], proc_macro2::TokenTree::Punct(p) if p.as_char() == '$');
        let prev_is_dot_or_dollar = prev_is_single_dot || prev_is_dollar;
        let next_is_single_colon = i + 1 < tokens.len()
            && matches!(&tokens[i + 1], proc_macro2::TokenTree::Punct(p) if p.as_char() == ':')
            && !(i + 2 < tokens.len()
                && matches!(&tokens[i + 2], proc_macro2::TokenTree::Punct(p) if p.as_char() == ':'));
        let next_is_paren = i + 1 < tokens.len()
            && matches!(
                &tokens[i + 1],
                proc_macro2::TokenTree::Group(g) if matches!(g.delimiter(), proc_macro2::Delimiter::Parenthesis)
            );
        let next_is_bang = i + 1 < tokens.len()
            && matches!(&tokens[i + 1], proc_macro2::TokenTree::Punct(p) if p.as_char() == '!');
        let mut field_prefix_start = i;
        while field_prefix_start > 0
            && matches!(
                &tokens[field_prefix_start - 1],
                proc_macro2::TokenTree::Ident(kw) if kw == "mut" || kw == "ref"
            )
        {
            field_prefix_start -= 1;
        }
        let at_field_start = field_prefix_start == 0
            || matches!(
                &tokens[field_prefix_start - 1],
                proc_macro2::TokenTree::Punct(p) if p.as_char() == ','
            );
        let next_is_comma_or_end = i + 1 == tokens.len()
            || matches!(&tokens[i + 1], proc_macro2::TokenTree::Punct(p) if p.as_char() == ',');

        match &tokens[i] {
            proc_macro2::TokenTree::Ident(ident) => {
                if !prev_is_dot_or_dollar && !next_is_single_colon && !prev_is_colon {
                    referenced_single_paths.insert(ident.to_string());
                }
                if prev_is_dollar {
                    table.register_symbol(ident.to_string(), SymbolKind::Field, true, 0);
                    table.register_symbol(ident.to_string(), SymbolKind::Var, true, 0);
                } else if next_is_single_colon {
                    table.register_symbol(ident.to_string(), SymbolKind::Var, true, 0);
                    if !in_brace_group {
                        table.register_symbol(ident.to_string(), SymbolKind::Field, true, 0);
                    }
                } else if prev_is_single_dot {
                    // Dot field access in standard expression macros is rewritten via `field_rename_map`,
                    // but still record it in `accessed_fields` so cross-file fields (declared in another
                    // file) are automatically protected instead of diverging across files.
                    let next_is_double_colon = i + 2 < tokens.len()
                        && matches!(&tokens[i + 1], proc_macro2::TokenTree::Punct(p) if p.as_char() == ':')
                        && matches!(&tokens[i + 2], proc_macro2::TokenTree::Punct(p) if p.as_char() == ':');
                    if !next_is_paren && !next_is_double_colon && !next_is_bang {
                        accessed_fields.insert(ident.to_string());
                    }
                } else if prev_is_colon {
                    table.register_symbol(ident.to_string(), SymbolKind::Fn, true, 0);
                } else if next_is_paren || next_is_bang {
                    called_free_fns.insert(ident.to_string());
                }
                if in_brace_group
                    && at_field_start
                    && !next_is_single_colon
                    && next_is_comma_or_end
                    && ident != "mut"
                    && ident != "ref"
                {
                    table.register_symbol(ident.to_string(), SymbolKind::Field, true, 0);
                    table.register_symbol(ident.to_string(), SymbolKind::Var, true, 0);
                }
            }
            proc_macro2::TokenTree::Literal(lit) => {
                let ts =
                    proc_macro2::TokenStream::from(proc_macro2::TokenTree::Literal(lit.clone()));
                if let Ok(lit_str) = syn::parse2::<syn::LitStr>(ts) {
                    extract_format_captured_idents(&lit_str.value(), table);
                }
            }
            proc_macro2::TokenTree::Group(g) => {
                let brace = matches!(g.delimiter(), proc_macro2::Delimiter::Brace);
                scan_macro_tokens_for_format_captures(
                    g.stream(),
                    table,
                    called_free_fns,
                    referenced_single_paths,
                    accessed_fields,
                    brace,
                );
            }
            _ => {}
        }
    }
}

fn use_tree_has_glob(tree: &syn::UseTree) -> bool {
    match tree {
        syn::UseTree::Path(p) => use_tree_has_glob(&p.tree),
        syn::UseTree::Group(g) => g.items.iter().any(use_tree_has_glob),
        syn::UseTree::Glob(_) => true,
        _ => false,
    }
}

fn is_std_use_root(tree: &syn::UseTree) -> bool {
    match tree {
        syn::UseTree::Path(p) => matches!(p.ident.to_string().as_str(), "std" | "core" | "alloc"),
        _ => false,
    }
}

fn collect_use_tree_idents(
    tree: &syn::UseTree,
    table: &mut SymbolTable,
    mut imported_paths: Option<&mut HashSet<String>>,
    parent_seg: Option<&str>,
) {
    match tree {
        syn::UseTree::Path(p) => {
            let s = p.ident.to_string();
            table.register_symbol(
                s.clone(),
                SymbolKind::Var,
                true,
                p.ident.span().start().line,
            );
            table.cross_file_protected.insert(s.clone());
            collect_use_tree_idents(&p.tree, table, imported_paths, Some(s.as_str()));
        }
        syn::UseTree::Name(n) => {
            let s = n.ident.to_string();
            table.register_symbol(
                s.clone(),
                SymbolKind::Var,
                true,
                n.ident.span().start().line,
            );
            table.cross_file_protected.insert(s.clone());
            if let Some(paths) = imported_paths {
                if s == "self" {
                    if let Some(ps) = parent_seg {
                        paths.insert(ps.to_string());
                    }
                } else {
                    paths.insert(s);
                }
            }
        }
        syn::UseTree::Rename(r) => {
            let orig = r.ident.to_string();
            let s = r.rename.to_string();
            table.register_symbol(
                orig.clone(),
                SymbolKind::Var,
                true,
                r.ident.span().start().line,
            );
            table.register_symbol(
                s.clone(),
                SymbolKind::Var,
                true,
                r.rename.span().start().line,
            );
            table.cross_file_protected.insert(orig);
            table.cross_file_protected.insert(s.clone());
            if let Some(paths) = imported_paths {
                paths.insert(s);
            }
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree_idents(item, table, imported_paths.as_deref_mut(), parent_seg);
            }
        }
        syn::UseTree::Glob(_) => {}
    }
}

fn collect_pub_reexported_from_tree(
    tree: &syn::UseTree,
    parent_seg: Option<&str>,
    out_mods: &mut HashSet<String>,
    out_items: &mut HashSet<String>,
) {
    match tree {
        syn::UseTree::Path(p) => {
            let seg = p.ident.to_string();
            let next_parent = if seg == "self" || seg == "crate" {
                parent_seg
            } else {
                Some(seg.as_str())
            };
            collect_pub_reexported_from_tree(&p.tree, next_parent, out_mods, out_items);
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_pub_reexported_from_tree(item, parent_seg, out_mods, out_items);
            }
        }
        syn::UseTree::Glob(_) => {
            if let Some(m) = parent_seg {
                out_mods.insert(m.to_string());
            }
        }
        syn::UseTree::Name(n) => {
            let name = n.ident.to_string();
            if name == "self" {
                if let Some(m) = parent_seg {
                    out_mods.insert(m.to_string());
                }
            } else {
                out_items.insert(name.clone());
                out_mods.insert(name);
            }
        }
        syn::UseTree::Rename(r) => {
            let orig = r.ident.to_string();
            if orig == "self" {
                if let Some(m) = parent_seg {
                    out_mods.insert(m.to_string());
                }
            } else {
                out_items.insert(orig.clone());
                out_mods.insert(orig);
            }
            out_items.insert(r.rename.to_string());
        }
    }
}

fn collect_pub_reexported(
    items: &[Item],
    out_mods: &mut HashSet<String>,
    out_items: &mut HashSet<String>,
) {
    for item in items {
        match item {
            Item::Use(u) if matches!(u.vis, syn::Visibility::Public(_)) => {
                collect_pub_reexported_from_tree(&u.tree, None, out_mods, out_items);
            }
            Item::Mod(m) => {
                if let Some((_, ref inner)) = m.content {
                    collect_pub_reexported(inner, out_mods, out_items);
                }
            }
            _ => {}
        }
    }
}

fn items_have_external_child_mod(items: &[Item]) -> bool {
    items.iter().any(|it| match it {
        Item::Mod(m) => {
            if let Some((_, ref inner)) = m.content {
                items_have_external_child_mod(inner)
            } else {
                true
            }
        }
        _ => false,
    })
}

fn collect_local_type_names(items: &[Item], out: &mut HashSet<String>) {
    for item in items {
        match item {
            Item::Struct(s) => {
                out.insert(s.ident.to_string());
            }
            Item::Union(u) => {
                out.insert(u.ident.to_string());
            }
            Item::Enum(e) => {
                out.insert(e.ident.to_string());
            }
            Item::Type(t) => {
                out.insert(t.ident.to_string());
            }
            Item::Trait(tr) => {
                out.insert(tr.ident.to_string());
            }
            Item::TraitAlias(ta) => {
                out.insert(ta.ident.to_string());
            }
            Item::Mod(m) => {
                if let Some((_, ref inner)) = m.content {
                    collect_local_type_names(inner, out);
                }
            }
            _ => {}
        }
    }
}

struct PubApiTypeCollector<'a>(&'a mut HashSet<String>);

impl<'ast, 'a> Visit<'ast> for PubApiTypeCollector<'a> {
    fn visit_type_path(&mut self, node: &'ast syn::TypePath) {
        for seg in &node.path.segments {
            self.0.insert(seg.ident.to_string());
        }
        visit::visit_type_path(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        for seg in &node.segments {
            self.0.insert(seg.ident.to_string());
        }
        visit::visit_path(self, node);
    }

    fn visit_expr_block(&mut self, _node: &'ast syn::ExprBlock) {}
}

fn collect_pub_api_referenced_types(
    items: &[Item],
    pub_reexported_mods: &HashSet<String>,
    pub_reexported_items: &HashSet<String>,
    out: &mut HashSet<String>,
) {
    let mut struct_pub_field_deps: Vec<(String, Vec<String>)> = Vec::new();

    fn walk_items(
        items: &[Item],
        in_pub_mod: bool,
        pub_reexported_mods: &HashSet<String>,
        pub_reexported_items: &HashSet<String>,
        out: &mut HashSet<String>,
        struct_pub_field_deps: &mut Vec<(String, Vec<String>)>,
    ) {
        for item in items {
            match item {
                Item::Fn(f)
                    if in_pub_mod
                        && (matches!(f.vis, syn::Visibility::Public(_))
                            || pub_reexported_items.contains(&f.sig.ident.to_string())) =>
                {
                    let mut c = PubApiTypeCollector(out);
                    c.visit_signature(&f.sig);
                }
                Item::Type(t)
                    if in_pub_mod
                        && (matches!(t.vis, syn::Visibility::Public(_))
                            || pub_reexported_items.contains(&t.ident.to_string())) =>
                {
                    let mut c = PubApiTypeCollector(out);
                    c.visit_generics(&t.generics);
                    c.visit_type(&t.ty);
                }
                Item::Static(s)
                    if in_pub_mod
                        && (matches!(s.vis, syn::Visibility::Public(_))
                            || pub_reexported_items.contains(&s.ident.to_string())) =>
                {
                    let mut c = PubApiTypeCollector(out);
                    c.visit_type(&s.ty);
                }
                Item::Const(cn)
                    if in_pub_mod
                        && (matches!(cn.vis, syn::Visibility::Public(_))
                            || pub_reexported_items.contains(&cn.ident.to_string())) =>
                {
                    let mut c = PubApiTypeCollector(out);
                    c.visit_type(&cn.ty);
                }
                Item::Struct(s) => {
                    let s_name = s.ident.to_string();
                    let s_is_pub = in_pub_mod
                        && (matches!(s.vis, syn::Visibility::Public(_))
                            || pub_reexported_items.contains(&s_name));
                    let mut deps = HashSet::new();
                    if let Fields::Named(ref named) = s.fields {
                        for field in &named.named {
                            if matches!(field.vis, syn::Visibility::Public(_)) {
                                let mut c = PubApiTypeCollector(&mut deps);
                                c.visit_type(&field.ty);
                            }
                        }
                    } else if let Fields::Unnamed(ref unnamed) = s.fields {
                        for field in &unnamed.unnamed {
                            if matches!(field.vis, syn::Visibility::Public(_)) {
                                let mut c = PubApiTypeCollector(&mut deps);
                                c.visit_type(&field.ty);
                            }
                        }
                    }
                    if s_is_pub {
                        out.insert(s_name.clone());
                        let mut c = PubApiTypeCollector(out);
                        c.visit_generics(&s.generics);
                        out.extend(deps.iter().cloned());
                    }
                    if !deps.is_empty() {
                        struct_pub_field_deps.push((s_name, deps.into_iter().collect()));
                    }
                }
                Item::Union(u) => {
                    let u_name = u.ident.to_string();
                    let u_is_pub = in_pub_mod
                        && (matches!(u.vis, syn::Visibility::Public(_))
                            || pub_reexported_items.contains(&u_name));
                    let mut deps = HashSet::new();
                    for field in &u.fields.named {
                        if matches!(field.vis, syn::Visibility::Public(_)) {
                            let mut c = PubApiTypeCollector(&mut deps);
                            c.visit_type(&field.ty);
                        }
                    }
                    if u_is_pub {
                        out.insert(u_name.clone());
                        let mut c = PubApiTypeCollector(out);
                        c.visit_generics(&u.generics);
                        out.extend(deps.iter().cloned());
                    }
                    if !deps.is_empty() {
                        struct_pub_field_deps.push((u_name, deps.into_iter().collect()));
                    }
                }
                Item::Enum(e)
                    if in_pub_mod
                        && (matches!(e.vis, syn::Visibility::Public(_))
                            || pub_reexported_items.contains(&e.ident.to_string())) =>
                {
                    out.insert(e.ident.to_string());
                    let mut c = PubApiTypeCollector(out);
                    c.visit_generics(&e.generics);
                    for v in &e.variants {
                        for f in &v.fields {
                            c.visit_type(&f.ty);
                        }
                    }
                }
                Item::Impl(im) if in_pub_mod => {
                    for ii in &im.items {
                        match ii {
                            ImplItem::Fn(m) if matches!(m.vis, syn::Visibility::Public(_)) => {
                                let mut c = PubApiTypeCollector(out);
                                c.visit_generics(&im.generics);
                                c.visit_type(&im.self_ty);
                                c.visit_signature(&m.sig);
                            }
                            ImplItem::Const(cn) if matches!(cn.vis, syn::Visibility::Public(_)) => {
                                let mut c = PubApiTypeCollector(out);
                                c.visit_type(&im.self_ty);
                                c.visit_type(&cn.ty);
                            }
                            ImplItem::Type(ty) if matches!(ty.vis, syn::Visibility::Public(_)) => {
                                let mut c = PubApiTypeCollector(out);
                                c.visit_type(&im.self_ty);
                                c.visit_type(&ty.ty);
                            }
                            _ => {}
                        }
                    }
                }
                Item::Mod(m) => {
                    if let Some((_, ref inner)) = m.content {
                        let mod_pub = in_pub_mod
                            && (matches!(m.vis, syn::Visibility::Public(_))
                                || pub_reexported_mods.contains(&m.ident.to_string()));
                        walk_items(
                            inner,
                            mod_pub,
                            pub_reexported_mods,
                            pub_reexported_items,
                            out,
                            struct_pub_field_deps,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    walk_items(
        items,
        true,
        pub_reexported_mods,
        pub_reexported_items,
        out,
        &mut struct_pub_field_deps,
    );

    // Propagate through pub fields of referenced private-module structs (fixed point).
    loop {
        let mut changed = false;
        for (name, deps) in &struct_pub_field_deps {
            if out.contains(name) {
                for dep in deps {
                    if out.insert(dep.clone()) {
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
}

/// Collects symbols from `file` using [`RenameScope::Private`] protection rules.
pub fn resolve_symbols(file: &syn::File, keep_list: &[String]) -> SymbolTable {
    resolve_symbols_with_scope(file, keep_list, RenameScope::Private)
}

/// Collects symbols from `file` while respecting `keep_list`, visibility barriers, FFI/ABI items,
/// macro captures, and `scope`.
pub fn resolve_symbols_with_scope(
    file: &syn::File,
    keep_list: &[String],
    scope: RenameScope,
) -> SymbolTable {
    let mut table = SymbolTable::new();
    for keep in keep_list {
        table.protected_names.insert(keep.clone());
        table.protected_fields.insert(keep.clone());
    }
    let has_child_modules = items_have_external_child_mod(&file.items);
    let mut pub_reexported_mods = HashSet::new();
    let mut pub_reexported_items = HashSet::new();
    collect_pub_reexported(
        &file.items,
        &mut pub_reexported_mods,
        &mut pub_reexported_items,
    );
    let mut pub_api_referenced_types = HashSet::new();
    collect_pub_api_referenced_types(
        &file.items,
        &pub_reexported_mods,
        &pub_reexported_items,
        &mut pub_api_referenced_types,
    );
    let mut local_type_names = HashSet::new();
    collect_local_type_names(&file.items, &mut local_type_names);
    let mut visitor = SymbolResolverVisitor {
        table,
        scope,
        in_protected_scope: false,
        in_inline_mod: false,
        in_crate_internal_mod: false,
        has_child_modules,
        has_file_glob_import: false,
        has_test_mod_glob_import: false,
        pub_reexported_mods,
        pub_reexported_items,
        pub_api_referenced_types,
        local_type_names,
        called_free_fns: HashSet::new(),
        referenced_single_paths: HashSet::new(),
        test_mod_referenced_paths: HashSet::new(),
        inline_mod_names: HashSet::new(),
        external_mod_names: HashSet::new(),
        imported_paths: HashSet::new(),
        declared_fields: HashSet::new(),
        accessed_fields: HashSet::new(),
        accessed_struct_fields: Vec::new(),
        qualified_path_tails: Vec::new(),
        external_value_vars: HashSet::new(),
    };
    visitor.visit_file(file);
    for fn_name in &visitor.called_free_fns {
        if let Some(info) = visitor.table.symbols.get_mut(fn_name) {
            if matches!(info.kind, SymbolKind::Var | SymbolKind::Param) {
                info.is_protected = true;
                visitor.table.protected_names.insert(fn_name.clone());
            }
        }
    }
    for (first, tails) in &visitor.qualified_path_tails {
        let is_inline = visitor.inline_mod_names.contains(first);
        let is_local_type = visitor.local_type_names.contains(first);
        let is_std_or_prelude = matches!(
            first.as_str(),
            "std"
                | "core"
                | "alloc"
                | "proc_macro"
                | "test"
                | "Self"
                | "Option"
                | "Result"
                | "Vec"
                | "String"
                | "Box"
                | "Arc"
                | "Rc"
                | "Pin"
                | "Cell"
                | "RefCell"
                | "Mutex"
                | "RwLock"
                | "HashMap"
                | "HashSet"
                | "BTreeMap"
                | "BTreeSet"
                | "VecDeque"
                | "Path"
                | "PathBuf"
                | "OsStr"
                | "OsString"
                | "Cow"
                | "Ordering"
                | "Duration"
                | "Instant"
                | "SystemTime"
                | "PhantomData"
                | "NonZeroU8"
                | "NonZeroU16"
                | "NonZeroU32"
                | "NonZeroU64"
                | "NonZeroUsize"
                | "i8"
                | "i16"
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
                | "f32"
                | "f64"
                | "bool"
                | "char"
                | "str"
        );
        if is_std_or_prelude && !is_inline && !is_local_type {
            continue;
        }
        // Rust 2018+ external crate paths (e.g. `serde_json::to_string`) do not require a `use`
        // item: any multi-segment path whose leading segment is neither an inline mod nor a local
        // type declaration must protect its leading segment, and crate/module paths must protect
        // their tails cross-file.
        let is_external_mod = visitor.external_mod_names.contains(first);
        let is_external = is_external_mod
            || visitor.imported_paths.contains(first)
            || (!is_inline && !is_local_type);
        if is_inline || is_external {
            if is_external {
                visitor.table.protected_names.insert(first.clone());
            }
            for tail in tails {
                if let Some(info) = visitor.table.symbols.get_mut(tail) {
                    if !matches!(info.kind, SymbolKind::Var | SymbolKind::Param) {
                        info.is_protected = true;
                        visitor.table.protected_names.insert(tail.clone());
                    }
                }
                if is_external {
                    visitor.table.protected_names.insert(tail.clone());
                }
                if is_external_mod || visitor.imported_paths.contains(first) {
                    visitor.table.cross_file_protected.insert(tail.clone());
                }
            }
        }
    }
    for field in &visitor.accessed_fields {
        if !visitor.declared_fields.contains(field) {
            visitor.table.protected_fields.insert(field.clone());
            if let Some(info) = visitor.table.field_symbols.get_mut(field) {
                info.is_protected = true;
            }
        }
    }
    for (first, seg_len, fields) in &visitor.accessed_struct_fields {
        let is_ext_struct =
            (*seg_len >= 2 && first != "Self" && !visitor.inline_mod_names.contains(first))
                || (*seg_len == 1 && visitor.imported_paths.contains(first));
        if is_ext_struct {
            for field in fields {
                visitor.table.protected_fields.insert(field.clone());
                if let Some(info) = visitor.table.field_symbols.get_mut(field) {
                    info.is_protected = true;
                }
            }
        }
    }
    if visitor.has_test_mod_glob_import {
        for name in &visitor.test_mod_referenced_paths {
            visitor.table.cross_file_protected.insert(name.clone());
            visitor.table.protected_names.insert(name.clone());
            if let Some(info) = visitor.table.symbols.get_mut(name) {
                info.is_protected = true;
            }
        }
    }
    if visitor.has_file_glob_import {
        for name in &visitor.referenced_single_paths {
            visitor.table.cross_file_protected.insert(name.clone());
        }
        for (first, tails) in &visitor.qualified_path_tails {
            visitor.table.cross_file_protected.insert(first.clone());
            for tail in tails {
                visitor.table.cross_file_protected.insert(tail.clone());
            }
        }
    }
    visitor.table
}

struct StaticLifetimeFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for StaticLifetimeFinder {
    fn visit_lifetime(&mut self, node: &'ast syn::Lifetime) {
        if node.ident == "static" {
            self.found = true;
        }
    }
}

/// Return true if `'static` appears anywhere inside `ty` (e.g. `&'static str` or `Cow<'static, str>`).
pub fn type_mentions_static(ty: &syn::Type) -> bool {
    let mut finder = StaticLifetimeFinder { found: false };
    finder.visit_type(ty);
    finder.found
}

/// Return true if `'static` appears anywhere inside a pattern annotation (such as a closure input).
pub fn pat_mentions_static(pat: &syn::Pat) -> bool {
    let mut finder = StaticLifetimeFinder { found: false };
    finder.visit_pat(pat);
    finder.found
}

/// Return true if any input parameter, receiver type, or generic/where bound of `sig` mentions `'static`.
pub fn sig_has_static_param(sig: &syn::Signature) -> bool {
    let mut finder = StaticLifetimeFinder { found: false };
    finder.visit_generics(&sig.generics);
    if finder.found {
        return true;
    }
    sig.inputs.iter().any(|arg| match arg {
        syn::FnArg::Typed(pt) => type_mentions_static(&pt.ty),
        syn::FnArg::Receiver(r) => type_mentions_static(&r.ty),
    })
}

struct StaticParamFnCollector {
    fns: HashSet<String>,
}

impl<'ast> Visit<'ast> for StaticParamFnCollector {
    fn visit_signature(&mut self, node: &'ast syn::Signature) {
        if sig_has_static_param(node) {
            self.fns.insert(node.ident.to_string());
        }
        visit::visit_signature(self, node);
    }
}

/// Collect function/method names in `file` whose signatures take a `'static` parameter.
pub fn collect_static_param_fns(file: &syn::File) -> HashSet<String> {
    let mut collector = StaticParamFnCollector {
        fns: HashSet::new(),
    };
    collector.visit_file(file);
    collector.fns
}

struct ExcludedRefCollector<'a> {
    protected_items: &'a mut HashSet<String>,
    protected_fields: &'a mut HashSet<String>,
    fn_locals: Vec<HashSet<String>>,
}

impl<'a> ExcludedRefCollector<'a> {
    fn is_local(&self, name: &str) -> bool {
        self.fn_locals
            .iter()
            .rev()
            .any(|scope| scope.contains(name))
    }

    fn collect_pat_bindings(&mut self, pat: &syn::Pat) {
        match pat {
            syn::Pat::Ident(pi) => {
                if let Some(scope) = self.fn_locals.last_mut() {
                    scope.insert(pi.ident.to_string());
                }
                if let Some((_, sub)) = &pi.subpat {
                    self.collect_pat_bindings(sub);
                }
            }
            syn::Pat::Tuple(pt) => {
                for p in &pt.elems {
                    self.collect_pat_bindings(p);
                }
            }
            syn::Pat::Struct(ps) => {
                for fp in &ps.fields {
                    self.collect_pat_bindings(&fp.pat);
                }
            }
            syn::Pat::TupleStruct(pts) => {
                for p in &pts.elems {
                    self.collect_pat_bindings(p);
                }
            }
            syn::Pat::Slice(ps) => {
                for p in &ps.elems {
                    self.collect_pat_bindings(p);
                }
            }
            syn::Pat::Reference(pr) => self.collect_pat_bindings(&pr.pat),
            syn::Pat::Type(pt) => self.collect_pat_bindings(&pt.pat),
            syn::Pat::Paren(pp) => self.collect_pat_bindings(&pp.pat),
            syn::Pat::Or(po) => {
                for case in &po.cases {
                    self.collect_pat_bindings(case);
                }
            }
            _ => {}
        }
    }

    fn collect_use_tree(&mut self, tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Path(p) => {
                self.protected_items.insert(p.ident.to_string());
                self.collect_use_tree(&p.tree);
            }
            syn::UseTree::Name(n) => {
                let s = n.ident.to_string();
                if s != "self" {
                    self.protected_items.insert(s);
                }
            }
            syn::UseTree::Rename(r) => {
                self.protected_items.insert(r.ident.to_string());
                self.protected_items.insert(r.rename.to_string());
            }
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    self.collect_use_tree(item);
                }
            }
            syn::UseTree::Glob(_) => {}
        }
    }

    fn collect_path_segments(&mut self, path: &syn::Path, allow_single_non_local: bool) {
        if path.segments.len() >= 2 {
            for seg in &path.segments {
                self.protected_items.insert(seg.ident.to_string());
            }
        } else if allow_single_non_local {
            if let Some(seg) = path.segments.first() {
                let s = seg.ident.to_string();
                if !self.is_local(&s) {
                    self.protected_items.insert(s);
                }
            }
        }
    }

    fn scan_macro_tokens(
        &mut self,
        stream: proc_macro2::TokenStream,
        protect_standalone_idents: bool,
    ) {
        let tokens: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
        for i in 0..tokens.len() {
            let prev_is_single_dot = i > 0
                && matches!(
                    &tokens[i - 1],
                    proc_macro2::TokenTree::Punct(p) if p.as_char() == '.'
                )
                && !(i >= 2
                    && matches!(
                        &tokens[i - 2],
                        proc_macro2::TokenTree::Punct(p) if p.as_char() == '.'
                    ));
            match &tokens[i] {
                proc_macro2::TokenTree::Punct(p) if p.as_char() == '.' => {
                    if let Some(proc_macro2::TokenTree::Ident(id)) = tokens.get(i + 1) {
                        let s = id.to_string();
                        if matches!(
                            tokens.get(i + 2),
                            Some(proc_macro2::TokenTree::Group(g))
                                if g.delimiter() == proc_macro2::Delimiter::Parenthesis
                        ) {
                            self.protected_items.insert(s);
                        } else {
                            self.protected_fields.insert(s);
                        }
                    }
                }
                proc_macro2::TokenTree::Ident(id) => {
                    let s = id.to_string();
                    if matches!(tokens.get(i + 1), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == ':')
                        && matches!(tokens.get(i + 2), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == ':')
                    {
                        self.protected_items.insert(s);
                        if let Some(proc_macro2::TokenTree::Ident(id2)) = tokens.get(i + 3) {
                            self.protected_items.insert(id2.to_string());
                        }
                    } else if i >= 2
                        && matches!(tokens.get(i - 1), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == ':')
                        && matches!(tokens.get(i - 2), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == ':')
                    {
                        self.protected_items.insert(s);
                    } else if matches!(
                        tokens.get(i + 1),
                        Some(proc_macro2::TokenTree::Group(g))
                            if g.delimiter() == proc_macro2::Delimiter::Parenthesis
                    ) {
                        if !self.is_local(&s) {
                            self.protected_items.insert(s);
                        }
                    } else if protect_standalone_idents
                        && !prev_is_single_dot
                        && !self.is_local(&s)
                        && !is_non_symbol_keyword(&s)
                    {
                        self.protected_items.insert(s);
                    }
                }
                proc_macro2::TokenTree::Literal(lit) => {
                    let ts = proc_macro2::TokenStream::from(proc_macro2::TokenTree::Literal(
                        lit.clone(),
                    ));
                    if let Ok(lit_str) = syn::parse2::<syn::LitStr>(ts) {
                        for_each_format_captured_ident(&lit_str.value(), |ident| {
                            if !self.is_local(ident) {
                                self.protected_items.insert(ident.to_string());
                            }
                        });
                    }
                }
                proc_macro2::TokenTree::Group(g) => {
                    self.scan_macro_tokens(g.stream(), protect_standalone_idents);
                }
                _ => {}
            }
        }
    }
}

fn is_non_symbol_keyword(s: &str) -> bool {
    matches!(
        s,
        "_" | "as"
            | "async"
            | "await"
            | "break"
            | "const"
            | "continue"
            | "crate"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
    )
}

impl<'ast, 'a> Visit<'ast> for ExcludedRefCollector<'a> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        self.collect_use_tree(&node.tree);
        visit::visit_item_use(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let mut scope = HashSet::new();
        for arg in &node.sig.inputs {
            if let syn::FnArg::Typed(pt) = arg {
                self.fn_locals.push(HashSet::new());
                self.collect_pat_bindings(&pt.pat);
                if let Some(inner) = self.fn_locals.pop() {
                    scope.extend(inner);
                }
            }
        }
        self.fn_locals.push(scope);
        visit::visit_item_fn(self, node);
        self.fn_locals.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let mut scope = HashSet::new();
        for arg in &node.sig.inputs {
            if let syn::FnArg::Typed(pt) = arg {
                self.fn_locals.push(HashSet::new());
                self.collect_pat_bindings(&pt.pat);
                if let Some(inner) = self.fn_locals.pop() {
                    scope.extend(inner);
                }
            }
        }
        self.fn_locals.push(scope);
        visit::visit_impl_item_fn(self, node);
        self.fn_locals.pop();
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        self.fn_locals.push(HashSet::new());
        visit::visit_block(self, node);
        self.fn_locals.pop();
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        self.fn_locals.push(HashSet::new());
        for input in &node.inputs {
            self.visit_pat(input);
            self.collect_pat_bindings(input);
        }
        self.visit_expr(&node.body);
        self.fn_locals.pop();
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        self.fn_locals.push(HashSet::new());
        self.visit_pat(&node.pat);
        self.collect_pat_bindings(&node.pat);
        if let Some((_, guard)) = &node.guard {
            self.visit_expr(guard);
        }
        self.visit_expr(&node.body);
        self.fn_locals.pop();
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.visit_expr(&node.expr);
        self.fn_locals.push(HashSet::new());
        self.visit_pat(&node.pat);
        self.collect_pat_bindings(&node.pat);
        self.visit_block(&node.body);
        self.fn_locals.pop();
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let Some(init) = &node.init {
            self.visit_expr(&init.expr);
            if let Some((_, diverge)) = &init.diverge {
                self.visit_expr(diverge);
            }
        }
        self.visit_pat(&node.pat);
        self.collect_pat_bindings(&node.pat);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        self.collect_path_segments(&node.path, true);
        visit::visit_expr_path(self, node);
    }

    fn visit_type_path(&mut self, node: &'ast syn::TypePath) {
        self.collect_path_segments(&node.path, true);
        visit::visit_type_path(self, node);
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        self.collect_path_segments(&node.path, true);
        for fv in &node.fields {
            if let syn::Member::Named(id) = &fv.member {
                self.protected_fields.insert(id.to_string());
            }
        }
        visit::visit_expr_struct(self, node);
    }

    fn visit_pat_struct(&mut self, node: &'ast syn::PatStruct) {
        self.collect_path_segments(&node.path, true);
        for fp in &node.fields {
            if let syn::Member::Named(id) = &fp.member {
                self.protected_fields.insert(id.to_string());
            }
        }
        visit::visit_pat_struct(self, node);
    }

    fn visit_pat_tuple_struct(&mut self, node: &'ast syn::PatTupleStruct) {
        self.collect_path_segments(&node.path, true);
        visit::visit_pat_tuple_struct(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
        if let syn::Member::Named(id) = &node.member {
            self.protected_fields.insert(id.to_string());
        }
        visit::visit_expr_field(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.protected_items.insert(node.method.to_string());
        visit::visit_expr_method_call(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        for_each_format_captured_ident(&node.value(), |ident| {
            if !self.is_local(ident) {
                self.protected_items.insert(ident.to_string());
            }
        });
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.collect_path_segments(&node.path, true);
        let parsed_as_exprs = if let Ok(exprs) = syn::parse::Parser::parse2(
            syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated,
            node.tokens.clone(),
        ) {
            for e in &exprs {
                self.visit_expr(e);
            }
            true
        } else {
            false
        };
        self.scan_macro_tokens(node.tokens.clone(), !parsed_as_exprs);
    }
}

/// Collect symbol and field names referenced by an excluded Rust source file
/// (e.g. `**/tests/**`) so `--crate-internal` renaming will not break targets
/// that still compile un-obfuscated files during `cargo check --tests`.
pub fn collect_excluded_file_references(
    file: &syn::File,
    protected_items: &mut HashSet<String>,
    protected_fields: &mut HashSet<String>,
) {
    let mut collector = ExcludedRefCollector {
        protected_items,
        protected_fields,
        fn_locals: Vec::new(),
    };
    collector.visit_file(file);
}
