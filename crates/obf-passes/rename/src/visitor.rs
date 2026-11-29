use crate::token_rewriter::{rewrite_token_stream, MacroTokenContext};
use std::collections::{HashMap, HashSet};
use syn::visit_mut::{self, VisitMut};
use syn::{
    Attribute, ExprField, ExprPath, ExprStruct, Field, Ident, ImplItemFn, ItemConst, ItemEnum,
    ItemFn, ItemImpl, ItemMod, ItemStatic, ItemStruct, ItemTrait, ItemType, ItemUnion, ItemUse,
    Member, PatIdent, PatStruct, PatTupleStruct, Path, TraitBound, TypePath,
};

pub(crate) struct RenameVisitor<'a> {
    pub rename_map: &'a HashMap<String, String>,
    pub type_rename_map: &'a HashMap<String, String>,
    pub field_rename_map: &'a HashMap<String, String>,
    pub inline_mod_names: &'a HashSet<String>,
    pub skip_item_bodies: &'a HashSet<String>,
}

impl<'a> RenameVisitor<'a> {
    fn maybe_rename_ident(&self, ident: &mut Ident) {
        let key = ident.to_string();
        if let Some(new_name) = self
            .rename_map
            .get(&key)
            .or_else(|| self.type_rename_map.get(&key))
        {
            *ident = Ident::new(new_name, ident.span());
        }
    }

    fn maybe_rename_type_ident(&self, ident: &mut Ident) {
        let key = ident.to_string();
        if let Some(new_name) = self.type_rename_map.get(&key) {
            *ident = Ident::new(new_name, ident.span());
        }
    }

    fn maybe_rename_path_head(&self, ident: &mut Ident) {
        let key = ident.to_string();
        if let Some(new_name) = self.type_rename_map.get(&key).or_else(|| {
            self.inline_mod_names
                .contains(&key)
                .then(|| self.rename_map.get(&key))
                .flatten()
        }) {
            *ident = Ident::new(new_name, ident.span());
        }
    }

    fn maybe_rename_syn_path(&self, path: &mut Path, allow_value_single: bool) {
        if path.leading_colon.is_some() {
            return;
        }
        if path.segments.len() == 1 {
            if allow_value_single {
                self.maybe_rename_ident(&mut path.segments[0].ident);
            } else {
                self.maybe_rename_type_ident(&mut path.segments[0].ident);
            }
        } else if path.segments.len() >= 2 {
            let first = path.segments[0].ident.to_string();
            let walk_start = if matches!(first.as_str(), "self" | "super" | "crate") {
                Some(1usize)
            } else if self.inline_mod_names.contains(&first) {
                Some(0usize)
            } else {
                None
            };
            if let Some(skip_count) = walk_start {
                let last_idx = path.segments.len() - 1;
                for (idx, seg) in path.segments.iter_mut().enumerate().skip(skip_count) {
                    let s = seg.ident.to_string();
                    if idx < last_idx {
                        if idx == 0 && self.inline_mod_names.contains(&s) {
                            if let Some(new_name) = self.rename_map.get(&s) {
                                seg.ident = Ident::new(new_name, seg.ident.span());
                            }
                        } else if let Some(new_name) = self.type_rename_map.get(&s) {
                            // E.g. `self::MyEnum::Variant` or `crate::MyType::assoc_fn`:
                            // rename the type segment and stop so variants/associated items are untouched.
                            seg.ident = Ident::new(new_name, seg.ident.span());
                            break;
                        } else if self.inline_mod_names.contains(&s) {
                            if let Some(new_name) = self.rename_map.get(&s) {
                                seg.ident = Ident::new(new_name, seg.ident.span());
                            }
                        } else if s == "super" || s == "self" {
                            continue;
                        } else {
                            // Segment belongs to an external or separate module (e.g. `crate::other_mod::helper`);
                            // stop so we never corrupt symbols from another module.
                            break;
                        }
                    } else if allow_value_single {
                        self.maybe_rename_ident(&mut seg.ident);
                    } else {
                        self.maybe_rename_type_ident(&mut seg.ident);
                    }
                }
            } else {
                self.maybe_rename_path_head(&mut path.segments[0].ident);
            }
        }
    }

    fn maybe_rename_qself_prefix(&self, path: &mut Path, prefix_len: usize) {
        if prefix_len == 0 || prefix_len > path.segments.len() || path.leading_colon.is_some() {
            return;
        }
        if prefix_len == 1 {
            self.maybe_rename_type_ident(&mut path.segments[0].ident);
            return;
        }
        let first = path.segments[0].ident.to_string();
        let walk_start = if matches!(first.as_str(), "self" | "super" | "crate") {
            Some(1usize)
        } else if self.inline_mod_names.contains(&first) {
            Some(0usize)
        } else {
            None
        };
        if let Some(skip_count) = walk_start {
            let last_idx = prefix_len - 1;
            for (idx, seg) in path
                .segments
                .iter_mut()
                .take(prefix_len)
                .enumerate()
                .skip(skip_count)
            {
                let s = seg.ident.to_string();
                if idx < last_idx {
                    if self.inline_mod_names.contains(&s) {
                        if let Some(new_name) = self.rename_map.get(&s) {
                            seg.ident = Ident::new(new_name, seg.ident.span());
                        }
                    } else if s == "super" || s == "self" {
                        continue;
                    } else {
                        break;
                    }
                } else {
                    self.maybe_rename_type_ident(&mut seg.ident);
                }
            }
        } else {
            self.maybe_rename_path_head(&mut path.segments[0].ident);
        }
    }

    fn rewrite_use_tree(&self, tree: &mut syn::UseTree, in_local_scope: bool) {
        match tree {
            syn::UseTree::Path(p) => {
                let s = p.ident.to_string();
                if matches!(s.as_str(), "self" | "super" | "crate") {
                    self.rewrite_use_tree(&mut p.tree, true);
                } else if in_local_scope {
                    if let Some(new_name) = self.type_rename_map.get(&s) {
                        // `use self::MyEnum::Variant;` -> rename type, do not touch enum variants.
                        p.ident = Ident::new(new_name, p.ident.span());
                    } else if self.inline_mod_names.contains(&s) {
                        if let Some(new_name) = self.rename_map.get(&s) {
                            p.ident = Ident::new(new_name, p.ident.span());
                        }
                        self.rewrite_use_tree(&mut p.tree, true);
                    }
                    // Otherwise external/other-module path (e.g. `use crate::other_mod::foo;`): stop.
                } else if self.inline_mod_names.contains(&s) {
                    if let Some(new_name) = self.rename_map.get(&s) {
                        p.ident = Ident::new(new_name, p.ident.span());
                    }
                    self.rewrite_use_tree(&mut p.tree, true);
                } else if let Some(new_name) = self.type_rename_map.get(&s) {
                    p.ident = Ident::new(new_name, p.ident.span());
                }
            }
            syn::UseTree::Name(n) => {
                if in_local_scope {
                    self.maybe_rename_ident(&mut n.ident);
                }
            }
            syn::UseTree::Rename(r) => {
                if in_local_scope {
                    self.maybe_rename_ident(&mut r.ident);
                }
            }
            syn::UseTree::Group(g) => {
                for item in &mut g.items {
                    self.rewrite_use_tree(item, in_local_scope);
                }
            }
            syn::UseTree::Glob(_) => {}
        }
    }

    fn maybe_rename_field_ident(&self, ident: &mut Ident) {
        let key = ident.to_string();
        if let Some(new_name) = self.field_rename_map.get(&key) {
            *ident = Ident::new(new_name, ident.span());
        }
    }
}

impl<'a> VisitMut for RenameVisitor<'a> {
    fn visit_attribute_mut(&mut self, _node: &mut Attribute) {}

    fn visit_item_use_mut(&mut self, node: &mut ItemUse) {
        if node.leading_colon.is_none() {
            self.rewrite_use_tree(&mut node.tree, false);
        }
    }

    fn visit_item_fn_mut(&mut self, node: &mut ItemFn) {
        let fn_name = node.sig.ident.to_string();
        if self.skip_item_bodies.contains(&fn_name) || obf_parser::is_reserved_obf_ident(&fn_name) {
            return;
        }
        self.maybe_rename_ident(&mut node.sig.ident);
        visit_mut::visit_item_fn_mut(self, node);
    }

    fn visit_impl_item_fn_mut(&mut self, node: &mut ImplItemFn) {
        visit_mut::visit_impl_item_fn_mut(self, node);
    }

    fn visit_item_struct_mut(&mut self, node: &mut ItemStruct) {
        self.maybe_rename_type_ident(&mut node.ident);
        visit_mut::visit_item_struct_mut(self, node);
    }

    fn visit_item_enum_mut(&mut self, node: &mut ItemEnum) {
        self.maybe_rename_type_ident(&mut node.ident);
        visit_mut::visit_item_enum_mut(self, node);
    }

    fn visit_item_trait_mut(&mut self, node: &mut ItemTrait) {
        self.maybe_rename_type_ident(&mut node.ident);
        visit_mut::visit_item_trait_mut(self, node);
    }

    fn visit_item_type_mut(&mut self, node: &mut ItemType) {
        self.maybe_rename_type_ident(&mut node.ident);
        visit_mut::visit_item_type_mut(self, node);
    }

    fn visit_item_union_mut(&mut self, node: &mut ItemUnion) {
        self.maybe_rename_type_ident(&mut node.ident);
        visit_mut::visit_item_union_mut(self, node);
    }

    fn visit_item_mod_mut(&mut self, node: &mut ItemMod) {
        if node.content.is_some() {
            self.maybe_rename_ident(&mut node.ident);
            visit_mut::visit_item_mod_mut(self, node);
        }
    }

    fn visit_item_impl_mut(&mut self, node: &mut ItemImpl) {
        if let Some((_, trait_path, _)) = &mut node.trait_ {
            self.maybe_rename_syn_path(trait_path, false);
        }
        visit_mut::visit_item_impl_mut(self, node);
    }

    fn visit_trait_bound_mut(&mut self, node: &mut TraitBound) {
        self.maybe_rename_syn_path(&mut node.path, false);
        visit_mut::visit_trait_bound_mut(self, node);
    }

    fn visit_item_const_mut(&mut self, node: &mut ItemConst) {
        self.maybe_rename_ident(&mut node.ident);
        visit_mut::visit_item_const_mut(self, node);
    }

    fn visit_item_static_mut(&mut self, node: &mut ItemStatic) {
        self.maybe_rename_ident(&mut node.ident);
        visit_mut::visit_item_static_mut(self, node);
    }

    fn visit_field_mut(&mut self, node: &mut Field) {
        if let Some(ident) = &mut node.ident {
            self.maybe_rename_field_ident(ident);
        }
        visit_mut::visit_field_mut(self, node);
    }

    fn visit_pat_ident_mut(&mut self, node: &mut PatIdent) {
        self.maybe_rename_ident(&mut node.ident);
        visit_mut::visit_pat_ident_mut(self, node);
    }

    fn visit_expr_path_mut(&mut self, node: &mut ExprPath) {
        if node.qself.is_none() {
            self.maybe_rename_syn_path(&mut node.path, true);
        } else if let Some(ref qs) = node.qself {
            self.maybe_rename_qself_prefix(&mut node.path, qs.position);
        }
        visit_mut::visit_expr_path_mut(self, node);
    }

    fn visit_type_path_mut(&mut self, node: &mut TypePath) {
        if node.qself.is_none() {
            self.maybe_rename_syn_path(&mut node.path, false);
        } else if let Some(ref qs) = node.qself {
            self.maybe_rename_qself_prefix(&mut node.path, qs.position);
        }
        visit_mut::visit_type_path_mut(self, node);
    }

    fn visit_generic_argument_mut(&mut self, node: &mut syn::GenericArgument) {
        // `syn` parses bare const generic arguments like `.as_chunks::<TS>()` as
        // `GenericArgument::Type(Type::Path(TS))`, so allow value/const renames here too.
        if let syn::GenericArgument::Type(syn::Type::Path(tp)) = node {
            if tp.qself.is_none() {
                self.maybe_rename_syn_path(&mut tp.path, true);
                visit_mut::visit_type_path_mut(self, tp);
                return;
            }
        }
        visit_mut::visit_generic_argument_mut(self, node);
    }

    fn visit_expr_struct_mut(&mut self, node: &mut ExprStruct) {
        self.maybe_rename_syn_path(&mut node.path, false);
        for field_val in &mut node.fields {
            if let Member::Named(ident) = &mut field_val.member {
                let key = ident.to_string();
                if field_val.colon_token.is_none()
                    && (self.field_rename_map.contains_key(&key)
                        || self.rename_map.contains_key(&key))
                {
                    field_val.colon_token = Some(Default::default());
                }
                if let Some(new_name) = self.field_rename_map.get(&key) {
                    *ident = Ident::new(new_name, ident.span());
                }
            }
        }
        visit_mut::visit_expr_struct_mut(self, node);
    }

    fn visit_pat_struct_mut(&mut self, node: &mut PatStruct) {
        self.maybe_rename_syn_path(&mut node.path, false);
        for field_pat in &mut node.fields {
            if let Member::Named(ident) = &mut field_pat.member {
                let key = ident.to_string();
                if field_pat.colon_token.is_none()
                    && (self.field_rename_map.contains_key(&key)
                        || self.rename_map.contains_key(&key))
                {
                    field_pat.colon_token = Some(Default::default());
                }
                if let Some(new_name) = self.field_rename_map.get(&key) {
                    *ident = Ident::new(new_name, ident.span());
                }
            }
        }
        visit_mut::visit_pat_struct_mut(self, node);
    }

    fn visit_pat_tuple_struct_mut(&mut self, node: &mut PatTupleStruct) {
        self.maybe_rename_syn_path(&mut node.path, false);
        visit_mut::visit_pat_tuple_struct_mut(self, node);
    }

    fn visit_expr_field_mut(&mut self, node: &mut ExprField) {
        if let Member::Named(ident) = &mut node.member {
            self.maybe_rename_field_ident(ident);
        }
        visit_mut::visit_expr_field_mut(self, node);
    }

    fn visit_item_macro_mut(&mut self, node: &mut syn::ItemMacro) {
        let is_macro_rules = node.ident.is_some()
            || node
                .mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "macro_rules");
        if is_macro_rules {
            return;
        }
        visit_mut::visit_item_macro_mut(self, node);
    }

    fn visit_macro_mut(&mut self, node: &mut syn::Macro) {
        let macro_name = node
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if matches!(
            macro_name.as_str(),
            "asm"
                | "global_asm"
                | "naked_asm"
                | "cfg"
                | "stringify"
                | "concat"
                | "env"
                | "option_env"
                | "include"
                | "include_str"
                | "include_bytes"
                | "file"
                | "line"
                | "column"
                | "module_path"
                | "compile_error"
                | "macro_rules"
                | "quote"
                | "quote_spanned"
        ) {
            return;
        }
        let format_arg_idx = match macro_name.as_str() {
            "format" | "format_args" | "print" | "println" | "eprint" | "eprintln" | "panic"
            | "panic_any" | "todo" | "unimplemented" | "unreachable" => Some(0usize),
            "write" | "writeln" | "assert" | "debug_assert" => Some(1usize),
            "assert_eq" | "assert_ne" | "debug_assert_eq" | "debug_assert_ne" => Some(2usize),
            _ => None,
        };
        node.tokens = rewrite_token_stream(
            node.tokens.clone(),
            self.rename_map,
            self.type_rename_map,
            self.field_rename_map,
            self.inline_mod_names,
            format_arg_idx,
            MacroTokenContext::TopLevel,
        );
    }
}
