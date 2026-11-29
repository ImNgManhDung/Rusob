use crate::compiler::types::{VmScalar, VmType};
use std::collections::{HashMap, HashSet};
use syn::visit::{self, Visit};
use syn::{
    BinOp, Block, Expr, FnArg, GenericArgument, GenericParam, ImplItemFn, Item, ItemFn, Lit, Local,
    Pat, PathArguments, Signature, Stmt, UnOp,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverKind {
    None,
    Shared,
    Mut,
}

#[derive(Debug, Clone)]
pub struct FnSigInfo {
    pub param_types: Vec<VmType>,
    pub ret_type: VmType,
    pub requires_mut_self: bool,
}

pub fn impl_target_type_name(impl_block: &syn::ItemImpl) -> Option<String> {
    if impl_block
        .generics
        .params
        .iter()
        .any(|p| !matches!(p, GenericParam::Lifetime(_)))
    {
        return None;
    }
    let syn::Type::Path(tp) = impl_block.self_ty.as_ref() else {
        return None;
    };
    if tp.qself.is_some() || tp.path.leading_colon.is_some() || tp.path.segments.len() != 1 {
        return None;
    }
    let seg = &tp.path.segments[0];
    if !seg.arguments.is_empty() {
        return None;
    }
    Some(seg.ident.to_string())
}

pub fn inherent_impl_type_name(impl_block: &syn::ItemImpl) -> Option<String> {
    if impl_block.trait_.is_some() {
        return None;
    }
    impl_target_type_name(impl_block)
}

pub fn member_key(member: &syn::Member) -> String {
    match member {
        syn::Member::Named(id) => id.to_string(),
        syn::Member::Unnamed(idx) => idx.index.to_string(),
    }
}

#[derive(Debug, Default)]
pub struct FileFnSigMap {
    sigs: HashMap<(Vec<String>, String), FnSigInfo>,
    method_sigs: HashMap<(Vec<String>, String), FnSigInfo>,
    struct_fields: HashMap<(Vec<String>, String), HashMap<String, VmType>>,
    is_crate_root: bool,
}

#[derive(Default)]
struct ScanDedupState {
    seen_fn_keys: HashSet<(Vec<String>, String)>,
    ambiguous_fns: HashSet<(Vec<String>, String)>,
    seen_method_keys: HashSet<(Vec<String>, String)>,
    ambiguous_methods: HashSet<(Vec<String>, String)>,
    seen_struct_keys: HashSet<(Vec<String>, String)>,
    ambiguous_structs: HashSet<(Vec<String>, String)>,
}

impl FileFnSigMap {
    pub fn collect(file: &syn::File) -> Self {
        Self::collect_with_root(file, true)
    }

    pub fn collect_with_root(file: &syn::File, is_crate_root: bool) -> Self {
        let mut map = Self {
            sigs: HashMap::new(),
            method_sigs: HashMap::new(),
            struct_fields: HashMap::new(),
            is_crate_root,
        };
        let mut mod_path = Vec::new();
        let mut dedup = ScanDedupState::default();
        Self::scan_items(&file.items, &mut mod_path, &mut map, &mut dedup);
        map
    }

    fn record_fn_or_method(
        mod_path: &[String],
        sig: &Signature,
        map: &mut Self,
        dedup: &mut ScanDedupState,
    ) {
        let key = (mod_path.to_vec(), sig.ident.to_string());
        let has_receiver = matches!(sig.inputs.first(), Some(FnArg::Receiver(_)));
        if has_receiver {
            if !dedup.seen_method_keys.insert(key.clone()) || dedup.ambiguous_methods.contains(&key)
            {
                map.method_sigs.remove(&key);
                dedup.ambiguous_methods.insert(key);
            } else if let Some(info) = Self::extract_word_sig_inner(sig, true) {
                map.method_sigs.insert(key, info);
            }
        } else if !dedup.seen_fn_keys.insert(key.clone()) || dedup.ambiguous_fns.contains(&key) {
            // Duplicate fn names (e.g. mutually exclusive `#[cfg]` items, even when
            // the first has a non-word signature) must not silently register/overwrite.
            map.sigs.remove(&key);
            dedup.ambiguous_fns.insert(key);
        } else if let Some(info) = Self::extract_word_sig_inner(sig, false) {
            map.sigs.insert(key, info);
        }
    }

    fn record_struct(
        mod_path: &[String],
        item_struct: &syn::ItemStruct,
        map: &mut Self,
        dedup: &mut ScanDedupState,
    ) {
        let key = (mod_path.to_vec(), item_struct.ident.to_string());
        if !dedup.seen_struct_keys.insert(key.clone()) || dedup.ambiguous_structs.contains(&key) {
            map.struct_fields.remove(&key);
            dedup.ambiguous_structs.insert(key);
            return;
        }
        if item_struct
            .generics
            .params
            .iter()
            .any(|p| !matches!(p, GenericParam::Lifetime(_)))
        {
            return;
        }
        let mut fields = HashMap::new();
        match &item_struct.fields {
            syn::Fields::Named(named) => {
                for f in &named.named {
                    if let Some(ident) = &f.ident {
                        if let Some(ty) = VmType::from_syn_type(&f.ty) {
                            if ty.is_word_value() && ty != VmType::Unit {
                                fields.insert(ident.to_string(), ty);
                            }
                        }
                    }
                }
            }
            syn::Fields::Unnamed(unnamed) => {
                for (idx, f) in unnamed.unnamed.iter().enumerate() {
                    if let Some(ty) = VmType::from_syn_type(&f.ty) {
                        if ty.is_word_value() && ty != VmType::Unit {
                            fields.insert(idx.to_string(), ty);
                        }
                    }
                }
            }
            syn::Fields::Unit => {}
        }
        map.struct_fields.insert(key, fields);
    }

    fn scan_items(
        items: &[Item],
        mod_path: &mut Vec<String>,
        map: &mut Self,
        dedup: &mut ScanDedupState,
    ) {
        for item in items {
            match item {
                Item::Fn(func) => {
                    Self::record_fn_or_method(mod_path, &func.sig, map, dedup);
                }
                Item::Struct(item_struct) => {
                    Self::record_struct(mod_path, item_struct, map, dedup);
                }
                Item::Impl(impl_block) => {
                    if let Some(ty_name) = inherent_impl_type_name(impl_block) {
                        mod_path.push(ty_name);
                        for impl_item in &impl_block.items {
                            if let syn::ImplItem::Fn(func) = impl_item {
                                Self::record_fn_or_method(mod_path, &func.sig, map, dedup);
                            }
                        }
                        mod_path.pop();
                    }
                }
                Item::Mod(m) => {
                    if let Some((_, inner)) = &m.content {
                        mod_path.push(m.ident.to_string());
                        Self::scan_items(inner, mod_path, map, dedup);
                        mod_path.pop();
                    }
                }
                _ => {}
            }
        }
    }

    fn extract_word_sig_inner(sig: &Signature, allow_receiver: bool) -> Option<FnSigInfo> {
        if sig
            .generics
            .params
            .iter()
            .any(|p| !matches!(p, GenericParam::Lifetime(_)))
        {
            return None;
        }
        let mut param_types = Vec::new();
        let mut requires_mut_self = false;
        for arg in &sig.inputs {
            match arg {
                FnArg::Receiver(rec) => {
                    if !allow_receiver || rec.reference.is_none() || rec.colon_token.is_some() {
                        return None;
                    }
                    requires_mut_self = rec.mutability.is_some();
                }
                FnArg::Typed(pt) => {
                    let ty = VmType::from_syn_type(&pt.ty)?;
                    if !ty.is_word_value() {
                        return None;
                    }
                    param_types.push(ty);
                }
            }
        }
        let ret_type = VmType::from_return_type(&sig.output)?;
        if !ret_type.is_word_value() {
            return None;
        }
        Some(FnSigInfo {
            param_types,
            ret_type,
            requires_mut_self,
        })
    }

    pub fn lookup_impl_method(
        &self,
        current_mod: &[String],
        current_impl_ty: Option<&str>,
        method: &str,
    ) -> Option<&FnSigInfo> {
        let ty_name = current_impl_ty?;
        let mut path = current_mod.to_vec();
        path.push(ty_name.to_string());
        self.method_sigs.get(&(path, method.to_string()))
    }

    pub fn lookup_struct_field(
        &self,
        current_mod: &[String],
        current_impl_ty: Option<&str>,
        field: &str,
    ) -> Option<VmType> {
        let ty_name = current_impl_ty?;
        self.struct_fields
            .get(&(current_mod.to_vec(), ty_name.to_string()))
            .and_then(|fields| fields.get(field).copied())
    }

    pub fn lookup(&self, current_mod: &[String], path: &syn::Path) -> Option<&FnSigInfo> {
        self.lookup_in_impl(current_mod, None, path)
    }

    pub fn lookup_in_impl(
        &self,
        current_mod: &[String],
        current_impl_ty: Option<&str>,
        path: &syn::Path,
    ) -> Option<&FnSigInfo> {
        if path.leading_colon.is_some() || path.segments.is_empty() {
            return None;
        }
        let segs: Vec<String> = path
            .segments
            .iter()
            .filter(|s| s.arguments.is_empty())
            .map(|s| s.ident.to_string())
            .collect();
        if segs.len() != path.segments.len() {
            return None;
        }
        if segs.len() == 2 && segs[0] == "Self" {
            let ty_name = current_impl_ty?;
            let mut resolved_mod = current_mod.to_vec();
            resolved_mod.push(ty_name.to_string());
            return self.sigs.get(&(resolved_mod, segs[1].clone()));
        }
        if segs[0] == "crate" {
            if !self.is_crate_root {
                return None;
            }
            let fn_name = segs.last()?.clone();
            let mod_p = segs[1..segs.len() - 1].to_vec();
            return self.sigs.get(&(mod_p, fn_name));
        }
        let mut resolved_mod = current_mod.to_vec();
        let mut idx = 0usize;
        while idx + 1 < segs.len() && segs[idx] == "super" {
            resolved_mod.pop()?;
            idx += 1;
        }
        while idx + 1 < segs.len() {
            resolved_mod.push(segs[idx].clone());
            idx += 1;
        }
        let fn_name = segs.last()?.clone();
        self.sigs.get(&(resolved_mod, fn_name))
    }
}

#[derive(Debug, Clone)]
pub struct UnsupportedReason(pub String);

impl std::fmt::Display for UnsupportedReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VariantKind {
    OptionSome,
    OptionNone,
    ResultOk,
    ResultErr,
}

/// Parses bare (`Some`/`None`/`Ok`/`Err`) or `Option::*`/`Result::*` paths (with optional turbofish).
pub fn parse_variant_path(
    path: &syn::Path,
) -> Result<Option<(VariantKind, Vec<VmScalar>)>, UnsupportedReason> {
    if path.segments.is_empty() {
        return Ok(None);
    }

    let idents: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    let names: Vec<&str> = idents.iter().map(String::as_str).collect();

    let kind = if path.leading_colon.is_some() {
        match names.as_slice() {
            ["core", "option", "Option", "Some"] | ["std", "option", "Option", "Some"] => {
                VariantKind::OptionSome
            }
            ["core", "option", "Option", "None"] | ["std", "option", "Option", "None"] => {
                VariantKind::OptionNone
            }
            ["core", "result", "Result", "Ok"] | ["std", "result", "Result", "Ok"] => {
                VariantKind::ResultOk
            }
            ["core", "result", "Result", "Err"] | ["std", "result", "Result", "Err"] => {
                VariantKind::ResultErr
            }
            _ => return Ok(None),
        }
    } else {
        match names.as_slice() {
            ["Some"]
            | ["Option", "Some"]
            | ["core", "option", "Option", "Some"]
            | ["std", "option", "Option", "Some"] => VariantKind::OptionSome,
            ["None"]
            | ["Option", "None"]
            | ["core", "option", "Option", "None"]
            | ["std", "option", "Option", "None"] => VariantKind::OptionNone,
            ["Ok"]
            | ["Result", "Ok"]
            | ["core", "result", "Result", "Ok"]
            | ["std", "result", "Result", "Ok"] => VariantKind::ResultOk,
            ["Err"]
            | ["Result", "Err"]
            | ["core", "result", "Result", "Err"]
            | ["std", "result", "Result", "Err"] => VariantKind::ResultErr,
            _ => return Ok(None),
        }
    };

    let expected_arg_count = match kind {
        VariantKind::OptionSome | VariantKind::OptionNone => 1usize,
        VariantKind::ResultOk | VariantKind::ResultErr => 2usize,
    };

    let mut turbo_scalars: Option<Vec<VmScalar>> = None;
    let seg_len = path.segments.len();
    for (idx, seg) in path.segments.iter().enumerate() {
        if seg.arguments.is_empty() {
            continue;
        }
        // Only the Option/Result type segment (seg_len - 2) or the variant segment (seg_len - 1)
        // may carry turbofish type arguments.
        let can_have_args = idx + 1 == seg_len || (seg_len >= 2 && idx + 2 == seg_len);
        if !can_have_args || turbo_scalars.is_some() {
            return Err(UnsupportedReason(
                "unsupported generic arguments on Option/Result path".to_string(),
            ));
        }
        let PathArguments::AngleBracketed(ab) = &seg.arguments else {
            return Err(UnsupportedReason(
                "unsupported path arguments on Option/Result".to_string(),
            ));
        };
        if ab.args.len() != expected_arg_count {
            return Err(UnsupportedReason(
                "unexpected type argument count on Option/Result".to_string(),
            ));
        }
        let mut parsed = Vec::with_capacity(ab.args.len());
        for ga in &ab.args {
            let GenericArgument::Type(ty) = ga else {
                return Err(UnsupportedReason(
                    "non-type generic argument on Option/Result".to_string(),
                ));
            };
            let scalar = VmType::from_syn_type(ty)
                .and_then(|t| t.as_scalar())
                .ok_or_else(|| {
                    UnsupportedReason(
                        "Option/Result generic argument must be () or supported scalar".to_string(),
                    )
                })?;
            parsed.push(scalar);
        }
        turbo_scalars = Some(parsed);
    }

    Ok(Some((kind, turbo_scalars.unwrap_or_default())))
}

#[derive(Debug, Clone)]
pub struct ResolvedTypes {
    expr_types: HashMap<usize, VmType>,
    local_types: HashMap<usize, VmType>,
    pub param_types: Vec<(String, VmType)>,
    pub ret_type: VmType,
    pub call_info: HashMap<usize, (Vec<VmType>, VmType, bool)>,
    pub method_call_info: HashMap<usize, (Vec<VmType>, VmType, bool)>,
    pub slice_indices: HashMap<String, u8>,
    pub mut_slice_indices: HashMap<String, u8>,
}

impl ResolvedTypes {
    pub fn expr_ty(&self, expr: &Expr) -> Result<VmType, UnsupportedReason> {
        self.expr_types
            .get(&(expr as *const Expr as usize))
            .copied()
            .ok_or_else(|| UnsupportedReason("unresolved expression type".to_string()))
    }

    pub fn local_ty(&self, local: &Local) -> Result<VmType, UnsupportedReason> {
        self.local_types
            .get(&(local as *const Local as usize))
            .copied()
            .ok_or_else(|| UnsupportedReason("unresolved local binding type".to_string()))
    }

    pub fn call_sig(&self, call: &syn::ExprCall) -> Option<&(Vec<VmType>, VmType, bool)> {
        self.call_info.get(&(call as *const syn::ExprCall as usize))
    }

    pub fn method_call_sig(
        &self,
        mc: &syn::ExprMethodCall,
    ) -> Option<&(Vec<VmType>, VmType, bool)> {
        self.method_call_info
            .get(&(mc as *const syn::ExprMethodCall as usize))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InferType {
    Simple(VmType),
    Option(usize),
    Result(usize, usize),
}

struct UnionFind {
    parent: Vec<usize>,
    known: Vec<Option<InferType>>,
}

impl UnionFind {
    fn new() -> Self {
        Self {
            parent: Vec::new(),
            known: Vec::new(),
        }
    }

    fn fresh(&mut self, initial: Option<InferType>) -> usize {
        let id = self.parent.len();
        self.parent.push(id);
        self.known.push(initial);
        id
    }

    fn fresh_simple(&mut self, ty: VmType) -> usize {
        self.fresh(Some(InferType::Simple(ty)))
    }

    fn fresh_vm(&mut self, ty: VmType) -> usize {
        match ty {
            VmType::Option(s) => {
                let iv = self.fresh_simple(s.to_vm_type());
                self.fresh(Some(InferType::Option(iv)))
            }
            VmType::Result(ok_s, err_s) => {
                let ov = self.fresh_simple(ok_s.to_vm_type());
                let ev = self.fresh_simple(err_s.to_vm_type());
                self.fresh(Some(InferType::Result(ov, ev)))
            }
            other => self.fresh_simple(other),
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            let p = self.parent[x];
            self.parent[x] = self.parent[p];
            x = p;
        }
        x
    }

    fn unify(&mut self, a: usize, b: usize) -> Result<(), UnsupportedReason> {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return Ok(());
        }
        match (self.known[ra], self.known[rb]) {
            (Some(InferType::Simple(ta)), Some(InferType::Simple(tb))) => {
                if ta != tb {
                    return Err(UnsupportedReason(format!(
                        "type mismatch in virtualized function: {ta:?} vs {tb:?}"
                    )));
                }
                self.parent[rb] = ra;
            }
            (Some(InferType::Option(ia)), Some(InferType::Option(ib))) => {
                self.parent[rb] = ra;
                self.unify(ia, ib)?;
            }
            (Some(InferType::Result(oa, ea)), Some(InferType::Result(ob, eb))) => {
                self.parent[rb] = ra;
                self.unify(oa, ob)?;
                self.unify(ea, eb)?;
            }
            (Some(ka), Some(kb)) => {
                return Err(UnsupportedReason(format!(
                    "type mismatch in virtualized function: {ka:?} vs {kb:?}"
                )));
            }
            (Some(ka), None) => {
                self.parent[rb] = ra;
                self.known[ra] = Some(ka);
            }
            (None, Some(kb)) => {
                self.parent[ra] = rb;
                self.known[rb] = Some(kb);
            }
            (None, None) => {
                self.parent[rb] = ra;
            }
        }
        Ok(())
    }

    fn constrain_vm(&mut self, a: usize, ty: VmType) -> Result<(), UnsupportedReason> {
        match ty {
            VmType::Option(_) | VmType::Result(_, _) => {
                let tmp = self.fresh_vm(ty);
                self.unify(a, tmp)
            }
            simple => {
                let r = self.find(a);
                match self.known[r] {
                    Some(InferType::Simple(existing)) if existing != simple => {
                        Err(UnsupportedReason(format!(
                            "type mismatch in virtualized function: {existing:?} vs {simple:?}"
                        )))
                    }
                    Some(existing) if !matches!(existing, InferType::Simple(_)) => {
                        Err(UnsupportedReason(format!(
                            "type mismatch in virtualized function: {existing:?} vs {simple:?}"
                        )))
                    }
                    Some(_) => Ok(()),
                    None => {
                        self.known[r] = Some(InferType::Simple(simple));
                        Ok(())
                    }
                }
            }
        }
    }

    fn resolve_compound(&mut self, a: usize) -> Option<InferType> {
        let r = self.find(a);
        self.known[r]
    }

    fn resolve(&mut self, a: usize) -> Result<Option<VmType>, UnsupportedReason> {
        match self.resolve_compound(a) {
            None => Ok(None),
            Some(InferType::Simple(t)) => Ok(Some(t)),
            Some(InferType::Option(iv)) => {
                let Some(inner) = self.resolve(iv)? else {
                    return Ok(None);
                };
                let scalar = inner.as_scalar().ok_or_else(|| {
                    UnsupportedReason("Option payload must be () or supported scalar".to_string())
                })?;
                Ok(Some(VmType::Option(scalar)))
            }
            Some(InferType::Result(ov, ev)) => {
                let Some(ok_t) = self.resolve(ov)? else {
                    return Ok(None);
                };
                let Some(err_t) = self.resolve(ev)? else {
                    return Ok(None);
                };
                let ok_s = ok_t.as_scalar().ok_or_else(|| {
                    UnsupportedReason(
                        "Result Ok payload must be () or supported scalar".to_string(),
                    )
                })?;
                let err_s = err_t.as_scalar().ok_or_else(|| {
                    UnsupportedReason(
                        "Result Err payload must be () or supported scalar".to_string(),
                    )
                })?;
                Ok(Some(VmType::Result(ok_s, err_s)))
            }
        }
    }

    fn resolve_with_default(&mut self, a: usize) -> Result<VmType, UnsupportedReason> {
        match self.resolve_compound(a) {
            None => Ok(VmType::I32),
            Some(InferType::Simple(t)) => Ok(t),
            Some(InferType::Option(iv)) => {
                let inner = self.resolve_with_default(iv)?;
                let scalar = inner.as_scalar().ok_or_else(|| {
                    UnsupportedReason("Option payload must be () or supported scalar".to_string())
                })?;
                Ok(VmType::Option(scalar))
            }
            Some(InferType::Result(ov, ev)) => {
                let ok_t = self.resolve_with_default(ov)?;
                let err_t = self.resolve_with_default(ev)?;
                let ok_s = ok_t.as_scalar().ok_or_else(|| {
                    UnsupportedReason(
                        "Result Ok payload must be () or supported scalar".to_string(),
                    )
                })?;
                let err_s = err_t.as_scalar().ok_or_else(|| {
                    UnsupportedReason(
                        "Result Err payload must be () or supported scalar".to_string(),
                    )
                })?;
                Ok(VmType::Result(ok_s, err_s))
            }
        }
    }
}

fn is_unsuffixed_int_lit_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => is_unsuffixed_int_lit_expr(&p.expr),
        Expr::Group(g) => is_unsuffixed_int_lit_expr(&g.expr),
        Expr::Unary(u) if matches!(u.op, UnOp::Neg(_)) => is_unsuffixed_int_lit_expr(&u.expr),
        Expr::Lit(el) => matches!(&el.lit, Lit::Int(li) if li.suffix().is_empty()),
        _ => false,
    }
}

pub fn check_fn_signature(
    sig: &Signature,
) -> Result<(Vec<(String, VmType)>, VmType), UnsupportedReason> {
    let (receiver, params, ret) = check_fn_signature_with_receiver(sig)?;
    if receiver != ReceiverKind::None {
        return Err(UnsupportedReason(
            "self receiver method is not supported".to_string(),
        ));
    }
    Ok((params, ret))
}

/// Receiver classification, `(name, VmType)` parameter list, and return type of a checked function signature.
pub type CheckedFnSignature = (ReceiverKind, Vec<(String, VmType)>, VmType);

pub fn check_fn_signature_with_receiver(
    sig: &Signature,
) -> Result<CheckedFnSignature, UnsupportedReason> {
    if sig.constness.is_some() {
        return Err(UnsupportedReason("const fn is not supported".to_string()));
    }
    if sig.asyncness.is_some() {
        return Err(UnsupportedReason("async fn is not supported".to_string()));
    }
    if sig.unsafety.is_some() {
        return Err(UnsupportedReason("unsafe fn is not supported".to_string()));
    }
    if sig.abi.is_some() {
        return Err(UnsupportedReason(
            "extern ABI fn is not supported".to_string(),
        ));
    }
    if sig.variadic.is_some() {
        return Err(UnsupportedReason(
            "variadic fn is not supported".to_string(),
        ));
    }
    if sig.generics.where_clause.is_some()
        || sig
            .generics
            .params
            .iter()
            .any(|p| !matches!(p, GenericParam::Lifetime(_)))
    {
        return Err(UnsupportedReason(
            "generic type/const params are not supported".to_string(),
        ));
    }

    let mut receiver = ReceiverKind::None;
    let mut params = Vec::new();
    for arg in &sig.inputs {
        match arg {
            FnArg::Receiver(rec) => {
                if rec.reference.is_none() || rec.colon_token.is_some() {
                    return Err(UnsupportedReason(
                        "by-value or custom-typed self receiver is not supported".to_string(),
                    ));
                }
                receiver = if rec.mutability.is_some() {
                    ReceiverKind::Mut
                } else {
                    ReceiverKind::Shared
                };
            }
            FnArg::Typed(pt) => {
                let ident = match pt.pat.as_ref() {
                    Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => {
                        pi.ident.to_string()
                    }
                    _ => {
                        return Err(UnsupportedReason(
                            "complex parameter pattern is not supported".to_string(),
                        ));
                    }
                };
                let ty = VmType::from_syn_type(&pt.ty).ok_or_else(|| {
                    UnsupportedReason("unsupported parameter type for VM".to_string())
                })?;
                if ty == VmType::Unit {
                    return Err(UnsupportedReason(
                        "unit parameter is not supported".to_string(),
                    ));
                }
                params.push((ident, ty));
            }
        }
    }
    let ret = VmType::from_return_type(&sig.output)
        .ok_or_else(|| UnsupportedReason("unsupported return type for VM".to_string()))?;
    if ret.is_slice() {
        return Err(UnsupportedReason(
            "returning slice/str from VM is not supported".to_string(),
        ));
    }
    Ok((receiver, params, ret))
}

fn is_stealth_guard_name(name: &str) -> bool {
    obf_parser::is_stealth_guard_ident(name)
}

fn is_black_box_path(path: &syn::Path) -> bool {
    let mut segs = path.segments.iter();
    let (Some(s0), Some(s1), Some(s2), None) = (segs.next(), segs.next(), segs.next(), segs.next())
    else {
        return false;
    };
    s0.ident == "core"
        && s1.ident == "hint"
        && s2.ident == "black_box"
        && s0.arguments.is_empty()
        && s1.arguments.is_empty()
        && s2.arguments.is_empty()
}

fn is_black_box_guard_call(expr: &Expr) -> bool {
    let Expr::Call(outer_call) = unwrap_expr_parens(expr) else {
        return false;
    };
    let Expr::Path(outer_path) = unwrap_expr_parens(&outer_call.func) else {
        return false;
    };
    if outer_path.qself.is_some()
        || !is_black_box_path(&outer_path.path)
        || outer_call.args.len() != 1
    {
        return false;
    }
    let Expr::Call(inner_call) = unwrap_expr_parens(&outer_call.args[0]) else {
        return false;
    };
    if !inner_call.args.is_empty() {
        return false;
    }
    let Expr::Path(inner_path) = unwrap_expr_parens(&inner_call.func) else {
        return false;
    };
    if inner_path.qself.is_some()
        || inner_path.path.leading_colon.is_some()
        || inner_path.path.segments.is_empty()
    {
        return false;
    }
    let seg_count = inner_path.path.segments.len();
    for seg in inner_path.path.segments.iter().take(seg_count - 1) {
        if seg.ident != "super" || !seg.arguments.is_empty() {
            return false;
        }
    }
    let seg = &inner_path.path.segments[seg_count - 1];
    if !seg.arguments.is_empty() {
        return false;
    }
    let name = seg.ident.to_string();
    name.starts_with("__obf_env_shield_") || is_stealth_guard_name(&name)
}

pub fn is_shield_injected_stmt(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Local(local) => {
            matches!(local.pat, Pat::Wild(_))
                && local.init.as_ref().is_some_and(|init| {
                    init.diverge.is_none() && is_black_box_guard_call(&init.expr)
                })
        }
        Stmt::Expr(Expr::If(eif), None) => {
            eif.else_branch.is_none()
                && eif.then_branch.stmts.len() == 1
                && matches!(
                    &*eif.cond,
                    Expr::Binary(eb)
                        if matches!(eb.op, syn::BinOp::Ne(_))
                            && is_black_box_guard_call(&eb.left)
                            && matches!(&*eb.right, Expr::Lit(el) if matches!(&el.lit, syn::Lit::Int(li) if li.base10_digits() == "0"))
                )
        }
        _ => false,
    }
}

pub fn is_noop_unit_stmt(stmt: &Stmt) -> bool {
    if let Stmt::Local(local) = stmt {
        if let Pat::Wild(_) = local.pat {
            if let Some(init) = &local.init {
                if let Expr::Tuple(tup) = init.expr.as_ref() {
                    return tup.elems.is_empty();
                }
            }
        }
    }
    false
}

struct LoopCtx {
    label: Option<String>,
    result_tv: usize,
    has_value_break: bool,
}

struct PendingCall {
    call_key: usize,
    is_method: bool,
    known_sig: Option<FnSigInfo>,
    arg_tvs: Vec<usize>,
    ret_tv: usize,
    discarded: bool,
}

#[derive(Default)]
struct MatchCoverage {
    has_wildcard: bool,
    bool_true: bool,
    bool_false: bool,
    opt_some_irref: bool,
    opt_some_true: bool,
    opt_some_false: bool,
    opt_none: bool,
    res_ok_irref: bool,
    res_ok_true: bool,
    res_ok_false: bool,
    res_err_irref: bool,
    res_err_true: bool,
    res_err_false: bool,
}

impl MatchCoverage {
    fn merge(&mut self, other: &Self) {
        self.has_wildcard |= other.has_wildcard;
        self.bool_true |= other.bool_true;
        self.bool_false |= other.bool_false;
        self.opt_some_irref |= other.opt_some_irref;
        self.opt_some_true |= other.opt_some_true;
        self.opt_some_false |= other.opt_some_false;
        self.opt_none |= other.opt_none;
        self.res_ok_irref |= other.res_ok_irref;
        self.res_ok_true |= other.res_ok_true;
        self.res_ok_false |= other.res_ok_false;
        self.res_err_irref |= other.res_err_irref;
        self.res_err_true |= other.res_err_true;
        self.res_err_false |= other.res_err_false;
    }

    fn is_exhaustive(&self, scrut: Option<InferType>, uf: &mut UnionFind) -> bool {
        if self.has_wildcard {
            return true;
        }
        match scrut {
            Some(InferType::Simple(VmType::Bool)) => self.bool_true && self.bool_false,
            Some(InferType::Option(iv)) => {
                let inner_is_bool = matches!(
                    uf.resolve_compound(iv),
                    Some(InferType::Simple(VmType::Bool))
                );
                let some_cov = self.opt_some_irref
                    || (inner_is_bool && self.opt_some_true && self.opt_some_false);
                some_cov && self.opt_none
            }
            Some(InferType::Result(ov, ev)) => {
                let ok_is_bool = matches!(
                    uf.resolve_compound(ov),
                    Some(InferType::Simple(VmType::Bool))
                );
                let err_is_bool = matches!(
                    uf.resolve_compound(ev),
                    Some(InferType::Simple(VmType::Bool))
                );
                let ok_cov =
                    self.res_ok_irref || (ok_is_bool && self.res_ok_true && self.res_ok_false);
                let err_cov =
                    self.res_err_irref || (err_is_bool && self.res_err_true && self.res_err_false);
                ok_cov && err_cov
            }
            _ => false,
        }
    }
}

struct TypeCollector<'a> {
    uf: UnionFind,
    expr_vars: HashMap<usize, usize>,
    local_vars: HashMap<usize, usize>,
    scopes: Vec<HashMap<String, usize>>,
    readonly_slice_scopes: Vec<HashSet<String>>,
    allowed_slice_locals: HashSet<usize>,
    loop_stack: Vec<LoopCtx>,
    ret_tv: usize,
    ret_type: VmType,
    receiver: ReceiverKind,
    file_sigs: &'a FileFnSigMap,
    current_mod: &'a [String],
    current_impl_ty: Option<&'a str>,
    pending_calls: Vec<PendingCall>,
    pending_self_fields: Vec<usize>,
    discarded_exprs: HashSet<usize>,
}

impl<'a> TypeCollector<'a> {
    fn push_scope(&mut self, bindings: HashMap<String, usize>) {
        self.scopes.push(bindings);
        self.readonly_slice_scopes.push(HashSet::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
        self.readonly_slice_scopes.pop();
    }

    fn mark_readonly_slice(&mut self, name: &str) {
        if let Some(cur) = self.readonly_slice_scopes.last_mut() {
            cur.insert(name.to_string());
        }
    }

    fn is_readonly_slice_var(&self, name: &str) -> bool {
        for (scope, slice_set) in self
            .scopes
            .iter()
            .zip(self.readonly_slice_scopes.iter())
            .rev()
        {
            if scope.contains_key(name) {
                return slice_set.contains(name);
            }
        }
        false
    }

    fn is_readonly_slice_source(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Paren(p) => self.is_readonly_slice_source(&p.expr),
            Expr::Group(g) => self.is_readonly_slice_source(&g.expr),
            Expr::Path(ep)
                if ep.qself.is_none()
                    && ep.path.leading_colon.is_none()
                    && ep.path.segments.len() == 1 =>
            {
                let seg = &ep.path.segments[0];
                seg.arguments.is_empty() && self.is_readonly_slice_var(&seg.ident.to_string())
            }
            Expr::MethodCall(mc)
                if mc.method == "as_bytes" && mc.args.is_empty() && mc.turbofish.is_none() =>
            {
                self.is_readonly_slice_source(&mc.receiver)
            }
            _ => false,
        }
    }

    fn lookup_var(&self, name: &str) -> Option<usize> {
        for scope in self.scopes.iter().rev() {
            if let Some(&tv) = scope.get(name) {
                return Some(tv);
            }
        }
        None
    }

    fn insert_var(&mut self, name: String, tv: usize) {
        if let Some(cur) = self.scopes.last_mut() {
            cur.insert(name, tv);
        }
    }

    fn ensure_not_tagged_or_slice(
        &mut self,
        tv: usize,
        context: &str,
    ) -> Result<(), UnsupportedReason> {
        match self.uf.resolve_compound(tv) {
            Some(InferType::Option(_)) | Some(InferType::Result(_, _)) => Err(UnsupportedReason(
                format!("{context} on Option/Result is not supported"),
            )),
            Some(InferType::Simple(t)) if t.is_slice() => Err(UnsupportedReason(format!(
                "{context} on slice is not supported"
            ))),
            _ => Ok(()),
        }
    }

    fn ensure_scalar_or_unit(&mut self, tv: usize, context: &str) -> Result<(), UnsupportedReason> {
        self.ensure_not_tagged_or_slice(tv, context)
    }

    fn make_variant_tv(
        &mut self,
        kind: VariantKind,
        turbo: &[VmScalar],
        payload_tv: Option<usize>,
    ) -> Result<usize, UnsupportedReason> {
        match kind {
            VariantKind::OptionSome => {
                let inner_tv = if let Some(s) = turbo.first() {
                    self.uf.fresh_simple(s.to_vm_type())
                } else {
                    self.uf.fresh(None)
                };
                if let Some(pv) = payload_tv {
                    self.ensure_scalar_or_unit(pv, "Option::Some payload")?;
                    self.uf.unify(inner_tv, pv)?;
                }
                Ok(self.uf.fresh(Some(InferType::Option(inner_tv))))
            }
            VariantKind::OptionNone => {
                let inner_tv = if let Some(s) = turbo.first() {
                    self.uf.fresh_simple(s.to_vm_type())
                } else {
                    self.uf.fresh(None)
                };
                Ok(self.uf.fresh(Some(InferType::Option(inner_tv))))
            }
            VariantKind::ResultOk => {
                let (ok_tv, err_tv) = if turbo.len() == 2 {
                    (
                        self.uf.fresh_simple(turbo[0].to_vm_type()),
                        self.uf.fresh_simple(turbo[1].to_vm_type()),
                    )
                } else {
                    (self.uf.fresh(None), self.uf.fresh(None))
                };
                if let Some(pv) = payload_tv {
                    self.ensure_scalar_or_unit(pv, "Result::Ok payload")?;
                    self.uf.unify(ok_tv, pv)?;
                }
                Ok(self.uf.fresh(Some(InferType::Result(ok_tv, err_tv))))
            }
            VariantKind::ResultErr => {
                let (ok_tv, err_tv) = if turbo.len() == 2 {
                    (
                        self.uf.fresh_simple(turbo[0].to_vm_type()),
                        self.uf.fresh_simple(turbo[1].to_vm_type()),
                    )
                } else {
                    (self.uf.fresh(None), self.uf.fresh(None))
                };
                if let Some(pv) = payload_tv {
                    self.ensure_scalar_or_unit(pv, "Result::Err payload")?;
                    self.uf.unify(err_tv, pv)?;
                }
                Ok(self.uf.fresh(Some(InferType::Result(ok_tv, err_tv))))
            }
        }
    }

    fn visit_block_with_result(
        &mut self,
        block: &Block,
        expected_result_tv: Option<usize>,
    ) -> Result<usize, UnsupportedReason> {
        self.push_scope(HashMap::new());
        let unit_tv = self.uf.fresh_simple(VmType::Unit);
        let mut last_tv = unit_tv;
        let len = block.stmts.len();

        let mut diverged = false;
        for (idx, stmt) in block.stmts.iter().enumerate() {
            let is_last = idx + 1 == len;
            if is_shield_injected_stmt(stmt) {
                continue;
            }
            match stmt {
                Stmt::Local(local) => {
                    if is_noop_unit_stmt(stmt) {
                        continue;
                    }
                    let Some(init) = &local.init else {
                        return Err(UnsupportedReason(
                            "uninitialized let binding is not supported".to_string(),
                        ));
                    };
                    if matches!(local.pat, Pat::Wild(_))
                        && matches!(
                            unwrap_expr_parens(&init.expr),
                            Expr::Call(_) | Expr::MethodCall(_)
                        )
                    {
                        self.discarded_exprs
                            .insert(unwrap_expr_parens(&init.expr) as *const Expr as usize);
                    }
                    let init_tv = self.visit_expr(&init.expr)?;

                    if let Some((_, diverge_expr)) = &init.diverge {
                        if !expr_definitely_diverges(diverge_expr) {
                            return Err(UnsupportedReason(
                                "let-else diverge branch must return/break/continue".to_string(),
                            ));
                        }
                        let _ = self.visit_expr(diverge_expr)?;
                        let mut bindings = HashMap::new();
                        let mut cov = MatchCoverage::default();
                        self.check_pat(&local.pat, init_tv, &mut bindings, &mut cov)?;
                        self.local_vars
                            .insert(local as *const Local as usize, init_tv);
                        for (name, tv) in bindings {
                            self.insert_var(name, tv);
                        }
                        continue;
                    }

                    let is_readonly_alias_src = self.is_readonly_slice_source(&init.expr);
                    let (bind_name, annot_ty, is_mut_binding) = match &local.pat {
                        Pat::Wild(_) => (None, None, false),
                        Pat::Tuple(pt) if pt.elems.is_empty() => (None, Some(VmType::Unit), false),
                        Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => {
                            (Some(pi.ident.to_string()), None, pi.mutability.is_some())
                        }
                        Pat::Type(pt) => {
                            let ty = VmType::from_syn_type(&pt.ty).ok_or_else(|| {
                                UnsupportedReason("unsupported local variable type".to_string())
                            })?;
                            if ty.is_mut_slice() || (ty.is_slice() && !is_readonly_alias_src) {
                                return Err(UnsupportedReason(
                                    "local slice variables are not supported".to_string(),
                                ));
                            }
                            match pt.pat.as_ref() {
                                Pat::Wild(_) => (None, Some(ty), false),
                                Pat::Tuple(t) if t.elems.is_empty() => (None, Some(ty), false),
                                Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => (
                                    Some(pi.ident.to_string()),
                                    Some(ty),
                                    pi.mutability.is_some(),
                                ),
                                _ => {
                                    return Err(UnsupportedReason(
                                        "complex local pattern is not supported".to_string(),
                                    ));
                                }
                            }
                        }
                        _ => {
                            return Err(UnsupportedReason(
                                "complex let pattern is not supported".to_string(),
                            ));
                        }
                    };

                    if let Some(ty) = annot_ty {
                        self.uf.constrain_vm(init_tv, ty)?;
                    }
                    if is_readonly_alias_src && !is_mut_binding && bind_name.is_some() {
                        self.allowed_slice_locals
                            .insert(local as *const Local as usize);
                    }
                    self.local_vars
                        .insert(local as *const Local as usize, init_tv);
                    if let Some(name) = bind_name {
                        if is_readonly_alias_src && !is_mut_binding {
                            self.mark_readonly_slice(&name);
                        }
                        self.insert_var(name, init_tv);
                    }
                }
                Stmt::Expr(expr, semi) => {
                    if is_last && semi.is_none() {
                        let tv = self.visit_expr(expr)?;
                        if let Some(exp) = expected_result_tv {
                            if !diverged && !expr_definitely_diverges(expr) {
                                self.uf.unify(tv, exp)?;
                            }
                        }
                        last_tv = tv;
                    } else {
                        if matches!(
                            unwrap_expr_parens(expr),
                            Expr::Call(_) | Expr::MethodCall(_)
                        ) {
                            self.discarded_exprs
                                .insert(unwrap_expr_parens(expr) as *const Expr as usize);
                        }
                        let _ = self.visit_expr(expr)?;
                    }
                    if expr_definitely_diverges(expr) {
                        diverged = true;
                    }
                }
                Stmt::Item(_) | Stmt::Macro(_) => {
                    return Err(UnsupportedReason(
                        "nested items and macros inside virtualized fn are not supported"
                            .to_string(),
                    ));
                }
            }
        }

        if let Some(exp) = expected_result_tv {
            if last_tv == unit_tv {
                // Block had no tail expression; only valid if expected is Unit OR block diverged.
                if !block_definitely_diverges(block) {
                    self.uf.constrain_vm(exp, VmType::Unit)?;
                }
            }
        }

        self.pop_scope();
        Ok(last_tv)
    }

    fn visit_expr(&mut self, expr: &Expr) -> Result<usize, UnsupportedReason> {
        let key = expr as *const Expr as usize;
        let tv = match expr {
            Expr::Paren(p) => self.visit_expr(&p.expr)?,
            Expr::Group(g) => self.visit_expr(&g.expr)?,
            Expr::Block(b) => {
                if b.label.is_some() {
                    return Err(UnsupportedReason(
                        "labelled blocks are not supported".to_string(),
                    ));
                }
                let res_tv = self.uf.fresh(None);
                self.visit_block_with_result(&b.block, Some(res_tv))?;
                res_tv
            }
            Expr::Tuple(t) if t.elems.is_empty() => self.uf.fresh_simple(VmType::Unit),
            Expr::Lit(el) => match &el.lit {
                Lit::Bool(_) => self.uf.fresh_simple(VmType::Bool),
                Lit::Char(_) => self.uf.fresh_simple(VmType::Char),
                Lit::Byte(_) => self.uf.fresh_simple(VmType::U8),
                Lit::Int(li) => {
                    let ty = VmType::from_int_suffix(li.suffix()).map_err(|s| {
                        UnsupportedReason(format!("unsupported integer literal suffix `{s}`"))
                    })?;
                    self.uf.fresh(ty.map(InferType::Simple))
                }
                _ => {
                    return Err(UnsupportedReason(
                        "non-primitive literal is not supported in VM".to_string(),
                    ));
                }
            },
            Expr::Path(ep) => {
                if ep.qself.is_some() {
                    return Err(UnsupportedReason(
                        "qualified self path is not supported".to_string(),
                    ));
                }
                if ep.path.leading_colon.is_none() && ep.path.segments.len() == 1 {
                    let seg = &ep.path.segments[0];
                    let name = seg.ident.to_string();
                    if name == "self" {
                        return Err(UnsupportedReason(
                            "bare `self` value is not supported in VM".to_string(),
                        ));
                    }
                    if seg.arguments.is_empty() {
                        if let Some(var_tv) = self.lookup_var(&name) {
                            self.expr_vars.insert(key, var_tv);
                            return Ok(var_tv);
                        }
                    }
                }
                if let Some((kind, turbo)) = parse_variant_path(&ep.path)? {
                    if kind != VariantKind::OptionNone {
                        return Err(UnsupportedReason(
                            "variant constructor requires argument".to_string(),
                        ));
                    }
                    self.make_variant_tv(kind, &turbo, None)?
                } else if ep.path.leading_colon.is_none() && ep.path.segments.len() == 1 {
                    let seg = &ep.path.segments[0];
                    if !seg.arguments.is_empty() {
                        return Err(UnsupportedReason(
                            "generic path args are not supported".to_string(),
                        ));
                    }
                    let name = seg.ident.to_string();
                    return Err(UnsupportedReason(format!(
                        "unknown identifier `{name}` in virtualized fn"
                    )));
                } else if let Some(ty) = parse_assoc_int_const_type(&ep.path) {
                    self.uf.fresh_simple(ty)
                } else {
                    return Err(UnsupportedReason(
                        "multi-segment path value is not supported in VM".to_string(),
                    ));
                }
            }
            Expr::Unary(u) => {
                let inner_tv = self.visit_expr(&u.expr)?;
                self.ensure_not_tagged_or_slice(inner_tv, "unary operator")?;
                match u.op {
                    UnOp::Neg(_) | UnOp::Not(_) => inner_tv,
                    _ => {
                        return Err(UnsupportedReason(
                            "unsupported unary operator in VM".to_string(),
                        ));
                    }
                }
            }
            Expr::Cast(c) => {
                let inner_tv = self.visit_expr(&c.expr)?;
                self.ensure_not_tagged_or_slice(inner_tv, "cast")?;
                let target_ty = VmType::from_syn_type(&c.ty).ok_or_else(|| {
                    UnsupportedReason("unsupported cast target type in VM".to_string())
                })?;
                if !target_ty.is_word_value() || target_ty == VmType::Unit {
                    return Err(UnsupportedReason("invalid VM cast target".to_string()));
                }
                if is_unsuffixed_int_lit_expr(&c.expr) {
                    if target_ty.is_integer() {
                        self.uf.constrain_vm(inner_tv, target_ty)?;
                    } else if target_ty == VmType::Char {
                        self.uf.constrain_vm(inner_tv, VmType::U8)?;
                    }
                }
                self.uf.fresh_simple(target_ty)
            }
            Expr::Binary(b) => {
                let lhs_tv = self.visit_expr(&b.left)?;
                let rhs_tv = self.visit_expr(&b.right)?;
                match b.op {
                    BinOp::Add(_)
                    | BinOp::Sub(_)
                    | BinOp::Mul(_)
                    | BinOp::Div(_)
                    | BinOp::Rem(_)
                    | BinOp::BitAnd(_)
                    | BinOp::BitOr(_)
                    | BinOp::BitXor(_) => {
                        self.ensure_not_tagged_or_slice(lhs_tv, "binary arithmetic")?;
                        self.ensure_not_tagged_or_slice(rhs_tv, "binary arithmetic")?;
                        self.uf.unify(lhs_tv, rhs_tv)?;
                        lhs_tv
                    }
                    BinOp::Shl(_) | BinOp::Shr(_) => {
                        self.ensure_not_tagged_or_slice(lhs_tv, "shift")?;
                        self.ensure_not_tagged_or_slice(rhs_tv, "shift")?;
                        lhs_tv
                    }
                    BinOp::Eq(_) | BinOp::Ne(_) => {
                        self.uf.unify(lhs_tv, rhs_tv)?;
                        if matches!(
                            self.uf.resolve_compound(lhs_tv),
                            Some(InferType::Simple(t)) if t.is_slice()
                        ) {
                            return Err(UnsupportedReason(
                                "slice equality is not supported".to_string(),
                            ));
                        }
                        self.uf.fresh_simple(VmType::Bool)
                    }
                    BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_) => {
                        self.ensure_not_tagged_or_slice(lhs_tv, "ordering comparison")?;
                        self.ensure_not_tagged_or_slice(rhs_tv, "ordering comparison")?;
                        self.uf.unify(lhs_tv, rhs_tv)?;
                        self.uf.fresh_simple(VmType::Bool)
                    }
                    BinOp::And(_) | BinOp::Or(_) => {
                        self.uf.constrain_vm(lhs_tv, VmType::Bool)?;
                        self.uf.constrain_vm(rhs_tv, VmType::Bool)?;
                        self.uf.fresh_simple(VmType::Bool)
                    }
                    BinOp::AddAssign(_)
                    | BinOp::SubAssign(_)
                    | BinOp::MulAssign(_)
                    | BinOp::DivAssign(_)
                    | BinOp::RemAssign(_)
                    | BinOp::BitAndAssign(_)
                    | BinOp::BitOrAssign(_)
                    | BinOp::BitXorAssign(_) => {
                        self.check_assign_target(&b.left)?;
                        self.ensure_not_tagged_or_slice(lhs_tv, "compound assignment")?;
                        self.ensure_not_tagged_or_slice(rhs_tv, "compound assignment")?;
                        self.uf.unify(lhs_tv, rhs_tv)?;
                        self.uf.fresh_simple(VmType::Unit)
                    }
                    BinOp::ShlAssign(_) | BinOp::ShrAssign(_) => {
                        self.check_assign_target(&b.left)?;
                        self.ensure_not_tagged_or_slice(lhs_tv, "shift assignment")?;
                        self.ensure_not_tagged_or_slice(rhs_tv, "shift assignment")?;
                        self.uf.fresh_simple(VmType::Unit)
                    }
                    _ => {
                        return Err(UnsupportedReason(
                            "unsupported binary operator in VM".to_string(),
                        ));
                    }
                }
            }
            Expr::Assign(a) => {
                let lhs_tv = self.visit_expr(&a.left)?;
                self.check_assign_target(&a.left)?;
                let rhs_tv = self.visit_expr(&a.right)?;
                self.uf.unify(lhs_tv, rhs_tv)?;
                self.uf.fresh_simple(VmType::Unit)
            }
            Expr::If(ei) => {
                if let Expr::Let(el) = &*ei.cond {
                    let scrut_tv = self.visit_expr(&el.expr)?;
                    let res_tv = self.uf.fresh(None);
                    let mut bindings = HashMap::new();
                    let mut cov = MatchCoverage::default();
                    self.check_pat(&el.pat, scrut_tv, &mut bindings, &mut cov)?;
                    self.push_scope(bindings);
                    self.visit_block_with_result(&ei.then_branch, Some(res_tv))?;
                    self.pop_scope();
                    if let Some((_, else_expr)) = &ei.else_branch {
                        let else_tv = self.visit_expr(else_expr)?;
                        if !expr_definitely_diverges(else_expr) {
                            self.uf.unify(res_tv, else_tv)?;
                        }
                    } else {
                        self.uf.constrain_vm(res_tv, VmType::Unit)?;
                    }
                    res_tv
                } else {
                    let cond_tv = self.visit_expr(&ei.cond)?;
                    self.uf.constrain_vm(cond_tv, VmType::Bool)?;
                    let res_tv = self.uf.fresh(None);
                    self.visit_block_with_result(&ei.then_branch, Some(res_tv))?;
                    if let Some((_, else_expr)) = &ei.else_branch {
                        let else_tv = self.visit_expr(else_expr)?;
                        if !expr_definitely_diverges(else_expr) {
                            self.uf.unify(res_tv, else_tv)?;
                        }
                    } else {
                        self.uf.constrain_vm(res_tv, VmType::Unit)?;
                    }
                    res_tv
                }
            }
            Expr::While(ew) => {
                let unit_tv = self.uf.fresh_simple(VmType::Unit);
                if let Expr::Let(el) = &*ew.cond {
                    let scrut_tv = self.visit_expr(&el.expr)?;
                    let mut bindings = HashMap::new();
                    let mut cov = MatchCoverage::default();
                    self.check_pat(&el.pat, scrut_tv, &mut bindings, &mut cov)?;
                    self.push_scope(bindings);
                    self.loop_stack.push(LoopCtx {
                        label: ew.label.as_ref().map(|l| l.name.ident.to_string()),
                        result_tv: unit_tv,
                        has_value_break: false,
                    });
                    self.visit_block_with_result(&ew.body, None)?;
                    self.loop_stack.pop();
                    self.pop_scope();
                } else {
                    let cond_tv = self.visit_expr(&ew.cond)?;
                    self.uf.constrain_vm(cond_tv, VmType::Bool)?;
                    self.loop_stack.push(LoopCtx {
                        label: ew.label.as_ref().map(|l| l.name.ident.to_string()),
                        result_tv: unit_tv,
                        has_value_break: false,
                    });
                    self.visit_block_with_result(&ew.body, None)?;
                    self.loop_stack.pop();
                }
                unit_tv
            }
            Expr::Loop(el) => {
                let res_tv = self.uf.fresh(None);
                self.loop_stack.push(LoopCtx {
                    label: el.label.as_ref().map(|l| l.name.ident.to_string()),
                    result_tv: res_tv,
                    has_value_break: false,
                });
                self.visit_block_with_result(&el.body, None)?;
                let Some(ctx) = self.loop_stack.pop() else {
                    return Err(UnsupportedReason(
                        "internal loop stack underflow".to_string(),
                    ));
                };
                if !ctx.has_value_break {
                    self.uf.constrain_vm(res_tv, VmType::Unit)?;
                }
                res_tv
            }
            Expr::ForLoop(ef) => {
                let var_name = match ef.pat.as_ref() {
                    Pat::Wild(_) => None,
                    Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => {
                        Some(pi.ident.to_string())
                    }
                    _ => {
                        return Err(UnsupportedReason(
                            "complex for-loop pattern is not supported".to_string(),
                        ));
                    }
                };
                let Expr::Range(range) = ef.expr.as_ref() else {
                    return Err(UnsupportedReason(
                        "for-loop currently supports integer ranges (a..b / a..=b) only"
                            .to_string(),
                    ));
                };
                let (Some(start), Some(end)) = (&range.start, &range.end) else {
                    return Err(UnsupportedReason(
                        "for-loop range must have both start and end bounds".to_string(),
                    ));
                };
                let start_tv = self.visit_expr(start)?;
                let end_tv = self.visit_expr(end)?;
                self.ensure_not_tagged_or_slice(start_tv, "for-loop range")?;
                self.uf.unify(start_tv, end_tv)?;

                self.push_scope(HashMap::new());
                if let Some(name) = var_name {
                    self.insert_var(name, start_tv);
                }
                let unit_tv = self.uf.fresh_simple(VmType::Unit);
                self.loop_stack.push(LoopCtx {
                    label: ef.label.as_ref().map(|l| l.name.ident.to_string()),
                    result_tv: unit_tv,
                    has_value_break: false,
                });
                self.visit_block_with_result(&ef.body, None)?;
                self.loop_stack.pop();
                self.pop_scope();
                unit_tv
            }
            Expr::Break(eb) => {
                let target_idx = match &eb.label {
                    Some(lbl) => {
                        let target_name = lbl.ident.to_string();
                        self.loop_stack
                            .iter()
                            .rposition(|l| l.label.as_deref() == Some(target_name.as_str()))
                            .ok_or_else(|| {
                                UnsupportedReason(format!("unknown break label '{target_name}"))
                            })?
                    }
                    None => self
                        .loop_stack
                        .len()
                        .checked_sub(1)
                        .ok_or_else(|| UnsupportedReason("break outside loop".to_string()))?,
                };
                if let Some(val_expr) = &eb.expr {
                    let val_tv = self.visit_expr(val_expr)?;
                    let res_tv = self.loop_stack[target_idx].result_tv;
                    self.loop_stack[target_idx].has_value_break = true;
                    self.uf.unify(res_tv, val_tv)?;
                }
                self.uf.fresh(None)
            }
            Expr::Continue(ec) => {
                if let Some(lbl) = &ec.label {
                    let target_name = lbl.ident.to_string();
                    if !self
                        .loop_stack
                        .iter()
                        .any(|l| l.label.as_deref() == Some(target_name.as_str()))
                    {
                        return Err(UnsupportedReason(format!(
                            "unknown continue label '{target_name}"
                        )));
                    }
                } else if self.loop_stack.is_empty() {
                    return Err(UnsupportedReason("continue outside loop".to_string()));
                }
                self.uf.fresh(None)
            }
            Expr::Return(er) => {
                if let Some(val_expr) = &er.expr {
                    let val_tv = self.visit_expr(val_expr)?;
                    self.uf.unify(self.ret_tv, val_tv)?;
                } else {
                    self.uf.constrain_vm(self.ret_tv, VmType::Unit)?;
                }
                self.uf.fresh(None)
            }
            Expr::Try(et) => {
                let inner_tv = self.visit_expr(&et.expr)?;
                match self.ret_type {
                    VmType::Option(_) => {
                        let ok_tv = self.uf.fresh(None);
                        let opt_tv = self.uf.fresh(Some(InferType::Option(ok_tv)));
                        self.uf.unify(inner_tv, opt_tv)?;
                        ok_tv
                    }
                    VmType::Result(_, err_s) => {
                        let ok_tv = self.uf.fresh(None);
                        let err_tv = self.uf.fresh_simple(err_s.to_vm_type());
                        let res_tv = self.uf.fresh(Some(InferType::Result(ok_tv, err_tv)));
                        self.uf.unify(inner_tv, res_tv)?;
                        ok_tv
                    }
                    _ => {
                        return Err(UnsupportedReason(
                            "`?` operator requires function returning Option or Result".to_string(),
                        ));
                    }
                }
            }
            Expr::Match(em) => {
                let scrut_tv = self.visit_expr(&em.expr)?;
                let res_tv = self.uf.fresh(None);
                let mut total_cov = MatchCoverage::default();
                for arm in &em.arms {
                    if arm.guard.is_some() {
                        return Err(UnsupportedReason(
                            "match guards are not supported".to_string(),
                        ));
                    }
                    let mut bindings = HashMap::new();
                    self.check_pat(&arm.pat, scrut_tv, &mut bindings, &mut total_cov)?;
                    self.push_scope(bindings);
                    let body_tv = self.visit_expr(&arm.body)?;
                    self.pop_scope();
                    if !expr_definitely_diverges(&arm.body) {
                        self.uf.unify(res_tv, body_tv)?;
                    }
                }
                let scrut_compound = self.uf.resolve_compound(scrut_tv);
                if !total_cov.is_exhaustive(scrut_compound, &mut self.uf) {
                    return Err(UnsupportedReason(
                        "non-exhaustive match without wildcard `_` arm is not supported"
                            .to_string(),
                    ));
                }
                res_tv
            }
            Expr::Field(ef) => {
                if !is_self_expr(&ef.base) {
                    return Err(UnsupportedReason(
                        "field access on non-self value is not supported in VM".to_string(),
                    ));
                }
                if self.receiver == ReceiverKind::None {
                    return Err(UnsupportedReason(
                        "self field access outside receiver method".to_string(),
                    ));
                }
                let field_name = member_key(&ef.member);
                let known_ty = self.file_sigs.lookup_struct_field(
                    self.current_mod,
                    self.current_impl_ty,
                    &field_name,
                );
                let tv = self.uf.fresh(known_ty.map(InferType::Simple));
                self.pending_self_fields.push(tv);
                tv
            }
            Expr::MethodCall(mc) => {
                let method = mc.method.to_string();
                if is_self_expr(&mc.receiver) {
                    if self.receiver == ReceiverKind::None {
                        return Err(UnsupportedReason(
                            "self method call outside receiver method".to_string(),
                        ));
                    }
                    if mc.turbofish.is_some() {
                        return Err(UnsupportedReason(
                            "turbofish on self method call is not supported".to_string(),
                        ));
                    }
                    if mc.args.len() > 16 {
                        return Err(UnsupportedReason(
                            "host call with >16 arguments is not supported".to_string(),
                        ));
                    }
                    let mut arg_tvs = Vec::with_capacity(mc.args.len());
                    for a in &mc.args {
                        arg_tvs.push(self.visit_expr(a)?);
                    }
                    let ret_tv = self.uf.fresh(None);
                    let known_sig = self
                        .file_sigs
                        .lookup_impl_method(self.current_mod, self.current_impl_ty, &method)
                        .cloned();
                    if let Some(ref sig) = known_sig {
                        if sig.requires_mut_self && self.receiver != ReceiverKind::Mut {
                            return Err(UnsupportedReason(
                                "calling &mut self method from &self method is not supported"
                                    .to_string(),
                            ));
                        }
                        if sig.param_types.len() != arg_tvs.len() {
                            return Err(UnsupportedReason("host call arity mismatch".to_string()));
                        }
                        for (tv, &pt) in arg_tvs.iter().zip(sig.param_types.iter()) {
                            self.uf.constrain_vm(*tv, pt)?;
                        }
                        self.uf.constrain_vm(ret_tv, sig.ret_type)?;
                    }
                    let discarded = self.discarded_exprs.contains(&key);
                    let mc_key = mc as *const syn::ExprMethodCall as usize;
                    self.pending_calls.push(PendingCall {
                        call_key: mc_key,
                        is_method: true,
                        known_sig,
                        arg_tvs,
                        ret_tv,
                        discarded,
                    });
                    self.expr_vars.insert(key, ret_tv);
                    return Ok(ret_tv);
                }
                let recv_tv = self.visit_expr(&mc.receiver)?;
                let mut arg_tvs = Vec::with_capacity(mc.args.len());
                for a in &mc.args {
                    arg_tvs.push(self.visit_expr(a)?);
                }
                match method.as_str() {
                    "wrapping_add" | "wrapping_sub" | "wrapping_mul" if arg_tvs.len() == 1 => {
                        self.ensure_not_tagged_or_slice(recv_tv, "wrapping op")?;
                        self.uf.unify(recv_tv, arg_tvs[0])?;
                        recv_tv
                    }
                    "wrapping_neg" | "swap_bytes" if arg_tvs.is_empty() => {
                        self.ensure_not_tagged_or_slice(recv_tv, "unary method")?;
                        recv_tv
                    }
                    "rotate_left" | "rotate_right" | "wrapping_shl" | "wrapping_shr"
                        if arg_tvs.len() == 1 =>
                    {
                        self.ensure_not_tagged_or_slice(recv_tv, "bit shift/rotate")?;
                        self.uf.constrain_vm(arg_tvs[0], VmType::U32)?;
                        recv_tv
                    }
                    "count_ones" | "leading_zeros" | "trailing_zeros" if arg_tvs.is_empty() => {
                        self.ensure_not_tagged_or_slice(recv_tv, "bit count")?;
                        self.uf.fresh_simple(VmType::U32)
                    }
                    "len" if arg_tvs.is_empty() => {
                        if !matches!(
                            self.uf.resolve(recv_tv)?,
                            Some(VmType::ByteSlice | VmType::MutByteSlice | VmType::StrSlice)
                        ) {
                            return Err(UnsupportedReason(
                                ".len() is only supported on &[u8] / &mut [u8] / &str params"
                                    .to_string(),
                            ));
                        }
                        self.uf.fresh_simple(VmType::Usize)
                    }
                    "is_empty" if arg_tvs.is_empty() => {
                        if !matches!(
                            self.uf.resolve(recv_tv)?,
                            Some(VmType::ByteSlice | VmType::MutByteSlice | VmType::StrSlice)
                        ) {
                            return Err(UnsupportedReason(
                                ".is_empty() is only supported on &[u8] / &mut [u8] / &str params"
                                    .to_string(),
                            ));
                        }
                        self.uf.fresh_simple(VmType::Bool)
                    }
                    "as_bytes" if arg_tvs.is_empty() => {
                        if !matches!(self.uf.resolve(recv_tv)?, Some(VmType::StrSlice)) {
                            return Err(UnsupportedReason(
                                ".as_bytes() is only supported on &str params".to_string(),
                            ));
                        }
                        self.uf.fresh_simple(VmType::ByteSlice)
                    }
                    "is_some" | "is_none" if arg_tvs.is_empty() => {
                        let inner_tv = self.uf.fresh(None);
                        let opt_tv = self.uf.fresh(Some(InferType::Option(inner_tv)));
                        self.uf.unify(recv_tv, opt_tv)?;
                        self.uf.fresh_simple(VmType::Bool)
                    }
                    "is_ok" | "is_err" if arg_tvs.is_empty() => {
                        let ok_tv = self.uf.fresh(None);
                        let err_tv = self.uf.fresh(None);
                        let res_tv = self.uf.fresh(Some(InferType::Result(ok_tv, err_tv)));
                        self.uf.unify(recv_tv, res_tv)?;
                        self.uf.fresh_simple(VmType::Bool)
                    }
                    "unwrap_or" if arg_tvs.len() == 1 => match self.uf.resolve_compound(recv_tv) {
                        Some(InferType::Option(inner_tv)) => {
                            self.uf.unify(inner_tv, arg_tvs[0])?;
                            inner_tv
                        }
                        Some(InferType::Result(ok_tv, _)) => {
                            self.uf.unify(ok_tv, arg_tvs[0])?;
                            ok_tv
                        }
                        _ => {
                            return Err(UnsupportedReason(
                                ".unwrap_or() requires known Option or Result receiver".to_string(),
                            ));
                        }
                    },
                    "ok_or" if arg_tvs.len() == 1 => {
                        let inner_tv = self.uf.fresh(None);
                        let opt_tv = self.uf.fresh(Some(InferType::Option(inner_tv)));
                        self.uf.unify(recv_tv, opt_tv)?;
                        self.ensure_scalar_or_unit(arg_tvs[0], "ok_or error")?;
                        self.uf.fresh(Some(InferType::Result(inner_tv, arg_tvs[0])))
                    }
                    "ok" if arg_tvs.is_empty() => {
                        let ok_tv = self.uf.fresh(None);
                        let err_tv = self.uf.fresh(None);
                        let res_tv = self.uf.fresh(Some(InferType::Result(ok_tv, err_tv)));
                        self.uf.unify(recv_tv, res_tv)?;
                        self.uf.fresh(Some(InferType::Option(ok_tv)))
                    }
                    "err" if arg_tvs.is_empty() => {
                        let ok_tv = self.uf.fresh(None);
                        let err_tv = self.uf.fresh(None);
                        let res_tv = self.uf.fresh(Some(InferType::Result(ok_tv, err_tv)));
                        self.uf.unify(recv_tv, res_tv)?;
                        self.uf.fresh(Some(InferType::Option(err_tv)))
                    }
                    _ => {
                        return Err(UnsupportedReason(format!(
                            "unsupported method call `.{method}()` in VM"
                        )));
                    }
                }
            }
            Expr::Index(ei) => {
                let recv_tv = self.visit_expr(&ei.expr)?;
                if !matches!(
                    self.uf.resolve(recv_tv)?,
                    Some(VmType::ByteSlice | VmType::MutByteSlice)
                ) {
                    return Err(UnsupportedReason(
                        "indexing is only supported on &[u8], &mut [u8], or s.as_bytes()"
                            .to_string(),
                    ));
                }
                let idx_tv = self.visit_expr(&ei.index)?;
                self.uf.constrain_vm(idx_tv, VmType::Usize)?;
                self.uf.fresh_simple(VmType::U8)
            }
            Expr::Call(ec) => {
                let Expr::Path(callee_path) = ec.func.as_ref() else {
                    return Err(UnsupportedReason(
                        "indirect/closure function calls are not supported".to_string(),
                    ));
                };
                if callee_path.qself.is_some() {
                    return Err(UnsupportedReason(
                        "qualified self call is not supported".to_string(),
                    ));
                }
                if let Some((kind, turbo)) = parse_variant_path(&callee_path.path)? {
                    if kind == VariantKind::OptionNone {
                        return Err(UnsupportedReason(
                            "Option::None takes no arguments".to_string(),
                        ));
                    }
                    if ec.args.len() != 1 {
                        return Err(UnsupportedReason(
                            "Option::Some / Result::Ok / Result::Err expects 1 argument"
                                .to_string(),
                        ));
                    }
                    let arg_tv = self.visit_expr(&ec.args[0])?;
                    self.make_variant_tv(kind, &turbo, Some(arg_tv))?
                } else {
                    if ec.args.len() > 16 {
                        return Err(UnsupportedReason(
                            "host call with >16 arguments is not supported".to_string(),
                        ));
                    }
                    let mut arg_tvs = Vec::with_capacity(ec.args.len());
                    for arg in &ec.args {
                        arg_tvs.push(self.visit_expr(arg)?);
                    }
                    let ret_tv = self.uf.fresh(None);
                    let known_sig = self
                        .file_sigs
                        .lookup_in_impl(self.current_mod, self.current_impl_ty, &callee_path.path)
                        .cloned();
                    if let Some(ref sig) = known_sig {
                        if sig.param_types.len() != arg_tvs.len() {
                            return Err(UnsupportedReason("host call arity mismatch".to_string()));
                        }
                        for (tv, &pt) in arg_tvs.iter().zip(sig.param_types.iter()) {
                            self.uf.constrain_vm(*tv, pt)?;
                        }
                        self.uf.constrain_vm(ret_tv, sig.ret_type)?;
                    }
                    let discarded = self.discarded_exprs.contains(&key);
                    let ec_key = ec as *const syn::ExprCall as usize;
                    self.pending_calls.push(PendingCall {
                        call_key: ec_key,
                        is_method: false,
                        known_sig,
                        arg_tvs,
                        ret_tv,
                        discarded,
                    });
                    ret_tv
                }
            }
            _ => {
                return Err(UnsupportedReason(
                    "unsupported Rust expression in virtualized function".to_string(),
                ));
            }
        };
        self.expr_vars.insert(key, tv);
        Ok(tv)
    }

    fn check_pat(
        &mut self,
        pat: &Pat,
        scrut_tv: usize,
        bindings: &mut HashMap<String, usize>,
        cov: &mut MatchCoverage,
    ) -> Result<(), UnsupportedReason> {
        match pat {
            Pat::Wild(_) => {
                cov.has_wildcard = true;
                Ok(())
            }
            Pat::Paren(p) => self.check_pat(&p.pat, scrut_tv, bindings, cov),
            Pat::Tuple(pt) if pt.elems.is_empty() => {
                self.uf.constrain_vm(scrut_tv, VmType::Unit)?;
                cov.has_wildcard = true;
                Ok(())
            }
            Pat::Lit(pl) => match &pl.lit {
                Lit::Bool(lb) => {
                    self.uf.constrain_vm(scrut_tv, VmType::Bool)?;
                    if lb.value {
                        cov.bool_true = true;
                    } else {
                        cov.bool_false = true;
                    }
                    Ok(())
                }
                Lit::Char(_) => self.uf.constrain_vm(scrut_tv, VmType::Char),
                Lit::Byte(_) => self.uf.constrain_vm(scrut_tv, VmType::U8),
                Lit::Int(li) => {
                    self.ensure_not_tagged_or_slice(scrut_tv, "integer literal pattern")?;
                    if let Some(ty) = VmType::from_int_suffix(li.suffix()).map_err(|s| {
                        UnsupportedReason(format!("unsupported integer literal suffix `{s}`"))
                    })? {
                        self.uf.constrain_vm(scrut_tv, ty)?;
                    }
                    Ok(())
                }
                _ => Err(UnsupportedReason(
                    "unsupported match pattern literal".to_string(),
                )),
            },
            Pat::Path(pp) => {
                if pp.qself.is_some() {
                    return Err(UnsupportedReason(
                        "qualified self pattern is not supported".to_string(),
                    ));
                }
                let Some((kind, turbo)) = parse_variant_path(&pp.path)? else {
                    return Err(UnsupportedReason(
                        "complex path pattern is not supported".to_string(),
                    ));
                };
                if kind != VariantKind::OptionNone {
                    return Err(UnsupportedReason(
                        "variant pattern requires payload".to_string(),
                    ));
                }
                let opt_tv = self.make_variant_tv(kind, &turbo, None)?;
                self.uf.unify(scrut_tv, opt_tv)?;
                cov.opt_none = true;
                Ok(())
            }
            Pat::Ident(pi) => {
                if pi.by_ref.is_some() || pi.subpat.is_some() {
                    return Err(UnsupportedReason(
                        "ref or `@` pattern binding is not supported".to_string(),
                    ));
                }
                let name = pi.ident.to_string();
                if name == "None" && pi.mutability.is_none() {
                    let opt_tv = self.make_variant_tv(VariantKind::OptionNone, &[], None)?;
                    self.uf.unify(scrut_tv, opt_tv)?;
                    cov.opt_none = true;
                    return Ok(());
                }
                if name.starts_with(|c: char| c.is_ascii_uppercase()) {
                    return Err(UnsupportedReason(format!(
                        "uppercase pattern `{name}` is not supported"
                    )));
                }
                if matches!(
                    self.uf.resolve_compound(scrut_tv),
                    Some(InferType::Simple(t)) if t.is_slice()
                ) {
                    return Err(UnsupportedReason(
                        "binding slice in pattern is not supported".to_string(),
                    ));
                }
                if bindings.contains_key(&name) {
                    return Err(UnsupportedReason(format!(
                        "duplicate pattern binding `{name}`"
                    )));
                }
                bindings.insert(name, scrut_tv);
                cov.has_wildcard = true;
                Ok(())
            }
            Pat::TupleStruct(pts) => {
                if pts.qself.is_some() {
                    return Err(UnsupportedReason(
                        "qualified self tuple struct pattern is not supported".to_string(),
                    ));
                }
                let Some((kind, turbo)) = parse_variant_path(&pts.path)? else {
                    return Err(UnsupportedReason(
                        "unsupported tuple struct pattern".to_string(),
                    ));
                };
                if kind == VariantKind::OptionNone || pts.elems.len() != 1 {
                    return Err(UnsupportedReason(
                        "Option/Result variant pattern expects 1 inner pattern".to_string(),
                    ));
                }
                let inner_pat = &pts.elems[0];
                let mut inner_cov = MatchCoverage::default();
                match kind {
                    VariantKind::OptionSome => {
                        let inner_tv = if let Some(s) = turbo.first() {
                            self.uf.fresh_simple(s.to_vm_type())
                        } else {
                            self.uf.fresh(None)
                        };
                        let opt_tv = self.uf.fresh(Some(InferType::Option(inner_tv)));
                        self.uf.unify(scrut_tv, opt_tv)?;
                        self.check_pat(inner_pat, inner_tv, bindings, &mut inner_cov)?;
                        self.ensure_scalar_or_unit(inner_tv, "Option::Some pattern")?;
                        if inner_cov.has_wildcard {
                            cov.opt_some_irref = true;
                        }
                        cov.opt_some_true |= inner_cov.bool_true;
                        cov.opt_some_false |= inner_cov.bool_false;
                    }
                    VariantKind::ResultOk => {
                        let (ok_tv, err_tv) = if turbo.len() == 2 {
                            (
                                self.uf.fresh_simple(turbo[0].to_vm_type()),
                                self.uf.fresh_simple(turbo[1].to_vm_type()),
                            )
                        } else {
                            (self.uf.fresh(None), self.uf.fresh(None))
                        };
                        let res_tv = self.uf.fresh(Some(InferType::Result(ok_tv, err_tv)));
                        self.uf.unify(scrut_tv, res_tv)?;
                        self.check_pat(inner_pat, ok_tv, bindings, &mut inner_cov)?;
                        self.ensure_scalar_or_unit(ok_tv, "Result::Ok pattern")?;
                        if inner_cov.has_wildcard {
                            cov.res_ok_irref = true;
                        }
                        cov.res_ok_true |= inner_cov.bool_true;
                        cov.res_ok_false |= inner_cov.bool_false;
                    }
                    VariantKind::ResultErr => {
                        let (ok_tv, err_tv) = if turbo.len() == 2 {
                            (
                                self.uf.fresh_simple(turbo[0].to_vm_type()),
                                self.uf.fresh_simple(turbo[1].to_vm_type()),
                            )
                        } else {
                            (self.uf.fresh(None), self.uf.fresh(None))
                        };
                        let res_tv = self.uf.fresh(Some(InferType::Result(ok_tv, err_tv)));
                        self.uf.unify(scrut_tv, res_tv)?;
                        self.check_pat(inner_pat, err_tv, bindings, &mut inner_cov)?;
                        self.ensure_scalar_or_unit(err_tv, "Result::Err pattern")?;
                        if inner_cov.has_wildcard {
                            cov.res_err_irref = true;
                        }
                        cov.res_err_true |= inner_cov.bool_true;
                        cov.res_err_false |= inner_cov.bool_false;
                    }
                    VariantKind::OptionNone => unreachable!(),
                }
                Ok(())
            }
            Pat::Or(po) => {
                if po.cases.is_empty() {
                    return Err(UnsupportedReason("empty or-pattern".to_string()));
                }
                let mut first_bindings: Option<HashMap<String, usize>> = None;
                for case in &po.cases {
                    let mut case_bindings = HashMap::new();
                    let mut case_cov = MatchCoverage::default();
                    self.check_pat(case, scrut_tv, &mut case_bindings, &mut case_cov)?;
                    cov.merge(&case_cov);
                    if let Some(ref base) = first_bindings {
                        if base.len() != case_bindings.len()
                            || !base.keys().all(|k| case_bindings.contains_key(k))
                        {
                            return Err(UnsupportedReason(
                                "or-pattern branches must bind the same variables".to_string(),
                            ));
                        }
                        for (name, ctv) in case_bindings {
                            self.uf.unify(base[&name], ctv)?;
                        }
                    } else {
                        first_bindings = Some(case_bindings);
                    }
                }
                if let Some(fb) = first_bindings {
                    for (k, v) in fb {
                        if bindings.contains_key(&k) {
                            return Err(UnsupportedReason(format!(
                                "duplicate pattern binding `{k}`"
                            )));
                        }
                        bindings.insert(k, v);
                    }
                }
                Ok(())
            }
            _ => Err(UnsupportedReason(
                "complex match pattern is not supported".to_string(),
            )),
        }
    }

    fn check_assign_target(&mut self, lhs: &Expr) -> Result<(), UnsupportedReason> {
        if is_simple_ident_expr(lhs) {
            return Ok(());
        }
        if is_self_field_expr(lhs) {
            if self.receiver != ReceiverKind::Mut {
                return Err(UnsupportedReason(
                    "mutating self field requires `&mut self` receiver".to_string(),
                ));
            }
            return Ok(());
        }
        if let Expr::Index(ei) = unwrap_expr_parens(lhs) {
            let recv_key = &*ei.expr as *const Expr as usize;
            let is_mut_slice = self
                .expr_vars
                .get(&recv_key)
                .copied()
                .and_then(|tv| self.uf.resolve(tv).ok().flatten())
                .is_some_and(|t| t == VmType::MutByteSlice);
            if is_mut_slice {
                return Ok(());
            }
            return Err(UnsupportedReason(
                "index assignment target must be a &mut [u8] param".to_string(),
            ));
        }
        Err(UnsupportedReason(
            "assignment target must be a local variable, `self.field`, or &mut [u8] index"
                .to_string(),
        ))
    }
}

pub fn unwrap_expr_parens(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

pub fn is_self_expr(expr: &Expr) -> bool {
    matches!(
        unwrap_expr_parens(expr),
        Expr::Path(ep)
            if ep.qself.is_none()
                && ep.path.leading_colon.is_none()
                && ep.path.segments.len() == 1
                && ep.path.segments[0].arguments.is_empty()
                && ep.path.segments[0].ident == "self"
    )
}

pub fn extract_self_field_member(expr: &Expr) -> Option<&syn::Member> {
    let Expr::Field(ef) = unwrap_expr_parens(expr) else {
        return None;
    };
    is_self_expr(&ef.base).then_some(&ef.member)
}

pub fn is_self_field_expr(expr: &Expr) -> bool {
    extract_self_field_member(expr).is_some()
}

fn is_simple_ident_expr(expr: &Expr) -> bool {
    match unwrap_expr_parens(expr) {
        Expr::Path(ep) => {
            ep.qself.is_none() && ep.path.segments.len() == 1 && ep.path.segments[0].ident != "self"
        }
        _ => false,
    }
}

pub fn parse_assoc_int_const_type(path: &syn::Path) -> Option<VmType> {
    if path.segments.len() != 2 {
        return None;
    }
    let ty_name = path.segments[0].ident.to_string();
    let const_name = path.segments[1].ident.to_string();
    let base_ty = match ty_name.as_str() {
        "i8" => VmType::I8,
        "i16" => VmType::I16,
        "i32" => VmType::I32,
        "i64" => VmType::I64,
        "u8" => VmType::U8,
        "u16" => VmType::U16,
        "u32" => VmType::U32,
        "u64" => VmType::U64,
        _ => return None,
    };
    match const_name.as_str() {
        "MIN" | "MAX" => Some(base_ty),
        "BITS" => Some(VmType::U32),
        _ => None,
    }
}

fn loop_has_break_targeting_self_expr(
    expr: &Expr,
    own_label: Option<&str>,
    nested_loop_depth: usize,
) -> bool {
    match expr {
        Expr::Break(eb) => {
            let hits_self = match &eb.label {
                None => nested_loop_depth == 0,
                Some(l) => own_label == Some(l.ident.to_string().as_str()),
            };
            hits_self
                || eb.expr.as_ref().is_some_and(|e| {
                    loop_has_break_targeting_self_expr(e, own_label, nested_loop_depth)
                })
        }
        Expr::Block(b) => b
            .block
            .stmts
            .iter()
            .any(|s| loop_has_break_targeting_self_stmt(s, own_label, nested_loop_depth)),
        Expr::Paren(p) => loop_has_break_targeting_self_expr(&p.expr, own_label, nested_loop_depth),
        Expr::Group(g) => loop_has_break_targeting_self_expr(&g.expr, own_label, nested_loop_depth),
        Expr::If(i) => {
            loop_has_break_targeting_self_expr(&i.cond, own_label, nested_loop_depth)
                || i.then_branch
                    .stmts
                    .iter()
                    .any(|s| loop_has_break_targeting_self_stmt(s, own_label, nested_loop_depth))
                || i.else_branch.as_ref().is_some_and(|(_, e)| {
                    loop_has_break_targeting_self_expr(e, own_label, nested_loop_depth)
                })
        }
        Expr::Match(m) => {
            loop_has_break_targeting_self_expr(&m.expr, own_label, nested_loop_depth)
                || m.arms.iter().any(|a| {
                    a.guard.as_ref().is_some_and(|(_, g)| {
                        loop_has_break_targeting_self_expr(g, own_label, nested_loop_depth)
                    }) || loop_has_break_targeting_self_expr(&a.body, own_label, nested_loop_depth)
                })
        }
        Expr::Loop(l) => {
            let inner_own = if l
                .label
                .as_ref()
                .is_some_and(|lbl| own_label == Some(lbl.name.ident.to_string().as_str()))
            {
                None
            } else {
                own_label
            };
            l.body
                .stmts
                .iter()
                .any(|s| loop_has_break_targeting_self_stmt(s, inner_own, nested_loop_depth + 1))
        }
        Expr::While(w) => {
            let inner_own = if w
                .label
                .as_ref()
                .is_some_and(|lbl| own_label == Some(lbl.name.ident.to_string().as_str()))
            {
                None
            } else {
                own_label
            };
            loop_has_break_targeting_self_expr(&w.cond, own_label, nested_loop_depth)
                || w.body.stmts.iter().any(|s| {
                    loop_has_break_targeting_self_stmt(s, inner_own, nested_loop_depth + 1)
                })
        }
        Expr::ForLoop(f) => {
            let inner_own = if f
                .label
                .as_ref()
                .is_some_and(|lbl| own_label == Some(lbl.name.ident.to_string().as_str()))
            {
                None
            } else {
                own_label
            };
            loop_has_break_targeting_self_expr(&f.expr, own_label, nested_loop_depth)
                || f.body.stmts.iter().any(|s| {
                    loop_has_break_targeting_self_stmt(s, inner_own, nested_loop_depth + 1)
                })
        }
        Expr::Let(l) => loop_has_break_targeting_self_expr(&l.expr, own_label, nested_loop_depth),
        Expr::Binary(b) => {
            loop_has_break_targeting_self_expr(&b.left, own_label, nested_loop_depth)
                || loop_has_break_targeting_self_expr(&b.right, own_label, nested_loop_depth)
        }
        Expr::Unary(u) => loop_has_break_targeting_self_expr(&u.expr, own_label, nested_loop_depth),
        Expr::Cast(c) => loop_has_break_targeting_self_expr(&c.expr, own_label, nested_loop_depth),
        Expr::Return(r) => r
            .expr
            .as_ref()
            .is_some_and(|e| loop_has_break_targeting_self_expr(e, own_label, nested_loop_depth)),
        Expr::Call(c) => {
            loop_has_break_targeting_self_expr(&c.func, own_label, nested_loop_depth)
                || c.args
                    .iter()
                    .any(|a| loop_has_break_targeting_self_expr(a, own_label, nested_loop_depth))
        }
        Expr::MethodCall(mc) => {
            loop_has_break_targeting_self_expr(&mc.receiver, own_label, nested_loop_depth)
                || mc
                    .args
                    .iter()
                    .any(|a| loop_has_break_targeting_self_expr(a, own_label, nested_loop_depth))
        }
        Expr::Assign(a) => {
            loop_has_break_targeting_self_expr(&a.left, own_label, nested_loop_depth)
                || loop_has_break_targeting_self_expr(&a.right, own_label, nested_loop_depth)
        }
        Expr::Index(idx) => {
            loop_has_break_targeting_self_expr(&idx.expr, own_label, nested_loop_depth)
                || loop_has_break_targeting_self_expr(&idx.index, own_label, nested_loop_depth)
        }
        Expr::Field(ef) => {
            loop_has_break_targeting_self_expr(&ef.base, own_label, nested_loop_depth)
        }
        Expr::Reference(er) => {
            loop_has_break_targeting_self_expr(&er.expr, own_label, nested_loop_depth)
        }
        Expr::Try(t) => loop_has_break_targeting_self_expr(&t.expr, own_label, nested_loop_depth),
        Expr::Range(r) => {
            r.start.as_deref().is_some_and(|e| {
                loop_has_break_targeting_self_expr(e, own_label, nested_loop_depth)
            }) || r.end.as_deref().is_some_and(|e| {
                loop_has_break_targeting_self_expr(e, own_label, nested_loop_depth)
            })
        }
        Expr::Tuple(t) => t
            .elems
            .iter()
            .any(|e| loop_has_break_targeting_self_expr(e, own_label, nested_loop_depth)),
        _ => false,
    }
}

fn loop_has_break_targeting_self_stmt(
    stmt: &Stmt,
    own_label: Option<&str>,
    nested_loop_depth: usize,
) -> bool {
    match stmt {
        Stmt::Local(l) => l.init.as_ref().is_some_and(|init| {
            loop_has_break_targeting_self_expr(&init.expr, own_label, nested_loop_depth)
                || init.diverge.as_ref().is_some_and(|(_, d)| {
                    loop_has_break_targeting_self_expr(d, own_label, nested_loop_depth)
                })
        }),
        Stmt::Expr(e, _) => loop_has_break_targeting_self_expr(e, own_label, nested_loop_depth),
        _ => false,
    }
}

fn loop_has_break_targeting_self(block: &Block, own_label: Option<&str>) -> bool {
    block
        .stmts
        .iter()
        .any(|s| loop_has_break_targeting_self_stmt(s, own_label, 0))
}

pub(crate) fn block_definitely_diverges(block: &Block) -> bool {
    block
        .stmts
        .iter()
        .any(|s| matches!(s, Stmt::Expr(e, _) if expr_definitely_diverges(e)))
}

pub(crate) fn expr_definitely_diverges(expr: &Expr) -> bool {
    match expr {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Loop(el) => {
            let own_lbl = el.label.as_ref().map(|l| l.name.ident.to_string());
            !loop_has_break_targeting_self(&el.body, own_lbl.as_deref())
        }
        Expr::Block(b) => block_definitely_diverges(&b.block),
        Expr::Paren(p) => expr_definitely_diverges(&p.expr),
        Expr::Group(g) => expr_definitely_diverges(&g.expr),
        Expr::If(i) => {
            block_definitely_diverges(&i.then_branch)
                && i.else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| expr_definitely_diverges(e))
        }
        Expr::Match(m) => {
            !m.arms.is_empty() && m.arms.iter().all(|a| expr_definitely_diverges(&a.body))
        }
        _ => false,
    }
}

pub fn validate_and_infer(
    func: &ItemFn,
    file_sigs: &FileFnSigMap,
    current_mod: &[String],
) -> Result<ResolvedTypes, UnsupportedReason> {
    validate_sig_and_block(&func.sig, &func.block, file_sigs, current_mod, None)
}

pub fn validate_impl_fn_and_infer(
    func: &ImplItemFn,
    file_sigs: &FileFnSigMap,
    current_mod: &[String],
) -> Result<ResolvedTypes, UnsupportedReason> {
    validate_impl_fn_in_type_and_infer(func, file_sigs, current_mod, None)
}

pub fn validate_impl_fn_in_type_and_infer(
    func: &ImplItemFn,
    file_sigs: &FileFnSigMap,
    current_mod: &[String],
    current_impl_ty: Option<&str>,
) -> Result<ResolvedTypes, UnsupportedReason> {
    validate_sig_and_block(
        &func.sig,
        &func.block,
        file_sigs,
        current_mod,
        current_impl_ty,
    )
}

fn validate_sig_and_block(
    sig: &Signature,
    block: &Block,
    file_sigs: &FileFnSigMap,
    current_mod: &[String],
    current_impl_ty: Option<&str>,
) -> Result<ResolvedTypes, UnsupportedReason> {
    let (receiver, params, ret_type) = check_fn_signature_with_receiver(sig)?;
    let mut uf = UnionFind::new();
    let ret_tv = uf.fresh_vm(ret_type);

    let mut root_scope = HashMap::new();
    let mut slice_indices = HashMap::new();
    let mut mut_slice_indices = HashMap::new();
    let mut next_slice = 0u8;
    let mut next_mut_slice = 0u8;
    let mut root_readonly_slices = HashSet::new();

    for (name, ty) in &params {
        let tv = uf.fresh_vm(*ty);
        root_scope.insert(name.clone(), tv);
        if ty.is_mut_slice() {
            mut_slice_indices.insert(name.clone(), next_mut_slice);
            next_mut_slice = next_mut_slice
                .checked_add(1)
                .ok_or_else(|| UnsupportedReason("too many mut slice params".to_string()))?;
        } else if ty.is_slice() {
            root_readonly_slices.insert(name.clone());
            slice_indices.insert(name.clone(), next_slice);
            next_slice = next_slice
                .checked_add(1)
                .ok_or_else(|| UnsupportedReason("too many slice params".to_string()))?;
        }
    }

    let mut collector = TypeCollector {
        uf,
        expr_vars: HashMap::new(),
        local_vars: HashMap::new(),
        scopes: vec![root_scope],
        readonly_slice_scopes: vec![root_readonly_slices],
        allowed_slice_locals: HashSet::new(),
        loop_stack: Vec::new(),
        ret_tv,
        ret_type,
        receiver,
        file_sigs,
        current_mod,
        current_impl_ty,
        pending_calls: Vec::new(),
        pending_self_fields: Vec::new(),
        discarded_exprs: HashSet::new(),
    };

    collector.visit_block_with_result(block, Some(ret_tv))?;

    for field_tv in collector.pending_self_fields {
        let ty = collector.uf.resolve(field_tv)?.ok_or_else(|| {
            UnsupportedReason("self field type cannot be inferred in VM".to_string())
        })?;
        if !ty.is_word_value() || ty == VmType::Unit {
            return Err(UnsupportedReason(
                "self field must be a primitive scalar value".to_string(),
            ));
        }
    }

    // Check external host calls (unknown signature): arguments & non-discarded return must be resolved!
    let mut call_info = HashMap::new();
    let mut method_call_info = HashMap::new();
    for PendingCall {
        call_key,
        is_method,
        known_sig,
        arg_tvs,
        ret_tv: call_ret_tv,
        discarded,
    } in collector.pending_calls
    {
        let resolved_sig = if let Some(sig_info) = known_sig {
            (sig_info.param_types, sig_info.ret_type, discarded)
        } else {
            let mut arg_tys = Vec::with_capacity(arg_tvs.len());
            for tv in arg_tvs {
                let ty = collector.uf.resolve(tv)?.ok_or_else(|| {
                    UnsupportedReason(
                        "external host call argument type cannot be inferred".to_string(),
                    )
                })?;
                if !ty.is_word_value() || ty == VmType::Unit {
                    return Err(UnsupportedReason(
                        "external host call argument must be a primitive value".to_string(),
                    ));
                }
                arg_tys.push(ty);
            }
            let r_ty = if discarded {
                VmType::Unit
            } else {
                let ty = collector.uf.resolve(call_ret_tv)?.ok_or_else(|| {
                    UnsupportedReason(
                        "external host call return type must be annotated or known".to_string(),
                    )
                })?;
                if !ty.is_word_value() {
                    return Err(UnsupportedReason(
                        "external host call return must be a primitive value".to_string(),
                    ));
                }
                ty
            };
            (arg_tys, r_ty, discarded)
        };
        if is_method {
            method_call_info.insert(call_key, resolved_sig);
        } else {
            call_info.insert(call_key, resolved_sig);
        }
    }

    let mut expr_types = HashMap::with_capacity(collector.expr_vars.len());
    for (k, tv) in collector.expr_vars {
        let ty = collector.uf.resolve_with_default(tv)?;
        expr_types.insert(k, ty);
    }

    let mut local_types = HashMap::with_capacity(collector.local_vars.len());
    for (k, tv) in collector.local_vars {
        let ty = collector.uf.resolve_with_default(tv)?;
        if ty.is_mut_slice() || (ty.is_slice() && !collector.allowed_slice_locals.contains(&k)) {
            return Err(UnsupportedReason(
                "local slice variables are not supported".to_string(),
            ));
        }
        local_types.insert(k, ty);
    }

    // Ensure no unsupported slice or tagged-enum arithmetic operations leaked into binary exprs.
    struct BadUseChecker<'b> {
        expr_types: &'b HashMap<usize, VmType>,
        err: Option<UnsupportedReason>,
    }
    impl<'ast, 'b> Visit<'ast> for BadUseChecker<'b> {
        fn visit_expr(&mut self, node: &'ast Expr) {
            if self.err.is_some() {
                return;
            }
            if let Expr::Binary(b) = node {
                let l = self.expr_types.get(&(&*b.left as *const Expr as usize));
                let r = self.expr_types.get(&(&*b.right as *const Expr as usize));
                if l.is_some_and(|t| t.is_slice()) || r.is_some_and(|t| t.is_slice()) {
                    self.err = Some(UnsupportedReason(
                        "binary operation on slice is not supported".to_string(),
                    ));
                    return;
                }
                if !matches!(b.op, BinOp::Eq(_) | BinOp::Ne(_))
                    && (l.is_some_and(|t| t.is_tagged_enum())
                        || r.is_some_and(|t| t.is_tagged_enum()))
                {
                    self.err = Some(UnsupportedReason(
                        "binary operation on Option/Result is not supported".to_string(),
                    ));
                    return;
                }
            }
            visit::visit_expr(self, node);
        }
    }
    let mut bad_chk = BadUseChecker {
        expr_types: &expr_types,
        err: None,
    };
    bad_chk.visit_block(block);
    if let Some(e) = bad_chk.err {
        return Err(e);
    }

    Ok(ResolvedTypes {
        expr_types,
        local_types,
        param_types: params,
        ret_type,
        call_info,
        method_call_info,
        slice_indices,
        mut_slice_indices,
    })
}
