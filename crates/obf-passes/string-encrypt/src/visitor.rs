use crate::crypto::{encrypt_bytes_chunk, split_utf8_chunks, EncryptChunkParams};
use crate::model::{ArenaEntry, VaultCipherProfile, VaultNames};
use obf_parser::{
    has_obf_flag, is_runtime_guard_or_reserved, is_test_ctx_attrs, item_impl_type_ident,
    pat_mentions_static, PassContext,
};
use std::collections::HashSet;
use syn::visit::{self, Visit};
use syn::visit_mut::{self, VisitMut};
use syn::{
    Attribute, Block, Expr, ExprConst, FnArg, GenericArgument, GenericParam, ImplItemFn, ItemConst,
    ItemFn, ItemImpl, ItemMod, ItemStatic, Lit, Pat, PathArguments, ReturnType, Signature, Stmt,
    Type,
};

fn walk_pat_idents(pat: &Pat, only_mut: bool, out: &mut HashSet<String>) {
    match pat {
        Pat::Ident(pi) => {
            if !only_mut || pi.mutability.is_some() {
                out.insert(pi.ident.to_string());
            }
            if let Some((_, sub)) = &pi.subpat {
                walk_pat_idents(sub, only_mut, out);
            }
        }
        Pat::Type(pt) => walk_pat_idents(&pt.pat, only_mut, out),
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                walk_pat_idents(elem, only_mut, out);
            }
        }
        Pat::Slice(ps) => {
            for elem in &ps.elems {
                walk_pat_idents(elem, only_mut, out);
            }
        }
        Pat::TupleStruct(pts) => {
            for elem in &pts.elems {
                walk_pat_idents(elem, only_mut, out);
            }
        }
        Pat::Struct(ps) => {
            for f in &ps.fields {
                walk_pat_idents(&f.pat, only_mut, out);
            }
        }
        Pat::Reference(pr) => walk_pat_idents(&pr.pat, only_mut, out),
        Pat::Paren(pp) => walk_pat_idents(&pp.pat, only_mut, out),
        Pat::Or(po) => {
            for case in &po.cases {
                walk_pat_idents(case, only_mut, out);
            }
        }
        _ => {}
    }
}

fn pat_binds_any(pat: &Pat, targets: &HashSet<String>) -> bool {
    if targets.is_empty() {
        return false;
    }
    let mut idents = HashSet::new();
    walk_pat_idents(pat, false, &mut idents);
    idents.iter().any(|id| targets.contains(id))
}

fn expr_closure_has_static_param(expr: &Expr) -> bool {
    match expr {
        Expr::Closure(cl) => cl.inputs.iter().any(pat_mentions_static),
        Expr::Paren(p) => expr_closure_has_static_param(&p.expr),
        Expr::Group(g) => expr_closure_has_static_param(&g.expr),
        _ => false,
    }
}

struct AggregateEscapingVarCollector<'a> {
    static_param_fns: &'a HashSet<String>,
    static_closures: HashSet<String>,
    in_sink_depth: usize,
    vars: HashSet<String>,
}

impl<'a> AggregateEscapingVarCollector<'a> {
    fn call_requires_static_args(&self, func: &Expr) -> bool {
        match func {
            Expr::Path(ep) => ep
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .is_some_and(|n| {
                    n == "Borrowed"
                        || n.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
                        || self.static_param_fns.contains(&n)
                        || self.static_closures.contains(&n)
                }),
            _ => false,
        }
    }
}

fn expr_contains_try(expr: &Expr) -> bool {
    struct TryFinder(bool);
    impl<'ast> Visit<'ast> for TryFinder {
        fn visit_item(&mut self, _: &'ast syn::Item) {}
        fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
        fn visit_expr_async(&mut self, _: &'ast syn::ExprAsync) {}
        fn visit_expr_try(&mut self, _: &'ast syn::ExprTry) {
            self.0 = true;
        }
    }
    let mut finder = TryFinder(false);
    finder.visit_expr(expr);
    finder.0
}

fn expr_root_ident(expr: &Expr) -> Option<String> {
    let mut cur = expr;
    loop {
        match cur {
            Expr::Field(ef) => cur = &ef.base,
            Expr::Index(ei) => cur = &ei.expr,
            Expr::MethodCall(mc) => cur = &mc.receiver,
            Expr::Try(et) => cur = &et.expr,
            Expr::Reference(er) => cur = &er.expr,
            Expr::Await(ea) => cur = &ea.base,
            Expr::Paren(ep) => cur = &ep.expr,
            Expr::Group(eg) => cur = &eg.expr,
            Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Deref(_)) => cur = &eu.expr,
            Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
                return Some(ep.path.segments[0].ident.to_string());
            }
            _ => return None,
        }
    }
}

impl<'ast, 'a> Visit<'ast> for AggregateEscapingVarCollector<'a> {
    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let Some(init) = &node.init {
            if expr_closure_has_static_param(&init.expr) {
                walk_pat_idents(&node.pat, false, &mut self.static_closures);
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        self.in_sink_depth += 1;
        visit::visit_expr_struct(self, node);
        self.in_sink_depth -= 1;
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        self.visit_expr(&node.left);
        self.in_sink_depth += 1;
        self.visit_expr(&node.right);
        self.in_sink_depth -= 1;
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.visit_expr(&node.func);
        let has_mut_ref_arg = node
            .args
            .iter()
            .any(|a| matches!(a, Expr::Reference(r) if r.mutability.is_some()));
        let has_multi_arg_sink = node.args.len() >= 2
            && node
                .args
                .iter()
                .any(|a| matches!(a, Expr::Reference(_)) || expr_root_ident(a).is_some());
        let is_static_sink =
            self.call_requires_static_args(&node.func) || has_mut_ref_arg || has_multi_arg_sink;
        if is_static_sink {
            self.in_sink_depth += 1;
        }
        for arg in &node.args {
            self.visit_expr(arg);
        }
        if is_static_sink {
            self.in_sink_depth -= 1;
        }
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.visit_expr(&node.receiver);
        let is_static_sink = self.static_param_fns.contains(&node.method.to_string())
            || expr_root_ident(&node.receiver).is_some();
        if is_static_sink {
            self.in_sink_depth += 1;
        }
        for arg in &node.args {
            self.visit_expr(arg);
        }
        if is_static_sink {
            self.in_sink_depth -= 1;
        }
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if self.in_sink_depth > 0 && node.qself.is_none() && node.path.segments.len() == 1 {
            self.vars.insert(node.path.segments[0].ident.to_string());
        }
        visit::visit_expr_path(self, node);
    }
}

fn collect_fn_static_context(
    block: &Block,
    static_param_fns: &HashSet<String>,
) -> (HashSet<String>, HashSet<String>) {
    let mut collector = AggregateEscapingVarCollector {
        static_param_fns,
        static_closures: HashSet::new(),
        in_sink_depth: 0,
        vars: HashSet::new(),
    };
    collector.visit_block(block);
    (collector.vars, collector.static_closures)
}

fn is_known_owned_type_ident(name: &str) -> bool {
    matches!(
        name,
        "u8" | "u16"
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
            | "bool"
            | "char"
            | "String"
            | "Vec"
            | "Option"
            | "Result"
            | "Box"
            | "PathBuf"
            | "OsString"
            | "CString"
            | "BTreeMap"
            | "BTreeSet"
            | "HashMap"
            | "HashSet"
    )
}

fn type_may_hold_borrow(ty: &Type) -> bool {
    match ty {
        Type::Never(_) => false,
        Type::Reference(_) | Type::Ptr(_) | Type::ImplTrait(_) | Type::TraitObject(_) => true,
        Type::Paren(p) => type_may_hold_borrow(&p.elem),
        Type::Group(g) => type_may_hold_borrow(&g.elem),
        Type::Array(a) => type_may_hold_borrow(&a.elem),
        Type::Slice(s) => type_may_hold_borrow(&s.elem),
        Type::Tuple(t) => t.elems.iter().any(type_may_hold_borrow),
        Type::Path(tp) => {
            if tp.qself.is_some() {
                return true;
            }
            for seg in &tp.path.segments {
                if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                    for arg in &ab.args {
                        match arg {
                            GenericArgument::Lifetime(_) => return true,
                            GenericArgument::Type(t) if type_may_hold_borrow(t) => return true,
                            _ => {}
                        }
                    }
                } else if let PathArguments::Parenthesized(par) = &seg.arguments {
                    if par.inputs.iter().any(type_may_hold_borrow) {
                        return true;
                    }
                    if let ReturnType::Type(_, out_ty) = &par.output {
                        if type_may_hold_borrow(out_ty) {
                            return true;
                        }
                    }
                }
            }
            if let Some(last) = tp.path.segments.last() {
                return !is_known_owned_type_ident(&last.ident.to_string());
            }
            true
        }
        _ => true,
    }
}

fn type_may_return_borrow(ret: &ReturnType) -> bool {
    match ret {
        ReturnType::Default => false,
        ReturnType::Type(_, ty) => type_may_hold_borrow_in_return(ty),
    }
}

fn type_may_hold_borrow_in_return(ty: &Type) -> bool {
    match ty {
        Type::Never(_) => false,
        Type::Reference(_) | Type::Ptr(_) | Type::ImplTrait(_) | Type::TraitObject(_) => true,
        Type::Paren(p) => type_may_hold_borrow_in_return(&p.elem),
        Type::Group(g) => type_may_hold_borrow_in_return(&g.elem),
        Type::Array(a) => type_may_hold_borrow_in_return(&a.elem),
        Type::Slice(s) => type_may_hold_borrow_in_return(&s.elem),
        Type::Tuple(t) => t.elems.iter().any(type_may_hold_borrow_in_return),
        Type::Path(tp) => {
            if tp.qself.is_some() {
                return true;
            }
            for seg in &tp.path.segments {
                if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                    for arg in &ab.args {
                        match arg {
                            GenericArgument::Lifetime(_) => return true,
                            GenericArgument::Type(t) if type_may_hold_borrow_in_return(t) => {
                                return true;
                            }
                            _ => {}
                        }
                    }
                } else if let PathArguments::Parenthesized(par) = &seg.arguments {
                    if par.inputs.iter().any(type_may_hold_borrow_in_return) {
                        return true;
                    }
                    if let ReturnType::Type(_, out_ty) = &par.output {
                        if type_may_hold_borrow_in_return(out_ty) {
                            return true;
                        }
                    }
                }
            }
            // Fail closed on unknown types / type aliases (e.g. `type Tag = &'static str;`)
            if let Some(last) = tp.path.segments.last() {
                return !is_known_owned_type_ident(&last.ident.to_string());
            }
            true
        }
        _ => true,
    }
}

fn sig_may_return_or_store_ref(sig: &Signature, in_lifetime_impl: bool) -> bool {
    if type_may_return_borrow(&sig.output) {
        return true;
    }
    for input in &sig.inputs {
        match input {
            FnArg::Receiver(rec) => {
                if rec.reference.is_some() && rec.mutability.is_some() && in_lifetime_impl {
                    return true;
                }
            }
            FnArg::Typed(pt) => {
                if let Type::Reference(r) = pt.ty.as_ref() {
                    if r.mutability.is_some() && type_may_hold_borrow(&r.elem) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn impl_has_lifetimes(node: &ItemImpl) -> bool {
    node.generics
        .params
        .iter()
        .any(|p| matches!(p, GenericParam::Lifetime(_)))
        || type_may_hold_borrow_in_return(&node.self_ty)
}

fn expr_is_control_flow_stmt(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::If(_)
            | Expr::Match(_)
            | Expr::Block(_)
            | Expr::Loop(_)
            | Expr::While(_)
            | Expr::ForLoop(_)
    )
}

fn macro_last_ident(mac: &syn::Macro) -> Option<String> {
    mac.path.segments.last().map(|s| s.ident.to_string())
}

fn is_skipped_compile_time_macro(name: &str) -> bool {
    matches!(
        name,
        "concat"
            | "include_str"
            | "include_bytes"
            | "env"
            | "option_env"
            | "cfg"
            | "matches"
            | "vec"
            | "stringify"
            | "file"
            | "line"
            | "column"
            | "module_path"
            | "format_args"
            | "format_args_nl"
            | "compile_error"
            | "include"
            | "concat_idents"
            | "concat_bytes"
            | "asm"
            | "global_asm"
            | "naked_asm"
    )
}

fn safe_runtime_macro_fmt_index(name: &str) -> Option<usize> {
    match name {
        "format" | "print" | "println" | "eprint" | "eprintln" | "panic" | "unreachable"
        | "unimplemented" | "todo" | "anyhow" | "bail" | "format_err" | "eyre" => Some(0),
        "write" | "writeln" | "assert" | "debug_assert" | "ensure" => Some(1),
        "assert_eq" | "assert_ne" | "debug_assert_eq" | "debug_assert_ne" => Some(2),
        _ => None,
    }
}

enum FmtSegment {
    Literal(String),
    Placeholder(String),
}

fn parse_format_segments(fmt: &str) -> Option<Vec<FmtSegment>> {
    let mut out = Vec::new();
    let mut lit = String::new();
    let mut chars = fmt.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '{' => {
                if chars.peek() == Some(&'{') {
                    chars.next();
                    lit.push('{');
                } else {
                    if !lit.is_empty() {
                        out.push(FmtSegment::Literal(std::mem::take(&mut lit)));
                    }
                    let mut ph = String::from("{");
                    let mut closed = false;
                    for c in chars.by_ref() {
                        ph.push(c);
                        if c == '}' {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return None;
                    }
                    out.push(FmtSegment::Placeholder(ph));
                }
            }
            '}' => {
                if chars.peek() == Some(&'}') {
                    chars.next();
                    lit.push('}');
                } else {
                    return None;
                }
            }
            other => lit.push(other),
        }
    }
    if !lit.is_empty() {
        out.push(FmtSegment::Literal(lit));
    }
    Some(out)
}

fn escape_format_literal(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '{' => out.push_str("{{"),
            '}' => out.push_str("}}"),
            c => out.push(c),
        }
    }
}

fn is_async_control_macro(name: &str) -> bool {
    matches!(name, "select" | "join" | "try_join")
}

fn is_fat_arrow_at(tokens: &[proc_macro2::TokenTree], idx: usize) -> bool {
    matches!(
        (tokens.get(idx), tokens.get(idx + 1)),
        (Some(proc_macro2::TokenTree::Punct(p1)), Some(proc_macro2::TokenTree::Punct(p2)))
            if p1.as_char() == '='
                && p1.spacing() == proc_macro2::Spacing::Joint
                && p2.as_char() == '>'
    )
}

/// Lexical policy flags inherited across modules, impls, and functions.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ScopePolicy {
    pub active: bool,
    pub in_test: bool,
    pub no_shield_coupling: bool,
    pub ephemeral: bool,
    pub in_lifetime_impl: bool,
}

impl ScopePolicy {
    pub fn new(active: bool, ephemeral: bool) -> Self {
        Self {
            active,
            in_test: false,
            no_shield_coupling: false,
            ephemeral,
            in_lifetime_impl: false,
        }
    }

    fn refine_for_attrs(
        self,
        attrs: &[Attribute],
        extra_no_coupling: bool,
        lifetime_impl: bool,
    ) -> Self {
        Self {
            active: self.active || has_obf_flag(attrs, "encrypt_strings"),
            in_test: self.in_test || is_test_ctx_attrs(attrs),
            no_shield_coupling: self.no_shield_coupling
                || has_obf_flag(attrs, "no_shield_coupling")
                || extra_no_coupling,
            ephemeral: self.ephemeral
                || has_obf_flag(attrs, "ephemeral")
                || has_obf_flag(attrs, "no_string_cache"),
            in_lifetime_impl: self.in_lifetime_impl || lifetime_impl,
        }
    }
}

/// Expression-level traversal context controlling whether ephemeral hoisting is borrow-safe.
#[derive(Clone, Copy, Debug, Default)]
struct ExprContext {
    in_const_or_static: bool,
    returns_ref_in_fn: bool,
    in_closure_or_async: bool,
    in_return_or_break: bool,
    in_assign: bool,
    in_value_expr: bool,
    in_aggregate_expr: bool,
    hoist_blocked_in_block: bool,
}

impl ExprContext {
    fn blocks_ephemeral_hoist(self) -> bool {
        self.in_const_or_static
            || self.returns_ref_in_fn
            || self.in_closure_or_async
            || self.in_return_or_break
            || self.in_assign
            || self.in_aggregate_expr
            || self.hoist_blocked_in_block
    }
}

/// Runtime helper features actually referenced by encrypted literals in this file.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VaultUsage {
    pub ephemeral: bool,
    pub concat_temp: bool,
    pub cached: bool,
    pub raw_bytes: bool,
}

struct FnFrame {
    scope: ScopePolicy,
    expr_ctx: ExprContext,
    block_depth_in_fn: usize,
    pending_hoists: Vec<Stmt>,
    outer_bindings: Vec<HashSet<String>>,
    aggregate_escaping_vars: HashSet<String>,
    fn_static_param_vars: HashSet<String>,
}

pub(crate) struct StringVisitor<'a, 'b> {
    pub ctx: &'a mut PassContext<'b>,
    pub scope: ScopePolicy,
    expr_ctx: ExprContext,
    pub encrypted_count: usize,
    pub arena_entries: Vec<ArenaEntry>,
    pub arena_tag: u8,
    pub seed_salt: u64,
    pub vault_names: VaultNames,
    pub cipher: VaultCipherProfile,
    pub mod_depth: usize,
    pub guard_ident: String,
    pub has_valid_guard: bool,
    pub fn_depth: usize,
    static_param_fns: HashSet<String>,
    fn_static_param_vars: HashSet<String>,
    aggregate_escaping_vars: HashSet<String>,
    block_depth_in_fn: usize,
    outer_bindings: Vec<HashSet<String>>,
    pending_hoists: Vec<Stmt>,
    ephemeral_counter: usize,
    pub usage: VaultUsage,
}

impl<'a, 'b> StringVisitor<'a, 'b> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ctx: &'a mut PassContext<'b>,
        scope: ScopePolicy,
        arena_tag: u8,
        seed_salt: u64,
        vault_names: VaultNames,
        cipher: VaultCipherProfile,
        guard_ident: String,
        has_valid_guard: bool,
        static_param_fns: HashSet<String>,
    ) -> Self {
        Self {
            ctx,
            scope,
            expr_ctx: ExprContext::default(),
            encrypted_count: 0,
            arena_entries: Vec::new(),
            arena_tag,
            seed_salt,
            vault_names,
            cipher,
            mod_depth: 0,
            guard_ident,
            has_valid_guard,
            fn_depth: 0,
            static_param_fns,
            fn_static_param_vars: HashSet::new(),
            aggregate_escaping_vars: HashSet::new(),
            block_depth_in_fn: 0,
            outer_bindings: Vec::new(),
            pending_hoists: Vec::new(),
            ephemeral_counter: 0,
            usage: VaultUsage::default(),
        }
    }

    fn current_guard_expr(&self) -> String {
        if self.has_valid_guard
            && self.fn_depth > 0
            && !self.scope.in_test
            && !self.scope.no_shield_coupling
        {
            format!("{}{}()", "super::".repeat(self.mod_depth), self.guard_ident)
        } else {
            "0u64".to_string()
        }
    }

    fn can_hoist_ephemeral(&self) -> bool {
        self.scope.ephemeral
            && self.fn_depth > 0
            && self.block_depth_in_fn > 0
            && !self.expr_ctx.blocks_ephemeral_hoist()
    }

    fn with_expr_ctx<R>(
        &mut self,
        f_ctx: impl FnOnce(&mut ExprContext),
        body: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let prev = self.expr_ctx;
        f_ctx(&mut self.expr_ctx);
        let out = body(self);
        self.expr_ctx = prev;
        out
    }

    fn enter_fn_frame(
        &mut self,
        attrs: &[Attribute],
        sig: &Signature,
        block: &Block,
        check_lifetime_impl: bool,
    ) -> FnFrame {
        let (fn_agg_vars, fn_static_closures) =
            collect_fn_static_context(block, &self.static_param_fns);
        let prev_scope = self.scope;
        let prev_expr = self.expr_ctx;
        let mut param_bindings = HashSet::new();
        for input in &sig.inputs {
            match input {
                FnArg::Receiver(_) => {
                    param_bindings.insert("self".to_string());
                }
                FnArg::Typed(pt) => {
                    walk_pat_idents(&pt.pat, false, &mut param_bindings);
                }
            }
        }
        let frame = FnFrame {
            scope: prev_scope,
            expr_ctx: prev_expr,
            block_depth_in_fn: self.block_depth_in_fn,
            pending_hoists: std::mem::take(&mut self.pending_hoists),
            outer_bindings: std::mem::replace(&mut self.outer_bindings, vec![param_bindings]),
            aggregate_escaping_vars: std::mem::replace(
                &mut self.aggregate_escaping_vars,
                fn_agg_vars,
            ),
            fn_static_param_vars: std::mem::replace(
                &mut self.fn_static_param_vars,
                fn_static_closures,
            ),
        };
        let extra_no_coupling = self.is_guard_or_internal_fn(&sig.ident)
            || self
                .ctx
                .symbols
                .no_shield_coupling_items
                .contains(&sig.ident.to_string());
        self.scope = prev_scope.refine_for_attrs(attrs, extra_no_coupling, false);
        self.fn_depth += 1;
        self.block_depth_in_fn = 0;
        self.expr_ctx = ExprContext {
            in_const_or_static: prev_expr.in_const_or_static,
            in_aggregate_expr: prev_expr.in_aggregate_expr,
            in_closure_or_async: sig.asyncness.is_some(),
            returns_ref_in_fn: sig_may_return_or_store_ref(
                sig,
                check_lifetime_impl && self.scope.in_lifetime_impl,
            ),
            ..ExprContext::default()
        };
        frame
    }

    fn exit_fn_frame(&mut self, frame: FnFrame) {
        self.fn_depth -= 1;
        self.fn_static_param_vars = frame.fn_static_param_vars;
        self.aggregate_escaping_vars = frame.aggregate_escaping_vars;
        self.outer_bindings = frame.outer_bindings;
        self.pending_hoists = frame.pending_hoists;
        self.block_depth_in_fn = frame.block_depth_in_fn;
        self.expr_ctx = frame.expr_ctx;
        self.scope = frame.scope;
    }

    fn is_outer_binding(&self, name: &str) -> bool {
        // Track all outer bindings (not just `let mut`) because interior-mutability types
        // (`Cell`, `RefCell`, `Mutex`) and immutable bindings holding `&mut T` / `&Cell<T>`
        // live until block exit and must outlive any temp passed into them.
        self.outer_bindings.iter().any(|set| set.contains(name))
    }

    fn encrypt_raw_bytes_chunk(
        &mut self,
        bytes: &[u8],
        guard_expr: &str,
        raw_bytes: bool,
    ) -> String {
        let params = EncryptChunkParams {
            config: self.ctx.config,
            arena_tag: self.arena_tag,
            seed_salt: self.seed_salt,
            mod_depth: self.mod_depth,
            vault_names: &self.vault_names,
            cipher: &self.cipher,
            guard_expr,
            raw_bytes,
        };
        encrypt_bytes_chunk(bytes, &params, &mut self.ctx.rng, &mut self.arena_entries)
    }

    fn encrypt_chunk(&mut self, chunk: &str, guard_expr: &str, raw_bytes: bool) -> String {
        self.encrypt_raw_bytes_chunk(chunk.as_bytes(), guard_expr, raw_bytes)
    }

    fn visit_if_expr_chain_mut(&mut self, if_expr: &mut syn::ExprIf, is_else_if: bool) {
        self.with_expr_ctx(
            |ctx| {
                ctx.in_value_expr = true;
                if is_else_if {
                    ctx.hoist_blocked_in_block = true;
                }
            },
            |s| s.visit_expr_mut(&mut if_expr.cond),
        );
        self.visit_block_mut(&mut if_expr.then_branch);
        if let Some((_, else_expr)) = &mut if_expr.else_branch {
            if let Expr::If(else_if) = &mut **else_expr {
                self.visit_if_expr_chain_mut(else_if, true);
            } else {
                self.visit_expr_mut(else_expr);
            }
        }
    }

    fn is_guard_or_internal_fn(&self, ident: &syn::Ident) -> bool {
        is_runtime_guard_or_reserved(
            &ident.to_string(),
            self.ctx.config.general.seed,
            &self.ctx.current_file,
            self.ctx.config.rename.stealth_names,
        )
    }

    fn visit_braced_group_as_block(
        &mut self,
        group: &proc_macro2::Group,
    ) -> Option<proc_macro2::TokenStream> {
        if group.delimiter() != proc_macro2::Delimiter::Brace {
            return None;
        }
        let wrapped = proc_macro2::TokenStream::from(proc_macro2::TokenTree::Group(group.clone()));
        let mut block = syn::parse2::<Block>(wrapped).ok()?;
        let before = self.encrypted_count;
        // Avoid ephemeral hoisting inside async select/join blocks that may span awaits
        self.with_expr_ctx(
            |ctx| ctx.in_closure_or_async = true,
            |s| s.visit_block_mut(&mut block),
        );
        (self.encrypted_count > before).then(|| quote::quote!(#block))
    }

    fn rewrite_select_tokens(
        &mut self,
        stream: &proc_macro2::TokenStream,
    ) -> Option<proc_macro2::TokenStream> {
        let tokens: Vec<proc_macro2::TokenTree> = stream.clone().into_iter().collect();
        let mut out = Vec::with_capacity(tokens.len());
        let mut changed = false;
        let mut i = 0;

        while i < tokens.len() {
            if is_fat_arrow_at(&tokens, i) {
                out.push(tokens[i].clone());
                out.push(tokens[i + 1].clone());
                i += 2;
                let expr_start = i;
                while i < tokens.len() {
                    if let proc_macro2::TokenTree::Punct(p) = &tokens[i] {
                        if p.as_char() == ',' {
                            break;
                        }
                    }
                    i += 1;
                }
                let slice: proc_macro2::TokenStream =
                    tokens[expr_start..i].iter().cloned().collect();
                if let Ok(mut handler_expr) = syn::parse2::<Expr>(slice) {
                    let before = self.encrypted_count;
                    self.with_expr_ctx(
                        |ctx| {
                            ctx.in_closure_or_async = true;
                            ctx.in_value_expr = true;
                        },
                        |s| s.visit_expr_mut(&mut handler_expr),
                    );
                    if self.encrypted_count > before {
                        out.extend(quote::quote!(#handler_expr));
                        changed = true;
                        continue;
                    }
                }
                for tt in &tokens[expr_start..i] {
                    if let proc_macro2::TokenTree::Group(g) = tt {
                        if let Some(rewritten_block) = self.visit_braced_group_as_block(g) {
                            out.extend(rewritten_block);
                            changed = true;
                            continue;
                        }
                    }
                    out.push(tt.clone());
                }
                continue;
            }

            if let proc_macro2::TokenTree::Group(group) = &tokens[i] {
                if let Some(rewritten_block) = self.visit_braced_group_as_block(group) {
                    out.extend(rewritten_block);
                    changed = true;
                    i += 1;
                    continue;
                }
                if let Some(inner) = self.rewrite_select_tokens(&group.stream()) {
                    let mut new_g = proc_macro2::Group::new(group.delimiter(), inner);
                    new_g.set_span(group.span());
                    out.push(proc_macro2::TokenTree::Group(new_g));
                    changed = true;
                    i += 1;
                    continue;
                }
            }

            out.push(tokens[i].clone());
            i += 1;
        }

        changed.then(|| out.into_iter().collect())
    }
}

impl<'a, 'b> VisitMut for StringVisitor<'a, 'b> {
    fn visit_attribute_mut(&mut self, _node: &mut Attribute) {}

    fn visit_item_mod_mut(&mut self, node: &mut ItemMod) {
        if has_obf_flag(&node.attrs, "skip") {
            return;
        }
        if node.content.is_some() {
            let prev_scope = self.scope;
            self.scope = prev_scope.refine_for_attrs(&node.attrs, false, false);
            self.mod_depth += 1;
            visit_mut::visit_item_mod_mut(self, node);
            self.mod_depth -= 1;
            self.scope = prev_scope;
        }
    }

    fn visit_item_impl_mut(&mut self, node: &mut ItemImpl) {
        if has_obf_flag(&node.attrs, "skip") {
            return;
        }
        let type_uncoupled = item_impl_type_ident(node)
            .is_some_and(|id| self.ctx.symbols.no_shield_coupling_items.contains(&id));
        let prev_scope = self.scope;
        self.scope =
            prev_scope.refine_for_attrs(&node.attrs, type_uncoupled, impl_has_lifetimes(node));
        visit_mut::visit_item_impl_mut(self, node);
        self.scope = prev_scope;
    }

    fn visit_expr_const_mut(&mut self, _node: &mut ExprConst) {}

    fn visit_impl_item_const_mut(&mut self, _node: &mut syn::ImplItemConst) {}

    fn visit_trait_item_const_mut(&mut self, _node: &mut syn::TraitItemConst) {}

    fn visit_type_array_mut(&mut self, _node: &mut syn::TypeArray) {}

    fn visit_expr_reference_mut(&mut self, node: &mut syn::ExprReference) {
        let is_promotable = match &*node.expr {
            Expr::Array(_) | Expr::Repeat(_) | Expr::Tuple(_) | Expr::Struct(_) | Expr::Lit(_) => {
                true
            }
            Expr::Index(idx) => matches!(&*idx.expr, Expr::Array(_) | Expr::Repeat(_)),
            _ => false,
        };
        if is_promotable {
            self.with_expr_ctx(
                |ctx| ctx.in_const_or_static = true,
                |s| visit_mut::visit_expr_reference_mut(s, node),
            );
        } else {
            visit_mut::visit_expr_reference_mut(self, node);
        }
    }

    fn visit_expr_method_call_mut(&mut self, node: &mut syn::ExprMethodCall) {
        let mut outer_binding_recv = false;
        if self.block_depth_in_fn >= 1 {
            if let Some(ident) = expr_root_ident(&node.receiver) {
                if ident == "self" || self.is_outer_binding(&ident) {
                    outer_binding_recv = true;
                }
            }
        }

        let rvalue_recv_const = matches!(
            &*node.receiver,
            Expr::Array(_) | Expr::Repeat(_) | Expr::Tuple(_) | Expr::Struct(_)
        );
        let safe_non_borrowing_rvalue_method =
            matches!(&*node.receiver, Expr::Array(_) | Expr::Repeat(_))
                && matches!(
                    node.method.to_string().as_str(),
                    "contains"
                        | "starts_with"
                        | "ends_with"
                        | "binary_search"
                        | "to_vec"
                        | "join"
                        | "concat"
                );
        self.with_expr_ctx(
            |ctx| {
                ctx.in_value_expr = true;
                if safe_non_borrowing_rvalue_method {
                    ctx.in_aggregate_expr = true;
                } else if rvalue_recv_const {
                    // Preserve compile-time rvalue promotion when a temporary array/tuple/struct is auto-borrowed by `.iter()` etc.
                    ctx.in_const_or_static = true;
                }
            },
            |s| s.visit_expr_mut(&mut node.receiver),
        );

        let is_static_param_method = self.static_param_fns.contains(&node.method.to_string());
        let mut saw_try = expr_contains_try(&node.receiver);
        self.with_expr_ctx(
            |ctx| {
                ctx.in_value_expr = true;
                if outer_binding_recv {
                    ctx.in_assign = true;
                }
                if is_static_param_method {
                    ctx.in_aggregate_expr = true;
                }
            },
            |s| {
                for arg in &mut node.args {
                    if saw_try {
                        s.with_expr_ctx(
                            |ctx| ctx.hoist_blocked_in_block = true,
                            |s2| s2.visit_expr_mut(arg),
                        );
                    } else {
                        s.visit_expr_mut(arg);
                    }
                    saw_try |= expr_contains_try(arg);
                }
            },
        );
    }

    fn visit_item_const_mut(&mut self, node: &mut ItemConst) {
        self.with_expr_ctx(
            |ctx| ctx.in_const_or_static = true,
            |s| visit_mut::visit_item_const_mut(s, node),
        );
    }

    fn visit_item_static_mut(&mut self, node: &mut ItemStatic) {
        self.with_expr_ctx(
            |ctx| ctx.in_const_or_static = true,
            |s| visit_mut::visit_item_static_mut(s, node),
        );
    }

    fn visit_item_fn_mut(&mut self, node: &mut ItemFn) {
        let ident_str = node.sig.ident.to_string();
        if node.sig.constness.is_some()
            || has_obf_flag(&node.attrs, "skip")
            || ident_str.starts_with("_vm_core_exec_")
            || self.ctx.symbols.vm_exec_fns.contains(&ident_str)
        {
            return;
        }
        let frame = self.enter_fn_frame(&node.attrs, &node.sig, &node.block, false);
        visit_mut::visit_item_fn_mut(self, node);
        self.exit_fn_frame(frame);
    }

    fn visit_impl_item_fn_mut(&mut self, node: &mut ImplItemFn) {
        if node.sig.constness.is_some() || has_obf_flag(&node.attrs, "skip") {
            return;
        }
        let frame = self.enter_fn_frame(&node.attrs, &node.sig, &node.block, true);
        visit_mut::visit_impl_item_fn_mut(self, node);
        self.exit_fn_frame(frame);
    }

    fn visit_block_mut(&mut self, block: &mut Block) {
        if self.fn_depth == 0 || self.expr_ctx.in_const_or_static || !self.scope.active {
            visit_mut::visit_block_mut(self, block);
            return;
        }

        let prev_expr = self.expr_ctx;
        if self.block_depth_in_fn >= 1 && self.expr_ctx.in_value_expr {
            self.expr_ctx.hoist_blocked_in_block = true;
        }
        self.block_depth_in_fn += 1;
        self.outer_bindings.push(HashSet::new());
        let prev_pending = std::mem::take(&mut self.pending_hoists);

        let stmts = std::mem::take(&mut block.stmts);
        let total = stmts.len();
        let mut new_stmts = Vec::with_capacity(total);

        for (idx, mut stmt) in stmts.into_iter().enumerate() {
            match &mut stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &mut local.init {
                        let escaping_static =
                            pat_binds_any(&local.pat, &self.aggregate_escaping_vars)
                                || obf_parser::pat_mentions_static(&local.pat);
                        self.with_expr_ctx(
                            |ctx| {
                                if escaping_static {
                                    ctx.in_aggregate_expr = true;
                                }
                                ctx.in_value_expr = true;
                            },
                            |s| s.visit_expr_mut(&mut init.expr),
                        );
                        if let Some((_, diverge_expr)) = &mut init.diverge {
                            self.with_expr_ctx(
                                |ctx| ctx.in_value_expr = false,
                                |s| s.visit_expr_mut(diverge_expr),
                            );
                        }
                    }
                    if let Some(cur_bindings) = self.outer_bindings.last_mut() {
                        walk_pat_idents(&local.pat, false, cur_bindings);
                    }
                }
                Stmt::Expr(expr, semi) => {
                    let is_void_stmt = if expr_is_control_flow_stmt(expr) {
                        semi.is_some() || idx + 1 < total || self.block_depth_in_fn == 1
                    } else {
                        true
                    };
                    self.with_expr_ctx(
                        |ctx| ctx.in_value_expr = !is_void_stmt && prev_expr.in_value_expr,
                        |s| s.visit_expr_mut(expr),
                    );
                }
                Stmt::Item(item) => {
                    self.with_expr_ctx(|ctx| ctx.in_value_expr = false, |s| s.visit_item_mut(item));
                }
                Stmt::Macro(mac) => {
                    self.with_expr_ctx(
                        |ctx| ctx.in_value_expr = false,
                        |s| s.visit_stmt_macro_mut(mac),
                    );
                }
            }
            new_stmts.append(&mut self.pending_hoists);
            new_stmts.push(stmt);
        }

        block.stmts = new_stmts;
        self.pending_hoists = prev_pending;
        self.outer_bindings.pop();
        self.block_depth_in_fn -= 1;
        self.expr_ctx = prev_expr;
    }

    fn visit_pat_mut(&mut self, _node: &mut Pat) {}

    fn visit_item_macro_mut(&mut self, _node: &mut syn::ItemMacro) {}

    fn visit_impl_item_macro_mut(&mut self, _node: &mut syn::ImplItemMacro) {}

    fn visit_trait_item_macro_mut(&mut self, _node: &mut syn::TraitItemMacro) {}

    fn visit_macro_mut(&mut self, mac: &mut syn::Macro) {
        if self.expr_ctx.in_const_or_static
            || !self.scope.active
            || self.fn_depth == 0
            || !self.ctx.config.strings.macro_strings
        {
            return;
        }
        let Some(name) = macro_last_ident(mac) else {
            return;
        };
        if is_skipped_compile_time_macro(&name) {
            return;
        }
        if is_async_control_macro(&name) {
            if name == "select" {
                if let Some(rewritten) = self.rewrite_select_tokens(&mac.tokens) {
                    mac.tokens = rewritten;
                }
            } else if let Ok(mut args) = syn::parse::Parser::parse2(
                syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated,
                mac.tokens.clone(),
            ) {
                let start_count = self.encrypted_count;
                self.with_expr_ctx(
                    |ctx| {
                        ctx.in_closure_or_async = true;
                        ctx.in_value_expr = true;
                    },
                    |s| {
                        for arg in &mut args {
                            s.visit_expr_mut(arg);
                        }
                    },
                );
                if self.encrypted_count > start_count {
                    mac.tokens = quote::quote!(#args);
                }
            }
            return;
        }
        if name == "dbg" {
            if let Ok(mut args) = syn::parse::Parser::parse2(
                syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated,
                mac.tokens.clone(),
            ) {
                let start_count = self.encrypted_count;
                self.with_expr_ctx(
                    |ctx| ctx.in_value_expr = true,
                    |s| {
                        for arg in &mut args {
                            s.visit_expr_mut(arg);
                        }
                    },
                );
                if self.encrypted_count > start_count {
                    mac.tokens = quote::quote!(#args);
                }
            }
            return;
        }
        let Some(fmt_idx) = safe_runtime_macro_fmt_index(&name) else {
            return;
        };
        let Ok(mut args) = syn::parse::Parser::parse2(
            syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated,
            mac.tokens.clone(),
        ) else {
            return;
        };
        if args.is_empty() {
            return;
        }

        let start_count = self.encrypted_count;
        let orig_tokens_str = mac.tokens.to_string();
        let stealth_names = self.ctx.config.rename.stealth_names;
        let min_len = self.ctx.config.strings.min_length;
        let mut modified = false;
        self.with_expr_ctx(
            |ctx| ctx.in_value_expr = true,
            |s| {
                for (idx, arg) in args.iter_mut().enumerate() {
                    if idx != fmt_idx {
                        s.visit_expr_mut(arg);
                    }
                }

                let fmt_lit_val = match args.get(fmt_idx) {
                    Some(Expr::Lit(el)) if el.attrs.is_empty() => match &el.lit {
                        Lit::Str(ls) => Some(ls.value()),
                        _ => None,
                    },
                    _ => None,
                };

                if let Some(val) = fmt_lit_val {
                    if args.len() == fmt_idx + 1
                        && val.len() >= min_len
                        && !val.contains('{')
                        && !val.contains('}')
                    {
                        let lit_expr: Expr = syn::parse_quote!(#val);
                        let mut val_expr = lit_expr;
                        let before = s.encrypted_count;
                        s.visit_expr_mut(&mut val_expr);
                        if s.encrypted_count > before {
                            if let Some(fmt_slot) = args.iter_mut().nth(fmt_idx) {
                                *fmt_slot = syn::parse_quote!("{}");
                            }
                            args.push(val_expr);
                            modified = true;
                        }
                    } else if let Some(segments) = parse_format_segments(&val) {
                        let mut new_fmt = String::new();
                        let mut appended: Vec<Expr> = Vec::new();
                        let mut seg_id = 0usize;
                        for seg in segments {
                            match seg {
                                FmtSegment::Placeholder(ph) => new_fmt.push_str(&ph),
                                FmtSegment::Literal(text) => {
                                    if text.len() >= min_len {
                                        let mut lit_expr: Expr = syn::parse_quote!(#text);
                                        let before = s.encrypted_count;
                                        s.visit_expr_mut(&mut lit_expr);
                                        if s.encrypted_count > before {
                                            let cand = loop {
                                                let name = if stealth_names {
                                                    format!("fseg{seg_id}")
                                                } else {
                                                    format!("__obf_f{seg_id}")
                                                };
                                                seg_id += 1;
                                                if !orig_tokens_str.contains(&name)
                                                    && !new_fmt.contains(&name)
                                                {
                                                    break name;
                                                }
                                            };
                                            let ident = syn::Ident::new(
                                                &cand,
                                                proc_macro2::Span::call_site(),
                                            );
                                            new_fmt.push('{');
                                            new_fmt.push_str(&cand);
                                            new_fmt.push('}');
                                            appended.push(syn::parse_quote!(#ident = #lit_expr));
                                        } else {
                                            escape_format_literal(&text, &mut new_fmt);
                                        }
                                    } else {
                                        escape_format_literal(&text, &mut new_fmt);
                                    }
                                }
                            }
                        }
                        if !appended.is_empty() {
                            if let Some(fmt_slot) = args.iter_mut().nth(fmt_idx) {
                                *fmt_slot = syn::parse_quote!(#new_fmt);
                            }
                            for kv in appended {
                                args.push(kv);
                            }
                            modified = true;
                        }
                    }
                } else if let Some(arg) = args.iter_mut().nth(fmt_idx) {
                    s.visit_expr_mut(arg);
                }
            },
        );

        if modified || self.encrypted_count > start_count {
            mac.tokens = quote::quote!(#args);
        }
    }

    fn visit_expr_mut(&mut self, expr: &mut Expr) {
        if self.expr_ctx.in_const_or_static || !self.scope.active {
            return;
        }

        match expr {
            Expr::Reference(er)
                if er.mutability.is_none() && self.fn_depth > 0 && !self.ctx.is_no_std =>
            {
                if let Expr::Lit(el) = &*er.expr {
                    if el.attrs.is_empty() {
                        if let Lit::Str(ls) = &el.lit {
                            let value = ls.value();
                            if value.len() >= self.ctx.config.strings.min_length {
                                let guard_expr = self.current_guard_expr();
                                let parts: Vec<String> = if self.ctx.config.strings.split_chunks
                                    && value.len() > self.ctx.config.strings.chunk_size.max(2)
                                {
                                    split_utf8_chunks(
                                        &value,
                                        self.ctx.config.strings.chunk_size.max(2),
                                    )
                                    .into_iter()
                                    .map(|c| self.encrypt_chunk(c, &guard_expr, false))
                                    .collect()
                                } else {
                                    vec![self.encrypt_chunk(&value, &guard_expr, false)]
                                };
                                let decode_expr = if parts.len() > 1 {
                                    format!("[{}].concat()", parts.join(", "))
                                } else {
                                    parts.into_iter().next().unwrap_or_default()
                                };
                                let (ref_cell_ident, cell_ident) =
                                    if self.ctx.config.rename.stealth_names {
                                        ("CACHED_REF_SLOT", "CACHED_SLOT_VAL")
                                    } else {
                                        ("__OBF_REF_CELL", "__OBF_CELL")
                                    };
                                let replacement_src = format!(
                                    "{{ static {ref_cell_ident}: ::std::sync::OnceLock<&'static str> = ::std::sync::OnceLock::new(); {ref_cell_ident}.get_or_init(|| {{ static {cell_ident}: ::std::sync::OnceLock<::std::string::String> = ::std::sync::OnceLock::new(); {cell_ident}.get_or_init(|| {decode_expr}).as_str() }}) }}"
                                );
                                if let Ok(new_expr) = syn::parse_str::<Expr>(&replacement_src) {
                                    *expr = new_expr;
                                    self.encrypted_count += 1;
                                    self.usage.cached = true;
                                    return;
                                }
                            }
                        }
                    }
                }
            }
            Expr::Lit(expr_lit) => {
                match &expr_lit.lit {
                    Lit::Str(lit_str) => {
                        let value = lit_str.value();
                        if value.len() >= self.ctx.config.strings.min_length {
                            let guard_expr = self.current_guard_expr();
                            let prefix = "super::".repeat(self.mod_depth);
                            let use_ephemeral = self.can_hoist_ephemeral();

                            let parts: Vec<String> = if self.ctx.config.strings.split_chunks
                                && value.len() > self.ctx.config.strings.chunk_size.max(2)
                            {
                                let chunks = split_utf8_chunks(
                                    &value,
                                    self.ctx.config.strings.chunk_size.max(2),
                                );
                                chunks
                                    .into_iter()
                                    .map(|c| self.encrypt_chunk(c, &guard_expr, use_ephemeral))
                                    .collect()
                            } else {
                                vec![self.encrypt_chunk(&value, &guard_expr, use_ephemeral)]
                            };

                            if use_ephemeral {
                                let var_name = if self.ctx.config.rename.stealth_names {
                                    format!("slot_tmp_{}", self.ephemeral_counter)
                                } else {
                                    format!("__obf_es_{}", self.ephemeral_counter)
                                };
                                let init_src = if parts.len() > 1 {
                                    self.usage.concat_temp = true;
                                    let concat_fn = &self.vault_names.concat_temp_fn;
                                    format!("{prefix}{concat_fn}(&mut [{}])", parts.join(", "))
                                } else {
                                    let single = parts.into_iter().next().unwrap_or_default();
                                    let temp_struct = &self.vault_names.temp_str_struct;
                                    format!("{prefix}{temp_struct}::new({single})")
                                };
                                if let (Ok(hoist_stmt), Ok(ref_expr)) = (
                                    syn::parse_str::<Stmt>(&format!(
                                        "let {var_name} = {init_src};"
                                    )),
                                    syn::parse_str::<Expr>(&format!("&*{var_name}")),
                                ) {
                                    self.ephemeral_counter += 1;
                                    self.pending_hoists.push(hoist_stmt);
                                    *expr = ref_expr;
                                    self.encrypted_count += 1;
                                    self.usage.ephemeral = true;
                                    return;
                                }
                            } else {
                                let decode_expr = if parts.len() > 1 {
                                    format!("[{}].concat()", parts.join(", "))
                                } else {
                                    parts.into_iter().next().unwrap_or_default()
                                };
                                let cell_ident = if self.ctx.config.rename.stealth_names {
                                    "CACHED_SLOT_VAL"
                                } else {
                                    "__OBF_CELL"
                                };
                                let replacement_src = format!(
                                "{{ static {cell_ident}: ::std::sync::OnceLock<::std::string::String> = ::std::sync::OnceLock::new(); {cell_ident}.get_or_init(|| {decode_expr}).as_str() }}"
                            );
                                if let Ok(new_expr) = syn::parse_str::<Expr>(&replacement_src) {
                                    *expr = new_expr;
                                    self.encrypted_count += 1;
                                    self.usage.cached = true;
                                    return;
                                }
                            }
                        }
                    }
                    Lit::ByteStr(lit_bytes) => {
                        let val = lit_bytes.value();
                        let min_len = self.ctx.config.strings.min_length;
                        if val.len() >= min_len && val.len() <= 4096 && !val.is_empty() {
                            let guard_expr = self.current_guard_expr();
                            let len = val.len();
                            let chunk_sz = self.ctx.config.strings.chunk_size.max(2);
                            let parts: Vec<String> =
                                if self.ctx.config.strings.split_chunks && len > chunk_sz {
                                    val.chunks(chunk_sz)
                                        .map(|c| self.encrypt_raw_bytes_chunk(c, &guard_expr, true))
                                        .collect()
                                } else {
                                    vec![self.encrypt_raw_bytes_chunk(&val, &guard_expr, true)]
                                };
                            let decode_expr = if parts.len() > 1 {
                                format!("[{}].concat()", parts.join(", "))
                            } else {
                                parts.into_iter().next().unwrap_or_default()
                            };
                            let cell_ident = if self.ctx.config.rename.stealth_names {
                                "CACHED_SLOT_VAL"
                            } else {
                                "__OBF_CELL"
                            };
                            let replacement_src = format!(
                                "{{ static {cell_ident}: ::std::sync::OnceLock<[u8; {len}]> = ::std::sync::OnceLock::new(); {cell_ident}.get_or_init(|| {{ let __b = {decode_expr}; let mut __a = [0u8; {len}]; let __n = __b.len().min({len}); __a[..__n].copy_from_slice(&__b[..__n]); __a }}) }}"
                            );
                            if let Ok(new_expr) = syn::parse_str::<Expr>(&replacement_src) {
                                *expr = new_expr;
                                self.encrypted_count += 1;
                                self.usage.raw_bytes = true;
                                return;
                            }
                        }
                    }
                    Lit::CStr(lit_cstr) => {
                        let cstring = lit_cstr.value();
                        let bytes = cstring.as_bytes();
                        let min_len = self.ctx.config.strings.min_length;
                        if bytes.len() >= min_len && !bytes.is_empty() {
                            let guard_expr = self.current_guard_expr();
                            let chunk_sz = self.ctx.config.strings.chunk_size.max(2);
                            let parts: Vec<String> =
                                if self.ctx.config.strings.split_chunks && bytes.len() > chunk_sz {
                                    bytes
                                        .chunks(chunk_sz)
                                        .map(|c| self.encrypt_raw_bytes_chunk(c, &guard_expr, true))
                                        .collect()
                                } else {
                                    vec![self.encrypt_raw_bytes_chunk(bytes, &guard_expr, true)]
                                };
                            let decode_expr = if parts.len() > 1 {
                                format!("[{}].concat()", parts.join(", "))
                            } else {
                                parts.into_iter().next().unwrap_or_default()
                            };
                            let cell_ident = if self.ctx.config.rename.stealth_names {
                                "CACHED_SLOT_VAL"
                            } else {
                                "__OBF_CELL"
                            };
                            let replacement_src = format!(
                                "{{ static {cell_ident}: ::std::sync::OnceLock<::std::ffi::CString> = ::std::sync::OnceLock::new(); {cell_ident}.get_or_init(|| {{ let mut __b = {decode_expr}; __b.retain(|&x| x != 0u8); ::std::ffi::CString::new(__b).unwrap_or_default() }}).as_c_str() }}"
                            );
                            if let Ok(new_expr) = syn::parse_str::<Expr>(&replacement_src) {
                                *expr = new_expr;
                                self.encrypted_count += 1;
                                self.usage.raw_bytes = true;
                                return;
                            }
                        }
                    }
                    _ => {}
                }
                return;
            }
            Expr::Assign(assign) => {
                self.visit_expr_mut(&mut assign.left);
                self.with_expr_ctx(
                    |ctx| {
                        ctx.in_assign = true;
                        ctx.in_value_expr = true;
                    },
                    |s| s.visit_expr_mut(&mut assign.right),
                );
                return;
            }
            Expr::Return(_) | Expr::Break(_) | Expr::Yield(_) => {
                self.with_expr_ctx(
                    |ctx| {
                        ctx.in_return_or_break = true;
                        ctx.in_value_expr = true;
                    },
                    |s| visit_mut::visit_expr_mut(s, expr),
                );
                return;
            }
            Expr::Closure(_) | Expr::Async(_) => {
                self.with_expr_ctx(
                    |ctx| ctx.in_closure_or_async = true,
                    |s| visit_mut::visit_expr_mut(s, expr),
                );
                return;
            }
            Expr::Call(call) => {
                let callee_is_ctor = match &*call.func {
                    Expr::Path(ep) => ep
                        .path
                        .segments
                        .last()
                        .map(|s| s.ident.to_string())
                        .is_some_and(|n| {
                            n == "Borrowed"
                                || n.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
                                || self.static_param_fns.contains(&n)
                                || self.fn_static_param_vars.contains(&n)
                        }),
                    _ => false,
                };
                let has_mut_ref_arg = call
                    .args
                    .iter()
                    .any(|a| matches!(a, Expr::Reference(r) if r.mutability.is_some()));
                let arg_is_sink_holder: Vec<bool> = call
                    .args
                    .iter()
                    .map(|a| {
                        matches!(a, Expr::Reference(_))
                            || expr_root_ident(a)
                                .is_some_and(|id| id == "self" || self.is_outer_binding(&id))
                    })
                    .collect();
                let sink_holder_count = arg_is_sink_holder.iter().filter(|&&b| b).count();
                self.with_expr_ctx(
                    |ctx| {
                        ctx.in_value_expr = true;
                        if callee_is_ctor {
                            ctx.in_aggregate_expr = true;
                        }
                    },
                    |s| {
                        s.visit_expr_mut(&mut call.func);
                        let mut saw_try = expr_contains_try(&call.func);
                        for (idx, arg) in call.args.iter_mut().enumerate() {
                            let other_is_sink_holder =
                                sink_holder_count > usize::from(arg_is_sink_holder[idx]);
                            if has_mut_ref_arg || other_is_sink_holder || saw_try {
                                s.with_expr_ctx(
                                    |ctx| {
                                        if has_mut_ref_arg || other_is_sink_holder {
                                            ctx.in_assign = true;
                                        }
                                        if saw_try {
                                            ctx.hoist_blocked_in_block = true;
                                        }
                                    },
                                    |s2| s2.visit_expr_mut(arg),
                                );
                            } else {
                                s.visit_expr_mut(arg);
                            }
                            saw_try |= expr_contains_try(arg);
                        }
                    },
                );
                return;
            }
            Expr::If(if_expr) => {
                self.visit_if_expr_chain_mut(if_expr, false);
                return;
            }
            Expr::Match(match_expr) => {
                let prev_val = self.expr_ctx.in_value_expr;
                self.with_expr_ctx(
                    |ctx| ctx.in_value_expr = true,
                    |s| s.visit_expr_mut(&mut match_expr.expr),
                );
                for arm in &mut match_expr.arms {
                    if let Some((_, guard)) = &mut arm.guard {
                        self.with_expr_ctx(
                            |ctx| {
                                ctx.hoist_blocked_in_block = true;
                                ctx.in_value_expr = true;
                            },
                            |s| s.visit_expr_mut(guard),
                        );
                    }
                    let arm_is_not_block = !matches!(&*arm.body, Expr::Block(_));
                    self.with_expr_ctx(
                        |ctx| {
                            ctx.in_value_expr = prev_val;
                            if arm_is_not_block {
                                ctx.hoist_blocked_in_block = true;
                            }
                        },
                        |s| s.visit_expr_mut(&mut arm.body),
                    );
                }
                return;
            }
            Expr::While(while_expr) => {
                self.with_expr_ctx(
                    |ctx| {
                        ctx.in_value_expr = true;
                        ctx.hoist_blocked_in_block = true;
                    },
                    |s| s.visit_expr_mut(&mut while_expr.cond),
                );
                self.with_expr_ctx(
                    |ctx| ctx.in_value_expr = false,
                    |s| s.visit_block_mut(&mut while_expr.body),
                );
                return;
            }
            Expr::ForLoop(for_expr) => {
                self.with_expr_ctx(
                    |ctx| ctx.in_value_expr = true,
                    |s| s.visit_expr_mut(&mut for_expr.expr),
                );
                self.with_expr_ctx(
                    |ctx| ctx.in_value_expr = false,
                    |s| s.visit_block_mut(&mut for_expr.body),
                );
                return;
            }
            Expr::Loop(loop_expr) => {
                // `Expr::Loop` naturally inherits `prev_val` (`in_value_expr` is already false if outside value pos)
                self.visit_block_mut(&mut loop_expr.body);
                return;
            }
            Expr::Tuple(_) | Expr::Array(_) | Expr::Repeat(_) | Expr::Struct(_) => {
                self.with_expr_ctx(
                    |ctx| {
                        ctx.in_value_expr = true;
                        ctx.in_aggregate_expr = true;
                    },
                    |s| visit_mut::visit_expr_mut(s, expr),
                );
                return;
            }
            Expr::Binary(bin) => {
                let is_short_circuit = matches!(bin.op, syn::BinOp::And(_) | syn::BinOp::Or(_));
                self.with_expr_ctx(
                    |ctx| ctx.in_value_expr = true,
                    |s| {
                        s.visit_expr_mut(&mut bin.left);
                        let block_rhs = is_short_circuit || expr_contains_try(&bin.left);
                        // Never hoist ephemeral strings out of RHS of short-circuit `&&`/`||` or after `?`
                        s.with_expr_ctx(
                            |rhs_ctx| {
                                if block_rhs {
                                    rhs_ctx.hoist_blocked_in_block = true;
                                }
                            },
                            |rhs_s| rhs_s.visit_expr_mut(&mut bin.right),
                        );
                    },
                );
                return;
            }
            _ => {}
        }

        visit_mut::visit_expr_mut(self, expr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obf_config::{LevelPreset, ObfConfig};
    use obf_mapping::MappingStore;
    use obf_parser::{parse_rust_file, resolve_symbols};

    #[test]
    fn test_scope_policy_and_expr_context_hoist_gates() {
        let base = ScopePolicy::new(false, false);
        let item: ItemFn = syn::parse_str(
            r#"
            #[cfg(test)]
            #[obf(encrypt_strings, no_shield_coupling, no_string_cache)]
            fn helper() {}
            "#,
        )
        .unwrap();
        let refined = base.refine_for_attrs(&item.attrs, false, false);
        assert!(refined.active);
        assert!(refined.in_test);
        assert!(refined.no_shield_coupling);
        assert!(refined.ephemeral);
        assert!(!refined.in_lifetime_impl);
        assert!(!base.active && !base.ephemeral && !base.in_test);

        let clean_expr = ExprContext::default();
        assert!(!clean_expr.blocks_ephemeral_hoist());
        assert!(ExprContext {
            in_const_or_static: true,
            ..clean_expr
        }
        .blocks_ephemeral_hoist());
        assert!(ExprContext {
            hoist_blocked_in_block: true,
            ..clean_expr
        }
        .blocks_ephemeral_hoist());
        assert!(ExprContext {
            in_assign: true,
            ..clean_expr
        }
        .blocks_ephemeral_hoist());
    }

    #[test]
    fn test_fn_frame_preserves_const_ctx_and_restores_state() {
        let src = r#"
            fn outer() {
                const _C: () = {
                    #[obf(no_string_cache)]
                    fn inner() -> i32 { 1 }
                    let _ = inner();
                };
            }
        "#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(2026));
        let ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
        let vault_names = VaultNames::generate(false, 0, &mut ctx.rng);
        let cipher = VaultCipherProfile::generate(&mut ctx.rng);

        let mut visitor = StringVisitor::new(
            &mut ctx,
            ScopePolicy::new(true, false),
            1,
            42,
            vault_names,
            cipher,
            "__guard".to_string(),
            false,
            HashSet::new(),
        );

        let inner_fn: ItemFn = syn::parse_str(
            r#"
            #[obf(no_string_cache)]
            fn inner() -> &'static str { "x" }
            "#,
        )
        .unwrap();
        visitor.expr_ctx.in_const_or_static = true;
        visitor.expr_ctx.in_assign = true;

        let frame = visitor.enter_fn_frame(&inner_fn.attrs, &inner_fn.sig, &inner_fn.block, false);
        assert_eq!(visitor.fn_depth, 1);
        assert!(visitor.scope.ephemeral);
        assert!(visitor.expr_ctx.in_const_or_static);
        assert!(visitor.expr_ctx.returns_ref_in_fn);
        assert!(!visitor.expr_ctx.in_assign);
        assert!(!visitor.can_hoist_ephemeral());

        visitor.exit_fn_frame(frame);
        assert_eq!(visitor.fn_depth, 0);
        assert!(!visitor.scope.ephemeral);
        assert!(visitor.expr_ctx.in_const_or_static);
        assert!(visitor.expr_ctx.in_assign);
    }
}
