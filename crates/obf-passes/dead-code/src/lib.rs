pub mod invariants;

use invariants::{
    extract_integer_type_name, extract_live_int_vars_from_sig, random_false_predicate_with_guard,
    LiveIntVar,
};
use obf_config::ObfConfig;
use obf_parser::{
    collect_pat_idents, extract_format_captured_idents, has_obf_flag, is_diverging_macro,
    is_runtime_guard_or_reserved, is_test_ctx_attrs, is_valid_guard_ident_in_file,
    item_impl_type_ident, runtime_guard_ident_for, ObfError, ObfPass, PassContext,
};
use proc_macro2::TokenTree;
use rand::Rng;
use std::collections::HashSet;
use syn::visit::{self, Visit};
use syn::visit_mut::{self, VisitMut};
use syn::{Attribute, Block, Expr, ImplItemFn, Item, ItemFn, ItemMod, Pat, Stmt, TraitItemFn};

#[derive(Debug, Default)]
pub struct DeadCodePass;

struct ShadowDecoySpec {
    name: String,
    struct_name: Option<String>,
    field_a: String,
    field_b: String,
    canary_a: String,
    canary_b: String,
    body_variant: u8,
    called: bool,
}

const STEALTH_JUNK_PREFIXES: &[&str] = &[
    "fold_frame_window",
    "align_bucket_stride",
    "probe_slot_offset",
    "compute_index_parity",
    "sample_epoch_cursor",
    "resolve_ledger_bound",
    "track_buffer_checksum",
    "reconcile_shard_quota",
    "meter_cache_latency",
    "decode_header_flags",
    "verify_ring_horizon",
    "update_token_window",
];

const DECOY_VERBS: &[&str] = &[
    "reconcile",
    "compute",
    "align",
    "probe",
    "sample",
    "resolve",
    "track",
    "audit",
    "fold",
    "meter",
    "verify",
    "clamp",
    "digest",
    "sweep",
    "normalize",
    "validate",
];

const DECOY_DOMAINS: &[&str] = &[
    "frame", "slot", "buffer", "cursor", "jitter", "bucket", "header", "shard", "epoch", "pulse",
    "marker", "lease", "ring", "journal", "ledger", "window",
];

const DECOY_NOUNS: &[&str] = &[
    "digest",
    "stride",
    "offset",
    "budget",
    "parity",
    "quota",
    "horizon",
    "checksum",
    "watermark",
    "window",
    "nonce",
    "scope",
    "guard",
    "index",
    "table",
    "credit",
];

const DECOY_STRUCT_SUFFIXES: &[&str] = &[
    "Entry", "Ledger", "Table", "Gauge", "Scope", "Guard", "Meter", "Cache", "Codec", "Proxy",
    "Frame", "Record",
];

const DECOY_SUBSYSTEMS: &[&str] = &[
    "CODEC",
    "DISPATCH",
    "SEGMENT",
    "JOURNAL",
    "SCHEDULER",
    "TRANSPORT",
    "BATCH",
    "HEARTBEAT",
    "CONCURRENCY",
    "INDEX",
    "CACHE",
    "FRAME",
    "LEASE",
    "SHARD",
    "BUFFER",
    "EPOCH",
];

const DECOY_EVENTS: &[&str] = &[
    "MISMATCH",
    "OVERFLOW",
    "DRIFT",
    "EXCEEDED",
    "FAULT",
    "STALLED",
    "SATURATED",
    "EXPIRED",
    "COLLISION",
    "REJECTED",
    "TRUNCATED",
    "THROTTLED",
    "BACKPRESSURE",
    "REPLAY",
    "BOUNDARY",
    "TIMEOUT",
];

fn to_pascal_word(word: &str) -> String {
    let mut chars = word.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::with_capacity(word.len());
    out.push(first.to_ascii_uppercase());
    for c in chars {
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn generate_stealth_decoy_spec(
    rng: &mut impl Rng,
    variant_hint: u8,
    existing: &mut HashSet<String>,
) -> ShadowDecoySpec {
    let verb = DECOY_VERBS[rng.gen_range(0..DECOY_VERBS.len())];
    let d0 = rng.gen_range(0..DECOY_DOMAINS.len());
    let mut d1 = rng.gen_range(0..DECOY_DOMAINS.len());
    if d1 == d0 {
        d1 = (d0 + 1) % DECOY_DOMAINS.len();
    }
    let n0 = rng.gen_range(0..DECOY_NOUNS.len());
    let mut n1 = rng.gen_range(0..DECOY_NOUNS.len());
    if n1 == n0 {
        n1 = (n0 + 1) % DECOY_NOUNS.len();
    }
    let sfx = DECOY_STRUCT_SUFFIXES[rng.gen_range(0..DECOY_STRUCT_SUFFIXES.len())];
    let sub0 = DECOY_SUBSYSTEMS[rng.gen_range(0..DECOY_SUBSYSTEMS.len())];
    let sub1 = DECOY_SUBSYSTEMS[rng.gen_range(0..DECOY_SUBSYSTEMS.len())];
    let evt0 = DECOY_EVENTS[rng.gen_range(0..DECOY_EVENTS.len())];
    let evt1 = DECOY_EVENTS[rng.gen_range(0..DECOY_EVENTS.len())];

    let dom0 = DECOY_DOMAINS[d0];
    let dom1 = DECOY_DOMAINS[d1];
    let noun0 = DECOY_NOUNS[n0];
    let noun1 = DECOY_NOUNS[n1];

    let fn_stem = format!("{verb}_{dom0}_{noun0}");
    let struct_stem = format!("{}{}{sfx}", to_pascal_word(dom0), to_pascal_word(noun1));
    let field_a = format!("{dom0}_{noun0}");
    let field_b = format!("{dom1}_{noun1}");
    let canary_a = format!(
        "{sub0}_{}_{}_{evt0}",
        dom0.to_ascii_uppercase(),
        noun0.to_ascii_uppercase()
    );
    let canary_b = format!(
        "{sub1}_{}_{}_{evt1}",
        dom1.to_ascii_uppercase(),
        noun1.to_ascii_uppercase()
    );

    ShadowDecoySpec {
        name: unique_short_ident(&fn_stem, rng, existing),
        struct_name: Some(unique_short_ident(&struct_stem, rng, existing)),
        field_a,
        field_b,
        canary_a,
        canary_b,
        body_variant: variant_hint % 4,
        called: false,
    }
}

struct DeadCodeVisitor<'a, 'b> {
    ctx: &'a mut PassContext<'b>,
    active_in_scope: bool,
    in_fast_scope: bool,
    in_test_scope: bool,
    no_shield_coupling: bool,
    guard_ident: Option<String>,
    junk_fn_name: String,
    junk_called: bool,
    shadows: Vec<ShadowDecoySpec>,
    allow_shadows: bool,
    injected_count: usize,
    mod_depth: usize,
}

struct BorrowedOrCapturedCollector {
    vars: HashSet<String>,
}

impl<'ast> Visit<'ast> for BorrowedOrCapturedCollector {
    fn visit_expr_reference(&mut self, node: &'ast syn::ExprReference) {
        collect_expr_idents(&node.expr, &mut self.vars);
        visit::visit_expr_reference(self, node);
    }

    fn visit_expr_raw_addr(&mut self, node: &'ast syn::ExprRawAddr) {
        collect_expr_idents(&node.expr, &mut self.vars);
        visit::visit_expr_raw_addr(self, node);
    }

    fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
        if node.by_ref.is_some() {
            self.vars.insert(node.ident.to_string());
        }
        visit::visit_pat_ident(self, node);
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        // `let ref r = a;` borrows `a` even though there is no `&a` ExprReference.
        fn pat_has_by_ref(pat: &Pat) -> bool {
            match pat {
                Pat::Ident(pi) => pi.by_ref.is_some(),
                Pat::Tuple(t) => t.elems.iter().any(pat_has_by_ref),
                Pat::TupleStruct(ts) => ts.elems.iter().any(pat_has_by_ref),
                Pat::Struct(ps) => ps.fields.iter().any(|f| pat_has_by_ref(&f.pat)),
                Pat::Slice(ps) => ps.elems.iter().any(pat_has_by_ref),
                Pat::Type(pt) => pat_has_by_ref(&pt.pat),
                Pat::Reference(pr) => pat_has_by_ref(&pr.pat),
                Pat::Paren(pp) => pat_has_by_ref(&pp.pat),
                Pat::Or(po) => po.cases.iter().any(pat_has_by_ref),
                _ => false,
            }
        }
        if pat_has_by_ref(&node.pat) {
            if let Some(ref init) = node.init {
                collect_expr_idents(&init.expr, &mut self.vars);
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // Macros may take hidden borrows (e.g. `assert_eq!(x, 1)` borrows `x`).
        collect_ts_idents(node.tokens.clone(), &mut self.vars);
        visit::visit_macro(self, node);
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        collect_expr_idents(&node.body, &mut self.vars);
    }

    fn visit_expr_async(&mut self, node: &'ast syn::ExprAsync) {
        for s in &node.block.stmts {
            collect_stmt_idents(s, &mut self.vars);
        }
    }
}

fn attrs_have_cfg(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
}

fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match expr {
        Expr::Array(e) => &e.attrs,
        Expr::Assign(e) => &e.attrs,
        Expr::Async(e) => &e.attrs,
        Expr::Await(e) => &e.attrs,
        Expr::Binary(e) => &e.attrs,
        Expr::Block(e) => &e.attrs,
        Expr::Break(e) => &e.attrs,
        Expr::Call(e) => &e.attrs,
        Expr::Cast(e) => &e.attrs,
        Expr::Closure(e) => &e.attrs,
        Expr::Const(e) => &e.attrs,
        Expr::Continue(e) => &e.attrs,
        Expr::Field(e) => &e.attrs,
        Expr::ForLoop(e) => &e.attrs,
        Expr::Group(e) => &e.attrs,
        Expr::If(e) => &e.attrs,
        Expr::Index(e) => &e.attrs,
        Expr::Let(e) => &e.attrs,
        Expr::Lit(e) => &e.attrs,
        Expr::Loop(e) => &e.attrs,
        Expr::Macro(e) => &e.attrs,
        Expr::Match(e) => &e.attrs,
        Expr::MethodCall(e) => &e.attrs,
        Expr::Paren(e) => &e.attrs,
        Expr::Path(e) => &e.attrs,
        Expr::Range(e) => &e.attrs,
        Expr::RawAddr(e) => &e.attrs,
        Expr::Reference(e) => &e.attrs,
        Expr::Repeat(e) => &e.attrs,
        Expr::Return(e) => &e.attrs,
        Expr::Struct(e) => &e.attrs,
        Expr::Try(e) => &e.attrs,
        Expr::TryBlock(e) => &e.attrs,
        Expr::Tuple(e) => &e.attrs,
        Expr::Unary(e) => &e.attrs,
        Expr::Unsafe(e) => &e.attrs,
        Expr::While(e) => &e.attrs,
        Expr::Yield(e) => &e.attrs,
        _ => &[],
    }
}

fn stmt_has_cfg_attr(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Local(l) => attrs_have_cfg(&l.attrs),
        Stmt::Item(i) => match i {
            syn::Item::Fn(f) => attrs_have_cfg(&f.attrs),
            syn::Item::Mod(m) => attrs_have_cfg(&m.attrs),
            syn::Item::Const(c) => attrs_have_cfg(&c.attrs),
            syn::Item::Static(s) => attrs_have_cfg(&s.attrs),
            syn::Item::Use(u) => attrs_have_cfg(&u.attrs),
            syn::Item::Macro(m) => attrs_have_cfg(&m.attrs),
            _ => false,
        },
        Stmt::Macro(m) => attrs_have_cfg(&m.attrs),
        Stmt::Expr(e, _) => attrs_have_cfg(expr_attrs(e)),
    }
}

struct IdentCollector {
    vars: HashSet<String>,
    skip_cfg_subtrees: bool,
}

impl<'ast> Visit<'ast> for IdentCollector {
    fn visit_stmt(&mut self, node: &'ast Stmt) {
        if self.skip_cfg_subtrees && stmt_has_cfg_attr(node) {
            return;
        }
        visit::visit_stmt(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if self.skip_cfg_subtrees && attrs_have_cfg(expr_attrs(node)) {
            return;
        }
        visit::visit_expr(self, node);
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        if self.skip_cfg_subtrees && attrs_have_cfg(&node.attrs) {
            return;
        }
        visit::visit_arm(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if node.qself.is_none() && node.path.segments.len() == 1 {
            self.vars.insert(node.path.segments[0].ident.to_string());
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
        self.visit_expr(&node.base);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.visit_expr(&node.receiver);
        for arg in &node.args {
            self.visit_expr(arg);
        }
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        for field in &node.fields {
            self.visit_expr(&field.expr);
        }
        if let Some(rest) = &node.rest {
            self.visit_expr(rest);
        }
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        // Catch Rust 2021 format string captures like `format!("{x}")`
        let val = node.value();
        let mut rest = val.as_str();
        while let Some(open) = rest.find('{') {
            rest = &rest[open + 1..];
            if rest.starts_with('{') {
                rest = &rest[1..];
                continue;
            }
            let ident_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if ident_len > 0 {
                self.vars.insert(rest[..ident_len].to_string());
            }
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        collect_ts_idents(node.tokens.clone(), &mut self.vars);
        visit::visit_macro(self, node);
    }
}

fn collect_ts_idents(ts: proc_macro2::TokenStream, out: &mut HashSet<String>) {
    for tt in ts {
        match tt {
            TokenTree::Ident(id) => {
                out.insert(id.to_string());
            }
            TokenTree::Group(g) => collect_ts_idents(g.stream(), out),
            TokenTree::Literal(lit) => {
                let lit_ts: proc_macro2::TokenStream = TokenTree::Literal(lit).into();
                if let Ok(lit_str) = syn::parse2::<syn::LitStr>(lit_ts) {
                    extract_format_captured_idents(&lit_str.value(), out);
                }
            }
            _ => {}
        }
    }
}

fn collect_expr_idents(expr: &Expr, out: &mut HashSet<String>) {
    let mut c = IdentCollector {
        vars: HashSet::new(),
        skip_cfg_subtrees: false,
    };
    c.visit_expr(expr);
    out.extend(c.vars);
}

fn collect_stmt_idents(stmt: &Stmt, out: &mut HashSet<String>) {
    let mut c = IdentCollector {
        vars: HashSet::new(),
        skip_cfg_subtrees: false,
    };
    c.visit_stmt(stmt);
    out.extend(c.vars);
}

fn collect_expr_idents_non_cfg(expr: &Expr, out: &mut HashSet<String>) {
    if attrs_have_cfg(expr_attrs(expr)) {
        return;
    }
    let mut c = IdentCollector {
        vars: HashSet::new(),
        skip_cfg_subtrees: true,
    };
    c.visit_expr(expr);
    out.extend(c.vars);
}

fn collect_stmt_idents_non_cfg(stmt: &Stmt, out: &mut HashSet<String>) {
    if stmt_has_cfg_attr(stmt) {
        return;
    }
    let mut c = IdentCollector {
        vars: HashSet::new(),
        skip_cfg_subtrees: true,
    };
    c.visit_stmt(stmt);
    out.extend(c.vars);
}

fn collect_borrowed_or_captured_vars(block: &Block) -> HashSet<String> {
    let mut c = BorrowedOrCapturedCollector {
        vars: HashSet::new(),
    };
    c.visit_block(block);
    c.vars
}

fn is_var_read_in_remaining(var_name: &str, remaining: &[Stmt]) -> bool {
    for stmt in remaining {
        if stmt_has_cfg_attr(stmt) {
            continue;
        }
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    let mut ids = HashSet::new();
                    collect_expr_idents_non_cfg(&init.expr, &mut ids);
                    if let Some((_, diverge)) = &init.diverge {
                        collect_expr_idents_non_cfg(diverge, &mut ids);
                    }
                    if ids.contains(var_name) {
                        return true;
                    }
                }
                let mut shadowed = Vec::new();
                collect_pat_idents(&local.pat, &mut shadowed);
                if shadowed.iter().any(|s| s == var_name) {
                    return false;
                }
            }
            Stmt::Expr(Expr::Assign(assign), _) => {
                if let Expr::Path(ep) = &*assign.left {
                    if ep.qself.is_none() && ep.path.is_ident(var_name) {
                        let mut rhs_ids = HashSet::new();
                        collect_expr_idents_non_cfg(&assign.right, &mut rhs_ids);
                        return rhs_ids.contains(var_name);
                    }
                }
                let mut ids = HashSet::new();
                collect_stmt_idents_non_cfg(stmt, &mut ids);
                if ids.contains(var_name) {
                    return true;
                }
            }
            _ => {
                let mut ids = HashSet::new();
                collect_stmt_idents_non_cfg(stmt, &mut ids);
                if ids.contains(var_name) {
                    return true;
                }
            }
        }
    }
    false
}

impl<'a, 'b> DeadCodeVisitor<'a, 'b> {
    fn should_inject(&mut self, force_attr: bool) -> bool {
        if force_attr {
            return true;
        }
        let pct = self.ctx.config.dead_code.threshold_pct.min(100);
        if pct == 0 {
            return false;
        }
        if pct >= 100 {
            return true;
        }
        self.ctx.rng.gen_range(0..100) < pct
    }

    fn choose_decoy_call(&mut self, arg_expr: &str) -> String {
        let prefix = "super::".repeat(self.mod_depth);
        if self.allow_shadows && !self.in_test_scope && !self.shadows.is_empty() {
            let idx = self.injected_count % self.shadows.len();
            let shadow_name = self.shadows[idx].name.clone();
            self.shadows[idx].called = true;
            if !self.junk_called {
                self.junk_called = true;
                return format!(
                    "::core::hint::black_box({prefix}{shadow_name}({arg_expr})) ^ ::core::hint::black_box({prefix}{}({arg_expr}))",
                    self.junk_fn_name
                );
            }
            return format!("::core::hint::black_box({prefix}{shadow_name}({arg_expr}))");
        }
        self.junk_called = true;
        format!(
            "::core::hint::black_box({prefix}{}({arg_expr}))",
            self.junk_fn_name
        )
    }

    fn current_guard_call(&self) -> Option<String> {
        if self.no_shield_coupling || self.in_test_scope || self.in_fast_scope {
            return None;
        }
        let g = self.guard_ident.as_ref()?;
        Some(format!("{}{}()", "super::".repeat(self.mod_depth), g))
    }

    fn build_opaque_guard_stmt(
        &mut self,
        scope_vars: &[LiveIntVar],
        remaining: &[Stmt],
        borrowed_or_captured: &HashSet<String>,
    ) -> Option<Stmt> {
        let var_names: Vec<String> = scope_vars.iter().map(|v| v.name.clone()).collect();
        let guard_call = self.current_guard_call();
        let pred_expr = random_false_predicate_with_guard(
            &var_names,
            self.injected_count,
            guard_call.as_deref(),
            &mut self.ctx.rng,
        )?;
        let id: u32 = self.ctx.rng.gen();
        let seed_val: u64 = self.ctx.rng.gen_range(1000..=999_999);
        let pred_tokens = quote::quote!(#pred_expr);

        // Prefer weaving a mutable live integer variable directly (`v = v ^ { ... }`),
        // or shadowing an immutable live integer variable that is actually read later.
        let target_mut = scope_vars.iter().find(|v| {
            v.is_mut
                && !borrowed_or_captured.contains(&v.name)
                && is_var_read_in_remaining(&v.name, remaining)
        });
        let target_imm = scope_vars.iter().find(|v| {
            !v.is_mut
                && !borrowed_or_captured.contains(&v.name)
                && is_var_read_in_remaining(&v.name, remaining)
        });

        let weave_var = target_mut.or(target_imm).cloned();

        let local_prefix = if self.ctx.config.rename.stealth_names {
            "slot_probe"
        } else {
            "__obf_dead"
        };

        if let Some(var) = weave_var {
            let arg_expr = format!("({} as u64) ^ {seed_val}u64", var.name);
            let call_expr = self.choose_decoy_call(&arg_expr);
            let v_name = &var.name;
            let v_ty = &var.ty;
            let weave_src = if var.is_mut {
                format!(
                    "{v_name} = {v_name} ^ {{ let {local_prefix}_{id:08x}: u64 = if {pred_tokens} {{ {call_expr} }} else {{ 0u64 }}; {local_prefix}_{id:08x} as {v_ty} }};"
                )
            } else {
                format!(
                    "let {v_name}: {v_ty} = {v_name} ^ {{ let {local_prefix}_{id:08x}: u64 = if {pred_tokens} {{ {call_expr} }} else {{ 0u64 }}; {local_prefix}_{id:08x} as {v_ty} }};"
                )
            };
            match syn::parse_str::<Stmt>(&weave_src) {
                Ok(stmt) => return Some(stmt),
                Err(e) => {
                    debug_assert!(
                        false,
                        "dead-code failed to parse weave stmt `{weave_src}`: {e}"
                    );
                    return None;
                }
            }
        }

        let arg_expr = format!("{local_prefix}_{id:08x}");
        let call_expr = self.choose_decoy_call(&arg_expr);
        let guard_src = format!(
            "let _ = {{ let {local_prefix}_{id:08x}: u64 = {seed_val}u64; if {pred_tokens} {{ let _ = {call_expr}; }} }};"
        );
        match syn::parse_str::<Stmt>(&guard_src) {
            Ok(stmt) => Some(stmt),
            Err(e) => {
                debug_assert!(
                    false,
                    "dead-code failed to parse guard stmt `{guard_src}`: {e}"
                );
                None
            }
        }
    }

    fn inject_into_block(
        &mut self,
        block: &mut Block,
        initial_vars: &[LiveIntVar],
        force_attr: bool,
    ) {
        if block.stmts.is_empty() || !self.should_inject(force_attr) {
            return;
        }
        if !force_attr {
            if block.stmts.len() < self.ctx.config.budget.min_dead_code_stmts {
                return;
            }
            if self
                .ctx
                .config
                .budget
                .max_dead_code_per_file
                .is_some_and(|cap| self.injected_count >= cap)
            {
                return;
            }
        }
        let borrowed_or_captured = collect_borrowed_or_captured_vars(block);
        let orig_stmts: Vec<Stmt> = std::mem::take(&mut block.stmts);
        let total = orig_stmts.len();
        let mut scope_vars: Vec<LiveIntVar> = initial_vars.to_vec();
        let mut new_stmts = Vec::with_capacity(total + 2);

        if let Some(s) =
            self.build_opaque_guard_stmt(&scope_vars, &orig_stmts, &borrowed_or_captured)
        {
            new_stmts.push(s);
            self.injected_count += 1;
        }

        for (idx, stmt) in orig_stmts.iter().enumerate() {
            let is_cfg_stmt = stmt_has_cfg_attr(stmt);
            // Drop shadowed bindings from `scope_vars` unless re-declared unconditionally with an explicit integer type.
            if let Stmt::Local(local) = stmt {
                remove_pat_vars(&local.pat, &mut scope_vars);
                if !is_cfg_stmt && local.init.is_some() {
                    if let Pat::Type(pat_ty) = &local.pat {
                        if let Some(ty_name) = extract_integer_type_name(&pat_ty.ty) {
                            if let Pat::Ident(pat_ident) = pat_ty.pat.as_ref() {
                                if pat_ident.by_ref.is_none() {
                                    let v_name = pat_ident.ident.to_string();
                                    if !v_name.starts_with('_')
                                        && !scope_vars.iter().any(|v| v.name == v_name)
                                    {
                                        scope_vars.push(LiveIntVar {
                                            name: v_name,
                                            ty: ty_name,
                                            is_mut: pat_ident.mutability.is_some(),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let is_diverging = stmt_is_diverging(stmt);
            let is_terminated = !is_diverging
                && !is_cfg_stmt
                && matches!(stmt, Stmt::Local(_) | Stmt::Expr(_, Some(_)));
            new_stmts.push(stmt.clone());
            let under_cap = force_attr
                || !self
                    .ctx
                    .config
                    .budget
                    .max_dead_code_per_file
                    .is_some_and(|cap| self.injected_count >= cap);
            if idx == 0 && total >= 2 && is_terminated && under_cap {
                let remaining = &orig_stmts[idx + 1..];
                if let Some(s) =
                    self.build_opaque_guard_stmt(&scope_vars, remaining, &borrowed_or_captured)
                {
                    new_stmts.push(s);
                    self.injected_count += 1;
                }
            }
        }
        block.stmts = new_stmts;
    }

    fn visit_fn_like(
        &mut self,
        attrs: &[Attribute],
        sig: &syn::Signature,
        block: &mut Block,
    ) -> bool {
        let fn_name = sig.ident.to_string();
        if sig.constness.is_some()
            || sig.asyncness.is_some()
            || sig.unsafety.is_some()
            || sig.abi.is_some()
            || has_obf_flag(attrs, "skip")
            || self.ctx.symbols.vm_exec_fns.contains(&fn_name)
            || self.ctx.symbols.no_shield_coupling_items.contains(&fn_name)
            || is_runtime_guard_or_reserved(
                &fn_name,
                self.ctx.config.general.seed,
                &self.ctx.current_file,
                self.ctx.config.rename.stealth_names,
            )
        {
            return false;
        }
        let prev_fast = self.in_fast_scope;
        let prev_test = self.in_test_scope;
        let prev_active = self.active_in_scope;
        let prev_no_coupling = self.no_shield_coupling;
        if has_obf_flag(attrs, "fast") {
            self.in_fast_scope = true;
        }
        if is_test_ctx_attrs(attrs) {
            self.in_test_scope = true;
        }
        if has_obf_flag(attrs, "no_shield_coupling")
            || self.ctx.symbols.no_shield_coupling_items.contains(&fn_name)
        {
            self.no_shield_coupling = true;
        }
        let has_attr = has_obf_flag(attrs, "dead_code");
        self.active_in_scope = prev_active || has_attr;
        if self.active_in_scope && !self.in_fast_scope && !self.in_test_scope {
            let sig_vars = extract_live_int_vars_from_sig(sig);
            self.inject_into_block(block, &sig_vars, has_attr);
        }
        self.no_shield_coupling = prev_no_coupling;
        self.active_in_scope = prev_active;
        self.in_test_scope = prev_test;
        self.in_fast_scope = prev_fast;
        true
    }
}

fn expr_is_diverging(expr: &Expr) -> bool {
    match expr {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Macro(m) => is_diverging_macro(&m.mac),
        Expr::If(ei) => {
            let then_div = ei.then_branch.stmts.iter().any(stmt_is_diverging);
            let else_div = ei
                .else_branch
                .as_ref()
                .is_some_and(|(_, e)| expr_is_diverging(e));
            then_div && else_div
        }
        Expr::Block(eb) => eb.block.stmts.iter().any(stmt_is_diverging),
        _ => false,
    }
}

fn stmt_is_diverging(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Expr(expr, _) => expr_is_diverging(expr),
        Stmt::Macro(m) => is_diverging_macro(&m.mac),
        _ => false,
    }
}

fn remove_pat_vars(pat: &Pat, vars: &mut Vec<LiveIntVar>) {
    match pat {
        Pat::Ident(pi) => {
            let name = pi.ident.to_string();
            vars.retain(|v| v.name != name);
            if let Some((_, sub)) = &pi.subpat {
                remove_pat_vars(sub, vars);
            }
        }
        Pat::Type(pt) => remove_pat_vars(&pt.pat, vars),
        Pat::Tuple(t) => {
            for e in &t.elems {
                remove_pat_vars(e, vars);
            }
        }
        Pat::TupleStruct(ts) => {
            for e in &ts.elems {
                remove_pat_vars(e, vars);
            }
        }
        Pat::Struct(ps) => {
            for f in &ps.fields {
                remove_pat_vars(&f.pat, vars);
            }
        }
        Pat::Slice(ps) => {
            for e in &ps.elems {
                remove_pat_vars(e, vars);
            }
        }
        Pat::Reference(pr) => remove_pat_vars(&pr.pat, vars),
        _ => {}
    }
}

impl<'a, 'b> VisitMut for DeadCodeVisitor<'a, 'b> {
    fn visit_attribute_mut(&mut self, _node: &mut Attribute) {}

    fn visit_item_mod_mut(&mut self, node: &mut ItemMod) {
        if node.content.is_some() {
            if has_obf_flag(&node.attrs, "skip") {
                return;
            }
            let prev_active = self.active_in_scope;
            let prev_fast = self.in_fast_scope;
            let prev_test = self.in_test_scope;
            let prev_no_coupling = self.no_shield_coupling;
            if has_obf_flag(&node.attrs, "dead_code") {
                self.active_in_scope = true;
            }
            if has_obf_flag(&node.attrs, "fast") {
                self.in_fast_scope = true;
            }
            if is_test_ctx_attrs(&node.attrs) {
                self.in_test_scope = true;
            }
            if has_obf_flag(&node.attrs, "no_shield_coupling")
                || self
                    .ctx
                    .symbols
                    .no_shield_coupling_items
                    .contains(&node.ident.to_string())
            {
                self.no_shield_coupling = true;
            }
            self.mod_depth += 1;
            visit_mut::visit_item_mod_mut(self, node);
            self.mod_depth -= 1;
            self.no_shield_coupling = prev_no_coupling;
            self.in_test_scope = prev_test;
            self.in_fast_scope = prev_fast;
            self.active_in_scope = prev_active;
        }
    }

    fn visit_item_fn_mut(&mut self, node: &mut ItemFn) {
        if !self.visit_fn_like(&node.attrs, &node.sig, &mut node.block) {
            return;
        }
        let prev_fast = self.in_fast_scope;
        let prev_test = self.in_test_scope;
        let prev_active = self.active_in_scope;
        let prev_no_coupling = self.no_shield_coupling;
        if has_obf_flag(&node.attrs, "fast") {
            self.in_fast_scope = true;
        }
        if is_test_ctx_attrs(&node.attrs) {
            self.in_test_scope = true;
        }
        if has_obf_flag(&node.attrs, "no_shield_coupling")
            || self
                .ctx
                .symbols
                .no_shield_coupling_items
                .contains(&node.sig.ident.to_string())
        {
            self.no_shield_coupling = true;
        }
        self.active_in_scope = prev_active || has_obf_flag(&node.attrs, "dead_code");
        visit_mut::visit_item_fn_mut(self, node);
        self.no_shield_coupling = prev_no_coupling;
        self.active_in_scope = prev_active;
        self.in_test_scope = prev_test;
        self.in_fast_scope = prev_fast;
    }

    fn visit_item_impl_mut(&mut self, node: &mut syn::ItemImpl) {
        if has_obf_flag(&node.attrs, "skip") {
            return;
        }
        let type_uncoupled = item_impl_type_ident(node)
            .is_some_and(|id| self.ctx.symbols.no_shield_coupling_items.contains(&id));
        let prev_active = self.active_in_scope;
        let prev_fast = self.in_fast_scope;
        let prev_test = self.in_test_scope;
        let prev_no_coupling = self.no_shield_coupling;
        if has_obf_flag(&node.attrs, "dead_code") {
            self.active_in_scope = true;
        }
        if has_obf_flag(&node.attrs, "fast") {
            self.in_fast_scope = true;
        }
        if is_test_ctx_attrs(&node.attrs) {
            self.in_test_scope = true;
        }
        if has_obf_flag(&node.attrs, "no_shield_coupling") || type_uncoupled {
            self.no_shield_coupling = true;
        }
        visit_mut::visit_item_impl_mut(self, node);
        self.no_shield_coupling = prev_no_coupling;
        self.in_test_scope = prev_test;
        self.in_fast_scope = prev_fast;
        self.active_in_scope = prev_active;
    }

    fn visit_impl_item_fn_mut(&mut self, node: &mut ImplItemFn) {
        if !self.visit_fn_like(&node.attrs, &node.sig, &mut node.block) {
            return;
        }
        let prev_fast = self.in_fast_scope;
        let prev_test = self.in_test_scope;
        let prev_active = self.active_in_scope;
        let prev_no_coupling = self.no_shield_coupling;
        if has_obf_flag(&node.attrs, "fast") {
            self.in_fast_scope = true;
        }
        if is_test_ctx_attrs(&node.attrs) {
            self.in_test_scope = true;
        }
        if has_obf_flag(&node.attrs, "no_shield_coupling")
            || self
                .ctx
                .symbols
                .no_shield_coupling_items
                .contains(&node.sig.ident.to_string())
        {
            self.no_shield_coupling = true;
        }
        self.active_in_scope = prev_active || has_obf_flag(&node.attrs, "dead_code");
        visit_mut::visit_impl_item_fn_mut(self, node);
        self.no_shield_coupling = prev_no_coupling;
        self.active_in_scope = prev_active;
        self.in_test_scope = prev_test;
        self.in_fast_scope = prev_fast;
    }

    fn visit_item_trait_mut(&mut self, node: &mut syn::ItemTrait) {
        if has_obf_flag(&node.attrs, "skip") {
            return;
        }
        let prev_active = self.active_in_scope;
        let prev_fast = self.in_fast_scope;
        let prev_test = self.in_test_scope;
        let prev_no_coupling = self.no_shield_coupling;
        if has_obf_flag(&node.attrs, "dead_code") {
            self.active_in_scope = true;
        }
        if has_obf_flag(&node.attrs, "fast") {
            self.in_fast_scope = true;
        }
        if is_test_ctx_attrs(&node.attrs) {
            self.in_test_scope = true;
        }
        if has_obf_flag(&node.attrs, "no_shield_coupling")
            || self
                .ctx
                .symbols
                .no_shield_coupling_items
                .contains(&node.ident.to_string())
        {
            self.no_shield_coupling = true;
        }
        visit_mut::visit_item_trait_mut(self, node);
        self.no_shield_coupling = prev_no_coupling;
        self.in_test_scope = prev_test;
        self.in_fast_scope = prev_fast;
        self.active_in_scope = prev_active;
    }

    fn visit_trait_item_fn_mut(&mut self, node: &mut TraitItemFn) {
        let Some(ref mut block) = node.default else {
            return;
        };
        if !self.visit_fn_like(&node.attrs, &node.sig, block) {
            return;
        }
        let prev_fast = self.in_fast_scope;
        let prev_test = self.in_test_scope;
        let prev_active = self.active_in_scope;
        let prev_no_coupling = self.no_shield_coupling;
        if has_obf_flag(&node.attrs, "fast") {
            self.in_fast_scope = true;
        }
        if is_test_ctx_attrs(&node.attrs) {
            self.in_test_scope = true;
        }
        if has_obf_flag(&node.attrs, "no_shield_coupling")
            || self
                .ctx
                .symbols
                .no_shield_coupling_items
                .contains(&node.sig.ident.to_string())
        {
            self.no_shield_coupling = true;
        }
        self.active_in_scope = prev_active || has_obf_flag(&node.attrs, "dead_code");
        visit_mut::visit_trait_item_fn_mut(self, node);
        self.no_shield_coupling = prev_no_coupling;
        self.active_in_scope = prev_active;
        self.in_test_scope = prev_test;
        self.in_fast_scope = prev_fast;
    }
}

fn collect_existing_item_names(file: &syn::File) -> HashSet<String> {
    let mut names = HashSet::new();
    for item in &file.items {
        match item {
            Item::Fn(f) => {
                names.insert(f.sig.ident.to_string());
            }
            Item::Struct(s) => {
                names.insert(s.ident.to_string());
            }
            Item::Enum(e) => {
                names.insert(e.ident.to_string());
            }
            Item::Type(t) => {
                names.insert(t.ident.to_string());
            }
            Item::Const(c) => {
                names.insert(c.ident.to_string());
            }
            Item::Static(s) => {
                names.insert(s.ident.to_string());
            }
            _ => {}
        }
    }
    names
}

fn unique_ident(prefix: &str, rng: &mut impl Rng, existing: &mut HashSet<String>) -> String {
    loop {
        let tag: u32 = rng.gen();
        let cand = format!("{prefix}_{tag:08x}");
        if existing.insert(cand.clone()) {
            return cand;
        }
    }
}

fn unique_short_ident(prefix: &str, rng: &mut impl Rng, existing: &mut HashSet<String>) -> String {
    let is_pascal = prefix
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_uppercase());
    loop {
        let tag: u16 = rng.gen();
        let cand = if is_pascal {
            format!("{prefix}{tag:04X}")
        } else {
            format!("{prefix}_{tag:04x}")
        };
        if existing.insert(cand.clone()) {
            return cand;
        }
    }
}

fn build_shadow_decoy_items(
    spec: &ShadowDecoySpec,
    k1: u64,
    k2: u64,
    stealth: bool,
    allow_dead_code_attr: bool,
    allow_unused_vars_attr: bool,
) -> Result<Vec<Item>, ObfError> {
    // Strictly satisfies the Decoy-String Contract:
    // >= 16 bytes, plain Expr::Lit(Lit::Str) binding, non-const, non-#[obf(skip)],
    // non-#[cfg(test)], inside an atomic block so both StringEncrypt and ControlFlow compose cleanly.
    let name = &spec.name;
    let c0 = spec.canary_a.as_str();
    let c1 = spec.canary_b.as_str();
    let dead_attr = if allow_dead_code_attr {
        "#[allow(dead_code)]\n"
    } else {
        ""
    };
    let fn_allow_attr = match (allow_dead_code_attr, allow_unused_vars_attr) {
        (true, true) => "#[allow(dead_code, unused_variables)]\n",
        (true, false) => "#[allow(dead_code)]\n",
        (false, true) => "#[allow(unused_variables)]\n",
        (false, false) => "",
    };
    let mut items = Vec::new();
    let struct_init = if let Some(ref st_name) = spec.struct_name {
        let fa = &spec.field_a;
        let fb = &spec.field_b;
        let st_src = format!(
            r#"
#[doc(hidden)]
#[derive(Clone, Copy)]
{dead_attr}struct {st_name} {{
    {fa}: u64,
    {fb}: u64,
}}
"#
        );
        let st_item: Item = syn::parse_str(&st_src).map_err(|e| ObfError::PassFailed {
            pass: "dead-code",
            message: e.to_string(),
        })?;
        items.push(st_item);
        format!(
            "let slot_entry = {st_name} {{ {fa}: seed.wrapping_mul({k1}u64), {fb}: seed.rotate_left(11) ^ {k2}u64 }};\n    let mut acc: u64 = slot_entry.{fa} ^ slot_entry.{fb};"
        )
    } else if stealth {
        format!("let mut acc: u64 = seed.wrapping_mul({k1}u64);")
    } else {
        format!("let mut __obf_acc: u64 = seed.wrapping_mul({k1}u64);")
    };

    let (acc_v, can0_v, can1_v, h_v, b_v) = if stealth {
        ("acc", "tag_frame_0", "tag_frame_1", "digest_h", "byte_val")
    } else {
        (
            "__obf_acc",
            "__obf_canary_0",
            "__obf_canary_1",
            "__obf_h",
            "__obf_b",
        )
    };

    let body_ops = match spec.body_variant % 4 {
        0 => format!(
            r#"
    {acc_v} ^= {{
        let {can0_v}: &str = {c0:?};
        let mut {h_v}: u64 = {can0_v}.len() as u64;
        for {b_v} in {can0_v}.as_bytes() {{
            {h_v} = {h_v}.rotate_left(7) ^ (*{b_v} as u64);
        }}
        {h_v}
    }};
    {acc_v} ^= {{
        let {can1_v}: &str = {c1:?};
        let mut {h_v}: u64 = ({can1_v}.len() as u64).wrapping_add({k2}u64);
        for {b_v} in {can1_v}.as_bytes() {{
            {h_v} = {h_v}.rotate_left(5).wrapping_add(*{b_v} as u64);
        }}
        {h_v}
    }};"#
        ),
        1 => format!(
            r#"
    {acc_v} = {acc_v}.wrapping_add({{
        let {can0_v}: &str = {c0:?};
        let mut {h_v}: u64 = {k1}u64 ^ ({can0_v}.len() as u64);
        for (pos_i, &{b_v}) in {can0_v}.as_bytes().iter().enumerate() {{
            if (pos_i & 1) == 0 {{
                {h_v} = {h_v}.wrapping_mul(0x9e37_79b9_7f4a_7c15u64 | 1).wrapping_add({b_v} as u64);
            }} else {{
                {h_v} ^= ({b_v} as u64).wrapping_shl((pos_i % 23) as u32);
            }}
        }}
        {h_v}
    }});
    {acc_v} ^= {{
        let {can1_v}: &str = {c1:?};
        let mut {h_v}: u64 = {k2}u64;
        for &{b_v} in {can1_v}.as_bytes() {{
            {h_v} = {h_v}.rotate_right(9).wrapping_add(({b_v} as u64) ^ ({k1}u64 & 0xffu64));
        }}
        {h_v}
    }};"#
        ),
        2 => format!(
            r#"
    {acc_v} ^= {{
        let {can0_v}: &str = {c0:?};
        let mut {h_v}: u64 = ({can0_v}.len() as u64).rotate_left(13);
        for &{b_v} in {can0_v}.as_bytes().iter().rev() {{
            {h_v} = {h_v}.rotate_right(11) ^ (({b_v} as u64).wrapping_mul(131u64));
        }}
        {h_v}
    }};
    {acc_v} = {acc_v}.wrapping_sub({{
        let {can1_v}: &str = {c1:?};
        let mut {h_v}: u64 = {k2}u64.wrapping_add({can1_v}.len() as u64);
        for {b_v} in {can1_v}.bytes().step_by(2) {{
            {h_v} = {h_v}.rotate_left(3).wrapping_sub(({b_v} as u64).wrapping_mul(31u64));
        }}
        {h_v}
    }});"#
        ),
        _ => format!(
            r#"
    {acc_v} ^= {{
        let {can0_v}: &str = {c0:?};
        let mut lane_lo: u64 = {can0_v}.len() as u64;
        let mut lane_hi: u64 = {k1}u64;
        for pair in {can0_v}.as_bytes().chunks(2) {{
            lane_lo = lane_lo.wrapping_mul(16777619u64) ^ (pair[0] as u64);
            let hi_b = pair.get(1).copied().unwrap_or(pair[0]);
            lane_hi = lane_hi.rotate_left(9).wrapping_add(hi_b as u64);
        }}
        (lane_lo ^ lane_hi.rotate_left(17)).wrapping_add({k2}u64)
    }};
    {acc_v} = {acc_v}.wrapping_add({{
        let {can1_v}: &str = {c1:?};
        let mut {h_v}: u64 = {can1_v}.len() as u64;
        for &{b_v} in {can1_v}.as_bytes() {{
            {h_v} = {h_v}.wrapping_mul(131u64).wrapping_add({b_v} as u64);
        }}
        {h_v}
    }});"#
        ),
    };

    let fn_src = format!(
        r#"
#[doc(hidden)]
#[inline(never)]
{fn_allow_attr}fn {name}(seed: u64) -> u64 {{
    {struct_init}
    {body_ops}
    ::core::hint::black_box({acc_v})
}}
"#
    );
    let fn_item: Item = syn::parse_str(&fn_src).map_err(|e| ObfError::PassFailed {
        pass: "dead-code",
        message: e.to_string(),
    })?;
    items.push(fn_item);
    Ok(items)
}

impl ObfPass for DeadCodePass {
    fn name(&self) -> &'static str {
        "dead-code"
    }

    fn enabled(&self, cfg: &ObfConfig) -> bool {
        cfg.dead_code.enabled
    }

    fn obf_attr_flag(&self) -> Option<&'static str> {
        Some("dead_code")
    }

    fn run(&self, file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError> {
        if has_obf_flag(&file.attrs, "skip") {
            return Ok(());
        }
        let globally_enabled = ctx.config.dead_code.enabled;
        let allow_shadows = ctx.config.dead_code.anti_llm_decoys;
        let file_fast = has_obf_flag(&file.attrs, "fast");
        let stealth = ctx.config.rename.stealth_names;
        let guard_candidate =
            runtime_guard_ident_for(ctx.config.general.seed, &ctx.current_file, stealth);
        let guard_ident = if ctx.config.runtime_shield.key_coupling
            && is_valid_guard_ident_in_file(file, &guard_candidate)
        {
            Some(guard_candidate)
        } else {
            None
        };

        let mut existing = collect_existing_item_names(file);
        let junk_fn_name = if stealth {
            let prefix = if ctx.rng.gen_bool(0.5) {
                STEALTH_JUNK_PREFIXES[ctx.rng.gen_range(0..STEALTH_JUNK_PREFIXES.len())].to_string()
            } else {
                format!(
                    "{}_{}_{}",
                    DECOY_VERBS[ctx.rng.gen_range(0..DECOY_VERBS.len())],
                    DECOY_DOMAINS[ctx.rng.gen_range(0..DECOY_DOMAINS.len())],
                    DECOY_NOUNS[ctx.rng.gen_range(0..DECOY_NOUNS.len())],
                )
            };
            unique_short_ident(&prefix, &mut ctx.rng, &mut existing)
        } else {
            unique_ident("__obf_junk_fn", &mut ctx.rng, &mut existing)
        };
        let shadows = if allow_shadows {
            if stealth {
                let first_variant = ctx.rng.gen_range(0..4) as u8;
                vec![
                    generate_stealth_decoy_spec(&mut ctx.rng, first_variant, &mut existing),
                    generate_stealth_decoy_spec(
                        &mut ctx.rng,
                        first_variant.wrapping_add(1),
                        &mut existing,
                    ),
                ]
            } else {
                vec![
                    ShadowDecoySpec {
                        name: unique_ident(
                            "verify_attestation_digest",
                            &mut ctx.rng,
                            &mut existing,
                        ),
                        struct_name: None,
                        field_a: "f0".to_string(),
                        field_b: "f1".to_string(),
                        canary_a: "ENCLAVE_ATTESTATION_MASTER_SEED_V4".to_string(),
                        canary_b: "TPM_QUOTE_DIGEST_VALIDATION_ERROR_0X4F".to_string(),
                        body_variant: 0,
                        called: false,
                    },
                    ShadowDecoySpec {
                        name: unique_ident("unseal_session_envelope", &mut ctx.rng, &mut existing),
                        struct_name: None,
                        field_a: "f0".to_string(),
                        field_b: "f1".to_string(),
                        canary_a: "SESSION_ENVELOPE_HMAC_CHECK_FAILED_V3".to_string(),
                        canary_b: "LICENSE_SIGNATURE_FALLBACK_KEY_REV2".to_string(),
                        body_variant: 0,
                        called: false,
                    },
                ]
            }
        } else {
            Vec::new()
        };

        let k1: u64 = ctx.rng.gen_range(0x1000..0xFFFF_FFFF);
        let k2: u64 = ctx.rng.gen_range(0x1000..0xFFFF_FFFF);
        let sk1: u64 = ctx.rng.gen_range(0x1000..0xFFFF_FFFF) | 1;
        let sk2: u64 = ctx.rng.gen_range(0x1000..0xFFFF_FFFF);

        let mut visitor = DeadCodeVisitor {
            ctx,
            active_in_scope: globally_enabled,
            in_fast_scope: file_fast,
            in_test_scope: false,
            no_shield_coupling: false,
            guard_ident,
            junk_fn_name: junk_fn_name.clone(),
            junk_called: false,
            shadows,
            allow_shadows,
            injected_count: 0,
            mod_depth: 0,
        };
        visitor.visit_file_mut(file);

        let emit_junk = visitor.junk_called;
        let called_shadows: Vec<ShadowDecoySpec> =
            visitor.shadows.into_iter().filter(|s| s.called).collect();

        let allow_dead_code_attr =
            !obf_parser::attrs_forbid_lint(&file.attrs, &["unused", "dead_code"]);
        let allow_unused_vars_attr =
            !obf_parser::attrs_forbid_lint(&file.attrs, &["unused", "unused_variables"]);
        let allow_unused_mut_attr =
            !obf_parser::attrs_forbid_lint(&file.attrs, &["unused", "unused_mut"]);

        if emit_junk {
            let acc_v = if stealth { "slot_acc" } else { "acc" };
            let mut_attr = match (allow_dead_code_attr, stealth && allow_unused_mut_attr) {
                (true, true) => "#[allow(dead_code, unused_mut)]",
                (true, false) => "#[allow(dead_code)]",
                (false, true) => "#[allow(unused_mut)]",
                (false, false) => "",
            };
            let decoy_fn_src = format!(
                r#"
{mut_attr}
#[inline(never)]
fn {junk_fn_name}(seed: u64) -> u64 {{
    let mut {acc_v} = seed.wrapping_mul({k1}u64);
    {acc_v} ^= {acc_v}.rotate_left(13).wrapping_add({k2}u64);
    {acc_v}
}}
"#
            );
            let decoy_item: Item =
                syn::parse_str(&decoy_fn_src).map_err(|e| ObfError::PassFailed {
                    pass: "dead-code",
                    message: e.to_string(),
                })?;
            file.items.push(decoy_item);
        }

        for shadow in &called_shadows {
            file.items.extend(build_shadow_decoy_items(
                shadow,
                sk1,
                sk2,
                stealth,
                allow_dead_code_attr,
                allow_unused_vars_attr,
            )?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obf_codegen::generate_rust_code;
    use obf_config::LevelPreset;
    use obf_mapping::MappingStore;
    use obf_parser::{parse_rust_file, resolve_symbols};

    #[test]
    fn test_dead_code_pass_injects_interleaved_guards_and_decoy_fn() {
        let src = r#"
pub fn compute(a: i32) -> i32 {
    let b: i32 = a * 2;
    let c: i32 = b + 5;
    c + 10
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(55));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        DeadCodePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(code.contains("__obf_dead_"));
        assert!(code.contains("__obf_junk_fn_"));
        assert!(code.contains("(a as u64)"));
    }

    #[test]
    fn test_dead_code_pass_skips_inline_submodules_without_super_import() {
        let src = r#"
pub fn root_fn(x: i32) -> i32 {
    let y: i32 = x + 1;
    y * 2
}

#[cfg(test)]
mod test {
    #[test]
    fn isolated_test() {
        let a: i32 = 10;
        let b: i32 = a + 20;
        assert_eq!(b, 30);
    }
}

mod inner {
    pub fn sub_calc(a: i32) -> i32 {
        let b: i32 = a + 20;
        b * 3
    }
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(55));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        DeadCodePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let test_mod_part = code
            .split("mod test")
            .nth(1)
            .unwrap()
            .split("mod inner")
            .next()
            .unwrap();
        assert!(
            !test_mod_part.contains("__obf_junk_fn_"),
            "#[cfg(test)] mod must not receive dead-code injection:\n{test_mod_part}"
        );
        let inner_mod_part = code
            .split("mod inner")
            .nth(1)
            .unwrap()
            .split("fn __obf_junk_fn_")
            .next()
            .unwrap();
        assert!(
            inner_mod_part.contains("super::"),
            "Non-test inline submodule must call root-scoped helper via super::\n{inner_mod_part}"
        );
    }

    #[test]
    fn test_dead_code_pass_is_no_std_compatible() {
        let src = r#"
#![no_std]
pub fn compute(a: i32) -> i32 {
    let b: i32 = a * 2;
    b + 10
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(55));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx =
            PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs").with_no_std(true);

        DeadCodePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("::std::"),
            "dead-code pass must emit ::core:: rather than ::std:::\n{code}"
        );
        assert!(code.contains("::core::hint::black_box"));
    }

    #[test]
    fn test_dead_code_state_entangled_weave_and_anti_llm_decoys() {
        let src = r#"
pub fn compute_license(a: i32, mut acc: u64) -> u64 {
    let b: i32 = a.wrapping_mul(3);
    acc = acc.wrapping_add(b as u64);
    acc
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(55));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        DeadCodePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        // Must weave live integer variables rather than only `let _ = ...`
        let fn_body = code
            .split("pub fn compute_license")
            .nth(1)
            .unwrap()
            .split("fn __obf_junk_fn_")
            .next()
            .unwrap();
        let compact_body: String = fn_body.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            compact_body.contains("acc = acc ^ {")
                || compact_body.contains("let b: i32 = b ^ {")
                || compact_body.contains("let a: i32 = a ^ {"),
            "expected state-entangled weave into live integer variables:\n{fn_body}"
        );
        // Anti-LLM decoy shadow function(s) obeying the Decoy-String Contract
        let mut shadow_count = 0usize;
        let mut string_count = 0usize;
        for item in &ast.items {
            if let Item::Fn(f) = item {
                let name = f.sig.ident.to_string();
                if name.starts_with("verify_attestation_digest_")
                    || name.starts_with("unseal_session_envelope_")
                {
                    shadow_count += 1;
                    assert!(f.sig.constness.is_none());
                    assert!(!has_obf_flag(&f.attrs, "skip"));
                    assert!(!is_test_ctx_attrs(&f.attrs));
                    let f_str = quote::quote!(#f).to_string();
                    assert!(f_str.contains("doc (hidden)"));
                    assert!(f_str.contains("inline (never)"));
                    assert!(f_str.contains("allow (dead_code , unused_variables)"));

                    struct DecoyStrCheck {
                        count: usize,
                    }
                    impl<'ast> Visit<'ast> for DecoyStrCheck {
                        fn visit_expr_reference(&mut self, node: &'ast syn::ExprReference) {
                            assert!(
                                !matches!(&*node.expr, Expr::Lit(_)),
                                "decoy string must NOT be wrapped in Expr::Reference (&\"...\")"
                            );
                            visit::visit_expr_reference(self, node);
                        }
                        fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
                            assert!(
                                node.value().len() >= 16,
                                "decoy string '{}' must be >= 16 bytes",
                                node.value()
                            );
                            self.count += 1;
                        }
                    }
                    let mut chk = DecoyStrCheck { count: 0 };
                    chk.visit_item_fn(f);
                    assert!(chk.count >= 2, "expected >= 2 decoy strings in shadow fn");
                    string_count += chk.count;
                }
            }
        }
        assert!(
            shadow_count >= 1,
            "expected anti-LLM shadow decoy function:\n{code}"
        );
        assert!(string_count >= 2);
    }

    #[test]
    fn test_dead_code_respects_fast_and_omits_decoys_when_disabled_or_no_std() {
        let src = r#"
#[obf(fast)]
pub fn hot_path(x: i32) -> i32 {
    let y: i32 = x + 1;
    y * 2
}

pub fn normal_path(x: i32) -> i32 {
    let y: i32 = x + 1;
    y * 2
}
"#;
        // 1. anti_llm_decoys = false omits shadow functions; #[obf(fast)] skips injection
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(55));
        cfg.dead_code.anti_llm_decoys = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
        DeadCodePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let hot_section = code
            .split("pub fn hot_path")
            .nth(1)
            .unwrap()
            .split("pub fn normal_path")
            .next()
            .unwrap();
        assert!(
            !hot_section.contains("__obf_dead_") && !hot_section.contains("black_box"),
            "#[obf(fast)] must skip dead-code:\n{hot_section}"
        );
        assert!(
            !code.contains("verify_attestation_digest_")
                && !code.contains("unseal_session_envelope_")
        );

        // 2. #![no_std] emits `core`-compatible canary string decoy functions when anti_llm_decoys = true
        let mut cfg_high = ObfConfig::from_preset(LevelPreset::High, Some(55));
        cfg_high.rename.stealth_names = false;
        let mut ast_nostd = parse_rust_file(&format!("#![no_std]\n{src}")).unwrap();
        let mut symbols_ns = resolve_symbols(&ast_nostd, &cfg_high.rename.keep);
        let mut mapping_ns = MappingStore::new(cfg_high.general.seed);
        let mut ctx_ns =
            PassContext::new(&cfg_high, &mut symbols_ns, &mut mapping_ns, "src/lib.rs")
                .with_no_std(true);
        DeadCodePass.run(&mut ast_nostd, &mut ctx_ns).unwrap();
        let code_ns = generate_rust_code(&ast_nostd);
        assert!(
            code_ns.contains("verify_attestation_digest_")
                || code_ns.contains("unseal_session_envelope_"),
            "expected core-compatible shadow decoy in #![no_std]:\n{code_ns}"
        );
        assert!(!code_ns.contains("::std::"));
    }

    fn run_rustc(tag: &str, code: &str, crate_type: &str) -> std::process::Output {
        let dir = std::env::temp_dir().join(format!(
            "rusob_dead_code_test_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let rs_path = dir.join("test_mod.rs");
        let out_path = dir.join(if crate_type == "bin" {
            "test_bin"
        } else {
            "libtest_mod.rlib"
        });
        std::fs::write(&rs_path, code).unwrap();
        let compile = std::process::Command::new("rustc")
            .args([
                "--edition",
                "2021",
                "--crate-type",
                crate_type,
                "-D",
                "warnings",
                "-O",
            ])
            .arg(&rs_path)
            .arg("-o")
            .arg(&out_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "rustc failed for {tag}:\nstdout:\n{}\nstderr:\n{}\n--- code ---\n{}",
            String::from_utf8_lossy(&compile.stdout),
            String::from_utf8_lossy(&compile.stderr),
            code
        );
        let res = if crate_type == "bin" {
            let run = std::process::Command::new(&out_path).output().unwrap();
            assert!(
                run.status.success(),
                "binary {tag} failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&run.stdout),
                String::from_utf8_lossy(&run.stderr)
            );
            run
        } else {
            compile
        };
        let _ = std::fs::remove_dir_all(&dir);
        res
    }

    #[test]
    fn test_dead_code_pass_compiles_and_executes_with_rustc_std_and_no_std() {
        fn strip_obf_attrs(file: &mut syn::File) {
            struct Stripper;
            impl syn::visit_mut::VisitMut for Stripper {
                fn visit_item_fn_mut(&mut self, i: &mut syn::ItemFn) {
                    i.attrs.retain(|a| !a.path().is_ident("obf"));
                    syn::visit_mut::visit_item_fn_mut(self, i);
                }
            }
            syn::visit_mut::VisitMut::visit_file_mut(&mut Stripper, file);
        }

        let std_src = r#"
#![deny(unsafe_code)]

pub fn compute_license(a: i32, mut acc: u64) -> u64 {
    let b: i32 = a.wrapping_mul(3);
    acc = acc.wrapping_add(b as i64 as u64);
    acc ^ 0x55AA_1234u64
}

pub fn branchy(x: u32, y: i64) -> i64 {
    let z: i64 = (x as i64).wrapping_sub(y);
    if (z & 1) == 0 {
        z.wrapping_add(17)
    } else {
        z.wrapping_sub(19)
    }
}

#[obf(fast)]
pub fn fast_fn(k: usize) -> usize {
    k.wrapping_mul(7).wrapping_add(3)
}

mod nested {
    pub fn inner(v: u8) -> u8 {
        let w: u8 = v.wrapping_add(5);
        w ^ 0xA5u8
    }
}

fn main() {
    for &(a, acc) in &[(0i32, 0u64), (-1, u64::MAX), (i32::MIN, 42), (i32::MAX, 99)] {
        let expected = acc.wrapping_add(a.wrapping_mul(3) as i64 as u64) ^ 0x55AA_1234u64;
        assert_eq!(compute_license(a, acc), expected);
    }
    assert_eq!(branchy(10, 4), 23);
    assert_eq!(branchy(10, 3), -12);
    assert_eq!(fast_fn(11), 80);
    assert_eq!(nested::inner(200), 205u8 ^ 0xA5u8);
    println!("DEAD_CODE_OK");
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(55));
        let mut ast = parse_rust_file(std_src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
        DeadCodePass.run(&mut ast, &mut ctx).unwrap();
        strip_obf_attrs(&mut ast);
        let code = generate_rust_code(&ast);
        let out = run_rustc("std_high", &code, "bin");
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "DEAD_CODE_OK");

        let no_std_src = r#"
#![no_std]
#![deny(unsafe_code)]

pub fn nostd_compute(a: u64, mut acc: usize) -> usize {
    let b: u64 = a.wrapping_add(11);
    acc = acc.wrapping_add(b as usize);
    acc
}
"#;
        let mut ast_ns = parse_rust_file(no_std_src).unwrap();
        let mut symbols_ns = resolve_symbols(&ast_ns, &cfg.rename.keep);
        let mut mapping_ns = MappingStore::new(cfg.general.seed);
        let mut ctx_ns = PassContext::new(&cfg, &mut symbols_ns, &mut mapping_ns, "src/lib.rs")
            .with_no_std(true);
        DeadCodePass.run(&mut ast_ns, &mut ctx_ns).unwrap();
        let code_ns = generate_rust_code(&ast_ns);
        run_rustc("nostd_high", &code_ns, "lib");
    }

    #[test]
    fn test_stealth_decoy_pool_diversity_guard_skip_and_contract() {
        fn extract_plain_str_literals(block: &Block) -> Vec<String> {
            struct Collector(Vec<String>);
            impl<'ast> Visit<'ast> for Collector {
                fn visit_expr_lit(&mut self, node: &'ast syn::ExprLit) {
                    if let syn::Lit::Str(s) = &node.lit {
                        self.0.push(s.value());
                    }
                }
            }
            let mut c = Collector(Vec::new());
            c.visit_block(block);
            c.0
        }

        assert!(STEALTH_JUNK_PREFIXES.len() >= 12);
        assert!(DECOY_VERBS.len() >= 12);
        assert!(DECOY_DOMAINS.len() >= 12);
        assert!(DECOY_NOUNS.len() >= 12);
        assert!(DECOY_SUBSYSTEMS.len() >= 12);
        assert!(DECOY_EVENTS.len() >= 12);

        let seed = 4242u64;
        let guard_name = obf_parser::runtime_guard_ident_for(seed, "src/main.rs", true);
        let src = format!(
            r#"
#[inline(never)]
pub(crate) fn {guard_name}() -> u64 {{
    let probe: u64 = 123u64;
    probe.wrapping_mul(7u64).wrapping_sub(861u64)
}}

pub fn target_calc(a: i32, b: i32, c: i32, mut d: u64) -> u64 {{
    let s1 = a.wrapping_add(b);
    let s2 = s1.wrapping_mul(c);
    d = d.wrapping_add(s2 as i64 as u64);
    d ^ 0x1122_3344u64
}}

pub fn second_calc(x: u32, y: u32) -> u32 {{
    let m = x.wrapping_add(y);
    let n = m.wrapping_sub(3);
    n ^ 0x99u32
}}

pub fn third_calc(p: i64, q: i64) -> i64 {{
    let r = p.wrapping_add(q);
    r.wrapping_mul(5)
}}

fn main() {{
    println!("{{}}:{{}}:{{}}", target_calc(2, 3, 4, 10), second_calc(7, 8), third_calc(3, 4));
}}
"#
        );

        let mut seen_structs = HashSet::new();
        let mut seen_fns = HashSet::new();
        let mut seen_canaries = HashSet::new();
        let mut seen_body_shapes = HashSet::new();
        let mut first_stealth_code = String::new();

        for i in 0..20u64 {
            let test_seed = if i == 0 {
                seed
            } else {
                4242u64.wrapping_add(i.wrapping_mul(17_942_653))
            };
            let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(test_seed));
            cfg.dead_code.threshold_pct = 100;
            cfg.dead_code.anti_llm_decoys = true;
            cfg.rename.stealth_names = true;

            let g = obf_parser::runtime_guard_ident_for(test_seed, "src/main.rs", true);
            let test_src = src.replace(&guard_name, &g);
            let mut ast = parse_rust_file(&test_src).unwrap();
            let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
            let mut mapping = MappingStore::new(test_seed);
            let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
            DeadCodePass.run(&mut ast, &mut ctx).unwrap();

            for item in &ast.items {
                match item {
                    Item::Struct(s) => {
                        seen_structs.insert(s.ident.to_string());
                    }
                    Item::Fn(f) => {
                        let fname = f.sig.ident.to_string();
                        if fname != g
                            && fname != "target_calc"
                            && fname != "second_calc"
                            && fname != "third_calc"
                            && fname != "main"
                        {
                            seen_fns.insert(fname);
                            let body_str = quote::quote!(#f).to_string();
                            if body_str.contains(". chunks (2)") {
                                seen_body_shapes.insert(3u8);
                            } else if body_str.contains(". rev ()") {
                                seen_body_shapes.insert(2u8);
                            } else if body_str.contains(". enumerate ()") {
                                seen_body_shapes.insert(1u8);
                            } else if body_str.contains("rotate_left (7)") {
                                seen_body_shapes.insert(0u8);
                            }
                            for lit in extract_plain_str_literals(&f.block) {
                                assert!(
                                    lit.len() >= 16,
                                    "decoy canary `{lit}` violates >= 16 byte contract"
                                );
                                seen_canaries.insert(lit);
                            }
                        }
                    }
                    _ => {}
                }
            }

            let code = generate_rust_code(&ast);
            assert!(
                !code.contains("__obf_junk_fn"),
                "stealth must omit __obf_junk_fn:\n{code}"
            );
            assert!(
                !code.contains("verify_attestation_digest"),
                "stealth must replace verify_attestation_digest:\n{code}"
            );
            assert!(
                !code.contains("unseal_session_envelope"),
                "stealth must replace unseal_session_envelope:\n{code}"
            );
            assert!(
                !code.contains("__obf_dead_"),
                "stealth must omit __obf_dead_:\n{code}"
            );

            if test_seed == seed {
                let guard_body = code
                    .split(&format!("fn {g}"))
                    .nth(1)
                    .unwrap()
                    .split("pub fn target_calc")
                    .next()
                    .unwrap();
                assert!(
                    !guard_body.contains("slot_probe_"),
                    "stealth guard function body must not get dead-code injected:\n{guard_body}"
                );
                first_stealth_code = code;
            }
        }

        assert!(
            seen_structs.len() >= 12,
            "expected diverse procedural decoy structs across 20 seeds: {seen_structs:?}"
        );
        assert!(
            seen_fns.len() >= 16,
            "expected diverse procedural decoy fns across 20 seeds: {seen_fns:?}"
        );
        assert!(
            seen_canaries.len() >= 16,
            "expected diverse procedural decoy canaries across 20 seeds: {seen_canaries:?}"
        );
        assert_eq!(
            seen_body_shapes.len(),
            4,
            "expected all 4 procedural body shapes to be exercised: {seen_body_shapes:?}"
        );

        let out = run_rustc("stealth_decoy", &first_stealth_code, "bin");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "287454042:149:35"
        );
    }

    #[test]
    fn test_ref_pattern_int_param_and_local_compile_and_run() {
        let src = r#"
pub fn f(ref x: i32) -> i32 {
    let ref y: i32 = 10;
    *x + *y
}

fn main() {
    println!("{}", f(32));
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(777));
        cfg.dead_code.threshold_pct = 100;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
        DeadCodePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let out = run_rustc("ref_int_param", &code, "bin");
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "42");
    }

    #[test]
    fn test_dead_code_inherits_flag_from_item_mod_and_impl() {
        let src = r#"
#[obf(dead_code)]
mod m {
    pub fn a(x: i32) -> i32 {
        let _ = 1;
        x + 1
    }
}

struct S;
#[obf(dead_code)]
impl S {
    pub fn b(x: i32) -> i32 {
        let _ = 2;
        x + 2
    }
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(444));
        cfg.dead_code.enabled = false;
        cfg.dead_code.threshold_pct = 100;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
        DeadCodePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let marker = "__obf_junk_fn";
        let a_body = code
            .split("pub fn a")
            .nth(1)
            .unwrap()
            .split("struct S")
            .next()
            .unwrap();
        let b_body = code.split("pub fn b").nth(1).unwrap();
        assert!(
            a_body.contains(marker),
            "mod #[obf(dead_code)] did not inject into a:\n{code}"
        );
        assert!(
            b_body.contains(marker),
            "impl #[obf(dead_code)] did not inject into b:\n{code}"
        );
    }

    #[test]
    fn test_dead_code_cfg_read_skips_shadow_weave_and_compiles_with_deny_warnings() {
        let src = r#"
#![forbid(unused_variables)]

#[obf(dead_code)]
pub fn cfg_read(x: i32) -> i32 {
    #[allow(unused_variables)]
    let y: i32 = x + 1;
    #[cfg(target_os = "nonexistent")]
    return y + 2;
    #[cfg(not(target_os = "nonexistent"))]
    return x + 3;
}

fn main() {
    println!("{}", cfg_read(39));
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(818));
        cfg.dead_code.threshold_pct = 100;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
        DeadCodePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let dir = std::env::temp_dir().join(format!("rusob-deadcode-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rs_path = dir.join("cfg_dead_code.rs");
        let bin_path = dir.join("cfg_dead_code");
        std::fs::write(&rs_path, &code).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021", "-D", "warnings"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "rustc -D warnings failed:\n{}\n--- code ---\n{code}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().unwrap();
        assert!(run.status.success());
        let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(stdout.trim(), "42");
    }

    #[test]
    fn test_dead_code_honors_file_level_obf_skip() {
        let src = "#![obf(skip)]\npub fn untouched(x: i32) -> i32 { x + 1 }\n";
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(2));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
        DeadCodePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("__obf_"),
            "#![obf(skip)] must skip DeadCodePass:\n{code}"
        );
    }

    #[test]
    fn test_dead_code_trait_async_vm_skip_and_no_std_decoy_compile() {
        let src = r#"
#![no_std]

pub trait MathTrait {
    #[obf(dead_code)]
    fn trait_default(x: i32) -> i32 {
        let y: i32 = x.wrapping_add(5);
        y.wrapping_mul(2)
    }
}

pub async fn async_fn(x: i32) -> i32 {
    let y: i32 = x + 1;
    y * 2
}

pub fn _vm_exec_hot(x: i32) -> i32 {
    let y: i32 = x + 1;
    y * 2
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(909));
        cfg.dead_code.threshold_pct = 100;
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        symbols.vm_exec_fns.insert("_vm_exec_hot".to_string());
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx =
            PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs").with_no_std(true);
        DeadCodePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let trait_sec = code
            .split("fn trait_default")
            .nth(1)
            .unwrap()
            .split("pub async fn async_fn")
            .next()
            .unwrap();
        let async_sec = code
            .split("pub async fn async_fn")
            .nth(1)
            .unwrap()
            .split("pub fn _vm_exec_hot")
            .next()
            .unwrap();
        let vm_sec = code.split("pub fn _vm_exec_hot").nth(1).unwrap();

        assert!(
            trait_sec.contains("__obf_dead_"),
            "trait default method must get dead code:\n{trait_sec}"
        );
        assert!(
            !async_sec.contains("__obf_dead_"),
            "async fn must be skipped:\n{async_sec}"
        );
        assert!(
            !vm_sec.contains("__obf_dead_"),
            "vm_exec_fn must be skipped:\n{vm_sec}"
        );

        let clean_code = code.replace("#[obf(dead_code)]", "");
        let _ = run_rustc("nostd_trait_decoys", &clean_code, "lib");
    }

    #[test]
    fn test_dead_code_shield_coupling_clean_and_tampered() {
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(101));
        cfg.dead_code.threshold_pct = 100;
        cfg.runtime_shield.key_coupling = true;
        cfg.rename.stealth_names = false;
        let guard_ident =
            runtime_guard_ident_for(cfg.general.seed, "src/main.rs", cfg.rename.stealth_names);

        let make_src = |tamper_val: u64| {
            format!(
                r#"
#[inline(never)]
pub fn {guard_ident}() -> u64 {{
    {tamper_val}u64
}}

pub fn guarded(x: i32) -> i32 {{
    let y: i32 = x.wrapping_add(1);
    y.wrapping_mul(3)
}}

#[obf(no_shield_coupling)]
pub fn uncoupled(x: i32) -> i32 {{
    let y: i32 = x.wrapping_add(1);
    y.wrapping_mul(3)
}}

fn main() {{
    println!("{{}}|{{}}", guarded(10), uncoupled(10));
}}
"#
            )
        };

        let run_case = |tamper_val: u64, tag: &str| {
            let src = make_src(tamper_val);
            let mut ast = parse_rust_file(&src).unwrap();
            let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
            let mut mapping = MappingStore::new(cfg.general.seed);
            let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
            DeadCodePass.run(&mut ast, &mut ctx).unwrap();
            let code = generate_rust_code(&ast).replace("#[obf(no_shield_coupling)]", "");
            let guarded_sec = code
                .split("pub fn guarded")
                .nth(1)
                .unwrap()
                .split("pub fn uncoupled")
                .next()
                .unwrap();
            let uncoupled_sec = code
                .split("pub fn uncoupled")
                .nth(1)
                .unwrap()
                .split("fn main")
                .next()
                .unwrap();
            assert!(
                guarded_sec.contains(&format!("{guard_ident}()")),
                "guarded fn must reference runtime guard:\n{guarded_sec}"
            );
            assert!(
                !uncoupled_sec.contains(&format!("{guard_ident}()")),
                "#[obf(no_shield_coupling)] must omit runtime guard:\n{uncoupled_sec}"
            );
            let out = run_rustc(tag, &code, "bin");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        assert_eq!(run_case(0, "dc_shield_clean"), "33|33");
        let tampered_out = run_case(0x1337, "dc_shield_tampered");
        let parts: Vec<&str> = tampered_out.split('|').collect();
        assert_eq!(parts.len(), 2);
        assert_ne!(
            parts[0], "33",
            "tampered runtime guard must corrupt guarded output"
        );
        assert_eq!(parts[1], "33", "uncoupled fn should remain intact");
    }

    #[test]
    fn test_dead_code_skips_cfg_locals_field_reads_and_forbid_warnings() {
        let src = r#"
#![forbid(warnings)]

pub struct Boxed {
    pub a: i32,
}

pub fn read_cfg_and_field(a: i32, s: Boxed) -> i32 {
    let _ = a;
    #[cfg(unix)]
    let y: i32 = s.a + 1;
    #[cfg(not(unix))]
    let y: i32 = s.a + 2;
    y
}

fn main() {
    println!("{}", read_cfg_and_field(1, Boxed { a: 40 }));
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(77));
        cfg.rename.stealth_names = false;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        DeadCodePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("#[allow(dead_code") && !code.contains("#[allow(unused_"),
            "must not emit #[allow(...)] under #![forbid(warnings)]:\n{code}"
        );
        let out = run_rustc("dc_cfg_forbid", &code, "bin");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let expected = if cfg!(unix) { "41" } else { "42" };
        assert_eq!(stdout.trim(), expected);
    }

    #[test]
    fn test_dead_code_respects_budget_caps_and_allows_obf_dead_code_override() {
        let src = r#"
pub fn single_stmt(x: i32) -> i32 {
    x + 1
}

pub fn f1(x: i32) -> i32 {
    let a: i32 = x + 1;
    let b: i32 = a * 2;
    b
}

pub fn f2(x: i32) -> i32 {
    let a: i32 = x + 3;
    let b: i32 = a * 4;
    b
}

#[obf(dead_code)]
pub fn forced_dc(x: i32) -> i32 {
    x + 9
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::Balanced, Some(88));
        cfg.dead_code.threshold_pct = 100;
        cfg.rename.stealth_names = false;
        cfg.budget.min_dead_code_stmts = 2;
        cfg.budget.max_dead_code_per_file = Some(2);

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        DeadCodePass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let single_part = code
            .split("pub fn single_stmt")
            .nth(1)
            .unwrap()
            .split("pub fn f1")
            .next()
            .unwrap();
        let f1_part = code
            .split("pub fn f1")
            .nth(1)
            .unwrap()
            .split("pub fn f2")
            .next()
            .unwrap();
        let f2_part = code
            .split("pub fn f2")
            .nth(1)
            .unwrap()
            .split("pub fn forced_dc")
            .next()
            .unwrap();
        let forced_part = code.split("pub fn forced_dc").nth(1).unwrap();

        assert!(
            !single_part.contains("__obf_dead"),
            "1-stmt fn must be skipped when min_dead_code_stmts=2:\n{single_part}"
        );
        assert!(
            f1_part.contains("__obf_dead"),
            "f1 should get dead-code guards up to cap:\n{f1_part}"
        );
        assert!(
            !f2_part.contains("__obf_dead"),
            "f2 must be skipped once max_dead_code_per_file=2 is reached:\n{f2_part}"
        );
        assert!(
            forced_part.contains("__obf_dead"),
            "#[obf(dead_code)] must bypass min_dead_code_stmts and per-file cap:\n{forced_part}"
        );
    }
}
