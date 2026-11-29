mod telemetry;

use obf_config::ObfConfig;
use obf_parser::{
    file_forbids_unsafe, file_has_no_std, file_has_obf_flag, has_obf_flag,
    is_runtime_guard_or_reserved, is_test_ctx_attrs, is_valid_guard_ident_in_file,
    runtime_guard_ident_for, ObfError, ObfPass, PassContext,
};
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use rand::Rng;
use std::collections::HashSet;
use syn::visit_mut::{self, VisitMut};
#[cfg(test)]
use syn::Item;
use syn::{Block, Expr, ImplItemFn, ItemFn, ItemImpl, ItemMod, Stmt, TraitItemFn, Visibility};
use telemetry::{
    attrs_forbid_lint, build_noop_span_items, collect_span_expr_side_effects,
    ensure_allow_unused_imports, ensure_allow_unused_variables,
    inject_param_uses_for_forbid_unused, is_chained_span_method, is_macro_def_or_quote,
    is_telemetry_span_expr, is_telemetry_use_item, is_unwalked_compile_time_macro,
    match_instrument_call_at, match_macro_invocation, match_span_chain, noop_span_ref_expr,
    noop_stmt_for_macro, noop_unit_expr_for_macro, strip_instrument_attrs,
    wrap_expr_with_side_effects, TelemetryKind, TelemetryScope,
};

#[derive(Debug, Default)]
pub struct RuntimeShieldPass;

fn is_stdio_macro(mac: &syn::Macro) -> bool {
    mac.path
        .segments
        .last()
        .map(|seg| {
            matches!(
                seg.ident.to_string().as_str(),
                "println" | "eprintln" | "print" | "eprint"
            )
        })
        .unwrap_or(false)
}

fn expr_is_non_trivial(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_non_trivial(&p.expr),
        Expr::Group(g) => expr_is_non_trivial(&g.expr),
        Expr::Call(_)
        | Expr::MethodCall(_)
        | Expr::If(_)
        | Expr::Match(_)
        | Expr::Loop(_)
        | Expr::While(_)
        | Expr::ForLoop(_)
        | Expr::Block(_)
        | Expr::Return(_)
        | Expr::Try(_)
        | Expr::Closure(_)
        | Expr::Await(_)
        | Expr::Async(_)
        | Expr::Macro(_) => true,
        _ => false,
    }
}

fn is_non_trivial_block(block: &Block) -> bool {
    if block.stmts.is_empty() {
        return false;
    }
    if block.stmts.len() >= 2 {
        return true;
    }
    match &block.stmts[0] {
        Stmt::Local(_) | Stmt::Item(_) | Stmt::Macro(_) => true,
        Stmt::Expr(expr, _) => expr_is_non_trivial(expr),
    }
}

struct ShieldVisitor<'a, 'b> {
    ctx: &'a mut PassContext<'b>,
    in_test_scope: bool,
    active_in_scope: bool,
    no_shield_coupling: bool,
    guard_fn_name: String,
    inline_probe_fn: String,
    latch_name: String,
    noop_span_ident: String,
    emitted_noop_span: bool,
    forbids_unused_variables: bool,
    forbids_unused_imports: bool,
    guard_injected_count: usize,
    mod_depth: usize,
    telemetry_scope: TelemetryScope,
    telemetry_stripped_in_fn: usize,
    macro_edits_count: usize,
    stripped_span_vars: HashSet<String>,
}

impl<'a, 'b> ShieldVisitor<'a, 'b> {
    fn should_strip_telemetry(&self) -> bool {
        !self.in_test_scope
            && self.active_in_scope
            && self.ctx.config.runtime_shield.strip_telemetry_macros
    }

    fn should_strip_stdio(&self) -> bool {
        !self.in_test_scope
            && self.active_in_scope
            && self.ctx.config.runtime_shield.strip_stdio_macros
    }

    fn make_noop_span_expr(&mut self) -> Option<Expr> {
        let expr = noop_span_ref_expr(&self.noop_span_ident, self.mod_depth)?;
        self.emitted_noop_span = true;
        Some(expr)
    }

    fn stripped_span_var_ident(&self, expr: &Expr) -> Option<syn::Ident> {
        if let Expr::Path(ep) = expr {
            if ep.qself.is_none() && ep.path.segments.len() == 1 {
                let id = &ep.path.segments[0].ident;
                if self.stripped_span_vars.contains(&id.to_string()) {
                    return Some(id.clone());
                }
            }
        }
        None
    }

    fn rewrite_macro_tokens(
        &mut self,
        stream: &TokenStream,
        strip_tel: bool,
        strip_stdio: bool,
    ) -> Option<TokenStream> {
        let tokens: Vec<TokenTree> = stream.clone().into_iter().collect();
        let mut out = Vec::with_capacity(tokens.len());
        let mut changed = false;
        let mut i = 0;

        while i < tokens.len() {
            if strip_tel {
                if let Some(next_idx) = match_instrument_call_at(&tokens, i, &self.telemetry_scope)
                {
                    self.telemetry_stripped_in_fn += 1;
                    self.macro_edits_count += 1;
                    changed = true;
                    i = next_idx;
                    continue;
                }
            }

            if let Some((mac, next_idx)) = match_macro_invocation(&tokens, i) {
                let tel_kind = if strip_tel {
                    self.telemetry_scope.classify_macro(&mac)
                } else {
                    None
                };
                let stdio_hit = strip_stdio && is_stdio_macro(&mac);
                if tel_kind == Some(TelemetryKind::Span) {
                    let (after_chain, closure_stream) = match_span_chain(&tokens, next_idx);
                    if let Some(closure_tokens) = closure_stream {
                        let inner = self
                            .rewrite_macro_tokens(&closure_tokens, strip_tel, strip_stdio)
                            .unwrap_or(closure_tokens);
                        out.extend(quote::quote!(((#inner)())));
                    } else if let Some(noop) = self.make_noop_span_expr() {
                        out.extend(quote::quote!(#noop));
                    }
                    self.telemetry_stripped_in_fn += 1;
                    self.macro_edits_count += 1;
                    changed = true;
                    i = after_chain;
                    continue;
                } else if tel_kind == Some(TelemetryKind::Event) || stdio_hit {
                    self.telemetry_stripped_in_fn += 1;
                    self.macro_edits_count += 1;
                    changed = true;
                    if let Some(noop) = noop_unit_expr_for_macro(&mac, stdio_hit) {
                        out.extend(quote::quote!(#noop));
                    }
                    i = next_idx;
                    continue;
                }
            }

            if let TokenTree::Group(group) = &tokens[i] {
                if group.delimiter() == Delimiter::Brace {
                    let wrapped = TokenStream::from(TokenTree::Group(group.clone()));
                    if let Ok(mut block) = syn::parse2::<Block>(wrapped) {
                        let edits_before = self.macro_edits_count;
                        self.visit_block_mut(&mut block);
                        if self.macro_edits_count > edits_before {
                            out.extend(quote::quote!(#block));
                            changed = true;
                            i += 1;
                            continue;
                        }
                    }
                }
                if let Some(inner) =
                    self.rewrite_macro_tokens(&group.stream(), strip_tel, strip_stdio)
                {
                    let mut new_group = proc_macro2::Group::new(group.delimiter(), inner);
                    new_group.set_span(group.span());
                    out.push(TokenTree::Group(new_group));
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

    fn is_protected_internal_fn(&self, ident: &syn::Ident) -> bool {
        let s = ident.to_string();
        s == self.inline_probe_fn
            || s == self.latch_name
            || s == self.noop_span_ident
            || self.ctx.symbols.no_shield_coupling_items.contains(&s)
            || is_runtime_guard_or_reserved(
                &s,
                self.ctx.config.general.seed,
                &self.ctx.current_file,
                self.ctx.config.rename.stealth_names,
            )
    }

    fn is_uncoupled_attrs_or_ident(&self, attrs: &[syn::Attribute], ident: &syn::Ident) -> bool {
        has_obf_flag(attrs, "no_shield_coupling")
            || self
                .ctx
                .symbols
                .no_shield_coupling_items
                .contains(&ident.to_string())
    }

    fn inject_anti_debug_call(&mut self, block: &mut Block, is_virtualized: bool) {
        if !self.ctx.config.runtime_shield.anti_debug_guard || block.stmts.is_empty() {
            return;
        }
        if block
            .stmts
            .first()
            .map(|s| quote::quote!(#s).to_string().contains(&self.guard_fn_name))
            .unwrap_or(false)
        {
            return;
        }
        let had_multi_stmts = block.stmts.len() >= 2;
        let mod_prefix = "super::".repeat(self.mod_depth);
        let g_fn = format!("{mod_prefix}{}", self.guard_fn_name);
        let key_coupled = self.ctx.config.runtime_shield.key_coupling;
        let primary_stmt_str = if key_coupled {
            format!("let _ = ::core::hint::black_box({g_fn}());")
        } else {
            format!("if ::core::hint::black_box({g_fn}()) != 0u64 {{ ::core::panic!(); }}")
        };
        if let Ok(stmt) = syn::parse_str::<Stmt>(&primary_stmt_str) {
            block.stmts.insert(0, stmt);
            self.guard_injected_count += 1;
        }
        if !is_virtualized && had_multi_stmts {
            let has_cfg_stmt = block.stmts.iter().any(|s| match s {
                Stmt::Local(l) => l
                    .attrs
                    .iter()
                    .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr")),
                Stmt::Item(it) => matches!(it, syn::Item::Mod(m) if m.attrs.iter().any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))),
                Stmt::Macro(m) => m
                    .attrs
                    .iter()
                    .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr")),
                Stmt::Expr(e, _) => matches!(
                    e,
                    Expr::Block(eb) if eb.attrs.iter().any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
                ) || matches!(
                    e,
                    Expr::If(ei) if ei.attrs.iter().any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
                ) || matches!(
                    e,
                    Expr::Match(em) if em.attrs.iter().any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
                ) || matches!(
                    e,
                    Expr::Return(_) | Expr::Break(_) | Expr::Continue(_)
                ),
            });
            let prefix_diverges = block.stmts[..block.stmts.len().saturating_sub(1)]
                .iter()
                .any(|s| {
                    matches!(
                        s,
                        Stmt::Expr(Expr::Return(_) | Expr::Break(_) | Expr::Continue(_), _)
                    )
                });
            let p_fn = format!("{mod_prefix}{}", self.inline_probe_fn);
            let p_already_present = block.stmts.iter().any(|s| {
                quote::quote!(#s)
                    .to_string()
                    .contains(&self.inline_probe_fn)
            });
            if !has_cfg_stmt && !prefix_diverges && !p_already_present {
                let sec_stmt_str = if key_coupled {
                    format!("let _ = ::core::hint::black_box({p_fn}());")
                } else {
                    format!("if ::core::hint::black_box({p_fn}()) != 0u64 {{ ::core::panic!(); }}")
                };
                if let Ok(stmt) = syn::parse_str::<Stmt>(&sec_stmt_str) {
                    let insert_at = block.stmts.len().saturating_sub(1);
                    block.stmts.insert(insert_at, stmt);
                    self.guard_injected_count += 1;
                }
            }
        }
    }
}

impl<'a, 'b> VisitMut for ShieldVisitor<'a, 'b> {
    fn visit_file_mut(&mut self, node: &mut syn::File) {
        self.telemetry_scope = TelemetryScope::scan_items(&node.items);
        self.forbids_unused_variables = self.forbids_unused_variables
            || attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
        self.forbids_unused_imports = self.forbids_unused_imports
            || attrs_forbid_lint(&node.attrs, &["unused", "unused_imports"]);
        if self.should_strip_telemetry() {
            strip_instrument_attrs(&mut node.attrs, &self.telemetry_scope);
        }
        visit_mut::visit_file_mut(self, node);
    }

    fn visit_item_mod_mut(&mut self, node: &mut ItemMod) {
        if has_obf_flag(&node.attrs, "skip") {
            return;
        }
        let prev_test = self.in_test_scope;
        if is_test_ctx_attrs(&node.attrs) {
            self.in_test_scope = true;
        }
        let prev_active = self.active_in_scope;
        let prev_no_coupling = self.no_shield_coupling;
        let prev_forbids_vars = self.forbids_unused_variables;
        let prev_forbids_imports = self.forbids_unused_imports;
        self.active_in_scope = prev_active || has_obf_flag(&node.attrs, "shield");
        self.no_shield_coupling =
            prev_no_coupling || has_obf_flag(&node.attrs, "no_shield_coupling");
        self.forbids_unused_variables =
            prev_forbids_vars || attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
        self.forbids_unused_imports =
            prev_forbids_imports || attrs_forbid_lint(&node.attrs, &["unused", "unused_imports"]);
        if self.should_strip_telemetry() {
            strip_instrument_attrs(&mut node.attrs, &self.telemetry_scope);
        }
        if let Some((_, items)) = &mut node.content {
            let child_scope = self.telemetry_scope.child_for_items(items);
            let prev_scope = std::mem::replace(&mut self.telemetry_scope, child_scope);
            self.mod_depth += 1;
            visit_mut::visit_item_mod_mut(self, node);
            self.mod_depth -= 1;
            self.telemetry_scope = prev_scope;
        }
        self.forbids_unused_imports = prev_forbids_imports;
        self.forbids_unused_variables = prev_forbids_vars;
        self.no_shield_coupling = prev_no_coupling;
        self.active_in_scope = prev_active;
        self.in_test_scope = prev_test;
    }

    fn visit_item_use_mut(&mut self, node: &mut syn::ItemUse) {
        if self.should_strip_telemetry()
            && matches!(node.vis, Visibility::Inherited)
            && is_telemetry_use_item(node)
        {
            ensure_allow_unused_imports(&mut node.attrs, self.forbids_unused_imports);
        }
        visit_mut::visit_item_use_mut(self, node);
    }

    fn visit_item_impl_mut(&mut self, node: &mut ItemImpl) {
        if has_obf_flag(&node.attrs, "skip") {
            return;
        }
        let prev_test = self.in_test_scope;
        if is_test_ctx_attrs(&node.attrs) {
            self.in_test_scope = true;
        }
        let prev_active = self.active_in_scope;
        let prev_no_coupling = self.no_shield_coupling;
        let prev_forbids_vars = self.forbids_unused_variables;
        let type_uncoupled = obf_parser::item_impl_type_ident(node)
            .is_some_and(|id| self.ctx.symbols.no_shield_coupling_items.contains(&id));
        self.active_in_scope = prev_active || has_obf_flag(&node.attrs, "shield");
        self.no_shield_coupling =
            prev_no_coupling || has_obf_flag(&node.attrs, "no_shield_coupling") || type_uncoupled;
        self.forbids_unused_variables =
            prev_forbids_vars || attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
        if self.should_strip_telemetry() {
            strip_instrument_attrs(&mut node.attrs, &self.telemetry_scope);
        }
        visit_mut::visit_item_impl_mut(self, node);
        self.forbids_unused_variables = prev_forbids_vars;
        self.no_shield_coupling = prev_no_coupling;
        self.active_in_scope = prev_active;
        self.in_test_scope = prev_test;
    }

    fn visit_item_fn_mut(&mut self, node: &mut ItemFn) {
        if node.sig.constness.is_some()
            || has_obf_flag(&node.attrs, "skip")
            || self.is_protected_internal_fn(&node.sig.ident)
        {
            return;
        }
        let prev_test = self.in_test_scope;
        if is_test_ctx_attrs(&node.attrs) {
            self.in_test_scope = true;
        }
        let prev_active = self.active_in_scope;
        let prev_no_coupling = self.no_shield_coupling;
        self.active_in_scope = prev_active || has_obf_flag(&node.attrs, "shield");
        self.no_shield_coupling =
            prev_no_coupling || self.is_uncoupled_attrs_or_ident(&node.attrs, &node.sig.ident);
        let prev_stripped = self.telemetry_stripped_in_fn;
        let prev_span_vars = std::mem::take(&mut self.stripped_span_vars);
        self.telemetry_stripped_in_fn = 0;

        if self.should_strip_telemetry() {
            self.telemetry_stripped_in_fn +=
                strip_instrument_attrs(&mut node.attrs, &self.telemetry_scope);
        }

        visit_mut::visit_item_fn_mut(self, node);

        if self.telemetry_stripped_in_fn > 0 {
            let fn_forbids = self.forbids_unused_variables
                || attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
            if fn_forbids {
                inject_param_uses_for_forbid_unused(&node.sig, &mut node.block);
            } else {
                ensure_allow_unused_variables(&mut node.attrs, false);
            }
        }
        if self.active_in_scope
            && !self.in_test_scope
            && !self.no_shield_coupling
            && !has_obf_flag(&node.attrs, "fast")
            && (node.sig.ident == "main"
                || matches!(node.vis, Visibility::Public(_))
                || is_non_trivial_block(&node.block))
        {
            let is_virt = has_obf_flag(&node.attrs, "virtualize");
            self.inject_anti_debug_call(&mut node.block, is_virt);
        }

        self.stripped_span_vars = prev_span_vars;
        self.telemetry_stripped_in_fn = prev_stripped;
        self.no_shield_coupling = prev_no_coupling;
        self.active_in_scope = prev_active;
        self.in_test_scope = prev_test;
    }

    fn visit_impl_item_fn_mut(&mut self, node: &mut ImplItemFn) {
        if node.sig.constness.is_some()
            || has_obf_flag(&node.attrs, "skip")
            || self.is_protected_internal_fn(&node.sig.ident)
        {
            return;
        }
        let prev_test = self.in_test_scope;
        if is_test_ctx_attrs(&node.attrs) {
            self.in_test_scope = true;
        }
        let prev_active = self.active_in_scope;
        let prev_no_coupling = self.no_shield_coupling;
        self.active_in_scope = prev_active || has_obf_flag(&node.attrs, "shield");
        self.no_shield_coupling =
            prev_no_coupling || self.is_uncoupled_attrs_or_ident(&node.attrs, &node.sig.ident);
        let prev_stripped = self.telemetry_stripped_in_fn;
        let prev_span_vars = std::mem::take(&mut self.stripped_span_vars);
        self.telemetry_stripped_in_fn = 0;

        if self.should_strip_telemetry() {
            self.telemetry_stripped_in_fn +=
                strip_instrument_attrs(&mut node.attrs, &self.telemetry_scope);
        }

        visit_mut::visit_impl_item_fn_mut(self, node);

        if self.telemetry_stripped_in_fn > 0 {
            let fn_forbids = self.forbids_unused_variables
                || attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
            if fn_forbids {
                inject_param_uses_for_forbid_unused(&node.sig, &mut node.block);
            } else {
                ensure_allow_unused_variables(&mut node.attrs, false);
            }
        }
        if self.active_in_scope
            && !self.in_test_scope
            && !self.no_shield_coupling
            && !has_obf_flag(&node.attrs, "fast")
            && is_non_trivial_block(&node.block)
        {
            let is_virt = has_obf_flag(&node.attrs, "virtualize");
            self.inject_anti_debug_call(&mut node.block, is_virt);
        }

        self.stripped_span_vars = prev_span_vars;
        self.telemetry_stripped_in_fn = prev_stripped;
        self.no_shield_coupling = prev_no_coupling;
        self.active_in_scope = prev_active;
        self.in_test_scope = prev_test;
    }

    fn visit_trait_item_fn_mut(&mut self, node: &mut TraitItemFn) {
        if node.sig.constness.is_some()
            || has_obf_flag(&node.attrs, "skip")
            || self.is_protected_internal_fn(&node.sig.ident)
        {
            return;
        }
        let prev_test = self.in_test_scope;
        if is_test_ctx_attrs(&node.attrs) {
            self.in_test_scope = true;
        }
        let prev_active = self.active_in_scope;
        self.active_in_scope = prev_active || has_obf_flag(&node.attrs, "shield");
        let prev_stripped = self.telemetry_stripped_in_fn;
        let prev_span_vars = std::mem::take(&mut self.stripped_span_vars);
        self.telemetry_stripped_in_fn = 0;

        if self.should_strip_telemetry() {
            self.telemetry_stripped_in_fn +=
                strip_instrument_attrs(&mut node.attrs, &self.telemetry_scope);
        }

        visit_mut::visit_trait_item_fn_mut(self, node);

        if self.telemetry_stripped_in_fn > 0 {
            let fn_forbids = self.forbids_unused_variables
                || attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
            if fn_forbids {
                if let Some(ref mut default_block) = node.default {
                    inject_param_uses_for_forbid_unused(&node.sig, default_block);
                }
            } else {
                ensure_allow_unused_variables(&mut node.attrs, false);
            }
        }

        self.stripped_span_vars = prev_span_vars;
        self.telemetry_stripped_in_fn = prev_stripped;
        self.active_in_scope = prev_active;
        self.in_test_scope = prev_test;
    }

    fn visit_block_mut(&mut self, block: &mut Block) {
        let prev_span_vars = self.stripped_span_vars.clone();
        visit_mut::visit_block_mut(self, block);
        self.stripped_span_vars = prev_span_vars;
    }

    fn visit_stmt_mut(&mut self, stmt: &mut Stmt) {
        if !self.in_test_scope && self.active_in_scope {
            if self.should_strip_telemetry() {
                if let Stmt::Local(local) = stmt {
                    if let syn::Pat::Ident(pi) = &local.pat {
                        let name = pi.ident.to_string();
                        if local.init.as_ref().is_some_and(|init| {
                            is_telemetry_span_expr(&init.expr, &self.telemetry_scope)
                        }) {
                            self.stripped_span_vars.insert(name);
                        } else {
                            self.stripped_span_vars.remove(&name);
                        }
                    }
                }
            }
            if let Stmt::Macro(stmt_mac) = stmt {
                let strip_stdio = self.should_strip_stdio() && is_stdio_macro(&stmt_mac.mac);
                let tel_kind = if self.should_strip_telemetry() {
                    self.telemetry_scope.classify_macro(&stmt_mac.mac)
                } else {
                    None
                };
                if strip_stdio || tel_kind.is_some() {
                    if stmt_mac.semi_token.is_none() && tel_kind == Some(TelemetryKind::Span) {
                        if let Some(noop) = self.make_noop_span_expr() {
                            let side_effects =
                                telemetry::extract_side_effecting_macro_args(&stmt_mac.mac, false);
                            let wrapped = wrap_expr_with_side_effects(noop, &side_effects);
                            self.telemetry_stripped_in_fn += 1;
                            self.macro_edits_count += 1;
                            *stmt = Stmt::Expr(wrapped, None);
                            return;
                        }
                    } else if let Some(noop) = noop_stmt_for_macro(&stmt_mac.mac, strip_stdio) {
                        self.telemetry_stripped_in_fn += 1;
                        self.macro_edits_count += 1;
                        *stmt = noop;
                        return;
                    }
                }
            }
        }
        visit_mut::visit_stmt_mut(self, stmt);
    }

    fn visit_item_macro_mut(&mut self, node: &mut syn::ItemMacro) {
        if is_macro_def_or_quote(&node.mac) {
            return;
        }
        self.visit_macro_mut(&mut node.mac);
    }

    fn visit_macro_mut(&mut self, mac: &mut syn::Macro) {
        visit_mut::visit_macro_mut(self, mac);
        let strip_tel = self.should_strip_telemetry();
        let strip_stdio = self.should_strip_stdio();
        if (!strip_tel && !strip_stdio)
            || is_macro_def_or_quote(mac)
            || is_unwalked_compile_time_macro(mac)
        {
            return;
        }
        if let Some(rewritten) = self.rewrite_macro_tokens(&mac.tokens, strip_tel, strip_stdio) {
            mac.tokens = rewritten;
        }
    }

    fn visit_expr_mut(&mut self, expr: &mut Expr) {
        if self.should_strip_telemetry() {
            if let Expr::MethodCall(mc) = expr {
                let method = mc.method.to_string();
                if method == "instrument" && mc.args.len() == 1 {
                    if let Some(span_var) = self.stripped_span_var_ident(&mc.args[0]) {
                        let mut receiver = (*mc.receiver).clone();
                        self.telemetry_stripped_in_fn += 1;
                        self.macro_edits_count += 1;
                        self.visit_expr_mut(&mut receiver);
                        *expr = syn::parse_quote!({
                            let _ = &#span_var;
                            #receiver
                        });
                        return;
                    }
                    if is_telemetry_span_expr(&mc.args[0], &self.telemetry_scope) {
                        let mut side_effects = Vec::new();
                        collect_span_expr_side_effects(
                            &mc.args[0],
                            &self.telemetry_scope,
                            &mut side_effects,
                        );
                        let mut receiver = (*mc.receiver).clone();
                        self.telemetry_stripped_in_fn += 1;
                        self.macro_edits_count += 1;
                        self.visit_expr_mut(&mut receiver);
                        *expr = wrap_expr_with_side_effects(receiver, &side_effects);
                        return;
                    }
                }
                if method == "in_scope"
                    && mc.args.len() == 1
                    && is_telemetry_span_expr(&mc.receiver, &self.telemetry_scope)
                {
                    let mut side_effects = Vec::new();
                    collect_span_expr_side_effects(
                        &mc.receiver,
                        &self.telemetry_scope,
                        &mut side_effects,
                    );
                    let closure = &mc.args[0];
                    let mut rewritten: Expr = syn::parse_quote!(((#closure)()));
                    self.telemetry_stripped_in_fn += 1;
                    self.macro_edits_count += 1;
                    self.visit_expr_mut(&mut rewritten);
                    *expr = wrap_expr_with_side_effects(rewritten, &side_effects);
                    return;
                }
                if is_chained_span_method(&method)
                    && is_telemetry_span_expr(&mc.receiver, &self.telemetry_scope)
                {
                    if let Some(noop) = self.make_noop_span_expr() {
                        let mut side_effects = Vec::new();
                        collect_span_expr_side_effects(
                            expr,
                            &self.telemetry_scope,
                            &mut side_effects,
                        );
                        self.telemetry_stripped_in_fn += 1;
                        self.macro_edits_count += 1;
                        *expr = wrap_expr_with_side_effects(noop, &side_effects);
                        return;
                    }
                }
            }
            if let Expr::Macro(expr_mac) = expr {
                match self.telemetry_scope.classify_macro(&expr_mac.mac) {
                    Some(TelemetryKind::Span) => {
                        if let Some(noop) = self.make_noop_span_expr() {
                            let side_effects =
                                telemetry::extract_side_effecting_macro_args(&expr_mac.mac, false);
                            self.telemetry_stripped_in_fn += 1;
                            self.macro_edits_count += 1;
                            *expr = wrap_expr_with_side_effects(noop, &side_effects);
                            return;
                        }
                    }
                    Some(TelemetryKind::Event) => {
                        if let Some(noop) = noop_unit_expr_for_macro(&expr_mac.mac, false) {
                            self.telemetry_stripped_in_fn += 1;
                            self.macro_edits_count += 1;
                            *expr = noop;
                            return;
                        }
                    }
                    None => {}
                }
            }
        }
        if self.should_strip_stdio() {
            if let Expr::Macro(expr_mac) = expr {
                if is_stdio_macro(&expr_mac.mac) {
                    if let Some(noop) = noop_unit_expr_for_macro(&expr_mac.mac, true) {
                        self.telemetry_stripped_in_fn += 1;
                        self.macro_edits_count += 1;
                        *expr = noop;
                        return;
                    }
                }
            }
        }
        visit_mut::visit_expr_mut(self, expr);
    }
}

fn format_stack_decoded_ascii(buf_ident: &str, bytes: &[u8], seed: &mut u64) -> String {
    let mut elems = Vec::with_capacity(bytes.len());
    for &b in bytes {
        *seed = seed
            .wrapping_mul(0x9E37_79B9_7F4A_7C15u64)
            .wrapping_add(0xBF58_476D_1CE4_E5B9u64);
        let mask: u8 = ((*seed >> 24) as u8) | 0x21u8;
        let enc: u8 = b ^ mask;
        elems.push(format!("::core::hint::black_box({enc}u8) ^ {mask}u8"));
    }
    format!(
        "let {buf_ident}: [u8; {}] = [{}];",
        bytes.len(),
        elems.join(", ")
    )
}

fn build_guard_fn_src(
    guard_fn_name: &str,
    inline_probe_fn: &str,
    latch_name: &str,
    allow_unsafe_ffi: bool,
    is_no_std: bool,
    timing_check: bool,
    rng_seed: u64,
) -> String {
    let allow_attr = if allow_unsafe_ffi {
        "#[allow(unsafe_code, dead_code, unused_mut)]"
    } else {
        "#[allow(dead_code, unused_mut)]"
    };
    let mut str_seed = rng_seed ^ 0x517C_C1B7_2722_0A95u64;

    let ffi_checks = if allow_unsafe_ffi {
        r#"
    #[cfg(target_os = "windows")]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn IsDebuggerPresent() -> i32;
        }
        let __dbg: u64 = (unsafe { IsDebuggerPresent() } as i64) as u64;
        let __hit: u64 = (__dbg | __dbg.wrapping_neg()) >> 63usize;
        os_probe |= __hit.wrapping_mul(0xA5A5_0001u64);
    }
    #[cfg(all(target_os = "macos", target_pointer_width = "64"))]
    {
        #[link(name = "c")]
        unsafe extern "C" {
            fn getpid() -> i32;
            fn sysctl(
                name: *const i32,
                namelen: u32,
                oldp: *mut ::core::ffi::c_void,
                oldlenp: *mut usize,
                newp: *const ::core::ffi::c_void,
                newlen: usize,
            ) -> i32;
        }
        let mib: [i32; 4] = [1, 14, 1, unsafe { getpid() }];
        let mut info = [0u64; 81];
        let mut size = ::core::mem::size_of_val(&info);
        let rc = unsafe {
            sysctl(
                mib.as_ptr(),
                4,
                info.as_mut_ptr().cast::<::core::ffi::c_void>(),
                &mut size,
                ::core::ptr::null(),
                0,
            )
        };
        let bytes = info[4].to_ne_bytes();
        let p_flag = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let __rc_nz: u64 = (rc as i64) as u64;
        let __rc_ok: u64 = ((__rc_nz | __rc_nz.wrapping_neg()) >> 63usize) ^ 1u64;
        let __sz_diff: u64 = size.saturating_sub(35usize) as u64;
        let __sz_ok: u64 = (__sz_diff | __sz_diff.wrapping_neg()) >> 63usize;
        let __traced: u64 = (((p_flag & 0x0800u32) as u64) >> 11usize) & 1u64;
        let __hit: u64 = __rc_ok & __sz_ok & __traced;
        os_probe |= __hit.wrapping_mul(0xA5A5_0001u64);
    }"#
    } else {
        ""
    };

    let linux_probe = if is_no_std {
        String::new()
    } else {
        let path_init =
            format_stack_decoded_ascii("__rs_pbuf", b"/proc/self/status", &mut str_seed);
        let pref_init = format_stack_decoded_ascii("__rs_tbuf", b"TracerPid:", &mut str_seed);
        format!(
            r#"
    #[cfg(target_os = "linux")]
    {{
        {path_init}
        {pref_init}
        if let (::core::result::Result::Ok(__pstr), ::core::result::Result::Ok(__kstr)) = (
            ::core::str::from_utf8(&__rs_pbuf),
            ::core::str::from_utf8(&__rs_tbuf),
        ) {{
            if let ::core::result::Result::Ok(status) = ::std::fs::read_to_string(__pstr) {{
                let mut __traced: u64 = 0u64;
                for line in status.lines() {{
                    if let ::core::option::Option::Some(rest) = line.strip_prefix(__kstr) {{
                        let mut __pid_nz: u64 = 0u64;
                        for &__b in rest.trim().as_bytes() {{
                            __pid_nz |= (__b ^ b'0') as u64;
                        }}
                        __traced |= (__pid_nz | __pid_nz.wrapping_neg()) >> 63usize;
                    }}
                }}
                os_probe |= (__traced & 1u64).wrapping_mul(0xA5A5_0001u64);
            }}
        }}
    }}"#
        )
    };

    let timing_probe = if timing_check && allow_unsafe_ffi {
        r#"
    {
        let mut __sample: u32 = 0u32;
        let mut __slow_hits: u32 = 0u32;
        while __sample < 3u32 {
            #[cfg(target_arch = "x86_64")]
            {
                let __t0: u64 = unsafe {
                    ::core::arch::x86_64::_mm_lfence();
                    ::core::arch::x86_64::_rdtsc()
                };
                let mut acc: u64 = 0x1357_9bdfu64;
                let mut k: u32 = 0;
                while k < 64 {
                    acc = acc.rotate_left(5) ^ (k as u64);
                    k += 1;
                }
                let _ = ::core::hint::black_box(acc);
                let __t1: u64 = unsafe {
                    ::core::arch::x86_64::_mm_lfence();
                    ::core::arch::x86_64::_rdtsc()
                };
                if __t1.wrapping_sub(__t0) > 50_000_000u64 {
                    __slow_hits += 1u32;
                }
            }
            #[cfg(target_arch = "aarch64")]
            {
                let mut __freq: u64;
                let mut __t0: u64;
                let mut __t1: u64;
                unsafe {
                    ::core::arch::asm!("mrs {}, cntfrq_el0", out(reg) __freq, options(nomem, nostack));
                    ::core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) __t0, options(nomem, nostack));
                }
                let mut acc: u64 = 0x1357_9bdfu64;
                let mut k: u32 = 0;
                while k < 64 {
                    acc = acc.rotate_left(5) ^ (k as u64);
                    k += 1;
                }
                let _ = ::core::hint::black_box(acc);
                unsafe {
                    ::core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) __t1, options(nomem, nostack));
                }
                let __thresh = (__freq / 20u64).max(1_000_000u64);
                if __t1.wrapping_sub(__t0) > __thresh {
                    __slow_hits += 1u32;
                }
            }
            __sample += 1u32;
        }
        if __slow_hits >= 2u32 {
            timing_anom |= 0xA5A5_0002u64;
        }
    }"#
    } else if timing_check && !is_no_std {
        r#"
    {
        let mut __sample: u32 = 0u32;
        let mut __slow_hits: u32 = 0u32;
        while __sample < 3u32 {
            let t0 = ::std::time::Instant::now();
            let mut acc: u64 = 0x1357_9bdfu64;
            let mut k: u32 = 0;
            while k < 64 {
                acc = acc.rotate_left(5) ^ (k as u64);
                k += 1;
            }
            let _ = ::core::hint::black_box(acc);
            if t0.elapsed().as_millis() > 250 {
                __slow_hits += 1u32;
            }
            __sample += 1u32;
        }
        if __slow_hits >= 2u32 {
            timing_anom |= 0xA5A5_0002u64;
        }
    }"#
    } else {
        ""
    };

    format!(
        r#"
#[allow(dead_code)]
pub(crate) static {latch_name}: ::core::sync::atomic::AtomicU8 = ::core::sync::atomic::AtomicU8::new(0);

#[allow(dead_code)]
#[inline(always)]
pub(crate) fn {inline_probe_fn}() -> u64 {{
    let __latched = ::core::hint::black_box({latch_name}.load(::core::sync::atomic::Ordering::Acquire));
    if __latched != 0u8 {{
        return ::core::hint::black_box(0xA5A5_0000u64 | (__latched as u64));
    }}
    ::core::hint::black_box(0u64)
}}

{allow_attr}
#[inline(never)]
pub(crate) fn {guard_fn_name}() -> u64 {{
    let __latched = {latch_name}.load(::core::sync::atomic::Ordering::Acquire) as u64;
    if __latched != 0u64 {{
        return ::core::hint::black_box(0xA5A5_0000u64 | __latched);
    }}
    let mut os_probe: u64 = 0u64;
    let mut timing_anom: u64 = 0u64;{linux_probe}{ffi_checks}{timing_probe}
    if os_probe != 0u64 {{
        {latch_name}.fetch_or((os_probe & 0x7Fu64) as u8, ::core::sync::atomic::Ordering::Release);
    }}
    let probe: u64 = os_probe | timing_anom;
    ::core::hint::black_box(probe)
}}
"#
    )
}

impl ObfPass for RuntimeShieldPass {
    fn name(&self) -> &'static str {
        "runtime-shield"
    }

    fn enabled(&self, cfg: &ObfConfig) -> bool {
        cfg.runtime_shield.enabled
    }

    fn obf_attr_flag(&self) -> Option<&'static str> {
        Some("shield")
    }

    fn run(&self, file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError> {
        let globally_enabled = ctx.config.runtime_shield.enabled;
        let file_requests_shield = file_has_obf_flag(file, "shield");
        let allow_unsafe_ffi = ctx.allow_unsafe_code && !file_forbids_unsafe(&file.attrs);
        let is_no_std = ctx.is_no_std || file_has_no_std(file);
        let timing_check = ctx.config.runtime_shield.timing_check;
        let anti_debug_guard = ctx.config.runtime_shield.anti_debug_guard;
        let guard_fn_name = runtime_guard_ident_for(
            ctx.config.general.seed,
            &ctx.current_file,
            ctx.config.rename.stealth_names,
        );
        let suffix = &guard_fn_name[guard_fn_name.len().saturating_sub(4)..];
        let inline_probe_fn = if ctx.config.rename.stealth_names {
            format!("step_latch_{suffix}")
        } else {
            guard_fn_name.replace("env_shield", "latch_step")
        };
        let latch_name = if ctx.config.rename.stealth_names {
            format!("STATE_GUARD_LATCH_{}", suffix.to_ascii_uppercase())
        } else {
            "__OBF_SHIELD_LATCH".to_string()
        };
        let noop_span_ident = if ctx.config.rename.stealth_names {
            format!("SpanGuardStub{suffix}")
        } else {
            "_ObfNoopSpan".to_string()
        };
        ctx.symbols.protected_names.insert(guard_fn_name.clone());
        ctx.symbols.protected_names.insert(inline_probe_fn.clone());
        ctx.symbols.protected_names.insert(latch_name.clone());
        ctx.symbols.protected_names.insert(noop_span_ident.clone());
        ctx.symbols
            .no_shield_coupling_items
            .insert(guard_fn_name.clone());
        ctx.symbols
            .no_shield_coupling_items
            .insert(inline_probe_fn.clone());
        ctx.symbols
            .no_shield_coupling_items
            .insert(noop_span_ident.clone());

        let mut visitor = ShieldVisitor {
            ctx,
            in_test_scope: false,
            active_in_scope: globally_enabled || file_requests_shield,
            no_shield_coupling: false,
            guard_fn_name: guard_fn_name.clone(),
            inline_probe_fn: inline_probe_fn.clone(),
            latch_name: latch_name.clone(),
            noop_span_ident: noop_span_ident.clone(),
            emitted_noop_span: false,
            forbids_unused_variables: false,
            forbids_unused_imports: false,
            guard_injected_count: 0,
            mod_depth: 0,
            telemetry_scope: TelemetryScope::default(),
            telemetry_stripped_in_fn: 0,
            macro_edits_count: 0,
            stripped_span_vars: HashSet::new(),
        };
        visitor.visit_file_mut(file);

        let emitted_noop_span = visitor.emitted_noop_span;
        let guard_injected_count = visitor.guard_injected_count;
        let guard_seed: u64 = visitor.ctx.rng.gen();

        if emitted_noop_span {
            let already_has_noop = file
                .items
                .iter()
                .any(|item| matches!(item, syn::Item::Struct(s) if s.ident == noop_span_ident));
            if !already_has_noop {
                if let Some(items) = build_noop_span_items(&noop_span_ident) {
                    file.items.extend(items);
                }
            }
        }

        let should_emit_guard = anti_debug_guard
            && (globally_enabled || file_requests_shield || guard_injected_count > 0)
            && !is_valid_guard_ident_in_file(file, &guard_fn_name);
        if should_emit_guard {
            if is_no_std && !allow_unsafe_ffi && !timing_check {
                eprintln!(
                    "[obf-pass-runtime-shield] warning: `#![no_std]` without `unsafe_code` and with `timing_check=false` disables all OS anti-debug probes"
                );
            }
            let guard_fn_src = build_guard_fn_src(
                &guard_fn_name,
                &inline_probe_fn,
                &latch_name,
                allow_unsafe_ffi,
                is_no_std,
                timing_check,
                guard_seed,
            );
            let parsed_guard_items =
                syn::parse_file(&guard_fn_src).map_err(|e| ObfError::PassFailed {
                    pass: "runtime-shield",
                    message: e.to_string(),
                })?;
            file.items.extend(parsed_guard_items.items);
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
    fn test_runtime_shield_strips_stdio_and_injects_anti_debug_probe() {
        let src = r#"
pub fn verify_entry(v: i32) -> i32 {
    println!("debug leak: {}", v);
    eprintln!("stderr leak");
    v + 1
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(101));
        cfg.rename.stealth_names = false;
        cfg.runtime_shield.enabled = true;
        cfg.runtime_shield.strip_stdio_macros = true;
        cfg.runtime_shield.anti_debug_guard = true;

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(!code.contains("println!"));
        assert!(!code.contains("eprintln!"));
        assert!(code.contains("__obf_env_shield_"));
        assert!(code.contains("IsDebuggerPresent"));
        assert!(code.contains("sysctl"));
    }

    #[test]
    fn test_runtime_shield_respects_forbid_unsafe_code() {
        let src = r#"
#![forbid(unsafe_code)]
pub fn entry(x: i32) -> i32 {
    x + 2
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(102));
        cfg.rename.stealth_names = false;
        cfg.runtime_shield.enabled = true;
        cfg.runtime_shield.anti_debug_guard = true;

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(code.contains("__obf_env_shield_"));
        assert!(!code.contains("unsafe {"));
        assert!(!code.contains("unsafe extern"));
        assert!(!code.contains("IsDebuggerPresent"));
        assert!(!code.contains("sysctl"));
    }

    #[test]
    fn test_runtime_shield_respects_deny_unsafe_code_and_no_std() {
        let src = r#"
#![no_std]
#![deny(unsafe_code)]
pub fn entry(x: i32) -> i32 {
    x + 2
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(103));
        cfg.runtime_shield.enabled = true;
        cfg.runtime_shield.anti_debug_guard = true;

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(!code.contains("unsafe {"));
        assert!(!code.contains("unsafe extern"));
        assert!(
            !code.contains("::std::"),
            "no_std crate must not receive ::std:: references:\n{code}"
        );
    }

    fn compile_and_run_lib_with_driver(lib_src: &str, driver_main_body: &str) -> String {
        let dir = tempfile::tempdir().unwrap();
        let lib_path = dir.path().join("obf_target.rs");
        let bin_path = dir.path().join("driver.rs");
        let rlib_path = dir.path().join("libobf_target.rlib");
        let exe_path = dir.path().join("driver_bin");

        std::fs::write(&lib_path, lib_src).unwrap();
        let driver_src =
            format!("extern crate obf_target;\nfn main() {{\n{driver_main_body}\n}}\n");
        std::fs::write(&bin_path, driver_src).unwrap();

        let lib_out = std::process::Command::new("rustc")
            .args([
                "--edition",
                "2021",
                "--crate-type",
                "lib",
                "--crate-name",
                "obf_target",
            ])
            .arg(&lib_path)
            .arg("-o")
            .arg(&rlib_path)
            .output()
            .unwrap();
        assert!(
            lib_out.status.success(),
            "rustc lib failed:\n{}\nsrc:\n{lib_src}",
            String::from_utf8_lossy(&lib_out.stderr)
        );

        let bin_out = std::process::Command::new("rustc")
            .args(["--edition", "2021", "--extern"])
            .arg(format!("obf_target={}", rlib_path.display()))
            .arg(&bin_path)
            .arg("-o")
            .arg(&exe_path)
            .output()
            .unwrap();
        assert!(
            bin_out.status.success(),
            "rustc driver failed:\n{}",
            String::from_utf8_lossy(&bin_out.stderr)
        );

        let run_out = std::process::Command::new(&exe_path).output().unwrap();
        assert!(
            run_out.status.success(),
            "driver exited non-zero: {:?}",
            run_out.status
        );
        String::from_utf8(run_out.stdout).unwrap()
    }

    #[test]
    fn test_runtime_shield_guard_contract_returns_zero_clean_and_skips_fast_const_trivial() {
        let src = r#"
pub fn entry(v: i32) -> i32 {
    let a = private_nontrivial(v);
    let b = private_trivial(a);
    let c = hot_fast(b);
    let s = Holder { x: c };
    s.compute(3)
}

fn private_nontrivial(v: i32) -> i32 {
    let x = v.wrapping_add(5);
    x.wrapping_mul(2)
}

fn private_trivial(v: i32) -> i32 {
    v
}

#[obf(fast)]
pub fn hot_fast(v: i32) -> i32 {
    let a = v + 1;
    a + 2
}

pub const fn const_helper(v: i32) -> i32 {
    v + 10
}

#[obf(skip)]
pub fn skipped_fn(v: i32) -> i32 {
    let a = v + 3;
    a * 2
}

fn __obf_internal_helper(v: i32) -> i32 {
    let a = v + 7;
    a
}

pub struct Holder {
    x: i32,
}

impl Holder {
    pub fn compute(&self, k: i32) -> i32 {
        let sum = self.x + k;
        sum
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn inner_test() {
        let a = 1 + 2;
        assert_eq!(a, 3);
    }
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(777));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let expected_guard =
            obf_parser::runtime_guard_ident_for(777, "src/lib.rs", cfg.rename.stealth_names);
        assert!(
            obf_parser::is_valid_guard_ident_in_file(&ast, &expected_guard),
            "expected valid guard fn {expected_guard} in AST"
        );

        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("Instant::now"),
            "default timing_check=false must not emit Instant::now:\n{code}"
        );
        assert!(
            !code.contains(".unwrap("),
            "generated guard must not call .unwrap():\n{code}"
        );

        let count_guard_calls = |fn_name: &str| -> usize {
            let mut found = 0usize;
            for item in &ast.items {
                if let Item::Fn(f) = item {
                    if f.sig.ident == fn_name {
                        let s = generate_rust_code(&syn::File {
                            shebang: None,
                            attrs: vec![],
                            items: vec![Item::Fn(f.clone())],
                        });
                        found = s.matches(&expected_guard).count();
                    }
                } else if let Item::Impl(imp) = item {
                    for ii in &imp.items {
                        if let syn::ImplItem::Fn(m) = ii {
                            if m.sig.ident == fn_name {
                                let s = quote::quote!(#m).to_string();
                                found = s.matches(&expected_guard).count();
                            }
                        }
                    }
                }
            }
            found
        };

        assert_eq!(
            count_guard_calls("entry"),
            1,
            "pub fn entry must be guarded"
        );
        assert_eq!(
            count_guard_calls("private_nontrivial"),
            1,
            "non-trivial private fn must be guarded"
        );
        assert_eq!(
            count_guard_calls("compute"),
            1,
            "ImplItemFn must be guarded"
        );
        assert_eq!(
            count_guard_calls("private_trivial"),
            0,
            "trivial private fn should be skipped"
        );
        assert_eq!(
            count_guard_calls("hot_fast"),
            0,
            "#[obf(fast)] must be skipped"
        );
        assert_eq!(
            count_guard_calls("const_helper"),
            0,
            "const fn must be skipped"
        );
        assert_eq!(
            count_guard_calls("skipped_fn"),
            0,
            "#[obf(skip)] must be skipped"
        );
        assert_eq!(
            count_guard_calls("__obf_internal_helper"),
            0,
            "__obf_* helper must be skipped"
        );

        // Make guard pub for driver check and verify clean execution returns 0u64
        let test_lib = code.replace(
            &format!("pub(crate) fn {expected_guard}"),
            &format!("pub fn {expected_guard}"),
        );
        let stdout = compile_and_run_lib_with_driver(
            &test_lib,
            &format!(
                "let g = obf_target::{expected_guard}();\nlet r = obf_target::entry(4);\nprintln!(\"{{g}}:{{r}}\");"
            ),
        );
        assert_eq!(stdout.trim(), "0:24");
    }

    #[test]
    fn test_runtime_shield_always_emits_guard_when_anti_debug_guard_true() {
        let src = r#"
#[obf(fast)]
pub fn fast_only(x: i32) -> i32 {
    x + 1
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(888));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let expected_guard =
            obf_parser::runtime_guard_ident_for(888, "src/lib.rs", cfg.rename.stealth_names);
        assert!(
            obf_parser::is_valid_guard_ident_in_file(&ast, &expected_guard),
            "guard fn must always be emitted when anti_debug_guard=true even with 0 injections"
        );
    }

    #[test]
    fn test_runtime_shield_opt_in_timing_check_and_no_std_compile() {
        // 1) Opt-in timing_check=true on std crate returns 0u64 cleanly and uses coarse ms threshold
        let std_src = r#"
pub fn check_std(x: i32) -> i32 {
    let y = x + 10;
    y * 2
}
"#;
        let mut std_cfg = ObfConfig::from_preset(LevelPreset::High, Some(998));
        std_cfg.runtime_shield.timing_check = true;
        let mut std_ast = parse_rust_file(std_src).unwrap();
        let mut std_syms = resolve_symbols(&std_ast, &std_cfg.rename.keep);
        let mut std_map = MappingStore::new(std_cfg.general.seed);
        let mut std_ctx = PassContext::new(&std_cfg, &mut std_syms, &mut std_map, "src/lib.rs");
        RuntimeShieldPass.run(&mut std_ast, &mut std_ctx).unwrap();
        let std_guard =
            obf_parser::runtime_guard_ident_for(998, "src/lib.rs", std_cfg.rename.stealth_names);
        let std_code = generate_rust_code(&std_ast);
        assert!(
            std_code.contains("_rdtsc") || std_code.contains("as_millis"),
            "opt-in timing_check=true should emit cycle or coarse millisecond check:\n{std_code}"
        );
        let std_lib = std_code.replace(
            &format!("pub(crate) fn {std_guard}"),
            &format!("pub fn {std_guard}"),
        );
        let out_std = compile_and_run_lib_with_driver(
            &std_lib,
            &format!(
                "println!(\"{{}}:{{}}\", obf_target::{std_guard}(), obf_target::check_std(5));"
            ),
        );
        assert_eq!(out_std.trim(), "0:30");

        let src = r#"
#![no_std]
#![deny(unsafe_code)]

pub fn check(x: i32) -> i32 {
    let y = x + 10;
    y * 2
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(999));
        cfg.runtime_shield.timing_check = true;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs")
            .with_allow_unsafe_code(false)
            .with_no_std(true);

        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let dir = tempfile::tempdir().unwrap();
        let lib_path = dir.path().join("nostd_lib.rs");
        let rlib_path = dir.path().join("libnostd_lib.rlib");
        std::fs::write(&lib_path, &code).unwrap();

        let out = std::process::Command::new("rustc")
            .args([
                "--edition",
                "2021",
                "--crate-type",
                "lib",
                "--crate-name",
                "nostd_lib",
            ])
            .arg(&lib_path)
            .arg("-o")
            .arg(&rlib_path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "no_std + deny(unsafe_code) failed rustc:\n{}\nsrc:\n{code}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn test_strip_telemetry_macros_and_stealth_guard() {
        let src = r#"
#[allow(unused_macros, unused_imports)]
mod tracing {
    pub struct Level;
    impl Level {
        pub const INFO: Self = Self;
    }
    macro_rules! trace { ($($t:tt)*) => {} }
    macro_rules! debug { ($($t:tt)*) => {} }
    macro_rules! info { ($($t:tt)*) => {} }
    macro_rules! warn_impl { ($($t:tt)*) => {} }
    macro_rules! error { ($($t:tt)*) => {} }
    macro_rules! event { ($($t:tt)*) => {} }
    macro_rules! info_span {
        ($($t:tt)*) => { crate::tracing::DummySpan }
    }
    pub(crate) use {debug, error, event, info, info_span, trace};
    pub(crate) use warn_impl as warn;
    pub struct DummySpan;
    impl DummySpan {
        pub fn entered(self) -> Self { self }
        pub fn in_scope<F: FnOnce() -> R, R>(self, f: F) -> R { f() }
        pub fn record<V>(self, _: &str, _: V) -> Self { self }
    }
    pub trait Instrument: Sized {
        fn instrument(self, _span: DummySpan) -> Self { self }
    }
    impl<T> Instrument for T {}
}

#[allow(unused_macros, unused_imports)]
mod log {
    macro_rules! warn_impl { ($($t:tt)*) => {} }
    pub(crate) use warn_impl as warn;
}

use tracing::{debug, info, info_span, Instrument as _};

#[tracing::instrument]
pub fn handle_connection(peer_secret_addr: &str, v: i32) -> i32 {
    tracing::info!(peer = %peer_secret_addr, "accepted inbound peer at src/server.rs");
    tracing::error!("AUTH_ERR_CODE_42");
    debug!("imported debug secret trace");
    info!("imported info trace at line");
    log::warn!("log crate warning leak");
    let _g = tracing::info_span!("connection_span", host = "db.internal:5432")
        .record("role", "primary")
        .entered();
    let _g2 = info_span!("imported_span_secret").entered();
    let inner = tracing::info_span!("scoped_span_secret").in_scope(|| {
        tracing::trace!("inside closure trace leak");
        v * 3
    });
    let fallback = match inner {
        n if n > 10 => inner,
        _ => {
            tracing::warn!("arm warn leak");
            inner
        }
    };
    let s = format!("KEEP_FORMAT_{}", fallback);
    println!("KEEP_STDOUT_{}", s);
    s.len() as i32
}

pub struct Runner;
impl Runner {
    #[allow(dead_code)]
    #[tracing::instrument]
    pub fn step(&self, x: i32) -> i32 {
        tracing::event!(tracing::Level::INFO, "event secret marker");
        x + 7
    }
}

fn run_wrapped(v: i32) -> i32 {
    (v + 2).instrument(tracing::info_span!("future_span_secret", id = 9))
}

fn main() {
    let r = Runner;
    println!("OUT:{}:{}:{}", handle_connection("10.0.0.5", 6), r.step(3), run_wrapped(5));
}
"#;

        let mut cfg_off = ObfConfig::from_preset(LevelPreset::High, Some(1201));
        cfg_off.runtime_shield.strip_telemetry_macros = false;
        cfg_off.runtime_shield.strip_stdio_macros = false;
        let mut ast_off = parse_rust_file(src).unwrap();
        let mut syms_off = resolve_symbols(&ast_off, &cfg_off.rename.keep);
        let mut map_off = MappingStore::new(1201);
        let mut ctx_off = PassContext::new(&cfg_off, &mut syms_off, &mut map_off, "src/lib.rs");
        RuntimeShieldPass.run(&mut ast_off, &mut ctx_off).unwrap();
        let code_off = generate_rust_code(&ast_off);
        assert!(code_off.contains("src/server.rs"));
        assert!(code_off.contains("connection_span"));

        let mut cfg_on = ObfConfig::from_preset(LevelPreset::High, Some(1202));
        cfg_on.runtime_shield.strip_telemetry_macros = true;
        cfg_on.runtime_shield.strip_stdio_macros = false;
        cfg_on.rename.stealth_names = true;
        let mut ast_on = parse_rust_file(src).unwrap();
        let mut syms_on = resolve_symbols(&ast_on, &cfg_on.rename.keep);
        let mut map_on = MappingStore::new(1202);
        let mut ctx_on = PassContext::new(&cfg_on, &mut syms_on, &mut map_on, "src/lib.rs");
        RuntimeShieldPass.run(&mut ast_on, &mut ctx_on).unwrap();
        let code_on = generate_rust_code(&ast_on);

        let stealth_guard = runtime_guard_ident_for(1202, "src/lib.rs", true);
        assert!(!stealth_guard.starts_with("__obf_"));
        assert!(code_on.contains(&format!("pub(crate) fn {stealth_guard}")));
        let user_code = code_on.split("pub fn handle_connection").nth(1).unwrap();
        assert!(
            !code_on.contains("src/server.rs")
                && !code_on.contains("AUTH_ERR_CODE_42")
                && !code_on.contains("imported debug secret trace")
                && !code_on.contains("imported info trace at line")
                && !code_on.contains("log crate warning leak")
                && !code_on.contains("db.internal:5432")
                && !code_on.contains("connection_span")
                && !code_on.contains("imported_span_secret")
                && !code_on.contains("scoped_span_secret")
                && !code_on.contains("inside closure trace leak")
                && !code_on.contains("arm warn leak")
                && !code_on.contains("event secret marker")
                && !code_on.contains("future_span_secret")
                && !code_on.contains("#[tracing::instrument]")
                && !user_code.contains("instrument"),
            "all telemetry strings and #[instrument] must be stripped:\n{code_on}"
        );
        let guard_section = code_on
            .split(&format!("pub(crate) fn {stealth_guard}"))
            .nth(1)
            .unwrap();
        assert!(
            !guard_section.contains(&format!("{stealth_guard}()")),
            "stealth guard must not recursively call itself:\n{guard_section}"
        );
        // Must NOT false-positive on format! or println! when strip_stdio_macros = false
        assert!(code_on.contains("KEEP_FORMAT_"));
        assert!(code_on.contains("KEEP_STDOUT_"));

        let dir = tempfile::tempdir().unwrap();
        let bin_src = dir.path().join("telemetry_bin.rs");
        let bin_out = dir.path().join("telemetry_bin");
        std::fs::write(&bin_src, &code_on).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021", "-D", "warnings"])
            .arg(&bin_src)
            .arg("-o")
            .arg(&bin_out)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "telemetry-stripped code failed rustc -D warnings:\n{}\n--- code ---\n{code_on}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(&bin_out).output().unwrap();
        assert!(run.status.success());
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(stdout.contains("KEEP_STDOUT_KEEP_FORMAT_18"));
        assert!(stdout.contains("OUT:14:10:7"));
    }

    #[test]
    fn test_strip_telemetry_inside_select_and_nested_macros() {
        let src = r#"
#[allow(unused_macros)]
mod tracing {
    macro_rules! error {
        ($($t:tt)*) => {};
    }
    macro_rules! info {
        ($($t:tt)*) => {};
    }
    macro_rules! info_span {
        ($($t:tt)*) => { crate::tracing::Span };
    }
    #[derive(Clone, Copy)]
    pub struct Span;
    impl Span {
        pub fn in_scope<F: FnOnce() -> R, R>(&self, f: F) -> R { f() }
        pub fn entered(&self) -> Self { *self }
    }
    pub trait Instrument: Sized {
        fn instrument(self, _s: Span) -> Self { self }
    }
    impl Instrument for i32 {}
    pub(crate) use {error, info, info_span};
}

macro_rules! select_like {
    ($b1:pat = $e1:expr => $h1:expr, $b2:pat = $e2:expr => $h2:expr $(,)?) => {{
        if $e1 > 0 {
            let $b1 = Err::<i32, &str>("err_val");
            $h1
        } else {
            let $b2 = $e2;
            $h2
        }
    }};
}

use tracing::{error, info, info_span, Instrument};

pub fn run_loop(branch: i32) -> i32 {
    let mut out = 0;
    select_like!(
        res = branch.instrument(tracing::info_span!("accept_branch_span")) => {
            if let Err(err) = res {
                error!(cause = %err, "failed to accept nested secret");
                out = info_span!("nested_span_secret").in_scope(|| {
                    info!("inside nested in_scope secret");
                    41
                });
            }
        },
        _sig = 0 => info!("shutting down nested secret"),
    );
    let _g = info_span!("bare_span_outside").entered();
    let keep = stringify!(KEEP_STRINGIFY_NAME);
    if keep == "KEEP_STRINGIFY_NAME" { out + 1 } else { 0 }
}

fn main() {
    let a = run_loop(1);
    let b = run_loop(0);
    println!("SELECT:{a}:{b}");
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(2026));
        cfg.runtime_shield.strip_telemetry_macros = true;
        cfg.runtime_shield.strip_stdio_macros = false;
        cfg.rename.stealth_names = true;

        let mut ast = parse_rust_file(src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(2026);
        let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/server.rs");
        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let fn_section = code.split("pub fn run_loop").nth(1).unwrap();
        for secret in [
            "accept_branch_span",
            "failed to accept nested secret",
            "nested_span_secret",
            "inside nested in_scope secret",
            "shutting down nested secret",
            "bare_span_outside",
        ] {
            assert!(
                !fn_section.contains(secret),
                "telemetry secret `{secret}` inside select_like! must be stripped:\n{fn_section}"
            );
        }
        assert!(fn_section.contains("KEEP_STRINGIFY_NAME"));
        assert!(!fn_section.contains("instrument("));

        let dir = tempfile::tempdir().unwrap();
        let bin_src = dir.path().join("select_tel.rs");
        let bin_out = dir.path().join("select_tel");
        std::fs::write(&bin_src, &code).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021", "-D", "warnings"])
            .arg(&bin_src)
            .arg("-o")
            .arg(&bin_out)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "nested macro telemetry code failed rustc -D warnings:\n{}\n--- code ---\n{code}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(&bin_out).output().unwrap();
        assert!(run.status.success());
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "SELECT:42:1");
    }

    #[test]
    fn test_file_level_obf_shield_injects_probe_when_globally_disabled() {
        let src = r#"
#![obf(shield)]

pub fn protected_entry(x: i32) -> i32 {
    println!("leak: {}", x);
    let y = x + 10;
    y * 2
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(909));
        cfg.rename.stealth_names = false;
        cfg.runtime_shield.enabled = false;
        cfg.runtime_shield.anti_debug_guard = true;
        cfg.runtime_shield.strip_stdio_macros = true;

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let expected_guard = runtime_guard_ident_for(909, "src/lib.rs", false);

        assert!(
            obf_parser::is_valid_guard_ident_in_file(&ast, &expected_guard),
            "guard fn {expected_guard} must be emitted when #![obf(shield)] is set:\n{code}"
        );
        assert!(
            !code.contains("println!"),
            "stdio macro must be stripped under #![obf(shield)] even when enabled=false:\n{code}"
        );

        let fn_item = ast
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(f) if f.sig.ident == "protected_entry" => Some(f),
                _ => None,
            })
            .expect("protected_entry must exist");
        let fn_src = quote::quote!(#fn_item).to_string();
        assert!(
            fn_src.contains(&expected_guard),
            "protected_entry must have anti-debug probe injected when #![obf(shield)] is set:\n{fn_src}"
        );
    }

    #[test]
    fn test_sticky_latch_and_secondary_inline_probe_behavior() {
        let src = r#"
pub fn multi_stmt(x: i32) -> i32 {
    let a = x + 1;
    let b = a * 2;
    b
}

#[obf(virtualize)]
pub fn virt_fn(x: i32) -> i32 {
    let a = x + 1;
    a + 2
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(31337));
        cfg.rename.stealth_names = true;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let guard_name = runtime_guard_ident_for(31337, "src/lib.rs", true);
        let step_name = format!(
            "step_latch_{}",
            &guard_name[guard_name.len().saturating_sub(4)..]
        );

        let latch_name = format!(
            "STATE_GUARD_LATCH_{}",
            guard_name[guard_name.len().saturating_sub(4)..].to_ascii_uppercase()
        );
        assert!(
            code.contains(&latch_name),
            "expected per-file stealth latch {latch_name}:\n{code}"
        );
        assert!(
            code.contains(&step_name),
            "expected inline step fn:\n{code}"
        );

        let multi_part = code
            .split("pub fn multi_stmt")
            .nth(1)
            .unwrap()
            .split("pub fn virt_fn")
            .next()
            .unwrap();
        assert!(multi_part.contains(&guard_name));
        assert!(
            multi_part.contains(&step_name),
            "non-virtualized multi-stmt fn should call inline probe:\n{multi_part}"
        );

        let split_latch = format!("pub(crate) static {latch_name}");
        let virt_part = code
            .split("pub fn virt_fn")
            .nth(1)
            .unwrap()
            .split(&split_latch)
            .next()
            .unwrap();
        assert!(virt_part.contains(&guard_name));
        assert!(
            !virt_part.contains(&step_name),
            "#[obf(virtualize)] fn should only contain stmt-0 guard probe:\n{virt_part}"
        );
    }

    #[test]
    fn test_runtime_shield_enforces_no_shield_coupling_items_and_attr() {
        let src = r#"
pub fn regular_fn(x: i32) -> i32 {
    let y = x + 1;
    y * 2
}

#[obf(no_shield_coupling)]
pub fn uncoupled_attr_fn(x: i32) -> i32 {
    let y = x + 2;
    y * 3
}

pub fn registered_uncoupled_fn(x: i32) -> i32 {
    let y = x + 3;
    y * 4
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(1337));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        symbols
            .no_shield_coupling_items
            .insert("registered_uncoupled_fn".to_string());
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let guard_name = runtime_guard_ident_for(1337, "src/lib.rs", true);

        let reg_part = code
            .split("pub fn regular_fn")
            .nth(1)
            .unwrap()
            .split("pub fn uncoupled_attr_fn")
            .next()
            .unwrap();
        let attr_part = code
            .split("pub fn uncoupled_attr_fn")
            .nth(1)
            .unwrap()
            .split("pub fn registered_uncoupled_fn")
            .next()
            .unwrap();
        let latch_name = format!(
            "STATE_GUARD_LATCH_{}",
            guard_name[guard_name.len().saturating_sub(4)..].to_ascii_uppercase()
        );
        let split_latch = format!("pub(crate) static {latch_name}");
        let sym_part = code
            .split("pub fn registered_uncoupled_fn")
            .nth(1)
            .unwrap()
            .split(&split_latch)
            .next()
            .unwrap();
        assert!(reg_part.contains(&guard_name));
        assert!(!attr_part.contains(&guard_name));
        assert!(!sym_part.contains(&guard_name));
    }

    #[test]
    fn test_runtime_shield_noop_span_if_else_forbid_unused_and_uncoupled_enforce() {
        // 1. Stealth telemetry stripping across `if`/`else` span branches + `let s = info_span!()` + `#![forbid(unused_variables)]`
        let src = r#"
#![forbid(unused_variables)]

#[allow(unused_macros, unused_imports)]
mod tracing {
    macro_rules! info_span { ($($t:tt)*) => { crate::tracing::Span } }
    macro_rules! info { ($($t:tt)*) => {} }
    #[derive(Clone, Copy)]
    pub struct Span;
    impl Span {
        pub fn entered(&self) -> Self { *self }
    }
    pub trait Instrument: Sized {
        fn instrument(self, _s: Span) -> Self { self }
    }
    impl Instrument for i32 {}
    pub(crate) use {info, info_span};
}

use tracing::{info, info_span, Instrument as _};

#[tracing::instrument]
pub fn check_span_branches(flag: bool, unused_secret_arg: i32) -> i32 {
    let s = info_span!("local_span_secret");
    let _branch = if flag {
        info_span!("branch_a_secret")
    } else {
        info_span!("branch_b_secret")
    };
    let _ = _branch.entered();
    info!("event_with_arg");
    7.instrument(s)
}

pub fn run_uncoupled_guarded(x: i32) -> i32 {
    let y = x + 3;
    y * 2
}

fn main() {
    println!("{}|{}", check_span_branches(true, 99), run_uncoupled_guarded(5));
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::Library, Some(4242));
        cfg.rename.stealth_names = true;
        cfg.runtime_shield.enabled = true;
        cfg.runtime_shield.anti_debug_guard = true;
        cfg.runtime_shield.key_coupling = false;
        cfg.runtime_shield.strip_telemetry_macros = true;

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(!code.contains("__OBF_PROBE_"));
        assert!(!code.contains("0xFFu32"));
        assert!(!code.contains("_ObfNoopSpan"));
        assert!(code.contains("SpanGuardStub"));
        assert!(code.contains("::core::panic!()"));
        let fn_part = code
            .split("pub fn check_span_branches")
            .nth(1)
            .unwrap()
            .split("pub fn run_uncoupled_guarded")
            .next()
            .unwrap();
        assert!(
            !code.contains("local_span_secret")
                && !code.contains("branch_a_secret")
                && !code.contains("branch_b_secret")
                && !fn_part.contains("instrument("),
            "expected all telemetry/instrument spans stripped:\n{code}"
        );

        let dir = tempfile::tempdir().unwrap();
        let rs_path = dir.path().join("shield_forbid.rs");
        let bin_path = dir.path().join("shield_forbid");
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
            "rustc -D warnings failed:\n{}\n{code}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().unwrap();
        assert!(run.status.success());
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "7|16");

        // Triggering latch non-zero when key_coupling=false must panic instead of ignoring guard output.
        let latch_prefix = "STATE_GUARD_LATCH_";
        let latch_start = code
            .find(latch_prefix)
            .expect("expected STATE_GUARD_LATCH_*");
        let latch_end = code[latch_start..]
            .find(':')
            .map(|o| latch_start + o)
            .unwrap();
        let latch_ident = code[latch_start..latch_end].trim();
        let panicking_src = code.replace(
            "fn main() {",
            &format!(
                "fn main() {{ {latch_ident}.store(1u8, ::core::sync::atomic::Ordering::Release);"
            ),
        );
        let rs_panic = dir.path().join("shield_panic.rs");
        let bin_panic = dir.path().join("shield_panic");
        std::fs::write(&rs_panic, &panicking_src).unwrap();
        let compile_p = std::process::Command::new("rustc")
            .args(["--edition", "2021"])
            .arg(&rs_panic)
            .arg("-o")
            .arg(&bin_panic)
            .output()
            .unwrap();
        assert!(compile_p.status.success());
        let run_p = std::process::Command::new(&bin_panic).output().unwrap();
        assert!(
            !run_p.status.success(),
            "latched standalone guard with key_coupling=false must trap/panic"
        );

        // With #![forbid(unused_imports)], pass must not emit #[allow(unused_imports)].
        let forbid_imp_src = r#"
#![forbid(unused_imports)]
use tracing::info;
pub fn f() { info!("x"); }
"#;
        let mut ast2 = parse_rust_file(forbid_imp_src).unwrap();
        let mut sym2 = resolve_symbols(&ast2, &cfg.rename.keep);
        let mut map2 = MappingStore::new(cfg.general.seed);
        let mut ctx2 = PassContext::new(&cfg, &mut sym2, &mut map2, "src/lib.rs");
        RuntimeShieldPass.run(&mut ast2, &mut ctx2).unwrap();
        let code2 = generate_rust_code(&ast2);
        assert!(
            !code2.contains("allow(unused_imports)"),
            "must not emit #[allow(unused_imports)] under #![forbid(unused_imports)]:\n{code2}"
        );
    }

    #[test]
    fn test_runtime_shield_stack_strings_branchless_probes_and_transient_timing() {
        let src = r#"
pub fn check_val(x: i32) -> i32 {
    x * 3 + 1
}
fn main() {
    println!("{}", check_val(10));
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(909));
        cfg.rename.stealth_names = false;
        cfg.runtime_shield.enabled = true;
        cfg.runtime_shield.anti_debug_guard = true;
        cfg.runtime_shield.timing_check = true;

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            !code.contains("\"/proc/self/status\""),
            "must stack-decode /proc/self/status:\n{code}"
        );
        assert!(
            !code.contains("\"TracerPid:\""),
            "must stack-decode TracerPid:\n{code}"
        );
        assert!(
            code.contains("__slow_hits >= 2u32"),
            "timing probe must require 2-of-3 sample majority:\n{code}"
        );
        assert!(
            code.contains("if os_probe != 0u64")
                && code.contains("let probe: u64 = os_probe | timing_anom"),
            "transient timing anomaly must not poison permanent STATE latch:\n{code}"
        );

        let dir = tempfile::tempdir().unwrap();
        let rs_path = dir.path().join("shield_hardened.rs");
        let bin_path = dir.path().join("shield_hardened");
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
            "rustc -D warnings failed:\n{}\n{code}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().unwrap();
        assert!(run.status.success());
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "31");
    }

    #[test]
    fn test_runtime_shield_preserves_side_effects_when_stripping_stdio_and_telemetry() {
        let src = r#"
#[allow(unused_macros, unused_imports)]
mod tracing {
    macro_rules! info { ($($t:tt)*) => {} }
    pub(crate) use info;
}

#[inline(never)]
fn bump(counter: &mut i32, delta: i32) -> i32 {
    *counter += delta;
    *counter
}

pub fn exercise(mut x: i32, owned: String) -> (i32, usize) {
    println!("v={} named={k}", bump(&mut x, 3), k = bump(&mut x, 5));
    println!("owned={owned}");
    tracing::info!(target: "audit", k = %bump(&mut x, 7), ?owned, "evt={}", bump(&mut x, 11));
    if true { println!("expr_mac={}", bump(&mut x, 13)) } else { () }
    (x, owned.len())
}

fn main() {
    let (total, len) = exercise(1, String::from("hello"));
    print!("{total}|{len}");
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(606));
        cfg.runtime_shield.enabled = true;
        cfg.runtime_shield.strip_telemetry_macros = true;
        cfg.runtime_shield.strip_stdio_macros = true;
        cfg.runtime_shield.anti_debug_guard = true;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let ex_part = code
            .split("pub fn exercise")
            .nth(1)
            .unwrap()
            .split("fn main")
            .next()
            .unwrap();
        assert!(!ex_part.contains("println!") && !ex_part.contains("info!"));

        for item in &mut ast.items {
            if let Item::Fn(f) = item {
                if f.sig.ident == "main" {
                    *f = syn::parse_quote! {
                        fn main() {
                            let (total, len) = exercise(1, String::from("hello"));
                            println!("{total}|{len}");
                        }
                    };
                }
            }
        }
        let full_src = generate_rust_code(&ast);
        let dir = tempfile::tempdir().unwrap();
        let rs_path = dir.path().join("shield_side_fx.rs");
        let bin_path = dir.path().join("shield_side_fx");
        std::fs::write(&rs_path, &full_src).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021", "-D", "warnings"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "rustc -D warnings failed:\n{}\n{full_src}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().unwrap();
        assert!(run.status.success());
        // 1 + 3 + 5 + 7 + 11 + 13 = 40
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "40|5");
    }

    #[test]
    fn test_runtime_shield_cfg_tail_span_side_effects_and_scoped_vars() {
        let src = r#"
#[macro_export]
macro_rules! _mock_info_span {
    ($($t:tt)*) => { () };
}
mod tracing {
    pub use crate::_mock_info_span as info_span;
}
use tracing::info_span;

struct CustomInstrument;
impl CustomInstrument {
    fn new() -> Self { Self }
}
trait CustomInstExt: Sized {
    fn instrument(self, _c: CustomInstrument) -> Self { self }
}
impl CustomInstExt for i32 {}

pub fn cfg_tail_fn() -> i32 {
    #[cfg(unix)]
    { 1 }
    #[cfg(not(unix))]
    { 2 }
}

fn bump(acc: &mut i32, d: i32) -> i32 {
    *acc += d;
    *acc
}

pub fn span_effects_and_scope() -> i32 {
    let mut acc = 0;
    {
        let s = info_span!("inner_span");
        let _ = s.entered();
    }
    let s = CustomInstrument::new();
    let base = 40.instrument(s);
    let _g = info_span!("req", id = bump(&mut acc, 2))
        .record("cost", bump(&mut acc, 3))
        .entered();
    base + acc
}

fn main() {
    println!("{}|{}", cfg_tail_fn(), span_effects_and_scope());
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(1212));
        cfg.runtime_shield.enabled = true;
        cfg.runtime_shield.strip_telemetry_macros = true;
        cfg.runtime_shield.anti_debug_guard = true;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        RuntimeShieldPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let dir = tempfile::tempdir().unwrap();
        let rs_path = dir.path().join("shield_cfg_scope.rs");
        let bin_path = dir.path().join(if cfg!(windows) {
            "shield_cfg_scope.exe"
        } else {
            "shield_cfg_scope"
        });
        std::fs::write(&rs_path, &code).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "rustc failed:\n{}\n{code}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().unwrap();
        assert!(run.status.success());
        let expected_cfg = if cfg!(unix) { 1 } else { 2 };
        assert_eq!(
            String::from_utf8_lossy(&run.stdout).trim(),
            format!("{expected_cfg}|45")
        );
    }
}
