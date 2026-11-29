use crate::splitter::{
    is_copy_primitive_type, is_known_copy_primitive_expr, split_block_to_state_machine_checked,
};
use obf_parser::{
    attrs_forbid_lint, collect_pat_idents as collect_pat_idents_vec, ensure_allow_lint,
    has_obf_flag, is_runtime_guard_or_reserved, is_test_ctx_attrs, item_impl_type_ident,
    PassContext,
};
use quote::quote;
use rand::Rng;
use std::collections::HashSet;
use syn::visit::Visit;
use syn::visit_mut::{self, VisitMut};
use syn::{
    Attribute, BinOp, Block, Expr, ExprForLoop, ExprIf, ExprLoop, ExprMatch, ExprWhile, FnArg,
    ImplItemFn, ItemConst, ItemFn, ItemImpl, ItemMod, ItemStatic, Local, Pat, Signature, Stmt,
    TraitItemFn,
};

fn collect_pat_idents(pat: &Pat) -> HashSet<String> {
    let mut names = Vec::new();
    collect_pat_idents_vec(pat, &mut names);
    names.into_iter().collect()
}

fn collect_non_copy_params(sig: &Signature) -> (HashSet<String>, HashSet<String>) {
    let mut non_copy = HashSet::new();
    let mut known_copy = HashSet::new();
    for arg in &sig.inputs {
        match arg {
            FnArg::Receiver(_) => {
                non_copy.insert("self".to_string());
            }
            FnArg::Typed(pat_ty) => {
                let names = collect_pat_idents(&pat_ty.pat);
                if is_copy_primitive_type(&pat_ty.ty) {
                    known_copy.extend(names);
                } else {
                    non_copy.extend(names);
                }
            }
        }
    }
    (non_copy, known_copy)
}

/// Returns `true` if `expr` contains a call/method call that could create a temporary RAII guard
/// (such as `mutex.lock().unwrap().is_ready()`), whose Drop timing would change if `left && right`
/// were rewritten into `if left { right } else { false }`.
fn expr_may_create_temp_guard(expr: &Expr) -> bool {
    struct CallFinder(bool);
    impl<'ast> Visit<'ast> for CallFinder {
        fn visit_expr_call(&mut self, _: &'ast syn::ExprCall) {
            self.0 = true;
        }
        fn visit_expr_method_call(&mut self, _: &'ast syn::ExprMethodCall) {
            self.0 = true;
        }
        fn visit_expr_macro(&mut self, _: &'ast syn::ExprMacro) {
            self.0 = true;
        }
    }
    let mut f = CallFinder(false);
    f.visit_expr(expr);
    f.0
}

fn should_skip_attrs(attrs: &[Attribute]) -> bool {
    is_test_ctx_attrs(attrs) || has_obf_flag(attrs, "skip") || has_obf_flag(attrs, "fast")
}

fn collect_expr_let_pat_idents(expr: &Expr, out: &mut HashSet<String>) {
    match expr {
        Expr::Let(el) => {
            out.extend(collect_pat_idents(&el.pat));
            collect_expr_let_pat_idents(&el.expr, out);
        }
        Expr::Binary(eb) => {
            collect_expr_let_pat_idents(&eb.left, out);
            collect_expr_let_pat_idents(&eb.right, out);
        }
        Expr::Paren(ep) => collect_expr_let_pat_idents(&ep.expr, out),
        Expr::Group(eg) => collect_expr_let_pat_idents(&eg.expr, out),
        _ => {}
    }
}

fn track_local_for_nested_scopes(
    loc: &Local,
    known_copy_vars: &mut HashSet<String>,
    non_copy_vars: &mut HashSet<String>,
) {
    let names = collect_pat_idents(&loc.pat);
    if names.is_empty() {
        return;
    }
    let is_known_copy = if loc.init.is_some() {
        match &loc.pat {
            Pat::Type(pt) => is_copy_primitive_type(&pt.ty),
            Pat::Ident(_) => loc
                .init
                .as_ref()
                .is_some_and(|i| is_known_copy_primitive_expr(&i.expr, known_copy_vars)),
            _ => false,
        }
    } else {
        // Delayed initialization (`let x: i32;`): keep in `non_copy_vars` so nested blocks
        // assigning to `x` are never wrapped in a loop state machine (prevents E0381/E0384).
        false
    };
    if is_known_copy {
        for name in names {
            non_copy_vars.remove(&name);
            known_copy_vars.insert(name);
        }
    } else {
        for name in names {
            known_copy_vars.remove(&name);
            non_copy_vars.insert(name);
        }
    }
}

pub(crate) struct ControlFlowVisitor<'a, 'b> {
    pub ctx: &'a mut PassContext<'b>,
    pub active_in_scope: bool,
    pub force_flatten_in_scope: bool,
    pub in_const_context: bool,
    pub nesting_depth: usize,
    pub nested_flatten_budget: usize,
    pub flattened_fns_in_file: usize,
    pub mod_depth: usize,
    pub no_shield_coupling: bool,
    pub guard_ident: Option<String>,
    pub non_copy_params: HashSet<String>,
    pub known_copy_vars: HashSet<String>,
    pub flattened_in_current_fn: bool,
    pub forbids_unreachable_code: bool,
    pub forbids_unused_variables: bool,
    pub forbids_unused_mut: bool,
    pub current_fn_returns_non_unit: bool,
}

fn return_type_is_non_unit(output: &syn::ReturnType) -> bool {
    match output {
        syn::ReturnType::Default => false,
        syn::ReturnType::Type(_, ty) => !matches!(&**ty, syn::Type::Tuple(t) if t.elems.is_empty()),
    }
}

impl<'a, 'b> ControlFlowVisitor<'a, 'b> {
    fn max_nesting_depth(&self) -> usize {
        self.ctx.config.control_flow.max_nesting_depth.clamp(1, 8)
    }

    fn should_flatten(&mut self, force_attr: bool) -> bool {
        if force_attr {
            return true;
        }
        if self.nesting_depth > 0 && self.nested_flatten_budget == 0 {
            return false;
        }
        let pct = self.ctx.config.control_flow.threshold_pct.min(100);
        if pct == 0 {
            return false;
        }
        if pct >= 100 {
            return true;
        }
        self.ctx.rng.gen_range(0..100) < pct
    }

    fn current_guard_path(&self) -> Option<syn::Path> {
        if self.no_shield_coupling {
            return None;
        }
        let g = self.guard_ident.as_ref()?;
        let path_str = format!("{}{}", "super::".repeat(self.mod_depth), g);
        syn::parse_str::<syn::Path>(&path_str).ok()
    }

    fn is_protected_internal_fn(&self, ident: &syn::Ident) -> bool {
        let name = ident.to_string();
        name.starts_with("_vm_core_exec_")
            || self.ctx.symbols.vm_exec_fns.contains(&name)
            || self.ctx.symbols.no_shield_coupling_items.contains(&name)
            || is_runtime_guard_or_reserved(
                &name,
                self.ctx.config.general.seed,
                &self.ctx.current_file,
                self.ctx.config.rename.stealth_names,
            )
    }

    fn is_uncoupled_fn(&self, attrs: &[Attribute], ident: &syn::Ident) -> bool {
        has_obf_flag(attrs, "no_shield_coupling")
            || self
                .ctx
                .symbols
                .no_shield_coupling_items
                .contains(&ident.to_string())
    }

    fn flatten_block(&mut self, block: &mut Block, force_attr: bool) -> bool {
        let stmt_count = block.stmts.len();
        if stmt_count == 0
            || stmt_count > self.ctx.config.control_flow.max_fn_size
            || !self.should_flatten(force_attr)
        {
            return false;
        }
        if !force_attr && self.nesting_depth == 0 {
            if stmt_count < self.ctx.config.budget.min_cf_stmts {
                return false;
            }
            if self
                .ctx
                .config
                .budget
                .max_flattened_fns_per_file
                .is_some_and(|cap| self.flattened_fns_in_file >= cap)
            {
                return false;
            }
        }
        let use_table = self.ctx.config.control_flow.use_dispatch_table;
        let allow_whole_wrap = self.nesting_depth == 0;
        let guard_path = self.current_guard_path();
        let stealth_names = self.ctx.config.rename.stealth_names;
        let Some(new_block) = split_block_to_state_machine_checked(
            block,
            use_table,
            allow_whole_wrap,
            &self.non_copy_params,
            self.nesting_depth > 0,
            guard_path.as_ref(),
            stealth_names,
            self.nesting_depth == 0 && self.current_fn_returns_non_unit,
            !self.forbids_unused_variables,
            !self.forbids_unused_mut,
            &mut self.ctx.rng,
        ) else {
            return false;
        };
        if self.nesting_depth > 0 {
            self.nested_flatten_budget = self.nested_flatten_budget.saturating_sub(1);
        } else {
            self.flattened_fns_in_file += 1;
        }
        *block = new_block;
        self.flattened_in_current_fn = true;
        true
    }
}

fn is_simple_bool_operand(expr: &Expr) -> bool {
    match expr {
        Expr::Let(_)
        | Expr::Return(_)
        | Expr::Break(_)
        | Expr::Continue(_)
        | Expr::Try(_)
        | Expr::Assign(_)
        | Expr::Yield(_)
        | Expr::Await(_) => false,
        Expr::Binary(b) => is_simple_bool_operand(&b.left) && is_simple_bool_operand(&b.right),
        Expr::Unary(u) => is_simple_bool_operand(&u.expr),
        Expr::Paren(p) => is_simple_bool_operand(&p.expr),
        _ => true,
    }
}

impl<'a, 'b> VisitMut for ControlFlowVisitor<'a, 'b> {
    fn visit_attribute_mut(&mut self, _node: &mut Attribute) {}

    fn visit_file_mut(&mut self, node: &mut syn::File) {
        self.forbids_unreachable_code =
            attrs_forbid_lint(&node.attrs, &["unused", "unreachable_code"]);
        self.forbids_unused_variables =
            attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
        self.forbids_unused_mut = attrs_forbid_lint(&node.attrs, &["unused", "unused_mut"]);
        visit_mut::visit_file_mut(self, node);
    }

    fn visit_item_mod_mut(&mut self, node: &mut ItemMod) {
        if should_skip_attrs(&node.attrs) {
            return;
        }
        if node.content.is_some() {
            let prev_active = self.active_in_scope;
            let prev_force = self.force_flatten_in_scope;
            let prev_no_coupling = self.no_shield_coupling;
            let prev_forbids_unreach = self.forbids_unreachable_code;
            let prev_forbids_vars = self.forbids_unused_variables;
            let prev_forbids_mut = self.forbids_unused_mut;
            let mod_flatten = has_obf_flag(&node.attrs, "flatten");
            self.active_in_scope = prev_active || mod_flatten;
            self.force_flatten_in_scope = prev_force || mod_flatten;
            self.no_shield_coupling =
                prev_no_coupling || has_obf_flag(&node.attrs, "no_shield_coupling");
            self.forbids_unreachable_code = prev_forbids_unreach
                || attrs_forbid_lint(&node.attrs, &["unused", "unreachable_code"]);
            self.forbids_unused_variables = prev_forbids_vars
                || attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
            self.forbids_unused_mut =
                prev_forbids_mut || attrs_forbid_lint(&node.attrs, &["unused", "unused_mut"]);
            self.mod_depth += 1;
            visit_mut::visit_item_mod_mut(self, node);
            self.mod_depth -= 1;
            self.forbids_unused_mut = prev_forbids_mut;
            self.forbids_unused_variables = prev_forbids_vars;
            self.forbids_unreachable_code = prev_forbids_unreach;
            self.no_shield_coupling = prev_no_coupling;
            self.force_flatten_in_scope = prev_force;
            self.active_in_scope = prev_active;
        }
    }

    fn visit_item_impl_mut(&mut self, node: &mut ItemImpl) {
        if should_skip_attrs(&node.attrs) {
            return;
        }
        let type_uncoupled = item_impl_type_ident(node)
            .is_some_and(|id| self.ctx.symbols.no_shield_coupling_items.contains(&id));
        let prev_active = self.active_in_scope;
        let prev_force = self.force_flatten_in_scope;
        let prev_no_coupling = self.no_shield_coupling;
        let impl_flatten = has_obf_flag(&node.attrs, "flatten");
        self.active_in_scope = prev_active || impl_flatten;
        self.force_flatten_in_scope = prev_force || impl_flatten;
        self.no_shield_coupling =
            prev_no_coupling || has_obf_flag(&node.attrs, "no_shield_coupling") || type_uncoupled;
        visit_mut::visit_item_impl_mut(self, node);
        self.no_shield_coupling = prev_no_coupling;
        self.force_flatten_in_scope = prev_force;
        self.active_in_scope = prev_active;
    }

    fn visit_item_const_mut(&mut self, node: &mut ItemConst) {
        let prev = self.in_const_context;
        self.in_const_context = true;
        visit_mut::visit_item_const_mut(self, node);
        self.in_const_context = prev;
    }

    fn visit_item_static_mut(&mut self, node: &mut ItemStatic) {
        let prev = self.in_const_context;
        self.in_const_context = true;
        visit_mut::visit_item_static_mut(self, node);
        self.in_const_context = prev;
    }

    fn visit_impl_item_const_mut(&mut self, _node: &mut syn::ImplItemConst) {}

    fn visit_trait_item_const_mut(&mut self, _node: &mut syn::TraitItemConst) {}

    fn visit_expr_const_mut(&mut self, _node: &mut syn::ExprConst) {}

    fn visit_type_array_mut(&mut self, _node: &mut syn::TypeArray) {}

    fn visit_expr_repeat_mut(&mut self, node: &mut syn::ExprRepeat) {
        self.visit_expr_mut(&mut node.expr);
        let prev = self.in_const_context;
        self.in_const_context = true;
        self.visit_expr_mut(&mut node.len);
        self.in_const_context = prev;
    }

    fn visit_generic_argument_mut(&mut self, node: &mut syn::GenericArgument) {
        if matches!(node, syn::GenericArgument::Const(_)) {
            let prev = self.in_const_context;
            self.in_const_context = true;
            visit_mut::visit_generic_argument_mut(self, node);
            self.in_const_context = prev;
        } else {
            visit_mut::visit_generic_argument_mut(self, node);
        }
    }

    fn visit_pat_mut(&mut self, _node: &mut Pat) {}

    fn visit_item_fn_mut(&mut self, node: &mut ItemFn) {
        if node.sig.constness.is_some()
            || node.sig.asyncness.is_some()
            || node.sig.unsafety.is_some()
            || node.sig.abi.is_some()
            || should_skip_attrs(&node.attrs)
            || self.is_protected_internal_fn(&node.sig.ident)
        {
            return;
        }
        let has_attr = has_obf_flag(&node.attrs, "flatten") || self.force_flatten_in_scope;
        let prev = self.active_in_scope;
        let prev_no_coupling = self.no_shield_coupling;
        let prev_flattened = self.flattened_in_current_fn;
        let prev_budget = self.nested_flatten_budget;
        let prev_forbids_unreach = self.forbids_unreachable_code;
        let prev_forbids_vars = self.forbids_unused_variables;
        let prev_forbids_mut = self.forbids_unused_mut;
        let prev_non_unit = self.current_fn_returns_non_unit;
        self.flattened_in_current_fn = false;
        self.nested_flatten_budget = self.ctx.config.budget.max_nested_flattens_per_fn;
        self.forbids_unreachable_code =
            prev_forbids_unreach || attrs_forbid_lint(&node.attrs, &["unused", "unreachable_code"]);
        self.forbids_unused_variables =
            prev_forbids_vars || attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
        self.forbids_unused_mut =
            prev_forbids_mut || attrs_forbid_lint(&node.attrs, &["unused", "unused_mut"]);
        self.current_fn_returns_non_unit = return_type_is_non_unit(&node.sig.output);
        let (fn_non_copy, fn_known_copy) = collect_non_copy_params(&node.sig);
        let prev_params = std::mem::replace(&mut self.non_copy_params, fn_non_copy);
        let prev_known = std::mem::replace(&mut self.known_copy_vars, fn_known_copy);
        self.active_in_scope = prev || has_attr;
        self.no_shield_coupling =
            prev_no_coupling || self.is_uncoupled_fn(&node.attrs, &node.sig.ident);
        visit_mut::visit_item_fn_mut(self, node);
        if self.active_in_scope {
            self.flatten_block(&mut node.block, has_attr);
        }
        if self.flattened_in_current_fn {
            ensure_allow_lint(&mut node.attrs, "unreachable_code", prev_forbids_unreach);
        }
        self.current_fn_returns_non_unit = prev_non_unit;
        self.forbids_unused_mut = prev_forbids_mut;
        self.forbids_unused_variables = prev_forbids_vars;
        self.forbids_unreachable_code = prev_forbids_unreach;
        self.nested_flatten_budget = prev_budget;
        self.flattened_in_current_fn = prev_flattened;
        self.non_copy_params = prev_params;
        self.known_copy_vars = prev_known;
        self.no_shield_coupling = prev_no_coupling;
        self.active_in_scope = prev;
    }

    fn visit_impl_item_fn_mut(&mut self, node: &mut ImplItemFn) {
        if node.sig.constness.is_some()
            || node.sig.asyncness.is_some()
            || node.sig.unsafety.is_some()
            || node.sig.abi.is_some()
            || should_skip_attrs(&node.attrs)
            || self.is_protected_internal_fn(&node.sig.ident)
        {
            return;
        }
        let has_attr = has_obf_flag(&node.attrs, "flatten") || self.force_flatten_in_scope;
        let prev = self.active_in_scope;
        let prev_no_coupling = self.no_shield_coupling;
        let prev_flattened = self.flattened_in_current_fn;
        let prev_budget = self.nested_flatten_budget;
        let prev_forbids_unreach = self.forbids_unreachable_code;
        let prev_forbids_vars = self.forbids_unused_variables;
        let prev_forbids_mut = self.forbids_unused_mut;
        let prev_non_unit = self.current_fn_returns_non_unit;
        self.flattened_in_current_fn = false;
        self.nested_flatten_budget = self.ctx.config.budget.max_nested_flattens_per_fn;
        self.forbids_unreachable_code =
            prev_forbids_unreach || attrs_forbid_lint(&node.attrs, &["unused", "unreachable_code"]);
        self.forbids_unused_variables =
            prev_forbids_vars || attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
        self.forbids_unused_mut =
            prev_forbids_mut || attrs_forbid_lint(&node.attrs, &["unused", "unused_mut"]);
        self.current_fn_returns_non_unit = return_type_is_non_unit(&node.sig.output);
        let (fn_non_copy, fn_known_copy) = collect_non_copy_params(&node.sig);
        let prev_params = std::mem::replace(&mut self.non_copy_params, fn_non_copy);
        let prev_known = std::mem::replace(&mut self.known_copy_vars, fn_known_copy);
        self.active_in_scope = prev || has_attr;
        self.no_shield_coupling =
            prev_no_coupling || self.is_uncoupled_fn(&node.attrs, &node.sig.ident);
        visit_mut::visit_impl_item_fn_mut(self, node);
        if self.active_in_scope {
            self.flatten_block(&mut node.block, has_attr);
        }
        if self.flattened_in_current_fn {
            ensure_allow_lint(&mut node.attrs, "unreachable_code", prev_forbids_unreach);
        }
        self.current_fn_returns_non_unit = prev_non_unit;
        self.forbids_unused_mut = prev_forbids_mut;
        self.forbids_unused_variables = prev_forbids_vars;
        self.forbids_unreachable_code = prev_forbids_unreach;
        self.nested_flatten_budget = prev_budget;
        self.flattened_in_current_fn = prev_flattened;
        self.non_copy_params = prev_params;
        self.known_copy_vars = prev_known;
        self.no_shield_coupling = prev_no_coupling;
        self.active_in_scope = prev;
    }

    fn visit_trait_item_fn_mut(&mut self, node: &mut TraitItemFn) {
        if node.sig.constness.is_some()
            || node.sig.asyncness.is_some()
            || node.sig.unsafety.is_some()
            || node.sig.abi.is_some()
            || should_skip_attrs(&node.attrs)
            || self.is_protected_internal_fn(&node.sig.ident)
        {
            return;
        }
        let Some(_) = node.default else {
            return;
        };
        let has_attr = has_obf_flag(&node.attrs, "flatten") || self.force_flatten_in_scope;
        let prev = self.active_in_scope;
        let prev_no_coupling = self.no_shield_coupling;
        let prev_flattened = self.flattened_in_current_fn;
        let prev_budget = self.nested_flatten_budget;
        let prev_forbids_unreach = self.forbids_unreachable_code;
        let prev_forbids_vars = self.forbids_unused_variables;
        let prev_forbids_mut = self.forbids_unused_mut;
        let prev_non_unit = self.current_fn_returns_non_unit;
        self.flattened_in_current_fn = false;
        self.nested_flatten_budget = self.ctx.config.budget.max_nested_flattens_per_fn;
        self.forbids_unreachable_code =
            prev_forbids_unreach || attrs_forbid_lint(&node.attrs, &["unused", "unreachable_code"]);
        self.forbids_unused_variables =
            prev_forbids_vars || attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
        self.forbids_unused_mut =
            prev_forbids_mut || attrs_forbid_lint(&node.attrs, &["unused", "unused_mut"]);
        self.current_fn_returns_non_unit = return_type_is_non_unit(&node.sig.output);
        let (fn_non_copy, fn_known_copy) = collect_non_copy_params(&node.sig);
        let prev_params = std::mem::replace(&mut self.non_copy_params, fn_non_copy);
        let prev_known = std::mem::replace(&mut self.known_copy_vars, fn_known_copy);
        self.active_in_scope = prev || has_attr;
        self.no_shield_coupling =
            prev_no_coupling || self.is_uncoupled_fn(&node.attrs, &node.sig.ident);
        visit_mut::visit_trait_item_fn_mut(self, node);
        if self.active_in_scope {
            if let Some(default_block) = &mut node.default {
                self.flatten_block(default_block, has_attr);
            }
        }
        if self.flattened_in_current_fn {
            ensure_allow_lint(&mut node.attrs, "unreachable_code", prev_forbids_unreach);
        }
        self.current_fn_returns_non_unit = prev_non_unit;
        self.forbids_unused_mut = prev_forbids_mut;
        self.forbids_unused_variables = prev_forbids_vars;
        self.forbids_unreachable_code = prev_forbids_unreach;
        self.nested_flatten_budget = prev_budget;
        self.flattened_in_current_fn = prev_flattened;
        self.non_copy_params = prev_params;
        self.known_copy_vars = prev_known;
        self.no_shield_coupling = prev_no_coupling;
        self.active_in_scope = prev;
    }

    fn visit_stmt_mut(&mut self, stmt: &mut Stmt) {
        let skip_stmt = match stmt {
            Stmt::Local(loc) => should_skip_attrs(&loc.attrs),
            Stmt::Macro(mac) => should_skip_attrs(&mac.attrs),
            _ => false,
        };
        if skip_stmt {
            return;
        }
        visit_mut::visit_stmt_mut(self, stmt);
    }

    fn visit_block_mut(&mut self, node: &mut Block) {
        let prev_params = self.non_copy_params.clone();
        let prev_known = self.known_copy_vars.clone();
        for stmt in &mut node.stmts {
            self.visit_stmt_mut(stmt);
            if let Stmt::Local(loc) = stmt {
                track_local_for_nested_scopes(
                    loc,
                    &mut self.known_copy_vars,
                    &mut self.non_copy_params,
                );
            }
        }
        self.non_copy_params = prev_params;
        self.known_copy_vars = prev_known;
    }

    fn visit_expr_unsafe_mut(&mut self, _node: &mut syn::ExprUnsafe) {}

    fn visit_expr_block_mut(&mut self, node: &mut syn::ExprBlock) {
        if self.in_const_context
            || !self.active_in_scope
            || node.label.is_some()
            || should_skip_attrs(&node.attrs)
            || self.nesting_depth >= self.max_nesting_depth()
        {
            visit_mut::visit_expr_block_mut(self, node);
            return;
        }
        self.nesting_depth += 1;
        self.visit_block_mut(&mut node.block);
        if node.block.stmts.len() >= 2 {
            self.flatten_block(&mut node.block, false);
        }
        self.nesting_depth -= 1;
    }

    fn visit_expr_if_mut(&mut self, node: &mut ExprIf) {
        if self.in_const_context
            || !self.active_in_scope
            || self.nesting_depth >= self.max_nesting_depth()
        {
            visit_mut::visit_expr_if_mut(self, node);
            return;
        }
        self.nesting_depth += 1;
        self.visit_expr_mut(&mut node.cond);

        let mut cond_bound = HashSet::new();
        collect_expr_let_pat_idents(&node.cond, &mut cond_bound);
        let prev_params = self.non_copy_params.clone();
        let prev_known = self.known_copy_vars.clone();
        for name in &cond_bound {
            self.known_copy_vars.remove(name);
        }
        self.non_copy_params.extend(cond_bound);
        self.visit_block_mut(&mut node.then_branch);
        if node.then_branch.stmts.len() >= 2 {
            self.flatten_block(&mut node.then_branch, false);
        }
        self.non_copy_params = prev_params;
        self.known_copy_vars = prev_known;

        if let Some((_, else_expr)) = &mut node.else_branch {
            if let Expr::Block(else_block) = else_expr.as_mut() {
                if else_block.label.is_none() && !should_skip_attrs(&else_block.attrs) {
                    self.visit_block_mut(&mut else_block.block);
                    if else_block.block.stmts.len() >= 2 {
                        self.flatten_block(&mut else_block.block, false);
                    }
                } else {
                    self.visit_block_mut(&mut else_block.block);
                }
            } else {
                self.visit_expr_mut(else_expr);
            }
        }
        self.nesting_depth -= 1;
    }

    fn visit_expr_while_mut(&mut self, node: &mut ExprWhile) {
        if self.in_const_context
            || !self.active_in_scope
            || self.nesting_depth >= self.max_nesting_depth()
        {
            visit_mut::visit_expr_while_mut(self, node);
            return;
        }
        self.nesting_depth += 1;
        self.visit_expr_mut(&mut node.cond);

        let mut cond_bound = HashSet::new();
        collect_expr_let_pat_idents(&node.cond, &mut cond_bound);
        let prev_params = self.non_copy_params.clone();
        let prev_known = self.known_copy_vars.clone();
        for name in &cond_bound {
            self.known_copy_vars.remove(name);
        }
        self.non_copy_params.extend(cond_bound);
        self.visit_block_mut(&mut node.body);
        if node.body.stmts.len() >= 2 {
            self.flatten_block(&mut node.body, false);
        }
        self.non_copy_params = prev_params;
        self.known_copy_vars = prev_known;
        self.nesting_depth -= 1;
    }

    fn visit_expr_for_loop_mut(&mut self, node: &mut ExprForLoop) {
        if self.in_const_context
            || !self.active_in_scope
            || self.nesting_depth >= self.max_nesting_depth()
        {
            visit_mut::visit_expr_for_loop_mut(self, node);
            return;
        }
        self.nesting_depth += 1;
        self.visit_expr_mut(&mut node.expr);
        let prev_params = self.non_copy_params.clone();
        let prev_known = self.known_copy_vars.clone();
        let bound = collect_pat_idents(&node.pat);
        for name in &bound {
            self.known_copy_vars.remove(name);
        }
        self.non_copy_params.extend(bound);
        self.visit_block_mut(&mut node.body);
        if node.body.stmts.len() >= 2 {
            self.flatten_block(&mut node.body, false);
        }
        self.non_copy_params = prev_params;
        self.known_copy_vars = prev_known;
        self.nesting_depth -= 1;
    }

    fn visit_expr_loop_mut(&mut self, node: &mut ExprLoop) {
        if self.in_const_context
            || !self.active_in_scope
            || self.nesting_depth >= self.max_nesting_depth()
        {
            visit_mut::visit_expr_loop_mut(self, node);
            return;
        }
        self.nesting_depth += 1;
        visit_mut::visit_expr_loop_mut(self, node);
        if node.body.stmts.len() >= 2 {
            self.flatten_block(&mut node.body, false);
        }
        self.nesting_depth -= 1;
    }

    fn visit_expr_match_mut(&mut self, node: &mut ExprMatch) {
        if self.in_const_context
            || !self.active_in_scope
            || self.nesting_depth >= self.max_nesting_depth()
        {
            visit_mut::visit_expr_match_mut(self, node);
            return;
        }
        self.nesting_depth += 1;
        self.visit_expr_mut(&mut node.expr);
        for arm in &mut node.arms {
            let prev_params = self.non_copy_params.clone();
            let prev_known = self.known_copy_vars.clone();
            let bound = collect_pat_idents(&arm.pat);
            for name in &bound {
                self.known_copy_vars.remove(name);
            }
            self.non_copy_params.extend(bound);
            if let Some((_, guard)) = &mut arm.guard {
                self.visit_expr_mut(guard);
            }
            if let Expr::Block(arm_block) = arm.body.as_mut() {
                if arm_block.label.is_none() && !should_skip_attrs(&arm_block.attrs) {
                    self.visit_block_mut(&mut arm_block.block);
                    if arm_block.block.stmts.len() >= 2 {
                        self.flatten_block(&mut arm_block.block, false);
                    }
                } else {
                    self.visit_block_mut(&mut arm_block.block);
                }
            } else {
                self.visit_expr_mut(&mut arm.body);
            }
            self.non_copy_params = prev_params;
            self.known_copy_vars = prev_known;
        }
        self.nesting_depth -= 1;
    }

    fn visit_expr_closure_mut(&mut self, node: &mut syn::ExprClosure) {
        let prev_non_copy = self.non_copy_params.clone();
        let prev_known_copy = self.known_copy_vars.clone();
        for input in &node.inputs {
            let names = collect_pat_idents(input);
            for n in &names {
                self.known_copy_vars.remove(n);
            }
            if let Pat::Type(pt) = input {
                if is_copy_primitive_type(&pt.ty) {
                    self.known_copy_vars.extend(names);
                } else {
                    self.non_copy_params.extend(names);
                }
            } else {
                self.non_copy_params.extend(names);
            }
        }
        visit_mut::visit_expr_closure_mut(self, node);
        self.non_copy_params = prev_non_copy;
        self.known_copy_vars = prev_known_copy;
    }

    fn visit_expr_async_mut(&mut self, _node: &mut syn::ExprAsync) {
        // Do not flatten inside `async { ... }` blocks to avoid hoisting non-Send/borrowing
        // temporaries across `.await` points.
    }

    fn visit_expr_mut(&mut self, expr: &mut Expr) {
        if self.in_const_context || !self.active_in_scope {
            return;
        }
        visit_mut::visit_expr_mut(self, expr);

        let unwrap_if_paren = |cond: &mut Box<Expr>| {
            while matches!(cond.as_ref(), Expr::Paren(p) if matches!(p.expr.as_ref(), Expr::If(_)))
            {
                let prev = std::mem::replace(
                    cond.as_mut(),
                    Expr::Verbatim(proc_macro2::TokenStream::new()),
                );
                if let Expr::Paren(p) = prev {
                    *cond = p.expr;
                }
            }
        };
        match expr {
            Expr::If(eif) => unwrap_if_paren(&mut eif.cond),
            Expr::While(ew) => unwrap_if_paren(&mut ew.cond),
            _ => {}
        }

        if let Expr::Binary(bin) = expr {
            if !is_simple_bool_operand(&bin.left)
                || !is_simple_bool_operand(&bin.right)
                || expr_may_create_temp_guard(&bin.left)
            {
                return;
            }
            match bin.op {
                BinOp::And(_) => {
                    let left = &bin.left;
                    let right = &bin.right;
                    if let Ok(new_expr) = syn::parse2::<Expr>(quote! {
                        if #left { #right } else { false }
                    }) {
                        *expr = new_expr;
                    }
                }
                BinOp::Or(_) => {
                    let left = &bin.left;
                    let right = &bin.right;
                    if let Ok(new_expr) = syn::parse2::<Expr>(quote! {
                        if #left { true } else { #right }
                    }) {
                        *expr = new_expr;
                    }
                }
                _ => {}
            }
        }
    }
}
