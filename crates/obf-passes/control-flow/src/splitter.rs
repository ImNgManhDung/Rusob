use crate::mba_transition::build_mba_transition_with_names;
use obf_parser::{collect_pat_idents, extract_format_captured_idents, is_diverging_macro};
use proc_macro2::{Span, TokenStream, TokenTree};
use quote::{quote, ToTokens};
use rand::seq::SliceRandom;
use rand::Rng;
use std::collections::{HashMap, HashSet};
use syn::visit::{self, Visit};
use syn::{BinOp, Block, Expr, Ident, Local, Pat, Stmt, Type};

/// Represents a single `match` arm (`id => { ... }`) in the flattened state machine.
pub struct StateArm {
    pub id: u32,
    pub arm_tokens: TokenStream,
}

pub fn is_copy_primitive_type(ty: &Type) -> bool {
    if let Type::Path(tp) = ty {
        if tp.qself.is_none() && tp.path.segments.len() == 1 {
            let id = tp.path.segments[0].ident.to_string();
            return matches!(
                id.as_str(),
                "i8" | "i16"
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
            );
        }
    }
    false
}

struct LoopJumpDetector {
    has_jump: bool,
    has_nested_loop: bool,
}

impl<'ast> Visit<'ast> for LoopJumpDetector {
    fn visit_expr_loop(&mut self, _node: &'ast syn::ExprLoop) {
        // Do not recurse into inner loops; their `break`/`continue` targets the inner loop.
        self.has_nested_loop = true;
    }
    fn visit_expr_while(&mut self, _node: &'ast syn::ExprWhile) {
        self.has_nested_loop = true;
    }
    fn visit_expr_for_loop(&mut self, _node: &'ast syn::ExprForLoop) {
        self.has_nested_loop = true;
    }
    fn visit_expr_closure(&mut self, _node: &'ast syn::ExprClosure) {}
    fn visit_item(&mut self, _node: &'ast syn::Item) {}

    fn visit_expr(&mut self, node: &'ast Expr) {
        if matches!(node, Expr::Break(_) | Expr::Continue(_)) {
            self.has_jump = true;
        }
        visit::visit_expr(self, node);
    }
}

struct UnsafeDetector {
    has_unsafe: bool,
}

impl<'ast> Visit<'ast> for UnsafeDetector {
    fn visit_item(&mut self, _node: &'ast syn::Item) {}

    fn visit_expr_unsafe(&mut self, _node: &'ast syn::ExprUnsafe) {
        self.has_unsafe = true;
    }
}

fn expr_has_unsafe(expr: &Expr) -> bool {
    let mut det = UnsafeDetector { has_unsafe: false };
    det.visit_expr(expr);
    det.has_unsafe
}

fn stmt_has_unsafe(stmt: &Stmt) -> bool {
    let mut det = UnsafeDetector { has_unsafe: false };
    det.visit_stmt(stmt);
    det.has_unsafe
}

struct UsedIdentCollector {
    used: HashSet<String>,
}

fn collect_idents_from_token_stream(ts: TokenStream, out: &mut HashSet<String>) {
    for tt in ts {
        match tt {
            TokenTree::Ident(id) => {
                out.insert(id.to_string());
            }
            TokenTree::Literal(lit) => {
                let lit_ts: TokenStream = TokenTree::Literal(lit).into();
                if let Ok(lit_str) = syn::parse2::<syn::LitStr>(lit_ts) {
                    extract_format_captured_idents(&lit_str.value(), out);
                }
            }
            TokenTree::Group(g) => {
                collect_idents_from_token_stream(g.stream(), out);
            }
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for UsedIdentCollector {
    fn visit_ident(&mut self, node: &'ast Ident) {
        self.used.insert(node.to_string());
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        extract_format_captured_idents(&node.value(), &mut self.used);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        collect_idents_from_token_stream(node.tokens.clone(), &mut self.used);
        visit::visit_macro(self, node);
    }
}

fn collect_used_idents<T: ToTokens>(node: &T) -> HashSet<String> {
    let mut collector = UsedIdentCollector {
        used: HashSet::new(),
    };
    let ts = node.to_token_stream();
    if let Ok(expr) = syn::parse2::<Expr>(ts.clone()) {
        collector.visit_expr(&expr);
    } else if let Ok(stmt) = syn::parse2::<Stmt>(ts.clone()) {
        collector.visit_stmt(&stmt);
    } else {
        collect_idents_from_token_stream(ts, &mut collector.used);
    }
    collector.used
}

pub(crate) fn pat_binds_ident(pat: &Pat, var_name: &str) -> bool {
    let mut names = Vec::new();
    collect_pat_idents(pat, &mut names);
    names.iter().any(|n| n == var_name)
}

fn strip_parens_and_groups(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

pub(crate) fn is_known_copy_primitive_expr(expr: &Expr, known_copy_vars: &HashSet<String>) -> bool {
    match strip_parens_and_groups(expr) {
        Expr::Lit(expr_lit) => matches!(
            &expr_lit.lit,
            syn::Lit::Bool(_) | syn::Lit::Char(_) | syn::Lit::Int(_) | syn::Lit::Float(_)
        ),
        Expr::Cast(cast) => is_copy_primitive_type(&cast.ty),
        Expr::Unary(u) => is_known_copy_primitive_expr(&u.expr, known_copy_vars),
        Expr::Binary(b) => match b.op {
            BinOp::Eq(_)
            | BinOp::Ne(_)
            | BinOp::Lt(_)
            | BinOp::Le(_)
            | BinOp::Gt(_)
            | BinOp::Ge(_)
            | BinOp::And(_)
            | BinOp::Or(_) => true,
            BinOp::Add(_)
            | BinOp::Sub(_)
            | BinOp::Mul(_)
            | BinOp::Div(_)
            | BinOp::Rem(_)
            | BinOp::BitAnd(_)
            | BinOp::BitOr(_)
            | BinOp::BitXor(_)
            | BinOp::Shl(_)
            | BinOp::Shr(_) => {
                is_known_copy_primitive_expr(&b.left, known_copy_vars)
                    && is_known_copy_primitive_expr(&b.right, known_copy_vars)
            }
            _ => false,
        },
        Expr::Path(p) => {
            p.qself.is_none()
                && p.path
                    .get_ident()
                    .is_some_and(|id| known_copy_vars.contains(&id.to_string()))
        }
        _ => false,
    }
}

struct TypeSafetyVisitor {
    has_ref_or_impl_trait: bool,
    has_infer_or_elided_lt: bool,
}

impl<'ast> Visit<'ast> for TypeSafetyVisitor {
    fn visit_type_reference(&mut self, _node: &'ast syn::TypeReference) {
        self.has_ref_or_impl_trait = true;
    }

    fn visit_type_impl_trait(&mut self, _node: &'ast syn::TypeImplTrait) {
        self.has_ref_or_impl_trait = true;
    }

    fn visit_type_infer(&mut self, _node: &'ast syn::TypeInfer) {
        self.has_infer_or_elided_lt = true;
    }

    fn visit_lifetime(&mut self, node: &'ast syn::Lifetime) {
        if node.ident == "_" {
            self.has_infer_or_elided_lt = true;
        }
    }
}

fn inspect_type_for_hoist(ty: &Type) -> (bool, bool) {
    let mut v = TypeSafetyVisitor {
        has_ref_or_impl_trait: false,
        has_infer_or_elided_lt: false,
    };
    v.visit_type(ty);
    (v.has_ref_or_impl_trait, v.has_infer_or_elided_lt)
}

fn is_known_non_address_capturing_macro(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|seg| {
        matches!(
            seg.ident.to_string().as_str(),
            "format"
                | "print"
                | "println"
                | "eprint"
                | "eprintln"
                | "write"
                | "writeln"
                | "vec"
                | "assert"
                | "assert_eq"
                | "assert_ne"
                | "debug_assert"
                | "debug_assert_eq"
                | "debug_assert_ne"
                | "panic"
                | "unreachable"
                | "todo"
                | "unimplemented"
                | "matches"
                | "dbg"
                | "concat"
                | "stringify"
                | "include_str"
                | "include_bytes"
                | "env"
                | "option_env"
        )
    })
}

fn token_stream_has_ref_or_addr_of(ts: TokenStream) -> bool {
    for tt in ts {
        match tt {
            TokenTree::Punct(p) if p.as_char() == '&' => return true,
            TokenTree::Ident(id) => {
                let s = id.to_string();
                if s == "addr_of" || s == "addr_of_mut" {
                    return true;
                }
            }
            TokenTree::Group(g) if token_stream_has_ref_or_addr_of(g.stream()) => return true,
            _ => {}
        }
    }
    false
}

struct RefTargetingVarsDetector<'a> {
    vars: &'a HashSet<String>,
    found: bool,
}

impl<'ast, 'a> Visit<'ast> for RefTargetingVarsDetector<'a> {
    fn visit_item(&mut self, _node: &'ast syn::Item) {}

    fn visit_expr_reference(&mut self, node: &'ast syn::ExprReference) {
        if collect_used_idents(&node.expr)
            .iter()
            .any(|id| self.vars.contains(id))
        {
            self.found = true;
            return;
        }
        visit::visit_expr_reference(self, node);
    }

    fn visit_expr_raw_addr(&mut self, node: &'ast syn::ExprRawAddr) {
        if collect_used_idents(&node.expr)
            .iter()
            .any(|id| self.vars.contains(id))
        {
            self.found = true;
            return;
        }
        visit::visit_expr_raw_addr(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if self.found {
            return;
        }
        let mut macro_idents = HashSet::new();
        collect_idents_from_token_stream(node.tokens.clone(), &mut macro_idents);
        if macro_idents.iter().any(|id| self.vars.contains(id))
            && (!is_known_non_address_capturing_macro(node)
                || token_stream_has_ref_or_addr_of(node.tokens.clone()))
        {
            self.found = true;
        }
    }
}

struct ClosureExprDetector {
    found: bool,
}

impl<'ast> Visit<'ast> for ClosureExprDetector {
    fn visit_item(&mut self, _node: &'ast syn::Item) {}

    fn visit_expr_closure(&mut self, _node: &'ast syn::ExprClosure) {
        self.found = true;
    }
}

fn expr_has_closure(expr: &Expr) -> bool {
    let mut detector = ClosureExprDetector { found: false };
    detector.visit_expr(expr);
    detector.found
}

fn expr_has_ref_targeting_any(expr: &Expr, vars: &HashSet<String>) -> bool {
    if vars.is_empty() {
        return false;
    }
    let mut det = RefTargetingVarsDetector { vars, found: false };
    det.visit_expr(expr);
    det.found
}

fn stmt_has_ref_targeting_var(stmt: &Stmt, var_name: &str) -> bool {
    let mut vars = HashSet::with_capacity(1);
    vars.insert(var_name.to_string());
    let mut det = RefTargetingVarsDetector {
        vars: &vars,
        found: false,
    };
    det.visit_stmt(stmt);
    det.found
}

struct ClosureUsingVarDetector<'a> {
    var_name: &'a str,
    found: bool,
}

impl<'ast, 'a> Visit<'ast> for ClosureUsingVarDetector<'a> {
    fn visit_item(&mut self, _node: &'ast syn::Item) {}

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        if collect_used_idents(node).contains(self.var_name) {
            self.found = true;
            return;
        }
        visit::visit_expr_closure(self, node);
    }
}

fn stmt_has_closure_using(stmt: &Stmt, var_name: &str) -> bool {
    let mut det = ClosureUsingVarDetector {
        var_name,
        found: false,
    };
    det.visit_stmt(stmt);
    det.found
}

enum LocalAction<'a> {
    Hoist {
        ident: Ident,
        is_mut: bool,
        ty_opt: Option<Box<Type>>,
        init_ty_opt: Option<Box<Type>>,
        is_copy_prim: bool,
        init_expr: &'a Expr,
    },
    Wildcard,
    Barrier,
}

fn classify_local<'a>(
    local: &'a Local,
    known_copy_vars: &HashSet<String>,
    non_prim_hoisted: &HashSet<String>,
    all_hoisted: &HashSet<String>,
) -> LocalAction<'a> {
    let Some(init) = local.init.as_ref() else {
        return LocalAction::Barrier;
    };
    if init.diverge.is_some()
        || local.attrs.iter().any(|a| a.path().is_ident("cfg"))
        || expr_has_unsafe(&init.expr)
    {
        return LocalAction::Barrier;
    }

    let is_wild = match &local.pat {
        Pat::Wild(_) => true,
        Pat::Type(pt) => matches!(pt.pat.as_ref(), Pat::Wild(_)),
        _ => false,
    };
    if is_wild {
        return LocalAction::Wildcard;
    }

    let (pat_ident, ty_opt, init_ty_opt, is_copy_prim) = match &local.pat {
        Pat::Type(pat_ty) => {
            let Pat::Ident(pat_ident) = pat_ty.pat.as_ref() else {
                return LocalAction::Barrier;
            };
            if pat_ident.by_ref.is_some() || pat_ident.subpat.is_some() {
                return LocalAction::Barrier;
            }
            let (has_ref_or_impl, has_infer_or_lt) = inspect_type_for_hoist(&pat_ty.ty);
            if has_ref_or_impl {
                return LocalAction::Barrier;
            }
            let is_prim = is_copy_primitive_type(&pat_ty.ty);
            let ty_for_slot = if has_infer_or_lt {
                None
            } else {
                Some(pat_ty.ty.clone())
            };
            (pat_ident, ty_for_slot, Some(pat_ty.ty.clone()), is_prim)
        }
        Pat::Ident(pat_ident) => {
            if pat_ident.by_ref.is_some() || pat_ident.subpat.is_some() {
                return LocalAction::Barrier;
            }
            let is_prim = is_known_copy_primitive_expr(&init.expr, known_copy_vars);
            (pat_ident, None, None, is_prim)
        }
        _ => return LocalAction::Barrier,
    };

    if matches!(
        strip_parens_and_groups(&init.expr),
        Expr::Reference(_) | Expr::Closure(_) | Expr::RawAddr(_)
    ) || expr_has_closure(&init.expr)
    {
        return LocalAction::Barrier;
    }

    // Avoid hoisting any local (including Copy primitives like `usize` pointer-casts)
    // whose initializer takes a reference or raw address of a previously hoisted variable.
    if expr_has_ref_targeting_any(&init.expr, all_hoisted) {
        return LocalAction::Barrier;
    }

    // Avoid hoisting a non-primitive local whose initializer could borrow a previously
    // hoisted variable across state arms (e.g. `let r = s.as_str();` or `let r = id(&a);`).
    if !is_copy_prim {
        let init_used = collect_used_idents(&init.expr);
        if init_used.iter().any(|id| non_prim_hoisted.contains(id)) {
            return LocalAction::Barrier;
        }
    }

    LocalAction::Hoist {
        ident: pat_ident.ident.clone(),
        is_mut: pat_ident.mutability.is_some(),
        ty_opt,
        init_ty_opt,
        is_copy_prim,
        init_expr: &init.expr,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PlaceCtx {
    Value,
    BorrowPlace,
    AssignTarget,
}

fn is_compound_assign_op(op: &BinOp) -> bool {
    matches!(
        op,
        BinOp::AddAssign(_)
            | BinOp::SubAssign(_)
            | BinOp::MulAssign(_)
            | BinOp::DivAssign(_)
            | BinOp::RemAssign(_)
            | BinOp::BitXorAssign(_)
            | BinOp::BitAndAssign(_)
            | BinOp::BitOrAssign(_)
            | BinOp::ShlAssign(_)
            | BinOp::ShrAssign(_)
    )
}

fn is_known_stdlib_container_ty(ty: &Type) -> bool {
    let inner = match ty {
        Type::Group(g) => &g.elem,
        Type::Paren(p) => &p.elem,
        other => other,
    };
    if let Type::Path(tp) = inner {
        return tp.path.segments.last().is_some_and(|seg| {
            matches!(
                seg.ident.to_string().as_str(),
                "String"
                    | "Vec"
                    | "Option"
                    | "Result"
                    | "HashMap"
                    | "BTreeMap"
                    | "HashSet"
                    | "BTreeSet"
                    | "VecDeque"
                    | "BinaryHeap"
                    | "LinkedList"
                    | "PathBuf"
                    | "OsString"
                    | "CString"
            )
        });
    }
    false
}

fn is_known_stdlib_constructor_expr(expr: &Expr) -> bool {
    match strip_parens_and_groups(expr) {
        Expr::Lit(el) => matches!(el.lit, syn::Lit::Str(_)),
        Expr::Macro(em) => em
            .mac
            .path
            .segments
            .last()
            .is_some_and(|s| matches!(s.ident.to_string().as_str(), "vec" | "format")),
        Expr::Call(ec) => {
            if let Expr::Path(ep) = ec.func.as_ref() {
                let segs: Vec<String> = ep
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                if let Some(last) = segs.last() {
                    if matches!(last.as_str(), "Some" | "None" | "Ok" | "Err") {
                        return true;
                    }
                    if segs.len() >= 2
                        && matches!(
                            segs[segs.len() - 2].as_str(),
                            "String"
                                | "Vec"
                                | "Option"
                                | "Result"
                                | "HashMap"
                                | "BTreeMap"
                                | "HashSet"
                                | "BTreeSet"
                                | "VecDeque"
                                | "BinaryHeap"
                                | "LinkedList"
                                | "PathBuf"
                                | "OsString"
                                | "CString"
                        )
                    {
                        return true;
                    }
                }
            }
            false
        }
        Expr::MethodCall(mc) => matches!(
            mc.method.to_string().as_str(),
            "to_string" | "to_vec" | "to_path_buf"
        ),
        _ => false,
    }
}

fn is_known_stdlib_borrow_safe_type(ty: Option<&Type>, init_expr: &Expr) -> bool {
    ty.is_some_and(is_known_stdlib_container_ty) || is_known_stdlib_constructor_expr(init_expr)
}

/// Allowlist of standard-library collection/string methods known to take `&self`/`&mut self`
/// (only consulted when the local binding is known to be a stdlib container/string type).
fn is_safe_method_on_borrowed_var(method_name: &str, is_mut: bool) -> bool {
    if matches!(
        method_name,
        "len"
            | "is_empty"
            | "capacity"
            | "as_str"
            | "as_bytes"
            | "as_slice"
            | "as_ptr"
            | "chars"
            | "iter"
            | "get"
            | "first"
            | "contains"
            | "contains_key"
            | "starts_with"
            | "ends_with"
            | "find"
            | "rfind"
            | "split"
            | "trim"
            | "trim_start"
            | "trim_end"
            | "to_string"
            | "to_lowercase"
            | "to_uppercase"
            | "to_ascii_lowercase"
            | "to_ascii_uppercase"
            | "to_vec"
            | "is_some"
            | "is_none"
            | "is_ok"
            | "is_err"
            | "is_ascii"
            | "keys"
            | "values"
    ) {
        return true;
    }
    if is_mut
        && matches!(
            method_name,
            "as_mut_slice"
                | "as_mut_ptr"
                | "iter_mut"
                | "get_mut"
                | "push"
                | "push_str"
                | "pop"
                | "insert"
                | "remove"
                | "clear"
                | "truncate"
                | "extend"
                | "extend_from_slice"
                | "reserve"
                | "sort"
                | "sort_unstable"
                | "reverse"
                | "dedup"
                | "retain"
                | "swap"
                | "clone"
        )
    {
        return true;
    }
    false
}

fn check_expr_borrow_safety(
    expr: &Expr,
    var_name: &str,
    is_mut: bool,
    is_stdlib_container: bool,
    place_ctx: PlaceCtx,
) -> bool {
    match expr {
        Expr::Path(p) => {
            if p.qself.is_none() && p.path.is_ident(var_name) {
                place_ctx == PlaceCtx::BorrowPlace
            } else {
                !collect_used_idents(p).contains(var_name)
            }
        }
        Expr::Paren(p) => {
            check_expr_borrow_safety(&p.expr, var_name, is_mut, is_stdlib_container, place_ctx)
        }
        Expr::Group(g) => {
            check_expr_borrow_safety(&g.expr, var_name, is_mut, is_stdlib_container, place_ctx)
        }
        Expr::MethodCall(mc) => {
            if let Expr::Path(p) = strip_parens_and_groups(&mc.receiver) {
                if p.qself.is_none() && p.path.is_ident(var_name) {
                    let m = mc.method.to_string();
                    if !is_stdlib_container || !is_safe_method_on_borrowed_var(&m, is_mut) {
                        return false;
                    }
                }
            }
            check_expr_borrow_safety(
                &mc.receiver,
                var_name,
                is_mut,
                is_stdlib_container,
                PlaceCtx::BorrowPlace,
            ) && mc.args.iter().all(|a| {
                check_expr_borrow_safety(a, var_name, is_mut, is_stdlib_container, PlaceCtx::Value)
            })
        }
        Expr::Field(ef) => {
            let next_ctx = if matches!(place_ctx, PlaceCtx::BorrowPlace | PlaceCtx::AssignTarget) {
                PlaceCtx::BorrowPlace
            } else {
                PlaceCtx::Value
            };
            check_expr_borrow_safety(&ef.base, var_name, is_mut, is_stdlib_container, next_ctx)
        }
        Expr::Index(ei) => {
            let next_ctx = if matches!(place_ctx, PlaceCtx::BorrowPlace | PlaceCtx::AssignTarget) {
                PlaceCtx::BorrowPlace
            } else {
                PlaceCtx::Value
            };
            check_expr_borrow_safety(&ei.expr, var_name, is_mut, is_stdlib_container, next_ctx)
                && check_expr_borrow_safety(
                    &ei.index,
                    var_name,
                    is_mut,
                    is_stdlib_container,
                    PlaceCtx::Value,
                )
        }
        Expr::Assign(ea) => {
            let lhs_ctx = if is_mut {
                PlaceCtx::AssignTarget
            } else {
                PlaceCtx::Value
            };
            check_expr_borrow_safety(&ea.left, var_name, is_mut, is_stdlib_container, lhs_ctx)
                && check_expr_borrow_safety(
                    &ea.right,
                    var_name,
                    is_mut,
                    is_stdlib_container,
                    PlaceCtx::Value,
                )
        }
        Expr::Binary(eb) => {
            let lhs_ctx = if is_compound_assign_op(&eb.op) && is_mut {
                PlaceCtx::AssignTarget
            } else {
                PlaceCtx::Value
            };
            check_expr_borrow_safety(&eb.left, var_name, is_mut, is_stdlib_container, lhs_ctx)
                && check_expr_borrow_safety(
                    &eb.right,
                    var_name,
                    is_mut,
                    is_stdlib_container,
                    PlaceCtx::Value,
                )
        }
        Expr::Reference(er) => !collect_used_idents(&er.expr).contains(var_name),
        Expr::Block(eb) => eb
            .block
            .stmts
            .iter()
            .all(|s| check_stmt_borrow_safety(s, var_name, is_mut, is_stdlib_container)),
        Expr::If(eif) => {
            check_expr_borrow_safety(
                &eif.cond,
                var_name,
                is_mut,
                is_stdlib_container,
                PlaceCtx::Value,
            ) && eif
                .then_branch
                .stmts
                .iter()
                .all(|s| check_stmt_borrow_safety(s, var_name, is_mut, is_stdlib_container))
                && eif.else_branch.as_ref().is_none_or(|(_, e)| {
                    check_expr_borrow_safety(
                        e,
                        var_name,
                        is_mut,
                        is_stdlib_container,
                        PlaceCtx::Value,
                    )
                })
        }
        Expr::While(ew) => {
            check_expr_borrow_safety(
                &ew.cond,
                var_name,
                is_mut,
                is_stdlib_container,
                PlaceCtx::Value,
            ) && ew
                .body
                .stmts
                .iter()
                .all(|s| check_stmt_borrow_safety(s, var_name, is_mut, is_stdlib_container))
        }
        Expr::Loop(el) => el
            .body
            .stmts
            .iter()
            .all(|s| check_stmt_borrow_safety(s, var_name, is_mut, is_stdlib_container)),
        Expr::ForLoop(ef) => {
            !pat_binds_ident(&ef.pat, var_name)
                && check_expr_borrow_safety(
                    &ef.expr,
                    var_name,
                    is_mut,
                    is_stdlib_container,
                    PlaceCtx::Value,
                )
                && ef
                    .body
                    .stmts
                    .iter()
                    .all(|s| check_stmt_borrow_safety(s, var_name, is_mut, is_stdlib_container))
        }
        Expr::Match(em) => {
            check_expr_borrow_safety(
                &em.expr,
                var_name,
                is_mut,
                is_stdlib_container,
                PlaceCtx::Value,
            ) && em.arms.iter().all(|arm| {
                !pat_binds_ident(&arm.pat, var_name)
                    && arm.guard.as_ref().is_none_or(|(_, g)| {
                        check_expr_borrow_safety(
                            g,
                            var_name,
                            is_mut,
                            is_stdlib_container,
                            PlaceCtx::Value,
                        )
                    })
                    && check_expr_borrow_safety(
                        &arm.body,
                        var_name,
                        is_mut,
                        is_stdlib_container,
                        PlaceCtx::Value,
                    )
            })
        }
        Expr::Call(ec) => {
            check_expr_borrow_safety(
                &ec.func,
                var_name,
                is_mut,
                is_stdlib_container,
                PlaceCtx::Value,
            ) && ec.args.iter().all(|a| {
                check_expr_borrow_safety(a, var_name, is_mut, is_stdlib_container, PlaceCtx::Value)
            })
        }
        Expr::Unary(eu) => check_expr_borrow_safety(
            &eu.expr,
            var_name,
            is_mut,
            is_stdlib_container,
            PlaceCtx::Value,
        ),
        Expr::Cast(ec) => check_expr_borrow_safety(
            &ec.expr,
            var_name,
            is_mut,
            is_stdlib_container,
            PlaceCtx::Value,
        ),
        Expr::Tuple(et) => et.elems.iter().all(|e| {
            check_expr_borrow_safety(e, var_name, is_mut, is_stdlib_container, PlaceCtx::Value)
        }),
        Expr::Array(ea) => ea.elems.iter().all(|e| {
            check_expr_borrow_safety(e, var_name, is_mut, is_stdlib_container, PlaceCtx::Value)
        }),
        Expr::Repeat(er) => {
            check_expr_borrow_safety(
                &er.expr,
                var_name,
                is_mut,
                is_stdlib_container,
                PlaceCtx::Value,
            ) && check_expr_borrow_safety(
                &er.len,
                var_name,
                is_mut,
                is_stdlib_container,
                PlaceCtx::Value,
            )
        }
        Expr::Struct(es) => {
            es.fields.iter().all(|f| {
                check_expr_borrow_safety(
                    &f.expr,
                    var_name,
                    is_mut,
                    is_stdlib_container,
                    PlaceCtx::Value,
                )
            }) && es.rest.as_ref().is_none_or(|r| {
                check_expr_borrow_safety(r, var_name, is_mut, is_stdlib_container, PlaceCtx::Value)
            })
        }
        Expr::Range(er) => {
            er.start.as_ref().is_none_or(|s| {
                check_expr_borrow_safety(s, var_name, is_mut, is_stdlib_container, PlaceCtx::Value)
            }) && er.end.as_ref().is_none_or(|e| {
                check_expr_borrow_safety(e, var_name, is_mut, is_stdlib_container, PlaceCtx::Value)
            })
        }
        Expr::Let(el) => {
            !pat_binds_ident(&el.pat, var_name)
                && check_expr_borrow_safety(
                    &el.expr,
                    var_name,
                    is_mut,
                    is_stdlib_container,
                    PlaceCtx::Value,
                )
        }
        Expr::Break(eb) => eb.expr.as_ref().is_none_or(|e| {
            check_expr_borrow_safety(e, var_name, is_mut, is_stdlib_container, PlaceCtx::Value)
        }),
        Expr::Lit(_) | Expr::Continue(_) | Expr::Const(_) | Expr::Infer(_) => true,
        _ => !collect_used_idents(expr).contains(var_name),
    }
}

fn check_stmt_borrow_safety(
    stmt: &Stmt,
    var_name: &str,
    is_mut: bool,
    is_stdlib_container: bool,
) -> bool {
    match stmt {
        Stmt::Local(loc) => {
            if pat_binds_ident(&loc.pat, var_name) {
                return false;
            }
            loc.init.as_ref().is_none_or(|init| {
                check_expr_borrow_safety(
                    &init.expr,
                    var_name,
                    is_mut,
                    is_stdlib_container,
                    PlaceCtx::Value,
                ) && init.diverge.as_ref().is_none_or(|(_, d)| {
                    check_expr_borrow_safety(
                        d,
                        var_name,
                        is_mut,
                        is_stdlib_container,
                        PlaceCtx::Value,
                    )
                })
            })
        }
        Stmt::Expr(expr, _) => {
            check_expr_borrow_safety(expr, var_name, is_mut, is_stdlib_container, PlaceCtx::Value)
        }
        Stmt::Macro(mac) => !collect_used_idents(&mac.mac.tokens).contains(var_name),
        Stmt::Item(_) => false,
    }
}

fn stmt_used_idents(stmt: &Stmt) -> HashSet<String> {
    match stmt {
        Stmt::Local(loc) => loc
            .init
            .as_ref()
            .map(|init| {
                let mut used = collect_used_idents(&init.expr);
                if let Some((_, diverge)) = &init.diverge {
                    used.extend(collect_used_idents(diverge));
                }
                used
            })
            .unwrap_or_default(),
        Stmt::Expr(expr, _) => collect_used_idents(expr),
        Stmt::Macro(mac_stmt) => collect_used_idents(&mac_stmt.mac.tokens),
        Stmt::Item(_) => HashSet::new(),
    }
}

fn expr_has_outer_cfg_attr(expr: &Expr) -> bool {
    let attrs: &[syn::Attribute] = match expr {
        Expr::Array(e) => &e.attrs,
        Expr::Assign(e) => &e.attrs,
        Expr::Async(e) => &e.attrs,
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
    };
    attrs
        .iter()
        .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
}

fn stmt_has_cfg_attr(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Local(loc) => loc
            .attrs
            .iter()
            .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr")),
        Stmt::Expr(expr, _) => expr_has_outer_cfg_attr(expr),
        Stmt::Macro(mac) => mac
            .attrs
            .iter()
            .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr")),
        Stmt::Item(_) => false,
    }
}

fn compute_last_use_idx(stmts: &[Stmt], decl_idx: usize, var_name: &str) -> usize {
    let mut last = decl_idx;
    for (j, s) in stmts.iter().enumerate().skip(decl_idx + 1) {
        if stmt_used_idents(s).contains(var_name) {
            last = j;
        }
        if let Stmt::Local(loc) = s {
            if pat_binds_ident(&loc.pat, var_name) {
                break;
            }
        }
    }
    last
}

struct HoistedSlot {
    var_ident: Ident,
    var_name: String,
    slot_ident: Ident,
    is_mut: bool,
    is_copy_prim: bool,
    is_known_stdlib_container: bool,
    last_use_idx: usize,
    def_step: usize,
    is_untyped: bool,
}

fn emit_take_binding(
    var_ident: &Ident,
    slot_ident: &Ident,
    is_mut: bool,
    allow_unused_vars: bool,
    allow_unused_mut: bool,
) -> TokenStream {
    if is_mut {
        let allow_attr = if allow_unused_vars && allow_unused_mut {
            quote! { #[allow(unused_variables, unused_mut)] }
        } else if allow_unused_vars {
            quote! { #[allow(unused_variables)] }
        } else if allow_unused_mut {
            quote! { #[allow(unused_mut)] }
        } else {
            quote! {}
        };
        quote! {
            #allow_attr
            let mut #var_ident = match ::core::option::Option::take(&mut #slot_ident) {
                ::core::option::Option::Some(v) => v,
                ::core::option::Option::None => ::core::unreachable!(),
            };
        }
    } else {
        let allow_attr = if allow_unused_vars {
            quote! { #[allow(unused_variables)] }
        } else {
            quote! {}
        };
        quote! {
            #allow_attr
            let #var_ident = match ::core::option::Option::take(&mut #slot_ident) {
                ::core::option::Option::Some(v) => v,
                ::core::option::Option::None => ::core::unreachable!(),
            };
        }
    }
}

fn emit_borrow_binding(
    var_ident: &Ident,
    slot_ident: &Ident,
    is_mut: bool,
    allow_unused_vars: bool,
) -> TokenStream {
    let allow_attr = if allow_unused_vars {
        quote! { #[allow(unused_variables)] }
    } else {
        quote! {}
    };
    if is_mut {
        quote! {
            #allow_attr
            let #var_ident = match ::core::option::Option::as_mut(&mut #slot_ident) {
                ::core::option::Option::Some(v) => v,
                ::core::option::Option::None => ::core::unreachable!(),
            };
        }
    } else {
        quote! {
            #allow_attr
            let #var_ident = match ::core::option::Option::as_ref(&#slot_ident) {
                ::core::option::Option::Some(v) => v,
                ::core::option::Option::None => ::core::unreachable!(),
            };
        }
    }
}

struct FsmNames {
    state: Ident,
    shadow: Ident,
    table: Ident,
    op: Ident,
    val: Ident,
    decoy: Ident,
    slot_prefix: String,
    drop_prefix: String,
}

impl FsmNames {
    fn new(stealth: bool, rng: &mut impl Rng) -> Self {
        if !stealth {
            Self {
                state: Ident::new("__obf_state", Span::call_site()),
                shadow: Ident::new("__obf_shadow", Span::call_site()),
                table: Ident::new("__obf_table", Span::call_site()),
                op: Ident::new("__obf_op", Span::call_site()),
                val: Ident::new("__obf_val", Span::call_site()),
                decoy: Ident::new("__obf_decoy", Span::call_site()),
                slot_prefix: "__obf_slot_".to_string(),
                drop_prefix: "__obf_lifo_drop_".to_string(),
            }
        } else {
            let tag: u16 = rng.gen();
            Self {
                state: Ident::new(&format!("fsm_state_{tag:04x}"), Span::call_site()),
                shadow: Ident::new(&format!("fsm_shadow_{tag:04x}"), Span::call_site()),
                table: Ident::new(&format!("fsm_tbl_{tag:04x}"), Span::call_site()),
                op: Ident::new(&format!("fsm_op_{tag:04x}"), Span::call_site()),
                val: Ident::new(&format!("fsm_val_{tag:04x}"), Span::call_site()),
                decoy: Ident::new(&format!("fsm_decoy_{tag:04x}"), Span::call_site()),
                slot_prefix: format!("fsm_slot_{tag:04x}_"),
                drop_prefix: format!("fsm_drop_{tag:04x}_"),
            }
        }
    }
}

struct DispatchArm {
    id: u32,
    is_dead: bool,
    body: TokenStream,
}

fn generate_unique_state_ids(count: usize, rng: &mut impl Rng) -> Vec<u32> {
    let mut ids = Vec::with_capacity(count);
    let mut used = HashSet::with_capacity(count);
    while ids.len() < count {
        let candidate: u32 = rng.gen();
        if candidate >= 0x100 && candidate != u32::MAX && used.insert(candidate) {
            ids.push(candidate);
        }
    }
    ids
}

fn ty_contains_infer(ty: &syn::Type) -> bool {
    struct InferFinder(bool);
    impl<'ast> syn::visit::Visit<'ast> for InferFinder {
        fn visit_type_infer(&mut self, _: &'ast syn::TypeInfer) {
            self.0 = true;
        }
    }
    let mut finder = InferFinder(false);
    syn::visit::visit_type(&mut finder, ty);
    finder.0
}

/// Builds an opaque `true` predicate on the coupled state/shadow variables to hide transitions.
/// Wraps intermediate values in `black_box` so LLVM `-O3` cannot constant-fold away dead edges.
fn build_opaque_true_cond(names: &FsmNames, rng: &mut impl Rng) -> TokenStream {
    let variant: u8 = rng.gen_range(0..4);
    let state_id = &names.state;
    let shadow_id = &names.shadow;
    let op_id = &names.op;
    let val_id = &names.val;
    let c1: u32 = rng.gen();
    let c2: u32 = rng.gen();
    match variant {
        0 => {
            quote! {
                {
                    let #op_id: u32 = ::core::hint::black_box(#state_id ^ #shadow_id) ^ #c1;
                    ((::core::hint::black_box(#op_id | !#op_id)) ^ #c2) == (!#c2)
                }
            }
        }
        1 => {
            let mask: u32 = rng.gen::<u32>() | 0x05A5_0003u32;
            quote! {
                {
                    let #op_id: u32 = ::core::hint::black_box(#state_id.wrapping_add(#c1));
                    let #val_id: u32 = ::core::hint::black_box(#shadow_id ^ #c2);
                    ((#op_id ^ #val_id) & #mask) == ((#op_id & #mask) ^ (#val_id & #mask))
                }
            }
        }
        2 => {
            quote! {
                {
                    let #op_id: u32 = ::core::hint::black_box(#state_id ^ #c1);
                    let #val_id: u32 = ::core::hint::black_box(#shadow_id | #c2);
                    (!(#op_id & #val_id)) == ((!#op_id) | (!#val_id))
                }
            }
        }
        _ => {
            let rot: u32 = rng.gen_range(1..32);
            let c2_rotr: u32 = c2.rotate_right(rot);
            quote! {
                {
                    let #op_id: u32 =
                        ::core::hint::black_box(#state_id.wrapping_add(#shadow_id ^ #c1));
                    (#op_id.rotate_left(#rot) ^ #c2).rotate_right(#rot) == (#op_id ^ #c2_rotr)
                }
            }
        }
    }
}

/// Builds an algebraically always-false predicate anchored on `black_box` for dead branch guards.
fn build_opaque_false_cond(names: &FsmNames, rng: &mut impl Rng) -> TokenStream {
    let variant: u8 = rng.gen_range(0..3);
    let state_id = &names.state;
    let shadow_id = &names.shadow;
    let op_id = &names.op;
    let val_id = &names.val;
    let c1: u32 = rng.gen();
    let c2: u32 = rng.gen();
    let nz_const: u32 = rng.gen::<u32>() | 0x0101_0001u32;
    match variant {
        0 => {
            quote! {
                {
                    let #op_id: u32 = ::core::hint::black_box(#state_id ^ #shadow_id) ^ #c1;
                    ((::core::hint::black_box(#op_id & !#op_id)) ^ #nz_const) == 0u32
                }
            }
        }
        1 => {
            quote! {
                {
                    let #op_id: u32 = ::core::hint::black_box(#state_id | #c1);
                    let #val_id: u32 = ::core::hint::black_box(#shadow_id ^ #c2);
                    (!(#op_id & #val_id)) != ((!#op_id) | (!#val_id))
                }
            }
        }
        _ => {
            let odd1: u32 = rng.gen::<u32>() | 1u32;
            let rot: u32 = rng.gen_range(1..32);
            let c2_rotr: u32 = c2.rotate_right(rot);
            quote! {
                {
                    let #op_id: u32 =
                        ::core::hint::black_box(#state_id.wrapping_mul(#odd1) ^ #shadow_id);
                    ((#op_id.rotate_left(#rot) ^ #c2).rotate_right(#rot) ^ (#op_id ^ #c2_rotr))
                        == #nz_const
                }
            }
        }
    }
}

fn build_state_transition_stmt(
    trans_expr: TokenStream,
    dead_ids: &[u32],
    names: &FsmNames,
    rng: &mut impl Rng,
) -> TokenStream {
    let state_id = &names.state;
    let shadow_id = &names.shadow;
    let odd_s: u32 = rng.gen::<u32>() | 1u32;
    let rot_s: u32 = rng.gen_range(3..=29);
    let k_s: u32 = rng.gen();
    let shadow_update = quote! {
        #shadow_id = ::core::hint::black_box(#shadow_id.wrapping_mul(#odd_s))
            .rotate_left(#rot_s)
            ^ #k_s;
    };
    if dead_ids.is_empty() {
        return quote! {
            #shadow_update
            #state_id = #trans_expr;
        };
    }
    let dead_id = dead_ids[rng.gen_range(0..dead_ids.len())];
    let opaque_cond = build_opaque_true_cond(names, rng);
    quote! {
        if #opaque_cond {
            #shadow_update
            #state_id = #trans_expr;
        } else {
            #shadow_update
            #state_id = #dead_id;
        }
    }
}

fn build_dead_state_body(fallback_state: u32, names: &FsmNames, rng: &mut impl Rng) -> TokenStream {
    let k1: u64 = rng.gen_range(0x1000..=0xFFFF_FFFF);
    let k2: u64 = rng.gen_range(0x1000..=0xFFFF_FFFF);
    let rot: u32 = rng.gen_range(3..=29);
    let k_s: u32 = rng.gen();
    let decoy_id = &names.decoy;
    let state_id = &names.state;
    let shadow_id = &names.shadow;
    quote! {
        let mut #decoy_id: u64 = ::core::hint::black_box(#k1);
        #decoy_id = #decoy_id.rotate_left(#rot).wrapping_add(#k2);
        let _ = ::core::hint::black_box(#decoy_id);
        #shadow_id ^= #k_s;
        #state_id = #fallback_state;
    }
}

struct DispatcherSpec<'a> {
    ordered_arms: Vec<DispatchArm>,
    hoisted_decls: &'a [TokenStream],
    entry_id: u32,
    table_deltas: &'a [u32],
    use_dispatch_table: bool,
    names: &'a FsmNames,
}

fn emit_loop_dispatcher_checked(spec: DispatcherSpec<'_>, rng: &mut impl Rng) -> Option<Block> {
    let DispatcherSpec {
        ordered_arms,
        hoisted_decls,
        entry_id,
        table_deltas,
        use_dispatch_table,
        names,
    } = spec;
    let state_id = &names.state;
    let shadow_id = &names.shadow;
    let table_id = &names.table;
    let op_id = &names.op;
    let shadow_init: u32 = rng.gen();

    let table_len = table_deltas.len().max(1);
    let table_decl = if use_dispatch_table {
        if table_deltas.is_empty() {
            quote! { let #table_id: [u32; 1] = [0u32]; }
        } else {
            quote! { let #table_id: [u32; #table_len] = [#(#table_deltas),*]; }
        }
    } else {
        quote! {}
    };

    let mode: u8 = rng.gen_range(0..3);
    let dispatch_loop = match mode {
        0 => {
            // Mode 0: XOR-masked `match` to eliminate raw `#state_id` arm literals.
            let mask: u32 = rng.gen_range(0x1001_0001u32..=0xFFFF_FFFFu32);
            let match_arms: Vec<TokenStream> = ordered_arms
                .into_iter()
                .map(|arm| {
                    let masked_id = arm.id ^ mask;
                    let body = arm.body;
                    quote! {
                        #masked_id => {
                            #body
                        }
                    }
                })
                .collect();
            quote! {
                loop {
                    let #op_id: u32 = ::core::hint::black_box(#state_id) ^ #mask;
                    match #op_id {
                        #(#match_arms)*
                        _ => ::core::unreachable!(),
                    }
                }
            }
        }
        1 => {
            // Mode 1: `if / else if` cascade with per-branch masks and opaque predicates (no `match`).
            let mut chain = TokenStream::new();
            for (idx, arm) in ordered_arms.into_iter().enumerate() {
                let arm_salt: u32 = rng.gen();
                let cmp_expr = if rng.gen_bool(0.5) {
                    let target = arm.id ^ arm_salt;
                    quote! { (::core::hint::black_box(#state_id) ^ #arm_salt) == #target }
                } else {
                    let target = arm.id.wrapping_add(arm_salt);
                    quote! { ::core::hint::black_box(#state_id).wrapping_add(#arm_salt) == #target }
                };
                let cond = if arm.is_dead {
                    let false_guard = build_opaque_false_cond(names, rng);
                    quote! { (u8::from(#cmp_expr) | u8::from(#false_guard)) != 0u8 }
                } else if idx % 2 == 0 {
                    let true_guard = build_opaque_true_cond(names, rng);
                    quote! { (u8::from(#cmp_expr) & u8::from(#true_guard)) != 0u8 }
                } else {
                    cmp_expr
                };
                let body = arm.body;
                if idx == 0 {
                    chain.extend(quote! {
                        if #cond {
                            #body
                        }
                    });
                } else {
                    chain.extend(quote! {
                        else if #cond {
                            #body
                        }
                    });
                }
            }
            chain.extend(quote! {
                else {
                    ::core::unreachable!();
                }
            });
            quote! {
                loop {
                    #chain
                }
            }
        }
        _ => {
            // Mode 2: Bijective odd-affine `match` (`(state * odd_a + add_b) mod 2^32`).
            let odd_a: u32 = rng.gen::<u32>() | 3u32;
            let add_b: u32 = rng.gen();
            let affine_arms: Vec<TokenStream> = ordered_arms
                .into_iter()
                .map(|arm| {
                    let aff_id = arm.id.wrapping_mul(odd_a).wrapping_add(add_b);
                    let body = arm.body;
                    quote! {
                        #aff_id => {
                            #body
                        }
                    }
                })
                .collect();
            quote! {
                loop {
                    let #op_id: u32 = ::core::hint::black_box(#state_id)
                        .wrapping_mul(#odd_a)
                        .wrapping_add(#add_b);
                    match #op_id {
                        #(#affine_arms)*
                        _ => ::core::unreachable!(),
                    }
                }
            }
        }
    };

    let tokens = quote! {
        {
            #(#hoisted_decls)*
            #table_decl
            let mut #state_id: u32 = #entry_id;
            let mut #shadow_id: u32 = #shadow_init;
            #dispatch_loop
        }
    };
    match syn::parse2::<Block>(tokens) {
        Ok(b) => Some(b),
        Err(e) => {
            debug_assert!(false, "control-flow failed to parse emitted block: {e}");
            None
        }
    }
}

fn block_diverges_tail(block: &Block) -> bool {
    block.stmts.last().is_some_and(|stmt| match stmt {
        Stmt::Expr(e, _) => expr_is_diverging_tail(e),
        Stmt::Macro(m) => is_diverging_macro(&m.mac),
        _ => false,
    })
}

fn expr_is_diverging_tail(expr: &Expr) -> bool {
    match expr {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Macro(em) => is_diverging_macro(&em.mac),
        Expr::Loop(l) => {
            // Only consider `loop { ... }` diverging if it has no `break` inside.
            struct BreakFinder(bool);
            impl<'ast> Visit<'ast> for BreakFinder {
                fn visit_expr_break(&mut self, _: &'ast syn::ExprBreak) {
                    self.0 = true;
                }
            }
            let mut f = BreakFinder(false);
            f.visit_block(&l.body);
            !f.0
        }
        Expr::Call(call) => {
            if let Expr::Path(ep) = &*call.func {
                ep.path
                    .segments
                    .last()
                    .is_some_and(|s| matches!(s.ident.to_string().as_str(), "exit" | "abort"))
            } else {
                false
            }
        }
        Expr::If(eif) => {
            block_diverges_tail(&eif.then_branch)
                && eif
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, eb)| expr_is_diverging_tail(eb))
        }
        Expr::Block(eb) => block_diverges_tail(&eb.block),
        Expr::Paren(p) => expr_is_diverging_tail(&p.expr),
        Expr::Group(g) => expr_is_diverging_tail(&g.expr),
        Expr::Match(em) => {
            !em.arms.is_empty() && em.arms.iter().all(|a| expr_is_diverging_tail(&a.body))
        }
        _ => false,
    }
}

/// Splits a `syn::Block` into a shuffled state machine with dead-state arms and opaque fake edges.
pub fn split_block_to_state_machine(
    block: &Block,
    use_dispatch_table: bool,
    allow_whole_block_wrap: bool,
    non_copy_outer_vars: &HashSet<String>,
    is_nested_block: bool,
    rng: &mut impl Rng,
) -> Block {
    split_block_to_state_machine_with_guard(
        block,
        use_dispatch_table,
        allow_whole_block_wrap,
        non_copy_outer_vars,
        is_nested_block,
        None,
        rng,
    )
}

/// Splits a `syn::Block` into a shuffled state machine, optionally mixing `guard_path() as u32`
/// into state transitions when `runtime_shield.key_coupling` is enabled.
pub fn split_block_to_state_machine_with_guard(
    block: &Block,
    use_dispatch_table: bool,
    allow_whole_block_wrap: bool,
    non_copy_outer_vars: &HashSet<String>,
    is_nested_block: bool,
    guard_path: Option<&syn::Path>,
    rng: &mut impl Rng,
) -> Block {
    split_block_to_state_machine_with_options(
        block,
        use_dispatch_table,
        allow_whole_block_wrap,
        non_copy_outer_vars,
        is_nested_block,
        guard_path,
        false,
        rng,
    )
}

/// Splits a `syn::Block` into a shuffled state machine with optional `guard_path` key-coupling
/// and `stealth_names` (neutral `fsm_*` local identifiers instead of `__obf_*`).
#[allow(clippy::too_many_arguments)]
pub fn split_block_to_state_machine_with_options(
    block: &Block,
    use_dispatch_table: bool,
    allow_whole_block_wrap: bool,
    non_copy_outer_vars: &HashSet<String>,
    is_nested_block: bool,
    guard_path: Option<&syn::Path>,
    stealth_names: bool,
    rng: &mut impl Rng,
) -> Block {
    split_block_to_state_machine_checked(
        block,
        use_dispatch_table,
        allow_whole_block_wrap,
        non_copy_outer_vars,
        is_nested_block,
        guard_path,
        stealth_names,
        false,
        true,
        true,
        rng,
    )
    .unwrap_or_else(|| block.clone())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn split_block_to_state_machine_checked(
    block: &Block,
    use_dispatch_table: bool,
    allow_whole_block_wrap: bool,
    non_copy_outer_vars: &HashSet<String>,
    is_nested_block: bool,
    guard_path: Option<&syn::Path>,
    stealth_names: bool,
    returns_non_unit: bool,
    allow_unused_vars_attr: bool,
    allow_unused_mut_attr: bool,
    rng: &mut impl Rng,
) -> Option<Block> {
    if block.stmts.is_empty() {
        return None;
    }

    let names = FsmNames::new(stealth_names, rng);

    let mut detector = LoopJumpDetector {
        has_jump: false,
        has_nested_loop: false,
    };
    detector.visit_block(block);

    // Skip wrapping if the block contains unlabelled `break`/`continue` targeting an outer loop.
    if detector.has_jump {
        return None;
    }

    // Preserve sibling `#[cfg]` / `#[cfg_attr]` statements (including mutually exclusive tail
    // expressions) without producing illegal `break #[cfg(...)] expr` syntax.
    if block.stmts.iter().any(stmt_has_cfg_attr) {
        if !allow_whole_block_wrap || detector.has_nested_loop {
            return None;
        }
        return wrap_whole_block_with_shuffled_states(
            block,
            use_dispatch_table,
            guard_path,
            &names,
            rng,
        );
    }

    let mut hoisted_decls: Vec<TokenStream> = Vec::new();
    let mut hoisted_slots: Vec<HoistedSlot> = Vec::new();
    let mut active_by_name: HashMap<String, usize> = HashMap::new();
    let mut known_copy_vars: HashSet<String> = HashSet::new();
    let mut non_prim_hoisted: HashSet<String> = HashSet::new();
    let mut all_hoisted: HashSet<String> = HashSet::new();

    let mut step_actions: Vec<TokenStream> = Vec::new();
    let mut final_return_expr: Option<TokenStream> = None;
    let mut final_return_diverges = false;

    let total = block.stmts.len();
    for (idx, stmt) in block.stmts.iter().enumerate() {
        let used_idents = stmt_used_idents(stmt);
        let uses_non_copy_outer = used_idents
            .iter()
            .any(|id| non_copy_outer_vars.contains(id));

        let local_action = if let Stmt::Local(loc) = stmt {
            classify_local(loc, &known_copy_vars, &non_prim_hoisted, &all_hoisted)
        } else {
            LocalAction::Barrier
        };

        let mut is_barrier = match stmt {
            Stmt::Item(_) => true,
            Stmt::Local(_) => matches!(local_action, LocalAction::Barrier) || uses_non_copy_outer,
            _ => uses_non_copy_outer || stmt_has_unsafe(stmt),
        };

        let is_last = idx + 1 == total;
        let mut active_indices: Vec<usize> = active_by_name
            .values()
            .copied()
            .filter(|&slot_idx| {
                let s = &hoisted_slots[slot_idx];
                used_idents.contains(&s.var_name) && s.last_use_idx >= idx
            })
            .collect();
        active_indices.sort_unstable();

        let mut bind_prev: Vec<TokenStream> = Vec::new();
        let mut writeback_prev: Vec<TokenStream> = Vec::new();

        if !is_barrier {
            if is_last {
                // Take ALL hoisted slots (including shadowed non-Copy bindings) in exact
                // declaration order so Rust's reverse-declaration Drop order (LIFO RAII) is
                // preserved across shadowing and multi-guard scopes.
                let used_set: HashSet<usize> = active_indices.iter().copied().collect();
                for (slot_idx, s) in hoisted_slots.iter().enumerate() {
                    if used_set.contains(&slot_idx) {
                        bind_prev.push(emit_take_binding(
                            &s.var_ident,
                            &s.slot_ident,
                            s.is_mut,
                            allow_unused_vars_attr,
                            allow_unused_mut_attr,
                        ));
                    } else if !s.is_copy_prim {
                        let slot_id = &s.slot_ident;
                        let guard_id = syn::Ident::new(
                            &format!("{}{slot_idx}", names.drop_prefix),
                            proc_macro2::Span::call_site(),
                        );
                        bind_prev.push(quote! {
                            let #guard_id = #slot_id.take();
                        });
                    }
                }
            } else {
                for &slot_idx in &active_indices {
                    let s = &hoisted_slots[slot_idx];
                    let is_final_use = idx == s.last_use_idx;
                    // Only `Option::take` mid-block for Copy primitives (no Drop side-effects).
                    // For non-Copy values (e.g. MutexGuard, TempDir, File), taking mid-block
                    // would trigger premature RAII Drop before subsequent statements execute.
                    if s.is_copy_prim {
                        if stmt_has_closure_using(stmt, &s.var_name)
                            || stmt_has_ref_targeting_var(stmt, &s.var_name)
                        {
                            is_barrier = true;
                            break;
                        }
                        bind_prev.push(emit_take_binding(
                            &s.var_ident,
                            &s.slot_ident,
                            s.is_mut,
                            allow_unused_vars_attr,
                            allow_unused_mut_attr,
                        ));
                        if !is_final_use {
                            let var_id = &s.var_ident;
                            let slot_id = &s.slot_ident;
                            writeback_prev.push(quote! {
                                #slot_id = ::core::option::Option::Some(#var_id);
                            });
                        }
                    } else if !check_stmt_borrow_safety(
                        stmt,
                        &s.var_name,
                        s.is_mut,
                        s.is_known_stdlib_container,
                    ) {
                        is_barrier = true;
                        break;
                    } else {
                        bind_prev.push(emit_borrow_binding(
                            &s.var_ident,
                            &s.slot_ident,
                            s.is_mut,
                            allow_unused_vars_attr,
                        ));
                    }
                }
            }
        }

        if is_barrier {
            if idx == 0 {
                if !allow_whole_block_wrap || detector.has_nested_loop {
                    return None;
                }
                return wrap_whole_block_with_shuffled_states(
                    block,
                    use_dispatch_table,
                    guard_path,
                    &names,
                    rng,
                );
            }
            let tail_stmts = &block.stmts[idx..];
            let tail_tokens = quote! { #(#tail_stmts)* };
            // Take all hoisted slots (active tail uses AND all non-Copy slots including shadowed
            // ones) in exact declaration order to preserve LIFO RAII Drop order.
            let take_tail: Vec<TokenStream> = hoisted_slots
                .iter()
                .enumerate()
                .filter_map(|(slot_idx, s)| {
                    let is_active = active_by_name.get(&s.var_name) == Some(&slot_idx);
                    if is_active && s.last_use_idx >= idx {
                        Some(emit_take_binding(
                            &s.var_ident,
                            &s.slot_ident,
                            s.is_mut,
                            allow_unused_vars_attr,
                            allow_unused_mut_attr,
                        ))
                    } else if !s.is_copy_prim {
                        let slot_id = &s.slot_ident;
                        let guard_id = syn::Ident::new(
                            &format!("{}{slot_idx}", names.drop_prefix),
                            proc_macro2::Span::call_site(),
                        );
                        Some(quote! {
                            let #guard_id = #slot_id.take();
                        })
                    } else {
                        None
                    }
                })
                .collect();
            final_return_expr = Some(quote! {
                {
                    #(#take_tail)*
                    #tail_tokens
                }
            });
            break;
        }

        match stmt {
            Stmt::Local(_) => match local_action {
                LocalAction::Hoist {
                    ident,
                    is_mut,
                    ty_opt,
                    init_ty_opt,
                    is_copy_prim,
                    init_expr,
                } => {
                    if is_last {
                        // Never hoist the final `let` statement into an outer slot: keeping it
                        // local inside the last arm guarantees it drops BEFORE all earlier
                        // `bind_prev` guards (exact LIFO RAII Drop order).
                        step_actions.push(quote! {
                            #(#bind_prev)*
                            #stmt
                            #(#writeback_prev)*
                        });
                    } else {
                        let is_known_stdlib_container = !is_copy_prim
                            && is_known_stdlib_borrow_safe_type(
                                ty_opt.as_deref().or(init_ty_opt.as_deref()),
                                init_expr,
                            );
                        let var_name = ident.to_string();
                        let slot_idx = hoisted_slots.len();
                        let slot_name = format!("{}{slot_idx}", names.slot_prefix);
                        let slot = Ident::new(&slot_name, Span::call_site());
                        let val_ident = &names.val;

                        let is_untyped = ty_opt.as_deref().map(ty_contains_infer).unwrap_or(true);
                        if let Some(ty) = ty_opt {
                            hoisted_decls.push(quote! {
                                let mut #slot: ::core::option::Option<#ty> = ::core::option::Option::None;
                            });
                        } else {
                            hoisted_decls.push(quote! {
                                let mut #slot: ::core::option::Option<_> = ::core::option::Option::None;
                            });
                        }

                        let val_decl = match init_ty_opt {
                            Some(init_ty) => quote! {
                                let #val_ident: #init_ty = { #init_expr };
                            },
                            None => quote! {
                                let #val_ident = { #init_expr };
                            },
                        };
                        let def_step = step_actions.len();
                        step_actions.push(quote! {
                            #(#bind_prev)*
                            #val_decl
                            #(#writeback_prev)*
                            #slot = ::core::option::Option::Some(#val_ident);
                        });

                        let last_use_idx = compute_last_use_idx(&block.stmts, idx, &var_name);
                        let slot_idx = hoisted_slots.len();
                        hoisted_slots.push(HoistedSlot {
                            var_ident: ident,
                            var_name: var_name.clone(),
                            slot_ident: slot,
                            is_mut,
                            is_copy_prim,
                            is_known_stdlib_container,
                            last_use_idx,
                            def_step,
                            is_untyped,
                        });
                        active_by_name.insert(var_name.clone(), slot_idx);
                        all_hoisted.insert(var_name.clone());
                        if is_copy_prim {
                            known_copy_vars.insert(var_name);
                        } else {
                            known_copy_vars.remove(&var_name);
                            non_prim_hoisted.insert(var_name);
                        }
                    }
                }
                LocalAction::Wildcard => {
                    step_actions.push(quote! {
                        #(#bind_prev)*
                        #stmt
                        #(#writeback_prev)*
                    });
                }
                LocalAction::Barrier => unreachable!(),
            },
            Stmt::Expr(expr, None) if is_last => {
                if expr_is_diverging_tail(expr) {
                    final_return_diverges = true;
                    if bind_prev.is_empty() {
                        final_return_expr = Some(quote! { #expr; });
                    } else {
                        final_return_expr = Some(quote! {
                            {
                                #(#bind_prev)*
                                #expr;
                            }
                        });
                    }
                } else if bind_prev.is_empty() {
                    final_return_expr = Some(quote! { #expr });
                } else {
                    final_return_expr = Some(quote! {
                        {
                            #(#bind_prev)*
                            #expr
                        }
                    });
                }
            }
            Stmt::Expr(expr @ Expr::Return(_), _) if is_last => {
                final_return_diverges = true;
                if bind_prev.is_empty() {
                    final_return_expr = Some(quote! { #expr; });
                } else {
                    final_return_expr = Some(quote! {
                        {
                            #(#bind_prev)*
                            #expr;
                        }
                    });
                }
            }
            Stmt::Expr(expr @ Expr::Macro(em), _) if is_last && is_diverging_macro(&em.mac) => {
                final_return_diverges = true;
                if bind_prev.is_empty() {
                    final_return_expr = Some(quote! { #expr; });
                } else {
                    final_return_expr = Some(quote! {
                        {
                            #(#bind_prev)*
                            #expr;
                        }
                    });
                }
            }
            Stmt::Expr(expr, Some(_))
                if is_last
                    && (expr_is_diverging_tail(expr) || (!is_nested_block && returns_non_unit)) =>
            {
                final_return_diverges = true;
                if bind_prev.is_empty() {
                    final_return_expr = Some(quote! { #expr; });
                } else {
                    final_return_expr = Some(quote! {
                        {
                            #(#bind_prev)*
                            #expr;
                        }
                    });
                }
            }
            Stmt::Expr(expr, _) => {
                step_actions.push(quote! {
                    #(#bind_prev)*
                    #expr;
                    #(#writeback_prev)*
                });
            }
            Stmt::Macro(mac_stmt) => {
                let mac = &mac_stmt.mac;
                if is_last
                    && (is_diverging_macro(mac)
                        || (mac_stmt.semi_token.is_some() && !is_nested_block && returns_non_unit))
                {
                    final_return_diverges = true;
                    if bind_prev.is_empty() {
                        final_return_expr = Some(quote! { #mac; });
                    } else {
                        final_return_expr = Some(quote! {
                            {
                                #(#bind_prev)*
                                #mac;
                            }
                        });
                    }
                } else if is_last && mac_stmt.semi_token.is_none() {
                    if bind_prev.is_empty() {
                        final_return_expr = Some(quote! { #mac });
                    } else {
                        final_return_expr = Some(quote! {
                            {
                                #(#bind_prev)*
                                #mac
                            }
                        });
                    }
                } else {
                    step_actions.push(quote! {
                        #(#bind_prev)*
                        #mac;
                        #(#writeback_prev)*
                    });
                }
            }
            Stmt::Item(_) => unreachable!(),
        }
    }

    let real_state_count = step_actions.len() + 1;
    let dead_state_count = 2usize;
    let total_ids = real_state_count + dead_state_count;

    let mut id_pool = generate_unique_state_ids(total_ids, rng);
    id_pool.shuffle(rng);

    let real_ids = &id_pool[..real_state_count];
    let dead_ids = &id_pool[real_state_count..];

    let mut real_arms: Vec<DispatchArm> = Vec::with_capacity(real_state_count);
    let mut table_perm: Vec<usize> = (0..step_actions.len()).collect();
    table_perm.shuffle(rng);
    let mut table_deltas: Vec<u32> = vec![0u32; step_actions.len()];

    for (i, action) in step_actions.iter().enumerate() {
        let cur_id = real_ids[i];
        let next_id = real_ids[i + 1];
        let table_slot = table_perm[i];
        let (trans_expr, delta) = build_mba_transition_with_names(
            cur_id,
            next_id,
            use_dispatch_table,
            table_slot,
            &names.state,
            &names.table,
            guard_path,
            rng,
        );
        table_deltas[table_slot] = delta;
        let transition_stmt = build_state_transition_stmt(trans_expr, dead_ids, &names, rng);
        real_arms.push(DispatchArm {
            id: cur_id,
            is_dead: false,
            body: quote! {
                #action
                #transition_stmt
            },
        });
    }

    let exit_id = real_ids[real_state_count - 1];
    let exit_body = match final_return_expr {
        Some(ret_tokens) if final_return_diverges => ret_tokens,
        Some(ret_tokens) => quote! { break #ret_tokens; },
        None => quote! { break (); },
    };
    let exit_arm = DispatchArm {
        id: exit_id,
        is_dead: false,
        body: exit_body,
    };

    // Dependency-safe randomized topological ordering of real arms + exit arm:
    // only untyped (`Option<_>`) hoisted slots constrain their defining arm to precede any
    // subsequent arm / exit arm in source order so Rust type inference succeeds without annotations.
    let node_count = real_arms.len() + 1;
    let exit_node = real_arms.len();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); node_count];
    let mut in_deg: Vec<usize> = vec![0; node_count];
    for slot in &hoisted_slots {
        if slot.is_untyped && slot.def_step < real_arms.len() {
            for (target, deg) in in_deg
                .iter_mut()
                .enumerate()
                .take(node_count)
                .skip(slot.def_step + 1)
            {
                if !adj[slot.def_step].contains(&target) {
                    adj[slot.def_step].push(target);
                    *deg += 1;
                }
            }
        }
    }
    let _ = exit_node;
    let mut real_slots: Vec<Option<DispatchArm>> = real_arms.into_iter().map(Some).collect();
    real_slots.push(Some(exit_arm));
    let mut ready: Vec<usize> = (0..node_count).filter(|&i| in_deg[i] == 0).collect();
    let mut ordered_arms: Vec<DispatchArm> = Vec::with_capacity(total_ids);
    while !ready.is_empty() {
        let pick = rng.gen_range(0..ready.len());
        let node = ready.swap_remove(pick);
        if let Some(arm) = real_slots[node].take() {
            ordered_arms.push(arm);
        }
        for &nxt in &adj[node] {
            in_deg[nxt] -= 1;
            if in_deg[nxt] == 0 {
                ready.push(nxt);
            }
        }
    }
    for rem in real_slots.into_iter().flatten() {
        ordered_arms.push(rem);
    }

    let mut dead_arms: Vec<DispatchArm> = dead_ids
        .iter()
        .map(|&dead_id| DispatchArm {
            id: dead_id,
            is_dead: true,
            body: build_dead_state_body(real_ids[0], &names, rng),
        })
        .collect();
    dead_arms.shuffle(rng);
    for dead_arm in dead_arms {
        let insert_at = rng.gen_range(0..=ordered_arms.len());
        ordered_arms.insert(insert_at, dead_arm);
    }

    let entry_id = real_ids[0];
    emit_loop_dispatcher_checked(
        DispatcherSpec {
            ordered_arms,
            hoisted_decls: &hoisted_decls,
            entry_id,
            table_deltas: &table_deltas,
            use_dispatch_table,
            names: &names,
        },
        rng,
    )
}

fn wrap_whole_block_with_shuffled_states(
    block: &Block,
    use_dispatch_table: bool,
    guard_path: Option<&syn::Path>,
    names: &FsmNames,
    rng: &mut impl Rng,
) -> Option<Block> {
    let mut ids = generate_unique_state_ids(5, rng);
    ids.shuffle(rng);
    let (s0, s1, s2, d0, d1) = (ids[0], ids[1], ids[2], ids[3], ids[4]);

    let (trans_0_1, delta0) = build_mba_transition_with_names(
        s0,
        s1,
        use_dispatch_table,
        0,
        &names.state,
        &names.table,
        guard_path,
        rng,
    );
    let (trans_1_2, delta1) = build_mba_transition_with_names(
        s1,
        s2,
        use_dispatch_table,
        1,
        &names.state,
        &names.table,
        guard_path,
        rng,
    );
    let trans_stmt_0 = build_state_transition_stmt(trans_0_1, &[d0, d1], names, rng);
    let trans_stmt_1 = build_state_transition_stmt(trans_1_2, &[d0, d1], names, rng);
    let inner_block = block.clone();

    let exit_body = match inner_block.stmts.as_slice() {
        [Stmt::Expr(expr, None)] if !stmt_has_cfg_attr(&inner_block.stmts[0]) => {
            quote! { break #expr; }
        }
        _ => quote! { break #inner_block; },
    };

    let mut ordered_arms = vec![
        DispatchArm {
            id: s0,
            is_dead: false,
            body: trans_stmt_0,
        },
        DispatchArm {
            id: s1,
            is_dead: false,
            body: trans_stmt_1,
        },
        DispatchArm {
            id: s2,
            is_dead: false,
            body: exit_body,
        },
        DispatchArm {
            id: d0,
            is_dead: true,
            body: build_dead_state_body(s0, names, rng),
        },
        DispatchArm {
            id: d1,
            is_dead: true,
            body: build_dead_state_body(s1, names, rng),
        },
    ];
    ordered_arms.shuffle(rng);

    emit_loop_dispatcher_checked(
        DispatcherSpec {
            ordered_arms,
            hoisted_decls: &[],
            entry_id: s0,
            table_deltas: &[delta0, delta1],
            use_dispatch_table,
            names,
        },
        rng,
    )
}
