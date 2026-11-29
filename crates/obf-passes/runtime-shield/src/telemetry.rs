use proc_macro2::{Delimiter, TokenStream, TokenTree};
use std::collections::{HashMap, HashSet};
use syn::{Attribute, Expr, Item, Stmt, UseTree};

const TRACING_EVENT_MACROS: &[&str] = &["trace", "debug", "info", "warn", "error", "event"];
const TRACING_SPAN_MACROS: &[&str] = &[
    "span",
    "trace_span",
    "debug_span",
    "info_span",
    "warn_span",
    "error_span",
];
const LOG_MACROS: &[&str] = &["trace", "debug", "info", "warn", "error", "log"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TelemetryKind {
    Event,
    Span,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct TelemetryScope {
    imported: HashMap<String, TelemetryKind>,
    shadowed: HashSet<String>,
    has_telemetry_import: bool,
    has_instrument_import: bool,
}

impl TelemetryScope {
    pub(crate) fn scan_items(items: &[Item]) -> Self {
        let mut scope = Self::default();
        scope.merge_items(items);
        scope
    }

    pub(crate) fn child_for_items(&self, items: &[Item]) -> Self {
        let mut child = Self {
            imported: HashMap::new(),
            // macro_rules! defined earlier in file are visible lexically in child mods
            shadowed: self.shadowed.clone(),
            has_telemetry_import: false,
            has_instrument_import: false,
        };
        child.merge_items(items);
        child
    }

    fn merge_items(&mut self, items: &[Item]) {
        for item in items {
            match item {
                Item::Macro(im) if im.mac.path.is_ident("macro_rules") => {
                    if let Some(ident) = &im.ident {
                        self.shadowed.insert(ident.to_string());
                    }
                }
                Item::Use(iu) => {
                    let mut prefix = Vec::new();
                    self.collect_use_tree(&iu.tree, &mut prefix);
                }
                _ => {}
            }
        }
    }

    fn collect_use_tree(&mut self, tree: &UseTree, prefix: &mut Vec<String>) {
        match tree {
            UseTree::Path(up) => {
                prefix.push(up.ident.to_string());
                self.collect_use_tree(&up.tree, prefix);
                prefix.pop();
            }
            UseTree::Name(un) => {
                let name = un.ident.to_string();
                if name == "self" {
                    return;
                }
                self.record_imported_ident(prefix, &name, &name);
            }
            UseTree::Rename(ur) => {
                let orig = ur.ident.to_string();
                let alias = ur.rename.to_string();
                if alias != "_" {
                    self.record_imported_ident(prefix, &orig, &alias);
                }
            }
            UseTree::Group(ug) => {
                for item in &ug.items {
                    self.collect_use_tree(item, prefix);
                }
            }
            UseTree::Glob(_) => {
                let root = prefix.first().map(String::as_str);
                if root == Some("tracing") {
                    self.has_telemetry_import = true;
                    self.has_instrument_import = true;
                    for &m in TRACING_EVENT_MACROS {
                        self.imported.insert(m.to_string(), TelemetryKind::Event);
                    }
                    for &m in TRACING_SPAN_MACROS {
                        self.imported.insert(m.to_string(), TelemetryKind::Span);
                    }
                } else if root == Some("log") {
                    self.has_telemetry_import = true;
                    for &m in LOG_MACROS {
                        self.imported.insert(m.to_string(), TelemetryKind::Event);
                    }
                }
            }
        }
    }

    fn record_imported_ident(&mut self, prefix: &[String], orig: &str, local_name: &str) {
        let is_super_or_self = matches!(prefix.first().map(String::as_str), Some("self" | "super"));
        if is_super_or_self {
            return;
        }
        let root = prefix.first().map(String::as_str);
        if root == Some("tracing") && orig == "instrument" {
            self.has_instrument_import = true;
        }
        if let Some(kind) = classify_crate_member(root, orig) {
            self.has_telemetry_import = true;
            self.imported.insert(local_name.to_string(), kind);
            self.shadowed.remove(local_name);
        } else {
            self.shadowed.insert(local_name.to_string());
        }
    }

    pub(crate) fn classify_macro(&self, mac: &syn::Macro) -> Option<TelemetryKind> {
        let segs: Vec<String> = mac
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if segs.is_empty() {
            return None;
        }
        if segs.len() >= 2 {
            let last = segs.last()?.as_str();
            let crate_root = segs.first().map(String::as_str);
            return classify_crate_member(crate_root, last);
        }
        let name = segs[0].as_str();
        if self.shadowed.contains(name) {
            return None;
        }
        self.imported.get(name).copied()
    }
}

fn classify_crate_member(crate_name: Option<&str>, ident: &str) -> Option<TelemetryKind> {
    match crate_name {
        Some("tracing") => {
            if TRACING_SPAN_MACROS.contains(&ident) {
                Some(TelemetryKind::Span)
            } else if TRACING_EVENT_MACROS.contains(&ident) {
                Some(TelemetryKind::Event)
            } else {
                None
            }
        }
        Some("log") if LOG_MACROS.contains(&ident) => Some(TelemetryKind::Event),
        _ => None,
    }
}

pub(crate) fn strip_instrument_attrs(attrs: &mut Vec<Attribute>, scope: &TelemetryScope) -> usize {
    let before = attrs.len();
    attrs.retain(|attr| !is_instrument_attr(attr, scope));
    before - attrs.len()
}

fn is_instrument_attr(attr: &Attribute, scope: &TelemetryScope) -> bool {
    let path = attr.path();
    if path.is_ident("instrument") {
        return scope.has_instrument_import;
    }
    let last_is_instrument = path
        .segments
        .last()
        .is_some_and(|s| s.ident == "instrument");
    let mentions_tracing = path.segments.iter().any(|s| s.ident == "tracing");
    last_is_instrument && mentions_tracing
}

pub(crate) fn is_chained_span_method(name: &str) -> bool {
    matches!(
        name,
        "entered" | "enter" | "or_current" | "record" | "record_all" | "follows_from"
    )
}

pub(crate) fn is_telemetry_span_expr(expr: &Expr, scope: &TelemetryScope) -> bool {
    match expr {
        Expr::Paren(ep) => is_telemetry_span_expr(&ep.expr, scope),
        Expr::Group(eg) => is_telemetry_span_expr(&eg.expr, scope),
        Expr::Macro(em) => scope.classify_macro(&em.mac) == Some(TelemetryKind::Span),
        Expr::MethodCall(mc) => {
            is_chained_span_method(&mc.method.to_string())
                && is_telemetry_span_expr(&mc.receiver, scope)
        }
        _ => false,
    }
}

pub(crate) fn is_macro_def_or_quote(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|s| {
        matches!(
            s.ident.to_string().as_str(),
            "macro_rules" | "macro" | "quote" | "quote_spanned"
        )
    })
}

pub(crate) fn is_unwalked_compile_time_macro(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|s| {
        matches!(
            s.ident.to_string().as_str(),
            "stringify" | "include_str" | "include_bytes" | "env" | "option_env" | "cfg"
        )
    })
}

fn is_keyword_path_head(ident: &str) -> bool {
    matches!(
        ident,
        "if" | "while"
            | "match"
            | "for"
            | "loop"
            | "return"
            | "break"
            | "yield"
            | "else"
            | "in"
            | "as"
            | "let"
            | "mut"
            | "ref"
            | "const"
            | "static"
            | "unsafe"
            | "async"
            | "move"
            | "await"
            | "true"
            | "false"
            | "fn"
            | "struct"
            | "enum"
            | "trait"
            | "impl"
            | "type"
            | "where"
            | "pub"
            | "mod"
            | "use"
    )
}

fn is_double_colon_at(tokens: &[TokenTree], idx: usize) -> bool {
    matches!(
        (tokens.get(idx), tokens.get(idx + 1)),
        (Some(TokenTree::Punct(p1)), Some(TokenTree::Punct(p2)))
            if p1.as_char() == ':'
                && p1.spacing() == proc_macro2::Spacing::Joint
                && p2.as_char() == ':'
    )
}

/// Parses `<path> ! <group>` starting at `start` in a flat token stream.
/// Returns the parsed `syn::Macro` and the index right after the group.
pub(crate) fn match_macro_invocation(
    tokens: &[TokenTree],
    start: usize,
) -> Option<(syn::Macro, usize)> {
    let mut j = start;
    let leading_colon = if is_double_colon_at(tokens, j) {
        let span = tokens[j].span();
        j += 2;
        Some(syn::token::PathSep {
            spans: [span, tokens[j - 1].span()],
        })
    } else {
        None
    };

    let mut segments = syn::punctuated::Punctuated::<syn::PathSegment, syn::token::PathSep>::new();
    loop {
        let Some(TokenTree::Ident(ident)) = tokens.get(j) else {
            return None;
        };
        if segments.is_empty()
            && leading_colon.is_none()
            && is_keyword_path_head(&ident.to_string())
        {
            // Avoid misinterpreting `if !(cond)` or `return !(x)` as a macro call when single ident
            if !is_double_colon_at(tokens, j + 1) {
                return None;
            }
        }
        segments.push_value(syn::PathSegment {
            ident: ident.clone(),
            arguments: syn::PathArguments::None,
        });
        j += 1;

        if is_double_colon_at(tokens, j) {
            segments.push_punct(syn::token::PathSep {
                spans: [tokens[j].span(), tokens[j + 1].span()],
            });
            j += 2;
        } else {
            break;
        }
    }

    let Some(TokenTree::Punct(bang)) = tokens.get(j) else {
        return None;
    };
    if bang.as_char() != '!' {
        return None;
    }
    let bang_token = syn::Token![!](bang.span());
    j += 1;

    let Some(TokenTree::Group(group)) = tokens.get(j) else {
        return None;
    };
    let delimiter = match group.delimiter() {
        Delimiter::Parenthesis => syn::MacroDelimiter::Paren(syn::token::Paren(group.span())),
        Delimiter::Brace => syn::MacroDelimiter::Brace(syn::token::Brace(group.span())),
        Delimiter::Bracket => syn::MacroDelimiter::Bracket(syn::token::Bracket(group.span())),
        Delimiter::None => return None,
    };

    let mac = syn::Macro {
        path: syn::Path {
            leading_colon,
            segments,
        },
        bang_token,
        delimiter,
        tokens: group.stream(),
    };
    Some((mac, j + 1))
}

/// Checks for `.instrument(<span_expr>)` at `start`; returns index after the call if stripped.
pub(crate) fn match_instrument_call_at(
    tokens: &[TokenTree],
    start: usize,
    scope: &TelemetryScope,
) -> Option<usize> {
    let (
        Some(TokenTree::Punct(dot)),
        Some(TokenTree::Ident(method)),
        Some(TokenTree::Group(group)),
    ) = (
        tokens.get(start),
        tokens.get(start + 1),
        tokens.get(start + 2),
    )
    else {
        return None;
    };
    if dot.as_char() != '.' || method != "instrument" || group.delimiter() != Delimiter::Parenthesis
    {
        return None;
    }
    let Ok(arg_expr) = syn::parse2::<Expr>(group.stream()) else {
        return None;
    };
    if is_telemetry_span_expr(&arg_expr, scope) {
        Some(start + 3)
    } else {
        None
    }
}

/// Consumes chained span methods (`.entered()`, `.record(...)`, ...) after a span macro,
/// returning `(next_idx, Some(closure_tokens))` if the chain terminates in `.in_scope(closure)`.
pub(crate) fn match_span_chain(
    tokens: &[TokenTree],
    mut idx: usize,
) -> (usize, Option<TokenStream>) {
    while idx + 2 < tokens.len() {
        let (
            Some(TokenTree::Punct(dot)),
            Some(TokenTree::Ident(method)),
            Some(TokenTree::Group(group)),
        ) = (tokens.get(idx), tokens.get(idx + 1), tokens.get(idx + 2))
        else {
            break;
        };
        if dot.as_char() != '.' || group.delimiter() != Delimiter::Parenthesis {
            break;
        }
        let m = method.to_string();
        if m == "in_scope" {
            return (idx + 3, Some(group.stream()));
        }
        if is_chained_span_method(&m) {
            idx += 3;
        } else {
            break;
        }
    }
    (idx, None)
}

pub(crate) fn noop_stmt() -> Option<Stmt> {
    syn::parse_str::<Stmt>("let _ = ();").ok()
}

pub(crate) fn noop_unit_expr() -> Option<Expr> {
    syn::parse_str::<Expr>("{ () }").ok()
}

fn expr_may_have_side_effect(expr: &Expr) -> bool {
    struct SideEffectFinder(bool);
    impl<'ast> syn::visit::Visit<'ast> for SideEffectFinder {
        fn visit_item(&mut self, _: &'ast syn::Item) {}
        fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
        fn visit_expr_call(&mut self, _: &'ast syn::ExprCall) {
            self.0 = true;
        }
        fn visit_expr_method_call(&mut self, _: &'ast syn::ExprMethodCall) {
            self.0 = true;
        }
        fn visit_expr_macro(&mut self, _: &'ast syn::ExprMacro) {
            self.0 = true;
        }
        fn visit_expr_assign(&mut self, _: &'ast syn::ExprAssign) {
            self.0 = true;
        }
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            if matches!(
                node.op,
                syn::BinOp::AddAssign(_)
                    | syn::BinOp::SubAssign(_)
                    | syn::BinOp::MulAssign(_)
                    | syn::BinOp::DivAssign(_)
                    | syn::BinOp::RemAssign(_)
                    | syn::BinOp::BitXorAssign(_)
                    | syn::BinOp::BitAndAssign(_)
                    | syn::BinOp::BitOrAssign(_)
                    | syn::BinOp::ShlAssign(_)
                    | syn::BinOp::ShrAssign(_)
            ) {
                self.0 = true;
            }
            syn::visit::visit_expr_binary(self, node);
        }
        fn visit_expr_await(&mut self, _: &'ast syn::ExprAwait) {
            self.0 = true;
        }
        fn visit_expr_try(&mut self, _: &'ast syn::ExprTry) {
            self.0 = true;
        }
        fn visit_expr_return(&mut self, _: &'ast syn::ExprReturn) {
            self.0 = true;
        }
        fn visit_expr_break(&mut self, _: &'ast syn::ExprBreak) {
            self.0 = true;
        }
        fn visit_expr_continue(&mut self, _: &'ast syn::ExprContinue) {
            self.0 = true;
        }
        fn visit_expr_unsafe(&mut self, _: &'ast syn::ExprUnsafe) {
            self.0 = true;
        }
        fn visit_expr_yield(&mut self, _: &'ast syn::ExprYield) {
            self.0 = true;
        }
    }
    let mut finder = SideEffectFinder(false);
    syn::visit::Visit::visit_expr(&mut finder, expr);
    finder.0
}

fn is_dotted_ident_slice(tokens: &[TokenTree]) -> bool {
    if tokens.is_empty() || tokens.len() % 2 == 0 {
        return false;
    }
    tokens.iter().enumerate().all(|(idx, tt)| {
        if idx % 2 == 0 {
            matches!(tt, TokenTree::Ident(_))
        } else {
            matches!(tt, TokenTree::Punct(p) if p.as_char() == '.')
        }
    })
}

pub(crate) fn extract_side_effecting_macro_args(mac: &syn::Macro, is_stdio: bool) -> Vec<Expr> {
    let mut segments: Vec<Vec<TokenTree>> = Vec::new();
    let mut current: Vec<TokenTree> = Vec::new();
    for tt in mac.tokens.clone() {
        if let TokenTree::Punct(ref p) = tt {
            if matches!(p.as_char(), ',' | ';') {
                if !current.is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
                continue;
            }
        }
        current.push(tt);
    }
    if !current.is_empty() {
        segments.push(current);
    }

    let mut out = Vec::new();
    for seg in segments {
        let mut slice: &[TokenTree] = &seg;
        if !is_stdio
            && slice.len() >= 3
            && matches!(&slice[0], TokenTree::Ident(_))
            && matches!(&slice[1], TokenTree::Punct(p) if p.as_char() == ':')
            && !matches!(&slice[2], TokenTree::Punct(p) if p.as_char() == ':')
        {
            slice = &slice[2..];
        } else if let Some(eq_idx) = slice.iter().enumerate().find_map(|(idx, tt)| {
            if let TokenTree::Punct(p) = tt {
                if p.as_char() == '='
                    && idx > 0
                    && is_dotted_ident_slice(&slice[..idx])
                    && !matches!(slice.get(idx + 1), Some(TokenTree::Punct(np)) if np.as_char() == '=' || np.as_char() == '>')
                {
                    return Some(idx);
                }
            }
            None
        }) {
            slice = &slice[eq_idx + 1..];
        }

        if !is_stdio {
            if let Some(TokenTree::Punct(p)) = slice.first() {
                if p.as_char() == '%' || p.as_char() == '?' {
                    slice = &slice[1..];
                }
            }
        }
        if slice.is_empty() {
            continue;
        }
        let ts: TokenStream = slice.iter().cloned().collect();
        if let Ok(expr) = syn::parse2::<Expr>(ts) {
            if expr_may_have_side_effect(&expr) {
                out.push(expr);
            }
        }
    }
    out
}

fn side_effect_preserve_tokens(side_effects: &[Expr]) -> Option<TokenStream> {
    if side_effects.is_empty() {
        return None;
    }
    let wrapped: Vec<TokenStream> = side_effects
        .iter()
        .map(|e| match e {
            Expr::Call(_)
            | Expr::MethodCall(_)
            | Expr::Macro(_)
            | Expr::Block(_)
            | Expr::If(_)
            | Expr::Match(_)
            | Expr::Loop(_)
            | Expr::While(_)
            | Expr::ForLoop(_)
            | Expr::Await(_)
            | Expr::Try(_)
            | Expr::Unsafe(_) => quote::quote!(&#e),
            _ => quote::quote!({ #e; }),
        })
        .collect();
    if wrapped.len() == 1 {
        let single = &wrapped[0];
        Some(quote::quote! { let _ = #single; })
    } else {
        Some(quote::quote! { let _ = (#(#wrapped),*); })
    }
}

pub(crate) fn collect_span_expr_side_effects(
    expr: &Expr,
    scope: &TelemetryScope,
    out: &mut Vec<Expr>,
) {
    match expr {
        Expr::Paren(ep) => collect_span_expr_side_effects(&ep.expr, scope, out),
        Expr::Group(eg) => collect_span_expr_side_effects(&eg.expr, scope, out),
        Expr::Macro(em) => {
            if scope.classify_macro(&em.mac) == Some(TelemetryKind::Span) {
                out.extend(extract_side_effecting_macro_args(&em.mac, false));
            }
        }
        Expr::MethodCall(mc) => {
            collect_span_expr_side_effects(&mc.receiver, scope, out);
            for arg in &mc.args {
                if expr_may_have_side_effect(arg) {
                    out.push(arg.clone());
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn wrap_expr_with_side_effects(expr: Expr, side_effects: &[Expr]) -> Expr {
    if let Some(tokens) = side_effect_preserve_tokens(side_effects) {
        if let Ok(wrapped) = syn::parse2::<Expr>(quote::quote!({ #tokens #expr })) {
            return wrapped;
        }
    }
    expr
}

pub(crate) fn noop_stmt_for_macro(mac: &syn::Macro, is_stdio: bool) -> Option<Stmt> {
    let side_effects = extract_side_effecting_macro_args(mac, is_stdio);
    if let Some(tokens) = side_effect_preserve_tokens(&side_effects) {
        if let Ok(stmt) = syn::parse2::<Stmt>(quote::quote!({ #tokens })) {
            return Some(stmt);
        }
    }
    noop_stmt()
}

pub(crate) fn noop_unit_expr_for_macro(mac: &syn::Macro, is_stdio: bool) -> Option<Expr> {
    let side_effects = extract_side_effecting_macro_args(mac, is_stdio);
    if let Some(tokens) = side_effect_preserve_tokens(&side_effects) {
        if let Ok(expr) = syn::parse2::<Expr>(quote::quote!({ #tokens })) {
            return Some(expr);
        }
    }
    noop_unit_expr()
}

pub(crate) fn is_telemetry_use_item(iu: &syn::ItemUse) -> bool {
    fn tree_mentions_telemetry(tree: &UseTree) -> bool {
        match tree {
            UseTree::Path(up) => {
                matches!(up.ident.to_string().as_str(), "tracing" | "log")
            }
            UseTree::Group(ug) => ug.items.iter().any(tree_mentions_telemetry),
            _ => false,
        }
    }
    tree_mentions_telemetry(&iu.tree)
}

pub(crate) fn attrs_forbid_lint(attrs: &[Attribute], targets: &[&str]) -> bool {
    obf_parser::attrs_forbid_lint(attrs, targets)
}

pub(crate) fn ensure_allow_unused_imports(attrs: &mut Vec<Attribute>, outer_forbids: bool) {
    obf_parser::ensure_allow_lint(attrs, "unused_imports", outer_forbids);
}

pub(crate) fn build_noop_span_items(struct_name: &str) -> Option<Vec<Item>> {
    let src = format!(
        r#"
#[allow(dead_code)]
#[derive(Clone, Copy)]
pub(crate) struct {struct_name};

#[allow(dead_code)]
impl {struct_name} {{
    #[inline(always)]
    pub(crate) fn enter(&self) -> Self {{ *self }}
    #[inline(always)]
    pub(crate) fn entered(&self) -> Self {{ *self }}
    #[inline(always)]
    pub(crate) fn exit(&self) {{}}
    #[inline(always)]
    pub(crate) fn in_scope<F: ::core::ops::FnOnce() -> R, R>(&self, f: F) -> R {{ f() }}
    #[inline(always)]
    pub(crate) fn record<Q: ?Sized, V>(&self, _: &Q, _: V) -> &Self {{ self }}
    #[inline(always)]
    pub(crate) fn record_all<T>(&self, _: T) -> &Self {{ self }}
    #[inline(always)]
    pub(crate) fn follows_from<T>(&self, _: T) -> &Self {{ self }}
    #[inline(always)]
    pub(crate) fn or_current(&self) -> Self {{ *self }}
    #[inline(always)]
    pub(crate) fn is_disabled(&self) -> bool {{ true }}
    #[inline(always)]
    pub(crate) fn is_none(&self) -> bool {{ true }}
    #[inline(always)]
    pub(crate) fn id(&self) -> ::core::option::Option<u64> {{ ::core::option::Option::None }}
}}
"#
    );
    syn::parse_file(&src).ok().map(|f| f.items)
}

pub(crate) fn noop_span_ref_expr(struct_name: &str, mod_depth: usize) -> Option<Expr> {
    let prefix = "super::".repeat(mod_depth);
    syn::parse_str::<Expr>(&format!("{prefix}{struct_name}")).ok()
}

pub(crate) fn ensure_allow_unused_variables(attrs: &mut Vec<Attribute>, outer_forbids: bool) {
    obf_parser::ensure_allow_lint(attrs, "unused_variables", outer_forbids);
}

pub(crate) fn inject_param_uses_for_forbid_unused(sig: &syn::Signature, block: &mut syn::Block) {
    let mut param_refs = Vec::new();
    for arg in &sig.inputs {
        match arg {
            syn::FnArg::Receiver(r) => {
                let _ = r;
            }
            syn::FnArg::Typed(pt) => {
                if let syn::Pat::Ident(pi) = pt.pat.as_ref() {
                    let s = pi.ident.to_string();
                    if !s.starts_with('_') {
                        let id = &pi.ident;
                        param_refs.push(quote::quote!(&#id));
                    }
                }
            }
        }
    }
    if param_refs.is_empty() {
        return;
    }
    if let Ok(stmt) = syn::parse2::<Stmt>(quote::quote! { let _ = (#(#param_refs),*); }) {
        block.stmts.insert(0, stmt);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        extract_side_effecting_macro_args, match_macro_invocation, TelemetryKind, TelemetryScope,
    };
    use proc_macro2::TokenTree;
    use quote::quote;

    #[test]
    fn test_telemetry_scope_alias_and_shadowing() {
        let file: syn::File = syn::parse_str(
            r#"
            use tracing::{info as log_it};
            macro_rules! warn { ($($t:tt)*) => {} }
            "#,
        )
        .unwrap();
        let scope = TelemetryScope::scan_items(&file.items);
        let mac_alias: syn::Macro = syn::parse_str("log_it!(\"hi\")").unwrap();
        let mac_implicit: syn::Macro = syn::parse_str("debug!(\"dbg\")").unwrap();
        let mac_shadowed: syn::Macro = syn::parse_str("warn!(\"local\")").unwrap();
        let mac_qual: syn::Macro = syn::parse_str("tracing::info_span!(\"sp\")").unwrap();
        assert_eq!(scope.classify_macro(&mac_alias), Some(TelemetryKind::Event));
        assert_eq!(
            scope.classify_macro(&mac_implicit),
            None,
            "unqualified `debug!` without glob or explicit import must not be stripped"
        );
        assert_eq!(scope.classify_macro(&mac_shadowed), None);
        assert_eq!(scope.classify_macro(&mac_qual), Some(TelemetryKind::Span));

        let glob_file: syn::File = syn::parse_str("use tracing::*;").unwrap();
        let glob_scope = TelemetryScope::scan_items(&glob_file.items);
        assert_eq!(
            glob_scope.classify_macro(&mac_implicit),
            Some(TelemetryKind::Event)
        );
    }

    #[test]
    fn test_match_macro_and_extract_side_effecting_args() {
        let tokens: Vec<TokenTree> = quote!(tracing::info!(k = %bump(&mut x), "msg {}", x))
            .into_iter()
            .collect();
        let (mac, next) = match_macro_invocation(&tokens, 0).expect("macro match");
        assert_eq!(next, tokens.len());
        let fx = extract_side_effecting_macro_args(&mac, false);
        assert_eq!(fx.len(), 1);
        assert_eq!(quote::quote!(#(#fx),*).to_string(), "bump (& mut x)");
    }
}
