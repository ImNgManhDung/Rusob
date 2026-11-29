use proc_macro2::{Group, Ident, Punct, Spacing, TokenStream, TokenTree};
use std::collections::{HashMap, HashSet};

fn is_ident_struct_like(ident_str: &str, type_rename_map: &HashMap<String, String>) -> bool {
    if matches!(
        ident_str,
        "fn" | "struct"
            | "enum"
            | "union"
            | "trait"
            | "impl"
            | "mod"
            | "if"
            | "else"
            | "match"
            | "loop"
            | "while"
            | "for"
            | "unsafe"
            | "async"
            | "const"
            | "move"
            | "extern"
            | "macro_rules"
            | "where"
            | "in"
            | "let"
            | "return"
            | "break"
            | "continue"
            | "pub"
            | "crate"
            | "super"
            | "self"
            | "ref"
            | "mut"
            | "as"
            | "dyn"
            | "type"
            | "static"
            | "use"
            | "true"
            | "false"
    ) {
        return false;
    }
    ident_str
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_uppercase)
        || type_rename_map.contains_key(ident_str)
}

fn is_struct_brace_opener(
    tokens: &[TokenTree],
    brace_idx: usize,
    type_rename_map: &HashMap<String, String>,
) -> bool {
    if brace_idx == 0 {
        return false;
    }
    let mut path_head = match &tokens[brace_idx - 1] {
        TokenTree::Ident(prev_id) => {
            if !is_ident_struct_like(&prev_id.to_string(), type_rename_map) {
                return false;
            }
            brace_idx - 1
        }
        TokenTree::Punct(p) if p.as_char() == '>' => {
            // Reject `=>`, `->`, `>>` (match arms, return arrows, shifts).
            if brace_idx >= 2
                && matches!(
                    &tokens[brace_idx - 2],
                    TokenTree::Punct(pp) if matches!(pp.as_char(), '=' | '-' | '>')
                )
            {
                return false;
            }
            // Walk back to the matching `<` of generic args, aborting on statement/control boundaries.
            let mut depth = 0usize;
            let mut open_angle = None;
            let mut idx = brace_idx - 1;
            loop {
                match &tokens[idx] {
                    TokenTree::Punct(pp) if pp.as_char() == '>' => {
                        let is_arrow = idx > 0
                            && matches!(
                                &tokens[idx - 1],
                                TokenTree::Punct(prev_p) if matches!(prev_p.as_char(), '=' | '-')
                            );
                        if !is_arrow {
                            depth += 1;
                        }
                    }
                    TokenTree::Punct(pp) if pp.as_char() == '<' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            open_angle = Some(idx);
                            break;
                        }
                    }
                    TokenTree::Punct(pp) if pp.as_char() == ';' => return false,
                    TokenTree::Ident(kw)
                        if matches!(
                            kw.to_string().as_str(),
                            "if" | "while" | "match" | "for" | "let" | "return"
                        ) =>
                    {
                        return false;
                    }
                    _ => {}
                }
                if idx == 0 {
                    break;
                }
                idx -= 1;
            }
            let Some(open_idx) = open_angle else {
                return false;
            };
            if open_idx == 0 {
                return false;
            }
            let mut name_idx = open_idx - 1;
            if name_idx >= 1
                && matches!(&tokens[name_idx], TokenTree::Punct(pp) if pp.as_char() == ':')
                && matches!(&tokens[name_idx - 1], TokenTree::Punct(pp) if pp.as_char() == ':')
            {
                if name_idx < 2 {
                    return false;
                }
                name_idx -= 2;
            }
            match &tokens[name_idx] {
                TokenTree::Ident(type_id)
                    if is_ident_struct_like(&type_id.to_string(), type_rename_map) =>
                {
                    name_idx
                }
                _ => return false,
            }
        }
        _ => return false,
    };

    // Walk backward across leading `seg::` path components (and optional leading `::`).
    while path_head >= 2
        && matches!(&tokens[path_head - 1], TokenTree::Punct(p) if p.as_char() == ':')
        && matches!(&tokens[path_head - 2], TokenTree::Punct(p) if p.as_char() == ':')
    {
        if path_head >= 3 && matches!(&tokens[path_head - 3], TokenTree::Ident(_)) {
            path_head -= 3;
        } else {
            path_head -= 2;
            break;
        }
    }

    // Scan back to the nearest clause boundary to reject `if FLAG { ... }`, `if !FLAG { ... }`,
    // `if x == B { ... }`, `while COND { ... }`, `match TAG { ... }`, `for x in ITER { ... }`.
    let mut scan = path_head;
    while scan > 0 {
        scan -= 1;
        match &tokens[scan] {
            TokenTree::Ident(kw) => {
                let k = kw.to_string();
                if matches!(k.as_str(), "if" | "while" | "match" | "in") {
                    return false;
                }
                if matches!(k.as_str(), "let" | "return" | "break" | "else") {
                    break;
                }
            }
            TokenTree::Punct(pp) => {
                let ch = pp.as_char();
                if matches!(ch, ';' | ',') {
                    break;
                }
                if ch == '=' {
                    let prev_op = scan > 0
                        && matches!(
                            &tokens[scan - 1],
                            TokenTree::Punct(p0) if matches!(p0.as_char(), '=' | '!' | '<' | '>')
                        );
                    let next_eq = scan + 1 < path_head
                        && matches!(
                            &tokens[scan + 1],
                            TokenTree::Punct(p1) if p1.as_char() == '='
                        );
                    if !prev_op && !next_eq {
                        break;
                    }
                }
                if ch == '>'
                    && scan > 0
                    && matches!(
                        &tokens[scan - 1],
                        TokenTree::Punct(prev_p) if matches!(prev_p.as_char(), '=' | '-')
                    )
                {
                    break;
                }
            }
            TokenTree::Group(g) if g.delimiter() == proc_macro2::Delimiter::Brace => break,
            _ => {}
        }
    }
    true
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MacroTokenContext {
    TopLevel,
    StructBrace,
    Nested,
}

pub(crate) fn rewrite_token_stream(
    stream: TokenStream,
    rename_map: &HashMap<String, String>,
    type_rename_map: &HashMap<String, String>,
    field_rename_map: &HashMap<String, String>,
    inline_mod_names: &HashSet<String>,
    format_arg_idx: Option<usize>,
    ctx: MacroTokenContext,
) -> TokenStream {
    let at_macro_top_level = ctx == MacroTokenContext::TopLevel;
    let in_struct_brace = ctx == MacroTokenContext::StructBrace;
    let tokens: Vec<TokenTree> = stream.into_iter().collect();

    // Collect named format arguments (`ident = expr`) at macro top-level after `format_arg_idx`
    // so placeholders like `println!("{x}", x = val)` are never desynced from their argument names,
    // without blocking `let mut c = cargo();` or reassignments inside nested blocks/closures.
    let mut named_format_args: HashSet<String> = HashSet::new();
    if at_macro_top_level {
        if let Some(fi) = format_arg_idx {
            let mut scan_arg_idx = 0usize;
            for i in 0..tokens.len() {
                if matches!(&tokens[i], TokenTree::Punct(p) if p.as_char() == ',') {
                    scan_arg_idx += 1;
                    continue;
                }
                if scan_arg_idx <= fi {
                    continue;
                }
                let at_arg_start = i == 0
                    || matches!(&tokens[i - 1], TokenTree::Punct(p) if matches!(p.as_char(), ',' | ';'));
                let prev_is_binding_kw = i > 0
                    && matches!(&tokens[i - 1], TokenTree::Ident(kw) if kw == "let" || kw == "mut" || kw == "ref");
                if at_arg_start && !prev_is_binding_kw {
                    if let TokenTree::Ident(ident) = &tokens[i] {
                        let next_is_single_eq = i + 1 < tokens.len()
                            && matches!(&tokens[i + 1], TokenTree::Punct(p) if p.as_char() == '=')
                            && !matches!(
                                tokens.get(i + 2),
                                Some(TokenTree::Punct(p)) if matches!(p.as_char(), '=' | '>')
                            );
                        if next_is_single_eq {
                            named_format_args.insert(ident.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut out = Vec::with_capacity(tokens.len());
    let mut arg_idx = 0usize;
    for i in 0..tokens.len() {
        let prev_is_double_colon = i >= 2
            && matches!(&tokens[i - 1], TokenTree::Punct(p) if p.as_char() == ':')
            && matches!(&tokens[i - 2], TokenTree::Punct(p) if p.as_char() == ':');
        // Protect macro_rules! fragment specifiers such as `$x:expr`, `$t:ty`, `$i:ident`,
        // without blocking struct field values like `MyStruct { field: secret_var }`.
        let prev_is_macro_frag = i >= 3
            && matches!(&tokens[i - 1], TokenTree::Punct(p) if p.as_char() == ':')
            && !prev_is_double_colon
            && matches!(&tokens[i - 2], TokenTree::Ident(_))
            && matches!(&tokens[i - 3], TokenTree::Punct(p) if p.as_char() == '$');
        let prev_is_single_dot = i > 0
            && matches!(&tokens[i - 1], TokenTree::Punct(p) if p.as_char() == '.')
            && !(i >= 2 && matches!(&tokens[i - 2], TokenTree::Punct(p) if p.as_char() == '.'));
        let prev_is_dollar =
            i > 0 && matches!(&tokens[i - 1], TokenTree::Punct(p) if p.as_char() == '$');
        let prev_is_path_or_dot =
            prev_is_double_colon || prev_is_macro_frag || prev_is_single_dot || prev_is_dollar;
        let next_is_double_colon = i + 2 < tokens.len()
            && matches!(&tokens[i + 1], TokenTree::Punct(p) if p.as_char() == ':')
            && matches!(&tokens[i + 2], TokenTree::Punct(p) if p.as_char() == ':');
        let next_is_single_colon = i + 1 < tokens.len()
            && matches!(&tokens[i + 1], TokenTree::Punct(p) if p.as_char() == ':')
            && !next_is_double_colon;
        // Protect top-level named macro keyword arguments (`format!("{x}", x = val)` or
        // `info!(key = val, "msg")`), never `let mut c = ...` or nested assignments in closures/blocks.
        let at_arg_start = i == 0
            || matches!(&tokens[i - 1], TokenTree::Punct(p) if matches!(p.as_char(), ',' | ';'));
        let prev_is_binding_kw = i > 0
            && matches!(&tokens[i - 1], TokenTree::Ident(kw) if kw == "let" || kw == "mut" || kw == "ref");
        let next_is_single_eq = i + 1 < tokens.len()
            && matches!(&tokens[i + 1], TokenTree::Punct(p) if p.as_char() == '=')
            && !matches!(
                tokens.get(i + 2),
                Some(TokenTree::Punct(p)) if matches!(p.as_char(), '=' | '>')
            );
        let is_named_eq_arg = if let Some(fi) = format_arg_idx {
            at_macro_top_level
                && arg_idx > fi
                && at_arg_start
                && next_is_single_eq
                && !prev_is_binding_kw
        } else {
            at_macro_top_level && at_arg_start && next_is_single_eq && !prev_is_binding_kw
        };
        let next_is_bang = i + 1 < tokens.len()
            && matches!(&tokens[i + 1], TokenTree::Punct(p) if p.as_char() == '!');
        let next_is_lparen = matches!(
            tokens.get(i + 1),
            Some(TokenTree::Group(g)) if g.delimiter() == proc_macro2::Delimiter::Parenthesis
        );
        let mut prefix_start = i;
        while prefix_start > 0
            && matches!(
                &tokens[prefix_start - 1],
                TokenTree::Ident(kw) if kw == "mut" || kw == "ref"
            )
        {
            prefix_start -= 1;
        }
        let prefix_count = i - prefix_start;
        let at_struct_field_start = prefix_start == 0
            || matches!(&tokens[prefix_start - 1], TokenTree::Punct(p) if p.as_char() == ',');
        let next_is_comma_or_end = i + 1 == tokens.len()
            || matches!(&tokens[i + 1], TokenTree::Punct(p) if p.as_char() == ',');
        match &tokens[i] {
            TokenTree::Ident(ident)
                if prev_is_single_dot
                    && !next_is_lparen
                    && !next_is_double_colon
                    && !next_is_bang =>
            {
                let s = ident.to_string();
                if let Some(new_name) = field_rename_map.get(&s) {
                    out.push(TokenTree::Ident(Ident::new(new_name, ident.span())));
                } else {
                    out.push(TokenTree::Ident(ident.clone()));
                }
            }
            TokenTree::Ident(ident)
                if in_struct_brace
                    && prefix_count == 0
                    && at_struct_field_start
                    && next_is_single_colon
                    && !prev_is_path_or_dot =>
            {
                let s = ident.to_string();
                if let Some(new_name) = field_rename_map.get(&s) {
                    out.push(TokenTree::Ident(Ident::new(new_name, ident.span())));
                } else {
                    out.push(TokenTree::Ident(ident.clone()));
                }
            }
            TokenTree::Ident(ident)
                if in_struct_brace
                    && at_struct_field_start
                    && !next_is_single_colon
                    && !prev_is_path_or_dot
                    && !next_is_bang
                    && next_is_comma_or_end
                    && ident != "mut"
                    && ident != "ref" =>
            {
                let s = ident.to_string();
                let new_field = field_rename_map.get(&s);
                let new_var = rename_map.get(&s);
                if new_field.is_some() || new_var.is_some() {
                    let keep_len = out.len().saturating_sub(prefix_count);
                    let saved_prefixes: Vec<TokenTree> = out.drain(keep_len..).collect();
                    let field_name = new_field.map(String::as_str).unwrap_or(&s);
                    let var_name = new_var.map(String::as_str).unwrap_or(&s);
                    out.push(TokenTree::Ident(Ident::new(field_name, ident.span())));
                    out.push(TokenTree::Punct(Punct::new(':', Spacing::Alone)));
                    out.extend(saved_prefixes);
                    out.push(TokenTree::Ident(Ident::new(var_name, ident.span())));
                } else {
                    out.push(TokenTree::Ident(ident.clone()));
                }
            }
            TokenTree::Ident(ident)
                if !(in_struct_brace && (ident == "mut" || ident == "ref"))
                    && !prev_is_path_or_dot
                    && !next_is_single_colon
                    && !is_named_eq_arg
                    && !next_is_bang =>
            {
                let s = ident.to_string();
                let next_is_turbofish = next_is_double_colon
                    && matches!(
                        tokens.get(i + 3),
                        Some(TokenTree::Punct(p)) if p.as_char() == '<'
                    );
                let replacement = if next_is_double_colon && !next_is_turbofish {
                    type_rename_map.get(&s).or_else(|| {
                        inline_mod_names
                            .contains(&s)
                            .then(|| rename_map.get(&s))
                            .flatten()
                    })
                } else {
                    rename_map.get(&s).or_else(|| type_rename_map.get(&s))
                };
                if let Some(new_name) = replacement {
                    out.push(TokenTree::Ident(Ident::new(new_name, ident.span())));
                } else {
                    out.push(TokenTree::Ident(ident.clone()));
                }
            }
            TokenTree::Group(group) => {
                let child_ctx = if group.delimiter() == proc_macro2::Delimiter::Brace
                    && is_struct_brace_opener(&tokens, i, type_rename_map)
                {
                    MacroTokenContext::StructBrace
                } else {
                    MacroTokenContext::Nested
                };
                let new_stream = rewrite_token_stream(
                    group.stream(),
                    rename_map,
                    type_rename_map,
                    field_rename_map,
                    inline_mod_names,
                    None,
                    child_ctx,
                );
                out.push(TokenTree::Group(Group::new(group.delimiter(), new_stream)));
            }
            TokenTree::Literal(lit) => {
                if format_arg_idx == Some(arg_idx) {
                    if let Some(rewritten) = rewrite_format_lit(lit, rename_map, &named_format_args)
                    {
                        out.push(TokenTree::Literal(rewritten));
                    } else {
                        out.push(TokenTree::Literal(lit.clone()));
                    }
                } else {
                    out.push(TokenTree::Literal(lit.clone()));
                }
            }
            other => {
                if matches!(other, TokenTree::Punct(p) if p.as_char() == ',') {
                    arg_idx += 1;
                }
                out.push(other.clone());
            }
        }
    }
    out.into_iter().collect()
}

/// Rewrites Rust 2021+ format-string implicit captures such as `"{secret}"` or `"{secret:?}"`
/// when `secret` was renamed in `rename_map`, preserving `{{`/`}}` escapes, positional args,
/// and explicit named arguments (`x = val`).
fn rewrite_format_lit(
    lit: &proc_macro2::Literal,
    rename_map: &HashMap<String, String>,
    named_format_args: &HashSet<String>,
) -> Option<proc_macro2::Literal> {
    let raw = lit.to_string();
    if !raw.contains('{') || !raw.contains('}') {
        return None;
    }
    let parsed = syn::parse_str::<syn::LitStr>(&raw).ok()?;
    let val = parsed.value();
    let bytes = val.as_bytes();
    let mut out = String::with_capacity(val.len());
    let mut changed = false;
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                out.push_str("{{");
                i += 2;
                continue;
            }
            if let Some(rel_close) = val[i + 1..].find('}') {
                let close_brace = i + 1 + rel_close;
                let inner = &val[i + 1..close_brace];
                let (arg_part, spec_part) = match inner.find(':') {
                    Some(colon) => (&inner[..colon], Some(&inner[colon + 1..])),
                    None => (inner, None),
                };
                out.push('{');
                let is_ident = !arg_part.is_empty()
                    && (arg_part.as_bytes()[0].is_ascii_alphabetic()
                        || arg_part.as_bytes()[0] == b'_')
                    && arg_part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_');
                if is_ident && !named_format_args.contains(arg_part) {
                    if let Some(new_name) = rename_map.get(arg_part) {
                        out.push_str(new_name);
                        changed = true;
                    } else {
                        out.push_str(arg_part);
                    }
                } else {
                    out.push_str(arg_part);
                }
                if let Some(spec) = spec_part {
                    out.push(':');
                    let sb = spec.as_bytes();
                    let mut k = 0usize;
                    while k < sb.len() {
                        let prev_is_ident =
                            k > 0 && (sb[k - 1].is_ascii_alphanumeric() || sb[k - 1] == b'_');
                        if !prev_is_ident && (sb[k].is_ascii_alphabetic() || sb[k] == b'_') {
                            let mut m = k + 1;
                            while m < sb.len() && (sb[m].is_ascii_alphanumeric() || sb[m] == b'_') {
                                m += 1;
                            }
                            if sb.get(m) == Some(&b'$') {
                                let param_ident = &spec[k..m];
                                if !named_format_args.contains(param_ident) {
                                    if let Some(new_name) = rename_map.get(param_ident) {
                                        out.push_str(new_name);
                                        out.push('$');
                                        changed = true;
                                        k = m + 1;
                                        continue;
                                    }
                                }
                            }
                            out.push_str(&spec[k..m]);
                            k = m;
                        } else {
                            let ch = spec[k..].chars().next()?;
                            out.push(ch);
                            k += ch.len_utf8();
                        }
                    }
                }
                out.push('}');
                i = close_brace + 1;
                continue;
            }
            out.push('{');
            i += 1;
        } else if bytes[i] == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            out.push_str("}}");
            i += 2;
        } else {
            let ch = val[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    if !changed {
        return None;
    }
    let mut new_lit = proc_macro2::Literal::string(&out);
    new_lit.set_span(lit.span());
    Some(new_lit)
}

#[cfg(test)]
mod tests {
    use super::{rewrite_token_stream, MacroTokenContext};
    use proc_macro2::TokenStream;
    use std::collections::{HashMap, HashSet};

    #[test]
    fn test_rewrite_token_stream_struct_modifiers_fields_and_format_captures() {
        let mut rename_map = HashMap::new();
        rename_map.insert("val".to_string(), "_r_val".to_string());
        rename_map.insert("secret".to_string(), "_r_secret".to_string());

        let mut type_map = HashMap::new();
        type_map.insert("Pair".to_string(), "_T_Pair".to_string());

        let mut field_map = HashMap::new();
        field_map.insert("val".to_string(), "_f_val".to_string());

        let matches_ts: TokenStream = "p, Pair { mut val } if p.val > 0".parse().unwrap();
        let rewritten_matches = rewrite_token_stream(
            matches_ts,
            &rename_map,
            &type_map,
            &field_map,
            &HashSet::new(),
            None,
            MacroTokenContext::TopLevel,
        )
        .to_string();
        assert!(rewritten_matches.contains("_T_Pair"), "{rewritten_matches}");
        assert!(
            rewritten_matches.contains("_f_val : mut _r_val"),
            "{rewritten_matches}"
        );
        assert!(
            rewritten_matches.contains("p . _f_val"),
            "{rewritten_matches}"
        );

        let format_ts: TokenStream =
            r#""{secret} {{escaped}} {named}", named = p.val"#.parse().unwrap();
        let rewritten_format = rewrite_token_stream(
            format_ts,
            &rename_map,
            &type_map,
            &field_map,
            &HashSet::new(),
            Some(0),
            MacroTokenContext::TopLevel,
        )
        .to_string();
        assert!(
            rewritten_format.contains("{_r_secret}"),
            "{rewritten_format}"
        );
        assert!(
            rewritten_format.contains("{{escaped}}"),
            "{rewritten_format}"
        );
        assert!(rewritten_format.contains("{named}"), "{rewritten_format}");
        assert!(
            rewritten_format.contains("p . _f_val"),
            "{rewritten_format}"
        );

        let mut width_map = rename_map.clone();
        width_map.insert("width".to_string(), "_r_width".to_string());
        let width_ts: TokenStream = r#""{val:width$}""#.parse().unwrap();
        let rewritten_width = rewrite_token_stream(
            width_ts,
            &width_map,
            &type_map,
            &field_map,
            &HashSet::new(),
            Some(0),
            MacroTokenContext::TopLevel,
        )
        .to_string();
        assert!(
            rewritten_width.contains("{_r_val:_r_width$}"),
            "{rewritten_width}"
        );

        let assert_eq_ts: TokenStream = r#"secret, "{secret}", "msg={secret}""#.parse().unwrap();
        let rewritten_eq = rewrite_token_stream(
            assert_eq_ts,
            &rename_map,
            &type_map,
            &field_map,
            &HashSet::new(),
            Some(2),
            MacroTokenContext::TopLevel,
        )
        .to_string();
        assert!(
            rewritten_eq.contains("\"{secret}\"") && rewritten_eq.contains("\"msg={_r_secret}\""),
            "only the format-string slot (idx 2) in assert_eq! may rewrite format captures: {rewritten_eq}"
        );
    }

    #[test]
    fn test_rewrite_token_stream_renames_bindings_and_reassignments_inside_macro_closures() {
        let mut rename_map = HashMap::new();
        rename_map.insert("c".to_string(), "_r_cmd".to_string());
        rename_map.insert("val".to_string(), "_r_val".to_string());
        rename_map.insert("key".to_string(), "_r_key".to_string());

        let vec_ts: TokenStream = r#"[
            ("fmt", Box::new(|| {
                let mut c = cargo();
                c.args(["fmt"]);
                c = cargo();
                run(c)
            }))
        ]"#
        .parse()
        .unwrap();
        let rewritten_vec = rewrite_token_stream(
            vec_ts,
            &rename_map,
            &HashMap::new(),
            &HashMap::new(),
            &HashSet::new(),
            None,
            MacroTokenContext::TopLevel,
        )
        .to_string();
        assert!(
            rewritten_vec.contains("let mut _r_cmd = cargo () ;")
                && rewritten_vec.contains("_r_cmd . args")
                && rewritten_vec.contains("_r_cmd = cargo () ;")
                && rewritten_vec.contains("run (_r_cmd)"),
            "closure local `c` must be renamed at binding, reassignment, and uses:\n{rewritten_vec}"
        );

        let named_ts: TokenStream = r#"key = val, "ok""#.parse().unwrap();
        let rewritten_named = rewrite_token_stream(
            named_ts,
            &rename_map,
            &HashMap::new(),
            &HashMap::new(),
            &HashSet::new(),
            None,
            MacroTokenContext::TopLevel,
        )
        .to_string();
        assert!(
            rewritten_named.contains("key = _r_val"),
            "top-level named macro arg `key = val` must keep key intact while renaming value:\n{rewritten_named}"
        );
    }
}
