use obf_config::ObfConfig;
use obf_mapping::{MappingStore, SymbolKind};
use obf_parser::{has_obf_flag, SymbolTable};
use std::collections::{HashMap, HashSet};
use syn::visit::{self, Visit};
use syn::visit_mut::{self, VisitMut};
use syn::{Ident, Item, Path, UseTree};

const STEALTH_MOD_PREFIXES: &[&str] = &["unit", "seg", "part", "frame", "core", "node", "slot"];

fn deterministic_mod_name(
    seed: u64,
    rel_path: &str,
    stealth: bool,
    used: &HashSet<String>,
) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ seed;
    for &b in rel_path.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let mut salt = 0u64;
    loop {
        let mix = h ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let candidate = if stealth {
            let prefix = STEALTH_MOD_PREFIXES[(mix as usize) % STEALTH_MOD_PREFIXES.len()];
            let hex = ((mix >> 16) & 0x00FF_FFFF) as u32;
            format!("{prefix}_{hex:06x}")
        } else {
            let hex = ((mix >> 8) & 0x00FF_FFFF) as u32;
            format!("_obf_m_{hex:06x}")
        };
        if !used.contains(&candidate.to_ascii_lowercase()) {
            return candidate;
        }
        salt += 1;
    }
}

fn has_path_or_cfg_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if attr.path().is_ident("path") {
            return true;
        }
        if attr.path().is_ident("cfg_attr") {
            if let syn::Meta::List(list) = &attr.meta {
                let s = list.tokens.to_string();
                if s.contains("path") && s.contains('=') {
                    return true;
                }
            }
        }
        if attr.path().is_ident("cfg") {
            if let syn::Meta::List(list) = &attr.meta {
                return list.tokens.to_string().contains("test");
            }
        }
        false
    })
}

fn split_src_dir_and_file(rel_path: &str) -> Option<(&str, &str)> {
    let (dir, file) = rel_path.rsplit_once('/')?;
    if dir == "src" || dir.ends_with("/src") {
        Some((dir, file))
    } else {
        None
    }
}

fn child_mod_dir_for_file(src_dir: &str, rel_path: &str) -> String {
    if rel_path == format!("{src_dir}/lib.rs") || rel_path == format!("{src_dir}/main.rs") {
        return format!("{src_dir}/");
    }
    if let Some(dir) = rel_path.strip_suffix("/mod.rs") {
        return format!("{dir}/");
    }
    if let Some(stem) = rel_path.strip_suffix(".rs") {
        return format!("{stem}/");
    }
    format!("{src_dir}/")
}

fn collect_macro_idents(tokens_str: &str, all_idents: bool, out: &mut HashSet<String>) {
    let bytes = tokens_str.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &tokens_str[start..i];
            if all_idents {
                out.insert(ident.to_string());
            } else {
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j + 1 < bytes.len() && bytes[j] == b':' && bytes[j + 1] == b':' {
                    out.insert(ident.to_string());
                }
            }
        } else {
            i += 1;
        }
    }
}

struct CrateSafetyScanner<'a> {
    all_unit_paths: &'a HashSet<String>,
    mod_dir_stack: Vec<String>,
    has_untracked_external_mod_or_include: bool,
    macro_referenced_idents: HashSet<String>,
}

impl<'ast> Visit<'ast> for CrateSafetyScanner<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if node.attrs.iter().any(|attr| {
            attr.path().is_ident("path")
                || (attr.path().is_ident("cfg_attr")
                    && matches!(&attr.meta, syn::Meta::List(l) if l.tokens.to_string().contains("path") && l.tokens.to_string().contains('=')))
        }) {
            self.has_untracked_external_mod_or_include = true;
            return;
        }
        let mod_name = node.ident.to_string();
        if node.content.is_none() {
            if let Some(cur_dir) = self.mod_dir_stack.last() {
                let candidate_file = format!("{cur_dir}{mod_name}.rs");
                let candidate_mod = format!("{cur_dir}{mod_name}/mod.rs");
                if !self.all_unit_paths.contains(&candidate_file)
                    && !self.all_unit_paths.contains(&candidate_mod)
                {
                    self.has_untracked_external_mod_or_include = true;
                }
            }
        } else {
            let next_dir = match self.mod_dir_stack.last() {
                Some(cur_dir) => format!("{cur_dir}{mod_name}/"),
                None => format!("{mod_name}/"),
            };
            self.mod_dir_stack.push(next_dir);
            visit::visit_item_mod(self, node);
            self.mod_dir_stack.pop();
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if mac
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "include")
        {
            self.has_untracked_external_mod_or_include = true;
        }
        let is_macro_rules = mac.path.is_ident("macro_rules");
        let tokens_str = mac.tokens.to_string();
        collect_macro_idents(
            &tokens_str,
            is_macro_rules,
            &mut self.macro_referenced_idents,
        );
        visit::visit_macro(self, mac);
    }
}

fn extract_target_path(val: &toml::Value, crate_rel: &str, protected: &mut HashSet<String>) {
    if let Some(rel_val) = val
        .as_table()
        .and_then(|t| t.get("path"))
        .and_then(|p| p.as_str())
    {
        let normalized_raw = rel_val.trim().replace('\\', "/");
        let normalized = normalized_raw.strip_prefix("./").unwrap_or(&normalized_raw);
        if !normalized.is_empty() {
            let full_rel = if crate_rel.is_empty() {
                normalized.to_string()
            } else {
                format!("{crate_rel}/{normalized}")
            };
            protected.insert(full_rel);
        }
    }
}

/// Collects custom target file paths (`[lib]`, `[[bin]]`, `[[example]]`, `[[bench]]`, `[[test]]`)
/// declared in `<project_root>/<crate_dir>/Cargo.toml` so module obfuscation never renames them.
fn collect_cargo_toml_protected_paths(
    project_root: &std::path::Path,
    src_dir: &str,
) -> HashSet<String> {
    let mut protected = HashSet::new();
    let crate_rel = src_dir
        .strip_suffix("/src")
        .or_else(|| (src_dir == "src").then_some(""))
        .unwrap_or("");
    let manifest_path = if crate_rel.is_empty() {
        project_root.join("Cargo.toml")
    } else {
        project_root.join(crate_rel).join("Cargo.toml")
    };
    let Ok(content) = std::fs::read_to_string(&manifest_path) else {
        return protected;
    };
    let Ok(table) = toml::from_str::<toml::Table>(&content) else {
        return protected;
    };
    for sec in ["lib", "bin", "example", "bench", "test"] {
        if let Some(val) = table.get(sec) {
            match val {
                toml::Value::Array(arr) => {
                    for entry in arr {
                        extract_target_path(entry, crate_rel, &mut protected);
                    }
                }
                other => extract_target_path(other, crate_rel, &mut protected),
            }
        }
    }
    protected
}

/// Obfuscates private external `mod <name>;` declarations and their corresponding `.rs` filenames.
/// Returns `(old_rel, new_rel)` pairs for renamed modules so the caller can clean up stale/orphan files in `output`.
#[cfg(test)]
pub(crate) fn obfuscate_private_module_files(
    parsed_units: &mut [(String, syn::File, SymbolTable, ObfConfig)],
    cfg: &ObfConfig,
    mapping: &mut MappingStore,
) -> Vec<(String, String)> {
    obfuscate_private_module_files_with_root(parsed_units, cfg, mapping, None)
}

pub(crate) fn obfuscate_private_module_files_with_root(
    parsed_units: &mut [(String, syn::File, SymbolTable, ObfConfig)],
    cfg: &ObfConfig,
    mapping: &mut MappingStore,
    project_root: Option<&std::path::Path>,
) -> Vec<(String, String)> {
    if !parsed_units
        .iter()
        .any(|(_, _, _, u_cfg)| u_cfg.rename.enabled && u_cfg.rename.obfuscate_modules)
    {
        return Vec::new();
    }

    let global_keep_set: HashSet<&str> = cfg.rename.keep.iter().map(String::as_str).collect();
    let all_unit_paths: HashSet<String> = parsed_units
        .iter()
        .map(|(rel_path, ..)| rel_path.clone())
        .collect();

    // Group unit indices by crate `src` directory (e.g. "src", "crates/ui-egui/src").
    let mut by_src_dir: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, (rel_path, ..)) in parsed_units.iter().enumerate() {
        if let Some((src_dir, _)) = split_src_dir_and_file(rel_path) {
            by_src_dir.entry(src_dir.to_string()).or_default().push(idx);
        }
    }

    let mut renamed_paths = Vec::new();

    for (src_dir, indices) in by_src_dir {
        let root_indices: Vec<usize> = indices
            .iter()
            .copied()
            .filter(|&i| {
                matches!(
                    split_src_dir_and_file(&parsed_units[i].0),
                    Some((_, "lib.rs" | "main.rs"))
                )
            })
            .collect();
        if root_indices.len() != 1 {
            // Skip if no root or ambiguous dual-root (`lib.rs` + `main.rs`) in the same `src` dir.
            continue;
        }
        let root_idx = root_indices[0];

        let cargo_protected_paths = project_root
            .map(|root| collect_cargo_toml_protected_paths(root, &src_dir))
            .unwrap_or_default();

        // Collect all existing module/file stems in this `src` dir (lowercased for case-insensitive FS safety).
        let mut used_names: HashSet<String> = HashSet::new();
        let mut file_to_idx: HashMap<String, usize> = HashMap::new();
        for &i in &indices {
            if let Some((_, file_name)) = split_src_dir_and_file(&parsed_units[i].0) {
                if let Some(stem) = file_name.strip_suffix(".rs") {
                    used_names.insert(stem.to_ascii_lowercase());
                    file_to_idx.insert(stem.to_string(), i);
                }
            }
        }

        let submod_prefix = format!("{src_dir}/");

        // Scan all files in this crate `src` dir for untracked external modules (e.g. excluded
        // `#[cfg(test)] mod tests;`), `#[path = "..."]`, `include!(...)`, or macro path references.
        let mut safety = CrateSafetyScanner {
            all_unit_paths: &all_unit_paths,
            mod_dir_stack: Vec::new(),
            has_untracked_external_mod_or_include: false,
            macro_referenced_idents: HashSet::new(),
        };
        for (rel_path, ast, ..) in parsed_units.iter() {
            if !rel_path.starts_with(&submod_prefix) {
                continue;
            }
            safety
                .mod_dir_stack
                .push(child_mod_dir_for_file(&src_dir, rel_path));
            safety.visit_file(ast);
            safety.mod_dir_stack.pop();
        }
        if safety.has_untracked_external_mod_or_include {
            continue;
        }

        let mut mod_renames: HashMap<String, String> = HashMap::new();
        let mut pending_renames: Vec<(usize, usize, String, String, String, usize)> = Vec::new();

        for (item_idx, item) in parsed_units[root_idx].1.items.iter().enumerate() {
            let Item::Mod(m) = item else {
                continue;
            };
            if m.content.is_some()
                || !matches!(m.vis, syn::Visibility::Inherited)
                || has_obf_flag(&m.attrs, "skip")
                || has_path_or_cfg_test_attr(&m.attrs)
            {
                continue;
            }
            let old_name = m.ident.to_string();
            if global_keep_set.contains(old_name.as_str())
                || safety.macro_referenced_idents.contains(&old_name)
            {
                continue;
            }
            let Some(&target_idx) = file_to_idx.get(&old_name) else {
                continue;
            };
            let target_cfg = &parsed_units[target_idx].3;
            if !target_cfg.rename.enabled
                || !target_cfg.rename.obfuscate_modules
                || target_cfg.rename.keep.iter().any(|k| k == &old_name)
            {
                continue;
            }
            // Skip if `<src_dir>/<old_name>/...` exists (module has nested external submodules).
            let nested_dir_prefix = format!("{submod_prefix}{old_name}/");
            if parsed_units
                .iter()
                .any(|(rp, ..)| rp.starts_with(&nested_dir_prefix))
            {
                continue;
            }

            let old_rel = parsed_units[target_idx].0.clone();
            if cargo_protected_paths.contains(&old_rel) {
                continue;
            }
            let new_name = deterministic_mod_name(
                target_cfg.general.seed,
                &old_rel,
                target_cfg.rename.stealth_names,
                &used_names,
            );
            used_names.insert(new_name.to_ascii_lowercase());
            pending_renames.push((
                item_idx,
                target_idx,
                old_name,
                new_name,
                old_rel,
                m.ident.span().start().line,
            ));
        }

        for (item_idx, target_idx, old_name, new_name, old_rel, line) in pending_renames {
            if let Item::Mod(m) = &mut parsed_units[root_idx].1.items[item_idx] {
                m.ident = Ident::new(&new_name, m.ident.span());
            }
            let new_rel = format!("{src_dir}/{new_name}.rs");
            renamed_paths.push((old_rel.clone(), new_rel.clone()));
            parsed_units[target_idx].0 = new_rel.clone();
            mapping.remap_file_path(&old_rel, &new_rel);

            mapping.record(
                old_name.clone(),
                new_name.clone(),
                SymbolKind::Mod,
                new_rel,
                line,
            );
            mod_renames.insert(old_name, new_name);
        }

        if mod_renames.is_empty() {
            continue;
        }

        let bin_prefix = format!("{submod_prefix}bin/");
        for (i, (rel_path, ast, ..)) in parsed_units.iter_mut().enumerate() {
            if !rel_path.starts_with(&submod_prefix) || rel_path.starts_with(&bin_prefix) {
                continue;
            }
            let initial_depth = if i == root_idx {
                0
            } else {
                // Count directory depth under `src_dir/` (e.g. `src/a.rs` => depth 1, `src/a/b.rs` => depth 2).
                let rel_under_src = rel_path.strip_prefix(&submod_prefix).unwrap_or(rel_path);
                let slashes = rel_under_src.matches('/').count();
                if rel_under_src.ends_with("/mod.rs") {
                    slashes
                } else {
                    slashes + 1
                }
            };
            let mut rewriter = ModPathRewriter {
                renames: &mod_renames,
                mod_depth: initial_depth,
                imported_mod_scopes: Vec::new(),
                shadowed_scopes: Vec::new(),
            };
            rewriter.visit_file_mut(ast);
        }
    }

    renamed_paths
}

struct ModPathRewriter<'a> {
    renames: &'a HashMap<String, String>,
    mod_depth: usize,
    imported_mod_scopes: Vec<HashSet<String>>,
    shadowed_scopes: Vec<HashSet<String>>,
}

impl<'a> ModPathRewriter<'a> {
    fn maybe_replace(&self, ident: &mut Ident) {
        let key = ident.to_string();
        if let Some(new_name) = self.renames.get(&key) {
            *ident = Ident::new(new_name, ident.span());
        }
    }

    fn is_imported_mod(&self, name: &str) -> bool {
        self.imported_mod_scopes
            .last()
            .is_some_and(|s| s.contains(name))
    }

    fn is_shadowed(&self, name: &str) -> bool {
        self.shadowed_scopes
            .last()
            .is_some_and(|s| s.contains(name))
    }

    fn collect_use_mod_imports_and_shadows(
        &mut self,
        tree: &UseTree,
        parent_seg: Option<(&str, bool)>,
        at_crate_root: bool,
        depth_from_root: usize,
        in_block: bool,
    ) {
        match tree {
            UseTree::Path(up) => {
                let seg = up.ident.to_string();
                if seg == "crate" {
                    self.collect_use_mod_imports_and_shadows(&up.tree, None, true, 0, in_block);
                } else if seg == "super" {
                    let parent_depth = depth_from_root.saturating_sub(1);
                    self.collect_use_mod_imports_and_shadows(
                        &up.tree,
                        None,
                        depth_from_root == 1,
                        parent_depth,
                        in_block,
                    );
                } else if seg == "self" {
                    self.collect_use_mod_imports_and_shadows(
                        &up.tree,
                        None,
                        depth_from_root == 0,
                        depth_from_root,
                        in_block,
                    );
                } else {
                    self.collect_use_mod_imports_and_shadows(
                        &up.tree,
                        Some((seg.as_str(), at_crate_root)),
                        false,
                        depth_from_root + 1,
                        in_block,
                    );
                }
            }
            UseTree::Name(un) => {
                let name = un.ident.to_string();
                if name == "self" {
                    if let Some((p_name, p_at_root)) = parent_seg {
                        if p_at_root && self.renames.contains_key(p_name) {
                            if let Some(top) = self.imported_mod_scopes.last_mut() {
                                top.insert(p_name.to_string());
                            }
                        } else if self.mod_depth > 0 || in_block {
                            if let Some(top) = self.shadowed_scopes.last_mut() {
                                top.insert(p_name.to_string());
                            }
                        }
                    }
                } else if at_crate_root && self.renames.contains_key(&name) {
                    if let Some(top) = self.imported_mod_scopes.last_mut() {
                        top.insert(name);
                    }
                } else if self.mod_depth > 0 || in_block {
                    if let Some(top) = self.shadowed_scopes.last_mut() {
                        top.insert(name);
                    }
                }
            }
            UseTree::Rename(ur) => {
                let alias = ur.rename.to_string();
                if self.mod_depth > 0 || in_block {
                    if let Some(top) = self.shadowed_scopes.last_mut() {
                        top.insert(alias);
                    }
                }
            }
            UseTree::Group(ug) => {
                for item in &ug.items {
                    self.collect_use_mod_imports_and_shadows(
                        item,
                        parent_seg,
                        at_crate_root,
                        depth_from_root,
                        in_block,
                    );
                }
            }
            UseTree::Glob(_) => {
                // `use crate::*;` or `use super::*;` (from depth 1) brings every crate-root
                // module into scope, so sibling references like `extrude::draw(...)` must be rewritten.
                if at_crate_root {
                    if let Some(top) = self.imported_mod_scopes.last_mut() {
                        for mod_name in self.renames.keys() {
                            top.insert(mod_name.clone());
                        }
                    }
                }
            }
        }
    }

    fn prescan_items_scope<'i>(
        &mut self,
        items: impl Iterator<Item = &'i Item>,
        at_crate_root: bool,
        in_block: bool,
    ) {
        for item in items {
            match item {
                Item::Use(u) if u.leading_colon.is_none() => {
                    self.collect_use_mod_imports_and_shadows(
                        &u.tree,
                        None,
                        self.mod_depth == 0,
                        self.mod_depth,
                        in_block,
                    );
                }
                Item::Struct(s) => {
                    if let Some(top) = self.shadowed_scopes.last_mut() {
                        top.insert(s.ident.to_string());
                    }
                }
                Item::Enum(e) => {
                    if let Some(top) = self.shadowed_scopes.last_mut() {
                        top.insert(e.ident.to_string());
                    }
                }
                Item::Union(u) => {
                    if let Some(top) = self.shadowed_scopes.last_mut() {
                        top.insert(u.ident.to_string());
                    }
                }
                Item::Type(t) => {
                    if let Some(top) = self.shadowed_scopes.last_mut() {
                        top.insert(t.ident.to_string());
                    }
                }
                Item::Trait(t) => {
                    if let Some(top) = self.shadowed_scopes.last_mut() {
                        top.insert(t.ident.to_string());
                    }
                }
                Item::Mod(m) if !at_crate_root => {
                    if let Some(top) = self.shadowed_scopes.last_mut() {
                        top.insert(m.ident.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    fn rewrite_use_tree(&self, tree: &mut UseTree, at_crate_root: bool, depth_from_root: usize) {
        match tree {
            UseTree::Path(up) => {
                let seg = up.ident.to_string();
                if seg == "crate" {
                    self.rewrite_use_tree(&mut up.tree, true, 0);
                } else if seg == "super" {
                    let parent_depth = depth_from_root.saturating_sub(1);
                    self.rewrite_use_tree(&mut up.tree, depth_from_root == 1, parent_depth);
                } else if seg == "self" {
                    self.rewrite_use_tree(&mut up.tree, depth_from_root == 0, depth_from_root);
                } else {
                    if at_crate_root {
                        self.maybe_replace(&mut up.ident);
                    }
                    self.rewrite_use_tree(&mut up.tree, false, depth_from_root + 1);
                }
            }
            UseTree::Name(un) => {
                if at_crate_root {
                    self.maybe_replace(&mut un.ident);
                }
            }
            UseTree::Rename(ur) => {
                if at_crate_root {
                    self.maybe_replace(&mut ur.ident);
                }
            }
            UseTree::Group(ug) => {
                for item in &mut ug.items {
                    self.rewrite_use_tree(item, at_crate_root, depth_from_root);
                }
            }
            UseTree::Glob(_) => {}
        }
    }

    fn rewrite_attr_path_str(&self, val: &str) -> Option<String> {
        let mut segs: Vec<&str> = val.split("::").collect();
        if segs.len() < 2 {
            return None;
        }
        if !segs.iter().all(|s| {
            !s.is_empty()
                && (s.as_bytes()[0].is_ascii_alphabetic() || s.as_bytes()[0] == b'_')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }) {
            return None;
        }
        let target_idx = match segs[0] {
            "crate" => Some(1usize),
            "self" if self.mod_depth == 0 => Some(1usize),
            "super" => {
                let super_count = segs.iter().take_while(|&&s| s == "super").count();
                if super_count == self.mod_depth && segs.len() > super_count {
                    Some(super_count)
                } else {
                    None
                }
            }
            _ => None,
        }?;
        let new_name = self.renames.get(segs[target_idx])?;
        segs[target_idx] = new_name.as_str();
        Some(segs.join("::"))
    }

    fn rewrite_attr_tokens(
        &self,
        stream: proc_macro2::TokenStream,
    ) -> (proc_macro2::TokenStream, bool) {
        let mut out = Vec::new();
        let mut changed = false;
        for tt in stream {
            match tt {
                proc_macro2::TokenTree::Literal(lit) => {
                    let single = proc_macro2::TokenStream::from(proc_macro2::TokenTree::Literal(
                        lit.clone(),
                    ));
                    if let Ok(lit_str) = syn::parse2::<syn::LitStr>(single) {
                        if let Some(new_val) = self.rewrite_attr_path_str(&lit_str.value()) {
                            let mut new_lit = proc_macro2::Literal::string(&new_val);
                            new_lit.set_span(lit.span());
                            out.push(proc_macro2::TokenTree::Literal(new_lit));
                            changed = true;
                            continue;
                        }
                    }
                    out.push(proc_macro2::TokenTree::Literal(lit));
                }
                proc_macro2::TokenTree::Group(g) => {
                    let (inner, inner_changed) = self.rewrite_attr_tokens(g.stream());
                    if inner_changed {
                        let mut new_group = proc_macro2::Group::new(g.delimiter(), inner);
                        new_group.set_span(g.span());
                        out.push(proc_macro2::TokenTree::Group(new_group));
                        changed = true;
                    } else {
                        out.push(proc_macro2::TokenTree::Group(g));
                    }
                }
                other => out.push(other),
            }
        }
        (out.into_iter().collect(), changed)
    }
}

impl<'a> VisitMut for ModPathRewriter<'a> {
    fn visit_attribute_mut(&mut self, node: &mut syn::Attribute) {
        let attr_name = node
            .path()
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if !matches!(
            attr_name.as_str(),
            "doc" | "allow" | "warn" | "deny" | "forbid" | "obf"
        ) {
            if let syn::Meta::List(meta_list) = &mut node.meta {
                let (new_tokens, changed) = self.rewrite_attr_tokens(meta_list.tokens.clone());
                if changed {
                    meta_list.tokens = new_tokens;
                }
            }
        }
        visit_mut::visit_attribute_mut(self, node);
    }

    fn visit_file_mut(&mut self, node: &mut syn::File) {
        self.imported_mod_scopes.push(HashSet::new());
        self.shadowed_scopes.push(HashSet::new());
        self.prescan_items_scope(node.items.iter(), self.mod_depth == 0, false);
        visit_mut::visit_file_mut(self, node);
        self.imported_mod_scopes.pop();
        self.shadowed_scopes.pop();
    }

    fn visit_block_mut(&mut self, node: &mut syn::Block) {
        let inherited_imports = self.imported_mod_scopes.last().cloned().unwrap_or_default();
        let inherited_shadows = self.shadowed_scopes.last().cloned().unwrap_or_default();
        self.imported_mod_scopes.push(inherited_imports);
        self.shadowed_scopes.push(inherited_shadows);
        let stmt_items: Vec<&Item> = node
            .stmts
            .iter()
            .filter_map(|s| match s {
                syn::Stmt::Item(item) => Some(item),
                _ => None,
            })
            .collect();
        self.prescan_items_scope(stmt_items.into_iter(), false, true);
        visit_mut::visit_block_mut(self, node);
        self.imported_mod_scopes.pop();
        self.shadowed_scopes.pop();
    }

    fn visit_item_mod_mut(&mut self, node: &mut syn::ItemMod) {
        for attr in &mut node.attrs {
            self.visit_attribute_mut(attr);
        }
        self.visit_visibility_mut(&mut node.vis);
        if let Some((_, items)) = &mut node.content {
            self.mod_depth += 1;
            self.imported_mod_scopes.push(HashSet::new());
            self.shadowed_scopes.push(HashSet::new());
            self.prescan_items_scope(items.iter(), false, false);
            for item in items {
                self.visit_item_mut(item);
            }
            self.imported_mod_scopes.pop();
            self.shadowed_scopes.pop();
            self.mod_depth -= 1;
        }
    }

    fn visit_visibility_mut(&mut self, node: &mut syn::Visibility) {
        if let syn::Visibility::Restricted(vr) = node {
            let path = &mut vr.path;
            if path.leading_colon.is_none() && path.segments.len() >= 2 {
                let first = path.segments[0].ident.to_string();
                if first == "crate" || (first == "self" && self.mod_depth == 0) {
                    self.maybe_replace(&mut path.segments[1].ident);
                } else if first == "super" {
                    let super_count = path
                        .segments
                        .iter()
                        .take_while(|s| s.ident == "super")
                        .count();
                    if super_count == self.mod_depth && path.segments.len() > super_count {
                        self.maybe_replace(&mut path.segments[super_count].ident);
                    }
                }
            } else if path.leading_colon.is_none()
                && path.segments.len() == 1
                && self.mod_depth == 0
            {
                self.maybe_replace(&mut path.segments[0].ident);
            }
        }
        visit_mut::visit_visibility_mut(self, node);
    }

    fn visit_item_use_mut(&mut self, node: &mut syn::ItemUse) {
        for attr in &mut node.attrs {
            self.visit_attribute_mut(attr);
        }
        self.visit_visibility_mut(&mut node.vis);
        if node.leading_colon.is_none() {
            self.rewrite_use_tree(&mut node.tree, self.mod_depth == 0, self.mod_depth);
        }
    }

    fn visit_path_mut(&mut self, path: &mut Path) {
        if path.leading_colon.is_none() && path.segments.len() >= 2 {
            let first = path.segments[0].ident.to_string();
            if first == "crate" {
                // Only rewrite `crate::<mod>::<item>...` (>= 3 segments);
                // a 2-segment path like `crate::decode(&bytes)` refers to a value/type, not a module.
                if path.segments.len() >= 3 {
                    self.maybe_replace(&mut path.segments[1].ident);
                }
            } else if first == "super" {
                // `super::...::<mod>::<item>` refers to a crate-root module when leading `super`
                // segments equal `mod_depth` and at least `<mod>::<item>` follows.
                let super_count = path
                    .segments
                    .iter()
                    .take_while(|s| s.ident == "super")
                    .count();
                if super_count == self.mod_depth && path.segments.len() >= super_count + 2 {
                    self.maybe_replace(&mut path.segments[super_count].ident);
                }
            } else if first == "self" {
                if self.mod_depth == 0 && path.segments.len() >= 3 {
                    self.maybe_replace(&mut path.segments[1].ident);
                }
            } else if !self.is_shadowed(&first)
                && (self.mod_depth == 0 || self.is_imported_mod(&first))
            {
                self.maybe_replace(&mut path.segments[0].ident);
            }
        }
        visit_mut::visit_path_mut(self, path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obf_codegen::generate_rust_code_with_options;
    use obf_config::{CliOverrides, LevelPreset};
    use obf_parser::{parse_rust_file, resolve_symbols_with_scope};

    fn make_unit(
        rel_path: &str,
        src: &str,
        cfg: &ObfConfig,
    ) -> (String, syn::File, SymbolTable, ObfConfig) {
        let ast = parse_rust_file(src).expect("valid rust source");
        let syms = resolve_symbols_with_scope(&ast, &cfg.rename.keep, cfg.rename.scope);
        (rel_path.to_string(), ast, syms, cfg.clone())
    }

    #[test]
    fn test_mod_path_rewriter_nested_submodule_and_leading_colon_and_self() {
        let cli = CliOverrides {
            level: Some(LevelPreset::Low),
            ..Default::default()
        };
        let mut cfg = ObfConfig::resolve(None, &cli).unwrap();
        cfg.rename.enabled = true;
        cfg.rename.obfuscate_modules = true;
        cfg.general.seed = 42;

        let mut units = vec![
            make_unit(
                "src/lib.rs",
                r#"
mod secret;
mod sub;
use self::secret::val;
pub fn root_call() -> i32 {
    self::secret::val() + val()
}
"#,
                &cfg,
            ),
            make_unit("src/secret.rs", "pub fn val() -> i32 { 7 }", &cfg),
            make_unit(
                "src/sub/mod.rs",
                r#"
use crate::secret::val;
use ::secret::External;
use self::secret::Local;
pub fn sub_call() -> i32 {
    let _ = crate::secret::val();
    let _ = self::secret::local_val();
    val()
}
"#,
                &cfg,
            ),
        ];

        let mut mapping = MappingStore::new(cfg.general.seed);
        let renamed = obfuscate_private_module_files(&mut units, &cfg, &mut mapping);
        assert_eq!(renamed.len(), 1);
        assert_eq!(renamed[0].0, "src/secret.rs");
        let new_mod = renamed[0]
            .1
            .strip_prefix("src/")
            .and_then(|s| s.strip_suffix(".rs"))
            .expect("renamed mod stem")
            .to_string();
        assert_ne!(new_mod, "secret");

        let lib_code = generate_rust_code_with_options(&units[0].1, false);
        assert!(
            lib_code.contains(&format!("use self::{new_mod}::val;")),
            "crate root `self::secret` should be rewritten: {lib_code}"
        );
        assert!(
            lib_code.contains(&format!("self::{new_mod}::val()")),
            "crate root `self::secret::val()` should be rewritten: {lib_code}"
        );

        let sub_code = generate_rust_code_with_options(&units[2].1, false);
        assert!(
            sub_code.contains(&format!("use crate::{new_mod}::val;")),
            "nested submodule `use crate::secret::val` should be rewritten: {sub_code}"
        );
        assert!(
            sub_code.contains(&format!("crate::{new_mod}::val()")),
            "nested submodule `crate::secret::val()` should be rewritten: {sub_code}"
        );
        assert!(
            sub_code.contains("use ::secret::External;"),
            "external `use ::secret::External` must NOT be rewritten: {sub_code}"
        );
        assert!(
            sub_code.contains("use self::secret::Local;"),
            "submodule `use self::secret::Local` must NOT be rewritten: {sub_code}"
        );
        assert!(
            sub_code.contains("self::secret::local_val()"),
            "submodule `self::secret::local_val()` must NOT be rewritten: {sub_code}"
        );
    }

    #[test]
    fn test_mod_path_rewriter_preserves_two_segment_value_calls() {
        let cli = CliOverrides {
            level: Some(LevelPreset::Low),
            ..Default::default()
        };
        let mut cfg = ObfConfig::resolve(None, &cli).unwrap();
        cfg.rename.enabled = true;
        cfg.rename.obfuscate_modules = true;
        cfg.general.seed = 99;

        let mut units = vec![
            make_unit(
                "src/lib.rs",
                r#"
mod decode;
mod caller;

pub fn decode(bytes: &[u8]) -> usize {
    self::decode::Helper::len(bytes)
}

pub fn root_wrap(bytes: &[u8]) -> usize {
    self::decode(bytes) + self::decode::Helper::len(bytes)
}
"#,
                &cfg,
            ),
            make_unit(
                "src/decode.rs",
                r#"
pub struct Helper;
impl Helper {
    pub fn len(bytes: &[u8]) -> usize {
        bytes.len()
    }
}
"#,
                &cfg,
            ),
            make_unit(
                "src/caller.rs",
                r#"
pub fn run(bytes: &[u8]) -> usize {
    let a = crate::decode(bytes);
    let b = super::decode(bytes);
    let c = crate::decode::Helper::len(bytes);
    let d = super::decode::Helper::len(bytes);
    a + b + c + d
}
"#,
                &cfg,
            ),
        ];

        let mut mapping = MappingStore::new(cfg.general.seed);
        let renamed = obfuscate_private_module_files(&mut units, &cfg, &mut mapping);
        let decode_rename = renamed
            .iter()
            .find(|(old, _)| old == "src/decode.rs")
            .expect("src/decode.rs should be renamed");
        let new_mod = decode_rename
            .1
            .strip_prefix("src/")
            .and_then(|s| s.strip_suffix(".rs"))
            .expect("renamed mod stem")
            .to_string();
        assert_ne!(new_mod, "decode");

        let lib_code = generate_rust_code_with_options(&units[0].1, false);
        assert!(
            lib_code.contains("self::decode(bytes)"),
            "2-segment `self::decode(bytes)` must NOT be rewritten: {lib_code}"
        );
        assert!(
            lib_code.contains(&format!("self::{new_mod}::Helper::len(bytes)")),
            "3-segment `self::decode::Helper::len` MUST be rewritten: {lib_code}"
        );

        let caller_code = generate_rust_code_with_options(&units[2].1, false);
        assert!(
            caller_code.contains("crate::decode(bytes)"),
            "2-segment `crate::decode(bytes)` must NOT be rewritten: {caller_code}"
        );
        assert!(
            caller_code.contains("super::decode(bytes)"),
            "2-segment `super::decode(bytes)` must NOT be rewritten: {caller_code}"
        );
        assert!(
            caller_code.contains(&format!("crate::{new_mod}::Helper::len(bytes)")),
            "3-segment `crate::decode::Helper::len` MUST be rewritten: {caller_code}"
        );
        assert!(
            caller_code.contains(&format!("super::{new_mod}::Helper::len(bytes)")),
            "3-segment `super::decode::Helper::len` MUST be rewritten: {caller_code}"
        );
    }

    #[test]
    fn test_skips_private_mod_rename_when_external_mod_excluded_or_path_or_include_or_macro() {
        let cli = CliOverrides {
            level: Some(LevelPreset::Low),
            ..Default::default()
        };
        let mut cfg = ObfConfig::resolve(None, &cli).unwrap();
        cfg.rename.enabled = true;
        cfg.rename.obfuscate_modules = true;
        cfg.general.seed = 77;

        // 1. Excluded external `#[cfg(test)] mod tests;` (src/tests.rs not in parsed_units)
        let mut units_excluded_tests = vec![
            make_unit(
                "src/lib.rs",
                r#"
mod layers;
#[cfg(test)]
mod tests;
"#,
                &cfg,
            ),
            make_unit("src/layers.rs", "pub fn blend() -> i32 { 1 }", &cfg),
        ];
        let mut mapping = MappingStore::new(cfg.general.seed);
        let renamed = obfuscate_private_module_files(&mut units_excluded_tests, &cfg, &mut mapping);
        assert!(
            renamed.is_empty(),
            "must skip renaming private modules when an external `mod tests;` is not in units"
        );

        let mut units_path_attr = vec![
            make_unit(
                "src/lib.rs",
                r#"
mod yuv;
#[path = "extra_tests.rs"]
mod extra;
"#,
                &cfg,
            ),
            make_unit("src/yuv.rs", "pub fn convert() -> i32 { 2 }", &cfg),
        ];
        let renamed = obfuscate_private_module_files(&mut units_path_attr, &cfg, &mut mapping);
        assert!(
            renamed.is_empty(),
            "must skip renaming private modules when crate contains `#[path = ...]`"
        );

        let mut units_include = vec![
            make_unit(
                "src/lib.rs",
                r#"
mod stylize;
include!("generated.rs");
"#,
                &cfg,
            ),
            make_unit("src/stylize.rs", "pub fn apply() -> i32 { 3 }", &cfg),
        ];
        let renamed = obfuscate_private_module_files(&mut units_include, &cfg, &mut mapping);
        assert!(
            renamed.is_empty(),
            "must skip renaming private modules when crate uses `include!(...)`"
        );

        // 4. `macro_rules!` referencing `$crate::shape_blur` skips `shape_blur` only
        let mut units_macro = vec![
            make_unit(
                "src/lib.rs",
                r#"
mod shape_blur;
mod safe_mod;

macro_rules! run_blur {
    () => {
        $crate::shape_blur::apply()
    };
}
"#,
                &cfg,
            ),
            make_unit("src/shape_blur.rs", "pub fn apply() -> i32 { 4 }", &cfg),
            make_unit("src/safe_mod.rs", "pub fn ok() -> i32 { 5 }", &cfg),
        ];
        let renamed = obfuscate_private_module_files(&mut units_macro, &cfg, &mut mapping);
        assert_eq!(renamed.len(), 1);
        assert_eq!(renamed[0].0, "src/safe_mod.rs");
    }

    #[test]
    fn test_mod_obf_remaps_existing_mapping_entry_file_paths() {
        let cli = CliOverrides {
            level: Some(LevelPreset::Low),
            ..Default::default()
        };
        let mut cfg = ObfConfig::resolve(None, &cli).unwrap();
        cfg.rename.enabled = true;
        cfg.rename.obfuscate_modules = true;
        cfg.general.seed = 42;

        let mut units = vec![
            make_unit(
                "src/lib.rs",
                "mod secret;\npub fn entry() -> i32 { secret::val() }",
                &cfg,
            ),
            make_unit("src/secret.rs", "pub fn val() -> i32 { 7 }", &cfg),
        ];

        let mut mapping = MappingStore::new(cfg.general.seed);
        mapping.record(
            "secret_helper",
            "_obf_same",
            SymbolKind::Fn,
            "src/secret.rs",
            3,
        );
        mapping.record(
            "other_helper",
            "_obf_same",
            SymbolKind::Fn,
            "src/other.rs",
            9,
        );

        let renamed = obfuscate_private_module_files(&mut units, &cfg, &mut mapping);
        assert_eq!(renamed.len(), 1);
        let new_rel = &renamed[0].1;
        assert!(mapping
            .entries()
            .iter()
            .any(|e| e.old_name == "secret_helper" && e.file == *new_rel));
        let trace = format!("   0: app::_obf_same\n             at ./{new_rel}:4:1");
        let restored = mapping.restore_text(&trace);
        assert!(restored.contains("app::secret_helper"), "{restored}");
    }

    #[test]
    fn test_mod_path_rewriter_submodule_use_crate_mod_and_local_shadow_and_toml_inline_targets() {
        let cli = CliOverrides {
            level: Some(LevelPreset::Low),
            ..Default::default()
        };
        let mut cfg = ObfConfig::resolve(None, &cli).unwrap();
        cfg.rename.enabled = true;
        cfg.rename.obfuscate_modules = true;
        cfg.general.seed = 99;

        let mut units = vec![
            make_unit(
                "src/lib.rs",
                r#"
mod secret;
mod sub;
mod sub2;

pub fn root_shadow() -> i32 {
    enum secret {
        Var,
    }
    let _ = secret::Var;
    sub::call_it() + sub2::call_super()
}
"#,
                &cfg,
            ),
            make_unit("src/secret.rs", "pub fn val() -> i32 { 21 }", &cfg),
            make_unit(
                "src/sub.rs",
                "use crate::secret;\npub fn call_it() -> i32 { secret::val() }",
                &cfg,
            ),
            make_unit(
                "src/sub2.rs",
                "use super::secret;\npub fn call_super() -> i32 { secret::val() }",
                &cfg,
            ),
        ];

        let mut mapping = MappingStore::new(cfg.general.seed);
        let renamed = obfuscate_private_module_files(&mut units, &cfg, &mut mapping);
        let secret_new = renamed
            .iter()
            .find(|(old, _)| old == "src/secret.rs")
            .map(|(_, new)| {
                new.trim_start_matches("src/")
                    .trim_end_matches(".rs")
                    .to_string()
            })
            .expect("secret.rs renamed");

        let opts = obf_codegen::CodegenOptions::new().with_emit_allow_header(false);
        let lib_code = obf_codegen::generate(&units[0].1, &opts).unwrap().code;
        let sub_code = obf_codegen::generate(&units[2].1, &opts).unwrap().code;
        let sub2_code = obf_codegen::generate(&units[3].1, &opts).unwrap().code;
        assert!(
            lib_code.contains("enum secret") && lib_code.contains("secret::Var"),
            "local enum shadowing mod must preserve `secret::Var`:\n{lib_code}"
        );
        assert!(
            sub_code.contains(&format!("use crate::{secret_new}"))
                && sub_code.contains(&format!("{secret_new}::val")),
            "submodule `use crate::secret;` + `secret::val()` must rewrite both:\n{sub_code}"
        );
        assert!(
            sub2_code.contains(&format!("use super::{secret_new}"))
                && sub2_code.contains(&format!("{secret_new}::val")),
            "submodule `use super::secret;` + `secret::val()` must rewrite both:\n{sub2_code}"
        );

        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            r#"
lib = { path = "src/custom#1.rs" }
bin = [{ name = "cli", path = "src/my#bin.rs" }]

[package]
name = "inline_targets"
version = "0.1.0"
edition = "2021"
"#,
        )
        .unwrap();
        let protected = collect_cargo_toml_protected_paths(tmp.path(), "src");
        assert!(protected.contains("src/custom#1.rs"), "{protected:?}");
        assert!(protected.contains("src/my#bin.rs"), "{protected:?}");
    }

    #[test]
    fn test_mod_path_rewriter_handles_use_crate_mod_self_group() {
        let cli = CliOverrides {
            level: Some(LevelPreset::Low),
            ..Default::default()
        };
        let mut cfg = ObfConfig::resolve(None, &cli).unwrap();
        cfg.rename.enabled = true;
        cfg.rename.obfuscate_modules = true;
        cfg.general.seed = 2026;

        let mut units = vec![
            make_unit(
                "src/lib.rs",
                "mod dib;\nmod other;\nmod emf;\npub fn go() -> u32 { emf::run() }",
                &cfg,
            ),
            make_unit(
                "src/dib.rs",
                "pub struct Blend;\npub fn decode_clip() -> u32 { 1 }\npub fn prepare() {}",
                &cfg,
            ),
            make_unit(
                "src/other.rs",
                "pub mod dib { pub fn local_clip() -> u32 { 2 } }",
                &cfg,
            ),
            make_unit(
                "src/emf.rs",
                r#"
use crate::dib::{self, Blend};
pub fn run() -> u32 {
    let _b = Blend;
    dib::prepare();
    dib::decode_clip()
}
pub fn shadowed() -> u32 {
    use crate::other::dib::{self};
    dib::local_clip()
}
"#,
                &cfg,
            ),
        ];

        let mut mapping = MappingStore::new(cfg.general.seed);
        let renamed = obfuscate_private_module_files(&mut units, &cfg, &mut mapping);
        let dib_new = renamed
            .iter()
            .find(|(old, _)| old == "src/dib.rs")
            .and_then(|(_, new_p)| new_p.strip_prefix("src/")?.strip_suffix(".rs"))
            .expect("src/dib.rs should be renamed")
            .to_string();

        let emf_code = generate_rust_code_with_options(&units[3].1, false);
        assert!(
            emf_code.contains(&format!("use crate::{dib_new}::{{self, Blend}};")),
            "expected rewritten `use crate::<new_dib>::{{self, Blend}}`:\n{emf_code}"
        );
        assert!(
            emf_code.contains(&format!("{dib_new}::prepare()"))
                && emf_code.contains(&format!("{dib_new}::decode_clip()")),
            "module qualifier `dib::` imported via `{{self, ...}}` must be rewritten:\n{emf_code}"
        );
        assert!(
            emf_code.contains("dib::local_clip()"),
            "inner `use crate::other::dib::{{self}}` must shadow crate::dib:\n{emf_code}"
        );
    }
}
