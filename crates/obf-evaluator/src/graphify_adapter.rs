use crate::decompiler_adapter::run_command_with_timeout;
use anyhow::{Context, Result};
use obf_artifact_scanner::{collect_strict_excluded_rels, is_rel_excluded};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use syn::visit::{self, Visit};
use syn::{Expr, ImplItem, Item, TraitItem, Type};
use walkdir::WalkDir;

/// Normalized AST node extracted from `graphify` or the `syn` fallback analyzer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractedNode {
    pub id: String,
    pub label: String,
    pub canonical_name: String,
    pub source_file: String,
    pub is_file_node: bool,
    pub is_external: bool,
}

/// Normalized AST relationship edge between two extracted nodes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractedEdge {
    pub source_name: String,
    pub target_name: String,
    pub relation: String,
}

/// Code AST graph extracted for a project or release directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractedGraph {
    pub nodes: Vec<ExtractedNode>,
    pub edges: Vec<ExtractedEdge>,
    pub used_graphify: bool,
}

impl ExtractedGraph {
    /// Iterates over AST symbol nodes belonging to analyzed source files (excluding file nodes and external type refs).
    pub fn symbol_nodes(&self) -> impl Iterator<Item = &ExtractedNode> {
        self.nodes
            .iter()
            .filter(|n| !n.is_file_node && !n.is_external && !n.canonical_name.is_empty())
    }
}

#[derive(Debug, Deserialize)]
struct RawGraphJson {
    #[serde(default)]
    nodes: Vec<RawGraphNode>,
    #[serde(default)]
    edges: Vec<RawGraphEdge>,
}

#[derive(Debug, Deserialize)]
struct RawGraphNode {
    #[serde(default)]
    id: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    source_file: String,
}

#[derive(Debug, Deserialize)]
struct RawGraphEdge {
    #[serde(default)]
    source: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    relation: String,
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_file()
        && std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn detect_graphify_binary_from(
    explicit_bin: Option<&OsStr>,
    path_var: Option<&OsStr>,
    home_var: Option<&OsStr>,
    userprofile_var: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(explicit) = explicit_bin.filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(explicit);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }

    let candidates: &[&str] = if cfg!(windows) {
        &["graphify.exe", "graphify.cmd", "graphify"]
    } else {
        &["graphify"]
    };

    if let Some(path_var) = path_var {
        for dir in std::env::split_paths(path_var) {
            for bin_name in candidates {
                let candidate = dir.join(bin_name);
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }

    for base in [home_var, userprofile_var].into_iter().flatten() {
        if base.is_empty() {
            continue;
        }
        let bin_dir = PathBuf::from(base).join(".local").join("bin");
        for bin_name in candidates {
            let candidate = bin_dir.join(bin_name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    None
}

/// Searches `GRAPHIFY_BIN`, `PATH`, and user-local bin paths (`HOME` / `USERPROFILE`) for the `graphify` CLI without failing if absent.
pub fn detect_graphify_binary() -> Option<PathBuf> {
    detect_graphify_binary_from(
        std::env::var_os("GRAPHIFY_BIN").as_deref(),
        std::env::var_os("PATH").as_deref(),
        std::env::var_os("HOME").as_deref(),
        std::env::var_os("USERPROFILE").as_deref(),
    )
}

/// Normalizes a Graphify or Rust AST symbol label into a comparable identifier name.
///
/// Splits path qualifiers at top-level `::` (outside `<...>` and not before turbofish `::<`)
/// before stripping generic parameters and trailing `()`.
pub fn canonicalize_symbol_label(label: &str) -> String {
    let mut s = label.trim();
    if let Some(stripped) = s.strip_prefix('.') {
        s = stripped;
    }
    if let Some(stripped) = s.strip_suffix("()") {
        s = stripped;
    }

    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut last_sep_end: Option<usize> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => {
                depth += 1;
                i += 1;
            }
            b'>' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b':' if depth == 0 && i + 1 < bytes.len() && bytes[i + 1] == b':' => {
                // Skip turbofish `fn::<T>` separator so the function name is preserved.
                if bytes.get(i + 2) != Some(&b'<') {
                    last_sep_end = Some(i + 2);
                }
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    if let Some(pos) = last_sep_end {
        s = &s[pos..];
    }
    if let Some(idx) = s.find('<') {
        s = &s[..idx];
    }
    if let Some(stripped) = s.strip_suffix("::") {
        s = stripped;
    }
    s.trim().to_string()
}

fn is_graphify_file_node(raw: &RawGraphNode) -> bool {
    if raw.source_file.trim().is_empty() || raw.label.ends_with("()") {
        return false;
    }
    if !raw.label.contains('.') {
        return false;
    }
    Path::new(&raw.source_file)
        .file_name()
        .and_then(|s| s.to_str())
        == Some(raw.label.trim())
}

/// Parses a `graphify-out/graph.json` payload into a normalized `ExtractedGraph`.
pub fn parse_graphify_json(raw_json: &str) -> Result<ExtractedGraph> {
    let parsed: RawGraphJson =
        serde_json::from_str(raw_json).context("Failed to parse graphify graph.json")?;

    let mut nodes = Vec::with_capacity(parsed.nodes.len());
    let mut id_lookup: HashMap<String, (String, bool, bool)> = HashMap::new();

    for raw in parsed.nodes {
        let is_external = raw.source_file.trim().is_empty();
        let is_file_node = !is_external && is_graphify_file_node(&raw);
        let canonical_name = if is_file_node {
            raw.label.trim().to_string()
        } else {
            canonicalize_symbol_label(&raw.label)
        };
        id_lookup.insert(
            raw.id.clone(),
            (canonical_name.clone(), is_file_node, is_external),
        );
        nodes.push(ExtractedNode {
            id: raw.id,
            label: raw.label,
            canonical_name,
            source_file: raw.source_file,
            is_file_node,
            is_external,
        });
    }

    let mut edges = Vec::new();
    for raw_edge in parsed.edges {
        let Some((src_name, src_is_file, src_ext)) = id_lookup.get(&raw_edge.source) else {
            continue;
        };
        let Some((dst_name, dst_is_file, dst_ext)) = id_lookup.get(&raw_edge.target) else {
            continue;
        };
        if *src_is_file || *dst_is_file || *src_ext || *dst_ext {
            continue;
        }
        if src_name.is_empty() || dst_name.is_empty() {
            continue;
        }
        edges.push(ExtractedEdge {
            source_name: src_name.clone(),
            target_name: dst_name.clone(),
            relation: raw_edge.relation,
        });
    }

    Ok(ExtractedGraph {
        nodes,
        edges,
        used_graphify: true,
    })
}

fn should_skip_dir_name(name: &str, skip_build_dirs: bool) -> bool {
    if matches!(name, ".git" | "graphify-out" | ".DS_Store") {
        return true;
    }
    skip_build_dirs && matches!(name, "target" | ".cargo" | "node_modules")
}

fn copy_input_to_scratch(
    src: &Path,
    dst: &Path,
    skip_build_dirs: bool,
    excluded_paths: &[&Path],
) -> Result<usize> {
    let mut copied = 0usize;
    if src.is_file() {
        let file_name = src
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("Invalid input file path: {}", src.display()))?;
        let target = dst.join(file_name);
        std::fs::copy(src, &target)?;
        return Ok(1);
    }

    let excluded_rels = collect_strict_excluded_rels(src, excluded_paths);
    for entry in WalkDir::new(src).into_iter().filter_entry(|e| {
        if e.depth() > 0 && is_rel_excluded(src, e.path(), &excluded_rels) {
            return false;
        }
        let name = e.file_name().to_string_lossy();
        if e.depth() > 0 && e.file_type().is_dir() && should_skip_dir_name(&name, skip_build_dirs) {
            return false;
        }
        // Only copy Rust source files into `/tmp` scratch directories so credentials,
        // private keys, mappings, and unrelated artifacts never leak to `/tmp`.
        if e.file_type().is_file() {
            let ext = e.path().extension().and_then(|s| s.to_str()).unwrap_or("");
            if !ext.eq_ignore_ascii_case("rs") {
                return false;
            }
        }
        true
    }) {
        let entry = entry?;
        let rel = entry.path().strip_prefix(src).unwrap_or(entry.path());
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // Always copy (never hard_link) to guarantee non-destructive isolation from original source.
            std::fs::copy(entry.path(), &target)?;
            copied += 1;
        }
    }
    Ok(copied)
}

fn try_extract_with_graphify(
    dir: &Path,
    skip_build_dirs: bool,
    excluded_paths: &[&Path],
) -> Result<Option<ExtractedGraph>> {
    let Some(graphify_bin) = detect_graphify_binary() else {
        return Ok(None);
    };

    let scratch = tempfile::Builder::new()
        .prefix("rusob-graphify-")
        .tempdir()?;
    let scratch_input = scratch.path().join("input");
    let scratch_out = scratch.path().join("out");
    std::fs::create_dir_all(&scratch_input)?;
    std::fs::create_dir_all(&scratch_out)?;

    let file_count = copy_input_to_scratch(dir, &scratch_input, skip_build_dirs, excluded_paths)?;
    if file_count == 0 {
        return Ok(Some(ExtractedGraph {
            used_graphify: true,
            ..Default::default()
        }));
    }

    let mut cmd = Command::new(&graphify_bin);
    cmd.arg("extract")
        .arg(&scratch_input)
        .arg("--code-only")
        .arg("--no-cluster")
        .arg("--out")
        .arg(&scratch_out);
    let output = run_command_with_timeout(&mut cmd, std::time::Duration::from_secs(60));

    let Ok(Some(out)) = output else {
        return Ok(None);
    };
    if !out.status.success() {
        return Ok(None);
    }

    let graph_path = scratch_out.join("graphify-out").join("graph.json");
    if !graph_path.is_file() {
        return Ok(None);
    }

    let raw = std::fs::read_to_string(&graph_path)?;
    match parse_graphify_json(&raw) {
        Ok(graph) => Ok(Some(graph)),
        Err(_) => Ok(None),
    }
}

struct SynFileExtractor {
    rel_file: String,
    nodes: Vec<ExtractedNode>,
    raw_edges: Vec<ExtractedEdge>,
    current_caller: Option<String>,
}

impl SynFileExtractor {
    fn push_symbol(&mut self, name: String, suffix: &str) {
        let id = format!("{}::{}", self.rel_file, name);
        let label = format!("{name}{suffix}");
        self.nodes.push(ExtractedNode {
            id,
            label,
            canonical_name: name,
            source_file: self.rel_file.clone(),
            is_file_node: false,
            is_external: false,
        });
    }

    fn visit_fn_body(&mut self, fn_name: &str, block: &syn::Block) {
        let prev = self.current_caller.replace(fn_name.to_string());
        visit::visit_block(self, block);
        self.current_caller = prev;
    }
}

fn type_base_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        Type::Reference(tr) => type_base_ident(&tr.elem),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for SynFileExtractor {
    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Fn(func) => {
                let name = func.sig.ident.to_string();
                self.push_symbol(name.clone(), "()");
                self.visit_fn_body(&name, &func.block);
            }
            Item::Struct(st) => {
                self.push_symbol(st.ident.to_string(), "");
            }
            Item::Enum(en) => {
                self.push_symbol(en.ident.to_string(), "");
            }
            Item::Trait(tr) => {
                let trait_name = tr.ident.to_string();
                self.push_symbol(trait_name.clone(), "");
                for ti in &tr.items {
                    if let TraitItem::Fn(method) = ti {
                        let mname = method.sig.ident.to_string();
                        self.push_symbol(mname.clone(), "()");
                        self.raw_edges.push(ExtractedEdge {
                            source_name: trait_name.clone(),
                            target_name: mname.clone(),
                            relation: "method".to_string(),
                        });
                        if let Some(body) = &method.default {
                            self.visit_fn_body(&mname, body);
                        }
                    }
                }
            }
            Item::Impl(imp) => {
                let self_name = type_base_ident(&imp.self_ty);
                if let (Some(self_ty), Some((_, trait_path, _))) = (&self_name, &imp.trait_) {
                    if let Some(trait_seg) = trait_path.segments.last() {
                        self.raw_edges.push(ExtractedEdge {
                            source_name: self_ty.clone(),
                            target_name: trait_seg.ident.to_string(),
                            relation: "implements".to_string(),
                        });
                    }
                }
                for ii in &imp.items {
                    if let ImplItem::Fn(method) = ii {
                        let mname = method.sig.ident.to_string();
                        self.push_symbol(mname.clone(), "()");
                        if let Some(self_ty) = &self_name {
                            self.raw_edges.push(ExtractedEdge {
                                source_name: self_ty.clone(),
                                target_name: mname.clone(),
                                relation: "method".to_string(),
                            });
                        }
                        self.visit_fn_body(&mname, &method.block);
                    }
                }
            }
            Item::Type(ty) => {
                self.push_symbol(ty.ident.to_string(), "");
            }
            Item::Const(c) => {
                self.push_symbol(c.ident.to_string(), "");
            }
            Item::Static(s) => {
                self.push_symbol(s.ident.to_string(), "");
            }
            Item::Mod(m) => {
                self.push_symbol(m.ident.to_string(), "");
                if let Some((_, items)) = &m.content {
                    for sub in items {
                        self.visit_item(sub);
                    }
                }
            }
            _ => visit::visit_item(self, item),
        }
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Some(caller) = &self.current_caller {
            if let Expr::Path(ep) = &*node.func {
                if let Some(seg) = ep.path.segments.last() {
                    self.raw_edges.push(ExtractedEdge {
                        source_name: caller.clone(),
                        target_name: seg.ident.to_string(),
                        relation: "calls".to_string(),
                    });
                }
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if let Some(caller) = &self.current_caller {
            self.raw_edges.push(ExtractedEdge {
                source_name: caller.clone(),
                target_name: node.method.to_string(),
                relation: "calls".to_string(),
            });
        }
        visit::visit_expr_method_call(self, node);
    }
}

/// Extracts Rust AST symbol nodes and semantic edges using `syn` without external tools.
pub fn extract_graph_with_syn(dir: &Path, skip_build_dirs: bool) -> Result<ExtractedGraph> {
    extract_graph_with_syn_excluding(dir, skip_build_dirs, &[])
}

/// Extracts Rust AST symbol nodes and semantic edges with `syn`, skipping any `excluded_paths`.
pub fn extract_graph_with_syn_excluding(
    dir: &Path,
    skip_build_dirs: bool,
    excluded_paths: &[&Path],
) -> Result<ExtractedGraph> {
    if !dir.exists() {
        return Ok(ExtractedGraph::default());
    }

    let excluded_rels = if dir.is_dir() {
        collect_strict_excluded_rels(dir, excluded_paths)
    } else {
        Vec::new()
    };
    let mut rs_files = Vec::new();
    if dir.is_file() {
        if dir.extension().and_then(|s| s.to_str()) == Some("rs") {
            rs_files.push(dir.to_path_buf());
        }
    } else {
        for entry in WalkDir::new(dir).into_iter().filter_entry(|e| {
            if e.depth() > 0 && is_rel_excluded(dir, e.path(), &excluded_rels) {
                return false;
            }
            let name = e.file_name().to_string_lossy();
            !(e.depth() > 0
                && e.file_type().is_dir()
                && should_skip_dir_name(&name, skip_build_dirs))
        }) {
            let entry = entry?;
            if entry.file_type().is_file()
                && entry.path().extension().and_then(|s| s.to_str()) == Some("rs")
            {
                rs_files.push(entry.path().to_path_buf());
            }
        }
        rs_files.sort();
    }

    let mut nodes = Vec::new();
    let mut raw_edges = Vec::new();

    for file_path in rs_files {
        let Ok(src) = std::fs::read_to_string(&file_path) else {
            continue;
        };
        let Ok(ast) = syn::parse_file(&src) else {
            continue;
        };
        let rel_file = file_path
            .strip_prefix(dir)
            .unwrap_or(&file_path)
            .to_string_lossy()
            .replace('\\', "/");
        let mut extractor = SynFileExtractor {
            rel_file,
            nodes: Vec::new(),
            raw_edges: Vec::new(),
            current_caller: None,
        };
        extractor.visit_file(&ast);
        nodes.extend(extractor.nodes);
        raw_edges.extend(extractor.raw_edges);
    }

    let defined_symbols: HashSet<String> = nodes.iter().map(|n| n.canonical_name.clone()).collect();
    let edges = raw_edges
        .into_iter()
        .filter(|e| {
            defined_symbols.contains(&e.source_name) && defined_symbols.contains(&e.target_name)
        })
        .collect();

    Ok(ExtractedGraph {
        nodes,
        edges,
        used_graphify: false,
    })
}

/// Extracts an AST graph from `dir`, preferring non-destructive `graphify` on a scratch copy
/// and falling back cleanly to `syn` when `graphify` is unavailable or returns empty results.
pub fn extract_code_graph(dir: &Path, skip_build_dirs: bool) -> Result<ExtractedGraph> {
    extract_code_graph_excluding(dir, skip_build_dirs, &[])
}

/// Extracts an AST graph from `dir` while skipping nested `excluded_paths`.
pub fn extract_code_graph_excluding(
    dir: &Path,
    skip_build_dirs: bool,
    excluded_paths: &[&Path],
) -> Result<ExtractedGraph> {
    if !dir.exists() {
        return Ok(ExtractedGraph::default());
    }

    if let Some(graph) = try_extract_with_graphify(dir, skip_build_dirs, excluded_paths)? {
        if graph.symbol_nodes().next().is_some() {
            return Ok(graph);
        }
        let syn_fallback = extract_graph_with_syn_excluding(dir, skip_build_dirs, excluded_paths)?;
        if syn_fallback.symbol_nodes().next().is_some() {
            return Ok(syn_fallback);
        }
        return Ok(graph);
    }

    extract_graph_with_syn_excluding(dir, skip_build_dirs, excluded_paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_mock_exec(dir: &Path, name: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
        }
        path
    }

    #[test]
    fn test_detect_graphify_binary_uses_env_without_hardcoded_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_name = if cfg!(windows) {
            "graphify.exe"
        } else {
            "graphify"
        };

        assert_eq!(detect_graphify_binary_from(None, None, None, None), None);

        let home_dir = tmp.path().join("linux-home");
        let home_bin = create_mock_exec(&home_dir.join(".local").join("bin"), bin_name);
        assert_eq!(
            detect_graphify_binary_from(None, None, Some(home_dir.as_os_str()), None),
            Some(home_bin)
        );

        let win_profile = tmp.path().join("win-profile");
        let win_bin = create_mock_exec(&win_profile.join(".local").join("bin"), bin_name);
        assert_eq!(
            detect_graphify_binary_from(None, None, None, Some(win_profile.as_os_str())),
            Some(win_bin)
        );

        // PATH takes precedence over HOME/USERPROFILE fallbacks, and GRAPHIFY_BIN takes precedence over PATH.
        let path_dir = tmp.path().join("custom-path");
        let path_bin = create_mock_exec(&path_dir, bin_name);
        let explicit_dir = tmp.path().join("explicit");
        let explicit_bin = create_mock_exec(&explicit_dir, bin_name);

        let joined_path = std::env::join_paths([&path_dir]).unwrap();
        assert_eq!(
            detect_graphify_binary_from(
                None,
                Some(joined_path.as_os_str()),
                Some(home_dir.as_os_str()),
                Some(win_profile.as_os_str()),
            ),
            Some(path_bin)
        );
        assert_eq!(
            detect_graphify_binary_from(
                Some(explicit_bin.as_os_str()),
                Some(joined_path.as_os_str()),
                Some(home_dir.as_os_str()),
                Some(win_profile.as_os_str()),
            ),
            Some(explicit_bin)
        );
    }
}
