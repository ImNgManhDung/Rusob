use crate::graphify_adapter::ExtractedGraph;
use obf_artifact_scanner::{
    collect_strict_excluded_rels, is_configured_private_manifest, is_rel_excluded,
    ArtifactCategory, ArtifactEntry, SensitivityLevel,
};
use obf_config::ObfConfig;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use syn::visit::{self, Visit};
use walkdir::WalkDir;

/// Computed AST graph comparison metrics across original, obfuscated, and release views.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GraphMetrics {
    pub baseline_nodes: usize,
    pub obf_src_nodes: usize,
    pub dist_bundle_nodes: usize,
    pub symbol_recovery_pct: f64,
    pub filtered_symbol_recovery_pct: f64,
    pub edge_recovery_pct: f64,
}

/// Returns `true` if `ident` matches known predictable Rusob obfuscator / decoy symbol prefixes.
pub fn is_adversarial_obfuscator_ident(ident: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "_obf_",
        "__obf_",
        "__OBF_",
        "__RUSOB_",
        "__Obf",
        "_vm_core_exec_",
        "verify_attestation_digest_",
        "unseal_session_envelope_",
    ];
    PREFIXES.iter().any(|p| ident.starts_with(p))
}

/// Computes baseline, raw obfuscated, adversarially filtered, and edge recovery percentages.
pub fn compute_graph_metrics(
    orig: &ExtractedGraph,
    obf: &ExtractedGraph,
    dist: Option<&ExtractedGraph>,
) -> GraphMetrics {
    let baseline_nodes = orig.symbol_nodes().count();
    let obf_src_nodes = obf.symbol_nodes().count();
    let dist_bundle_nodes = dist.map(|g| g.symbol_nodes().count()).unwrap_or(0);

    let orig_distinct: HashSet<(&str, &str)> = orig
        .symbol_nodes()
        .map(|n| (n.source_file.as_str(), n.canonical_name.as_str()))
        .collect();
    let obf_distinct: HashSet<(&str, &str)> = obf
        .symbol_nodes()
        .map(|n| (n.source_file.as_str(), n.canonical_name.as_str()))
        .collect();
    let filtered_obf_distinct: HashSet<(&str, &str)> = obf
        .symbol_nodes()
        .filter(|n| !is_adversarial_obfuscator_ident(&n.canonical_name))
        .map(|n| (n.source_file.as_str(), n.canonical_name.as_str()))
        .collect();

    fn count_by_name<'a>(distinct: &HashSet<(&'a str, &'a str)>) -> HashMap<&'a str, usize> {
        let mut counts = HashMap::new();
        for &(_file, name) in distinct {
            *counts.entry(name).or_insert(0) += 1;
        }
        counts
    }
    let orig_counts = count_by_name(&orig_distinct);
    let obf_counts = count_by_name(&obf_distinct);
    let filtered_obf_counts = count_by_name(&filtered_obf_distinct);

    let symbol_recovery_pct = if orig_distinct.is_empty() {
        0.0
    } else {
        let matched: usize = orig_counts
            .iter()
            .map(|(name, &oc)| oc.min(obf_counts.get(name).copied().unwrap_or(0)))
            .sum();
        (matched as f64 / orig_distinct.len() as f64) * 100.0
    };

    // Use Recall (`Σ min(orig_count, filtered_obf_count) / |orig_distinct|`) keyed by
    // `(source_file, canonical_name)` so injecting decoy symbols cannot dilute recovery
    // and cross-file methods with the same short name (e.g. `new`) cannot collide.
    let filtered_symbol_recovery_pct =
        if filtered_obf_distinct.is_empty() || orig_distinct.is_empty() {
            0.0
        } else {
            let matched: usize = orig_counts
                .iter()
                .map(|(name, &oc)| oc.min(filtered_obf_counts.get(name).copied().unwrap_or(0)))
                .sum();
            (matched as f64 / orig_distinct.len() as f64) * 100.0
        };

    let baseline_edges: HashSet<(&str, &str, &str)> = orig
        .edges
        .iter()
        .map(|e| {
            (
                e.source_name.as_str(),
                e.relation.as_str(),
                e.target_name.as_str(),
            )
        })
        .collect();
    let obf_edges: HashSet<(&str, &str, &str)> = obf
        .edges
        .iter()
        .map(|e| {
            (
                e.source_name.as_str(),
                e.relation.as_str(),
                e.target_name.as_str(),
            )
        })
        .collect();

    let edge_recovery_pct = if baseline_edges.is_empty() {
        0.0
    } else {
        let matched = baseline_edges.intersection(&obf_edges).count();
        (matched as f64 / baseline_edges.len() as f64) * 100.0
    };

    GraphMetrics {
        baseline_nodes,
        obf_src_nodes,
        dist_bundle_nodes,
        symbol_recovery_pct,
        filtered_symbol_recovery_pct,
        edge_recovery_pct,
    }
}

/// Counts non-public documentation and sensitive metadata/debug/schema files present in an
/// artifact audit report (excluding standard `LICENSE` / `LICENCE` legal notices and `RustSource`).
pub fn count_leaked_doc_files(entries: &[ArtifactEntry]) -> usize {
    entries
        .iter()
        .filter(|e| {
            if e.sensitivity == SensitivityLevel::Public {
                return false;
            }
            if !matches!(
                e.category,
                ArtifactCategory::Documentation
                    | ArtifactCategory::DebugSymbol
                    | ArtifactCategory::Database
                    | ArtifactCategory::ApiSchema
                    | ArtifactCategory::NonRustSource
            ) {
                return false;
            }
            let file_lower = Path::new(&e.rel_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            !file_lower.starts_with("license") && !file_lower.starts_with("licence")
        })
        .count()
}

/// Returns `true` if `entries` contains a critical private artifact (`obf-mapping.json`,
/// `obf-server-manifest.json`, or a `.pdb` debug symbol file).
pub fn has_critical_private_artifact(entries: &[ArtifactEntry]) -> bool {
    entries.iter().any(|e| {
        let lower = e.rel_path.to_ascii_lowercase();
        let file_name = Path::new(&lower)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        file_name == "obf-mapping.json"
            || file_name == "obf-server-manifest.json"
            || lower.ends_with(".pdb")
    })
}

/// Config-aware variant of [`has_critical_private_artifact`] that also flags custom configured
/// `mapping.output` and `server_split.manifest_output` filenames.
pub fn has_critical_private_artifact_with_config(
    entries: &[ArtifactEntry],
    cfg: &ObfConfig,
) -> bool {
    has_critical_private_artifact(entries)
        || entries
            .iter()
            .any(|e| is_configured_private_manifest(&e.rel_path, cfg))
}

/// Returns `true` if a staged `dist` directory still exposes source files, build metadata,
/// configuration, debug symbols, databases, non-Rust sources, or API schemas
/// (excluding `dist-manifest.json` and allowlisted `Public` entries).
pub fn has_prohibited_dist_artifact(entries: &[ArtifactEntry]) -> bool {
    entries.iter().any(|e| {
        if e.sensitivity == SensitivityLevel::Public {
            return false;
        }
        let file_name = Path::new(&e.rel_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if file_name == "dist-manifest.json" {
            return false;
        }
        matches!(
            e.category,
            ArtifactCategory::RustSource
                | ArtifactCategory::BuildMetadata
                | ArtifactCategory::Config
                | ArtifactCategory::DebugSymbol
                | ArtifactCategory::Database
                | ArtifactCategory::NonRustSource
                | ArtifactCategory::ApiSchema
        )
    })
}

/// Source-level leak metrics comparing non-entrypoint module paths and plaintext string literals.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SourceLeakMetrics {
    pub file_recovery_pct: f64,
    pub baseline_string_literals: usize,
    pub leaked_string_literals: usize,
    pub string_leak_pct: f64,
    pub parse_errors: usize,
}

#[derive(Default)]
struct PlaintextStringCollector {
    literals: HashSet<String>,
}

impl PlaintextStringCollector {
    fn record_str(&mut self, value: String) {
        if value.trim().len() >= 4 {
            self.literals.insert(value);
        }
    }

    fn collect_from_tokens(&mut self, tokens: proc_macro2::TokenStream) {
        for tt in tokens {
            match tt {
                proc_macro2::TokenTree::Group(g) => self.collect_from_tokens(g.stream()),
                proc_macro2::TokenTree::Literal(lit) => {
                    let raw = lit.to_string();
                    if let Ok(ls) = syn::parse_str::<syn::LitStr>(&raw) {
                        self.record_str(ls.value());
                    } else if let Ok(lbs) = syn::parse_str::<syn::LitByteStr>(&raw) {
                        if let Ok(s) = std::str::from_utf8(&lbs.value()) {
                            self.record_str(s.to_string());
                        }
                    } else if let Ok(lcs) = syn::parse_str::<syn::LitCStr>(&raw) {
                        if let Ok(s) = lcs.value().to_str() {
                            self.record_str(s.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for PlaintextStringCollector {
    fn visit_attribute(&mut self, _node: &'ast syn::Attribute) {
        // Ignore attributes (`#[doc = ...]`, `#[cfg(...)]`, `#[path = ...]`, etc.).
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        self.record_str(node.value());
        visit::visit_lit_str(self, node);
    }

    fn visit_lit_byte_str(&mut self, node: &'ast syn::LitByteStr) {
        if let Ok(s) = std::str::from_utf8(&node.value()) {
            self.record_str(s.to_string());
        }
        visit::visit_lit_byte_str(self, node);
    }

    fn visit_lit_cstr(&mut self, node: &'ast syn::LitCStr) {
        if let Ok(s) = node.value().to_str() {
            self.record_str(s.to_string());
        }
        visit::visit_lit_cstr(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.collect_from_tokens(node.tokens.clone());
        visit::visit_macro(self, node);
    }
}

fn is_entrypoint_rust_file(file_name: &str) -> bool {
    matches!(file_name, "lib.rs" | "main.rs" | "mod.rs" | "build.rs")
}

fn collect_source_files_and_strings(
    root: &Path,
    excluded_paths: &[&Path],
) -> (HashSet<String>, HashSet<String>, usize) {
    let mut mod_files = HashSet::new();
    let mut strings = PlaintextStringCollector::default();
    let mut parse_errors = 0usize;
    if !root.exists() {
        return (mod_files, strings.literals, parse_errors);
    }

    let excluded_rels = collect_strict_excluded_rels(root, excluded_paths);
    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() > 0 && is_rel_excluded(root, e.path(), &excluded_rels) {
                return false;
            }
            let name = e.file_name().to_string_lossy();
            !(e.depth() > 0
                && e.file_type().is_dir()
                && matches!(&*name, "target" | ".git" | "graphify-out"))
        })
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        if let Ok(rel) = path.strip_prefix(root) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !is_entrypoint_rust_file(file_name) {
                mod_files.insert(rel_str);
            }
        }
        match std::fs::read_to_string(path) {
            Ok(src) => match syn::parse_file(&src) {
                Ok(ast) => strings.visit_file(&ast),
                Err(_) => parse_errors += 1,
            },
            Err(_) => parse_errors += 1,
        }
    }

    (mod_files, strings.literals, parse_errors)
}

/// Computes module file-path recovery and plaintext string literal exposure between `original_dir` and `obfuscated_dir`.
pub fn compute_source_leak_metrics(
    original_dir: &Path,
    obfuscated_dir: &Path,
    orig_excludes: &[&Path],
) -> SourceLeakMetrics {
    compute_source_leak_metrics_excluding(original_dir, obfuscated_dir, orig_excludes, &[])
}

/// Computes module file-path recovery and plaintext string literal exposure while excluding custom subtrees on both sides.
pub fn compute_source_leak_metrics_excluding(
    original_dir: &Path,
    obfuscated_dir: &Path,
    orig_excludes: &[&Path],
    obf_excludes: &[&Path],
) -> SourceLeakMetrics {
    let (orig_files, orig_strings, _orig_parse_errs) =
        collect_source_files_and_strings(original_dir, orig_excludes);
    let (obf_files, obf_strings, obf_parse_errs) =
        collect_source_files_and_strings(obfuscated_dir, obf_excludes);

    let file_recovery_pct = if orig_files.is_empty() {
        0.0
    } else {
        let matched = orig_files.intersection(&obf_files).count();
        (matched as f64 / orig_files.len() as f64) * 100.0
    };

    let baseline_string_literals = orig_strings.len();
    let leaked_string_literals = orig_strings.intersection(&obf_strings).count();
    let string_leak_pct = if orig_strings.is_empty() {
        0.0
    } else {
        (leaked_string_literals as f64 / baseline_string_literals as f64) * 100.0
    };

    SourceLeakMetrics {
        file_recovery_pct,
        baseline_string_literals,
        leaked_string_literals,
        string_leak_pct,
        parse_errors: obf_parse_errs,
    }
}

/// Computes a composite leak exposure score in `[0.0, 100.0]` (lower is better; `0.0` means zero detected leaks).
#[allow(clippy::too_many_arguments)]
pub fn compute_leak_score(
    filtered_symbol_recovery_pct: f64,
    edge_recovery_pct: f64,
    file_recovery_pct: f64,
    string_leak_pct: f64,
    leaked_doc_files: usize,
    leaked_secrets: usize,
    binary_nm_leaks: usize,
    binary_obf_symbol_leaks: usize,
    binary_string_leaks: usize,
) -> f64 {
    let hard_leaks = leaked_doc_files
        .saturating_add(leaked_secrets)
        .saturating_add(binary_nm_leaks)
        .saturating_add(binary_obf_symbol_leaks)
        .saturating_add(binary_string_leaks);
    let hard_penalty = ((hard_leaks as f64) * 10.0).min(60.0);

    let mut score = 0.35 * filtered_symbol_recovery_pct
        + 0.15 * edge_recovery_pct
        + 0.20 * file_recovery_pct
        + 0.30 * string_leak_pct
        + hard_penalty;

    // Any leaked secret is a critical exposure: enforce a high floor so it cannot be masked.
    if leaked_secrets > 0 {
        score = score.max(85.0);
    }

    score.clamp(0.0, 100.0)
}
