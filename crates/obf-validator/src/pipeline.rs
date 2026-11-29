use crate::cargo::{
    run_cargo_check_detailed, run_cargo_validation_with_jobs, CargoDiagnosticTargets,
};
use crate::error::ValidatorError;
use crate::mod_obf::obfuscate_private_module_files_with_root;
use crate::progress::ProgressReporter;
use crate::report::{BloatWarning, ObfuscateReport};
use crate::workspace::{
    cargo_crate_root_entry_paths, cargo_forbids_unsafe_excluding, cargo_forbids_unsafe_for_crate,
    collect_cargo_forbidden_lints, collect_forbidden_lints_for_crate,
    copy_project_tree_with_audit_excluding, ensure_standalone_workspace_with_build_config,
    write_file_if_changed,
};
use obf_artifact_scanner::{
    classify_path_with_config, collect_strict_excluded_rels, is_path_inside_or_equal,
    is_rel_excluded, scan_project_artifacts_excluding, ArtifactCategory,
};
use obf_codegen::{collect_file_forbidden_lints, generate, generate_in_place, CodegenOptions};
use obf_config::{BudgetAction, ObfConfig};
use obf_mapping::MappingStore;
use obf_parser::{
    collect_excluded_file_references, collect_static_param_fns, file_forbids_unsafe,
    file_has_no_std, parse_rust_file, resolve_symbols_with_scope, CrateContext, ObfError, ObfPass,
    PassContext, SymbolTable,
};
use obf_passes::PassPipeline;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use walkdir::WalkDir;

fn normalize_rel_path_buf(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::Normal(s) => {
                parts.push(s.to_string_lossy().into_owned());
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {}
        }
    }
    parts.join("/")
}

fn expr_uses_out_dir(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Macro(em) => {
            if em
                .mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "env" || s.ident == "option_env")
            {
                if let Ok(lit) = syn::parse2::<syn::LitStr>(em.mac.tokens.clone()) {
                    return lit.value() == "OUT_DIR";
                }
            }
            false
        }
        syn::Expr::Group(g) => expr_uses_out_dir(&g.expr),
        syn::Expr::Paren(p) => expr_uses_out_dir(&p.expr),
        _ => false,
    }
}

fn extract_include_rs_paths(expr: &syn::Expr, out: &mut Vec<String>) {
    match expr {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(s),
            ..
        }) => {
            let val = s.value();
            if val.ends_with(".rs") {
                out.push(val);
            }
        }
        syn::Expr::Macro(em) => {
            if em
                .mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "concat")
            {
                if let Ok(args) = syn::parse::Parser::parse2(
                    Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated,
                    em.mac.tokens.clone(),
                ) {
                    if args.iter().any(expr_uses_out_dir) {
                        return;
                    }
                    for arg in &args {
                        extract_include_rs_paths(arg, out);
                    }
                }
            }
        }
        syn::Expr::Group(g) => extract_include_rs_paths(&g.expr, out),
        syn::Expr::Paren(p) => extract_include_rs_paths(&p.expr, out),
        _ => {}
    }
}

struct IncludeMacroCollector {
    paths: Vec<String>,
}

impl<'ast> Visit<'ast> for IncludeMacroCollector {
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if node
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "include")
        {
            if let Ok(expr) = syn::parse2::<syn::Expr>(node.tokens.clone()) {
                extract_include_rs_paths(&expr, &mut self.paths);
            }
        }
        syn::visit::visit_macro(self, node);
    }
}

fn collect_included_files_from_ast(
    caller_rel_path: &str,
    ast: &syn::File,
    included: &mut HashSet<String>,
) {
    let mut collector = IncludeMacroCollector { paths: Vec::new() };
    collector.visit_file(ast);
    if collector.paths.is_empty() {
        return;
    }

    let caller_dir = Path::new(caller_rel_path)
        .parent()
        .unwrap_or_else(|| Path::new(""));

    for raw in collector.paths {
        let normalized_raw = raw.replace('\\', "/");
        if normalized_raw.starts_with('/') {
            let trimmed = normalized_raw.trim_start_matches('/');
            for ancestor in caller_dir.ancestors() {
                let candidate = normalize_rel_path_buf(&ancestor.join(trimmed));
                if !candidate.is_empty() && candidate != caller_rel_path {
                    included.insert(candidate);
                }
            }
        } else {
            let rel_candidate = normalize_rel_path_buf(&caller_dir.join(&normalized_raw));
            if !rel_candidate.is_empty() && rel_candidate != caller_rel_path {
                included.insert(rel_candidate);
            }
        }
    }
}

fn render_ast(
    ast: &syn::File,
    strip_docs: bool,
    emit_allow_header: bool,
    crate_forbidden_lints: &HashSet<String>,
) -> std::io::Result<String> {
    let opts = CodegenOptions::new()
        .with_strip_docs(strip_docs)
        .with_emit_allow_header(emit_allow_header)
        .with_crate_forbidden_lints(crate_forbidden_lints.clone());
    generate(ast, &opts)
        .map(|g| g.code)
        .map_err(std::io::Error::other)
}

fn render_ast_in_place(
    ast: &mut syn::File,
    strip_docs: bool,
    emit_allow_header: bool,
    crate_forbidden_lints: &HashSet<String>,
) -> std::io::Result<String> {
    let opts = CodegenOptions::new()
        .with_strip_docs(strip_docs)
        .with_emit_allow_header(emit_allow_header)
        .with_crate_forbidden_lints(crate_forbidden_lints.clone());
    generate_in_place(ast, &opts)
        .map(|g| g.code)
        .map_err(std::io::Error::other)
}

fn write_units_with_included(
    output: &Path,
    units: &[(String, syn::File, SymbolTable, ObfConfig)],
    included_files: &HashSet<String>,
    per_unit_forbidden: &[HashSet<String>],
) -> std::io::Result<(usize, Vec<usize>)> {
    let mut total_lines = 0usize;
    let mut per_unit_lines = Vec::with_capacity(units.len());
    for ((rel_path, ast, _, file_cfg), forbidden) in units.iter().zip(per_unit_forbidden.iter()) {
        let emit_allow_header = !included_files.contains(rel_path);
        let code = render_ast(
            ast,
            !file_cfg.general.keep_docs,
            emit_allow_header,
            forbidden,
        )?;
        let lines = code.lines().count();
        total_lines += lines;
        per_unit_lines.push(lines);
        let dest_file = output.join(rel_path);
        write_file_if_changed(&dest_file, code.as_bytes())?;
    }
    Ok((total_lines, per_unit_lines))
}

fn write_units_in_place_with_included(
    output: &Path,
    units: &mut [(String, syn::File, SymbolTable, ObfConfig)],
    included_files: &HashSet<String>,
    per_unit_forbidden: &[HashSet<String>],
) -> std::io::Result<(usize, Vec<usize>)> {
    let mut total_lines = 0usize;
    let mut per_unit_lines = Vec::with_capacity(units.len());
    for ((rel_path, ast, _, file_cfg), forbidden) in units.iter_mut().zip(per_unit_forbidden.iter())
    {
        let emit_allow_header = !included_files.contains(rel_path);
        let code = render_ast_in_place(
            ast,
            !file_cfg.general.keep_docs,
            emit_allow_header,
            forbidden,
        )?;
        let lines = code.lines().count();
        total_lines += lines;
        per_unit_lines.push(lines);
        let dest_file = output.join(rel_path);
        write_file_if_changed(&dest_file, code.as_bytes())?;
    }
    Ok((total_lines, per_unit_lines))
}

fn crate_package_name(crate_root: &Path) -> Option<String> {
    let manifest_path = crate_root.join("Cargo.toml");
    let raw = std::fs::read_to_string(manifest_path).ok()?;
    let doc: toml::Table = toml::from_str(&raw).ok()?;
    doc.get("package")?
        .get("name")?
        .as_str()
        .map(str::to_string)
}

fn nearest_crate_root(path: &Path) -> Option<PathBuf> {
    let start = if path.is_file() { path.parent()? } else { path };
    for dir in start.ancestors() {
        if dir.join("Cargo.toml").is_file() {
            return Some(dir.to_path_buf());
        }
        if dir.join(".git").exists() {
            break;
        }
    }
    None
}

fn is_heavy_bloat_pass(pass_name: &str) -> bool {
    matches!(pass_name, "control-flow" | "dead-code" | "numeric")
}

fn calc_expansion_pct(orig_lines: usize, after_lines: usize) -> u32 {
    if orig_lines == 0 {
        return 100;
    }
    ((after_lines as u64).saturating_mul(100) / (orig_lines as u64)).min(u32::MAX as u64) as u32
}

fn exceeds_budget(orig_lines: usize, after_lines: usize, max_pct: u32) -> bool {
    orig_lines >= 20
        && (after_lines as u64).saturating_mul(100)
            > (orig_lines as u64).saturating_mul(max_pct as u64)
}

fn check_and_collect_budget_results(
    units: &[SourceUnit],
    bloat_warnings: &mut Vec<BloatWarning>,
) -> Result<(), ValidatorError> {
    let mut violations: Vec<(u32, String, usize, usize, u32)> = Vec::new();
    for unit in units {
        let Some(max_pct) = unit.file_cfg.budget.max_expansion_pct else {
            continue;
        };
        if !exceeds_budget(unit.orig_lines, unit.last_rendered_lines, max_pct) {
            continue;
        }
        let expansion_pct = calc_expansion_pct(unit.orig_lines, unit.last_rendered_lines);
        match unit.file_cfg.budget.on_exceed {
            BudgetAction::Error => {
                violations.push((
                    expansion_pct,
                    unit.rel_path.clone(),
                    unit.orig_lines,
                    unit.last_rendered_lines,
                    max_pct,
                ));
            }
            BudgetAction::Warn | BudgetAction::Cap => {
                let already_capped = bloat_warnings
                    .iter()
                    .any(|w| w.capped && w.rel_path == unit.rel_path);
                if !already_capped {
                    bloat_warnings.push(BloatWarning {
                        rel_path: unit.rel_path.clone(),
                        pass: None,
                        lines_before: unit.orig_lines,
                        lines_after: unit.last_rendered_lines,
                        expansion_pct,
                        capped: false,
                    });
                }
            }
        }
    }
    if !violations.is_empty() {
        violations.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let summary = violations
            .into_iter()
            .take(20)
            .map(|(pct, rel, before, after, limit)| {
                format!("  - {rel}: {before} -> {after} lines ({pct}% > max {limit}%)")
            })
            .collect::<Vec<_>>()
            .join("\n");
        return Err(ValidatorError::BudgetExceeded { summary });
    }
    Ok(())
}

fn crate_root_for_file(input: &Path, rel_path: &str) -> PathBuf {
    let file_path = input.join(rel_path);
    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if !dir.starts_with(input) {
            break;
        }
        if dir.join("Cargo.toml").is_file() {
            return dir.to_path_buf();
        }
        if dir == input {
            break;
        }
        cur = dir.parent();
    }
    input.to_path_buf()
}

#[derive(Clone)]
struct SourceUnit {
    rel_path: String,
    ast: syn::File,
    has_obf_hint: bool,
    symbols: SymbolTable,
    file_cfg: ObfConfig,
    crate_root: PathBuf,
    allow_unsafe: bool,
    is_no_std: bool,
    forbidden_lints: HashSet<String>,
    orig_lines: usize,
    last_rendered_lines: usize,
}

struct ExcludedPhase1 {
    rel_path: String,
    crate_root: PathBuf,
    is_stripped_test: bool,
    forbids_unsafe: bool,
    file_forbidden_lints: HashSet<String>,
    protected_items: HashSet<String>,
    protected_fields: HashSet<String>,
    static_param_fns: HashSet<String>,
    included_files: HashSet<String>,
}

enum Phase1Outcome {
    Excluded(Box<ExcludedPhase1>),
    Loaded {
        rel_path: String,
        src_code: String,
        orig_lines: usize,
        file_cfg: Box<ObfConfig>,
        crate_root: PathBuf,
    },
}

fn rel_path_in_crate(input: &Path, crate_root: &Path, rel_path: &str) -> String {
    let abs = input.join(rel_path);
    abs.strip_prefix(crate_root)
        .unwrap_or_else(|_| Path::new(rel_path))
        .to_string_lossy()
        .replace('\\', "/")
}

#[allow(clippy::too_many_arguments)]
fn record_file_forbid_unsafe(
    forbids_unsafe: bool,
    input: &Path,
    crate_root: &Path,
    rel_path: &str,
    crate_entries_cache: &mut HashMap<PathBuf, HashSet<String>>,
    crate_root_forbids_unsafe: &mut HashMap<PathBuf, bool>,
    forbid_mod_prefixes: &mut HashMap<PathBuf, Vec<String>>,
) {
    if !forbids_unsafe {
        return;
    }
    let rel_in_crate = rel_path_in_crate(input, crate_root, rel_path);
    let entry_paths = crate_entries_cache
        .entry(crate_root.to_path_buf())
        .or_insert_with(|| cargo_crate_root_entry_paths(crate_root));
    if entry_paths.contains(&rel_in_crate) {
        crate_root_forbids_unsafe.insert(crate_root.to_path_buf(), true);
        return;
    }
    if let Some(dir_prefix) = rel_in_crate.strip_suffix("mod.rs") {
        if !dir_prefix.is_empty() {
            forbid_mod_prefixes
                .entry(crate_root.to_path_buf())
                .or_default()
                .push(dir_prefix.to_string());
        }
        return;
    }
    if let Some(dir_prefix) = rel_in_crate.strip_suffix("main.rs") {
        if !dir_prefix.is_empty() {
            forbid_mod_prefixes
                .entry(crate_root.to_path_buf())
                .or_default()
                .push(dir_prefix.to_string());
        }
        return;
    }
    if rel_in_crate.starts_with("src/") {
        if let Some(stem) = rel_in_crate.strip_suffix(".rs") {
            let mod_prefix = format!("{stem}/");
            forbid_mod_prefixes
                .entry(crate_root.to_path_buf())
                .or_default()
                .push(mod_prefix);
        }
    }
}

const MAX_FALLBACK_EXPAND_ROUNDS: usize = 1;
const MAX_PER_FILE_ROLLBACK_ROUNDS: usize = 3;

fn is_parallel_pass(pass: &dyn ObfPass) -> bool {
    !pass.mutates_symbols() && pass.name() != "server-split"
}

/// Per-file rollback is only sound for passes that operate independently on each `syn::File`
/// without mutating shared crate symbols (`numeric`, `dead-code`, `string-encrypt`, `control-flow`,
/// `virtualize`). Cross-file passes (`rename`, `runtime-shield`, `server-split`, `mod-obf`)
/// always use full per-pass rollback.
fn is_per_file_rollback_eligible(pass: &dyn ObfPass) -> bool {
    is_parallel_pass(pass) && !pass.mutates_symbols()
}

/// Pure state transition for targeted `-p` fallback expansion on final full-workspace failure.
/// Guarantees termination:
/// - If `current_targets` is already empty (full-workspace check already ran) -> `None` (stop).
/// - If `expand_round < max_expand_rounds` and `final_failed_packages` adds at least one new
///   package -> `Some(expanded_targets)`.
/// - Otherwise -> `Some(Vec::new())` (fall back to a single final full-workspace pass).
pub(crate) fn next_fallback_target_packages(
    current_targets: &[String],
    final_failed_packages: &[String],
    expand_round: usize,
    max_expand_rounds: usize,
) -> Option<Vec<String>> {
    if current_targets.is_empty() {
        return None;
    }
    if expand_round < max_expand_rounds {
        let mut expanded = current_targets.to_vec();
        let mut added_any = false;
        for pkg in final_failed_packages {
            if !expanded.iter().any(|existing| existing == pkg) {
                expanded.push(pkg.clone());
                added_any = true;
            }
        }
        if added_any {
            return Some(expanded);
        }
    }
    Some(Vec::new())
}

fn normalize_rel_path_for_match(raw: &str, output_root: &Path) -> String {
    let norm = raw.trim().replace('\\', "/");
    let out_norm = output_root.to_string_lossy().replace('\\', "/");
    let out_prefix = if out_norm.ends_with('/') {
        out_norm
    } else {
        format!("{out_norm}/")
    };
    let rel = norm
        .strip_prefix(&out_prefix)
        .unwrap_or(&norm)
        .strip_prefix("./")
        .unwrap_or(norm.strip_prefix(&out_prefix).unwrap_or(&norm));
    rel.to_string()
}

fn pass_might_be_active(pass: &dyn ObfPass, has_obf_hint: bool, cfg: &ObfConfig) -> bool {
    if pass.name() == "virtualize" && cfg.virtualize.suppressed {
        return false;
    }
    if pass.enabled(cfg) {
        return true;
    }
    if (pass.name() == "virtualize" && !cfg.virtualize.targets.is_empty())
        || (pass.name() == "server-split" && !cfg.server_split.targets.is_empty())
    {
        return true;
    }
    pass.obf_attr_flag().is_some() && has_obf_hint
}

fn write_source_units_parallel(
    output: &Path,
    units: &mut [SourceUnit],
    included_files: &HashSet<String>,
    dry_run: bool,
) -> Result<usize, ValidatorError> {
    let mut rendered: Vec<(PathBuf, String)> = Vec::with_capacity(units.len());
    let mut total_lines = 0usize;
    for unit in units.iter_mut() {
        let emit_allow_header = !included_files.contains(&unit.rel_path);
        let code = render_ast(
            &unit.ast,
            !unit.file_cfg.general.keep_docs,
            emit_allow_header,
            &unit.forbidden_lints,
        )?;
        let lines = code.lines().count();
        unit.last_rendered_lines = lines;
        total_lines += lines;
        if !dry_run {
            rendered.push((output.join(&unit.rel_path), code));
        }
    }
    if !dry_run {
        rendered
            .par_iter()
            .try_for_each(|(dest_file, code)| write_file_if_changed(dest_file, code.as_bytes()))?;
    }
    Ok(total_lines)
}

struct ManifestDiskSnapshot {
    entries: Vec<(PathBuf, Option<Vec<u8>>)>,
}

impl ManifestDiskSnapshot {
    fn capture(units: &[SourceUnit]) -> Self {
        let mut paths: Vec<PathBuf> = Vec::new();
        for unit in units {
            let raw = unit.file_cfg.server_split.manifest_output.trim();
            if raw.is_empty() {
                continue;
            }
            let p = PathBuf::from(raw);
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
        paths.sort();
        let entries = paths
            .into_iter()
            .map(|p| {
                let bytes = std::fs::read(&p).ok();
                (p, bytes)
            })
            .collect();
        Self { entries }
    }

    fn restore(&self) {
        for (path, prev) in &self.entries {
            match prev {
                Some(bytes) => {
                    if let Err(e) = crate::workspace::write_secret_file_atomic(path, bytes) {
                        eprintln!(
                            "[rusob] warning: failed to restore server-split manifest '{}': {e}",
                            path.display()
                        );
                    }
                }
                None => {
                    if let Err(e) = crate::workspace::reject_symlinked_ancestors(path) {
                        eprintln!(
                            "[rusob] warning: refusing unsafe manifest rollback on '{}': {e}",
                            path.display()
                        );
                        continue;
                    }
                    match std::fs::symlink_metadata(path) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            eprintln!(
                                "[rusob] warning: refusing to remove symlink manifest '{}'",
                                path.display()
                            );
                        }
                        Ok(_) => {
                            if let Err(e) = std::fs::remove_file(path) {
                                eprintln!(
                                    "[rusob] warning: failed to remove rolled-back manifest '{}': {e}",
                                    path.display()
                                );
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            eprintln!(
                                "[rusob] warning: failed to inspect manifest '{}' during rollback: {e}",
                                path.display()
                            );
                        }
                    }
                }
            }
        }
    }
}

struct SinglePassUnitOutcome {
    active: bool,
    new_ast: Option<syn::File>,
    new_symbols: Option<SymbolTable>,
    warning: Option<BloatWarning>,
    pass_err: Option<ValidatorError>,
}

type SinglePassResult = (
    bool,
    Option<ValidatorError>,
    Vec<(usize, syn::File, SymbolTable)>,
    Vec<BloatWarning>,
);

fn run_single_parallel_pass(
    pass: &dyn ObfPass,
    units: &mut [SourceUnit],
    included_files: &HashSet<String>,
    progress: Option<&ProgressReporter>,
) -> Result<SinglePassResult, ValidatorError> {
    let bar = progress.map(|p| p.stage_bar(pass.name()));
    let mut outcomes = Vec::with_capacity(units.len());
    for unit in units.iter() {
        let is_included = included_files.contains(&unit.rel_path);
        if is_included
            || !pass_might_be_active(pass, unit.has_obf_hint, &unit.file_cfg)
            || !PassPipeline::is_pass_active_for_file(pass, &unit.ast, &unit.file_cfg)
        {
            if let Some(b) = &bar {
                b.inc(1);
            }
            outcomes.push(SinglePassUnitOutcome {
                active: false,
                new_ast: None,
                new_symbols: None,
                warning: None,
                pass_err: None,
            });
            continue;
        }
        let check_cap = is_heavy_bloat_pass(pass.name())
            && unit.file_cfg.budget.on_exceed == BudgetAction::Cap
            && unit.file_cfg.budget.max_expansion_pct.is_some()
            && unit.orig_lines >= 20;
        let before_pass_ast = check_cap.then(|| unit.ast.clone());
        let mut working_ast = unit.ast.clone();
        let mut local_mapping = MappingStore::new(unit.file_cfg.general.seed);
        let mut working_symbols = unit.symbols.clone();
        #[allow(unused_variables)]
        let map_hash_before = if cfg!(debug_assertions) {
            local_mapping.entries_checksum()
        } else {
            0
        };
        let crate_ctx = CrateContext {
            crate_root: unit.crate_root.to_string_lossy().into_owned(),
            allow_unsafe_code: unit.allow_unsafe,
            is_no_std: unit.is_no_std,
        };
        let mut ctx = PassContext::new(
            &unit.file_cfg,
            &mut working_symbols,
            &mut local_mapping,
            unit.rel_path.clone(),
        )
        .with_crate_context(&crate_ctx);
        ctx.reseed_for_pass(pass.name());
        let run_res = pass.run(&mut working_ast, &mut ctx);
        debug_assert!(
            local_mapping.entries_checksum() == map_hash_before,
            "pass '{}' unexpectedly modified MappingStore entries",
            pass.name()
        );
        match run_res {
            Ok(()) => {
                if let Some(b) = &bar {
                    b.inc(1);
                }
                let mut capped_warning = None;
                let mut pass_capped = false;
                if let (Some(prev_ast), Some(max_pct)) =
                    (before_pass_ast, unit.file_cfg.budget.max_expansion_pct)
                {
                    let est_lines = render_ast(
                        &working_ast,
                        !unit.file_cfg.general.keep_docs,
                        !is_included,
                        &unit.forbidden_lints,
                    )?
                    .lines()
                    .count();
                    if exceeds_budget(unit.orig_lines, est_lines, max_pct) {
                        working_ast = prev_ast;
                        pass_capped = true;
                        capped_warning = Some(BloatWarning {
                            rel_path: unit.rel_path.clone(),
                            pass: Some(pass.name()),
                            lines_before: unit.orig_lines,
                            lines_after: est_lines,
                            expansion_pct: calc_expansion_pct(unit.orig_lines, est_lines),
                            capped: true,
                        });
                    }
                }
                outcomes.push(SinglePassUnitOutcome {
                    active: !pass_capped,
                    new_ast: (!pass_capped).then_some(working_ast),
                    new_symbols: (!pass_capped).then_some(working_symbols),
                    warning: capped_warning,
                    pass_err: None,
                });
            }
            Err(e) => {
                outcomes.push(SinglePassUnitOutcome {
                    active: true,
                    new_ast: None,
                    new_symbols: None,
                    warning: None,
                    pass_err: Some(ValidatorError::Obf {
                        file: unit.rel_path.clone(),
                        source: e,
                    }),
                });
            }
        }
    }

    let any_active = outcomes.iter().any(|o| o.active);
    if outcomes.iter().any(|o| o.pass_err.is_some()) {
        if let Some(b) = &bar {
            b.finish_err("failed");
        }
        let first_err = outcomes.into_iter().find_map(|o| o.pass_err);
        return Ok((any_active, first_err, Vec::new(), Vec::new()));
    }

    let mut prev_snaps = Vec::new();
    let mut warnings = Vec::new();
    for (idx, (unit, outcome)) in units.iter_mut().zip(outcomes).enumerate() {
        if let Some(w) = outcome.warning {
            warnings.push(w);
        }
        if let (Some(new_ast), Some(new_syms)) = (outcome.new_ast, outcome.new_symbols) {
            let prev_ast = std::mem::replace(&mut unit.ast, new_ast);
            let prev_syms = std::mem::replace(&mut unit.symbols, new_syms);
            prev_snaps.push((idx, prev_ast, prev_syms));
        }
    }
    Ok((any_active, None, prev_snaps, warnings))
}

struct BatchUnitOutcome {
    active_flags: Vec<bool>,
    new_ast: Option<syn::File>,
    rendered_code: Option<String>,
    new_symbols: Option<SymbolTable>,
    lines_after: usize,
    warnings: Vec<BloatWarning>,
    failed: bool,
}

fn run_parallel_batch_optimistic(
    batch: &[Box<dyn ObfPass>],
    units: &mut [SourceUnit],
    included_files: &HashSet<String>,
    output: &Path,
    dry_run: bool,
    emit_final_output: bool,
    progress: &ProgressReporter,
) -> Result<(Vec<bool>, bool, usize, Vec<BloatWarning>), ValidatorError> {
    let batch_len = batch.len();
    let label = if batch_len == 1 {
        batch[0].name()
    } else if emit_final_output {
        "passes+codegen"
    } else {
        "parallel-passes"
    };
    let bar = progress.stage_bar(label);

    let mut outcomes = Vec::with_capacity(units.len());
    for unit in units.iter() {
        let is_included = included_files.contains(&unit.rel_path);
        let maybe_any_active = !is_included
            && batch
                .iter()
                .any(|p| pass_might_be_active(p.as_ref(), unit.has_obf_hint, &unit.file_cfg));

        if !maybe_any_active && !emit_final_output {
            bar.inc(1);
            outcomes.push(BatchUnitOutcome {
                active_flags: vec![false; batch_len],
                new_ast: None,
                rendered_code: None,
                new_symbols: None,
                lines_after: unit.last_rendered_lines,
                warnings: Vec::new(),
                failed: false,
            });
            continue;
        }

        let mut active_flags = vec![false; batch_len];
        let mut any_unit_active = false;
        let mut working_ast_opt: Option<syn::File> = None;
        let mut working_symbols_opt: Option<SymbolTable> = None;
        let mut unit_warnings: Vec<BloatWarning> = Vec::new();

        if !is_included && maybe_any_active {
            let mut working_ast = unit.ast.clone();
            let mut working_symbols = unit.symbols.clone();
            let mut local_mapping = MappingStore::new(unit.file_cfg.general.seed);
            #[allow(unused_variables)]
            let map_hash_before = if cfg!(debug_assertions) {
                local_mapping.entries_checksum()
            } else {
                0
            };
            let mut unit_failed = false;
            for (b_idx, pass) in batch.iter().enumerate() {
                if PassPipeline::is_pass_active_for_file(
                    pass.as_ref(),
                    &working_ast,
                    &unit.file_cfg,
                ) {
                    let check_cap = is_heavy_bloat_pass(pass.name())
                        && unit.file_cfg.budget.on_exceed == BudgetAction::Cap
                        && unit.file_cfg.budget.max_expansion_pct.is_some()
                        && unit.orig_lines >= 20;
                    let before_pass_ast = check_cap.then(|| working_ast.clone());
                    let crate_ctx = CrateContext {
                        crate_root: unit.crate_root.to_string_lossy().into_owned(),
                        allow_unsafe_code: unit.allow_unsafe,
                        is_no_std: unit.is_no_std,
                    };
                    let mut ctx = PassContext::new(
                        &unit.file_cfg,
                        &mut working_symbols,
                        &mut local_mapping,
                        unit.rel_path.clone(),
                    )
                    .with_crate_context(&crate_ctx);
                    ctx.reseed_for_pass(pass.name());
                    let run_res = pass.run(&mut working_ast, &mut ctx);
                    debug_assert!(
                        local_mapping.entries_checksum() == map_hash_before,
                        "pass '{}' unexpectedly modified MappingStore entries",
                        pass.name()
                    );
                    if run_res.is_err() {
                        unit_failed = true;
                        break;
                    }
                    let mut capped = false;
                    if let (Some(prev_ast), Some(max_pct)) =
                        (before_pass_ast, unit.file_cfg.budget.max_expansion_pct)
                    {
                        let est_lines = render_ast(
                            &working_ast,
                            !unit.file_cfg.general.keep_docs,
                            !is_included,
                            &unit.forbidden_lints,
                        )?
                        .lines()
                        .count();
                        if exceeds_budget(unit.orig_lines, est_lines, max_pct) {
                            working_ast = prev_ast;
                            capped = true;
                            unit_warnings.push(BloatWarning {
                                rel_path: unit.rel_path.clone(),
                                pass: Some(pass.name()),
                                lines_before: unit.orig_lines,
                                lines_after: est_lines,
                                expansion_pct: calc_expansion_pct(unit.orig_lines, est_lines),
                                capped: true,
                            });
                        }
                    }
                    if !capped {
                        active_flags[b_idx] = true;
                        any_unit_active = true;
                    }
                }
            }
            if unit_failed {
                bar.finish_err("failed");
                return Ok((active_flags, true, 0, Vec::new()));
            }
            if any_unit_active {
                working_ast_opt = Some(working_ast);
                working_symbols_opt = Some(working_symbols);
            }
        }

        let outcome = if emit_final_output {
            let ast_ref = working_ast_opt.as_ref().unwrap_or(&unit.ast);
            let code = render_ast(
                ast_ref,
                !unit.file_cfg.general.keep_docs,
                !is_included,
                &unit.forbidden_lints,
            )?;
            let lines = code.lines().count();
            BatchUnitOutcome {
                active_flags,
                new_ast: working_ast_opt,
                rendered_code: (!dry_run).then_some(code),
                new_symbols: working_symbols_opt,
                lines_after: lines,
                warnings: unit_warnings,
                failed: false,
            }
        } else {
            BatchUnitOutcome {
                active_flags,
                new_ast: working_ast_opt,
                rendered_code: None,
                new_symbols: working_symbols_opt,
                lines_after: unit.last_rendered_lines,
                warnings: unit_warnings,
                failed: false,
            }
        };
        bar.inc(1);
        outcomes.push(outcome);
    }

    let mut active_per_pass = vec![false; batch_len];
    let mut any_failed = false;
    let mut total_lines = 0usize;
    let mut all_warnings = Vec::new();
    for outcome in &outcomes {
        if outcome.failed {
            any_failed = true;
        }
        total_lines += outcome.lines_after;
        for (i, &a) in outcome.active_flags.iter().enumerate() {
            if a {
                active_per_pass[i] = true;
            }
        }
    }

    if !any_failed {
        let mut to_write: Vec<(PathBuf, String)> = Vec::new();
        for (unit, outcome) in units.iter_mut().zip(outcomes) {
            all_warnings.extend(outcome.warnings);
            if emit_final_output {
                unit.last_rendered_lines = outcome.lines_after;
                if let Some(code) = outcome.rendered_code {
                    to_write.push((output.join(&unit.rel_path), code));
                }
            }
            if let Some(new_ast) = outcome.new_ast {
                unit.ast = new_ast;
            }
            if let Some(new_syms) = outcome.new_symbols {
                unit.symbols = new_syms;
            }
        }
        if emit_final_output && !dry_run && !to_write.is_empty() {
            to_write.par_iter().try_for_each(|(dest_file, code)| {
                write_file_if_changed(dest_file, code.as_bytes())
            })?;
        }
    }

    Ok((active_per_pass, any_failed, total_lines, all_warnings))
}

fn ensure_recoverable_server_split_key(
    file_cfg: &ObfConfig,
    ast: &syn::File,
    dry_run: bool,
) -> Result<(), ValidatorError> {
    if dry_run || file_cfg.server_split.allow_dev_fallback {
        return Ok(());
    }
    if !file_cfg.server_split.manifest_output.trim().is_empty() {
        return Ok(());
    }
    let has_env_key = std::env::var("RUSOB_SERVER_MASTER_KEY")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());
    if has_env_key {
        return Ok(());
    }
    let server_split_requested = file_cfg.server_split.enabled
        || !file_cfg.server_split.targets.is_empty()
        || obf_passes::file_has_obf_flag(ast, "server");
    if server_split_requested {
        return Err(ValidatorError::ArtifactPolicy(
            "server_split requires RUSOB_SERVER_MASTER_KEY or a non-empty server_split.manifest_output (or allow_dev_fallback = true) so extracted functions are not locked with an unrecoverable ephemeral key"
                .to_string(),
        ));
    }
    Ok(())
}

fn resolve_artifact_dirs(
    cfg: &ObfConfig,
    input_base: &Path,
    output_base: &Path,
    final_output_base: &Path,
) -> Result<(Option<PathBuf>, Option<PathBuf>), ValidatorError> {
    let resolve_rel = |raw: &str| {
        let p = PathBuf::from(raw);
        if p.is_absolute() {
            p
        } else {
            input_base.join(p)
        }
    };
    let dist_dir = cfg
        .artifacts
        .dist_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(resolve_rel);
    let private_dir = cfg
        .artifacts
        .private_artifacts_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(resolve_rel);

    if let Some(ref dist_d) = dist_dir {
        if is_path_inside_or_equal(input_base, dist_d) {
            return Err(ValidatorError::ArtifactPolicy(format!(
                "dist_dir '{}' cannot equal or enclose input '{}'",
                dist_d.display(),
                input_base.display()
            )));
        }
        if is_path_inside_or_equal(output_base, dist_d)
            || is_path_inside_or_equal(final_output_base, dist_d)
        {
            return Err(ValidatorError::ArtifactPolicy(format!(
                "dist_dir '{}' cannot equal or enclose output '{}'",
                dist_d.display(),
                final_output_base.display()
            )));
        }
        if is_path_inside_or_equal(dist_d, output_base)
            || is_path_inside_or_equal(dist_d, final_output_base)
        {
            return Err(ValidatorError::ArtifactPolicy(format!(
                "dist_dir '{}' cannot reside inside obfuscated output '{}'",
                dist_d.display(),
                final_output_base.display()
            )));
        }
    }

    if let (Some(priv_d), Some(dist_d)) = (&private_dir, &dist_dir) {
        if is_path_inside_or_equal(priv_d, dist_d) {
            return Err(ValidatorError::ArtifactPolicy(format!(
                "private_artifacts_dir '{}' cannot reside inside dist_dir '{}'",
                priv_d.display(),
                dist_d.display()
            )));
        }
    }
    Ok((private_dir, dist_dir))
}

fn resolve_private_output_path(
    raw_out: &str,
    private_dir: Option<&Path>,
    default_base: Option<&Path>,
    final_check_base: Option<&Path>,
    dist_dir: Option<&Path>,
    label: &str,
) -> Result<Option<PathBuf>, ValidatorError> {
    let trimmed = raw_out.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let raw_path = Path::new(trimmed);
    let resolved = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else if let Some(priv_d) = private_dir {
        let rel = raw_path
            .strip_prefix("target")
            .ok()
            .filter(|r| !r.as_os_str().is_empty())
            .unwrap_or(raw_path);
        priv_d.join(rel)
    } else if let Some(base) = default_base {
        base.join(raw_path)
    } else {
        raw_path.to_path_buf()
    };

    if let Some(dist) = dist_dir {
        if is_path_inside_or_equal(&resolved, dist) {
            return Err(ValidatorError::ArtifactPolicy(format!(
                "{label} path '{}' cannot reside inside dist_dir '{}'",
                resolved.display(),
                dist.display()
            )));
        }
        // When staging into a sibling temp directory, also verify the post-swap final destination.
        if !raw_path.is_absolute() && private_dir.is_none() {
            if let Some(final_base) = final_check_base {
                let final_resolved = final_base.join(raw_path);
                if is_path_inside_or_equal(&final_resolved, dist) {
                    return Err(ValidatorError::ArtifactPolicy(format!(
                        "{label} path '{}' cannot reside inside dist_dir '{}'",
                        final_resolved.display(),
                        dist.display()
                    )));
                }
            }
        }
    }
    Ok(Some(resolved))
}

fn resolve_apply_mapping_path(
    apply_path: &str,
    input_base: &Path,
    private_dir: Option<&Path>,
    final_output_base: &Path,
) -> PathBuf {
    let raw_path = Path::new(apply_path);
    if raw_path.is_absolute() {
        return raw_path.to_path_buf();
    }
    let mut candidates = Vec::new();
    if let Some(priv_d) = private_dir {
        let stripped = raw_path
            .strip_prefix("target")
            .ok()
            .filter(|r| !r.as_os_str().is_empty())
            .unwrap_or(raw_path);
        candidates.push(priv_d.join(stripped));
        if stripped != raw_path {
            candidates.push(priv_d.join(raw_path));
        }
    }
    candidates.push(input_base.join(raw_path));
    candidates.push(final_output_base.join(raw_path));
    candidates.push(raw_path.to_path_buf());

    for cand in candidates {
        if cand.is_file() {
            return cand;
        }
    }
    input_base.join(raw_path)
}

fn single_file_rel_path(input: &Path) -> String {
    let fallback = || {
        input
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("input.rs")
            .to_string()
    };
    let abs_input = if input.is_absolute() {
        input.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(input)
    } else {
        return fallback();
    };
    let Some(start_dir) = abs_input.parent() else {
        return fallback();
    };
    for dir in start_dir.ancestors() {
        if dir.join("Cargo.toml").is_file() || dir.join("obfuscator.toml").is_file() {
            if let Ok(rel) = abs_input.strip_prefix(dir) {
                let s = rel.to_string_lossy().replace('\\', "/");
                if !s.is_empty() {
                    return s;
                }
            }
        }
        if dir.join(".git").exists() {
            break;
        }
    }
    fallback()
}

fn apply_manifest_relocation(
    file_cfg: &mut ObfConfig,
    private_dir: Option<&Path>,
    default_base: &Path,
    final_check_base: &Path,
    dist_dir: Option<&Path>,
    dry_run: bool,
) -> Result<(), ValidatorError> {
    if dry_run {
        file_cfg.server_split.manifest_output.clear();
        return Ok(());
    }
    // Always relocate manifest_output even when `server_split.enabled == false`, because
    // `#[obf(server)]` or `server_split.targets` can still activate `ServerSplitPass`.
    // Anchor relative paths under `default_base` (output dir) instead of CWD.
    if let Some(resolved) = resolve_private_output_path(
        &file_cfg.server_split.manifest_output,
        private_dir,
        Some(default_base),
        Some(final_check_base),
        dist_dir,
        "server_split.manifest_output",
    )? {
        file_cfg.server_split.manifest_output = resolved.to_string_lossy().into_owned();
    }
    Ok(())
}

pub fn obfuscate_target(
    input: &Path,
    output: &Path,
    cfg: &ObfConfig,
    dry_run: bool,
    validate_check: bool,
    validate_test: bool,
) -> Result<ObfuscateReport, ValidatorError> {
    let pipeline = PassPipeline::new();
    obfuscate_target_with_pipeline(
        input,
        output,
        cfg,
        &pipeline,
        dry_run,
        validate_check,
        validate_test,
    )
}

struct StageDirGuard {
    path: PathBuf,
    committed: bool,
}

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn preserve_unchanged_mtimes(stage_dir: &Path, existing_output: &Path) {
    for entry in WalkDir::new(stage_dir)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_str().unwrap_or("");
            name != "target" && name != ".git"
        })
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(stage_dir) else {
            continue;
        };
        let old_file = existing_output.join(rel);
        let Ok(old_meta) = std::fs::symlink_metadata(&old_file) else {
            continue;
        };
        if old_meta.file_type().is_symlink() || !old_meta.is_file() {
            continue;
        }
        let Ok(stage_meta) = entry.metadata() else {
            continue;
        };
        if old_meta.len() != stage_meta.len() {
            continue;
        }
        let Ok(mtime) = old_meta.modified() else {
            continue;
        };
        if std::fs::read(&old_file).ok() == std::fs::read(entry.path()).ok() {
            let set_res = std::fs::File::open(entry.path())
                .and_then(|f| f.set_modified(mtime))
                .or_else(|_| {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(entry.path())
                        .and_then(|f| f.set_modified(mtime))
                });
            if set_res.is_err() && stage_meta.permissions().readonly() {
                let mut writable = stage_meta.permissions();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    writable.set_mode(writable.mode() | 0o200);
                }
                #[cfg(not(unix))]
                #[allow(clippy::permissions_set_readonly_false)]
                {
                    writable.set_readonly(false);
                }
                if std::fs::set_permissions(entry.path(), writable).is_ok() {
                    let _ = std::fs::OpenOptions::new()
                        .write(true)
                        .open(entry.path())
                        .and_then(|f| f.set_modified(mtime));
                    let _ = std::fs::set_permissions(entry.path(), stage_meta.permissions());
                }
            }
        }
    }
}

pub fn obfuscate_target_with_pipeline(
    input: &Path,
    output: &Path,
    cfg: &ObfConfig,
    pipeline: &PassPipeline,
    dry_run: bool,
    validate_check: bool,
    validate_test: bool,
) -> Result<ObfuscateReport, ValidatorError> {
    if !dry_run
        && !output
            .components()
            .any(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return Err(ValidatorError::ArtifactPolicy(format!(
            "Refusing destructive or root output path '{}'",
            output.display()
        )));
    }
    if !dry_run && is_path_inside_or_equal(input, output) {
        return Err(ValidatorError::ArtifactPolicy(format!(
            "Refusing destructive output path: input '{}' equals or resides inside output '{}'",
            input.display(),
            output.display()
        )));
    }
    if !dry_run {
        crate::workspace::reject_symlinked_ancestors(output)
            .map_err(|e| ValidatorError::ArtifactPolicy(e.to_string()))?;
        if let Ok(meta) = std::fs::symlink_metadata(output) {
            if meta.file_type().is_symlink() {
                return Err(ValidatorError::ArtifactPolicy(format!(
                    "Refusing symlink output path '{}'",
                    output.display()
                )));
            }
            if input.is_dir() && !meta.is_dir() {
                return Err(ValidatorError::ArtifactPolicy(format!(
                    "Refusing non-directory output path '{}' for directory input",
                    output.display()
                )));
            }
            if input.is_file() && meta.is_dir() {
                return Err(ValidatorError::ArtifactPolicy(format!(
                    "Refusing directory output path '{}' for single-file input",
                    output.display()
                )));
            }
        }
    }
    // Atomic directory staging for directory outputs: build, obfuscate, and validate in a sibling
    // `.rusob-stage-*` directory and swap into `output` (via backup when `output` exists) only on success.
    // On any error or panic, `StageDirGuard` removes the partial staging tree cleanly.
    if !dry_run && input.is_dir() {
        let parent = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let out_name = output
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("rusob-out");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let stage_dir = parent.join(format!(
            ".{out_name}.rusob-stage-{}-{nanos}",
            std::process::id()
        ));
        let mut guard = StageDirGuard {
            path: stage_dir.clone(),
            committed: false,
        };
        let mut report = obfuscate_target_with_pipeline_inner(
            input,
            &stage_dir,
            output,
            cfg,
            pipeline,
            dry_run,
            validate_check,
            validate_test,
        )?;
        let mut backup_dir: Option<PathBuf> = None;
        if std::fs::symlink_metadata(output).is_ok() {
            preserve_unchanged_mtimes(&stage_dir, output);
            let bk = parent.join(format!(
                ".{out_name}.rusob-backup-{}-{nanos}",
                std::process::id()
            ));
            std::fs::rename(output, &bk)?;
            backup_dir = Some(bk);
        }
        if let Err(rename_err) = std::fs::rename(&stage_dir, output) {
            if let Some(ref bk) = backup_dir {
                let _ = std::fs::rename(bk, output);
            }
            return Err(rename_err.into());
        }
        guard.committed = true;
        if let Some(bk) = backup_dir {
            let _ = std::fs::remove_dir_all(bk);
        }
        if let Some(ref mp) = report.mapping_path {
            if let Ok(rel) = mp.strip_prefix(&stage_dir) {
                report.mapping_path = Some(output.join(rel));
            }
        }
        return Ok(report);
    }

    obfuscate_target_with_pipeline_inner(
        input,
        output,
        output,
        cfg,
        pipeline,
        dry_run,
        validate_check,
        validate_test,
    )
}

#[allow(clippy::too_many_arguments)]
fn obfuscate_target_with_pipeline_inner(
    input: &Path,
    output: &Path,
    final_output: &Path,
    cfg: &ObfConfig,
    pipeline: &PassPipeline,
    dry_run: bool,
    validate_check: bool,
    validate_test: bool,
) -> Result<ObfuscateReport, ValidatorError> {
    let start_time = Instant::now();
    let input_base = if input.is_file() {
        input.parent().unwrap_or_else(|| Path::new("."))
    } else {
        input
    };
    let default_output_base = if input.is_file() {
        output.parent().unwrap_or_else(|| Path::new("."))
    } else {
        output
    };
    let final_output_base = if input.is_file() {
        final_output.parent().unwrap_or_else(|| Path::new("."))
    } else {
        final_output
    };
    let (private_dir, dist_dir) =
        resolve_artifact_dirs(cfg, input_base, default_output_base, final_output_base)?;
    let resolved_mapping_out = if !dry_run && cfg.mapping.emit {
        resolve_private_output_path(
            &cfg.mapping.output,
            private_dir.as_deref(),
            Some(default_output_base),
            Some(final_output_base),
            dist_dir.as_deref(),
            "mapping.output",
        )?
    } else {
        None
    };
    let resolved_server_manifest_out = if !dry_run {
        resolve_private_output_path(
            &cfg.server_split.manifest_output,
            private_dir.as_deref(),
            Some(default_output_base),
            Some(final_output_base),
            dist_dir.as_deref(),
            "server_split.manifest_output",
        )?
    } else {
        None
    };

    let mut excluded_refs: Vec<&Path> = vec![output, final_output];
    if let Some(ref d) = dist_dir {
        excluded_refs.push(d.as_path());
    }
    if let Some(ref p) = private_dir {
        excluded_refs.push(p.as_path());
    }
    if let Some(ref m) = resolved_mapping_out {
        excluded_refs.push(m.as_path());
    }
    if let Some(ref m) = resolved_server_manifest_out {
        excluded_refs.push(m.as_path());
    }

    let artifact_audit = if cfg.artifacts.scan_enabled || cfg.artifacts.fail_on_secrets {
        Some(scan_project_artifacts_excluding(
            input,
            cfg,
            &excluded_refs,
        )?)
    } else {
        None
    };
    if cfg.artifacts.fail_on_secrets {
        if let Some(ref audit) = artifact_audit {
            if !audit.secrets.is_empty() {
                let findings = audit
                    .secrets
                    .iter()
                    .map(|f| {
                        format!(
                            "  - {}:{} [{}] {}",
                            f.rel_path, f.line, f.rule_id, f.summary
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                return Err(ValidatorError::SecretsDetected {
                    count: audit.secrets.len(),
                    findings,
                });
            }
        }
    }

    let mut mapping = if let Some(ref apply_path) = cfg.mapping.apply_mapping {
        let resolved_apply = resolve_apply_mapping_path(
            apply_path,
            input_base,
            private_dir.as_deref(),
            final_output_base,
        );
        let mut loaded = MappingStore::load_from_file(&resolved_apply)?;
        loaded.set_seed(cfg.general.seed);
        loaded
    } else {
        MappingStore::new(cfg.general.seed)
    };

    let mut processed_files = Vec::new();
    let mut skipped_files = Vec::new();
    let mut stripped_paths = Vec::new();
    let mut executed_passes = Vec::new();
    let mut rolled_back_passes = Vec::new();
    let mut rolled_back_files: Vec<(&'static str, String)> = Vec::new();
    let mut bloat_warnings: Vec<BloatWarning> = Vec::new();
    let mut lines_before = 0usize;
    let mut lines_after = 0usize;

    if input.is_file() {
        if validate_check || validate_test {
            return Err(ValidatorError::ArtifactPolicy(
                "Single-file obfuscation does not support --check or --test (requires a Cargo project directory)"
                    .to_string(),
            ));
        }
        let rel_name = single_file_rel_path(input);
        let src = std::fs::read_to_string(input)?;
        if cfg.mapping.apply_mapping.is_some() {
            mapping.prune_stale_files(&HashSet::from([rel_name.clone()]));
        }
        let orig_lines = src.lines().count();
        lines_before += orig_lines;
        let file_crate_name = nearest_crate_root(input).and_then(|r| crate_package_name(&r));
        let mut file_cfg = cfg.for_file_in_crate(&rel_name, file_crate_name.as_deref());
        apply_manifest_relocation(
            &mut file_cfg,
            private_dir.as_deref(),
            default_output_base,
            final_output_base,
            dist_dir.as_deref(),
            dry_run,
        )?;
        let mut ast = parse_rust_file(&src).map_err(|e| ValidatorError::Obf {
            file: rel_name.clone(),
            source: ObfError::Parse(e),
        })?;
        ensure_recoverable_server_split_key(&file_cfg, &ast, dry_run)?;
        let mut symbols =
            resolve_symbols_with_scope(&ast, &file_cfg.rename.keep, file_cfg.rename.scope);
        let allow_unsafe = !cargo_forbids_unsafe_excluding(input, &excluded_refs)
            && !file_forbids_unsafe(&ast.attrs);
        let crate_forbidden_lints = collect_cargo_forbidden_lints(input, &excluded_refs);
        let is_no_std = file_has_no_std(&ast);
        let mut ctx = PassContext::new(&file_cfg, &mut symbols, &mut mapping, &rel_name)
            .with_allow_unsafe_code(allow_unsafe)
            .with_no_std(is_no_std);
        executed_passes =
            pipeline
                .run_all(&mut ast, &mut ctx)
                .map_err(|e| ValidatorError::Obf {
                    file: rel_name.clone(),
                    source: e,
                })?;
        let obf_code = render_ast(
            &ast,
            !file_cfg.general.keep_docs,
            true,
            &crate_forbidden_lints,
        )?;
        let after_lines = obf_code.lines().count();
        lines_after += after_lines;
        if let Some(max_pct) = file_cfg.budget.max_expansion_pct {
            if exceeds_budget(orig_lines, after_lines, max_pct) {
                let expansion_pct = calc_expansion_pct(orig_lines, after_lines);
                match file_cfg.budget.on_exceed {
                    BudgetAction::Error => {
                        return Err(ValidatorError::BudgetExceeded {
                            summary: format!(
                                "  - {rel_name}: {orig_lines} -> {after_lines} lines ({expansion_pct}% > max {max_pct}%)"
                            ),
                        });
                    }
                    BudgetAction::Warn | BudgetAction::Cap => {
                        bloat_warnings.push(BloatWarning {
                            rel_path: rel_name.clone(),
                            pass: None,
                            lines_before: orig_lines,
                            lines_after: after_lines,
                            expansion_pct,
                            capped: false,
                        });
                    }
                }
            }
        }
        processed_files.push(rel_name);

        if !dry_run {
            write_file_if_changed(output, obf_code.as_bytes())?;
        }
    } else {
        if !dry_run && input != output {
            stripped_paths = copy_project_tree_with_audit_excluding(
                input,
                output,
                Some(cfg),
                &excluded_refs,
                artifact_audit.as_ref(),
            )?;
        } else if let Some(ref audit) = artifact_audit {
            stripped_paths = audit.stripped_paths.clone();
        }

        let input_excluded_rels = collect_strict_excluded_rels(input, &excluded_refs);
        let mut rs_entries: Vec<PathBuf> = WalkDir::new(input)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if is_rel_excluded(input, e.path(), &input_excluded_rels) {
                    return false;
                }
                let name = e.file_name().to_str().unwrap_or("");
                name != "target" && name != ".git"
            })
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_type().is_file()
                    && e.path().extension().and_then(|s| s.to_str()) == Some("rs")
            })
            .map(|e| e.path().to_path_buf())
            .collect();
        rs_entries.sort();
        let total_rs = rs_entries.len();
        let non_excluded_rs = rs_entries
            .iter()
            .filter(|src_path| {
                let rel = src_path
                    .strip_prefix(input)
                    .unwrap_or(src_path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let is_stripped_test = cfg.artifacts.strip_tests_in_output
                    && classify_path_with_config(&rel, cfg) == ArtifactCategory::TestAsset;
                !(cfg.is_path_excluded(&rel) || is_stripped_test)
            })
            .count();
        let pass_stages = {
            let passes = pipeline.passes();
            let mut stages = 0usize;
            let mut idx = 0usize;
            while idx < passes.len() {
                if is_parallel_pass(passes[idx].as_ref()) {
                    while idx < passes.len() && is_parallel_pass(passes[idx].as_ref()) {
                        idx += 1;
                    }
                } else {
                    idx += 1;
                }
                stages += 1;
            }
            stages
        };
        let total_work = total_rs + non_excluded_rs * pass_stages;
        let mut crate_name_cache: HashMap<PathBuf, Option<String>> = HashMap::new();
        for src_path in &rs_entries {
            let rel_path = src_path
                .strip_prefix(input)
                .unwrap_or(src_path)
                .to_string_lossy()
                .replace('\\', "/");
            let crate_root = crate_root_for_file(input, &rel_path);
            crate_name_cache
                .entry(crate_root.clone())
                .or_insert_with(|| crate_package_name(&crate_root));
        }
        let is_large_workspace = crate_name_cache.len() >= 4 || total_rs >= 50;

        let progress = ProgressReporter::auto();

        // Phase 1: Parallel parse & symbol analysis across all CPU cores (preserving deterministic file order)
        let parse_bar = progress.init_overall("rusob", total_work, "Parsing");
        let phase1_res: Result<Vec<Phase1Outcome>, ValidatorError> = rs_entries
            .par_iter()
            .map(|src_path| -> Result<Phase1Outcome, ValidatorError> {
                let rel_path = src_path
                    .strip_prefix(input)
                    .unwrap_or(src_path)
                    .to_string_lossy()
                    .replace('\\', "/");

                let is_stripped_test = cfg.artifacts.strip_tests_in_output
                    && classify_path_with_config(&rel_path, cfg) == ArtifactCategory::TestAsset;
                if cfg.is_path_excluded(&rel_path) || is_stripped_test {
                    let mut protected_items = HashSet::new();
                    let mut protected_fields = HashSet::new();
                    let mut static_param_fns = HashSet::new();
                    let mut local_included = HashSet::new();
                    let mut forbids_unsafe = false;
                    let mut file_forbidden_lints = HashSet::new();
                    if !is_stripped_test {
                        if let Ok(src_code) = std::fs::read_to_string(src_path) {
                            if let Ok(ast) = parse_rust_file(&src_code) {
                                forbids_unsafe = file_forbids_unsafe(&ast.attrs);
                                file_forbidden_lints = collect_file_forbidden_lints(&ast);
                                collect_excluded_file_references(
                                    &ast,
                                    &mut protected_items,
                                    &mut protected_fields,
                                );
                                static_param_fns.extend(collect_static_param_fns(&ast));
                                collect_included_files_from_ast(
                                    &rel_path,
                                    &ast,
                                    &mut local_included,
                                );
                            }
                        }
                    }
                    let crate_root = crate_root_for_file(input, &rel_path);
                    parse_bar.inc(1);
                    return Ok(Phase1Outcome::Excluded(Box::new(ExcludedPhase1 {
                        rel_path,
                        crate_root,
                        is_stripped_test,
                        forbids_unsafe,
                        file_forbidden_lints,
                        protected_items,
                        protected_fields,
                        static_param_fns,
                        included_files: local_included,
                    })));
                }

                let src_code = std::fs::read_to_string(src_path)?;
                let orig_lines = src_code.lines().count();
                let crate_root = crate_root_for_file(input, &rel_path);
                let crate_name = crate_name_cache.get(&crate_root).and_then(|o| o.as_deref());
                let mut file_cfg = cfg.for_file_in_crate(&rel_path, crate_name);
                apply_manifest_relocation(
                    &mut file_cfg,
                    private_dir.as_deref(),
                    default_output_base,
                    final_output_base,
                    dist_dir.as_deref(),
                    dry_run,
                )?;
                Ok(Phase1Outcome::Loaded {
                    rel_path,
                    src_code,
                    orig_lines,
                    file_cfg: Box::new(file_cfg),
                    crate_root,
                })
            })
            .collect();
        let phase1_outcomes = match phase1_res {
            Ok(outcomes) => outcomes,
            Err(e) => {
                parse_bar.finish_err("parse failed");
                return Err(e);
            }
        };

        let mut source_units: Vec<SourceUnit> = Vec::with_capacity(phase1_outcomes.len());
        let mut global_protected_items: HashSet<String> = HashSet::new();
        let mut global_protected_fields: HashSet<String> = HashSet::new();
        let mut global_static_param_fns: HashSet<String> = HashSet::new();
        let mut included_files: HashSet<String> = HashSet::new();
        let mut crate_no_std_map: HashMap<PathBuf, bool> = HashMap::new();
        let mut crate_entries_cache: HashMap<PathBuf, HashSet<String>> = HashMap::new();
        let mut crate_root_forbids_unsafe: HashMap<PathBuf, bool> = HashMap::new();
        let mut crate_root_forbidden_lints: HashMap<PathBuf, HashSet<String>> = HashMap::new();
        let mut forbid_mod_prefixes: HashMap<PathBuf, Vec<String>> = HashMap::new();

        for outcome in phase1_outcomes {
            match outcome {
                Phase1Outcome::Excluded(excl) => {
                    let ExcludedPhase1 {
                        rel_path,
                        crate_root,
                        is_stripped_test,
                        forbids_unsafe,
                        file_forbidden_lints,
                        protected_items,
                        protected_fields,
                        static_param_fns,
                        included_files: local_included,
                    } = *excl;
                    if !file_forbidden_lints.is_empty() {
                        let rel_in_crate = rel_path_in_crate(input, &crate_root, &rel_path);
                        let is_root = crate_entries_cache
                            .entry(crate_root.clone())
                            .or_insert_with(|| cargo_crate_root_entry_paths(&crate_root))
                            .contains(&rel_in_crate);
                        if is_root {
                            crate_root_forbidden_lints
                                .entry(crate_root.clone())
                                .or_default()
                                .extend(file_forbidden_lints);
                        }
                    }
                    record_file_forbid_unsafe(
                        forbids_unsafe,
                        input,
                        &crate_root,
                        &rel_path,
                        &mut crate_entries_cache,
                        &mut crate_root_forbids_unsafe,
                        &mut forbid_mod_prefixes,
                    );
                    global_protected_items.extend(protected_items);
                    global_protected_fields.extend(protected_fields);
                    global_static_param_fns.extend(static_param_fns);
                    included_files.extend(local_included);
                    skipped_files.push(rel_path.clone());
                    if is_stripped_test && !stripped_paths.contains(&rel_path) {
                        stripped_paths.push(rel_path);
                    }
                }
                Phase1Outcome::Loaded {
                    rel_path,
                    src_code,
                    orig_lines,
                    file_cfg,
                    crate_root,
                } => {
                    let file_lines = orig_lines;
                    let has_obf_hint = src_code.contains("obf");
                    let ast = match parse_rust_file(&src_code) {
                        Ok(ast) => ast,
                        Err(e) => {
                            parse_bar.finish_err("parse failed");
                            return Err(ValidatorError::Obf {
                                file: rel_path,
                                source: ObfError::Parse(e),
                            });
                        }
                    };
                    drop(src_code);
                    let mut local_included = HashSet::new();
                    collect_included_files_from_ast(&rel_path, &ast, &mut local_included);
                    let symbols = resolve_symbols_with_scope(
                        &ast,
                        &file_cfg.rename.keep,
                        file_cfg.rename.scope,
                    );
                    let has_no_std = file_has_no_std(&ast);
                    let forbids_unsafe = file_forbids_unsafe(&ast.attrs);
                    let file_forbidden_lints = collect_file_forbidden_lints(&ast);
                    parse_bar.inc(1);

                    lines_before += file_lines;
                    included_files.extend(local_included);
                    *crate_no_std_map.entry(crate_root.clone()).or_insert(false) |= has_no_std;
                    if !file_forbidden_lints.is_empty() {
                        let rel_in_crate = rel_path_in_crate(input, &crate_root, &rel_path);
                        let is_root = crate_entries_cache
                            .entry(crate_root.clone())
                            .or_insert_with(|| cargo_crate_root_entry_paths(&crate_root))
                            .contains(&rel_in_crate);
                        if is_root {
                            crate_root_forbidden_lints
                                .entry(crate_root.clone())
                                .or_default()
                                .extend(file_forbidden_lints);
                        }
                    }
                    record_file_forbid_unsafe(
                        forbids_unsafe,
                        input,
                        &crate_root,
                        &rel_path,
                        &mut crate_entries_cache,
                        &mut crate_root_forbids_unsafe,
                        &mut forbid_mod_prefixes,
                    );
                    for p in &symbols.cross_file_protected {
                        global_protected_items.insert(p.clone());
                    }
                    for f in &symbols.protected_fields {
                        global_protected_fields.insert(f.clone());
                    }
                    for f_static in &symbols.cross_file_static_param_fns {
                        global_static_param_fns.insert(f_static.clone());
                    }
                    processed_files.push(rel_path.clone());
                    source_units.push(SourceUnit {
                        rel_path,
                        ast,
                        has_obf_hint,
                        symbols,
                        file_cfg: *file_cfg,
                        crate_root,
                        allow_unsafe: !forbids_unsafe,
                        is_no_std: has_no_std,
                        forbidden_lints: HashSet::new(),
                        orig_lines: file_lines,
                        last_rendered_lines: file_lines,
                    });
                }
            }
        }

        if cfg.mapping.apply_mapping.is_some() {
            let active_files: HashSet<String> =
                source_units.iter().map(|u| u.rel_path.clone()).collect();
            mapping.prune_stale_files(&active_files);
        }

        let mut crate_allow_unsafe: HashMap<PathBuf, bool> = HashMap::new();
        let mut crate_forbidden_map: HashMap<PathBuf, HashSet<String>> = HashMap::new();
        for unit in &mut source_units {
            let crate_allows = *crate_allow_unsafe
                .entry(unit.crate_root.clone())
                .or_insert_with(|| {
                    !cargo_forbids_unsafe_for_crate(&unit.crate_root)
                        && !crate_root_forbids_unsafe
                            .get(&unit.crate_root)
                            .copied()
                            .unwrap_or(false)
                });
            let rel_in_crate = rel_path_in_crate(input, &unit.crate_root, &unit.rel_path);
            let mod_ancestor_forbids = forbid_mod_prefixes
                .get(&unit.crate_root)
                .is_some_and(|prefixes| prefixes.iter().any(|p| rel_in_crate.starts_with(p)));
            unit.allow_unsafe = unit.allow_unsafe && crate_allows && !mod_ancestor_forbids;
            unit.is_no_std = crate_no_std_map
                .get(&unit.crate_root)
                .copied()
                .unwrap_or(false);
            unit.forbidden_lints = crate_forbidden_map
                .entry(unit.crate_root.clone())
                .or_insert_with(|| {
                    let mut s = collect_forbidden_lints_for_crate(&unit.crate_root);
                    if let Some(root_lints) = crate_root_forbidden_lints.get(&unit.crate_root) {
                        s.extend(root_lints.iter().cloned());
                    }
                    s
                })
                .clone();
            for f in &global_protected_fields {
                unit.symbols.protected_fields.insert(f.clone());
                if let Some(info) = unit.symbols.field_symbols.get_mut(f) {
                    info.is_protected = true;
                }
            }
            for p in &global_protected_items {
                if let Some(info) = unit.symbols.symbols.get_mut(p) {
                    if !matches!(
                        info.kind,
                        obf_mapping::SymbolKind::Var | obf_mapping::SymbolKind::Param
                    ) {
                        info.is_protected = true;
                        unit.symbols.protected_names.insert(p.clone());
                    }
                } else {
                    unit.symbols.protected_names.insert(p.clone());
                }
            }
            for f_static in &global_static_param_fns {
                unit.symbols
                    .cross_file_static_param_fns
                    .insert(f_static.clone());
            }
            ensure_recoverable_server_split_key(&unit.file_cfg, &unit.ast, dry_run)?;
        }

        let out_manifest = output.join("Cargo.toml");
        if !dry_run {
            ensure_standalone_workspace_with_build_config(
                Some(input),
                &out_manifest,
                Some(final_output),
                &cfg.build,
                is_large_workspace,
                &excluded_refs,
            )?;
        }

        // Phase 2 & 3: Optimistic execution (sequential passes for symbol/disk-mutating passes;
        // parallel rayon batches for independent passes + parallel codegen & disk write).
        let need_cargo_check =
            !dry_run && (validate_check || validate_test) && out_manifest.exists();
        let initial_snapshot = need_cargo_check.then(|| {
            (
                source_units.clone(),
                mapping.clone(),
                ManifestDiskSnapshot::capture(&source_units),
            )
        });

        let mut optimistic_executed = Vec::new();
        let mut optimistic_rolled_back = Vec::new();
        let passes = pipeline.passes();
        let total_passes = passes.len();
        let total_units = source_units.len();
        let mod_obf_enabled = source_units
            .iter()
            .any(|u| u.file_cfg.rename.enabled && u.file_cfg.rename.obfuscate_modules);
        let mut wrote_in_final_batch = false;

        progress.phase(&format!(
            "[2/4] Running obfuscation passes ({total_units} files)..."
        ));

        let mut pass_idx = 0usize;
        while pass_idx < total_passes {
            if is_parallel_pass(passes[pass_idx].as_ref()) {
                let start_idx = pass_idx;
                while pass_idx < total_passes && is_parallel_pass(passes[pass_idx].as_ref()) {
                    pass_idx += 1;
                }
                let batch = &passes[start_idx..pass_idx];
                let emit_final_output = pass_idx == total_passes && !mod_obf_enabled;
                if emit_final_output && !dry_run {
                    progress.phase(&format!(
                        "[3/4] Running parallel passes & writing files ({total_units} files)..."
                    ));
                }
                let batch_start = Instant::now();
                let (active_per_pass, any_failed, batch_lines, batch_warnings) =
                    run_parallel_batch_optimistic(
                        batch,
                        &mut source_units,
                        &included_files,
                        output,
                        dry_run,
                        emit_final_output,
                        &progress,
                    )?;

                if !any_failed {
                    bloat_warnings.extend(batch_warnings);
                    let elapsed = batch_start.elapsed().as_millis();
                    for (offset, pass) in batch.iter().enumerate() {
                        if active_per_pass[offset] {
                            optimistic_executed.push(pass.name());
                            progress.pass_done(
                                start_idx + offset + 1,
                                total_passes,
                                pass.name(),
                                elapsed,
                                false,
                            );
                        }
                    }
                    if emit_final_output {
                        lines_after = batch_lines;
                        wrote_in_final_batch = true;
                    }
                } else {
                    // Rare error path: isolate failing pass(es) inside this parallel batch while keeping parallelism
                    for (offset, pass) in batch.iter().enumerate() {
                        let p_start = Instant::now();
                        progress.phase(&format!("isolating {}", pass.name()));
                        let (any_active, pass_err, _, pass_warnings) = run_single_parallel_pass(
                            pass.as_ref(),
                            &mut source_units,
                            &included_files,
                            None,
                        )?;
                        bloat_warnings.extend(pass_warnings);
                        if !any_active {
                            continue;
                        }
                        if pass_err.is_some() {
                            optimistic_rolled_back.push(pass.name());
                            progress.pass_done(
                                start_idx + offset + 1,
                                total_passes,
                                pass.name(),
                                p_start.elapsed().as_millis(),
                                true,
                            );
                        } else {
                            optimistic_executed.push(pass.name());
                            progress.pass_done(
                                start_idx + offset + 1,
                                total_passes,
                                pass.name(),
                                p_start.elapsed().as_millis(),
                                false,
                            );
                        }
                    }
                }
            } else {
                // Sequential pass (`server-split`, `rename`, or any pass with `mutates_symbols() == true`)
                let pass = &passes[pass_idx];
                let maybe_any = source_units.iter().any(|u| {
                    !included_files.contains(&u.rel_path)
                        && pass_might_be_active(pass.as_ref(), u.has_obf_hint, &u.file_cfg)
                });
                if !maybe_any {
                    progress
                        .stage_bar(pass.name())
                        .inc(source_units.len() as u64);
                    pass_idx += 1;
                    continue;
                }
                let pass_start = Instant::now();
                let touches_symbols = pass.mutates_symbols();
                let mut unit_snaps: Vec<(usize, syn::File, SymbolTable)> = Vec::new();
                let snap_map = touches_symbols.then(|| mapping.clone());
                let pass_manifest_snap = (!dry_run && pass.name() == "server-split")
                    .then(|| ManifestDiskSnapshot::capture(&source_units));
                #[allow(unused_variables)]
                let map_hash_before = if !touches_symbols && cfg!(debug_assertions) {
                    mapping.entries_checksum()
                } else {
                    0
                };
                let pass_bar = progress.stage_bar(pass.name());
                let mut any_active = false;
                let mut pass_err = false;
                for (u_idx, unit) in source_units.iter_mut().enumerate() {
                    if included_files.contains(&unit.rel_path)
                        || !pass_might_be_active(pass.as_ref(), unit.has_obf_hint, &unit.file_cfg)
                    {
                        pass_bar.inc(1);
                        continue;
                    }
                    if PassPipeline::is_pass_active_for_file(
                        pass.as_ref(),
                        &unit.ast,
                        &unit.file_cfg,
                    ) {
                        any_active = true;
                        unit_snaps.push((u_idx, unit.ast.clone(), unit.symbols.clone()));
                        let crate_ctx = CrateContext {
                            crate_root: unit.crate_root.to_string_lossy().into_owned(),
                            allow_unsafe_code: unit.allow_unsafe,
                            is_no_std: unit.is_no_std,
                        };
                        let mut ctx = PassContext::new(
                            &unit.file_cfg,
                            &mut unit.symbols,
                            &mut mapping,
                            unit.rel_path.clone(),
                        )
                        .with_crate_context(&crate_ctx);
                        ctx.reseed_for_pass(pass.name());
                        if pass.run(&mut unit.ast, &mut ctx).is_err() {
                            pass_err = true;
                            break;
                        }
                    }
                    pass_bar.inc(1);
                }
                debug_assert!(
                    touches_symbols || mapping.entries_checksum() == map_hash_before,
                    "pass '{}' unexpectedly modified MappingStore entries",
                    pass.name()
                );
                if any_active {
                    if pass_err {
                        for (u_idx, prev_ast, prev_sym) in unit_snaps {
                            source_units[u_idx].ast = prev_ast;
                            source_units[u_idx].symbols = prev_sym;
                        }
                        if let Some(snap_map) = snap_map {
                            mapping = snap_map;
                        }
                        if let Some(ref m_snap) = pass_manifest_snap {
                            m_snap.restore();
                        }
                        optimistic_rolled_back.push(pass.name());
                        progress.pass_done(
                            pass_idx + 1,
                            total_passes,
                            pass.name(),
                            pass_start.elapsed().as_millis(),
                            true,
                        );
                    } else {
                        optimistic_executed.push(pass.name());
                        progress.pass_done(
                            pass_idx + 1,
                            total_passes,
                            pass.name(),
                            pass_start.elapsed().as_millis(),
                            false,
                        );
                    }
                }
                pass_idx += 1;
            }
        }

        let mut optimistic_renamed_mods = Vec::new();
        if mod_obf_enabled {
            let unit_forbidden: Vec<HashSet<String>> = source_units
                .iter()
                .map(|u| u.forbidden_lints.clone())
                .collect();
            let mut parsed_units: Vec<(String, syn::File, SymbolTable, ObfConfig)> = source_units
                .iter()
                .map(|unit| {
                    (
                        unit.rel_path.clone(),
                        unit.ast.clone(),
                        unit.symbols.clone(),
                        unit.file_cfg.clone(),
                    )
                })
                .collect();
            optimistic_renamed_mods = obfuscate_private_module_files_with_root(
                &mut parsed_units,
                cfg,
                &mut mapping,
                Some(input),
            );
            if !optimistic_renamed_mods.is_empty() {
                optimistic_executed.push("mod-obf");
                processed_files = parsed_units.iter().map(|(rp, ..)| rp.clone()).collect();
                if !dry_run && input != output {
                    for (old_rel, _) in &optimistic_renamed_mods {
                        let stale = output.join(old_rel);
                        if stale.exists() {
                            let _ = std::fs::remove_file(stale);
                        }
                    }
                }
                if !dry_run {
                    progress.phase(&format!(
                        "[3/4] Writing obfuscated files ({total_units} files)..."
                    ));
                    let (total_l, per_lines) = write_units_in_place_with_included(
                        output,
                        &mut parsed_units,
                        &included_files,
                        &unit_forbidden,
                    )?;
                    lines_after = total_l;
                    for ((su, (rp, ..)), l) in source_units
                        .iter_mut()
                        .zip(parsed_units.iter())
                        .zip(per_lines)
                    {
                        su.rel_path = rp.clone();
                        su.last_rendered_lines = l;
                    }
                } else {
                    let per_lines = parsed_units
                        .iter_mut()
                        .zip(unit_forbidden.iter())
                        .map(|((rel_path, ast, _, file_cfg), forbidden)| {
                            render_ast_in_place(
                                ast,
                                !file_cfg.general.keep_docs,
                                !included_files.contains(rel_path),
                                forbidden,
                            )
                            .map(|code| code.lines().count())
                        })
                        .collect::<std::io::Result<Vec<_>>>()?;
                    lines_after = per_lines.iter().sum();
                    for ((su, (rp, ..)), l) in source_units
                        .iter_mut()
                        .zip(parsed_units.iter())
                        .zip(per_lines)
                    {
                        su.rel_path = rp.clone();
                        su.last_rendered_lines = l;
                    }
                }
                wrote_in_final_batch = true;
            }
        }

        if !wrote_in_final_batch {
            if !dry_run {
                progress.phase(&format!(
                    "[3/4] Writing obfuscated files ({total_units} files)..."
                ));
            }
            lines_after =
                write_source_units_parallel(output, &mut source_units, &included_files, dry_run)?;
        }

        let mut optimistic_ok = true;
        let mut optimistic_diag = CargoDiagnosticTargets::default();
        if !dry_run
            && need_cargo_check
            && (!optimistic_executed.is_empty() || !optimistic_renamed_mods.is_empty())
        {
            progress.phase("[4/4] Running `cargo check` validation...");
            if let Err((err, diag)) = run_cargo_check_detailed(output, cfg.build.cargo_jobs, &[]) {
                eprintln!(
                    "[rust-obfuscator] WARN: optimistic pipeline `cargo check` failed ({err}); falling back to per-pass isolation."
                );
                optimistic_ok = false;
                optimistic_diag = diag;
            }
        }

        if optimistic_ok {
            executed_passes = optimistic_executed;
            rolled_back_passes = optimistic_rolled_back;
            check_and_collect_budget_results(&source_units, &mut bloat_warnings)?;
        } else if let Some((orig_units, orig_mapping, orig_manifest_snap)) = initial_snapshot {
            let mut target_packages = optimistic_diag.packages;
            let mut expand_round = 0usize;
            let mut prev_renamed_mods = optimistic_renamed_mods;

            loop {
                orig_manifest_snap.restore();
                bloat_warnings.clear();
                executed_passes.clear();
                rolled_back_passes.clear();
                rolled_back_files.clear();

                // Clean up any orphan module files created by optimistic or previous expand round `mod_obf`
                if input != output {
                    for (_, new_rel) in &prev_renamed_mods {
                        let orphan = output.join(new_rel);
                        if orphan.exists() {
                            let _ = std::fs::remove_file(orphan);
                        }
                    }
                }
                prev_renamed_mods.clear();

                // Restore original units and mapping, then run fail-fast baseline `cargo check`
                source_units = orig_units.clone();
                mapping = orig_mapping.clone();
                processed_files = source_units.iter().map(|u| u.rel_path.clone()).collect();
                lines_after =
                    write_source_units_parallel(output, &mut source_units, &included_files, false)?;

                if !target_packages.is_empty() {
                    eprintln!(
                        "[rust-obfuscator] fallback targeting package(s): {:?} (round {})",
                        target_packages, expand_round
                    );
                }

                progress.phase("[fallback] Checking baseline compilation on original source...");
                run_cargo_check_detailed(output, cfg.build.cargo_jobs, &target_packages)
                    .map_err(|(e, _)| e)?;

                progress.phase("[fallback] Isolating passes with per-pass `cargo check`...");
                for (pass_idx, pass) in passes.iter().enumerate() {
                    let maybe_any = source_units.iter().any(|u| {
                        !included_files.contains(&u.rel_path)
                            && pass_might_be_active(pass.as_ref(), u.has_obf_hint, &u.file_cfg)
                    });
                    if !maybe_any {
                        continue;
                    }
                    let fb_start = Instant::now();
                    progress.phase(&format!(
                        "[fallback {}/{}] validating pass '{}'...",
                        pass_idx + 1,
                        total_passes,
                        pass.name()
                    ));

                    let touches_symbols = pass.mutates_symbols();
                    let snap_map = touches_symbols.then(|| mapping.clone());
                    let pass_manifest_snap = (pass.name() == "server-split")
                        .then(|| ManifestDiskSnapshot::capture(&source_units));

                    let (any_active, pass_err, unit_snaps, pass_warnings) =
                        if is_parallel_pass(pass.as_ref()) {
                            run_single_parallel_pass(
                                pass.as_ref(),
                                &mut source_units,
                                &included_files,
                                None,
                            )?
                        } else {
                            let mut active = false;
                            let mut err: Option<ValidatorError> = None;
                            let mut snaps: Vec<(usize, syn::File, SymbolTable)> = Vec::new();
                            for (u_idx, unit) in source_units.iter_mut().enumerate() {
                                if included_files.contains(&unit.rel_path)
                                    || !pass_might_be_active(
                                        pass.as_ref(),
                                        unit.has_obf_hint,
                                        &unit.file_cfg,
                                    )
                                {
                                    continue;
                                }
                                if PassPipeline::is_pass_active_for_file(
                                    pass.as_ref(),
                                    &unit.ast,
                                    &unit.file_cfg,
                                ) {
                                    active = true;
                                    snaps.push((u_idx, unit.ast.clone(), unit.symbols.clone()));
                                    let crate_ctx = CrateContext {
                                        crate_root: unit.crate_root.to_string_lossy().into_owned(),
                                        allow_unsafe_code: unit.allow_unsafe,
                                        is_no_std: unit.is_no_std,
                                    };
                                    let mut ctx = PassContext::new(
                                        &unit.file_cfg,
                                        &mut unit.symbols,
                                        &mut mapping,
                                        unit.rel_path.clone(),
                                    )
                                    .with_crate_context(&crate_ctx);
                                    ctx.reseed_for_pass(pass.name());
                                    if let Err(e) = pass.run(&mut unit.ast, &mut ctx) {
                                        err = Some(ValidatorError::Obf {
                                            file: unit.rel_path.clone(),
                                            source: e,
                                        });
                                        break;
                                    }
                                }
                            }
                            (active, err, snaps, Vec::new())
                        };

                    if !any_active && pass_warnings.is_empty() {
                        continue;
                    }

                    if pass_err.is_some() {
                        for (u_idx, prev_ast, prev_sym) in unit_snaps {
                            source_units[u_idx].ast = prev_ast;
                            source_units[u_idx].symbols = prev_sym;
                        }
                        if let Some(snap_map) = snap_map {
                            mapping = snap_map;
                        }
                        if let Some(ref m_snap) = pass_manifest_snap {
                            m_snap.restore();
                        }
                        rolled_back_passes.push(pass.name());
                        eprintln!(
                            "[rust-obfuscator] WARN: pass '{}' failed during AST transform and was rolled back.",
                            pass.name()
                        );
                        continue;
                    }

                    if !any_active {
                        bloat_warnings.extend(pass_warnings);
                        continue;
                    }

                    lines_after = write_source_units_parallel(
                        output,
                        &mut source_units,
                        &included_files,
                        false,
                    )?;
                    if let Err((mut check_err, mut check_diag)) =
                        run_cargo_check_detailed(output, cfg.build.cargo_jobs, &target_packages)
                    {
                        let mut rescued_by_per_file = false;
                        let mut pass_reverted_indices: HashSet<usize> = HashSet::new();
                        let mut pass_reverted_paths: Vec<String> = Vec::new();

                        if is_per_file_rollback_eligible(pass.as_ref())
                            && !check_diag.files.is_empty()
                        {
                            let total_snaps = unit_snaps.len();
                            for _round in 0..MAX_PER_FILE_ROLLBACK_ROUNDS {
                                let failing_rels: HashSet<String> = check_diag
                                    .files
                                    .iter()
                                    .map(|f| normalize_rel_path_for_match(f, output))
                                    .collect();
                                let mut newly_matched = Vec::new();
                                for (snap_pos, (u_idx, _, _)) in unit_snaps.iter().enumerate() {
                                    if pass_reverted_indices.contains(u_idx) {
                                        continue;
                                    }
                                    let unit_rel = normalize_rel_path_for_match(
                                        &source_units[*u_idx].rel_path,
                                        output,
                                    );
                                    if failing_rels.contains(&unit_rel) {
                                        newly_matched.push(snap_pos);
                                    }
                                }
                                // Stop if no new files matched or reverting would drop every file in the pass.
                                if newly_matched.is_empty()
                                    || pass_reverted_indices.len() + newly_matched.len()
                                        >= total_snaps
                                {
                                    break;
                                }
                                for snap_pos in newly_matched {
                                    let (u_idx, ref prev_ast, ref prev_sym) = unit_snaps[snap_pos];
                                    source_units[u_idx].ast = prev_ast.clone();
                                    source_units[u_idx].symbols = prev_sym.clone();
                                    pass_reverted_indices.insert(u_idx);
                                    pass_reverted_paths.push(source_units[u_idx].rel_path.clone());
                                }
                                lines_after = write_source_units_parallel(
                                    output,
                                    &mut source_units,
                                    &included_files,
                                    false,
                                )?;
                                match run_cargo_check_detailed(
                                    output,
                                    cfg.build.cargo_jobs,
                                    &target_packages,
                                ) {
                                    Ok(()) => {
                                        rescued_by_per_file = true;
                                        break;
                                    }
                                    Err((next_err, next_diag)) => {
                                        check_err = next_err;
                                        check_diag = next_diag;
                                        if check_diag.files.is_empty() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }

                        if rescued_by_per_file {
                            let kept_count =
                                unit_snaps.len().saturating_sub(pass_reverted_indices.len());
                            eprintln!(
                                "[rust-obfuscator] WARN: pass '{}' rolled back {} file(s) ({}); kept on {} file(s).",
                                pass.name(),
                                pass_reverted_paths.len(),
                                pass_reverted_paths.join(", "),
                                kept_count
                            );
                            for rel in pass_reverted_paths {
                                rolled_back_files.push((pass.name(), rel));
                            }
                            bloat_warnings.extend(pass_warnings);
                            executed_passes.push(pass.name());
                            progress.pass_done(
                                pass_idx + 1,
                                total_passes,
                                pass.name(),
                                fb_start.elapsed().as_millis(),
                                false,
                            );
                            continue;
                        }

                        for (u_idx, prev_ast, prev_sym) in unit_snaps {
                            source_units[u_idx].ast = prev_ast;
                            source_units[u_idx].symbols = prev_sym;
                        }
                        if let Some(snap_map) = snap_map {
                            mapping = snap_map;
                        }
                        if let Some(ref m_snap) = pass_manifest_snap {
                            m_snap.restore();
                        }
                        lines_after = write_source_units_parallel(
                            output,
                            &mut source_units,
                            &included_files,
                            false,
                        )?;
                        rolled_back_passes.push(pass.name());
                        eprintln!(
                            "[rust-obfuscator] WARN: pass '{}' caused `cargo check` failure ({}); rolled back to previous valid AST.",
                            pass.name(),
                            check_err
                        );
                        continue;
                    }

                    bloat_warnings.extend(pass_warnings);
                    executed_passes.push(pass.name());
                    progress.pass_done(
                        pass_idx + 1,
                        total_passes,
                        pass.name(),
                        fb_start.elapsed().as_millis(),
                        false,
                    );
                }

                if mod_obf_enabled {
                    let unit_forbidden: Vec<HashSet<String>> = source_units
                        .iter()
                        .map(|u| u.forbidden_lints.clone())
                        .collect();
                    let mut parsed_units: Vec<(String, syn::File, SymbolTable, ObfConfig)> =
                        source_units
                            .iter()
                            .map(|unit| {
                                (
                                    unit.rel_path.clone(),
                                    unit.ast.clone(),
                                    unit.symbols.clone(),
                                    unit.file_cfg.clone(),
                                )
                            })
                            .collect();
                    let snapshot_units = parsed_units.clone();
                    let snapshot_mapping = mapping.clone();
                    let fallback_renamed_mods = obfuscate_private_module_files_with_root(
                        &mut parsed_units,
                        cfg,
                        &mut mapping,
                        Some(input),
                    );
                    if !fallback_renamed_mods.is_empty() {
                        if input != output {
                            for (old_rel, _) in &fallback_renamed_mods {
                                let stale = output.join(old_rel);
                                if stale.exists() {
                                    let _ = std::fs::remove_file(stale);
                                }
                            }
                        }
                        let (total_l, per_lines) = write_units_with_included(
                            output,
                            &parsed_units,
                            &included_files,
                            &unit_forbidden,
                        )?;
                        lines_after = total_l;
                        if let Err((err, _)) =
                            run_cargo_check_detailed(output, cfg.build.cargo_jobs, &target_packages)
                        {
                            if input != output {
                                for (_, new_rel) in &fallback_renamed_mods {
                                    let stale = output.join(new_rel);
                                    if stale.exists() {
                                        let _ = std::fs::remove_file(stale);
                                    }
                                }
                            }
                            parsed_units = snapshot_units;
                            mapping = snapshot_mapping;
                            let (restored_l, _) = write_units_with_included(
                                output,
                                &parsed_units,
                                &included_files,
                                &unit_forbidden,
                            )?;
                            lines_after = restored_l;
                            rolled_back_passes.push("mod-obf");
                            eprintln!(
                                "[rust-obfuscator] WARN: `obfuscate_private_module_files` caused `cargo check` failure ({err}); rolled back."
                            );
                        } else {
                            executed_passes.push("mod-obf");
                            prev_renamed_mods = fallback_renamed_mods;
                            processed_files =
                                parsed_units.iter().map(|(rp, ..)| rp.clone()).collect();
                            for ((su, (rp, ..)), l) in source_units
                                .iter_mut()
                                .zip(parsed_units.iter())
                                .zip(per_lines)
                            {
                                su.rel_path = rp.clone();
                                su.last_rendered_lines = l;
                            }
                        }
                    }
                }

                // Final full-workspace safety verification when targeted `-p` was used.
                if target_packages.is_empty() {
                    break;
                }
                progress.phase("[fallback] Running final full-workspace `cargo check`...");
                match run_cargo_check_detailed(output, cfg.build.cargo_jobs, &[]) {
                    Ok(()) => break,
                    Err((final_err, final_diag)) => {
                        if let Some(next_targets) = next_fallback_target_packages(
                            &target_packages,
                            &final_diag.packages,
                            expand_round,
                            MAX_FALLBACK_EXPAND_ROUNDS,
                        ) {
                            eprintln!(
                                "[rust-obfuscator] WARN: final full-workspace `cargo check` failed ({final_err}); re-running fallback with targets={next_targets:?}."
                            );
                            target_packages = next_targets;
                            expand_round += 1;
                            continue;
                        }
                        break;
                    }
                }
            }
            check_and_collect_budget_results(&source_units, &mut bloat_warnings)?;
        }

        if executed_passes.is_empty() && !rolled_back_passes.is_empty() {
            progress.finish_err("all passes rolled back");
            return Err(ValidatorError::AllPassesRolledBack {
                rolled_back: rolled_back_passes
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            });
        }

        if !dry_run && validate_test && out_manifest.exists() {
            progress.phase("cargo test");
            if let Err(err) = run_cargo_validation_with_jobs(output, true, cfg.build.cargo_jobs) {
                progress.finish_err("cargo test failed");
                return Err(err);
            }
        }

        progress.finish_ok();
    }

    let mut mapping_path = None;
    if let Some(map_out) = resolved_mapping_out {
        mapping.save_to_file(&map_out)?;
        mapping_path = Some(map_out);
    }

    stripped_paths.sort();

    Ok(ObfuscateReport {
        processed_files,
        skipped_files,
        executed_passes,
        rolled_back_passes,
        rolled_back_files,
        mapping_path,
        mapping,
        lines_before,
        lines_after,
        elapsed_ms: start_time.elapsed().as_millis(),
        stripped_paths,
        artifact_audit,
        bloat_warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collect_included_files_from_ast_handles_relative_concat_and_ignores_out_dir() {
        let src = r#"
include!("part.rs");
include!("sub/part2.rs");
include!("../shared/common.rs");
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/gen.rs"));
include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
"#;
        let ast: syn::File = syn::parse_str(src).unwrap();
        let mut included = HashSet::new();
        collect_included_files_from_ast("crates/demo/src/charts/mod.rs", &ast, &mut included);

        assert!(included.contains("crates/demo/src/charts/part.rs"));
        assert!(included.contains("crates/demo/src/charts/sub/part2.rs"));
        assert!(!included.contains("crates/demo/src/charts/part2.rs"));
        assert!(included.contains("crates/demo/src/shared/common.rs"));
        assert!(included.contains("crates/demo/src/gen.rs"));
        assert!(!included.iter().any(|p| p.ends_with("bindings.rs")));
    }

    #[test]
    fn test_pipeline_omits_allow_header_for_included_rs_files() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src_proj");
        let out_dir = tmp.path().join("out_proj");
        std::fs::create_dir_all(src_dir.join("src")).unwrap();
        std::fs::write(
            src_dir.join("Cargo.toml"),
            r#"[package]
name = "inc_demo"
version = "0.1.0"
edition = "2021"
"#,
        )
        .unwrap();
        std::fs::write(
            src_dir.join("src/part.rs"),
            "fn included_helper(x: i32) -> i32 { x + 42 }\n",
        )
        .unwrap();
        std::fs::write(
            src_dir.join("src/lib.rs"),
            r#"pub fn entry(x: i32) -> i32 {
    include!("part.rs");
    included_helper(x)
}
"#,
        )
        .unwrap();

        let cfg = ObfConfig::from_preset(obf_config::LevelPreset::Medium, Some(42));
        obfuscate_target(&src_dir, &out_dir, &cfg, false, false, false).unwrap();

        let out_lib = std::fs::read_to_string(out_dir.join("src/lib.rs")).unwrap();
        let out_part = std::fs::read_to_string(out_dir.join("src/part.rs")).unwrap();

        assert!(
            out_lib.starts_with("#![allow("),
            "expected lib.rs to keep inner allow header:\n{out_lib}"
        );
        assert!(
            !out_part.contains("#![allow("),
            "included file part.rs must NOT contain inner allow header:\n{out_part}"
        );
        assert!(
            out_part.contains("fn included_helper"),
            "included file part.rs should not be obfuscated:\n{out_part}"
        );
    }

    #[test]
    fn test_parallel_pipeline_is_deterministic_and_preserves_obf_skip_across_passes() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("proj");
        std::fs::create_dir_all(src_dir.join("src")).unwrap();
        std::fs::write(
            src_dir.join("Cargo.toml"),
            r#"[package]
name = "par_det"
version = "0.1.0"
edition = "2021"
"#,
        )
        .unwrap();
        std::fs::write(
            src_dir.join("src/lib.rs"),
            r#"mod a;
mod b;

#[obf(skip)]
pub fn untouched_secret() -> &'static str {
    "KEEP_PLAIN_LITERAL"
}

pub fn entry(x: i32) -> i32 {
    a::compute(x) + b::compute(x)
}
"#,
        )
        .unwrap();
        std::fs::write(
            src_dir.join("src/a.rs"),
            r#"pub fn compute(v: i32) -> i32 {
    let msg = "SECRET_A_STR";
    helper_a(v) + msg.len() as i32
}

fn helper_a(n: i32) -> i32 {
    if n > 10 { n * 3 + 42 } else { n + 7 }
}
"#,
        )
        .unwrap();
        std::fs::write(
            src_dir.join("src/b.rs"),
            r#"pub fn compute(v: i32) -> i32 {
    let msg = "SECRET_B_STR";
    helper_b(v) + msg.len() as i32
}

fn helper_b(n: i32) -> i32 {
    if n < 0 { -n + 19 } else { n * 5 + 11 }
}
"#,
        )
        .unwrap();

        let cfg = ObfConfig::from_preset(obf_config::LevelPreset::High, Some(20261119));
        let out1 = tmp.path().join("out1");
        let out2 = tmp.path().join("out2");
        let r1 = obfuscate_target(&src_dir, &out1, &cfg, false, false, false).unwrap();
        let r2 = obfuscate_target(&src_dir, &out2, &cfg, false, false, false).unwrap();

        assert_eq!(r1.processed_files, r2.processed_files);
        assert_eq!(r1.executed_passes, r2.executed_passes);
        assert_eq!(
            r1.mapping.to_json().unwrap(),
            r2.mapping.to_json().unwrap(),
            "parallel pipeline must produce deterministic mapping.json"
        );
        for rel in &r1.processed_files {
            let c1 = std::fs::read_to_string(out1.join(rel)).unwrap();
            let c2 = std::fs::read_to_string(out2.join(rel)).unwrap();
            assert_eq!(c1, c2, "file {rel} must be byte-for-byte deterministic");
        }
        let lib1 = std::fs::read_to_string(out1.join("src/lib.rs")).unwrap();
        assert!(
            lib1.contains("\"KEEP_PLAIN_LITERAL\""),
            "#[obf(skip)] must survive rename -> parallel passes:\n{lib1}"
        );
        assert!(
            !lib1.contains("#[obf") && !lib1.contains("__rusob_obf_preserve"),
            "obf attributes must be stripped in final output:\n{lib1}"
        );
    }

    #[test]
    fn test_fallback_fails_fast_when_baseline_does_not_compile() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("broken_proj");
        let out_dir = tmp.path().join("broken_out");
        std::fs::create_dir_all(src_dir.join("src")).unwrap();
        std::fs::write(
            src_dir.join("Cargo.toml"),
            r#"[package]
name = "broken_base"
version = "0.1.0"
edition = "2021"
"#,
        )
        .unwrap();
        std::fs::write(
            src_dir.join("src/lib.rs"),
            "pub fn bad() -> i32 { undefined_symbol_xyz() }\n",
        )
        .unwrap();

        let cfg = ObfConfig::from_preset(obf_config::LevelPreset::Low, Some(7));
        let err = obfuscate_target(&src_dir, &out_dir, &cfg, false, true, false).unwrap_err();
        assert!(
            matches!(err, ValidatorError::CargoFailed { .. }),
            "expected fail-fast CargoFailed on broken baseline, got: {err:?}"
        );
    }

    #[test]
    fn test_cargo_check_validation_ignores_broken_cfg_test_items() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("os_test_proj");
        let out_dir = tmp.path().join("os_test_out");
        std::fs::create_dir_all(src_dir.join("src")).unwrap();
        std::fs::write(
            src_dir.join("Cargo.toml"),
            r#"[package]
name = "os_test_demo"
version = "0.1.0"
edition = "2021"
"#,
        )
        .unwrap();
        std::fs::write(
            src_dir.join("src/lib.rs"),
            r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn broken_os_specific_test() {
        let _ = nonexistent_windows_only_api();
    }
}
"#,
        )
        .unwrap();

        let cfg = ObfConfig::from_preset(obf_config::LevelPreset::Low, Some(9));
        let report = obfuscate_target(&src_dir, &out_dir, &cfg, false, true, false).unwrap();
        assert!(
            !report.executed_passes.is_empty(),
            "cargo check without --tests should succeed on valid lib even with broken #[cfg(test)]"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_stage_dir_guard_rejects_dangling_symlink_and_overwrites_existing_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src_proj");
        std::fs::create_dir_all(src_dir.join("src")).unwrap();
        std::fs::write(
            src_dir.join("Cargo.toml"),
            "[package]\nname = \"stage_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(src_dir.join("src/lib.rs"), "pub fn v() -> i32 { 7 }\n").unwrap();

        let cfg = ObfConfig::from_preset(obf_config::LevelPreset::Low, Some(11));

        // 1. Dangling symlink output must be rejected
        let dangling_out = tmp.path().join("dangling_out");
        std::os::unix::fs::symlink(tmp.path().join("nonexistent_target"), &dangling_out).unwrap();
        let err = obfuscate_target(&src_dir, &dangling_out, &cfg, false, false, false).unwrap_err();
        assert!(
            matches!(err, ValidatorError::ArtifactPolicy(_)),
            "expected ArtifactPolicy error for dangling symlink, got {err:?}"
        );

        // 2. Existing directory output must be atomically replaced without stale files
        let existing_out = tmp.path().join("existing_out");
        std::fs::create_dir_all(&existing_out).unwrap();
        std::fs::write(existing_out.join("stale_marker.txt"), b"stale").unwrap();
        obfuscate_target(&src_dir, &existing_out, &cfg, false, false, false).unwrap();
        assert!(
            !existing_out.join("stale_marker.txt").exists(),
            "staged overwrite should cleanly replace previous output directory"
        );
        assert!(existing_out.join("src/lib.rs").is_file());
    }

    #[test]
    fn test_per_crate_forbid_unsafe_isolation_in_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        let ws_dir = tmp.path().join("multi_crate_ws");
        let crate_a = ws_dir.join("crate_unsafe_ok");
        let crate_b = ws_dir.join("crate_forbid");
        std::fs::create_dir_all(crate_a.join("src")).unwrap();
        std::fs::create_dir_all(crate_b.join("src")).unwrap();
        std::fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crate_unsafe_ok\", \"crate_forbid\"]\n",
        )
        .unwrap();
        std::fs::write(
            crate_a.join("Cargo.toml"),
            "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(crate_a.join("src/lib.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();
        std::fs::write(
            crate_b.join("Cargo.toml"),
            "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lints.rust]\nunsafe_code = \"forbid\"\n",
        )
        .unwrap();
        std::fs::write(crate_b.join("src/lib.rs"), "pub fn b() -> i32 { 2 }\n").unwrap();

        let root_a = crate_root_for_file(&ws_dir, "crate_unsafe_ok/src/lib.rs");
        let root_b = crate_root_for_file(&ws_dir, "crate_forbid/src/lib.rs");
        assert_eq!(root_a, crate_a);
        assert_eq!(root_b, crate_b);
        assert!(!cargo_forbids_unsafe_for_crate(&root_a));
        assert!(cargo_forbids_unsafe_for_crate(&root_b));
        assert!(!collect_forbidden_lints_for_crate(&root_a).contains("unsafe_code"));
        assert!(collect_forbidden_lints_for_crate(&root_b).contains("unsafe_code"));
    }

    #[test]
    fn test_cfg_attr_obf_preserved_across_passes_and_stripped_on_emit() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src_proj");
        let out_dir = tmp.path().join("out_proj");
        std::fs::create_dir_all(src_dir.join("src")).unwrap();
        std::fs::write(
            src_dir.join("Cargo.toml"),
            "[package]\nname = \"cfg_attr_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            src_dir.join("src/lib.rs"),
            r#"
#[cfg_attr(not(debug_assertions), obf(virtualize))]
pub fn guarded_calc(x: u64) -> u64 {
    let a = x.wrapping_mul(3);
    a ^ 0x1357_2468_9ABC_DEF0u64
}

#[cfg_attr(not(debug_assertions), obf(encrypt_strings))]
pub fn cfg_secret_msg() -> &'static str {
    "CFG_ATTR_ENCRYPTED_SECRET_VAL"
}

#[cfg_attr(not(debug_assertions), obf(skip))]
pub fn skipped_plain_fn(x: u64) -> u64 {
    let keep = "SKIPPED_CFG_ATTR_PLAINTEXT";
    x + (keep.len() as u64)
}
"#,
        )
        .unwrap();

        let cfg = ObfConfig::from_preset(obf_config::LevelPreset::Medium, Some(2028));
        let report = obfuscate_target(&src_dir, &out_dir, &cfg, false, true, false).unwrap();
        assert!(report.executed_passes.contains(&"virtualize"));

        let out_lib = std::fs::read_to_string(out_dir.join("src/lib.rs")).unwrap();
        assert!(
            out_lib.contains("dispatch_frame_")
                || out_lib.contains("_vm_core_exec_")
                || out_lib.contains("__obf_vm_exec_"),
            "expected #[cfg_attr(..., obf(virtualize))] to survive earlier passes and virtualize:\n{out_lib}"
        );
        assert!(
            !out_lib.contains("CFG_ATTR_ENCRYPTED_SECRET_VAL"),
            "expected #[cfg_attr(..., obf(encrypt_strings))] to survive earlier passes and encrypt:\n{out_lib}"
        );
        assert!(
            out_lib.contains("SKIPPED_CFG_ATTR_PLAINTEXT"),
            "expected #[cfg_attr(..., obf(skip))] to preserve skipped fn:\n{out_lib}"
        );
        assert!(
            !out_lib.contains("obf("),
            "expected final emitted source to strip all obf attrs:\n{out_lib}"
        );
    }

    #[test]
    fn test_crate_root_and_parent_mod_forbid_unsafe_propagates_to_submodules() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Crate root `#![forbid(unsafe_code)]` in `src/lib.rs` (no Cargo.toml [lints.rust])
        let src_a = tmp.path().join("root_forbid");
        let out_a = tmp.path().join("root_forbid_out");
        std::fs::create_dir_all(src_a.join("src")).unwrap();
        std::fs::write(
            src_a.join("Cargo.toml"),
            "[package]\nname = \"root_forbid_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            src_a.join("src/lib.rs"),
            "#![forbid(unsafe_code)]\npub mod sub;\npub fn top(x: u64) -> u64 { sub::helper(x) }\n",
        )
        .unwrap();
        std::fs::write(
            src_a.join("src/sub.rs"),
            r#"
pub fn helper(x: u64) -> u64 {
    let token = "SUBMODULE_FORBID_UNSAFE_TOKEN_XYZ";
    if x > 10 {
        x.wrapping_add(token.len() as u64)
    } else {
        x ^ 0x55
    }
}
"#,
        )
        .unwrap();

        let cfg_high = ObfConfig::from_preset(obf_config::LevelPreset::High, Some(4242));
        obfuscate_target(&src_a, &out_a, &cfg_high, false, true, false).unwrap();
        let out_sub = std::fs::read_to_string(out_a.join("src/sub.rs")).unwrap();
        assert!(
            !out_sub.contains("unsafe"),
            "submodule under crate-root #![forbid(unsafe_code)] must emit zero `unsafe`:\n{out_sub}"
        );

        // 2. Submodule parent `src/safe_mod/mod.rs` declaring `#![forbid(unsafe_code)]`
        let src_b = tmp.path().join("mod_forbid");
        let out_b = tmp.path().join("mod_forbid_out");
        std::fs::create_dir_all(src_b.join("src/safe_mod")).unwrap();
        std::fs::write(
            src_b.join("Cargo.toml"),
            "[package]\nname = \"mod_forbid_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            src_b.join("src/lib.rs"),
            "pub mod safe_mod;\npub fn entry(x: u64) -> u64 { safe_mod::call_child(x) }\n",
        )
        .unwrap();
        std::fs::write(
            src_b.join("src/safe_mod/mod.rs"),
            "#![forbid(unsafe_code)]\nmod child;\npub fn call_child(x: u64) -> u64 { child::leaf(x) }\n",
        )
        .unwrap();
        std::fs::write(
            src_b.join("src/safe_mod/child.rs"),
            r#"
pub fn leaf(x: u64) -> u64 {
    let s = "PARENT_MOD_FORBID_UNSAFE_CHILD_STR";
    x.wrapping_mul(5).wrapping_add(s.len() as u64)
}
"#,
        )
        .unwrap();

        obfuscate_target(&src_b, &out_b, &cfg_high, false, true, false).unwrap();
        let safe_mod_rs_files: Vec<PathBuf> = WalkDir::new(out_b.join("src/safe_mod"))
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_type().is_file()
                    && e.path().extension().and_then(|s| s.to_str()) == Some("rs")
            })
            .map(|e| e.path().to_path_buf())
            .collect();
        assert!(
            safe_mod_rs_files.len() >= 2,
            "expected safe_mod/mod.rs and child file in {:?}",
            safe_mod_rs_files
        );
        for rs_file in safe_mod_rs_files {
            let content = std::fs::read_to_string(&rs_file).unwrap();
            assert!(
                !content.contains("unsafe {")
                    && !content.contains("unsafe fn")
                    && !content.contains("allow(unsafe_code)"),
                "file {} under parent `#![forbid(unsafe_code)]` must emit zero `unsafe` blocks/fns/allows:\n{content}",
                rs_file.display()
            );
            if rs_file.file_name().and_then(|s| s.to_str()) != Some("mod.rs") {
                assert!(
                    !content.contains("unsafe"),
                    "child file {} under parent `#![forbid(unsafe_code)]` must emit zero `unsafe`:\n{content}",
                    rs_file.display()
                );
            }
        }
    }

    #[test]
    fn test_rollback_restores_symbol_table_and_cleans_server_split_manifest() {
        use std::sync::{Arc, Mutex};

        struct MutateAndFailAstPass;
        impl ObfPass for MutateAndFailAstPass {
            fn name(&self) -> &'static str {
                "test-ast-fail"
            }
            fn enabled(&self, _cfg: &ObfConfig) -> bool {
                true
            }
            fn mutates_symbols(&self) -> bool {
                false
            }
            fn run(&self, _file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError> {
                ctx.symbols
                    .no_shield_coupling_items
                    .insert("ast_fail_leaked".to_string());
                Err(ObfError::PassFailed {
                    pass: "test-ast-fail",
                    message: "intentional ast fail".to_string(),
                })
            }
        }

        struct CorruptCheckPass;
        impl ObfPass for CorruptCheckPass {
            fn name(&self) -> &'static str {
                "test-corrupt-check"
            }
            fn enabled(&self, _cfg: &ObfConfig) -> bool {
                true
            }
            fn obf_attr_flag(&self) -> Option<&'static str> {
                None
            }
            fn mutates_symbols(&self) -> bool {
                false
            }
            fn run(&self, file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError> {
                ctx.symbols
                    .no_shield_coupling_items
                    .insert("must_be_rolled_back".to_string());
                let bad_item: syn::Item = syn::parse_quote!(
                    fn __broken_syntax_trigger() -> u64 {
                        nonexistent_ident_xyz_12345()
                    }
                );
                file.items.push(bad_item);
                Ok(())
            }
        }

        struct RecordSymbolsPass {
            observations: Arc<Mutex<Vec<(bool, bool)>>>,
        }
        impl ObfPass for RecordSymbolsPass {
            fn name(&self) -> &'static str {
                "test-assert-clean-symbols"
            }
            fn enabled(&self, _cfg: &ObfConfig) -> bool {
                true
            }
            fn obf_attr_flag(&self) -> Option<&'static str> {
                None
            }
            fn run(&self, _file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError> {
                self.observations.lock().unwrap().push((
                    ctx.symbols
                        .no_shield_coupling_items
                        .contains("ast_fail_leaked"),
                    ctx.symbols
                        .no_shield_coupling_items
                        .contains("must_be_rolled_back"),
                ));
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("srv_proj");
        let out_dir = tmp.path().join("srv_out");
        let priv_dir = tmp.path().join("priv_artifacts");
        std::fs::create_dir_all(src_dir.join("src")).unwrap();
        std::fs::create_dir_all(&priv_dir).unwrap();
        let manifest_path = priv_dir.join("srv-manifest.json");
        std::fs::write(
            src_dir.join("Cargo.toml"),
            "[package]\nname = \"srv_rollback\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            src_dir.join("src/lib.rs"),
            r#"
#[obf(server)]
pub fn verify_license(x: u64) -> u64 {
    let secret = 0x1234u64;
    x ^ secret
}
"#,
        )
        .unwrap();

        let mut cfg = ObfConfig::from_preset(obf_config::LevelPreset::Low, Some(777));
        cfg.server_split.enabled = true;
        cfg.server_split.manifest_output = manifest_path.to_string_lossy().into_owned();
        cfg.artifacts.private_artifacts_dir = Some(priv_dir.to_string_lossy().into_owned());

        // 1. Rolled-back AST error (`MutateAndFailAstPass`) and rolled-back `cargo check`
        //    (`CorruptCheckPass`) must NOT leak `SymbolTable` edits to the committed run.
        let observations = Arc::new(Mutex::new(Vec::new()));
        let pipeline = PassPipeline::with_passes(vec![
            Box::new(MutateAndFailAstPass),
            Box::new(CorruptCheckPass),
            Box::new(RecordSymbolsPass {
                observations: Arc::clone(&observations),
            }),
        ]);
        let report =
            obfuscate_target_with_pipeline(&src_dir, &out_dir, &cfg, &pipeline, false, true, false)
                .unwrap();
        assert!(report.rolled_back_passes.contains(&"test-ast-fail"));
        assert!(report.rolled_back_passes.contains(&"test-corrupt-check"));
        assert!(report
            .executed_passes
            .contains(&"test-assert-clean-symbols"));
        let obs = observations.lock().unwrap();
        assert!(!obs.is_empty());
        assert_eq!(
            *obs.last().unwrap(),
            (false, false),
            "committed run after rollbacks must see zero leaked SymbolTable entries, got {obs:?}"
        );

        // 2. When `server-split` writes a fresh manifest and then rolls back on `cargo check`,
        //    the newly created manifest file must be removed; pre-existing manifest must be restored.
        let bad_srv_dir = tmp.path().join("bad_srv_proj");
        let bad_srv_out = tmp.path().join("bad_srv_out");
        let fresh_manifest = priv_dir.join("fresh-manifest.json");
        std::fs::create_dir_all(bad_srv_dir.join("src")).unwrap();
        std::fs::write(
            bad_srv_dir.join("Cargo.toml"),
            "[package]\nname = \"bad_srv\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            bad_srv_dir.join("src/lib.rs"),
            r#"
struct LocalOnly(u64);
impl LocalOnly {
    #[obf(server)]
    pub fn op(&self) -> u64 { self.0 + 1 }
}
"#,
        )
        .unwrap();
        cfg.server_split.manifest_output = fresh_manifest.to_string_lossy().into_owned();

        struct PostServerSplitBreakPass;
        impl ObfPass for PostServerSplitBreakPass {
            fn name(&self) -> &'static str {
                "server-split"
            }
            fn enabled(&self, _cfg: &ObfConfig) -> bool {
                true
            }
            fn run(&self, file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError> {
                obf_passes::ServerSplitPass.run(file, ctx)?;
                // Corrupt after ServerSplitPass wrote manifest to trigger cargo-check rollback
                file.items.push(syn::parse_quote!(
                    fn __trigger_err() {
                        undefined_fn();
                    }
                ));
                Ok(())
            }
        }
        let srv_fail_pipeline = PassPipeline::with_passes(vec![Box::new(PostServerSplitBreakPass)]);
        let srv_err = obfuscate_target_with_pipeline(
            &bad_srv_dir,
            &bad_srv_out,
            &cfg,
            &srv_fail_pipeline,
            false,
            true,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(srv_err, ValidatorError::AllPassesRolledBack { .. }),
            "expected AllPassesRolledBack, got {srv_err:?}"
        );
        assert!(
            !fresh_manifest.exists(),
            "rolled-back server-split must remove newly created manifest at {}",
            fresh_manifest.display()
        );

        // 3. Pre-existing manifest bytes must be restored identically when `server-split` rolls back.
        let sentinel_json = b"{\"sentinel\":\"preserve_me\"}";
        std::fs::write(&fresh_manifest, sentinel_json).unwrap();
        let srv_err_2 = obfuscate_target_with_pipeline(
            &bad_srv_dir,
            &tmp.path().join("bad_srv_out_2"),
            &cfg,
            &srv_fail_pipeline,
            false,
            true,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(srv_err_2, ValidatorError::AllPassesRolledBack { .. }),
            "expected AllPassesRolledBack, got {srv_err_2:?}"
        );
        assert_eq!(
            std::fs::read(&fresh_manifest).unwrap(),
            sentinel_json,
            "rolled-back server-split must restore pre-existing manifest"
        );
    }

    #[test]
    fn test_parallel_batch_defers_disk_writes_when_any_unit_fails() {
        struct FailSecondPass;
        impl ObfPass for FailSecondPass {
            fn name(&self) -> &'static str {
                "fail-second"
            }
            fn enabled(&self, _cfg: &ObfConfig) -> bool {
                true
            }
            fn run(&self, _file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError> {
                if ctx.current_file.ends_with("bad.rs") {
                    return Err(ObfError::PassFailed {
                        pass: "fail-second",
                        message: "intentional failure".to_string(),
                    });
                }
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");
        let cfg = ObfConfig::from_preset(obf_config::LevelPreset::Low, Some(77));
        let good_ast = obf_parser::parse_rust_file("pub fn ok_fn() -> i32 { 1 }").unwrap();
        let bad_ast = obf_parser::parse_rust_file("pub fn bad_fn() -> i32 { 2 }").unwrap();
        let good_syms = obf_parser::resolve_symbols(&good_ast, &cfg.rename.keep);
        let bad_syms = obf_parser::resolve_symbols(&bad_ast, &cfg.rename.keep);

        let mut units = vec![
            SourceUnit {
                rel_path: "src/good.rs".to_string(),
                crate_root: tmp.path().to_path_buf(),
                ast: good_ast,
                has_obf_hint: false,
                symbols: good_syms,
                file_cfg: cfg.clone(),
                allow_unsafe: true,
                is_no_std: false,
                forbidden_lints: HashSet::new(),
                orig_lines: 1,
                last_rendered_lines: 1,
            },
            SourceUnit {
                rel_path: "src/bad.rs".to_string(),
                crate_root: tmp.path().to_path_buf(),
                ast: bad_ast,
                has_obf_hint: false,
                symbols: bad_syms,
                file_cfg: cfg,
                allow_unsafe: true,
                is_no_std: false,
                forbidden_lints: HashSet::new(),
                orig_lines: 1,
                last_rendered_lines: 1,
            },
        ];

        let batch: Vec<Box<dyn ObfPass>> = vec![Box::new(FailSecondPass)];
        let progress = ProgressReporter::for_test(false, false);
        let (_, any_failed, _, _) = run_parallel_batch_optimistic(
            &batch,
            &mut units,
            &HashSet::new(),
            &out_dir,
            false,
            true,
            &progress,
        )
        .unwrap();
        assert!(any_failed);
        assert!(
            !out_dir.join("src/good.rs").exists(),
            "parallel failure in sibling unit must not write passing unit to disk"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_stage_dir_guard_rejects_symlinked_parent_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src_proj");
        std::fs::create_dir_all(src_dir.join("src")).unwrap();
        std::fs::write(
            src_dir.join("Cargo.toml"),
            "[package]\nname = \"sym_parent\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(src_dir.join("src/lib.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();

        let real_parent = tmp.path().join("real_parent");
        let link_parent = tmp.path().join("link_parent");
        std::fs::create_dir_all(&real_parent).unwrap();
        std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();

        let cfg = ObfConfig::from_preset(obf_config::LevelPreset::Low, Some(12));
        let err = obfuscate_target(
            &src_dir,
            &link_parent.join("out"),
            &cfg,
            false,
            false,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(err, ValidatorError::ArtifactPolicy(_)),
            "expected ArtifactPolicy error for symlinked parent dir, got {err:?}"
        );
        assert!(
            !real_parent.join("out").exists(),
            "must not write output into symlink target directory"
        );
    }

    #[test]
    fn test_resolve_apply_mapping_and_single_file_validation_and_mtimes() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let priv_dir = proj.join("priv");
        let sub_file = proj.join("src/nested/key.rs");
        std::fs::create_dir_all(sub_file.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&priv_dir).unwrap();
        std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"p\"\n").unwrap();
        std::fs::write(&sub_file, "fn secret() -> i32 { 1 }\n").unwrap();

        let priv_map = priv_dir.join("prev.json");
        std::fs::write(&priv_map, "{}").unwrap();
        assert_eq!(
            resolve_apply_mapping_path(
                "target/prev.json",
                &proj,
                Some(&priv_dir),
                &tmp.path().join("out")
            ),
            priv_map
        );

        let proj_map = proj.join("saved-map.json");
        std::fs::write(&proj_map, "{}").unwrap();
        assert_eq!(
            resolve_apply_mapping_path("saved-map.json", &proj, None, &tmp.path().join("out")),
            proj_map
        );

        assert_eq!(single_file_rel_path(&sub_file), "src/nested/key.rs");

        // Single-file mode rejects directory output and --check.
        let dir_out = tmp.path().join("existing_dir");
        std::fs::create_dir_all(&dir_out).unwrap();
        let cfg = ObfConfig::from_preset(obf_config::LevelPreset::Low, Some(1));
        assert!(matches!(
            obfuscate_target(&sub_file, &dir_out, &cfg, false, false, false),
            Err(ValidatorError::ArtifactPolicy(_))
        ));
        let file_out = tmp.path().join("out.rs");
        assert!(matches!(
            obfuscate_target(&sub_file, &file_out, &cfg, false, true, false),
            Err(ValidatorError::ArtifactPolicy(_))
        ));

        // Read-only staged file mtime preservation
        let stage = tmp.path().join("stage");
        let existing = tmp.path().join("existing");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::create_dir_all(&existing).unwrap();
        let stage_f = stage.join("a.rs");
        let old_f = existing.join("a.rs");
        std::fs::write(&stage_f, "fn a() {}\n").unwrap();
        std::fs::write(&old_f, "fn a() {}\n").unwrap();
        let old_mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        std::fs::File::options()
            .write(true)
            .open(&old_f)
            .unwrap()
            .set_modified(old_mtime)
            .unwrap();
        let mut ro_perms = std::fs::metadata(&stage_f).unwrap().permissions();
        ro_perms.set_readonly(true);
        std::fs::set_permissions(&stage_f, ro_perms).unwrap();

        preserve_unchanged_mtimes(&stage, &existing);
        assert_eq!(
            std::fs::metadata(&stage_f).unwrap().modified().unwrap(),
            old_mtime
        );

        // Restore writable perm for tempdir cleanup on stricter environments
        let mut rw_perms = std::fs::metadata(&stage_f).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            rw_perms.set_mode(rw_perms.mode() | 0o200);
        }
        #[cfg(not(unix))]
        #[allow(clippy::permissions_set_readonly_false)]
        {
            rw_perms.set_readonly(false);
        }
        let _ = std::fs::set_permissions(&stage_f, rw_perms);
    }

    #[test]
    fn test_domain_01_020_preserves_original_line_numbers_across_passes() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src_proj");
        let out_dir = tmp.path().join("out_proj");
        std::fs::create_dir_all(src_dir.join("src")).unwrap();
        std::fs::write(
            src_dir.join("Cargo.toml"),
            "[package]\nname = \"line_pres\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_src = "\
pub fn shielded_caller(x: i32) -> i32 {
    let a = x.wrapping_add(11);
    let b = a.wrapping_mul(3);
    private_target(b)
}

fn private_target(v: i32) -> i32 {
    let tag = \"LINE_CHECK_SECRET\";
    v.wrapping_add(tag.len() as i32)
}
";
        let expected_line = lib_src
            .lines()
            .enumerate()
            .find(|(_, line)| line.starts_with("fn private_target"))
            .map(|(idx, _)| idx + 1)
            .unwrap();
        assert_eq!(expected_line, 7);
        std::fs::write(src_dir.join("src/lib.rs"), lib_src).unwrap();

        let cfg = ObfConfig::from_preset(obf_config::LevelPreset::High, Some(2026_0120));
        let rep = obfuscate_target(&src_dir, &out_dir, &cfg, false, true, false).unwrap();
        assert!(
            rep.rolled_back_passes.is_empty(),
            "unexpected rollbacks: {:?}",
            rep.rolled_back_passes
        );

        let map_path = rep.mapping_path.expect("expected emitted obf-mapping.json");
        let store = MappingStore::load_from_file(&map_path).unwrap();
        let entry = store
            .entries()
            .iter()
            .find(|e| e.old_name == "private_target" && e.kind == obf_mapping::SymbolKind::Fn)
            .expect("expected mapping entry for private_target");
        assert_eq!(
            entry.line, expected_line,
            "MappingEntry.line drifted across passes (expected {expected_line}, got {})",
            entry.line
        );
    }

    #[test]
    fn test_next_fallback_target_packages_termination_guarantee() {
        let cur = vec!["crate-a".to_string()];
        // Round 0 (< max=1) with new reverse-dep package -> expand
        let r1 = next_fallback_target_packages(
            &cur,
            &["crate-a".to_string(), "crate-b".to_string()],
            0,
            MAX_FALLBACK_EXPAND_ROUNDS,
        );
        assert_eq!(r1, Some(vec!["crate-a".to_string(), "crate-b".to_string()]));

        // Round 1 (== max=1) still seeing a new package -> force full-workspace fallback (`[]`)
        let r2 = next_fallback_target_packages(
            &r1.unwrap(),
            &["crate-c".to_string()],
            1,
            MAX_FALLBACK_EXPAND_ROUNDS,
        );
        assert_eq!(r2, Some(Vec::new()));

        // Already running full-workspace (`[]`) -> must terminate (`None`)
        let r3 = next_fallback_target_packages(
            &[],
            &["crate-d".to_string()],
            2,
            MAX_FALLBACK_EXPAND_ROUNDS,
        );
        assert_eq!(r3, None);

        // Empty diagnostic packages on targeted round -> fall back immediately to full-workspace
        let r_empty = next_fallback_target_packages(&cur, &[], 0, MAX_FALLBACK_EXPAND_ROUNDS);
        assert_eq!(r_empty, Some(Vec::new()));
    }
}
