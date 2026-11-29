pub mod advisor;
pub mod client_stub;
pub mod extractor;

use advisor::{analyze_function_sensitivity, analyze_impl_fn_sensitivity, CandidateRecommendation};
#[cfg(test)]
use client_stub::transform_client_function_body;
use client_stub::{
    build_server_session_verifier_item, derive_fn_session_mac, generate_random_master_session_key,
    transform_client_block_with_options, transform_client_function_body_with_stealth,
};

static MANIFEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static MANIFEST_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn reject_manifest_symlinks(path: &Path) -> Result<(), ObfError> {
    let mut cur = path;
    while let Some(parent) = cur.parent() {
        if parent.as_os_str().is_empty() || parent == Path::new("/") {
            break;
        }
        match std::fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if !(parent.is_absolute() && parent.components().count() <= 2) {
                    return Err(ObfError::PassFailed {
                        pass: "server-split",
                        message: format!(
                            "refusing to write manifest through symlinked parent directory '{}'",
                            parent.display()
                        ),
                    });
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(ObfError::PassFailed {
                    pass: "server-split",
                    message: format!(
                        "failed to inspect manifest parent '{}': {e}",
                        parent.display()
                    ),
                });
            }
        }
        cur = parent;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(ObfError::PassFailed {
                pass: "server-split",
                message: format!(
                    "refusing to overwrite symlink manifest path '{}'",
                    path.display()
                ),
            });
        }
    }
    Ok(())
}

struct ManifestFileLock {
    path: std::path::PathBuf,
}

impl ManifestFileLock {
    fn acquire(manifest_path: &Path) -> Result<Self, ObfError> {
        let lock_path = std::path::PathBuf::from(format!("{}.rusob-lock", manifest_path.display()));
        for _ in 0..200 {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(_) => return Ok(Self { path: lock_path }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Ok(meta) = std::fs::metadata(&lock_path) {
                        if let Ok(modified) = meta.modified() {
                            if modified
                                .elapsed()
                                .is_ok_and(|age| age > std::time::Duration::from_secs(60))
                            {
                                let _ = std::fs::remove_file(&lock_path);
                                continue;
                            }
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(e) => {
                    return Err(ObfError::PassFailed {
                        pass: "server-split",
                        message: format!(
                            "failed to acquire manifest lock '{}': {e}",
                            lock_path.display()
                        ),
                    });
                }
            }
        }
        Err(ObfError::PassFailed {
            pass: "server-split",
            message: format!(
                "timed out waiting for manifest lock '{}'",
                lock_path.display()
            ),
        })
    }
}

impl Drop for ManifestFileLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
use extractor::{
    extract_server_function_in_mod, extract_server_impl_fn_in_mod, ExtractedServerFunction,
    ServerLogicManifest,
};
use obf_config::ObfConfig;
use obf_parser::{
    attrs_forbid_lint, collect_pat_idents, ensure_allow_lint, file_has_no_std, has_obf_flag,
    ObfError, ObfPass, PassContext,
};
use rand::Rng;
use std::path::Path;
use syn::visit_mut::{self, VisitMut};
use syn::{Attribute, Ident, ImplItemFn, Item, ItemFn};

#[derive(Debug, Default)]
pub struct ServerSplitPass;

struct ServerSplitVisitor<'a, 'b> {
    ctx: &'a mut PassContext<'b>,
    master_key: String,
    verifier_fn_name: String,
    mod_depth: usize,
    mod_path: Vec<String>,
    current_impl_type: Option<String>,
    forbids_unused_variables: bool,
    forbids_unused_mut: bool,
    fatal_err: Option<ObfError>,
    extracted: Vec<ExtractedServerFunction>,
    recommendations: Vec<CandidateRecommendation>,
}

fn ensure_allow_unused_variables(attrs: &mut Vec<Attribute>, file_forbids: bool) {
    ensure_allow_lint(attrs, "unused_variables", file_forbids);
}

fn return_type_contains_impl_trait(output: &syn::ReturnType) -> bool {
    struct ImplTraitFinder(bool);
    impl<'ast> syn::visit::Visit<'ast> for ImplTraitFinder {
        fn visit_type_impl_trait(&mut self, _: &'ast syn::TypeImplTrait) {
            self.0 = true;
        }
    }
    let mut finder = ImplTraitFinder(false);
    syn::visit::visit_return_type(&mut finder, output);
    finder.0
}

fn strip_mut_from_fn_inputs(inputs: &mut syn::punctuated::Punctuated<syn::FnArg, syn::Token![,]>) {
    struct MutStripper;
    impl VisitMut for MutStripper {
        fn visit_pat_ident_mut(&mut self, i: &mut syn::PatIdent) {
            i.mutability = None;
            visit_mut::visit_pat_ident_mut(self, i);
        }
    }
    let mut stripper = MutStripper;
    for arg in inputs.iter_mut() {
        match arg {
            syn::FnArg::Typed(pat_ty) => stripper.visit_pat_mut(&mut pat_ty.pat),
            syn::FnArg::Receiver(recv) => {
                if recv.reference.is_none() {
                    recv.mutability = None;
                }
            }
        }
    }
}

fn collect_fn_input_idents(
    inputs: &syn::punctuated::Punctuated<syn::FnArg, syn::Token![,]>,
) -> Vec<Ident> {
    let mut names = Vec::new();
    for arg in inputs.iter() {
        if let syn::FnArg::Typed(pat_ty) = arg {
            collect_pat_idents(&pat_ty.pat, &mut names);
        }
    }
    names
        .into_iter()
        .filter(|s| !s.starts_with('_'))
        .map(|s| Ident::new(&s, proc_macro2::Span::call_site()))
        .collect()
}

fn inject_unused_param_silencers(block: &mut syn::Block, idents: &[Ident]) {
    if idents.is_empty() {
        return;
    }
    let refs = idents.iter().map(|id| quote::quote! { &#id });
    let stmt: syn::Stmt = syn::parse_quote! {
        let _ = (#(#refs),*);
    };
    block.stmts.insert(0, stmt);
}

impl<'a, 'b> ServerSplitVisitor<'a, 'b> {
    fn is_targeted_for_server_split(&self, attrs: &[Attribute], ident: &Ident) -> bool {
        let fn_name = ident.to_string();
        has_obf_flag(attrs, "server")
            || self
                .ctx
                .config
                .server_split
                .targets
                .iter()
                .any(|t| t == &fn_name)
    }
}

impl<'a, 'b> VisitMut for ServerSplitVisitor<'a, 'b> {
    fn visit_file_mut(&mut self, node: &mut syn::File) {
        self.forbids_unused_variables =
            attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
        self.forbids_unused_mut = attrs_forbid_lint(&node.attrs, &["unused", "unused_mut"]);
        visit_mut::visit_file_mut(self, node);
    }

    fn visit_item_impl_mut(&mut self, node: &mut syn::ItemImpl) {
        if self.fatal_err.is_some()
            || has_obf_flag(&node.attrs, "skip")
            || obf_parser::is_test_ctx_attrs(&node.attrs)
        {
            return;
        }
        let prev_impl_type = self.current_impl_type.take();
        let ty = &node.self_ty;
        self.current_impl_type = Some(quote::quote!(#ty).to_string());
        visit_mut::visit_item_impl_mut(self, node);
        self.current_impl_type = prev_impl_type;
    }

    fn visit_item_mod_mut(&mut self, node: &mut syn::ItemMod) {
        if self.fatal_err.is_some()
            || has_obf_flag(&node.attrs, "skip")
            || obf_parser::is_test_ctx_attrs(&node.attrs)
        {
            return;
        }
        let prev_vars = self.forbids_unused_variables;
        let prev_mut = self.forbids_unused_mut;
        if attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]) {
            self.forbids_unused_variables = true;
        }
        if attrs_forbid_lint(&node.attrs, &["unused", "unused_mut"]) {
            self.forbids_unused_mut = true;
        }
        if node.content.is_some() {
            self.mod_depth += 1;
            self.mod_path.push(node.ident.to_string());
            visit_mut::visit_item_mod_mut(self, node);
            self.mod_path.pop();
            self.mod_depth -= 1;
        } else {
            visit_mut::visit_item_mod_mut(self, node);
        }
        self.forbids_unused_variables = prev_vars;
        self.forbids_unused_mut = prev_mut;
    }

    fn visit_item_fn_mut(&mut self, node: &mut ItemFn) {
        if self.fatal_err.is_some()
            || node.sig.constness.is_some()
            || node.sig.abi.is_some()
            || obf_parser::is_test_ctx_attrs(&node.attrs)
            || has_obf_flag(&node.attrs, "skip")
            || node.sig.ident.to_string().starts_with("__obf_")
        {
            return;
        }

        if let Some(mut rec) = analyze_function_sensitivity(node, &self.ctx.current_file) {
            rec.mod_path = self.mod_path.clone();
            self.recommendations.push(rec);
        }

        if self.is_targeted_for_server_split(&node.attrs, &node.sig.ident) {
            if self.ctx.config.server_split.mode == obf_config::ServerSplitMode::RemoteStub
                && return_type_contains_impl_trait(&node.sig.output)
            {
                self.fatal_err = Some(ObfError::PassFailed {
                    pass: "server-split",
                    message: format!(
                        "RemoteStub mode cannot transform fn `{}` returning `impl Trait`",
                        node.sig.ident
                    ),
                });
                return;
            }
            let fn_domain: u64 = self.ctx.rng.gen_range(0x1000_0000..=0xFFFF_FFFF_FFFF_0000);
            let token_hash = derive_fn_session_mac(self.master_key.as_bytes(), fn_domain);
            let secret_mask: u64 = self.ctx.rng.gen_range(0x0101_0101..=0x7FFF_FFFF_FFFF_FFFF);
            let extracted_fn = extract_server_function_in_mod(
                node,
                &self.ctx.current_file,
                fn_domain,
                token_hash,
                &self.mod_path,
            );
            self.extracted.push(extracted_fn);

            let is_remote =
                self.ctx.config.server_split.mode == obf_config::ServerSplitMode::RemoteStub;
            let fn_forbids_vars = self.forbids_unused_variables
                || attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
            if is_remote {
                ensure_allow_unused_variables(&mut node.attrs, self.forbids_unused_variables);
                strip_mut_from_fn_inputs(&mut node.sig.inputs);
            }

            transform_client_function_body_with_stealth(
                node,
                self.ctx.config.server_split.mode,
                &self.verifier_fn_name,
                self.mod_depth,
                fn_domain,
                token_hash,
                secret_mask,
                self.ctx.config.server_split.allow_dev_fallback,
                self.ctx.config.rename.stealth_names,
            );
            if is_remote && fn_forbids_vars {
                let param_idents = collect_fn_input_idents(&node.sig.inputs);
                inject_unused_param_silencers(&mut node.block, &param_idents);
            }
            return;
        }

        visit_mut::visit_item_fn_mut(self, node);
    }

    fn visit_impl_item_fn_mut(&mut self, node: &mut ImplItemFn) {
        if self.fatal_err.is_some()
            || node.sig.constness.is_some()
            || node.sig.abi.is_some()
            || obf_parser::is_test_ctx_attrs(&node.attrs)
            || has_obf_flag(&node.attrs, "skip")
            || node.sig.ident.to_string().starts_with("__obf_")
        {
            return;
        }

        if let Some(mut rec) = analyze_impl_fn_sensitivity(node, &self.ctx.current_file) {
            rec.mod_path = self.mod_path.clone();
            self.recommendations.push(rec);
        }

        if self.is_targeted_for_server_split(&node.attrs, &node.sig.ident) {
            if self.ctx.config.server_split.mode == obf_config::ServerSplitMode::RemoteStub
                && return_type_contains_impl_trait(&node.sig.output)
            {
                self.fatal_err = Some(ObfError::PassFailed {
                    pass: "server-split",
                    message: format!(
                        "RemoteStub mode cannot transform impl method `{}` returning `impl Trait`",
                        node.sig.ident
                    ),
                });
                return;
            }
            let fn_domain: u64 = self.ctx.rng.gen_range(0x1000_0000..=0xFFFF_FFFF_FFFF_0000);
            let token_hash = derive_fn_session_mac(self.master_key.as_bytes(), fn_domain);
            let secret_mask: u64 = self.ctx.rng.gen_range(0x0101_0101..=0x7FFF_FFFF_FFFF_FFFF);
            let extracted_fn = extract_server_impl_fn_in_mod(
                node,
                &self.ctx.current_file,
                fn_domain,
                token_hash,
                self.current_impl_type.as_deref(),
                &self.mod_path,
            );
            self.extracted.push(extracted_fn);

            let is_remote =
                self.ctx.config.server_split.mode == obf_config::ServerSplitMode::RemoteStub;
            let fn_forbids_vars = self.forbids_unused_variables
                || attrs_forbid_lint(&node.attrs, &["unused", "unused_variables"]);
            if is_remote {
                ensure_allow_unused_variables(&mut node.attrs, self.forbids_unused_variables);
                strip_mut_from_fn_inputs(&mut node.sig.inputs);
            }

            let ret_ty = match &node.sig.output {
                syn::ReturnType::Type(_, ty) => Some((**ty).clone()),
                syn::ReturnType::Default => None,
            };
            let mut param_names = Vec::new();
            for arg in &node.sig.inputs {
                if let syn::FnArg::Typed(pat_ty) = arg {
                    collect_pat_idents(&pat_ty.pat, &mut param_names);
                }
            }
            transform_client_block_with_options(
                &mut node.block,
                self.ctx.config.server_split.mode,
                &self.verifier_fn_name,
                self.mod_depth,
                fn_domain,
                token_hash,
                secret_mask,
                self.ctx.config.server_split.allow_dev_fallback,
                self.ctx.config.rename.stealth_names,
                ret_ty.as_ref(),
                &param_names,
            );
            if is_remote && fn_forbids_vars {
                let param_idents = collect_fn_input_idents(&node.sig.inputs);
                inject_unused_param_silencers(&mut node.block, &param_idents);
            }
            return;
        }

        visit_mut::visit_impl_item_fn_mut(self, node);
    }
}

impl ObfPass for ServerSplitPass {
    fn name(&self) -> &'static str {
        "server-split"
    }

    fn enabled(&self, cfg: &ObfConfig) -> bool {
        cfg.server_split.enabled
    }

    fn obf_attr_flag(&self) -> Option<&'static str> {
        Some("server")
    }

    fn mutates_symbols(&self) -> bool {
        false
    }

    fn run(&self, file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError> {
        if ctx.is_no_std || file_has_no_std(file) {
            return Ok(());
        }
        let tag: u32 = ctx.rng.gen();
        let verifier_fn_name = if ctx.config.rename.stealth_names {
            format!("verify_session_envelope_{tag:08x}")
        } else {
            format!("__obf_verify_server_session_{tag:08x}")
        };
        ctx.symbols.protected_names.insert(verifier_fn_name.clone());
        ctx.symbols
            .no_shield_coupling_items
            .insert(verifier_fn_name.clone());
        let manifest_out = ctx.config.server_split.manifest_output.trim().to_string();
        let master_key = {
            if let Some(env_key) = std::env::var("RUSOB_SERVER_MASTER_KEY")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                env_key
            } else {
                let mut existing_key: Option<String> = None;
                if !manifest_out.is_empty() {
                    let _guard = MANIFEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                    let manifest_path = Path::new(&manifest_out);
                    if manifest_path.exists() {
                        if let Ok(raw) = std::fs::read_to_string(manifest_path) {
                            if let Ok(parsed) = serde_json::from_str::<ServerLogicManifest>(&raw) {
                                if parsed.seed == ctx.config.general.seed
                                    && !parsed.master_session_key.trim().is_empty()
                                {
                                    existing_key = Some(parsed.master_session_key);
                                }
                            }
                        }
                    }
                }
                existing_key.unwrap_or_else(|| {
                    generate_random_master_session_key(ctx.config.rename.stealth_names)
                })
            }
        };

        let mut visitor = ServerSplitVisitor {
            ctx,
            master_key: master_key.clone(),
            verifier_fn_name: verifier_fn_name.clone(),
            mod_depth: 0,
            mod_path: Vec::new(),
            current_impl_type: None,
            forbids_unused_variables: false,
            forbids_unused_mut: false,
            fatal_err: None,
            extracted: Vec::new(),
            recommendations: Vec::new(),
        };
        visitor.visit_file_mut(file);
        if let Some(err) = visitor.fatal_err {
            return Err(err);
        }

        if !visitor.extracted.is_empty() {
            let verifier_item: Item = build_server_session_verifier_item(
                &verifier_fn_name,
                &visitor.ctx.config.server_split.endpoint_env,
                visitor.ctx.config.server_split.allow_dev_fallback,
            )
            .map_err(|e| ObfError::PassFailed {
                pass: "server-split",
                message: e.to_string(),
            })?;
            file.items.push(verifier_item);
        }

        if !manifest_out.is_empty()
            && (!visitor.extracted.is_empty() || !visitor.recommendations.is_empty())
        {
            let _guard = MANIFEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let manifest_path = Path::new(&manifest_out);
            reject_manifest_symlinks(manifest_path)?;
            if let Some(parent) = manifest_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| ObfError::PassFailed {
                        pass: "server-split",
                        message: format!(
                            "failed to create manifest directory '{}': {e}",
                            parent.display()
                        ),
                    })?;
                }
            }
            let _file_lock = ManifestFileLock::acquire(manifest_path)?;
            let has_extracted = !visitor.extracted.is_empty();
            let mut manifest = if manifest_path.exists() {
                let raw =
                    std::fs::read_to_string(manifest_path).map_err(|e| ObfError::PassFailed {
                        pass: "server-split",
                        message: format!(
                            "failed to read existing manifest '{}': {e}",
                            manifest_path.display()
                        ),
                    })?;
                serde_json::from_str::<ServerLogicManifest>(&raw).map_err(|e| {
                    ObfError::PassFailed {
                        pass: "server-split",
                        message: format!(
                            "failed to parse existing manifest '{}': {e}",
                            manifest_path.display()
                        ),
                    }
                })?
            } else {
                ServerLogicManifest {
                    seed: visitor.ctx.config.general.seed,
                    master_session_key: if has_extracted {
                        master_key.clone()
                    } else {
                        String::new()
                    },
                    extracted_functions: Vec::new(),
                    recommended_candidates: Vec::new(),
                }
            };
            if manifest.seed != visitor.ctx.config.general.seed {
                manifest.extracted_functions.clear();
                manifest.recommended_candidates.clear();
                manifest.seed = visitor.ctx.config.general.seed;
                manifest.master_session_key = if has_extracted {
                    master_key
                } else {
                    String::new()
                };
            } else if !manifest.extracted_functions.is_empty()
                && !manifest.master_session_key.is_empty()
                && manifest.master_session_key != master_key
                && has_extracted
            {
                return Err(ObfError::PassFailed {
                    pass: "server-split",
                    message: format!(
                        "manifest '{}' was previously signed with a different master session key for seed {}",
                        manifest_path.display(),
                        manifest.seed
                    ),
                });
            } else if has_extracted {
                manifest.master_session_key = master_key;
            }
            for ext in visitor.extracted {
                if let Some(pos) = manifest.extracted_functions.iter().position(|e| {
                    e.file == ext.file
                        && e.mod_path == ext.mod_path
                        && e.impl_type == ext.impl_type
                        && e.fn_name == ext.fn_name
                        && e.signature == ext.signature
                }) {
                    manifest.extracted_functions[pos] = ext;
                } else {
                    manifest.extracted_functions.push(ext);
                }
            }
            for rec in visitor.recommendations {
                if !manifest.recommended_candidates.iter().any(|r| {
                    r.file == rec.file && r.mod_path == rec.mod_path && r.fn_name == rec.fn_name
                }) {
                    manifest.recommended_candidates.push(rec);
                }
            }
            let json =
                serde_json::to_string_pretty(&manifest).map_err(|e| ObfError::PassFailed {
                    pass: "server-split",
                    message: format!("failed to serialize server-split manifest: {e}"),
                })?;
            let tmp_path = loop {
                let seq = MANIFEST_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let cand = manifest_path.with_extension(format!(
                    "json.tmp-{}-{}-{seq}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0)
                ));
                let write_res = (|| -> std::io::Result<()> {
                    use std::io::Write as _;
                    let mut opts = std::fs::OpenOptions::new();
                    opts.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt as _;
                        opts.mode(0o600);
                    }
                    let mut f = opts.open(&cand)?;
                    f.write_all(json.as_bytes())?;
                    f.sync_all()?;
                    Ok(())
                })();
                match write_res {
                    Ok(()) => break cand,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        let _ = std::fs::remove_file(&cand);
                        return Err(ObfError::PassFailed {
                            pass: "server-split",
                            message: format!(
                                "failed to write manifest temp file '{}': {e}",
                                cand.display()
                            ),
                        });
                    }
                }
            };
            if let Err(e) = std::fs::rename(&tmp_path, manifest_path) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(ObfError::PassFailed {
                    pass: "server-split",
                    message: format!(
                        "failed to atomically replace manifest '{}': {e}",
                        manifest_path.display()
                    ),
                });
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obf_codegen::generate_rust_code;
    use obf_config::{LevelPreset, ServerSplitMode};
    use obf_mapping::MappingStore;
    use obf_parser::{parse_rust_file, resolve_symbols};

    #[test]
    fn test_server_split_pass_extracts_marked_fn_and_injects_session_gate() {
        let src = r#"
#[obf(server)]
pub fn verify_license_signature(serial: i32) -> i32 {
    let secret_key = "ENTERPRISE_MASTER_KEY";
    let _ = secret_key;
    (serial ^ 0x5A5A) * 3
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(2026));
        cfg.server_split.enabled = true;
        cfg.server_split.mode = ServerSplitMode::KeyGated;
        cfg.server_split.manifest_output = String::new();

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        ServerSplitPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            code.contains("verify_session_envelope_")
                || code.contains("__obf_verify_server_session_")
        );
        assert!(!code.contains("RUSOB_SERVER_SPLIT"));
        assert!(!code.contains("\"verify_license_signature\""));
        assert!(code.contains("panic!()"));
        // Verify HMAC-SHA256 tag is actually returned when env var is set, not discarded with `let _ =`
        assert!(!code.contains("let _ = ::core::hint::black_box(h)"));
    }

    #[test]
    fn test_server_split_writes_manifest_output_json() {
        let src = r#"
#[obf(server)]
pub fn verify_license_signature(serial: i32) -> i32 {
    let secret_key = "ENTERPRISE_MASTER_KEY";
    let _ = secret_key;
    (serial ^ 0x5A5A) * 3
}
"#;
        let dir =
            std::env::temp_dir().join(format!("rusob_srv_manifest_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let manifest_path = dir.join("server_manifest.json");
        let _ = std::fs::remove_file(&manifest_path);

        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(2026));
        cfg.server_split.enabled = true;
        cfg.server_split.manifest_output = manifest_path.to_string_lossy().into_owned();

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        ServerSplitPass.run(&mut ast, &mut ctx).unwrap();
        assert!(
            manifest_path.exists(),
            "Expected server_manifest.json to be written"
        );
        let raw = std::fs::read_to_string(&manifest_path).unwrap();
        assert!(raw.contains("verify_license_signature"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_advisor_identifies_high_sensitivity_functions() {
        let src = r#"
pub fn verify_enterprise_license_key(x: u64) -> u64 {
    let token = "SECRET_LICENSE_TOKEN";
    let _ = token;
    (x ^ 0x1337) & 0xFF00
}

pub fn add_two_numbers(a: i32, b: i32) -> i32 {
    a + b
}
"#;
        let ast = parse_rust_file(src).unwrap();
        let mut recs = Vec::new();
        for item in &ast.items {
            if let Item::Fn(f) = item {
                if let Some(r) = analyze_function_sensitivity(f, "src/lib.rs") {
                    recs.push(r);
                }
            }
        }
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].fn_name, "verify_enterprise_license_key");
        assert!(recs[0].score >= 60);
    }

    #[test]
    fn test_server_split_skips_no_std_crate() {
        let src = r#"
#![no_std]
#[obf(server)]
pub fn verify_license_signature(serial: i32) -> i32 {
    (serial ^ 0x5A5A) * 3
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(2026));
        cfg.server_split.enabled = true;
        cfg.server_split.manifest_output = String::new();

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx =
            PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs").with_no_std(true);

        ServerSplitPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("::std::"),
            "server-split must not inject ::std::env::var in no_std crates:\n{code}"
        );
    }

    fn strip_obf_attrs_for_rustc(file: &mut syn::File) {
        struct StripObf;
        impl VisitMut for StripObf {
            fn visit_item_fn_mut(&mut self, node: &mut ItemFn) {
                node.attrs.retain(|attr| !attr.path().is_ident("obf"));
                visit_mut::visit_item_fn_mut(self, node);
            }

            fn visit_impl_item_fn_mut(&mut self, node: &mut ImplItemFn) {
                node.attrs.retain(|attr| !attr.path().is_ident("obf"));
                visit_mut::visit_impl_item_fn_mut(self, node);
            }
        }
        StripObf.visit_file_mut(file);
    }

    fn compile_test_binary(
        test_name: &str,
        code: &str,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "rusob_srv_exec_{}_{}",
            std::process::id(),
            test_name
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let src_path = dir.join("main.rs");
        let bin_path = dir.join("test_bin");
        std::fs::write(&src_path, code).unwrap();

        let compile = std::process::Command::new("rustc")
            .arg("--edition")
            .arg("2021")
            .arg(&src_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .expect("failed to invoke rustc");
        assert!(
            compile.status.success(),
            "rustc failed for {test_name}:\n{}\n--- source ---\n{code}",
            String::from_utf8_lossy(&compile.stderr)
        );
        (dir, bin_path)
    }

    fn run_binary(bin_path: &Path, envs: &[(&str, Option<&str>)]) -> std::process::Output {
        let mut cmd = std::process::Command::new(bin_path);
        for (k, v) in envs {
            match v {
                Some(val) => {
                    cmd.env(k, val);
                }
                None => {
                    cmd.env_remove(k);
                }
            }
        }
        cmd.output().expect("failed to execute test binary")
    }

    fn run_pass_with_manifest(
        src: &str,
        mode: ServerSplitMode,
        allow_dev_fallback: bool,
        test_name: &str,
    ) -> (String, ServerLogicManifest) {
        let dir = std::env::temp_dir().join(format!(
            "rusob_srv_manifest_{}_{}",
            std::process::id(),
            test_name
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest_path = dir.join("manifest.json");

        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(2026));
        cfg.server_split.enabled = true;
        cfg.server_split.mode = mode;
        cfg.server_split.allow_dev_fallback = allow_dev_fallback;
        cfg.server_split.manifest_output = manifest_path.to_string_lossy().into_owned();

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        ServerSplitPass.run(&mut ast, &mut ctx).unwrap();
        let manifest_raw = std::fs::read_to_string(&manifest_path).unwrap();
        let manifest: ServerLogicManifest = serde_json::from_str(&manifest_raw).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        strip_obf_attrs_for_rustc(&mut ast);
        (generate_rust_code(&ast), manifest)
    }

    #[test]
    fn test_nested_mod_server_split_compiles_and_executes() {
        let src = r#"
mod outer {
    pub mod inner {
        #[obf(server)]
        pub fn secret_mul(x: i32) -> i32 {
            x * 7
        }
    }
}

fn main() {
    println!("{}", outer::inner::secret_mul(6));
}
"#;
        let (code, manifest) =
            run_pass_with_manifest(src, ServerSplitMode::KeyGated, false, "nested_mod");
        assert!(
            code.contains("super :: super :: verify_session_envelope_")
                || code.contains("super::super::verify_session_envelope_")
                || code.contains("super :: super :: __obf_verify_server_session_")
                || code.contains("super::super::__obf_verify_server_session_"),
            "expected super::super:: verifier path in nested mod:\n{code}"
        );
        let master_key = &manifest.master_session_key;

        let (dir, bin_path) = compile_test_binary("nested_mod", &code);
        let ok_out = run_binary(&bin_path, &[("RUSOB_SERVER_KEY", Some(master_key))]);
        assert!(
            ok_out.status.success(),
            "expected nested mod binary to succeed: {}",
            String::from_utf8_lossy(&ok_out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&ok_out.stdout).trim(), "42");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_key_gated_multi_fn_single_master_key_and_rejects_pass_the_hash() {
        let src = r#"
#[obf(server)]
pub fn compute_a(x: i32) -> i32 {
    x + 10
}

#[obf(server)]
pub fn compute_b(x: i32) -> i32 {
    x * 3
}

fn main() {
    println!("{}|{}", compute_a(32), compute_b(7));
}
"#;
        let (code, manifest) =
            run_pass_with_manifest(src, ServerSplitMode::KeyGated, false, "multi_fn_master");
        assert_eq!(manifest.extracted_functions.len(), 2);
        assert_ne!(
            manifest.extracted_functions[0].session_token_hash,
            manifest.extracted_functions[1].session_token_hash,
            "each function must have a distinct per-function MAC"
        );
        let master_key = &manifest.master_session_key;
        let pth_hex = &manifest.extracted_functions[0].session_token_hash;

        let (dir, bin_path) = compile_test_binary("multi_fn_master", &code);
        // 1. Single master key must unlock ALL #[obf(server)] functions
        let ok = run_binary(&bin_path, &[("RUSOB_SERVER_KEY", Some(master_key))]);
        assert!(
            ok.status.success(),
            "expected master key to unlock both functions: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "42|21");

        // 2. Passing the raw hex MAC (Pass-the-Hash) must be REJECTED
        let pth = run_binary(&bin_path, &[("RUSOB_SERVER_KEY", Some(pth_hex))]);
        assert!(
            !pth.status.success(),
            "raw hex hash {pth_hex} must not bypass SipHash verification (Pass-the-Hash)"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // 3. Arbitrary custom master secrets work directly with derive_fn_session_mac
        for raw_secret in ["cafe", "1234", "enterprise-secret"] {
            let fn_domain = 0x1234_5678_9abc_def0u64;
            let expected_hash = derive_fn_session_mac(raw_secret.as_bytes(), fn_domain);
            let mask = 0x1122_3344_5566_7788u64;
            let mut func: ItemFn = syn::parse_str("pub fn gate() -> i32 { 99 }").unwrap();
            transform_client_function_body(
                &mut func,
                ServerSplitMode::KeyGated,
                "__obf_verify",
                0,
                fn_domain,
                expected_hash,
                mask,
                false,
            );
            let verifier =
                build_server_session_verifier_item("__obf_verify", "RUSOB_SERVER_KEY", false)
                    .unwrap();
            let mut file: syn::File =
                syn::parse_str("fn main() { println!(\"{}\", gate()); }").unwrap();
            file.items.push(Item::Fn(func));
            file.items.push(verifier);
            let raw_code = generate_rust_code(&file);

            let (raw_dir, raw_bin) =
                compile_test_binary(&format!("raw_siphash_{raw_secret}"), &raw_code);
            let ok = run_binary(&raw_bin, &[("RUSOB_SERVER_KEY", Some(raw_secret))]);
            assert!(
                ok.status.success(),
                "expected raw secret {raw_secret:?} to succeed: {}",
                String::from_utf8_lossy(&ok.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "99");
            let _ = std::fs::remove_dir_all(&raw_dir);
        }
    }

    #[test]
    fn test_key_gated_wrong_token_panics() {
        let src = r#"
#[obf(server)]
pub fn compute(x: i32) -> i32 {
    x + 1
}

fn main() {
    println!("{}", compute(1));
}
"#;
        let (code, _manifest) =
            run_pass_with_manifest(src, ServerSplitMode::KeyGated, false, "wrong_token");
        let (dir, bin_path) = compile_test_binary("wrong_token", &code);
        for bad_tok in ["wrong-token", "INVALID", "0xdeadbeef", ""] {
            let out = run_binary(&bin_path, &[("RUSOB_SERVER_KEY", Some(bad_tok))]);
            assert!(
                !out.status.success(),
                "expected panic for invalid token {bad_tok:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_key_gated_missing_env_allow_dev_fallback_false_vs_true() {
        let src = r#"
#[obf(server)]
pub fn gate(x: i32) -> i32 {
    x + 70
}

fn main() {
    println!("{}", gate(7));
}
"#;

        for allow_fallback in [false, true] {
            let (code, manifest) = run_pass_with_manifest(
                src,
                ServerSplitMode::KeyGated,
                allow_fallback,
                &format!("fallback_pass_{allow_fallback}"),
            );
            let master_key = &manifest.master_session_key;
            let (dir, bin_path) =
                compile_test_binary(&format!("fallback_pass_{allow_fallback}"), &code);

            let missing_out = run_binary(&bin_path, &[("RUSOB_SERVER_KEY", None)]);
            if allow_fallback {
                assert!(
                    missing_out.status.success(),
                    "expected missing env with allow_dev_fallback=true to succeed: {}",
                    String::from_utf8_lossy(&missing_out.stderr)
                );
                assert_eq!(String::from_utf8_lossy(&missing_out.stdout).trim(), "77");
            } else {
                assert!(
                    !missing_out.status.success(),
                    "expected missing env with allow_dev_fallback=false to panic"
                );
            }

            let valid_out = run_binary(&bin_path, &[("RUSOB_SERVER_KEY", Some(master_key))]);
            assert!(
                valid_out.status.success(),
                "expected valid env var to succeed (allow_dev_fallback={allow_fallback}): {}",
                String::from_utf8_lossy(&valid_out.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&valid_out.stdout).trim(), "77");

            // 3. Wrong env var must STILL panic even when allow_dev_fallback=true
            for bad_tok in ["wrong-token", "INVALID", "0xdeadbeef", ""] {
                let bad_out = run_binary(&bin_path, &[("RUSOB_SERVER_KEY", Some(bad_tok))]);
                assert!(
                    !bad_out.status.success(),
                    "expected panic for wrong token {bad_tok:?} (allow_dev_fallback={allow_fallback})"
                );
            }

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn test_impl_methods_server_split_attr_and_targets_compile_and_run() {
        let src = r#"
mod vault {
    pub struct LicenseChecker {
        pub factor: i32,
    }

    impl LicenseChecker {
        #[obf(server)]
        pub fn verify_attr(&self, x: i32) -> i32 {
            x * self.factor
        }

        pub fn verify_target(&self, x: i32) -> i32 {
            x + self.factor
        }
    }
}

fn main() {
    let c = vault::LicenseChecker { factor: 6 };
    println!("{}:{}", c.verify_attr(7), c.verify_target(36));
}
"#;
        let dir =
            std::env::temp_dir().join(format!("rusob_srv_impl_manifest_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest_path = dir.join("manifest.json");

        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(2026));
        cfg.server_split.enabled = true;
        cfg.server_split.mode = ServerSplitMode::KeyGated;
        cfg.server_split.allow_dev_fallback = true;
        cfg.server_split.targets = vec!["verify_target".to_string()];
        cfg.server_split.manifest_output = manifest_path.to_string_lossy().into_owned();

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        assert!(!ServerSplitPass.mutates_symbols());
        ServerSplitPass.run(&mut ast, &mut ctx).unwrap();

        let manifest_raw = std::fs::read_to_string(&manifest_path).unwrap();
        let manifest: ServerLogicManifest = serde_json::from_str(&manifest_raw).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        let extracted_names: Vec<&str> = manifest
            .extracted_functions
            .iter()
            .map(|e| e.fn_name.as_str())
            .collect();
        assert!(
            extracted_names.contains(&"verify_attr"),
            "expected #[obf(server)] impl method to be extracted: {extracted_names:?}"
        );
        assert!(
            extracted_names.contains(&"verify_target"),
            "expected server_split.targets impl method to be extracted: {extracted_names:?}"
        );

        strip_obf_attrs_for_rustc(&mut ast);
        let code = generate_rust_code(&ast);
        let (bin_dir, bin_path) = compile_test_binary("impl_methods", &code);

        let ok_out = run_binary(&bin_path, &[("RUSOB_SERVER_KEY", None)]);
        assert!(
            ok_out.status.success(),
            "expected impl methods binary to succeed with dev fallback: {}",
            String::from_utf8_lossy(&ok_out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&ok_out.stdout).trim(), "42:42");

        let bad_out = run_binary(&bin_path, &[("RUSOB_SERVER_KEY", Some("wrong-key"))]);
        assert!(
            !bad_out.status.success(),
            "expected impl methods binary to panic with wrong env var"
        );

        let _ = std::fs::remove_dir_all(&bin_dir);
    }

    #[test]
    fn test_remote_stub_always_panics() {
        let src = r#"
#[obf(server)]
pub fn compute(x: i32) -> i32 {
    x + 1
}

fn main() {
    println!("{}", compute(1));
}
"#;
        let (code, manifest) =
            run_pass_with_manifest(src, ServerSplitMode::RemoteStub, true, "remote_stub");
        let token_hex = &manifest.extracted_functions[0].session_token_hash;
        let (dir, bin_path) = compile_test_binary("remote_stub", &code);

        let with_token = run_binary(&bin_path, &[("RUSOB_SERVER_KEY", Some(token_hex))]);
        assert!(
            !with_token.status.success(),
            "RemoteStub must panic even when valid token is provided"
        );

        let without_token = run_binary(&bin_path, &[("RUSOB_SERVER_KEY", None)]);
        assert!(
            !without_token.status.success(),
            "RemoteStub must panic when env var is missing"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_key_gated_eliminates_plaintext_and_corrupts_if_branch_patched() {
        let src = r#"
#[obf(server)]
pub fn verify_secret(x: u32) -> (u32, &'static str) {
    let tag = "TOP_SECRET_LICENSE_TOKEN_V2";
    (x ^ 0xCAFE_BABEu32, tag)
}

#[obf(server)]
pub fn prim_secret(x: i32) -> i32 {
    x * 7 + 3
}

fn main() {
    let (v, t) = verify_secret(0x1122_3344u32);
    let p = prim_secret(5);
    println!("{v}|{t}|{p}");
}
"#;
        let (code, manifest) =
            run_pass_with_manifest(src, ServerSplitMode::KeyGated, false, "coupled_key_gated");
        assert!(
            !code.contains("TOP_SECRET_LICENSE_TOKEN_V2"),
            "KeyGated must encrypt plaintext strings in client block:\n{code}"
        );
        assert!(
            !code.contains("0xCAFE_BABEu32") && !code.contains("3405691582"),
            "KeyGated must couple integer constants in client block:\n{code}"
        );

        let master_key = &manifest.master_session_key;
        let (dir, bin_path) = compile_test_binary("coupled_key_gated", &code);
        let ok = run_binary(&bin_path, &[("RUSOB_SERVER_KEY", Some(master_key))]);
        assert!(
            ok.status.success(),
            "{}",
            String::from_utf8_lossy(&ok.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&ok.stdout).trim(),
            "3688663546|TOP_SECRET_LICENSE_TOKEN_V2|38"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Patch `if ticket_delta == 0u64` -> `if true` to simulate attacker NOPing branch checks
        // with a wrong key: coupled constants & prim_secret return XOR still corrupt output.
        let mut ast_patched = syn::parse_file(&code).unwrap();
        struct ForceTrue;
        impl VisitMut for ForceTrue {
            fn visit_expr_if_mut(&mut self, node: &mut syn::ExprIf) {
                let cond_ref = &node.cond;
                let s = quote::quote!(#cond_ref).to_string();
                if s.contains("ticket_delta") || s.contains("__obf_srv_delta") {
                    node.cond = syn::parse_quote!(true);
                }
                visit_mut::visit_expr_if_mut(self, node);
            }
        }
        ForceTrue.visit_file_mut(&mut ast_patched);
        let forced_src = generate_rust_code(&ast_patched);
        let (pdir, pbin) = compile_test_binary("coupled_key_gated_patched", &forced_src);
        let forged = run_binary(&pbin, &[("RUSOB_SERVER_KEY", Some("wrong-attacker-key"))]);
        assert!(forged.status.success());
        let out_str = String::from_utf8_lossy(&forged.stdout);
        assert!(
            !out_str.contains("TOP_SECRET_LICENSE_TOKEN_V2"),
            "patched branch with wrong key must not decrypt string: {out_str}"
        );
        assert!(
            !out_str.contains("|38"),
            "patched branch with wrong key must corrupt prim return: {out_str}"
        );
        let _ = std::fs::remove_dir_all(&pdir);
    }

    static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn test_csprng_master_key_and_release_disables_dev_fallback() {
        let _env_guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let src = r#"
#[obf(server)]
pub fn gate(x: i32) -> i32 { x + 11 }
fn main() { println!("{}", gate(31)); }
"#;
        let (_c1, m1) = run_pass_with_manifest(src, ServerSplitMode::KeyGated, true, "csprng_1");
        let (_c2, m2) = run_pass_with_manifest(src, ServerSplitMode::KeyGated, true, "csprng_2");
        assert_ne!(
            m1.master_session_key, m2.master_session_key,
            "same seed without RUSOB_SERVER_MASTER_KEY must generate distinct OsRng keys"
        );
        assert!(
            m1.master_session_key.starts_with("sk_")
                && m1.master_session_key.len() == "sk_".len() + 64,
            "expected stealth 256-bit hex master key, got {}",
            m1.master_session_key
        );

        let (code, _m) =
            run_pass_with_manifest(src, ServerSplitMode::KeyGated, true, "rel_no_fallback");
        let dir = std::env::temp_dir().join(format!("rusob_srv_rel_fb_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rs_path = dir.join("main.rs");
        let bin_path = dir.join("rel_bin");
        std::fs::write(&rs_path, &code).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021", "-O", "-C", "debug-assertions=off"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "{}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let out = run_binary(&bin_path, &[("RUSOB_SERVER_KEY", None)]);
        assert!(
            !out.status.success(),
            "allow_dev_fallback=true must refuse missing RUSOB_SERVER_KEY in release builds"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_remote_stub_rejects_impl_trait_and_compiles_forbid_unused_and_mut_params() {
        let impl_trait_src = r#"
#[obf(server)]
pub fn make_iter(n: i32) -> impl Iterator<Item = i32> {
    0..n
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(9191));
        cfg.server_split.enabled = true;
        cfg.server_split.mode = ServerSplitMode::RemoteStub;
        cfg.server_split.manifest_output = String::new();
        let mut ast = parse_rust_file(impl_trait_src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/lib.rs");
        let err = ServerSplitPass.run(&mut ast, &mut ctx).unwrap_err();
        assert!(
            err.to_string().contains("impl Trait"),
            "RemoteStub must reject `impl Trait` return types explicitly: {err}"
        );

        let forbid_src = r#"
#![forbid(unused_variables, unused_mut)]
#[obf(server)]
pub fn secret_calc(mut a: i32, b: String) -> usize {
    a += b.len() as i32;
    a as usize
}
fn main() {
    let _ = secret_calc(1, String::from("ok"));
}
"#;
        let mut ast2 = parse_rust_file(forbid_src).unwrap();
        let mut syms2 = resolve_symbols(&ast2, &cfg.rename.keep);
        let mut map2 = MappingStore::new(cfg.general.seed);
        let mut ctx2 = PassContext::new(&cfg, &mut syms2, &mut map2, "src/main.rs");
        ServerSplitPass.run(&mut ast2, &mut ctx2).unwrap();
        let code2 = generate_rust_code(&ast2);
        assert!(
            !code2.contains("allow(unused_variables)"),
            "must not emit #[allow(unused_variables)] under #![forbid(unused_variables)]:\n{code2}"
        );
        let dir = std::env::temp_dir().join(format!("rusob_srv_forbid_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rs_path = dir.join("main.rs");
        let bin_path = dir.join("bin");
        std::fs::write(&rs_path, &code2).unwrap();
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021", "-D", "warnings"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "rustc -D warnings failed:\n{}\n{code2}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_manifest_mod_path_routes_seed_reset_and_master_key_conflict() {
        let src = r#"
mod a {
    #[obf(server)]
    pub fn verify(x: i32) -> i32 {
        let secret_key = "MOD_A_SECRET_KEY";
        let _ = secret_key;
        (x ^ 0x11) * 3
    }
}

mod b {
    #[obf(server)]
    pub fn verify(x: i32) -> i32 {
        let secret_key = "MOD_B_SECRET_KEY";
        let _ = secret_key;
        (x ^ 0x22) * 5
    }
}
"#;
        let dir = std::env::temp_dir().join(format!("rusob_srv_modpath_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest_path = dir.join("manifest.json");

        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(1001));
        cfg.server_split.enabled = true;
        cfg.server_split.manifest_output = manifest_path.to_string_lossy().into_owned();

        let mut ast = parse_rust_file(src).unwrap();
        let mut syms = resolve_symbols(&ast, &cfg.rename.keep);
        let mut map = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut syms, &mut map, "src/lib.rs");
        ServerSplitPass.run(&mut ast, &mut ctx).unwrap();

        let raw = std::fs::read_to_string(&manifest_path).unwrap();
        let m: ServerLogicManifest = serde_json::from_str(&raw).unwrap();
        assert_eq!(m.extracted_functions.len(), 2);
        let routes: Vec<&str> = m
            .extracted_functions
            .iter()
            .map(|e| e.route_path.as_str())
            .collect();
        assert!(routes.contains(&"/rpc/v1/a/verify"), "routes={routes:?}");
        assert!(routes.contains(&"/rpc/v1/b/verify"), "routes={routes:?}");
        assert_eq!(m.recommended_candidates.len(), 2);

        // Switching build seed must reset stale extracted_functions from the old seed.
        cfg.general.seed = 2002;
        let single_src = "#[obf(server)]\npub fn top_verify(x: i32) -> i32 { x + 1 }\n";
        let mut ast2 = parse_rust_file(single_src).unwrap();
        let mut syms2 = resolve_symbols(&ast2, &cfg.rename.keep);
        let mut map2 = MappingStore::new(cfg.general.seed);
        let mut ctx2 = PassContext::new(&cfg, &mut syms2, &mut map2, "src/lib.rs");
        ServerSplitPass.run(&mut ast2, &mut ctx2).unwrap();

        let raw2 = std::fs::read_to_string(&manifest_path).unwrap();
        let m2: ServerLogicManifest = serde_json::from_str(&raw2).unwrap();
        assert_eq!(m2.seed, 2002);
        assert_eq!(m2.extracted_functions.len(), 1);
        assert_eq!(m2.extracted_functions[0].route_path, "/rpc/v1/top_verify");

        // Simulating a tampered/mismatched master key on the same seed must error rather than overwrite.
        let _env_guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut mismatched = m2.clone();
        mismatched.master_session_key = "rusob_sk_deadbeef".to_string();
        std::fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&mismatched).unwrap(),
        )
        .unwrap();
        std::env::set_var("RUSOB_SERVER_MASTER_KEY", "rusob_sk_other_key");
        let mut ast3 = parse_rust_file(single_src).unwrap();
        let mut syms3 = resolve_symbols(&ast3, &cfg.rename.keep);
        let mut map3 = MappingStore::new(cfg.general.seed);
        let mut ctx3 = PassContext::new(&cfg, &mut syms3, &mut map3, "src/lib.rs");
        let conflict_res = ServerSplitPass.run(&mut ast3, &mut ctx3);
        std::env::remove_var("RUSOB_SERVER_MASTER_KEY");
        drop(_env_guard);
        assert!(
            conflict_res.is_err(),
            "conflicting master session key on same seed must return Err"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_server_split_recommendations_only_does_not_leak_master_key() {
        let src = r#"
pub fn verify_license_signature(serial: u64) -> u64 {
    let token = "ENTERPRISE_TOKEN";
    let _ = token;
    serial ^ 0x5A5A
}
"#;
        let dir = std::env::temp_dir().join(format!("rusob_srv_rec_only_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let manifest_path = dir.join("rec_only_manifest.json");
        let _ = std::fs::remove_file(&manifest_path);

        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(2026));
        cfg.server_split.enabled = true;
        cfg.server_split.manifest_output = manifest_path.to_string_lossy().into_owned();

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        ServerSplitPass.run(&mut ast, &mut ctx).unwrap();
        let raw = std::fs::read_to_string(&manifest_path).unwrap();
        let parsed: ServerLogicManifest = serde_json::from_str(&raw).unwrap();
        assert!(parsed.extracted_functions.is_empty());
        assert!(!parsed.recommended_candidates.is_empty());
        assert!(
            parsed.master_session_key.is_empty(),
            "recommendations-only manifest must not persist a generated master_session_key"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_server_split_stealth_avoids_param_shadowing_and_const_contexts() {
        let src = r#"
fn helper_const<const N: usize>(v: [u8; N]) -> usize {
    v.len()
}

#[obf(server)]
pub fn verify_with_shadow_names(session_key: u64, ticket_delta: u64) -> u64 {
    let arr = [0u8; 16usize];
    let n = helper_const::<16usize>(arr) as u64;
    (session_key ^ ticket_delta).wrapping_add(n)
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(999));
        cfg.server_split.enabled = true;
        cfg.server_split.manifest_output = String::new();
        cfg.rename.stealth_names = true;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        ServerSplitPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("let session_key:") && !code.contains("let ticket_delta:"),
            "stealth locals must not shadow user parameters `session_key` / `ticket_delta`:\n{code}"
        );
        assert!(
            code.contains("; 16usize]"),
            "array repeat length must stay const:\n{code}"
        );
        assert!(
            code.contains("helper_const::<16usize>")
                || code.contains("helper_const :: < 16usize >"),
            "const generic arg must stay const:\n{code}"
        );
    }
}
