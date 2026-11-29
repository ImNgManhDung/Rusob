pub mod compiler;
pub mod isa;
pub mod protect;
pub mod runtime_emit;

use std::collections::HashMap;
use std::path::Path;

use obf_config::ObfConfig;
use obf_mapping::SymbolKind;
use obf_parser::{
    file_forbids_unsafe, file_has_no_std, file_has_obf_flag, has_obf_flag, ObfError, ObfPass,
    PassContext,
};
use rand_chacha::ChaCha8Rng;
use syn::visit_mut::{self, VisitMut};
use syn::{Attribute, ImplItem, ImplItemFn, Item, ItemFn, ItemMod};

use crate::compiler::{
    compile_impl_item_fn_in_type, compile_item_fn, impl_target_type_name, FileFnSigMap,
};
use crate::isa::OpcodeTable;
use crate::protect::{protect_unit, ProtectedBlob, VmCipherProfile};
use crate::runtime_emit::vm_codegen::VmEmitOptions;
use crate::runtime_emit::{emit_vm_runtime_items, replace_fn_body_with_stub, VmRuntimeNames};

/// AST-to-Bytecode Virtualization obfuscation pass.
///
/// Compiles eligible scalar/control-flow/slice functions into encrypted stack-VM bytecode
/// with per-build randomized opcodes, build-time SHA-256 key derivation, 4-round 64-bit ARX
/// stream decryption, keyed SipHash-2-4 integrity checking, and optional anti-debug mixing, then
/// replaces original function bodies with lightweight VM dispatch stubs (removing the original
/// logic from the output).
pub struct VirtualizePass;

impl ObfPass for VirtualizePass {
    fn name(&self) -> &'static str {
        "virtualize"
    }

    fn enabled(&self, cfg: &ObfConfig) -> bool {
        !cfg.virtualize.suppressed && cfg.virtualize.enabled
    }

    fn obf_attr_flag(&self) -> Option<&'static str> {
        Some("virtualize")
    }

    fn run(&self, file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError> {
        let vcfg = &ctx.config.virtualize;
        if vcfg.suppressed || has_obf_flag(&file.attrs, "skip") || has_obf_flag(&file.attrs, "fast")
        {
            return Ok(());
        }

        let has_file_attr = file_has_obf_flag(file, "virtualize");
        if !vcfg.enabled && !has_file_attr && vcfg.targets.is_empty() {
            return Ok(());
        }

        let global_mode = vcfg.enabled && vcfg.targets.is_empty();

        let is_no_std = ctx.is_no_std || file_has_no_std(file);
        let can_use_unsafe = ctx.allow_unsafe_code && !file_forbids_unsafe(&file.attrs);

        let norm_file = ctx.current_file.replace('\\', "/");

        // Build per-file reverse rename maps (renamed -> original) without mutating MappingStore.
        // Only entries matching `current_file` (or unscoped legacy entries with empty `file`) are
        // included so same-named renames from other files cannot cause cross-file collisions.
        let mut renamed_to_orig: HashMap<String, Vec<String>> = HashMap::new();
        let mut renamed_mod_to_orig: HashMap<String, Vec<String>> = HashMap::new();
        for entry in ctx.mapping.entries() {
            let entry_file_norm = entry.file.replace('\\', "/");
            if !entry_file_norm.is_empty() && entry_file_norm != norm_file {
                continue;
            }
            if entry.kind == SymbolKind::Fn {
                let vals = renamed_to_orig.entry(entry.new_name.clone()).or_default();
                if !vals.contains(&entry.old_name) {
                    vals.push(entry.old_name.clone());
                }
            } else if entry.kind == SymbolKind::Mod {
                let vals = renamed_mod_to_orig
                    .entry(entry.new_name.clone())
                    .or_default();
                if !vals.contains(&entry.old_name) {
                    vals.push(entry.old_name.clone());
                }
            }
        }

        let file_stem = Path::new(&ctx.current_file)
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string());
        let is_crate_root = norm_file == "src/lib.rs"
            || norm_file == "src/main.rs"
            || norm_file == "lib.rs"
            || norm_file == "main.rs"
            || norm_file.ends_with("/src/lib.rs")
            || norm_file.ends_with("/src/main.rs");
        let file_sigs = FileFnSigMap::collect_with_root(file, is_crate_root);
        let table = OpcodeTable::generate(&mut ctx.rng);
        let names = VmRuntimeNames::generate(
            vcfg.obfuscate_interpreter,
            ctx.config.rename.stealth_names,
            &mut ctx.rng,
        );
        let profile = VmCipherProfile::generate(&mut ctx.rng);
        let vm_exec_fns = ctx.symbols.vm_exec_fns.clone();

        let mut visitor = VirtualizeVisitor {
            config: ctx.config,
            current_file: &ctx.current_file,
            file_stem,
            file_sigs: &file_sigs,
            table: &table,
            names: &names,
            profile: &profile,
            renamed_to_orig: &renamed_to_orig,
            renamed_mod_to_orig: &renamed_mod_to_orig,
            vm_exec_fns: &vm_exec_fns,
            global_mode,
            in_virtualize_scope: false,
            current_mod: Vec::new(),
            current_impl_ty: None,
            mod_depth: 0,
            fn_depth: 0,
            blobs: Vec::new(),
            strict_err: None,
            rng: &mut ctx.rng,
        };
        visitor.visit_file_mut(file);

        if let Some(err) = visitor.strict_err {
            return Err(err);
        }

        let blobs = visitor.blobs;
        if blobs.is_empty() {
            return Ok(());
        }

        let runtime_names = [
            names.arena_ident.to_string(),
            names.meta_struct_ident.to_string(),
            names.meta_array_ident.to_string(),
            names.fetch_ident.to_string(),
            names.imask_ident.to_string(),
            names.key_derive_ident.to_string(),
            names.mix_ident.to_string(),
            names.exec_ident.to_string(),
        ];
        for rname in runtime_names {
            ctx.symbols.protected_names.insert(rname.clone());
            ctx.symbols.no_shield_coupling_items.insert(rname);
        }
        ctx.symbols.vm_exec_fns.insert(names.exec_ident.to_string());

        if vcfg.anti_debug_hook && is_no_std && !can_use_unsafe {
            let msg = "anti_debug_hook enabled with #![no_std] and !can_use_unsafe: all OS anti-debug probes are unavailable";
            if vcfg.strict {
                return Err(ObfError::PassFailed {
                    pass: "virtualize",
                    message: format!("strict mode: {msg}"),
                });
            }
            eprintln!("[obf-pass-virtualize] warning: {msg}");
        } else if vcfg.anti_debug_hook && is_no_std {
            eprintln!(
                "[obf-pass-virtualize] warning: anti_debug_hook enabled with #![no_std]: Linux /proc TracerPid probe is disabled"
            );
        } else if vcfg.anti_debug_hook && !can_use_unsafe {
            eprintln!(
                "[obf-pass-virtualize] warning: anti_debug_hook enabled with !can_use_unsafe: macOS/Windows OS anti-debug probes are disabled"
            );
        }

        let opts = VmEmitOptions {
            integrity_check: vcfg.integrity_check,
            obfuscate_interpreter: vcfg.obfuscate_interpreter,
            encrypt_immediates: vcfg.encrypt_immediates,
            anti_debug_hook: vcfg.anti_debug_hook,
            can_use_unsafe,
            is_no_std,
            max_stack_depth: vcfg.max_stack_depth,
            max_locals: vcfg.max_locals,
        };
        let vm_items = emit_vm_runtime_items(&blobs, &table, &names, &profile, &opts, &mut ctx.rng);
        file.items.extend(vm_items);

        Ok(())
    }
}

struct VirtualizeVisitor<'a> {
    config: &'a ObfConfig,
    current_file: &'a str,
    file_stem: Option<String>,
    file_sigs: &'a FileFnSigMap,
    table: &'a OpcodeTable,
    names: &'a VmRuntimeNames,
    profile: &'a VmCipherProfile,
    renamed_to_orig: &'a HashMap<String, Vec<String>>,
    renamed_mod_to_orig: &'a HashMap<String, Vec<String>>,
    vm_exec_fns: &'a std::collections::HashSet<String>,
    global_mode: bool,
    in_virtualize_scope: bool,
    current_mod: Vec<String>,
    current_impl_ty: Option<String>,
    mod_depth: usize,
    fn_depth: usize,
    blobs: Vec<ProtectedBlob>,
    strict_err: Option<ObfError>,
    rng: &'a mut ChaCha8Rng,
}

impl<'a> VirtualizeVisitor<'a> {
    fn should_virtualize(&self, fn_name: &str, attrs: &[Attribute]) -> bool {
        if self.fn_depth > 0 {
            return false;
        }
        if fn_name.starts_with("__obf_")
            || fn_name.starts_with("_vm_core_exec_")
            || self.vm_exec_fns.contains(fn_name)
            || obf_parser::is_runtime_guard_or_reserved(
                fn_name,
                self.config.general.seed,
                self.current_file,
                self.config.rename.stealth_names,
            )
        {
            return false;
        }
        if has_obf_flag(attrs, "skip") || has_obf_flag(attrs, "fast") {
            return false;
        }
        if is_test_annotated(attrs) {
            return false;
        }
        if self.config.server_split.enabled && has_obf_flag(attrs, "server") {
            return false;
        }
        if has_obf_flag(attrs, "virtualize") || self.in_virtualize_scope {
            return true;
        }

        let vcfg = &self.config.virtualize;
        if !vcfg.targets.is_empty() && self.matches_target_list(fn_name, &vcfg.targets) {
            return true;
        }

        self.global_mode
    }

    fn is_explicitly_targeted(&self, fn_name: &str, attrs: &[Attribute]) -> bool {
        has_obf_flag(attrs, "virtualize")
            || self.in_virtualize_scope
            || (!self.config.virtualize.targets.is_empty()
                && self.matches_target_list(fn_name, &self.config.virtualize.targets))
    }

    fn matches_target_list(&self, fn_name: &str, targets: &[String]) -> bool {
        const MAX_MOD_COMBINATIONS: usize = 32;

        let mut fn_candidates: Vec<String> = vec![fn_name.to_string()];
        if let Some(origs) = self.renamed_to_orig.get(fn_name) {
            for orig in origs {
                if !fn_candidates.contains(orig) {
                    fn_candidates.push(orig.clone());
                }
            }
        }

        // Expand each inline module segment to `[renamed_seg, orig_seg...]` so `CrateInternal`
        // module renames still match `mod::fn` targets in `virtualize.targets`.
        let mod_paths: Vec<String> = if self.current_mod.is_empty() {
            Vec::new()
        } else {
            let mut acc: Vec<Vec<String>> = vec![Vec::new()];
            for seg in &self.current_mod {
                let mut seg_opts = vec![seg.clone()];
                if let Some(origs) = self.renamed_mod_to_orig.get(seg) {
                    for orig in origs {
                        if !seg_opts.contains(orig) {
                            seg_opts.push(orig.clone());
                        }
                    }
                }
                let mut next = Vec::new();
                'outer: for prefix in &acc {
                    for opt in &seg_opts {
                        let mut extended = prefix.clone();
                        extended.push(opt.clone());
                        next.push(extended);
                        if next.len() >= MAX_MOD_COMBINATIONS {
                            break 'outer;
                        }
                    }
                }
                acc = next;
            }
            let mut joined: Vec<String> = acc.into_iter().map(|segs| segs.join("::")).collect();
            joined.sort();
            joined.dedup();
            joined
        };

        let mut names_to_check: Vec<String> = Vec::new();
        let file_stem = self.file_stem.as_deref();
        for f in &fn_candidates {
            names_to_check.push(f.clone());
            for mp in &mod_paths {
                names_to_check.push(format!("{mp}::{f}"));
            }
            if let Some(stem) = file_stem {
                names_to_check.push(format!("{stem}::{f}"));
                for mp in &mod_paths {
                    names_to_check.push(format!("{stem}::{mp}::{f}"));
                }
            }
        }

        targets
            .iter()
            .any(|target| names_to_check.iter().any(|c| c == target))
    }
}

impl<'a> VisitMut for VirtualizeVisitor<'a> {
    fn visit_item_mod_mut(&mut self, node: &mut ItemMod) {
        if is_test_annotated(&node.attrs)
            || has_obf_flag(&node.attrs, "skip")
            || has_obf_flag(&node.attrs, "fast")
        {
            return;
        }
        if let Some((_, ref mut items)) = node.content {
            let prev_virt = self.in_virtualize_scope;
            self.in_virtualize_scope = prev_virt || has_obf_flag(&node.attrs, "virtualize");
            self.mod_depth += 1;
            self.current_mod.push(node.ident.to_string());
            for item in items {
                self.visit_item_mut(item);
            }
            self.current_mod.pop();
            self.mod_depth -= 1;
            self.in_virtualize_scope = prev_virt;
        }
    }

    fn visit_item_fn_mut(&mut self, node: &mut ItemFn) {
        let fn_name = node.sig.ident.to_string();
        if self.should_virtualize(&fn_name, &node.attrs) {
            let unit_id = self.blobs.len() as u32;
            let vcfg = &self.config.virtualize;
            match compile_item_fn(
                unit_id,
                node,
                self.file_sigs,
                &self.current_mod,
                self.table,
                vcfg.max_locals,
            ) {
                Ok(unit) => {
                    let blob = protect_unit(
                        &unit,
                        vcfg.encrypt_bytecode,
                        vcfg.encrypt_immediates,
                        vcfg.max_stack_depth,
                        self.profile,
                        &mut self.rng,
                    );
                    self.blobs.push(blob);
                    replace_fn_body_with_stub(
                        &mut node.sig,
                        &mut node.block,
                        &unit,
                        &self.names.exec_ident,
                        self.mod_depth,
                        self.config.rename.stealth_names,
                    );
                    return;
                }
                Err(reason) if self.is_explicitly_targeted(&fn_name, &node.attrs) => {
                    if self.config.virtualize.strict && self.strict_err.is_none() {
                        self.strict_err = Some(ObfError::PassFailed {
                            pass: "virtualize",
                            message: format!(
                                "strict mode: explicit #[obf(virtualize)] or target fn `{fn_name}` failed: {}",
                                reason.0
                            ),
                        });
                    } else {
                        eprintln!(
                            "[obf-pass-virtualize] warning: skipping explicit #[obf(virtualize)] or target fn `{fn_name}`: {}",
                            reason.0
                        );
                    }
                }
                Err(_) => {}
            }
        }

        self.fn_depth += 1;
        visit_mut::visit_item_fn_mut(self, node);
        self.fn_depth -= 1;
    }

    fn visit_impl_item_fn_mut(&mut self, node: &mut ImplItemFn) {
        let fn_name = node.sig.ident.to_string();
        if self.should_virtualize(&fn_name, &node.attrs) {
            let unit_id = self.blobs.len() as u32;
            let vcfg = &self.config.virtualize;
            match compile_impl_item_fn_in_type(
                unit_id,
                node,
                self.file_sigs,
                &self.current_mod,
                self.current_impl_ty.as_deref(),
                self.table,
                vcfg.max_locals,
            ) {
                Ok(unit) => {
                    let blob = protect_unit(
                        &unit,
                        vcfg.encrypt_bytecode,
                        vcfg.encrypt_immediates,
                        vcfg.max_stack_depth,
                        self.profile,
                        &mut self.rng,
                    );
                    self.blobs.push(blob);
                    replace_fn_body_with_stub(
                        &mut node.sig,
                        &mut node.block,
                        &unit,
                        &self.names.exec_ident,
                        self.mod_depth,
                        self.config.rename.stealth_names,
                    );
                    return;
                }
                Err(reason) if self.is_explicitly_targeted(&fn_name, &node.attrs) => {
                    if self.config.virtualize.strict && self.strict_err.is_none() {
                        self.strict_err = Some(ObfError::PassFailed {
                            pass: "virtualize",
                            message: format!(
                                "strict mode: explicit #[obf(virtualize)] or target method `{fn_name}` failed: {}",
                                reason.0
                            ),
                        });
                    } else {
                        eprintln!(
                            "[obf-pass-virtualize] warning: skipping explicit #[obf(virtualize)] or target method `{fn_name}`: {}",
                            reason.0
                        );
                    }
                }
                Err(_) => {}
            }
        }

        self.fn_depth += 1;
        visit_mut::visit_impl_item_fn_mut(self, node);
        self.fn_depth -= 1;
    }

    fn visit_item_impl_mut(&mut self, node: &mut syn::ItemImpl) {
        if is_test_annotated(&node.attrs)
            || has_obf_flag(&node.attrs, "skip")
            || has_obf_flag(&node.attrs, "fast")
        {
            return;
        }
        let prev_virt = self.in_virtualize_scope;
        self.in_virtualize_scope = prev_virt || has_obf_flag(&node.attrs, "virtualize");
        let prev_impl_ty = self.current_impl_ty.take();
        self.current_impl_ty = impl_target_type_name(node);
        visit_mut::visit_item_impl_mut(self, node);
        self.current_impl_ty = prev_impl_ty;
        self.in_virtualize_scope = prev_virt;
    }

    fn visit_item_mut(&mut self, item: &mut Item) {
        match item {
            Item::Static(_) | Item::Const(_) => (),
            _ => visit_mut::visit_item_mut(self, item),
        }
    }

    fn visit_impl_item_mut(&mut self, item: &mut ImplItem) {
        match item {
            ImplItem::Const(_) => (),
            _ => visit_mut::visit_impl_item_mut(self, item),
        }
    }
}

fn is_test_annotated(attrs: &[Attribute]) -> bool {
    obf_parser::is_test_ctx_attrs(attrs)
}

#[cfg(test)]
mod tests;
