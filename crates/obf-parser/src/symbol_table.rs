use crate::guard_contract::is_reserved_obf_ident;
use obf_mapping::SymbolKind;
use std::collections::{HashMap, HashSet};

/// Metadata recorded for an identifier discovered during symbol resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolInfo {
    pub name: String,
    pub kind: SymbolKind,
    pub is_protected: bool,
    pub line: usize,
    pub renamed_to: Option<String>,
}

/// Zero-allocation check for Rust prelude / standard trait-method / primitive identifiers
/// that must never be renamed.
pub fn is_builtin_ident(name: &str) -> bool {
    matches!(
        name,
        "main"
            | "new"
            | "default"
            | "clone"
            | "fmt"
            | "from"
            | "into"
            | "drop"
            | "deref"
            | "deref_mut"
            | "as_ref"
            | "as_mut"
            | "eq"
            | "ne"
            | "partial_cmp"
            | "cmp"
            | "hash"
            | "next"
            | "index"
            | "index_mut"
            | "add"
            | "sub"
            | "mul"
            | "div"
            | "Self"
            | "self"
            | "super"
            | "crate"
            | "std"
            | "core"
            | "alloc"
            | "proc_macro"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
            | "Box"
            | "Vec"
            | "String"
            | "Option"
            | "Result"
            | "Arc"
            | "Rc"
            | "Pin"
            | "Future"
            | "IntoFuture"
            | "Clone"
            | "Copy"
            | "Debug"
            | "Default"
            | "Display"
            | "Drop"
            | "Eq"
            | "PartialEq"
            | "Ord"
            | "PartialOrd"
            | "Hash"
            | "Send"
            | "Sync"
            | "Sized"
            | "Unpin"
            | "From"
            | "Into"
            | "TryFrom"
            | "TryInto"
            | "AsRef"
            | "AsMut"
            | "Deref"
            | "DerefMut"
            | "Fn"
            | "FnMut"
            | "FnOnce"
            | "ToOwned"
            | "ToString"
            | "i8"
            | "i16"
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
            | "str"
            | "Item"
            | "Target"
            | "Output"
            | "Error"
            | "IntoIterator"
            | "Iterator"
    )
}

/// Collected per-file and cross-file symbol protection table shared across AST passes.
#[derive(Debug, Clone, Default)]
pub struct SymbolTable {
    pub symbols: HashMap<String, SymbolInfo>,
    pub protected_names: HashSet<String>,
    pub field_symbols: HashMap<String, SymbolInfo>,
    pub protected_fields: HashSet<String>,
    pub cross_file_protected: HashSet<String>,
    pub cross_file_static_param_fns: HashSet<String>,
    /// Generated internal runtime/vault helper names (and types) that must never call the
    /// runtime guard function, preventing re-entrant `OnceLock` initialization deadlocks.
    pub no_shield_coupling_items: HashSet<String>,
    /// Generated VM interpreter entrypoints (`dispatch_frame_*` / `_vm_core_exec_*` / `__obf_vm_exec_*`)
    /// tracked across passes so stealth names stay protected from flattening, encryption, and MBA arg corruption.
    pub vm_exec_fns: HashSet<String>,
}

impl SymbolTable {
    /// Creates an empty [`SymbolTable`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `name` is reserved, a Rust/prelude built-in, or explicitly protected.
    pub fn is_protected(&self, name: &str) -> bool {
        is_reserved_obf_ident(name)
            || is_builtin_ident(name)
            || self.protected_names.contains(name)
            || self
                .symbols
                .get(name)
                .map(|s| s.is_protected)
                .unwrap_or(false)
    }

    /// Returns `true` if struct/enum field `name` must keep its original identifier.
    pub fn is_field_protected(&self, name: &str) -> bool {
        is_reserved_obf_ident(name)
            || self.protected_fields.contains(name)
            || self
                .field_symbols
                .get(name)
                .map(|s| s.is_protected)
                .unwrap_or(false)
    }

    /// Registers an identifier `name` of syntactic `kind` and updates its protection flags.
    pub fn register_symbol(
        &mut self,
        name: String,
        kind: SymbolKind,
        is_protected: bool,
        line: usize,
    ) {
        let is_protected = is_protected || is_reserved_obf_ident(&name);
        if kind == SymbolKind::Field {
            if is_protected {
                self.protected_fields.insert(name.clone());
            }
            let final_protected = self.protected_fields.contains(&name);
            self.field_symbols
                .entry(name.clone())
                .and_modify(|existing| {
                    if final_protected {
                        existing.is_protected = true;
                        existing.renamed_to = None;
                    }
                })
                .or_insert(SymbolInfo {
                    name,
                    kind,
                    is_protected: final_protected,
                    line,
                    renamed_to: None,
                });
            return;
        }

        let is_protected = is_protected || is_builtin_ident(&name);
        if is_protected {
            self.protected_names.insert(name.clone());
            if matches!(
                kind,
                SymbolKind::Fn
                    | SymbolKind::Struct
                    | SymbolKind::Enum
                    | SymbolKind::Const
                    | SymbolKind::Mod
            ) {
                self.cross_file_protected.insert(name.clone());
            }
        }
        let final_protected = self.protected_names.contains(&name);
        let protected_names = &mut self.protected_names;
        self.symbols
            .entry(name.clone())
            .and_modify(|existing| {
                // Var and Param share the same local value namespace in RenamePass, so reusing a
                // parameter name as a `let` binding in the same file must not protect either one.
                let both_local_values = matches!(
                    (existing.kind, kind),
                    (
                        SymbolKind::Var | SymbolKind::Param,
                        SymbolKind::Var | SymbolKind::Param
                    )
                );
                if existing.kind != kind && !both_local_values {
                    existing.is_protected = true;
                    existing.renamed_to = None;
                    protected_names.insert(existing.name.clone());
                    if matches!(
                        kind,
                        SymbolKind::Fn
                            | SymbolKind::Struct
                            | SymbolKind::Enum
                            | SymbolKind::Const
                            | SymbolKind::Mod
                    ) {
                        existing.kind = kind;
                    }
                }
                if final_protected {
                    existing.is_protected = true;
                    existing.renamed_to = None;
                }
            })
            .or_insert(SymbolInfo {
                name,
                kind,
                is_protected: final_protected,
                line,
                renamed_to: None,
            });
    }

    /// Merges protected names, static-bound metadata, and recorded symbols from `other` into `self`.
    pub fn merge_from(&mut self, other: &SymbolTable) {
        for p in &other.protected_names {
            self.protected_names.insert(p.clone());
        }
        for p in &other.protected_fields {
            self.protected_fields.insert(p.clone());
        }
        for p in &other.cross_file_protected {
            self.cross_file_protected.insert(p.clone());
        }
        for p in &other.cross_file_static_param_fns {
            self.cross_file_static_param_fns.insert(p.clone());
        }
        for p in &other.no_shield_coupling_items {
            self.no_shield_coupling_items.insert(p.clone());
        }
        for p in &other.vm_exec_fns {
            self.vm_exec_fns.insert(p.clone());
        }
        for (name, info) in &other.symbols {
            self.register_symbol(name.clone(), info.kind, info.is_protected, info.line);
            if let Some(ref renamed) = info.renamed_to {
                if let Some(entry) = self.symbols.get_mut(name) {
                    if !entry.is_protected && entry.renamed_to.is_none() {
                        entry.renamed_to = Some(renamed.clone());
                    }
                }
            }
        }
        for (name, info) in &other.field_symbols {
            self.register_symbol(name.clone(), info.kind, info.is_protected, info.line);
            if let Some(ref renamed) = info.renamed_to {
                if let Some(entry) = self.field_symbols.get_mut(name) {
                    if !entry.is_protected && entry.renamed_to.is_none() {
                        entry.renamed_to = Some(renamed.clone());
                    }
                }
            }
        }
        // Synchronize existing entries against newly merged protection sets so `symbols[k].is_protected`
        // can never diverge from `protected_names` / `protected_fields`.
        for (name, info) in &mut self.symbols {
            if self.protected_names.contains(name) || is_builtin_ident(name) {
                info.is_protected = true;
                info.renamed_to = None;
            }
        }
        for (name, info) in &mut self.field_symbols {
            if self.protected_fields.contains(name) {
                info.is_protected = true;
                info.renamed_to = None;
            }
        }
    }
}
