use crate::error::ObfError;
use crate::symbol_table::SymbolTable;
use obf_config::ObfConfig;
use obf_mapping::MappingStore;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use sha2::{Digest, Sha256};

/// Crate-wide safety and target environment metadata propagated to per-file passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateContext {
    pub crate_root: String,
    pub allow_unsafe_code: bool,
    pub is_no_std: bool,
}

impl Default for CrateContext {
    fn default() -> Self {
        Self {
            crate_root: String::new(),
            allow_unsafe_code: true,
            is_no_std: false,
        }
    }
}

/// Mutable per-file state passed through each obfuscation pass in sequence.
pub struct PassContext<'a> {
    pub config: &'a ObfConfig,
    pub symbols: &'a mut SymbolTable,
    pub mapping: &'a mut MappingStore,
    pub current_file: String,
    pub rng: ChaCha8Rng,
    pub allow_unsafe_code: bool,
    pub is_no_std: bool,
}

fn derive_pass_seed_bytes(
    base_seed: u64,
    normalized_path: &str,
    pass_name: Option<&str>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"rusob:pass-seed:v2\0");
    hasher.update(base_seed.to_le_bytes());
    hasher.update((normalized_path.len() as u64).to_le_bytes());
    hasher.update(normalized_path.as_bytes());
    match pass_name {
        Some(name) => {
            hasher.update([1u8]);
            hasher.update((name.len() as u64).to_le_bytes());
            hasher.update(name.as_bytes());
        }
        None => {
            hasher.update([0u8]);
        }
    }
    hasher.finalize().into()
}

impl<'a> PassContext<'a> {
    /// Creates a deterministic `PassContext` seeded from `config.general.seed` and `current_file`.
    pub fn new(
        config: &'a ObfConfig,
        symbols: &'a mut SymbolTable,
        mapping: &'a mut MappingStore,
        current_file: impl Into<String>,
    ) -> Self {
        let current_file = current_file.into();
        let normalized_path = current_file.replace('\\', "/");
        // Ensure the per-file runtime guard identifier (classic or stealth) is always protected
        let guard_name = crate::guard_contract::runtime_guard_ident_for(
            config.general.seed,
            &normalized_path,
            config.rename.stealth_names,
        );
        if let Some(info) = symbols.symbols.get_mut(&guard_name) {
            info.is_protected = true;
            info.renamed_to = None;
        }
        symbols.protected_names.insert(guard_name);

        // Mix normalized file path via SHA-256 domain separation so Windows & Unix get identical 256-bit RNG seeds
        let file_seed = derive_pass_seed_bytes(config.general.seed, &normalized_path, None);
        Self {
            config,
            symbols,
            mapping,
            current_file,
            rng: ChaCha8Rng::from_seed(file_seed),
            allow_unsafe_code: true,
            is_no_std: false,
        }
    }

    /// Overrides whether generated AST nodes may contain `unsafe` blocks.
    pub fn with_allow_unsafe_code(mut self, allow: bool) -> Self {
        self.allow_unsafe_code = allow;
        self
    }

    /// Marks the current file as part of a `#![no_std]` crate so helpers emit `core`-only paths.
    pub fn with_no_std(mut self, is_no_std: bool) -> Self {
        self.is_no_std = is_no_std;
        self
    }

    /// Applies crate-level `allow_unsafe_code` and `is_no_std` flags from `crate_ctx`.
    pub fn with_crate_context(mut self, crate_ctx: &CrateContext) -> Self {
        self.allow_unsafe_code = crate_ctx.allow_unsafe_code;
        self.is_no_std = crate_ctx.is_no_std;
        self
    }

    /// Reseeds `self.rng` deterministically for `pass_name` so each pass has an independent 256-bit stream.
    pub fn reseed_for_pass(&mut self, pass_name: &str) {
        let normalized_path = self.current_file.replace('\\', "/");
        let pass_seed =
            derive_pass_seed_bytes(self.config.general.seed, &normalized_path, Some(pass_name));
        self.rng = ChaCha8Rng::from_seed(pass_seed);
    }
}

/// Extension point implemented by every AST obfuscation pass in the pipeline.
pub trait ObfPass: Send + Sync {
    fn name(&self) -> &'static str;
    fn enabled(&self, cfg: &ObfConfig) -> bool;
    fn obf_attr_flag(&self) -> Option<&'static str> {
        None
    }
    fn mutates_symbols(&self) -> bool {
        false
    }
    fn run(&self, file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_pass_seed_bytes_domain_separation_and_determinism() {
        let s1 = derive_pass_seed_bytes(42, "src/lib.rs", None);
        let s2 = derive_pass_seed_bytes(42, "src/lib.rs", Some("rename"));
        let s3 = derive_pass_seed_bytes(42, "src/lib.rs", Some("numeric"));
        let s4 = derive_pass_seed_bytes(43, "src/lib.rs", Some("rename"));
        let s5 = derive_pass_seed_bytes(42, "src/main.rs", Some("rename"));
        assert_ne!(s1, s2);
        assert_ne!(s2, s3);
        assert_ne!(s2, s4);
        assert_ne!(s2, s5);
        assert_eq!(s2, derive_pass_seed_bytes(42, "src/lib.rs", Some("rename")));
    }
}
