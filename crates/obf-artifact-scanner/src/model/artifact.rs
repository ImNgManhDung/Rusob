use obf_config::ObfConfig;
use serde::{Deserialize, Serialize};

/// Coarse classification of a project file for L1 artifact protection and bundling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArtifactCategory {
    RustSource,
    NonRustSource,
    Database,
    Config,
    Documentation,
    DebugSymbol,
    BuildMetadata,
    ApiSchema,
    TestAsset,
    Other,
}

/// Sensitivity tier derived from file category, secret findings, and `public_allowlist`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SensitivityLevel {
    Public,
    Internal,
    Secret,
}

/// Classification and routing decision for a single scanned project artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEntry {
    pub rel_path: String,
    pub category: ArtifactCategory,
    pub sensitivity: SensitivityLevel,
    pub copy_to_obf_tree: bool,
    pub copy_to_dist: bool,
}

/// Pure domain policy controlling which categories are stripped from the obfuscated workspace tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TreeFilterPolicy {
    pub strip_non_public_docs: bool,
    pub strip_tests_in_output: bool,
}

impl From<&ObfConfig> for TreeFilterPolicy {
    fn from(cfg: &ObfConfig) -> Self {
        Self {
            strip_non_public_docs: cfg.artifacts.strip_non_public_docs,
            strip_tests_in_output: cfg.artifacts.strip_tests_in_output,
        }
    }
}
