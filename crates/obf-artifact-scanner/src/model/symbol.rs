use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Result of auditing a single compiled binary via the `object` parser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BinarySymbolAudit {
    Clean,
    Leaked {
        symbols: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pdb_paths: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        debug_sections: Vec<String>,
    },
}

/// Leaked internal obfuscator symbols, PDB paths, or debug sections found in a compiled release binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolLeakFinding {
    pub binary_path: PathBuf,
    pub leaked_symbols: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leaked_pdb_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leaked_debug_sections: Vec<String>,
}
