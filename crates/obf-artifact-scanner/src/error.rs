use std::path::PathBuf;
use thiserror::Error;

/// Errors produced by artifact scanning, glob validation, symbol auditing, or bundle staging.
#[derive(Debug, Error)]
pub enum ScannerError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid glob pattern '{0}': {1}")]
    Glob(String, String),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Leaked internal symbols in stripped release binary: {0}")]
    LeakedSymbols(String),
    #[error("Failed to parse compiled binary '{}': {reason}", path.display())]
    UnparseableBinary { path: PathBuf, reason: String },
    #[error("Release bundle verification failed: {0}")]
    BundleVerification(String),
    #[error("Invalid baseline file: {0}")]
    InvalidBaseline(String),
}
