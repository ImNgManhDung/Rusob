use obf_parser::ObfError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ValidatorError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Obfuscation error in '{file}': {source}")]
    Obf {
        file: String,
        #[source]
        source: ObfError,
    },
    #[error("Mapping error: {0}")]
    Mapping(#[from] obf_mapping::MappingError),
    #[error("Cargo validation ('{cmd}') failed:\n{stderr}")]
    CargoFailed { cmd: String, stderr: String },
    #[error(
        "All active obfuscation passes failed validation and were rolled back: {rolled_back:?}"
    )]
    AllPassesRolledBack { rolled_back: Vec<String> },
    #[error("Secret scan detected {count} potential secret(s):\n{findings}")]
    SecretsDetected { count: usize, findings: String },
    #[error("Artifact policy violation: {0}")]
    ArtifactPolicy(String),
    #[error("Obfuscation bloat budget exceeded:\n{summary}")]
    BudgetExceeded { summary: String },
}
