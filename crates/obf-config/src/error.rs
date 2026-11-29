use thiserror::Error;

/// Errors returned when loading, parsing, or validating obfuscator configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("Failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("Invalid glob pattern '{0}': {1}")]
    Glob(String, String),
    #[error("Unsafe relative path traversal ('..') in path: '{0}'")]
    PathTraversal(String),
    #[error("Absolute path is not allowed in TOML config: '{0}'")]
    AbsolutePath(String),
    #[error("Invalid value for '{0}': {1}")]
    InvalidValue(&'static str, String),
}
