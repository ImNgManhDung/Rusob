use thiserror::Error;

/// Errors emitted when parsing source files or executing an obfuscation pass.
#[derive(Debug, Error)]
pub enum ObfError {
    #[error("Parse error: {0}")]
    Parse(#[from] ParseError),
    #[error("Pass '{pass}' failed: {message}")]
    PassFailed { pass: &'static str, message: String },
}

/// Syntax-level error returned when parsing Rust source text into a `syn::File`.
#[derive(Debug, Error)]
pub enum ParseError {
    #[error("Failed to parse Rust source: {0}")]
    Syn(#[from] syn::Error),
}
