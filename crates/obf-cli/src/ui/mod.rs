pub mod formatters;

use std::io::{self, Write};

/// Lightweight CLI reporter that centralizes `[rust-obfuscator]` prefixing and separates
/// data streams from status/warning streams.
pub struct Reporter<W: Write> {
    out: W,
}

impl Reporter<io::Stdout> {
    pub fn stdout() -> Self {
        Self { out: io::stdout() }
    }
}

impl Reporter<io::Stderr> {
    pub fn stderr() -> Self {
        Self { out: io::stderr() }
    }
}

impl<W: Write> Reporter<W> {
    pub fn new(out: W) -> Self {
        Self { out }
    }

    pub fn info(&mut self, msg: impl std::fmt::Display) {
        let _ = writeln!(self.out, "[rust-obfuscator] {msg}");
    }

    pub fn warn(&mut self, msg: impl std::fmt::Display) {
        let _ = writeln!(self.out, "WARNING: {msg}");
    }

    pub fn raw(&mut self, text: &str) {
        let _ = write!(self.out, "{text}");
    }
}
