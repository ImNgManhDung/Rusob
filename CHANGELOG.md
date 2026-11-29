# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-11-28
### Added
- Multi-crate Cargo workspace (`obf-config`, `obf-mapping`, `obf-parser`, `obf-codegen`, `obf-passes` + 8 pass crates, `obf-validator`, `obf-artifact-scanner`, `obf-evaluator`, `obf-cli`).
- Layered configuration (`CLI > [[module]] > obfuscator.toml > Preset`) with `low`, `medium`, `balanced`, `high`, `library`, and `custom` presets, per-crate `[[module]]` tiers (`crate = "..."`), CLI `--protect` / `--light`, bloat budgets (`--max-expansion`, `--budget-action warn|cap|error`), and scalable release build controls (`lto = auto|fat|thin|off|preserve`, `codegen_units`, `-j / --jobs`).
- Three-tier exclusion system: file/directory globs, external dependencies, and identifier whitelisting (`pub`, `#[no_mangle]`, `extern`, `main`, `keep`, `#[obf(skip)]`).
- Eight deterministic AST passes seeded via `ChaCha8Rng`:
  - `obf-pass-server-split` (experimental): opt-in key-gated/remote-stub function extraction.
  - `obf-pass-runtime-shield`: runtime anti-debug probes, key coupling, and stdio/telemetry stripping.
  - `obf-pass-rename`: identifier renaming, stealth naming, `mod_obf` private module filename scrambling, and incremental `--apply-mapping`.
  - `obf-pass-virtualize`: stack-VM bytecode compilation with ARX stream mixing and SipHash-2-4 integrity tags.
  - `obf-pass-numeric`: Mixed Boolean-Arithmetic (MBA) integer and IEEE-754-safe float literal obfuscation.
  - `obf-pass-dead-code`: opaque predicates and anti-LLM shadow decoys.
  - `obf-pass-string-encrypt`: RFC 8439 ChaCha20 (default) and ARX (`xor`) string/byte-string vaults, SipHash-2-4 MAC, `OnceLock` caching, and ephemeral zeroing (`--no-string-cache`).
  - `obf-pass-control-flow`: shuffled state-machine flattening with dispatch tables and nesting/budget caps.
- Bidirectional `obf-mapping.json` with SHA-256 corruption checksum, atomic `0o600` writes, and `restore` stack-trace de-obfuscation.
- Automated `cargo check` / `cargo test` / `cargo build --release` validation with per-pass rollback (`obf-validator`), clean release staging (`--dist-dir`) & secret/binary symbol auditing (`obf-artifact-scanner`), and reverse-engineering evaluation (`obf-evaluator`).
- Supply-chain and QA baseline: cross-platform CI matrix (Linux/macOS/Windows), MSRV `1.85`, SHA-pinned GitHub Actions, `cargo-audit`, `gitleaks`, release provenance attestation, and 6 `cargo-fuzz` targets.
