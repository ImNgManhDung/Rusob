# Contributing to Rusob

Contributions are welcome — from bug reports and minimal repros to new obfuscation passes and soundness fixes.

## Issues & Proposals

- **Bug reports:** Include the Rusob version, Rust toolchain version, `--verbose` output, and the smallest `.rs` snippet or crate that reproduces the issue (especially for `cargo check` rollback or miscompilation bugs).
- **Large changes:** Open an issue to discuss architecture, new passes, or breaking CLI/config changes before writing code.
- **Security:** Do not open public issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md).

## Pull Requests

Keep PRs focused on a single concern, follow [Conventional Commits](https://www.conventionalcommits.org/) for titles/commits, and update `README.md`, `obfuscator.example.toml`, or `CHANGELOG.md` when changing CLI flags or config keys.

CI enforces MSRV **Rust 1.85** (`--locked`, zero warnings):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --locked
```

> **Tip:** The workspace spans 18 crates; set `CARGO_BUILD_JOBS=2` on memory-constrained machines. For fuzzing untrusted inputs, see [fuzz/README.md](fuzz/README.md).

## Design Invariants

Changes must preserve the following invariants:

- **Determinism:** Derive all randomness from `ctx.rng` (`ChaCha8Rng`), seeded by `(seed, normalized_path, pass_name)`. Never depend on non-deterministic `HashMap` iteration order in codegen.
- **Strict config:** Keep `#[serde(deny_unknown_fields)]` on TOML config structs so typos fail loudly.
- **Error handling:** Use typed errors (`thiserror` in library crates, `anyhow` in `obf-cli`); avoid `.unwrap()` / `.expect()` in non-test code.
- **Safety & rollback:** Do not weaken existing `#![forbid(unsafe_code)]`, `#![no_std]`, or rollback-verification tests.
- **Comments & docs:** Write comments and `///` rustdocs in English, explaining *why* invariants exist rather than narrating code.

## Extending the Pipeline

New passes live as workspace crates under `crates/obf-passes/<name>`, implement the `ObfPass` trait using `ctx.rng`, and register in `PassPipeline::new()` (`crates/obf-passes/src/lib.rs`). Include tests covering AST transformation, seed determinism, and rollback safety.

## Licensing

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in Rusob, as defined in the Apache-2.0 license, is dual-licensed under **MIT** and **Apache-2.0**, without any additional terms or conditions.
