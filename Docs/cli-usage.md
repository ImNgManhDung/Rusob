# CLI Usage Reference

Rusob exposes two equivalent entry points: the standalone `rust-obfuscator` binary and the `cargo obf` Cargo subcommand.

## Subcommands

### `obfuscate`

Transforms a single Rust file, a source directory, or an entire Cargo project into an obfuscated output target.

```bash
rust-obfuscator obfuscate <input> [OPTIONS]
```

Example:

```bash
rust-obfuscator obfuscate my-service -o my-service-obf --level high --seed 2026 --check
```

### `build`

Obfuscates and compiles a Cargo project in a single workflow. Defaults to the current working directory when `<input>` is omitted.

```bash
cargo obf build [input] [OPTIONS]
```

Example:

```bash
cargo obf build --output target/release-obf --level high --tiny --release --dist-dir dist
```

### `validate`

Runs `cargo check` (and optionally `cargo test`) against an already obfuscated Cargo project.

```bash
rust-obfuscator validate <project_path> [--test]
```

### `restore`

Translates obfuscated symbols in a panic log or backtrace back to their original identifiers using an emitted mapping file (use `--input -` to read from stdin).

```bash
rust-obfuscator restore --mapping <obf-mapping.json> --input <panic.log|-> [--output <restored.log>]
```

### `scan`

Scans a project tree for hardcoded secrets, non-public documentation/database files, and release-bundle policy classification.

```bash
rust-obfuscator scan <input> [-c obfuscator.toml] [--fail-on-secrets] [--json]
```

### `eval`

Computes anti-reconstruction resistance metrics (Recall-based symbol exposure, source/binary leak score, `object`-based symbol/DWARF audit, and optional Graphify/decompiler metrics) across original, obfuscated, and staged release directories.

```bash
rust-obfuscator eval <original> <obfuscated> [--dist <dist_dir>] [-c obfuscator.toml] [-o <report.md>] [--json <metrics.json>]
```

### `benchmark`

Executes an automated comparison across `Original`, `Low`, `Medium`, `High`, and `High + Tiny` configurations and outputs a Markdown report.

```bash
rust-obfuscator benchmark <project_path> [--seed <u64>] [--output <report.md>]
```

### `init`

Generates a starter `obfuscator.toml` configuration template (`--force` overwrites an existing file).

```bash
rust-obfuscator init [--output obfuscator.toml] [--force]
```

## Tiered & Large-Workspace Workflows

To keep binary size and build time practical on large Cargo workspaces while protecting sensitive logic:

```bash
# Minimal bloat overall + full protection on security-critical crates
rust-obfuscator obfuscate ./workspace \
  --level low --crate-internal --stealth-names \
  --protect crate:license-core \
  --protect "crates/auth/*" \
  --max-expansion 400 --budget-action cap \
  --tiny --lto thin -j 2 --check

# Balanced preset with explicit UI exclusion
rust-obfuscator obfuscate ./workspace \
  --level balanced \
  --light crate:app-ui \
  --protect crate:license-core \
  --tiny --lto thin -j 2 --release
```

## Shorthand Mode

For quick invocations without a subcommand, pass one of the target flags directly (cannot be combined with a subcommand):

```bash
rust-obfuscator --project <dir> --level medium --check
rust-obfuscator --dir <dir> -o <out_dir>
rust-obfuscator --file <file.rs> -o <out_file.rs>
```

## Common Options

| Flag | Description |
| --- | --- |
| `-o, --output <path>` | Output file or directory (defaults to `<input>-obfuscated`) |
| `-c, --config <path>` | Path to a custom `obfuscator.toml` file |
| `-l, --level <preset>` | Preset level: `low`, `medium`, `balanced`, `high`, `library`, or `custom` |
| `--protect <spec>` | Apply `high` protection to a path glob or `crate:<name>` (repeatable) |
| `--light <spec>` | Apply lightweight obfuscation (`rename` + `mod-obf` only) to a path glob or `crate:<name>` (repeatable) |
| `--seed <u64>` | Deterministic PRNG seed for reproducible output |
| `--exclude <glob>` | Glob pattern to exclude (repeatable; `build.rs` is always excluded) |
| `--no-rename` | Disable identifier renaming |
| `--name-style <style>` | Naming style: `hex`, `base52`, `shuffled-base52`, or `dictionary` |
| `--name-prefix <prefix>` | Custom prefix for renamed identifiers (when `--no-stealth-names` / `stealth_names = false`) |
| `--stealth-names` / `--no-stealth-names` | Toggle plausible domain-style identifiers instead of `_obf_` / `__obf_` prefixes |
| `--rename-scope <scope>` | Renaming scope: `private`, `crate-internal`, or `all-non-pub` |
| `--crate-internal` | Enable `crate-internal` scope (`pub(crate)` renamed, `pub` API preserved) |
| `--no-numeric` | Disable numeric literal obfuscation |
| `--no-strings` | Disable string literal encryption |
| `--no-string-cache` | Disable `OnceLock` string caching (use ephemeral `Drop`-wiped buffers) |
| `--split-strings` / `--no-split-strings` | Enable or disable splitting long string literals into UTF-8 chunks inside the encrypted vault |
| `--macro-strings` / `--no-macro-strings` | Enable or disable encrypting string args inside formatting/error macros (`format!`, `anyhow!`, etc.) |
| `--flatten` / `--no-flow` | Explicitly enable or disable control-flow flattening |
| `--max-fn-size <n>` | Maximum statement count per function for control-flow flattening |
| `--dead-code` / `--no-dead-code` | Enable or disable opaque-predicate dead-code injection |
| `--anti-llm-decoys` / `--no-anti-llm-decoys` | Enable or disable plausible semantic decoy items inside dead-code pass |
| `--runtime-shield` / `--no-runtime-shield` | Enable or disable Runtime Shield probes & macro stripping |
| `--no-shield-coupling` | Disable cross-pass runtime shield key-coupling into downstream passes |
| `--strip-stdio` / `--no-strip-stdio` | Strip or preserve `println!`, `eprintln!`, `print!`, `eprint!` outside test code |
| `--strip-telemetry` / `--no-strip-telemetry` | Strip or preserve `tracing::*` / `log::*` macros and `#[instrument]` attributes |
| `--keep-docs` / `--no-keep-docs` | Preserve or strip `///` / `//!` doc comments in obfuscated output |
| `--server-split` / `--no-server-split` | Enable or disable session gating and manifest extraction for `#[obf(server)]` |
| `--virtualize` / `--no-vm` | Enable bytecode virtualization across eligible functions, or disable all virtualization (including `#[obf(virtualize)]`) |
| `--tiny` / `--no-tiny` | Enable or disable release hardening (`strip = true`, `debug = false`, `panic = "abort"`, `opt-level = "z"` if unset, `--remap-path-prefix`, and LTO selected via `--lto` where `auto` uses `thin` for large workspaces or `fat` + `codegen-units = 1` for small crates) |
| `--lto <mode>` | Release LTO mode when `--tiny` is active: `auto`, `fat`, `thin`, `off`, or `preserve` |
| `-j, --jobs <N>` | Parallel Cargo build jobs for `--check`, `--test`, and `--release` |
| `--max-expansion <pct>` | Maximum allowed per-file LOC expansion percentage (e.g. `500` = 5.0x) |
| `--budget-action <action>` | Action when a file exceeds `--max-expansion`: `warn`, `cap` (revert heavy passes on overflowing files), or `error` |
| `--mapping-output <path>` | Custom output path for `obf-mapping.json` |
| `--apply-mapping <path>` | Reuse an existing mapping file for incremental builds |
| `--dry-run` | Preview target files and active passes without writing output |
| `--check` / `--test` / `--release` | Run `cargo check` (with per-pass rollback), `cargo test`, or `cargo build --release` |
| `--dist-dir <path>` | Stage a verified Clean Release Bundle containing only compiled binaries and `public_allowlist` assets |
| `--audit-artifacts` | Run artifact & secret audit scan on the input project during obfuscation |
| `--fail-on-secrets` / `--no-fail-on-secrets` | Abort or proceed when potential secrets are detected in the input tree |
| `--strip-docs` / `--no-strip-docs` | Strip or preserve non-public docs, non-Rust tooling, databases, and build metadata in obfuscated output |
| `--strip-tests` / `--no-strip-tests` | Strip or preserve `tests/` directories and test assets in obfuscated output |
| `-v, --verbose` | Print detailed execution logs and statistics |
