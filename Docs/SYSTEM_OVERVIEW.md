# Rusob System Overview (`rust-obfuscator` / `cargo-obf`)

**Rusob** is an **AST-based Source-to-Source Obfuscator** for Rust, architected as a modular Cargo workspace. It accepts a standalone `.rs` file, a source directory, or an entire Cargo project, runs artifact/secret scanning, applies a deterministic sequence of AST transformations seeded by `--seed`, validates compilation via `cargo check` and `cargo test`, and emits the obfuscated project alongside `obf-mapping.json` (and an optional Clean Release Bundle via `--dist-dir`).

---

## Core Capabilities

- **Multi-Layer Source Obfuscation (8 AST Passes):**
  - **Server-Side Logic Split (`server-split`, Experimental — opt-in):** Scores function sensitivity to recommend extraction candidates, exports sensitive function definitions to `obf-server-manifest.json`, and replaces client implementations with **HMAC-SHA256** session-key gates (`KeyGated`) or fail-closed remote stubs (`RemoteStub`).
  - **Runtime Shield (`runtime-shield`):** Strips standard I/O logging (`println!`, `eprintln!`, `print!`, `eprint!`) and optional telemetry (`tracing::*`, `log::*`, `#[instrument]`) outside test code, and injects cached anti-debugging probes (optional 2-of-3 timing checks and platform debugger detection) with downstream `key_coupling`.
  - **Identifier Renaming (`rename`):** Renames private (or `crate-internal` / `all-non-pub`) functions, structs, enums, unions, type aliases, fields, local variables, parameters, internal constants, modules, and tokens inside macro invocations across stealth domain-style naming (`stealth_names = true`) or `hex` / `base52` / `shuffled-base52` / `dictionary` styles, while preserving public APIs, FFI symbols, trait implementations, and `serde`/`clap` derived items.
  - **Bytecode Virtualization (`virtualize`):** Lowers targeted or `#[obf(virtualize)]`-annotated functions from Rust AST into randomized stack-VM bytecode, strips the original function body in favor of an embedded zero-heap interpreter, derives per-unit keys via build-time `SHA-256`, encrypts bytecode with a **4-round 64-bit ARX stream mixer**, and verifies integrity with keyed **SipHash-2-4**.
  - **Numeric Literal Obfuscation (`numeric`):** Rewrites integer literals into multi-layer Mixed Boolean-Arithmetic (MBA) expressions (depth 1–3) and obfuscates floating-point literals via bit-exact `from_bits`/`to_bits` masking.
  - **Dead-Code Injection & Mathematical Invariants (`dead-code`):** Inserts unreachable branches guarded by opaque false predicates anchored to live integer variables and `::core::hint::black_box`, plus optional `anti_llm_decoys`.
  - **String Encryption & Consolidated Vault (`string-encrypt`):** Encrypts string literals using `Xor` (build-time SHA-256 key derivation + **4-round 64-bit ARX keystream mixer**) or RFC 8439 **`ChaCha20`** (`chacha20`, legacy `aes256` alias), splits long strings into UTF-8-safe chunks (`split_chunks`), packs them into a shuffled static byte arena (stealth-named when `stealth_names = true`, `__RUSOB_ARENA` otherwise) behind proxy wrappers, verifies arena integrity via keyed **SipHash-2-4**, and supports ephemeral `Drop`-wiped decoding (`--no-string-cache` / `#[obf(ephemeral)]`).
  - **Control-Flow Flattening (`control-flow`):** Decomposes function statements and nested control blocks (`if`/`else`, `loop`, `while`, `for`, `match`, up to `max_nesting_depth`) into polymorphic state-machine dispatchers, hoists local bindings with RAII LIFO drop preservation, interleaves decoy dead states, and computes transitions using MBA formulas over an optional dispatch table.

- **Per-Pass Snapshot & Automatic Rollback:**
  - Captures AST, symbol table, and mapping snapshots before each pass (and cleans up disk manifest side effects on rollback).
  - If a pass introduces a transformation error or fails `cargo check`, the validator automatically rolls back only the failing pass to the previous valid snapshot and continues the pipeline.

- **Artifact Hygiene, Clean Release Staging & Anti-RE Evaluation:**
  - `scan` detects hardcoded secrets, private keys, and internal files; `--strip-docs` / `--strip-tests` clean the obfuscated tree (non-Rust secret files are stripped unconditionally from `obf_tree`, while `.rs` files containing hardcoded secrets are flagged/blocked when `fail_on_secrets` is enabled); `--dist-dir` stages verified release binaries plus allowlisted public assets (`dist-manifest.json`).
  - `eval` measures symbol/edge/file recovery, plaintext string leaks, binary symbol/DWARF leaks, and overall leak score.

- **Deterministic & Incremental Builds:**
  - Identical source inputs and `seed` (`u64`) values produce byte-for-byte identical output and mappings using per-file seeded `ChaCha8Rng` streams.
  - Supports `--apply-mapping` to reuse a previous `obf-mapping.json` so renamed identifiers remain stable across releases.

---

## High-Level Architecture & Data Flow

```mermaid
flowchart TD
    CLI["obf-cli<br/>(rust-obfuscator / cargo-obf)"] --> CFG["obf-config<br/>(Preset -> TOML -> [[module]] -> CLI)"]
    CLI --> SCAN["obf-artifact-scanner<br/>(Secret Scan, Strips & --dist-dir Bundle)"]
    CLI --> VAL["obf-validator<br/>(Orchestrator, Rollback & Benchmark)"]
    CLI --> EVAL["obf-evaluator<br/>(Anti-RE Metrics & Binary/DWARF Audit)"]
    CLI --> MAP["obf-mapping<br/>(MappingStore & Stacktrace Restore)"]

    VAL --> PARSER["obf-parser<br/>(syn AST + Cross-Module SymbolTable)"]
    VAL --> PIPE["obf-passes<br/>(PassPipeline)"]
    VAL --> CODEGEN["obf-codegen<br/>(Strip #[obf] + prettyplease)"]

    subgraph Passes ["8-Pass AST Transformation Pipeline (Execution Order)"]
        direction TB
        P1["obf-pass-server-split<br/>(Experimental: Sensitivity Advisor + HMAC-SHA256 Gate / Stub)"]
        P2["obf-pass-runtime-shield<br/>(Strip Stdio/Telemetry + Cached Anti-Debug & Timing Probe)"]
        P3["obf-pass-rename<br/>(Stealth / Hex / Base52 / Dict + Macro Token Rewrite)"]
        P4["obf-pass-virtualize<br/>(AST -> Stack-VM + 4-Round ARX + SipHash-2-4 Integrity)"]
        P5["obf-pass-numeric<br/>(MBA Depth 1..3 + Float Bit-Masking)"]
        P6["obf-pass-dead-code<br/>(Opaque False Predicates + Anti-LLM Decoys)"]
        P7["obf-pass-string-encrypt<br/>(ChaCha20/ARX Vault + Ephemeral Drop + SipHash-2-4 Integrity)"]
        P8["obf-pass-control-flow<br/>(Nested Block Flattening + MBA State Machine)"]
        P1 --> P2 --> P3 --> P4 --> P5 --> P6 --> P7 --> P8
    end

    PIPE --> Passes
    CODEGEN --> CARGO["Validation: cargo check / cargo test / cargo build --release"]
```

---

## Workspace Crates

### Core Infrastructure & Orchestration

| Crate | Responsibility |
| --- | --- |
| **`obf-config`** | Configuration loader with precedence **CLI Flags > `[[module]]` > `obfuscator.toml` > Preset (`low`, `medium`, `high`, `library`, `custom`)**, and glob exclusion (`is_path_excluded`, always excluding `build.rs`). |
| **`obf-parser`** | Wraps `syn::parse_file`, defines `ObfPass` / `PassContext`, resolves cross-module `SymbolTable` (`private`/`crate-internal`/`all-non-pub`), and propagates guard contracts & shared AST helpers. |
| **`obf-passes`** | Implements `PassPipeline` to orchestrate all eight passes in order, plus property/fuzzing harnesses (`obf_passes::fuzzing`). |
| **`obf-codegen`** | Strips helper `#[obf(...)]` attributes (or preserves them across intermediate passes via sentinel rewriting), formats ASTs using `prettyplease::unparse`, and injects `#![allow(...)]` filtered against crate-level `#![forbid(...)]`. |
| **`obf-mapping`** | Manages `MappingStore` / `MappingEntry` (`old_name`, `new_name`, `kind`, `file`, `line`), `schema_version = 1`, `sha256_integrity` corruption checksum, atomic writes (`0o600` on Unix), scoped incremental lookup, and stack-trace restoration (`restore_text`). |
| **`obf-artifact-scanner`** | Classifies workspace artifacts, detects hardcoded secrets & PEM keys, audits native binary symbols/DWARF sections, and stages verified Clean Release Bundles (`--dist-dir`). |
| **`obf-evaluator`** | Computes reconstruction resistance metrics (Recall-based symbol/edge/file recovery, `PlaintextStringCollector` including `LitCStr`, leak score, `object`-based binary & DWARF audit, optional Graphify/Rizin/Ghidra adapters). |
| **`obf-validator`** | Coordinates `obfuscate_target`, copies non-secret workspace trees, aggregates `global_protected` / `#![forbid(...)]` metadata across modules, runs per-pass **Snapshot & Rollback**, configures `--tiny` profile + `--remap-path-prefix`, and executes `run_benchmark_suite`. |
| **`obf-cli`** | `clap`-based CLI providing `rust-obfuscator` and `cargo-obf` with subcommands (`obfuscate`, `build`, `validate`, `restore`, `benchmark`, `scan`, `eval`, `init`) and shorthand flags (`--project`, `--dir`, `--file`). |

### Transformation Passes

- **`server-split`**: Scores functions (0–100) for `CandidateRecommendation` and transforms `#[obf(server)]` / `server_split.targets` functions into `KeyGated` (HMAC-SHA256 against `RUSOB_SERVER_KEY` with CSPRNG `master_session_key` in `obf-server-manifest.json`, failing closed when missing unless `allow_dev_fallback = true`) or `RemoteStub` (`/rpc/v1/{mod_path}/{impl_type}/{fn_name}`).
- **`runtime-shield`**: Strips `println!`, `eprintln!`, `print!`, `eprint!` (`strip_stdio_macros`) and `tracing::*`/`log::*`/`#[instrument]` (`strip_telemetry_macros`) outside test code; injects cached debugger probes (and opt-in 2-of-3 `timing_check`) coupled via `key_coupling` and falling back cleanly under `#![forbid(unsafe_code)]` / `#![no_std]`.
- **`rename`**: Protects `pub` APIs (`Private`/`CrateInternal`/`AllNonPub`), `main`, FFI, tests, trait impls, enum variants, imports, and `serde`/`clap` derived items; generates deterministic identifiers (`stealth_names` or `Hex`/`Base52`/`ShuffledBase52`/`Dictionary`), rewrites `macro_rules!`/macro tokens (`rewrite_token_stream`), and supports `obfuscate_modules`.
- **`virtualize`**: Compiles targeted functions into randomized stack-VM bytecode (`max_stack_depth = 64`, `max_locals = 64`), protects blobs with build-time SHA-256 key derivation + 4-round ARX stream encryption (`masked_key ^ key_mask` with 8-byte keystream caching), optional `encrypt_immediates`, keyed SipHash-2-4 MAC, optional `anti_debug_hook`, and `obfuscate_interpreter`.
- **`numeric`**: Replaces integer literals (`i8`–`u64`, `i128`/`u128`, `isize`/`usize`) with depth 1–3 MBA expressions and masks floats (`f32`/`f64`) via `from_bits`/`to_bits`, preserving constant contexts.
- **`string-encrypt`**: Encrypts string/byte/C-string literals (and safe formatting macro args via `macro_strings`) using `Xor` (ARX keystream) or RFC 8439 `ChaCha20` (`chacha20`, legacy `aes256`), packs bytes into a shuffled static vault behind `wrapper_layers`, checks integrity via keyed **SipHash-2-4**, and supports lazy `OnceLock` caching or `Drop`-wiped ephemeral buffers.
- **`dead-code`**: Anchors opaque false predicates (`BitIdentity`, `ConsecutiveParity`, `SquareMod4`, `FermatLittleMod17`) to live integer variables and optional `anti_llm_decoys` (`#![no_std]` compatible).
- **`control-flow`**: Hoists locals safely, flattens statements and nested blocks (up to `max_nesting_depth = 4`) into polymorphic dispatchers (XOR `match`, odd-affine `match`, `if/else if`) with MBA transitions, opaque predicates, decoy states, and optional dispatch tables.

---

## Preset Comparison (`low` / `medium` / `high` / `library` / `custom`)

| Feature / Option | `low` (Default) | `medium` | `library` | `high` | `custom` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`rename`** (`stealth_names`) | `Private`, `false` (`_obf_`) | `Private`, `true` | `Private`, `true`, `keep_docs` | `CrateInternal`, `true`, `obfuscate_modules` | Disabled (`false` base) |
| **`numeric`** (`mba_depth`) | Disabled | Enabled (`1`) | Enabled (`2`) | Enabled (`2`) | Disabled |
| **`strings`** (`algorithm` / `macro_strings`) | Disabled | `ChaCha20` / `false` | `ChaCha20` / `true` | `ChaCha20` / `true` | Disabled |
| **`strings.vault_pool`** (`wrapper_layers`) | — | Enabled (`1`) | Enabled (`2`) | Enabled (`2`) | Vault pool on if enabled |
| **`strings.split_chunks`** (`vault_integrity_check`) | Disabled | Disabled (`false`) | Enabled (`true`) | Enabled (`true`) | Disabled |
| **`control_flow`** (`use_dispatch_table`) | Disabled | Disabled | Enabled (`true`) | Enabled (`true`) | Disabled |
| **`dead_code`** (`anti_llm_decoys`) | Disabled | Disabled | Enabled (`true`) | Enabled (`true`) | Disabled |
| **`runtime_shield`** (`anti_debug_guard` / `key_coupling`) | Disabled | Disabled | Disabled | Enabled (`true` / `true`) | Disabled |
| **`server_split`** (Experimental, opt-in) | Disabled | Disabled | Disabled (opt-in) | Disabled (opt-in) | Disabled |
| **`virtualize`** (`obfuscate_interpreter` / `anti_debug_hook`) | Opt-in (`false` / `false`) | Opt-in (`false` / `false`) | Opt-in (`true` / `false`) | Opt-in (`true` / `true`) | Opt-in (`false` / `false`) |

---

## Inline Attribute Controls (`#[obf(...)]`)

Developers can annotate functions, `impl` blocks, or modules (including inside `#[cfg_attr(...)]`). All `#[obf(...)]` attributes are stripped by `obf-codegen` before final compilation:

- `#[obf(skip)]`: Excludes the annotated item or module from renaming and transformation passes.
- `#[obf(fast)]`: Exempts hot paths from heavy CFG flattening, dead-code weaving, and shield key-coupling.
- `#[obf(flatten)]`: Enables control-flow flattening on the annotated function.
- `#[obf(encrypt_strings)]`: Enables string encryption within the annotated item.
- `#[obf(numeric)]`: Enables numeric literal obfuscation within the annotated item.
- `#[obf(dead_code)]`: Enables opaque-predicate dead-code injection within the annotated item.
- `#[obf(ephemeral)]` / `#[obf(no_string_cache)]`: Uses `Drop`-wiped ephemeral buffers instead of `OnceLock` string caches for literals in scope.
- `#[obf(shield)]`: Enables runtime-shield instrumentation on the annotated item.
- `#[obf(no_shield_coupling)]`: Excludes the annotated item from downstream `key_coupling` dependencies.
- `#[obf(server)]`: Marks the function for server-split extraction and client session gating.
- `#[obf(virtualize)]`: Compiles the annotated function into encrypted stack-VM bytecode (suppressed by `--no-vm`).

---

## CLI Entry Points

Both `rust-obfuscator` and `cargo-obf` expose the same command interface:

- **`obfuscate`** (or shorthand `--project <dir>` / `--file <file>` / `--dir <dir>`): Obfuscates a file, directory, or Cargo project into `<input>-obfuscated` (or `--output`), supporting `--dry-run`, `--check`, `--test`, `--release`, `--tiny`, `--dist-dir`, `--fail-on-secrets`, `--strip-docs`, and `--strip-tests`.
- **`build [path]`**: Obfuscates, validates, and compiles a Cargo project in one step.
- **`validate <project_path> [--test]`**: Runs `cargo check` and optionally `cargo test` on an obfuscated project.
- **`restore --mapping <obf-mapping.json> --input <panic.log|->`**: Translates obfuscated symbols in panic logs or stack traces back to original names.
- **`scan <path> [-c obfuscator.toml] [--fail-on-secrets] [--json]`**: Scans a target project for secrets, private artifacts, and release-bundle policy compliance.
- **`eval <original> <obfuscated> [--dist <dir>] [-c obfuscator.toml] [-o <report.md>] [--json <metrics.json>]`**: Computes anti-reconstruction resistance metrics (Recall symbol recovery, source/binary leak score, `object`-based binary & DWARF checks, and optional Graphify/decompiler checks).
- **`benchmark <project_path> [--seed <u64>] [--output <file.md>]`**: Benchmarks `Original`, `Low`, `Medium`, `High`, and `High + Tiny` presets and emits a Markdown comparison table.
- **`init [--output obfuscator.toml] [--force]`**: Generates a starter `obfuscator.toml` template.
