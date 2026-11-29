<div align="center">

# Rusob

**Deterministic AST-based Obfuscator for Rust**

[![CI](https://img.shields.io/github/actions/workflow/status/ImNgManhDung/Rusob/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/ImNgManhDung/Rusob/actions/workflows/ci.yml)
[![Security](https://img.shields.io/github/actions/workflow/status/ImNgManhDung/Rusob/security.yml?branch=main&style=flat-square&label=Security)](https://github.com/ImNgManhDung/Rusob/actions/workflows/security.yml)
![Rust](https://img.shields.io/badge/Rust-Edition%202021%20%7C%201.85%2B-orange?style=flat-square&logo=rust)
![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Linux%20%7C%20Windows-0078D4?style=flat-square)
![Architecture](https://img.shields.io/badge/Architecture-AST%20Multi--Pass-00ADD8?style=flat-square)
![Release](https://img.shields.io/badge/Release-v0.1.0-2EA44F?style=flat-square)
![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-blue?style=flat-square)

Multi-crate AST obfuscation pipeline for Rust with deterministic `--seed` builds, automatic per-pass `cargo check` rollback, mtime-preserving incremental writes, and `mapping.json` stack-trace restoration. Ships with the `rust-obfuscator` CLI and `cargo obf` Cargo subcommand.

</div>

---

## Quick Start

```bash
# Install prebuilt binaries (macOS / Linux)
curl -fsSL https://raw.githubusercontent.com/ImNgManhDung/Rusob/main/scripts/install.sh | sh

# Obfuscate a Cargo project, verify with per-pass rollback, and build a stripped release binary
rust-obfuscator obfuscate ./my-project -o ./my-project-obf \
  --level balanced --seed 2026 --tiny --release --check
```

### At a Glance

```rust
// Before (original private helper)
fn verify_license(code: u32) -> &'static str {
    if code == 0x5A3C { "valid" } else { "invalid" }
}
```

```rust
// After (representative AST output: rename + numeric + string-encrypt + control-flow)
fn _x9f2a(_v0: u32) -> &'static str {
    let mut __s: u32 = 0x714B_2910;
    loop {
        match __s ^ 0x3A1F_0042 {
            0x4B54_2952 => {
                let _t = std::hint::black_box(0x1F20_u32) ^ std::hint::black_box(0x451C_u32);
                __s = if _v0 == _t { 0x9C11_0088 } else { 0xE204_771A };
            }
            0xA60E_00CA => return __RUSOB_ARENA::dec(0),
            0xD81B_7758 => return __RUSOB_ARENA::dec(1),
            _ => unreachable!(),
        }
    }
}
```

> Public APIs (`pub`) and symbols listed in `rename.keep` are preserved automatically; `obf-mapping.json` maps every obfuscated identifier back to its original name for panic stack-trace recovery.

---

## Installation

### 1. Prebuilt Binaries (Recommended)

Download ready-to-run binaries (`rust-obfuscator` & `cargo-obf`) from [GitHub Releases](https://github.com/ImNgManhDung/Rusob/releases) (verified with `SHA256SUMS.txt`), or install via script:

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/ImNgManhDung/Rusob/main/scripts/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/ImNgManhDung/Rusob/main/scripts/install.ps1 | iex
```

### 2. Build from Source

```bash
# Install `rust-obfuscator` & `cargo-obf`
cargo install --path crates/obf-cli

# Or build directly from the workspace
cargo build --release -p obf-cli
```

> **Supported targets:** Linux (`x86_64` / `aarch64`, `gnu` & static `musl`), macOS (`arm64` / `x86_64`), Windows (`x86_64` / `ARM64` `msvc`). A local Rust toolchain (`cargo`/`rustc` 1.85+) is only required when validating or building Cargo projects (`--check`, `--test`, `--release`).

---

## Usage

### Obfuscate a Project or `.rs` File

```bash
# High protection with deterministic seed and per-pass `cargo check` rollback
rust-obfuscator obfuscate ./my-project -o ./my-project-obfuscated \
  --level high --seed 2026 --check

# Or run as a Cargo subcommand
cargo obf build ./my-project --output target/my-project-obfuscated \
  --level high --seed 2026 --test
```

### Large Workspaces & Tiered Obfuscation

Keep UI/boilerplate crates lightweight (`rename` + `mod-obf` + `--tiny`) and focus heavy passes (`control-flow`, `dead-code`, `numeric`, `virtualize`) on sensitive crates with a bloat budget:

```bash
# Balanced preset (per-file bloat caps + automatic Cap on exceed)
rust-obfuscator obfuscate ./my-workspace \
  --level balanced \
  --light crate:my-ui-crate \
  --protect crate:my-license-core \
  --tiny --lto thin -j 2 --check
```

### Configuration (`obfuscator.toml`) & Attributes

```bash
rust-obfuscator init --output obfuscator.toml
rust-obfuscator obfuscate ./my-project -c obfuscator.toml --check
```

Supported inline attributes (automatically stripped during codegen):
- `#[obf(skip)]` — exclude a function or module from obfuscation
- `#[obf(flatten)]`, `#[obf(numeric)]`, `#[obf(shield)]`, `#[obf(server)]`, `#[obf(virtualize)]` — opt-in specific passes per target

### Restore Stack Traces

```bash
rust-obfuscator restore \
  --mapping ./my-project-obfuscated/target/obf-mapping.json \
  --input panic.log
```

<details>
<summary><strong>Common CLI Flags</strong> (click to expand)</summary>

| Flag | Description |
| --- | --- |
| `-l, --level <low\|medium\|balanced\|high\|library\|custom>` | Obfuscation preset (`balanced` bounds bloat and defaults `on_exceed = cap`) |
| `--protect <spec>` | Apply `high` protection to a path glob or `crate:<name>` (repeatable) |
| `--light <spec>` | Apply lightweight obfuscation (`rename` + `mod-obf` only) to a path glob or `crate:<name>` (repeatable) |
| `--seed <u64>` | Deterministic PRNG seed |
| `--check` / `--test` / `--release` | Run `cargo check` (with rollback), `cargo test`, or `cargo build --release` |
| `--keep-docs` | Preserve `///` and `//!` doc comments (stripped by default) |
| `--split-strings` | Split long string literals into encrypted chunks inside `__RUSOB_ARENA` |
| `--runtime-shield` / `--strip-stdio` | Enable cross-platform anti-debug probes & strip non-test stdio macros |
| `--virtualize` / `--no-vm` | Enable bytecode virtualization across eligible functions, or disable VM transforms (`#[obf(virtualize)]` included) for debug builds |
| `--max-expansion <pct>` / `--budget-action <warn\|cap\|error>` | Per-file LOC expansion budget (e.g. `500` = 5.0x) and action when exceeded |
| `--tiny` | Enable `strip = true`, `debug = false`, `panic = "abort"`, `opt-level = "z"`, `--remap-path-prefix`, and LTO (`auto`: `thin` on large workspaces, `fat` on small crates) |
| `--lto <auto\|fat\|thin\|off\|preserve>` / `-j, --jobs <N>` | Override release LTO mode (when `--tiny` is active) and Cargo build job concurrency |
| `--apply-mapping <path>` | Reuse an existing mapping file for incremental builds |
| `--dry-run` | Preview target files and active passes without writing to disk |

</details>

---

## Obfuscation Pipeline

```mermaid
flowchart LR
    A["Rust Source / Cargo Workspace"] --> B["obf-parser (syn AST + SymbolTable)"]
    B --> C["8 Independent AST Passes"]
    C --> D["obf-codegen (prettyplease)"]
    D --> E{"Optimistic cargo check"}
    E -- "Pass" --> F["Output + mapping.json + dist bundle"]
    E -- "Fail" --> G["Per-Pass Rollback & Verify"]
    G --> F
```

| Pass | Mechanism | Notes |
| --- | --- | --- |
| **`rename`** | Renames private functions, structs, fields, locals, params, and private module files (`hex`, `base52`, `shuffled-base52`, `dictionary`, `--stealth-names`) | Preserves `pub` APIs and `rename.keep` symbols; outputs `mapping.json` |
| **`virtualize`** | Compiles `#[obf(virtualize)]` / targeted functions into per-seed shuffled, encrypted stack-VM bytecode + keyed **SipHash-2-4** branchless integrity guard | Zero heap allocations (`#![no_std]` & `#![forbid(unsafe_code)]` safe); fails-safe on unsupported Rust constructs |
| **`numeric`** | Transforms integer literals via MBA/XOR/shifts + `black_box` and floats via bit-exact `from_bits`/`to_bits` masking | Preserves `const`/`enum` discriminants, `&[...]` static promotion, and IEEE-754 bit precision |
| **`string-encrypt`** | Encrypts string literals inside `__RUSOB_ARENA` with keyed **SipHash-2-4** branchless integrity check (`OnceLock` cache or zeroizing ephemeral mode) | Raises static analysis bar; not a replacement for secret management |
| **`dead-code`** | Inserts unreachable branches gated by opaque false predicates with intermediate `black_box` barriers + decoy functions | Disrupts static analysis and decompiler pattern matching |
| **`control-flow`** | Splits statements and nested blocks (default depth up to 4) into polymorphic dispatchers (XOR-masked `match`, affine-mapped `match`, and `if / else if` cascades) with coupled shadow state and opaque fake edges | Uses barrier analysis to preserve borrow-checker & move semantics |
| **`runtime-shield`** | Anti-debug probes for **Linux** (`/proc/self/status`), **Windows** (`IsDebuggerPresent`), and **macOS** (`sysctl` `P_TRACED`) + telemetry/stdio stripping | Automatically falls back to pure-safe mode if `unsafe_code = "forbid"` is set |
| **`server-split`** | Session-gates `#[obf(server)]` functions/methods (`KeyGated` or fail-closed `RemoteStub`) and extracts server-split manifests | Enabled via `--server-split` or `server_split.targets` |

---

## Threat Model & Non-Goals

- **Two-Layer Defense Model (Source AST vs. Native Release Binary):**
  - **Layer 1 (Source-Level AST Obfuscation):** `rename`, `string-encrypt`, `numeric`, `dead-code`, `control-flow`, and `virtualize` raise the cost of reading or instrumenting generated Rust code, **but Rust source output is not intended to remain confidential if leaked pre-compilation** — anyone holding uncompiled obfuscated `.rs` files has `rustc`, full type/AST structure, and readable decoder entrypoints.
  - **Layer 2 (Post-Compile Release Hardening — Target Artifact):** Rusob's primary protection boundary is the **compiled release binary**. Pair AST obfuscation with `--release --tiny`, which enforces `strip = true`, `debug = false`, `panic = "abort"`, `opt-level = "z"`, `--remap-path-prefix`, automatic LTO (`thin` on large workspaces, `fat` on small crates, overridable via `--lto`), and automated binary symbol verification.
- **Non-Goal — Not Cryptographic Secrecy:** Client-side obfuscation (`string-encrypt`, `virtualize`, `KeyGated`) cannot provide information-theoretic confidentiality against a determined attacker with full binary access. Never embed API keys, private keys, or secrets in client binaries; move truly sensitive logic behind `RemoteStub` + a trusted server.
- **Keep Private Artifacts Private:** Never distribute `obf-mapping.json` or `server-manifest.json` alongside release binaries (use `--private-artifacts-dir` and `--dist-dir` to enforce separation).
- **Verify with `--test` & `--keep-docs`:** Use `--keep-docs` for crates enforcing `#![deny(missing_docs)]`. While `--check` prevents build regressions via per-pass rollback, always run `--test` on the obfuscated output to validate runtime behavior.
- **Performance Tradeoff:** Use `--check` and `rust-obfuscator benchmark <dir>` to balance protection level (`low` / `medium` / `high`) against binary size and runtime overhead. Interpreted VM execution in `virtualize` adds ~10–100x overhead, so target sensitive logic selectively with `#[obf(virtualize)]` (and use `--no-vm` during local debugging).

### Post-Compile Hardening Checklist

1. **Build with full release hardening and isolated `dist/`:**
   ```bash
   rust-obfuscator obfuscate ./my-project -o ./out --level high --tiny --release --dist-dir ./dist --private-artifacts-dir ./private
   ```
2. **Verify stripped binaries independently:**
   ```bash
   # Linux / macOS: confirm private symbols, __obf_ markers, secrets, and src/*.rs paths are absent
   nm -C ./dist/my_app | head
   strings ./dist/my_app | grep -E '__obf_|__RUSOB_|src/(main|lib)\.rs' || echo "clean"
   rust-obfuscator eval ./my-project ./out --dist ./dist
   ```
3. **Optional external native hardening (not bundled):** If your distribution policy allows packers or binary-level ELF/PE/Mach-O transforms, apply them as an external post-step on `./dist/` binaries (for example `strip -x` / `upx --best ./dist/my_app`), and always test target AV/signing compatibility before shipping.

---

## Workspace Structure

```text
Rusob/
├── Cargo.toml                  # Workspace root (18 crates)
├── obfuscator.example.toml     # Starter configuration template
├── crates/
│   ├── obf-cli/                # CLI (`rust-obfuscator`, `cargo-obf`)
│   ├── obf-config/             # Presets, TOML loader, CLI overrides, glob & path validation
│   ├── obf-parser/             # `syn` parser, `SymbolTable`, `ObfPass` trait & guard contract
│   ├── obf-passes/             # 8 independent pass crates (rename, virtualize, numeric, string-encrypt, dead-code, control-flow, runtime-shield, server-split)
│   ├── obf-codegen/            # `prettyplease` codegen (strips `#[obf(...)]` & doc comments)
│   ├── obf-mapping/            # `mapping.json` serializer & `restore` utility
│   ├── obf-artifact-scanner/   # Secret scanner, artifact classifier & clean release bundle stager
│   ├── obf-evaluator/          # Reconstruction resistance metrics, binary audit & decompiler adapters
│   └── obf-validator/          # Optimistic execution, per-pass rollback, `cargo check`/`test` & benchmark
└── examples/sample-app/        # Multi-module E2E test crate
```

---

## Changelog & Support

- **Release Notes:** See [CHANGELOG.md](CHANGELOG.md)
- **Bug Reports & Feature Requests:** Open an issue on [GitHub Issues](https://github.com/ImNgManhDung/Rusob/issues) (include `--verbose` output when reporting pipeline errors)
- **Contributing & Security:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md)

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT License ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.
