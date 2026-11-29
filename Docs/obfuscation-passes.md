# Obfuscation Passes

Rusob applies a deterministic pipeline of AST transformation passes. Each pass operates on parsed Rust syntax trees and uses a per-file seeded PRNG (`ChaCha8Rng`) derived from `general.seed`.

## Pass Execution Overview

The pipeline runs passes in a fixed order designed to preserve borrow-checker invariants, type inference, and macro hygiene:

- **Server Split (`server-split`, Experimental — opt-in)**
- **Runtime Shield (`runtime-shield`)**
- **Identifier Renaming (`rename`)**
- **Bytecode Virtualization (`virtualize`)**
- **Numeric Literal Obfuscation (`numeric`)**
- **Dead-Code Injection (`dead-code`)**
- **String Encryption & Vault (`string-encrypt`)**
- **Control-Flow Flattening (`control-flow`)**

## Pass Details

### Server Split

Analyzes functions for sensitivity heuristics (security-related naming, bitwise/arithmetic density, sensitive string references) and transforms targets marked with `#[obf(server)]` or listed in `server_split.targets`:

- **`key-gated` mode:** Guards execution via an **HMAC-SHA256** verification check bound to a CSPRNG-generated `master_session_key` (read at runtime from the configured environment variable, default `RUSOB_SERVER_KEY`). Fails closed when the key is missing unless `allow_dev_fallback = true`.
- **`remote-stub` mode:** Removes the client-side implementation body and replaces it with a fail-closed remote stub referencing module-qualified `/rpc/v1/{mod_path}/{impl_type}/{fn_name}` routes.
- Emits `ServerLogicManifest` (default `target/obf-server-manifest.json`, or relocated under `private_artifacts_dir`) for backend integration.

### Runtime Shield

Hardens runtime execution and reduces information leakage:

- **Stdio & Telemetry Stripping:** Replaces `println!`, `eprintln!`, `print!`, and `eprint!` outside test code with no-ops when `strip_stdio_macros` / `--strip-stdio` is enabled, and strips `tracing::*` / `log::*` macros plus `#[instrument]` attributes when `strip_telemetry_macros` / `--strip-telemetry` is enabled.
- **Anti-Debug Guard & Timing Check:** Injects cached debugger detection probes (`/proc/self/status` `TracerPid` on Linux, `IsDebuggerPresent` on Windows, `sysctl` `P_TRACED` on macOS) and optional 2-of-3 voted anti-single-step timing checks (`timing_check`). Automatically falls back to safe-only probes when `#![forbid(unsafe_code)]` is active, couples guard results into downstream passes when `key_coupling = true` (skipping items with `#[obf(no_shield_coupling)]`), and emits domain-style stealth identifiers when `stealth_names = true`.

### Identifier Renaming

Renames private functions, structs, enums, unions, type aliases, fields, local variables, parameters, internal constants, inline/external modules (`obfuscate_modules`), and identifiers inside macro invocations (`format!`, `assert_eq!`, `vec!`, etc.).

- **Scopes & Stealth Naming:** Supports `private`, `crate-internal` (default in `high`, renaming `pub(crate)` items while preserving `pub` APIs), and `all-non-pub`. Emits deterministic seed-mixed domain-style names when `stealth_names = true` (default in `medium`, `high`, and `library`) or prefixed identifiers across `hex`, `base52`, `shuffled-base52`, and `dictionary` styles when `stealth_names = false`.
- **Automatic Protections:** Public APIs (`pub`), `main`, FFI boundaries (`extern "C"`, `#[no_mangle]`, `#[export_name]`), test functions, trait implementations, enum variants, `use` imports, `serde`/`clap` derived items, and entries in `rename.keep` are preserved automatically.

### Bytecode Virtualization

Compiles sensitive functions into custom encrypted stack-VM bytecode and replaces the original function bodies with lightweight dispatch stubs (removing the original Rust logic from the emitted source and binary):

- **Activation & Selective Targeting:** Activated per item via `#[obf(virtualize)]` or `virtualize.targets`, or globally via `--virtualize` / `virtualize.enabled = true`. Pass `--no-vm` to disable virtualization globally (including annotated targets) during fast debug builds.
- **Compiler & Randomized ISA:** Runs after `rename` and before `numeric`/`control-flow` using union-find type inference, a 3-address IR, and a randomized stack VM whose opcode byte mapping and interpreter dispatch arms are shuffled deterministically per `general.seed` (`ChaCha8Rng`).
- **Protection & Runtime Design:** Derives a per-unit 256-bit key at build time via `SHA-256`, encrypts bytecode with a **4-round 64-bit ARX stream mixer** (`masked_key ^ key_mask`, cached in 8-byte keystream blocks at runtime), encrypts immediate/jump operands when `encrypt_immediates = true`, verifies encrypted arena slices via keyed **SipHash-2-4**, optionally mixes platform anti-debug probes (`anti_debug_hook`), and folds tamper/debugger bits branchlessly into runtime decoding (respecting `strict` in `#![no_std]`/`forbid(unsafe_code)` contexts). Uses fixed-size `[u64; N]` stack/locals (zero heap allocation, `#![no_std]` and `#![forbid(unsafe_code)]` compatible), `&mut dyn FnMut` `HostCall` dispatch, and stealth runtime symbols when `stealth_names = true`.
- **Supported Subset & Fallback:** Supports `i8`–`i64`, `u8`–`u64`, `isize`, `usize`, `bool`, `char`, `()`, `Option<T>` / `Result<T, E>` (over unit/scalars), slice params (`&[u8]`, `&mut [u8]`, `&str` plus read-only local slice aliases via `.len()`, `.is_empty()`, `[idx]`, `.as_bytes()`), `if`/`else`, `while`, `loop`, `for`, `match`, `wrapping_*`/`rotate_*`/bit intrinsics, word-typed free/associated function calls (`Type::fn` / `Self::fn`), and inherent/trait `&self`/`&mut self` receiver methods (scalar `self.<field>` reads/writes, compound assignments, and primitive-arg `self.<method>(...)` calls bridged cleanly without `unsafe`). By-value `self`, custom receiver types, generics, `async fn`, `dyn Trait`, and heap collections fail-safe by leaving the original AST intact.
- **Interpreter Obfuscation & Tradeoff:** Setting `obfuscate_interpreter = true` allows eligible downstream hardening while keeping core interpreter/probe coupling invariants intact. Because interpreted execution introduces significant runtime overhead, reserve `#[obf(virtualize)]` for security-critical paths rather than hot loops.

### Numeric Literal Obfuscation

Transforms integer literals (`i8`–`u64`, `i128`/`u128`, `isize`/`usize`) into multi-layer Mixed Boolean-Arithmetic (MBA) expressions (`mba_depth` 1 to 3) and obfuscates floating-point literals (`f32`/`f64`) via bit-exact `from_bits`/`to_bits` masking, wrapped with `::core::hint::black_box` to resist LLVM constant folding. Constant contexts (`const`, `static`, `const fn`, array lengths, and match patterns) are preserved safely.

### String Encryption

Encrypts string/byte/C-string literals (`Lit::Str`, `Lit::ByteStr`, `Lit::CStr`, plus eligible safe formatting macro args when `macro_strings = true`) meeting `min_length` using `xor` (build-time SHA-256 key derivation with a **4-round 64-bit ARX keystream mixer**) or RFC 8439 **`chacha20`** (legacy config alias: `aes256`), with optional lazy caching via `std::sync::OnceLock` (`cache_strings = true`) or `Drop`-wiped ephemeral wrappers (`cache_strings = false` / `#[obf(ephemeral)]` / `#[obf(no_string_cache)]`, using volatile zeroization when `unsafe` is allowed).

- **Static Arena:** Consolidates encrypted bytes into a shuffled static byte arena (named via stealth identifiers when `stealth_names = true`, or `__RUSOB_ARENA` otherwise) behind proxy wrapper functions (`wrapper_layers`), lifting eligible internal `const` string tables where safe.
- **Chunk Splitting (`--split-strings`):** Splits longer UTF-8 strings into independent chunks before encryption.
- **Integrity Verification:** Computes a compile-time keyed **SipHash-2-4** 64-bit digest of the arena (verified on first access and periodically via atomic counters) and mixes it into runtime decryption to corrupt output silently if binary bytes are patched.

### Dead-Code Injection

Inserts unreachable branches gated by opaque false predicates anchored to live integer variables and `::core::hint::black_box`, calling module-level `#[inline(never)]` decoy functions (and optionally plausible semantic decoy functions via `anti_llm_decoys = true`, `#![no_std]` compatible). Predicates rotate across four mathematical invariants:

- Bitwise identity: `((x & y) + (x | y)) != x + y`
- Consecutive integer parity: `(x * (x + 1)) & 1 != 0`
- Quadratic residue modulo 4: `(x * x) & 3 == 2`
- Fermat's Little Theorem modulo 17

### Control-Flow Flattening

Decomposes function statements and nested control blocks (`if`/`else`, `loop`, `while`, `for`, `match`, and standalone `{ ... }` blocks up to `max_nesting_depth`, default `4`) for functions within `max_fn_size` into polymorphic dispatchers (rotating across XOR-masked `match`, odd-affine bijective `match`, and `if / else if` cascades with coupled shadow state), hoisting eligible local bindings into `Option<T>` slots (or deferred `MaybeUninit`/stealth-named slots) with RAII LIFO drop preservation and `#![no_std]` compatibility. State transitions are computed via MBA formulas and optional dispatch tables (using stealth names when `stealth_names = true`, or `__obf_table` otherwise), interleaved with opaque predicate edges and decoy dead states. Use `--max-fn-size` and `control_flow.max_nesting_depth` to bound compilation time and binary size on large functions.
