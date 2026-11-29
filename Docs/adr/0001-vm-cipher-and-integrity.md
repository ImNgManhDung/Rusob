# ADR-0001: VM Stream Mixing (ARX vs. ChaCha20) and Integrity Tags (SipHash-2-4)

- **Status**: Accepted
- **Date**: 2026-11-28
- **Scope**: `obf-pass-virtualize`, `obf-pass-string-encrypt`

## Context

Rusob transforms Rust ASTs into standalone obfuscated Rust source that must compile cleanly across:
- arbitrary target crates, including `#![no_std]` and `#![forbid(unsafe_code)]` crates;
- zero additional third-party runtime dependencies injected into the target `Cargo.toml` (all runtime helpers are emitted inline into generated modules).

Two generated runtime mechanisms have different trade-offs:
1. **Static string decryption (`obf-pass-string-encrypt`)**: decrypts entries once into `OnceLock` caches (or statement-scoped ephemeral buffers) outside hot loops.
2. **Stack-VM bytecode decoding (`obf-pass-virtualize`)**: decodes opcodes, jump targets, and immediate operands on every VM instruction dispatch inside every virtualized function, where code size, LLVM compile time, and register pressure scale directly with interpreter complexity.

## Decision

1. **String encryption defaults to RFC 8439 ChaCha20** (`StringAlgorithm::ChaCha20`), while retaining a compact 4-round 64-bit ARX stream cipher (`StringAlgorithm::Xor`) for lightweight/size-sensitive builds.
2. **VM bytecode and immediate decoding (`arx_vm_mix`) uses a per-build randomized 4-round 64-bit ARX stream mixer**, **not** a cryptographic cipher like ChaCha20:
   - Each build samples distinct `mask_consts`, `arx_rots`, and domain constants (`VmCipherProfile`) seeded deterministically from `--seed`.
   - `derive_key_mask_words` isolates key recovery from the runtime integrity tag so failed anti-tamper checks corrupt decoded instructions rather than leaking key words.
   - Because obfuscation is **not** cryptographic secrecy (the binary itself executes the decoder), paying full 20-round ChaCha20 quarter-round expansion per opcode fetch inside every VM interpreter hurts binary size and LTO compile times without preventing dynamic instrumentation by a determined analyst.
3. **Integrity verification for both the VM bytecode blob and the string vault uses keyed SipHash-2-4 (`expected_mac`)**:
   - Compact, deterministic, safe pure-Rust (`#[forbid(unsafe_code)]`, `#![no_std]` compatible), and mixes directly into the runtime decoding tag (`__rtag`) so patching encrypted bytecode or vault data silently corrupts control flow/plaintext.

## Consequences

- **Positive**:
  - Generated VM interpreters stay small, fast to compile under `lto = "thin" | "fat"`, and strictly compatible with `#![no_std]` + `#![forbid(unsafe_code)]`.
  - Default string encryption provides standard RFC 8439 ChaCha20 stream cipher strength against trivial static byte extraction, while VM integrity tampering fails non-linearly via SipHash-2-4 tag coupling.
- **Negative / Trade-offs**:
  - `arx_vm_mix` is a custom non-cryptographic obfuscation mixer and must never be treated as cryptographic protection for embedded secrets (documented in `SECURITY.md` and `crypto.rs`).

