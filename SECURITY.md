# Security Policy & Caveats

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## 1. Obfuscation Is Not Cryptography
`rust-obfuscator` (`cargo-obf`) is designed to raise the cost of static reverse-engineering and casual inspection. It is **not** a substitute for cryptographic secret management:
- **Never embed sensitive secrets** (API keys, private keys, database credentials) in client-side binaries expecting string encryption to keep them safe. Because the binary must decrypt strings at runtime, the decryption logic and derived keys exist within the binary; furthermore, legacy `xor` string decryption and VM bytecode stream mixing use a **4-round 64-bit ARX mixer** (obfuscation-grade, non-cryptographic; see [Docs/adr/0001-vm-cipher-and-integrity.md](Docs/adr/0001-vm-cipher-and-integrity.md)).
- **Never ship `server_split.allow_dev_fallback = true` in production**: Enabling `allow_dev_fallback` turns key-gated server-split stubs fail-open when the runtime key environment variable is absent. Keep it `false` outside local throwaway testing.
- **Never distribute `obf-mapping.json` or `obf-server-manifest.json`** alongside release binaries. Store them securely in internal build artifacts (`private_artifacts_dir`, kept outside `--dist-dir`). Note that `sha256_integrity` inside `obf-mapping.json` is an unkeyed corruption-detection checksum, not a keyed cryptographic MAC/signature.
- **Avoid bypassing installer checksum verification**: Setting `RUSOB_SKIP_VERIFY=1` disables `SHA256SUMS.txt` verification in `install.sh` / `install.ps1` and must not be used in production or automated CI environments.

## 2. Untrusted Input & Build-Time Code Execution (`build.rs` / `proc-macro`)
When `obfuscate --check`, `obfuscate --test`, `build`, or `benchmark` is run, `rust-obfuscator` invokes `cargo check` / `cargo test` on the target project to verify semantic equivalence and automatically roll back any invalid pass:
- **Trust Boundary**: Cargo executes `build.rs` scripts and procedural macros (`proc-macro`) during `cargo check`, `cargo test`, and `cargo build`. **Never run `rust-obfuscator` with `--check`, `--test`, `build`, or `benchmark` outside an isolated container/VM sandbox on untrusted third-party repositories.**
- **`.cargo/config.toml` Sanitization**: When copying a target project to the output workspace, `rust-obfuscator` automatically strips any `.cargo/` directory so untrusted `rustc-wrapper` or custom `runner` hooks inside the target repository are not inherited.

## 3. Reporting a Vulnerability
**Do not open a public GitHub issue for security vulnerabilities.**

Please report vulnerabilities privately via GitHub Security Advisories:
- **Private advisory form**: https://github.com/ImNgManhDung/Rusob/security/advisories/new

Include in your report:
1. Affected crate/pass, version or commit hash, and target triple / OS.
2. Minimal reproducible Rust snippet (and `--seed` / `obfuscator.toml` if applicable).
3. Impact assessment (e.g., silent semantic miscompilation, secret leak into `--dist-dir`, path traversal, or panic on malformed input).

We aim to acknowledge reports within **72 hours**, provide a remediation status update within **7 days**, and coordinate public disclosure after a patched release is available.
