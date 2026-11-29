# Installation Guide

Rusob provides two primary distribution channels: prebuilt release binaries for immediate deployment and source builds via Cargo for custom toolchains or contributor environments.

## Supported Platforms

- **Linux:** `x86_64` and `aarch64` (`gnu` for standard distributions, static `musl` for Alpine and legacy environments)
- **macOS:** Apple Silicon (`arm64`) and Intel (`x86_64`)
- **Windows:** `x86_64` and `ARM64` (`msvc`)

## Prerequisites

- **Standalone File Obfuscation:** No Rust toolchain is required to run `rust-obfuscator` on individual Rust source files.
- **Cargo Project Validation & Builds:** A working `cargo` and `rustc` toolchain is required when using validation, test execution, or release build flags (`--check`, `--test`, `--release`).
- **Storage:** Approximately 50 MB of free disk space for CLI binaries, plus standard Cargo target space when compiling obfuscated projects.

## Prebuilt Binaries

Release archives include both `rust-obfuscator` and the Cargo subcommand `cargo-obf`, verified against `SHA256SUMS.txt`. Both archives and `SHA256SUMS.txt` are covered by GitHub SLSA build-provenance attestations in release builds.

Both installers validate `RUSOB_REPO` (`<owner>/<name>`, rejecting `..`) and `RUSOB_VERSION` (`latest` or release tag characters without `..` / path separators) before constructing download URLs.

### macOS and Linux

Run the installation script in a POSIX shell:

```bash
curl -fsSL https://raw.githubusercontent.com/ImNgManhDung/Rusob/main/scripts/install.sh | sh
```

Supported environment overrides:

| Variable | Purpose | Default |
| --- | --- | --- |
| `RUSOB_VERSION` | Target release tag | `latest` |
| `RUSOB_INSTALL_DIR` | Destination binary directory | `~/.local/bin` |
| `RUSOB_LIBC` | Override Linux libc detection (`gnu` or `musl`) | Auto-detected |
| `RUSOB_REPO` | Source GitHub repository | `ImNgManhDung/Rusob` |
| `RUSOB_SKIP_VERIFY` | Set to `1` to bypass `SHA256SUMS.txt` verification (unsafe; avoid in CI/production) | `0` |

### Windows

Run the installation script in PowerShell:

```powershell
irm https://raw.githubusercontent.com/ImNgManhDung/Rusob/main/scripts/install.ps1 | iex
```

Supported environment overrides:

| Variable | Purpose | Default |
| --- | --- | --- |
| `RUSOB_VERSION` | Target release tag | `latest` |
| `RUSOB_INSTALL_DIR` | Destination binary directory | `%LOCALAPPDATA%\Rusob\bin` |
| `RUSOB_REPO` | Source GitHub repository | `ImNgManhDung/Rusob` |
| `RUSOB_SKIP_VERIFY` | Set to `1` to bypass `SHA256SUMS.txt` verification (unsafe; avoid in CI/production) | `0` |

The Windows installer automatically appends the installation directory to the user `PATH` if not already present. Restart your terminal session for the change to take effect.

## Building from Source

To compile and install both `rust-obfuscator` and `cargo-obf` from the workspace:

```bash
cargo install --path crates/obf-cli
```

To build release binaries without installing globally:

```bash
cargo build --release -p obf-cli
```

## Verifying the Installation

Confirm that both binaries are available on your `PATH`:

```bash
rust-obfuscator --version
cargo obf --help
```
