# Examples and Verification

Rusob includes a sample Cargo application (`examples/sample-app`, hardened with crate-root `#![forbid(unsafe_code)]`) to demonstrate end-to-end artifact scanning, obfuscation, Clean Release Bundle staging, runtime verification, evaluation, and benchmarking.

## Running the Baseline Sample Application

Execute the unobfuscated baseline to observe expected behavior:

```bash
cargo run -p sample-app
```

## Artifact Scan, End-to-End Obfuscation, and Release Staging

Run secret scanning, obfuscate `sample-app` at the `high` preset with bytecode virtualization and `--tiny` release staging, and run `cargo test` on the generated project:

```bash
cargo run -p obf-cli --bin rust-obfuscator -- scan examples/sample-app --fail-on-secrets

cargo run -p obf-cli --bin rust-obfuscator -- obfuscate examples/sample-app \
  --output target/sample-app-obfuscated \
  --dist-dir target/sample-app-dist \
  --fail-on-secrets \
  --level high \
  --virtualize \
  --seed 20261112 \
  --test \
  --release \
  --tiny \
  --verbose
```

Run the compiled obfuscated binary and evaluate anti-reconstruction resistance:

```bash
cargo run --manifest-path target/sample-app-obfuscated/Cargo.toml

cargo run -p obf-cli --bin rust-obfuscator -- eval \
  examples/sample-app \
  target/sample-app-obfuscated \
  --dist target/sample-app-dist \
  --output target/sample-app-eval.md
```

## Benchmarking the Sample Application

Compare binary size, build time, and complexity across presets:

```bash
cargo run -p obf-cli --bin rust-obfuscator -- benchmark examples/sample-app --seed 123456
```

## Continuous Integration Checks

Before submitting changes, run the standard workspace verification suite:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
```
