# Rusob Fuzz Targets

This standalone package defines `cargo-fuzz` (`libfuzzer-sys`) targets backed by the in-workspace drivers in `obf_passes::fuzzing`.

## Targets

- `pipeline_arbitrary`: Runs the full `PassPipeline` on fuzzed configuration headers and UTF-8 Rust source code, asserting zero panics and valid `syn::parse_file` round-trips.
- `virtualize_pass`: Exercises `VirtualizePass` type inference, IR lowering, and fail-safe rejection on adversarial inputs.
- `string_encrypt_pass`: Exercises `StringEncryptPass` (cached, ephemeral hoisting, UTF-8 chunk splitting, and `const` preservation).
- `control_flow_numeric`: Exercises `NumericPass` MBA generation and `ControlFlowPass` recursive flattening + polymorphic dispatchers.

## Running with `cargo-fuzz`

```bash
cargo +nightly fuzz run pipeline_arbitrary
cargo +nightly fuzz run virtualize_pass
cargo +nightly fuzz run string_encrypt_pass
cargo +nightly fuzz run control_flow_numeric
```

Offline CI coverage is also executed without `cargo-fuzz` via `cargo test -p obf-passes --test fuzz_smoke`.

