# Mapping and Stack-Trace Restoration

Deterministic builds and reversible diagnostics allow teams to ship obfuscated binaries while retaining full debugging capability internally.

## Deterministic Builds

Always supply a fixed `--seed <u64>` (or `general.seed` in `obfuscator.toml`) in CI/CD pipelines. Identical source inputs and seeds produce byte-for-byte identical obfuscated source files and symbol mappings across runs and platforms.

## Symbol Mapping (`obf-mapping.json`)

During obfuscation, Rusob records every renamed symbol (`old_name`, `new_name`, `kind`, `file`, `line`) alongside an unkeyed `sha256_integrity` corruption-detection checksum into a JSON mapping file (default `target/obf-mapping.json`, customizable via `--mapping-output` or relocated via `artifacts.private_artifacts_dir`).

> **Security Notice:** Treat `obf-mapping.json` (and `obf-server-manifest.json` when using `server-split`) as sensitive build metadata. Store them securely in internal CI artifacts, and **never** distribute them alongside release binaries.

## Incremental Obfuscation

To preserve renamed identifiers across consecutive releases (for example, to keep crash-analytics grouping stable), supply the previous release's mapping file:

```bash
rust-obfuscator obfuscate ./my-app \
  -o ./my-app-obf \
  --level high \
  --seed 2026 \
  --apply-mapping ./archive/v1.0-obf-mapping.json
```

Existing symbols found in the prior mapping retain their assigned obfuscated names (checked for scope safety to prevent collisions) while newly introduced symbols receive deterministic names.

## Restoring Panic Logs and Stack Traces

When an obfuscated binary panics with `RUST_BACKTRACE=1`, stack frames display obfuscated identifiers (plausible domain-style names under `stealth_names = true`, or prefixed identifiers such as `_obf_9f8e7d6c` under `low` / `--no-stealth-names`). Use `restore` to translate the log back to original source names (pass `--input -` to read from stdin):

```bash
rust-obfuscator restore \
  --mapping ./archive/v1.0-obf-mapping.json \
  --input crash.log \
  --output crash-restored.log
```

Omit `--output` to print the restored trace directly to standard output.
