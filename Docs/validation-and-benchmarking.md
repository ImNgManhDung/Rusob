# Validation and Benchmarking

Rusob integrates Cargo verification, artifact policy gates, and anti-reconstruction evaluation directly into the obfuscation workflow.

## Per-Pass Snapshot and Rollback

When `--check` is enabled on a Cargo project:

- Before each pass executes, the validator captures an in-memory snapshot of the transformed ASTs, `SymbolTable`, and symbol mappings (and tracks disk artifacts such as server manifests so rollbacks stay clean).
- After the pass completes, `cargo check` runs against the generated workspace.
- If compilation fails, the validator automatically rolls back only the failing pass, restores the last valid snapshot, and continues executing subsequent passes.

## Post-Obfuscation Verification

Use `--test` and `--release` (and optionally `--dist-dir` to stage a Clean Release Bundle) to verify runtime behavior and production builds immediately after transformation:

```bash
rust-obfuscator obfuscate ./my-app -o ./my-app-obf --level high --check --test --release --dist-dir ./dist
```

To re-verify an existing obfuscated directory later:

```bash
rust-obfuscator validate ./my-app-obf --test
```

## Release Hardening (`--tiny`)

Passing `--tiny` (or setting `build.strip_debug = true`) hardens the generated workspace's release profile and build flags:

- `[profile.release]` sets:
  - `strip = true`
  - `debug = false`
  - `panic = "abort"`
  - `codegen-units = 1`
  - `lto = "fat"`
  - `opt-level = "z"` (inserted if not already specified in the target manifest)
- Writes `.cargo/config.toml` with `--remap-path-prefix` flags mapping the source/output build paths (plus Cargo registry and toolchain prefixes) to generic placeholders so filesystem paths do not leak into release binaries.

## Artifact Scanning & Reconstruction Evaluation

Before shipping, run secret/artifact hygiene checks and evaluate anti-reconstruction metrics:

```bash
rust-obfuscator scan ./my-app --fail-on-secrets
rust-obfuscator eval ./my-app ./my-app-obf --dist ./dist -o eval-report.md --json eval-metrics.json
```

`eval` audits both obfuscated source trees and staged `--dist` binaries (covering Recall symbol exposure, `Lit::CStr`/string leaks, prohibited bundle files, ELF/Mach-O/PE symbol tables, and DWARF debug sections).

## Automated Benchmarking

The `benchmark` subcommand evaluates a Cargo project across five configurations using a consistent seed:

- `Original`
- `Low`
- `Medium`
- `High`
- `High + Tiny`

Run a benchmark and export the Markdown summary table:

```bash
rust-obfuscator benchmark ./my-app --seed 123456 --output benchmark-report.md
```

The report compares lines of code (LOC), mapped identifier counts, build/test timings, and release binary size overhead so teams can select the right protection-to-performance trade-off.
