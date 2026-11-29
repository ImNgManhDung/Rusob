# Configuration Guide

Rusob resolves configuration in a deterministic hierarchy, allowing global defaults to be refined per project, per module, and per invocation.

## Precedence Order

Configuration values are merged in the following order (highest priority first):

- **CLI Pass Flags:** Explicit pass/budget/build flags (`--no-flow`, `--lto`, `-j`, etc.) always win.
- **CLI Tier Flags (`--protect` / `--light`):** Path-glob or `crate:<name>` rules from the command line.
- **Per-Module Rules (`[[module]]`):** Crate- and/or path-specific overrides from `obfuscator.toml`.
- **Configuration File:** Global settings loaded from `obfuscator.toml` via `--config`.
- **Preset Baseline:** Defaults defined by the selected `--level` preset.

## Presets

| Preset | Intended Use | Key Characteristics |
| --- | --- | --- |
| `low` | Fast builds and baseline protection | Private identifier renaming only (`stealth_names = false`, `_obf_` prefix; all other passes disabled) |
| `medium` | Balanced production protection | Stealth private renaming (`stealth_names = true`), MBA numeric transforms (`mba_depth = 1`), and `chacha20` string encryption with shuffled static vault (`wrapper_layers = 1`) |
| `balanced` | Large multi-crate workspaces | `CrateInternal` stealth renaming + `obfuscate_modules = true`, `chacha20` strings (`split_chunks = false`), throttled `numeric` (`35%`), `control_flow` (`25%`, `max_fn_size = 80`, `max_nesting_depth = 2`), `dead_code` (`25%`, `anti_llm_decoys = false`), `runtime_shield`, plus built-in bloat caps (`max_expansion_pct = 500`, `on_exceed = "cap"`, per-file/per-fn limits) |
| `high` | Maximum client-side hardening | `CrateInternal` stealth renaming + `obfuscate_modules = true`, MBA (`mba_depth = 2`), `chacha20` strings + chunking + SipHash-2-4 integrity + `macro_strings = true`, dead-code (`anti_llm_decoys = true`), control-flow flattening, runtime shield (`anti_debug_guard = true`, `key_coupling = true`), and VM `anti_debug_hook = true` / `obfuscate_interpreter = true` (`server_split` and global `virtualize` remain opt-in) |
| `library` | Public crate distribution | Preserves public APIs and doc comments (`RenameScope::Private`, `stealth_names = true`, `keep_docs = true`, `mba_depth = 2`, `chacha20` strings + chunking + SipHash-2-4 integrity + `macro_strings`, `dead_code` + `anti_llm_decoys`, `control_flow`, `virtualize.obfuscate_interpreter = true`; `runtime_shield` disabled) |
| `custom` | Explicit opt-in configuration | Starts with all passes disabled (`false`), driven explicitly by `obfuscator.toml` and CLI flags |

## Configuration File (`obfuscator.toml`)

Generate a starter template using `rust-obfuscator init` (matches `obfuscator.example.toml`; the values below show `level = "medium"` defaults):

```toml
[general]
level = "medium"                  # low | medium | balanced | high | library | custom
seed = 123456                     # deterministic PRNG seed
exclude = ["tests/*", "**/tests/**", "benches/*", "**/benches/**", "build.rs"]
keep_docs = false                 # true by default in "library"

[rename]
enabled = true
scope = "private"                 # private | crate-internal | all-non-pub
style = "hex"                     # hex | base52 | shuffled-base52 | dictionary
prefix = "_obf_"                  # used when stealth_names = false
keep = ["MyPublicStruct"]
dictionary = ["alpha", "bravo", "delta", "echo", "flux", "gate", "node", "pulse"]
stealth_names = true              # false in "low"/"custom", true in "medium"/"high"/"library"
obfuscate_modules = false         # true in "high"

[numeric]
enabled = true
mba_depth = 1                     # 1..=3 (2 in "high"/"library")
threshold_pct = 100

[strings]
enabled = true
algorithm = "chacha20"            # "xor" (4-round ARX mixer) | "chacha20" (RFC 8439; legacy alias "aes256")
min_length = 4
vault_pool = true
shuffle_vault = true
split_chunks = false              # true in "high"/"library"
chunk_size = 6
wrapper_layers = 1                # 2 in "high"/"library" (0..=3)
vault_integrity_check = false     # true in "high"/"library"
cache_strings = true              # false uses statement-scoped ephemeral buffers wiped on Drop
macro_strings = false             # true in "high"/"library"

[control_flow]
enabled = false                   # true in "high"/"library"
max_fn_size = 200
use_dispatch_table = false        # true in "high"/"library"
threshold_pct = 100
max_nesting_depth = 4             # 1..=8

[dead_code]
enabled = false                   # true in "high"/"library"
threshold_pct = 100
anti_llm_decoys = false           # true in "high"/"library"

[runtime_shield]
enabled = false                   # true in "high"
strip_stdio_macros = false
anti_debug_guard = false          # true in "high"
key_coupling = false              # true in "high"
timing_check = false              # opt-in anti-single-step timing probe
strip_telemetry_macros = false

[server_split]
enabled = false                   # EXPERIMENTAL: opt-in or #[obf(server)]
mode = "key-gated"                # "key-gated" (HMAC-SHA256) | "remote-stub" (prototype)
endpoint_env = "RUSOB_SERVER_KEY"
manifest_output = "target/obf-server-manifest.json"
targets = []
allow_dev_fallback = false        # set true only for local dev when endpoint_env is unset

[virtualize]
enabled = false                   # global opt-in via --virtualize, or selective via #[obf(virtualize)]
targets = []
encrypt_bytecode = true
encrypt_immediates = true
integrity_check = true
obfuscate_interpreter = false     # true in "high"/"library"
anti_debug_hook = false           # true in "high"
max_stack_depth = 64
max_locals = 64
strict = false                    # fail closed when strict/#![no_std] VM guards cannot probe environment

[mapping]
emit = true
output = "target/obf-mapping.json"
# apply_mapping = "target/obf-mapping.json"

[build]
strip_debug = false               # equivalent to --tiny
lto = "auto"                      # auto (thin on large workspaces, fat on small crates) | fat | thin | off | preserve
# codegen_units = 4               # optional release codegen-units override
# cargo_jobs = 2                  # optional Cargo parallelism cap for --check / --test / --release

[budget]
# max_expansion_pct = 500         # alert/cap/fail if a file grows beyond 5.0x (500 in "balanced")
on_exceed = "warn"                # warn | cap | error ("cap" in "balanced")
# max_flattened_fns_per_file = 8  # cap global control-flow flattening per file (#[obf(flatten)] bypasses)
max_nested_flattens_per_fn = 24   # max nested block flattens per function (4 in "balanced")
min_cf_stmts = 1                  # minimum top-level statements before flattening (3 in "balanced")
# max_dead_code_per_file = 8      # cap global dead-code guards per file (#[obf(dead_code)] bypasses)
min_dead_code_stmts = 1           # minimum block statements before injecting dead code (2 in "balanced")
# max_numeric_per_file = 64       # cap numeric literal MBA rewrites per file (#[obf(numeric)] bypasses)

[artifacts]
scan_enabled = true
fail_on_secrets = false
strip_non_public_docs = false
strip_tests_in_output = false
public_allowlist = []
# dist_dir = "dist"
# private_artifacts_dir = "private-artifacts"
# baseline_path = "secret-baseline.json"
secret_ignore_paths = []
allow_unparseable_binaries = false
```

## Exclusions and Tiered Module Overrides

- **Glob Exclusions:** Use `general.exclude` or `--exclude` to skip test suites, benchmarks, or generated code. Build scripts (`build.rs`) are always excluded automatically.
- **Per-Crate & Per-Module Rules (`[[module]]`):** Match by Cargo `[package].name` (`crate = "..."`), relative path glob (`pattern = "..."`), or both (ANDed). Each rule can switch `level` and fine-tune pass intensity (`obfuscate_modules`, `numeric_threshold_pct`, `control_flow_threshold_pct`, `max_fn_size`, `max_nesting_depth`, `dead_code_threshold_pct`, `anti_llm_decoys`, `split_chunks`):

```toml
# Keep UI/boilerplate crates fast and zero-bloat
[[module]]
crate = "my-ui"
rename = true
obfuscate_modules = true
numeric = false
strings = false
control_flow = false
dead_code = false
runtime_shield = false

# Apply tuned high protection on core engine/license crate
[[module]]
crate = "my-core"
pattern = "crates/core/src/*"
level = "high"
control_flow_threshold_pct = 60
max_fn_size = 120
anti_llm_decoys = false
virtualize = true
```

## Inline Source Attributes

You can control pass behavior directly on Rust items (including via `#[cfg_attr(cond, obf(...))]`) using `#[obf(...)]` attributes. These attributes are automatically stripped during final code generation so the output compiles cleanly on standard `rustc`.

| Attribute | Behavior |
| --- | --- |
| `#[obf(skip)]` | Excludes the annotated function, `impl`, or module from obfuscation |
| `#[obf(fast)]` | Keeps hot paths free of heavy CFG flattening, dead-code weaving, and runtime-shield coupling |
| `#[obf(flatten)]` | Enables control-flow flattening for the annotated target |
| `#[obf(encrypt_strings)]` | Enables string literal encryption for the annotated target |
| `#[obf(numeric)]` | Enables numeric literal obfuscation for the annotated target |
| `#[obf(dead_code)]` | Enables opaque-predicate dead-code injection for the annotated target |
| `#[obf(ephemeral)]` | Decodes string literals in the annotated scope into short-lived `Drop`-wiped heap buffers instead of `OnceLock` caches |
| `#[obf(no_string_cache)]` | Alias / explicit opt-out disabling `OnceLock` caching for strings in the annotated item |
| `#[obf(shield)]` | Enables runtime-shield instrumentation for the annotated target |
| `#[obf(no_shield_coupling)]` | Excludes the annotated item from downstream `key_coupling` dependencies |
| `#[obf(server)]` | Marks the function for server-split extraction or session gating |
| `#[obf(virtualize)]` | Compiles the annotated function into encrypted VM bytecode (unless `--no-vm` is passed) |
