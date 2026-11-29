use crate::error::ConfigError;
use crate::raw::RawObfConfig;
use crate::types::{CliOverrides, LevelPreset, ModuleRuleConfig, ObfConfig};
use glob::Pattern;
use std::path::Path;

impl ObfConfig {
    fn apply_raw(&mut self, raw: RawObfConfig) {
        if let Some(mut ex) = raw.general.exclude {
            if !ex.iter().any(|p| p == "build.rs") {
                ex.push("build.rs".to_string());
            }
            self.general.exclude = ex;
        }
        if let Some(v) = raw.general.keep_docs {
            self.general.keep_docs = v;
        }
        if let Some(v) = raw.rename.enabled {
            self.rename.enabled = v;
        }
        if let Some(v) = raw.rename.scope {
            self.rename.scope = v;
        }
        if let Some(v) = raw.rename.keep {
            self.rename.keep = v;
        }
        if let Some(v) = raw.rename.style {
            self.rename.style = v;
        }
        if let Some(v) = raw.rename.prefix {
            self.rename.prefix = v;
        }
        if let Some(v) = raw.rename.dictionary {
            self.rename.dictionary = v;
        }
        if let Some(v) = raw.rename.stealth_names {
            self.rename.stealth_names = v;
        }
        if let Some(v) = raw.rename.obfuscate_modules {
            self.rename.obfuscate_modules = v;
        }
        if let Some(v) = raw.numeric.enabled {
            self.numeric.enabled = v;
        }
        if let Some(v) = raw.numeric.mba_depth {
            self.numeric.mba_depth = v.clamp(1, 3);
        }
        if let Some(v) = raw.numeric.threshold_pct {
            self.numeric.threshold_pct = v.min(100);
        }
        if let Some(v) = raw.strings.enabled {
            self.strings.enabled = v;
        }
        if let Some(v) = raw.strings.algorithm {
            self.strings.algorithm = v;
        }
        if let Some(v) = raw.strings.min_length {
            self.strings.min_length = v;
        }
        if let Some(v) = raw.strings.vault_pool {
            self.strings.vault_pool = v;
        }
        if let Some(v) = raw.strings.shuffle_vault {
            self.strings.shuffle_vault = v;
        }
        if let Some(v) = raw.strings.split_chunks {
            self.strings.split_chunks = v;
        }
        if let Some(v) = raw.strings.chunk_size {
            self.strings.chunk_size = v.max(2);
        }
        if let Some(v) = raw.strings.wrapper_layers {
            self.strings.wrapper_layers = v.min(3);
        }
        if let Some(v) = raw.strings.vault_integrity_check {
            self.strings.vault_integrity_check = v;
        }
        if let Some(v) = raw.strings.cache_strings {
            self.strings.cache_strings = v;
        }
        if let Some(v) = raw.strings.macro_strings {
            self.strings.macro_strings = v;
        }
        if let Some(v) = raw.control_flow.enabled {
            self.control_flow.enabled = v;
        }
        if let Some(v) = raw.control_flow.max_fn_size {
            self.control_flow.max_fn_size = v;
        }
        if let Some(v) = raw.control_flow.use_dispatch_table {
            self.control_flow.use_dispatch_table = v;
        }
        if let Some(v) = raw.control_flow.threshold_pct {
            self.control_flow.threshold_pct = v.min(100);
        }
        if let Some(v) = raw.control_flow.max_nesting_depth {
            self.control_flow.max_nesting_depth = v.clamp(1, 8);
        }
        if let Some(v) = raw.dead_code.enabled {
            self.dead_code.enabled = v;
        }
        if let Some(v) = raw.dead_code.threshold_pct {
            self.dead_code.threshold_pct = v.min(100);
        }
        if let Some(v) = raw.dead_code.anti_llm_decoys {
            self.dead_code.anti_llm_decoys = v;
        }
        if let Some(v) = raw.runtime_shield.enabled {
            self.runtime_shield.enabled = v;
        }
        if let Some(v) = raw.runtime_shield.strip_stdio_macros {
            self.runtime_shield.strip_stdio_macros = v;
        }
        if let Some(v) = raw.runtime_shield.anti_debug_guard {
            self.runtime_shield.anti_debug_guard = v;
        }
        if let Some(v) = raw.runtime_shield.key_coupling {
            self.runtime_shield.key_coupling = v;
        }
        if let Some(v) = raw.runtime_shield.timing_check {
            self.runtime_shield.timing_check = v;
        }
        if let Some(v) = raw.runtime_shield.strip_telemetry_macros {
            self.runtime_shield.strip_telemetry_macros = v;
        }
        if let Some(v) = raw.server_split.enabled {
            self.server_split.enabled = v;
        }
        if let Some(v) = raw.server_split.mode {
            self.server_split.mode = v;
        }
        if let Some(v) = raw.server_split.endpoint_env {
            self.server_split.endpoint_env = v;
        }
        if let Some(v) = raw.server_split.manifest_output {
            self.server_split.manifest_output = v;
        }
        if let Some(v) = raw.server_split.targets {
            self.server_split.targets = v;
        }
        if let Some(v) = raw.server_split.allow_dev_fallback {
            self.server_split.allow_dev_fallback = v;
        }
        if let Some(v) = raw.virtualize.enabled {
            self.virtualize.enabled = v;
        }
        if let Some(v) = raw.virtualize.targets {
            self.virtualize.targets = v;
        }
        if let Some(v) = raw.virtualize.encrypt_bytecode {
            self.virtualize.encrypt_bytecode = v;
        }
        if let Some(v) = raw.virtualize.encrypt_immediates {
            self.virtualize.encrypt_immediates = v;
        }
        if let Some(v) = raw.virtualize.integrity_check {
            self.virtualize.integrity_check = v;
        }
        if let Some(v) = raw.virtualize.obfuscate_interpreter {
            self.virtualize.obfuscate_interpreter = v;
        }
        if let Some(v) = raw.virtualize.anti_debug_hook {
            self.virtualize.anti_debug_hook = v;
        }
        if let Some(v) = raw.virtualize.max_stack_depth {
            self.virtualize.max_stack_depth = v.clamp(16, 512);
        }
        if let Some(v) = raw.virtualize.max_locals {
            self.virtualize.max_locals = v.clamp(16, 255);
        }
        if let Some(v) = raw.virtualize.strict {
            self.virtualize.strict = v;
        }
        if let Some(v) = raw.mapping.emit {
            self.mapping.emit = v;
        }
        if let Some(v) = raw.mapping.output {
            self.mapping.output = v;
        }
        if let Some(v) = raw.mapping.apply_mapping {
            self.mapping.apply_mapping = Some(v);
        }
        if let Some(v) = raw.build.strip_debug {
            self.build.strip_debug = v;
        }
        if let Some(v) = raw.build.lto {
            self.build.lto = v;
        }
        if let Some(v) = raw.build.codegen_units {
            self.build.codegen_units = Some(v);
        }
        if let Some(v) = raw.build.cargo_jobs {
            self.build.cargo_jobs = Some(v);
        }
        if let Some(v) = raw.budget.max_expansion_pct {
            self.budget.max_expansion_pct = Some(v);
        }
        if let Some(v) = raw.budget.on_exceed {
            self.budget.on_exceed = v;
        }
        if let Some(v) = raw.budget.max_flattened_fns_per_file {
            self.budget.max_flattened_fns_per_file = Some(v);
        }
        if let Some(v) = raw.budget.max_nested_flattens_per_fn {
            self.budget.max_nested_flattens_per_fn = v;
        }
        if let Some(v) = raw.budget.min_cf_stmts {
            self.budget.min_cf_stmts = v.max(1);
        }
        if let Some(v) = raw.budget.max_dead_code_per_file {
            self.budget.max_dead_code_per_file = Some(v);
        }
        if let Some(v) = raw.budget.min_dead_code_stmts {
            self.budget.min_dead_code_stmts = v.max(1);
        }
        if let Some(v) = raw.budget.max_numeric_per_file {
            self.budget.max_numeric_per_file = Some(v);
        }
        if let Some(v) = raw.artifacts.scan_enabled {
            self.artifacts.scan_enabled = v;
        }
        if let Some(v) = raw.artifacts.fail_on_secrets {
            self.artifacts.fail_on_secrets = v;
        }
        if let Some(v) = raw.artifacts.strip_non_public_docs {
            self.artifacts.strip_non_public_docs = v;
        }
        if let Some(v) = raw.artifacts.strip_tests_in_output {
            self.artifacts.strip_tests_in_output = v;
        }
        if let Some(v) = raw.artifacts.public_allowlist {
            self.artifacts.public_allowlist = v;
        }
        if let Some(v) = raw.artifacts.dist_dir {
            self.artifacts.dist_dir = Some(v);
        }
        if let Some(v) = raw.artifacts.private_artifacts_dir {
            self.artifacts.private_artifacts_dir = Some(v);
        }
        if let Some(v) = raw.artifacts.allow_unparseable_binaries {
            self.artifacts.allow_unparseable_binaries = v;
        }
        if let Some(v) = raw.artifacts.baseline_path {
            self.artifacts.baseline_path = Some(v);
        }
        if let Some(v) = raw.artifacts.secret_ignore_paths {
            self.artifacts.secret_ignore_paths = v;
        }
        self.module = raw.module;
    }

    fn apply_cli(&mut self, cli: &CliOverrides) {
        if let Some(seed) = cli.seed {
            self.general.seed = seed;
        }
        for ex in &cli.exclude {
            if !self.general.exclude.contains(ex) {
                self.general.exclude.push(ex.clone());
            }
        }
        if cli.no_rename {
            self.rename.enabled = false;
        }
        if let Some(scope) = cli.rename_scope {
            self.rename.scope = scope;
        }
        if let Some(style) = cli.name_style {
            self.rename.style = style;
        }
        if let Some(ref pfx) = cli.name_prefix {
            self.rename.prefix = pfx.clone();
        }
        if let Some(stealth) = cli.stealth_names {
            self.rename.stealth_names = stealth;
        }
        if cli.no_numeric {
            self.numeric.enabled = false;
        }
        if cli.no_strings {
            self.strings.enabled = false;
        }
        if cli.no_string_cache {
            self.strings.cache_strings = false;
        }
        if let Some(macro_str) = cli.macro_strings {
            self.strings.macro_strings = macro_str;
        }
        if let Some(split) = cli.split_strings {
            self.strings.split_chunks = split;
        }
        if let Some(cf) = cli.enable_control_flow {
            self.control_flow.enabled = cf;
        }
        if let Some(max_fn) = cli.max_fn_size {
            self.control_flow.max_fn_size = max_fn;
        }
        if let Some(dc) = cli.enable_dead_code {
            self.dead_code.enabled = dc;
        }
        if let Some(decoys) = cli.anti_llm_decoys {
            self.dead_code.anti_llm_decoys = decoys;
        }
        if let Some(sh) = cli.enable_runtime_shield {
            self.runtime_shield.enabled = sh;
            self.runtime_shield.anti_debug_guard = sh;
        }
        if cli.no_shield_coupling {
            self.runtime_shield.key_coupling = false;
        }
        if let Some(strip_io) = cli.strip_stdio {
            if strip_io {
                self.runtime_shield.enabled = true;
            }
            self.runtime_shield.strip_stdio_macros = strip_io;
        }
        if let Some(strip_tel) = cli.strip_telemetry {
            if strip_tel {
                self.runtime_shield.enabled = true;
            }
            self.runtime_shield.strip_telemetry_macros = strip_tel;
        }
        if let Some(srv) = cli.enable_server_split {
            self.server_split.enabled = srv;
        }
        if let Some(vm) = cli.enable_virtualize {
            self.virtualize.enabled = vm;
            self.virtualize.suppressed = !vm;
        }
        if let Some(strip) = cli.strip_debug {
            self.build.strip_debug = strip;
        }
        if let Some(lto) = cli.lto {
            self.build.lto = lto;
        }
        if let Some(jobs) = cli.cargo_jobs {
            self.build.cargo_jobs = Some(jobs);
        }
        if let Some(max_exp) = cli.max_expansion_pct {
            self.budget.max_expansion_pct = Some(max_exp);
        }
        if let Some(action) = cli.budget_action {
            self.budget.on_exceed = action;
        }
        if let Some(keep_docs) = cli.keep_docs {
            self.general.keep_docs = keep_docs;
        }
        if let Some(ref map_out) = cli.mapping_output {
            self.mapping.output = map_out.clone();
        }
        if let Some(ref apply_map) = cli.apply_mapping {
            self.mapping.apply_mapping = Some(apply_map.clone());
        }
        if let Some(ref dist_dir) = cli.dist_dir {
            self.artifacts.dist_dir = Some(dist_dir.clone());
        }
        if let Some(strip_docs) = cli.strip_non_public_docs {
            self.artifacts.strip_non_public_docs = strip_docs;
        }
        if let Some(strip_tests) = cli.strip_tests_in_output {
            self.artifacts.strip_tests_in_output = strip_tests;
        }
        if let Some(fail_secrets) = cli.fail_on_secrets {
            self.artifacts.fail_on_secrets = fail_secrets;
        }
    }

    /// Resolves an [`ObfConfig`] from optional TOML source text layered with CLI overrides.
    pub fn resolve(toml_str: Option<&str>, cli: &CliOverrides) -> Result<Self, ConfigError> {
        let raw: RawObfConfig = match toml_str {
            Some(s) => toml::from_str(s)?,
            None => RawObfConfig::default(),
        };

        // Validate paths originating from untrusted TOML: reject `..`, absolute paths, and trivial `.` / root paths.
        let toml_paths: [(&'static str, Option<&str>); 6] = [
            ("mapping.output", raw.mapping.output.as_deref()),
            (
                "mapping.apply_mapping",
                raw.mapping.apply_mapping.as_deref(),
            ),
            (
                "server_split.manifest_output",
                raw.server_split.manifest_output.as_deref(),
            ),
            ("artifacts.dist_dir", raw.artifacts.dist_dir.as_deref()),
            (
                "artifacts.private_artifacts_dir",
                raw.artifacts.private_artifacts_dir.as_deref(),
            ),
            (
                "artifacts.baseline_path",
                raw.artifacts.baseline_path.as_deref(),
            ),
        ];
        for (field, maybe_path) in toml_paths {
            if let Some(p) = maybe_path {
                Self::validate_path(p, true)?;
                Self::validate_non_trivial_path(field, p)?;
            }
        }
        if let Some(ref ignore_paths) = raw.artifacts.secret_ignore_paths {
            for p in ignore_paths {
                Self::validate_path(p, true)?;
            }
        }

        let base_level = cli.level.or(raw.general.level).unwrap_or(LevelPreset::Low);

        let initial_seed = cli.seed.or(raw.general.seed);
        let mut cfg = Self::from_preset(base_level, initial_seed);
        cfg.applied_raw = raw.clone();
        cfg.apply_raw(raw);
        cfg.append_cli_module_rules(cli);
        cfg.apply_cli(cli);
        cfg.applied_cli = cli.clone();

        // Validate all resolved paths against parent-directory traversal (`..`) and trivial `.` / root paths.
        let resolved_paths: [(&'static str, Option<&str>); 6] = [
            ("mapping.output", Some(cfg.mapping.output.as_str())),
            (
                "mapping.apply_mapping",
                cfg.mapping.apply_mapping.as_deref(),
            ),
            (
                "server_split.manifest_output",
                Some(cfg.server_split.manifest_output.as_str()),
            ),
            ("artifacts.dist_dir", cfg.artifacts.dist_dir.as_deref()),
            (
                "artifacts.private_artifacts_dir",
                cfg.artifacts.private_artifacts_dir.as_deref(),
            ),
            (
                "artifacts.baseline_path",
                cfg.artifacts.baseline_path.as_deref(),
            ),
        ];
        for (field, maybe_path) in resolved_paths {
            if let Some(out_path) = maybe_path {
                Self::validate_path(out_path, false)?;
                Self::validate_non_trivial_path(field, out_path)?;
            }
        }
        for p in &cfg.artifacts.secret_ignore_paths {
            Self::validate_path(p, false)?;
        }

        // Validate glob patterns and module rules upfront
        for pat in &cfg.general.exclude {
            Pattern::new(pat).map_err(|e| ConfigError::Glob(pat.clone(), e.to_string()))?;
        }
        for m in &cfg.module {
            let has_pat = m.pattern.as_deref().is_some_and(|p| !p.trim().is_empty());
            let has_crate = m
                .crate_name
                .as_deref()
                .is_some_and(|c| !c.trim().is_empty());
            if !has_pat && !has_crate {
                return Err(ConfigError::InvalidValue(
                    "module",
                    "each [[module]] rule must specify a non-empty `pattern` or `crate`"
                        .to_string(),
                ));
            }
            if let Some(ref pat) = m.pattern {
                Pattern::new(pat).map_err(|e| ConfigError::Glob(pat.clone(), e.to_string()))?;
            }
        }
        if let Some(max_exp) = cfg.budget.max_expansion_pct {
            if max_exp < 100 {
                return Err(ConfigError::InvalidValue(
                    "budget.max_expansion_pct",
                    format!("'{max_exp}' must be >= 100 (100% = 1.0x original lines)"),
                ));
            }
        }
        if let Some(jobs) = cfg.build.cargo_jobs {
            if jobs == 0 {
                return Err(ConfigError::InvalidValue(
                    "build.cargo_jobs",
                    "'0' is invalid; specify >= 1".to_string(),
                ));
            }
        }
        if let Some(cu) = cfg.build.codegen_units {
            if cu == 0 {
                return Err(ConfigError::InvalidValue(
                    "build.codegen_units",
                    "'0' is invalid; specify >= 1".to_string(),
                ));
            }
        }
        for pat in &cfg.artifacts.secret_ignore_paths {
            Pattern::new(pat).map_err(|e| ConfigError::Glob(pat.clone(), e.to_string()))?;
        }
        for pat in &cfg.artifacts.public_allowlist {
            Pattern::new(pat).map_err(|e| ConfigError::Glob(pat.clone(), e.to_string()))?;
        }

        // Validate rename prefix & dictionary entries so invalid identifiers fail fast.
        if !cfg.rename.prefix.is_empty() && !Self::is_valid_ident_prefix(&cfg.rename.prefix) {
            return Err(ConfigError::InvalidValue(
                "rename.prefix",
                format!(
                    "'{}' must start with ASCII letter or '_', contain only ASCII alphanumerics or '_', and not be '_' or a Rust keyword",
                    cfg.rename.prefix
                ),
            ));
        }
        for word in &cfg.rename.dictionary {
            if !Self::is_valid_ident_prefix(word) {
                return Err(ConfigError::InvalidValue(
                    "rename.dictionary",
                    format!(
                        "'{word}' must be a non-empty valid ASCII identifier segment and not '_' or a Rust keyword"
                    ),
                ));
            }
        }

        Ok(cfg)
    }

    fn is_rust_keyword(s: &str) -> bool {
        matches!(
            s,
            "_" | "as"
                | "async"
                | "await"
                | "break"
                | "const"
                | "continue"
                | "crate"
                | "dyn"
                | "else"
                | "enum"
                | "extern"
                | "false"
                | "fn"
                | "for"
                | "if"
                | "impl"
                | "in"
                | "let"
                | "loop"
                | "match"
                | "mod"
                | "move"
                | "mut"
                | "pub"
                | "ref"
                | "return"
                | "self"
                | "Self"
                | "static"
                | "struct"
                | "super"
                | "trait"
                | "true"
                | "type"
                | "unsafe"
                | "use"
                | "where"
                | "while"
                | "abstract"
                | "become"
                | "box"
                | "do"
                | "final"
                | "gen"
                | "macro"
                | "override"
                | "priv"
                | "try"
                | "typeof"
                | "unsized"
                | "virtual"
                | "yield"
        )
    }

    fn is_valid_ident_prefix(s: &str) -> bool {
        if Self::is_rust_keyword(s) {
            return false;
        }
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        (first.is_ascii_alphabetic() || first == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    }

    fn normalize_rel_path(path: &str) -> String {
        let mut norm = path.replace('\\', "/");
        while let Some(stripped) = norm.strip_prefix("./") {
            norm = stripped.to_string();
        }
        norm
    }

    fn is_crate_root_build_script(norm: &str) -> bool {
        norm == "build.rs"
            || (!norm.starts_with("src/") && !norm.contains("/src/") && norm.ends_with("/build.rs"))
    }

    fn validate_path(path_str: &str, reject_absolute: bool) -> Result<(), ConfigError> {
        let p = Path::new(path_str);
        for comp in p.components() {
            match comp {
                std::path::Component::ParentDir => {
                    return Err(ConfigError::PathTraversal(path_str.to_string()));
                }
                std::path::Component::RootDir | std::path::Component::Prefix(_)
                    if reject_absolute =>
                {
                    return Err(ConfigError::AbsolutePath(path_str.to_string()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Rejects non-empty artifact/output paths that resolve to `.` or filesystem root (zero normal components),
    /// because downstream staging uses directory-replacement swaps that would overwrite the parent/input root.
    fn validate_non_trivial_path(field: &'static str, path_str: &str) -> Result<(), ConfigError> {
        let trimmed = path_str.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let has_normal = Path::new(trimmed)
            .components()
            .any(|c| matches!(c, std::path::Component::Normal(_)));
        if !has_normal {
            return Err(ConfigError::InvalidValue(
                field,
                format!("'{path_str}' must name a specific file or subdirectory, not '.' or root"),
            ));
        }
        Ok(())
    }

    /// Loads an optional TOML config file from `path` and merges CLI `cli` overrides on top.
    pub fn from_file_and_cli(path: Option<&Path>, cli: &CliOverrides) -> Result<Self, ConfigError> {
        let toml_content = match path {
            Some(p) => Some(std::fs::read_to_string(p)?),
            None => None,
        };
        Self::resolve(toml_content.as_deref(), cli)
    }

    /// Returns `true` if `rel_path` matches any exclusion glob or is a crate root `build.rs`.
    pub fn is_path_excluded(&self, rel_path: &str) -> bool {
        let normalized = Self::normalize_rel_path(rel_path);
        if Self::is_crate_root_build_script(&normalized) {
            return true;
        }
        for pat_str in &self.general.exclude {
            let pat_norm = Self::normalize_rel_path(pat_str);
            if let Ok(pat) = Pattern::new(&pat_norm) {
                if pat.matches(&normalized) {
                    return true;
                }
            }
        }
        false
    }

    fn parse_cli_target_spec(spec: &str) -> (Option<String>, Option<String>) {
        let trimmed = spec.trim();
        if let Some(crate_name) = trimmed.strip_prefix("crate:") {
            (None, Some(crate_name.trim().to_string()))
        } else {
            (Some(trimmed.to_string()), None)
        }
    }

    fn append_cli_module_rules(&mut self, cli: &CliOverrides) {
        for spec in &cli.light {
            let (pattern, crate_name) = Self::parse_cli_target_spec(spec);
            self.module.push(ModuleRuleConfig {
                pattern,
                crate_name,
                rename: Some(true),
                obfuscate_modules: Some(true),
                numeric: Some(false),
                strings: Some(false),
                control_flow: Some(false),
                dead_code: Some(false),
                runtime_shield: Some(false),
                ..Default::default()
            });
        }
        for spec in &cli.protect {
            let (pattern, crate_name) = Self::parse_cli_target_spec(spec);
            self.module.push(ModuleRuleConfig {
                pattern,
                crate_name,
                level: Some(LevelPreset::High),
                ..Default::default()
            });
        }
    }

    fn module_rule_matches(
        rule: &ModuleRuleConfig,
        norm_path: &str,
        crate_name: Option<&str>,
    ) -> bool {
        if let Some(ref target_crate) = rule.crate_name {
            if crate_name != Some(target_crate.trim()) {
                return false;
            }
        }
        if let Some(ref pat_str) = rule.pattern {
            let pat_norm = Self::normalize_rel_path(pat_str);
            let Ok(pat) = Pattern::new(&pat_norm) else {
                return false;
            };
            if !pat.matches(norm_path) {
                return false;
            }
        }
        rule.crate_name.is_some() || rule.pattern.is_some()
    }

    /// Return a cloned `ObfConfig` with any matching `[[module]]` hierarchical rules applied
    /// (matched by file path and/or crate name), then re-applying `CliOverrides` so precedence
    /// satisfies `CLI pass flags > CLI --protect/--light > TOML [[module]] > TOML global > Preset`.
    pub fn for_file(&self, rel_path: &str) -> Self {
        self.for_file_in_crate(rel_path, None)
    }

    /// Return a cloned `ObfConfig` with any matching `[[module]]` hierarchical rules applied
    /// for `(rel_path, crate_name)`.
    pub fn for_file_in_crate(&self, rel_path: &str, crate_name: Option<&str>) -> Self {
        let normalized = Self::normalize_rel_path(rel_path);

        let mut derived = self.clone();
        let mut matched_any = false;
        for rule in &self.module {
            if Self::module_rule_matches(rule, &normalized, crate_name) {
                matched_any = true;
                if let Some(lvl) = rule.level {
                    let preset_cfg = Self::from_preset(lvl, Some(derived.general.seed));
                    derived.general.level = lvl;
                    derived.general.keep_docs = self
                        .applied_raw
                        .general
                        .keep_docs
                        .unwrap_or(preset_cfg.general.keep_docs);
                    // Apply full pass sub-options from the target preset, then re-apply
                    // explicit global TOML tuning (without global `enabled` toggles so
                    // `[[module]] level` keeps precedence over global TOML pass enablement).
                    derived.rename.enabled = preset_cfg.rename.enabled;
                    derived.rename.scope = preset_cfg.rename.scope;
                    derived.rename.stealth_names = preset_cfg.rename.stealth_names;
                    derived.rename.obfuscate_modules = preset_cfg.rename.obfuscate_modules;

                    derived.numeric = preset_cfg.numeric;
                    derived.strings = preset_cfg.strings;
                    derived.control_flow = preset_cfg.control_flow;
                    derived.dead_code = preset_cfg.dead_code;
                    derived.runtime_shield = preset_cfg.runtime_shield;
                    derived.budget = preset_cfg.budget;

                    derived.server_split.enabled = preset_cfg.server_split.enabled;
                    derived.virtualize.enabled = preset_cfg.virtualize.enabled;
                    derived.virtualize.suppressed = false;
                    derived.virtualize.obfuscate_interpreter =
                        preset_cfg.virtualize.obfuscate_interpreter;
                    derived.virtualize.anti_debug_hook = preset_cfg.virtualize.anti_debug_hook;

                    derived.reapply_raw_tuning(&self.applied_raw);
                }
                if let Some(v) = rule.rename {
                    derived.rename.enabled = v;
                }
                if let Some(v) = rule.obfuscate_modules {
                    derived.rename.obfuscate_modules = v;
                }
                if let Some(v) = rule.numeric {
                    derived.numeric.enabled = v;
                }
                if let Some(v) = rule.numeric_threshold_pct {
                    derived.numeric.threshold_pct = v.min(100);
                }
                if let Some(v) = rule.strings {
                    derived.strings.enabled = v;
                }
                if let Some(v) = rule.split_chunks {
                    derived.strings.split_chunks = v;
                }
                if let Some(v) = rule.control_flow {
                    derived.control_flow.enabled = v;
                }
                if let Some(v) = rule.control_flow_threshold_pct {
                    derived.control_flow.threshold_pct = v.min(100);
                }
                if let Some(v) = rule.max_fn_size {
                    derived.control_flow.max_fn_size = v;
                }
                if let Some(v) = rule.max_nesting_depth {
                    derived.control_flow.max_nesting_depth = v.clamp(1, 8);
                }
                if let Some(v) = rule.dead_code {
                    derived.dead_code.enabled = v;
                }
                if let Some(v) = rule.dead_code_threshold_pct {
                    derived.dead_code.threshold_pct = v.min(100);
                }
                if let Some(v) = rule.anti_llm_decoys {
                    derived.dead_code.anti_llm_decoys = v;
                }
                if let Some(v) = rule.runtime_shield {
                    derived.runtime_shield.enabled = v;
                    derived.runtime_shield.anti_debug_guard = v;
                }
                if let Some(v) = rule.server_split {
                    derived.server_split.enabled = v;
                }
                if let Some(v) = rule.virtualize {
                    derived.virtualize.enabled = v;
                    derived.virtualize.suppressed = !v;
                }
            }
        }
        if matched_any {
            derived.apply_cli(&self.applied_cli);
        }
        derived
    }

    fn reapply_raw_tuning(&mut self, raw: &RawObfConfig) {
        if let Some(v) = raw.rename.scope {
            self.rename.scope = v;
        }
        if let Some(v) = raw.rename.stealth_names {
            self.rename.stealth_names = v;
        }
        if let Some(v) = raw.rename.obfuscate_modules {
            self.rename.obfuscate_modules = v;
        }
        if let Some(v) = raw.numeric.mba_depth {
            self.numeric.mba_depth = v.clamp(1, 3);
        }
        if let Some(v) = raw.numeric.threshold_pct {
            self.numeric.threshold_pct = v.min(100);
        }
        if let Some(v) = raw.strings.algorithm {
            self.strings.algorithm = v;
        }
        if let Some(v) = raw.strings.min_length {
            self.strings.min_length = v;
        }
        if let Some(v) = raw.strings.vault_pool {
            self.strings.vault_pool = v;
        }
        if let Some(v) = raw.strings.shuffle_vault {
            self.strings.shuffle_vault = v;
        }
        if let Some(v) = raw.strings.split_chunks {
            self.strings.split_chunks = v;
        }
        if let Some(v) = raw.strings.chunk_size {
            self.strings.chunk_size = v.max(2);
        }
        if let Some(v) = raw.strings.wrapper_layers {
            self.strings.wrapper_layers = v.min(3);
        }
        if let Some(v) = raw.strings.vault_integrity_check {
            self.strings.vault_integrity_check = v;
        }
        if let Some(v) = raw.strings.cache_strings {
            self.strings.cache_strings = v;
        }
        if let Some(v) = raw.strings.macro_strings {
            self.strings.macro_strings = v;
        }
        if let Some(v) = raw.control_flow.max_fn_size {
            self.control_flow.max_fn_size = v;
        }
        if let Some(v) = raw.control_flow.use_dispatch_table {
            self.control_flow.use_dispatch_table = v;
        }
        if let Some(v) = raw.control_flow.threshold_pct {
            self.control_flow.threshold_pct = v.min(100);
        }
        if let Some(v) = raw.control_flow.max_nesting_depth {
            self.control_flow.max_nesting_depth = v.clamp(1, 8);
        }
        if let Some(v) = raw.dead_code.threshold_pct {
            self.dead_code.threshold_pct = v.min(100);
        }
        if let Some(v) = raw.dead_code.anti_llm_decoys {
            self.dead_code.anti_llm_decoys = v;
        }
        if let Some(v) = raw.runtime_shield.strip_stdio_macros {
            self.runtime_shield.strip_stdio_macros = v;
        }
        if let Some(v) = raw.runtime_shield.anti_debug_guard {
            self.runtime_shield.anti_debug_guard = v;
        }
        if let Some(v) = raw.runtime_shield.key_coupling {
            self.runtime_shield.key_coupling = v;
        }
        if let Some(v) = raw.runtime_shield.timing_check {
            self.runtime_shield.timing_check = v;
        }
        if let Some(v) = raw.runtime_shield.strip_telemetry_macros {
            self.runtime_shield.strip_telemetry_macros = v;
        }
        if let Some(v) = raw.virtualize.encrypt_bytecode {
            self.virtualize.encrypt_bytecode = v;
        }
        if let Some(v) = raw.virtualize.encrypt_immediates {
            self.virtualize.encrypt_immediates = v;
        }
        if let Some(v) = raw.virtualize.integrity_check {
            self.virtualize.integrity_check = v;
        }
        if let Some(v) = raw.virtualize.obfuscate_interpreter {
            self.virtualize.obfuscate_interpreter = v;
        }
        if let Some(v) = raw.virtualize.anti_debug_hook {
            self.virtualize.anti_debug_hook = v;
        }
        if let Some(v) = raw.virtualize.max_stack_depth {
            self.virtualize.max_stack_depth = v.clamp(16, 512);
        }
        if let Some(v) = raw.virtualize.max_locals {
            self.virtualize.max_locals = v.clamp(16, 255);
        }
        if let Some(v) = raw.virtualize.strict {
            self.virtualize.strict = v;
        }
        if let Some(v) = raw.budget.max_expansion_pct {
            self.budget.max_expansion_pct = Some(v);
        }
        if let Some(v) = raw.budget.on_exceed {
            self.budget.on_exceed = v;
        }
        if let Some(v) = raw.budget.max_flattened_fns_per_file {
            self.budget.max_flattened_fns_per_file = Some(v);
        }
        if let Some(v) = raw.budget.max_nested_flattens_per_fn {
            self.budget.max_nested_flattens_per_fn = v;
        }
        if let Some(v) = raw.budget.min_cf_stmts {
            self.budget.min_cf_stmts = v.max(1);
        }
        if let Some(v) = raw.budget.max_dead_code_per_file {
            self.budget.max_dead_code_per_file = Some(v);
        }
        if let Some(v) = raw.budget.min_dead_code_stmts {
            self.budget.min_dead_code_stmts = v.max(1);
        }
        if let Some(v) = raw.budget.max_numeric_per_file {
            self.budget.max_numeric_per_file = Some(v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_strip_stdio_false_does_not_enable_runtime_shield() {
        let mut cli = CliOverrides {
            level: Some(LevelPreset::Low),
            strip_stdio: Some(false),
            ..Default::default()
        };
        let cfg = ObfConfig::resolve(None, &cli).unwrap();
        assert!(!cfg.runtime_shield.enabled);
        assert!(!cfg.runtime_shield.strip_stdio_macros);

        cli.strip_stdio = Some(true);
        let cfg_enabled = ObfConfig::resolve(None, &cli).unwrap();
        assert!(cfg_enabled.runtime_shield.enabled);
        assert!(cfg_enabled.runtime_shield.strip_stdio_macros);
    }

    #[test]
    fn test_resolve_rejects_parent_dir_in_artifact_dirs() {
        let cli = CliOverrides {
            dist_dir: Some("../escape-dist".to_string()),
            ..Default::default()
        };
        let err = ObfConfig::resolve(None, &cli).unwrap_err();
        assert!(matches!(err, ConfigError::PathTraversal(_)));

        let toml_dist = r#"
[artifacts]
dist_dir = "out/../escape"
"#;
        let err = ObfConfig::resolve(Some(toml_dist), &CliOverrides::default()).unwrap_err();
        assert!(matches!(err, ConfigError::PathTraversal(_)));

        let toml_private = r#"
[artifacts]
private_artifacts_dir = "../private-escape"
"#;
        let err = ObfConfig::resolve(Some(toml_private), &CliOverrides::default()).unwrap_err();
        assert!(matches!(err, ConfigError::PathTraversal(_)));

        for bad in [".", "./", "./.", "/"] {
            let cli_dot = CliOverrides {
                dist_dir: Some(bad.to_string()),
                ..Default::default()
            };
            let err = ObfConfig::resolve(None, &cli_dot).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidValue("artifacts.dist_dir", _)),
                "expected InvalidValue for CLI dist_dir={bad:?}, got {err:?}"
            );
        }

        for toml_bad in [
            "[artifacts]\ndist_dir = \".\"\n",
            "[artifacts]\ndist_dir = \"./\"\n",
            "[artifacts]\nprivate_artifacts_dir = \".\"\n",
            "[mapping]\noutput = \".\"\n",
        ] {
            let err = ObfConfig::resolve(Some(toml_bad), &CliOverrides::default()).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidValue(_, _)),
                "expected InvalidValue for TOML:\n{toml_bad}\ngot {err:?}"
            );
        }
    }

    #[test]
    fn test_resolve_rejects_unknown_fields_in_toml() {
        let toml_bad = r#"
[artifacts]
fail_on_secret = true
"#;
        let err = ObfConfig::resolve(Some(toml_bad), &CliOverrides::default()).unwrap_err();
        assert!(matches!(err, ConfigError::Toml(_)));

        let toml_bad_module = r#"
[[module]]
pattern = "src/*.rs"
unknown_flag = true
"#;
        let err = ObfConfig::resolve(Some(toml_bad_module), &CliOverrides::default()).unwrap_err();
        assert!(matches!(err, ConfigError::Toml(_)));
    }

    #[test]
    fn test_resolve_rejects_absolute_paths_from_toml() {
        let toml_abs = r#"
[mapping]
output = "/etc/obf-mapping.json"
"#;
        let err = ObfConfig::resolve(Some(toml_abs), &CliOverrides::default()).unwrap_err();
        assert!(matches!(err, ConfigError::AbsolutePath(_)));

        let toml_abs_baseline = r#"
[artifacts]
baseline_path = "/tmp/baseline.json"
"#;
        let err =
            ObfConfig::resolve(Some(toml_abs_baseline), &CliOverrides::default()).unwrap_err();
        assert!(matches!(err, ConfigError::AbsolutePath(_)));
    }

    #[test]
    fn test_for_file_applies_full_preset_suboptions_and_respects_cli_precedence() {
        let toml_cfg = r#"
[general]
level = "low"

[[module]]
pattern = "src/core/*"
level = "high"
virtualize = true
"#;
        let cli = CliOverrides {
            enable_virtualize: Some(false), // --no-vm must override [[module]] virtualize = true
            enable_control_flow: Some(false),
            ..Default::default()
        };
        let cfg = ObfConfig::resolve(Some(toml_cfg), &cli).unwrap();
        let core_cfg = cfg.for_file("src/core/engine.rs");

        // Full High sub-options must be applied (not just `.enabled`)
        assert!(core_cfg.numeric.enabled);
        assert_eq!(core_cfg.numeric.mba_depth, 2);
        assert!(core_cfg.strings.enabled);
        assert!(core_cfg.strings.split_chunks);
        assert!(core_cfg.strings.vault_integrity_check);
        assert!(core_cfg.runtime_shield.enabled);
        assert!(core_cfg.runtime_shield.anti_debug_guard);
        assert!(core_cfg.runtime_shield.key_coupling);
        assert!(!core_cfg.server_split.enabled); // experimental: off by default in High

        // CLI overrides must win over [[module]]
        assert!(!core_cfg.virtualize.enabled);
        assert!(core_cfg.virtualize.suppressed);
        assert!(!core_cfg.control_flow.enabled);
    }

    #[test]
    fn test_string_algorithm_accepts_chacha20_and_legacy_aes256_alias() {
        let cfg1 = ObfConfig::resolve(
            Some("[strings]\nalgorithm = \"chacha20\"\n"),
            &CliOverrides::default(),
        )
        .unwrap();
        assert_eq!(
            cfg1.strings.algorithm,
            crate::types::StringAlgorithm::ChaCha20
        );

        let cfg2 = ObfConfig::resolve(
            Some("[strings]\nalgorithm = \"aes256\"\n"),
            &CliOverrides::default(),
        )
        .unwrap();
        assert_eq!(
            cfg2.strings.algorithm,
            crate::types::StringAlgorithm::ChaCha20
        );
    }

    #[test]
    fn test_custom_preset_starts_minimal_and_respects_toml_opt_in() {
        let custom = ObfConfig::from_preset(LevelPreset::Custom, Some(99));
        assert!(!custom.rename.enabled);
        assert!(!custom.rename.stealth_names);
        assert!(!custom.numeric.enabled);
        assert!(!custom.strings.enabled);
        assert!(!custom.control_flow.enabled);
        assert!(!custom.dead_code.enabled);
        assert!(!custom.runtime_shield.enabled);
        assert!(!custom.server_split.enabled);
        assert!(!custom.virtualize.enabled);

        let toml_cfg = r#"
[general]
level = "custom"

[numeric]
enabled = true
"#;
        let resolved = ObfConfig::resolve(Some(toml_cfg), &CliOverrides::default()).unwrap();
        assert!(!resolved.rename.enabled);
        assert!(resolved.numeric.enabled);
        assert!(!resolved.strings.enabled);
    }

    #[test]
    fn test_for_file_reapplies_global_rename_shield_server_split_and_virtualize_tuning() {
        let toml_cfg = r#"
[general]
level = "low"

[rename]
scope = "private"
stealth_names = false
obfuscate_modules = false

[runtime_shield]
anti_debug_guard = false

[server_split]
enabled = true

[virtualize]
encrypt_bytecode = false
encrypt_immediates = false
integrity_check = false
max_stack_depth = 128
max_locals = 32
strict = true

[[module]]
pattern = "src/core/*"
level = "high"
"#;
        let cfg = ObfConfig::resolve(Some(toml_cfg), &CliOverrides::default()).unwrap();
        let core_cfg = cfg.for_file("src/core/engine.rs");
        assert_eq!(core_cfg.rename.scope, crate::types::RenameScope::Private);
        assert!(!core_cfg.rename.stealth_names);
        assert!(!core_cfg.rename.obfuscate_modules);
        assert!(!core_cfg.runtime_shield.anti_debug_guard);
        assert!(
            !core_cfg.server_split.enabled,
            "[[module]] level = \"high\" must take precedence over global [server_split] enabled = true"
        );
        assert!(!core_cfg.virtualize.encrypt_bytecode);
        assert!(!core_cfg.virtualize.encrypt_immediates);
        assert!(!core_cfg.virtualize.integrity_check);
        assert_eq!(core_cfg.virtualize.max_stack_depth, 128);
        assert_eq!(core_cfg.virtualize.max_locals, 32);
        assert!(core_cfg.virtualize.strict);
    }

    #[test]
    fn test_for_file_module_level_overrides_global_toml_and_resets_virtualize_suppressed() {
        let toml_cfg = r#"
[general]
level = "high"

[server_split]
enabled = true

[virtualize]
enabled = true

[[module]]
pattern = "src/low/*"
level = "low"

[[module]]
pattern = "src/hot/*"
virtualize = false

[[module]]
pattern = "src/hot/critical.rs"
level = "high"
"#;
        let cfg = ObfConfig::resolve(Some(toml_cfg), &CliOverrides::default()).unwrap();

        let low_cfg = cfg.for_file("src/low/helper.rs");
        assert_eq!(low_cfg.general.level, LevelPreset::Low);
        assert!(!low_cfg.virtualize.enabled);
        assert!(!low_cfg.server_split.enabled);

        let crit_cfg = cfg.for_file("src/hot/critical.rs");
        assert_eq!(crit_cfg.general.level, LevelPreset::High);
        assert!(!crit_cfg.virtualize.enabled);
        assert!(!crit_cfg.virtualize.suppressed);
    }

    #[test]
    fn test_build_rs_exclusion_scope_and_bare_filename_glob_isolation() {
        let toml_cfg = r#"
[general]
exclude = ["types.rs"]

[[module]]
pattern = "types.rs"
control_flow = true
"#;
        let cfg = ObfConfig::resolve(Some(toml_cfg), &CliOverrides::default()).unwrap();

        // Root and workspace member build.rs are excluded; src/build.rs modules are NOT excluded.
        assert!(cfg.is_path_excluded("build.rs"));
        assert!(cfg.is_path_excluded("./build.rs"));
        assert!(cfg.is_path_excluded("crates/foo/build.rs"));
        assert!(!cfg.is_path_excluded("src/build.rs"));
        assert!(!cfg.is_path_excluded("src/commands/build.rs"));
        assert!(!cfg.is_path_excluded("crates/foo/src/build.rs"));

        // Bare filename in exclude or [[module]] matches root path only, not subdirectories.
        assert!(cfg.is_path_excluded("types.rs"));
        assert!(cfg.is_path_excluded("./types.rs"));
        assert!(!cfg.is_path_excluded("src/types.rs"));
        assert!(!cfg.is_path_excluded("src/sub/types.rs"));
        assert!(cfg.for_file("types.rs").control_flow.enabled);
        assert!(!cfg.for_file("src/sub/types.rs").control_flow.enabled);
    }

    #[test]
    fn test_rejects_underscore_and_rust_keywords_in_rename_prefix_and_dictionary() {
        for bad_prefix in ["_", "self", "fn", "match", "async", "gen"] {
            let toml_cfg = format!("[rename]\nprefix = \"{bad_prefix}\"\n");
            let err = ObfConfig::resolve(Some(&toml_cfg), &CliOverrides::default()).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidValue("rename.prefix", _)),
                "expected InvalidValue for rename.prefix = {bad_prefix}"
            );
        }

        for bad_word in ["_", "fn", "match", "Self", "await"] {
            let toml_cfg = format!("[rename]\ndictionary = [\"alpha\", \"{bad_word}\"]\n");
            let err = ObfConfig::resolve(Some(&toml_cfg), &CliOverrides::default()).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidValue("rename.dictionary", _)),
                "expected InvalidValue for rename.dictionary entry = {bad_word}"
            );
        }

        let valid_toml = "[rename]\nprefix = \"_obf_\"\ndictionary = [\"alpha\", \"bravo\"]\n";
        assert!(ObfConfig::resolve(Some(valid_toml), &CliOverrides::default()).is_ok());
    }
}
