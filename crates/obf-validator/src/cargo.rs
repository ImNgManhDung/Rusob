use crate::error::ValidatorError;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CargoDiagnosticTargets {
    pub packages: Vec<String>,
    pub files: Vec<String>,
}

/// Extracts the Cargo package name from Cargo Package ID Spec v1 or v2 strings:
/// - v1: `my-crate 0.1.0 (path+file:///...)`
/// - v2 `#name@version`: `path+file:///.../my-crate#my-crate@0.1.0`
/// - v2 `#name`: `path+file:///.../my-crate#my-crate`
/// - v2 `#version`: `path+file:///.../my-crate#0.1.0`
pub(crate) fn extract_package_name_from_pkg_id(pkg_id: &str) -> Option<String> {
    let trimmed = pkg_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    // v1 format contains spaces: `<name> <version> (<source>)`
    if let Some((first, _)) = trimmed.split_once(' ') {
        if !first.is_empty() && !first.contains("://") && !first.contains('#') {
            return Some(first.to_string());
        }
    }
    // v2 format: `<url>#<name>@<version>`, `<url>#<name>`, or `<url>#<version>`
    if let Some((base, frag)) = trimmed.split_once('#') {
        if !frag.is_empty() {
            if let Some((name, _ver)) = frag.split_once('@') {
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            } else if !frag.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                return Some(frag.to_string());
            }
        }
        // Fallback for `#0.1.0` (version-only fragment): package name is last path segment of `base`.
        let clean_base = base.trim_end_matches('/');
        if let Some((_, last_seg)) = clean_base.rsplit_once('/') {
            if !last_seg.is_empty() {
                return Some(last_seg.to_string());
            }
        }
    }
    None
}

fn normalize_diag_file_path(raw: &str) -> Option<String> {
    let norm = raw.trim().replace('\\', "/");
    if norm.is_empty() {
        return None;
    }
    // Ignore external Cargo registry/git source paths outside the target workspace.
    if norm.contains("/.cargo/registry/") || norm.contains("/.cargo/git/") {
        return None;
    }
    let stripped = norm.strip_prefix("./").unwrap_or(&norm);
    Some(stripped.to_string())
}

fn parse_text_failed_packages(stderr: &str, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    const MARKER: &str = "could not compile `";
    for line in stderr.lines() {
        if let Some(idx) = line.find(MARKER) {
            let rest = &line[idx + MARKER.len()..];
            if let Some(end) = rest.find('`') {
                let pkg = rest[..end].trim();
                if !pkg.is_empty() && seen.insert(pkg.to_string()) {
                    out.push(pkg.to_string());
                }
            }
        }
    }
}

/// Parses structured Cargo `--message-format=json-render-diagnostics` stdout to extract
/// failing package names and primary error file paths (`level == "error"` and `is_primary == true`).
/// Falls back to text `could not compile \`<pkg>\`` extraction on stderr only when JSON yields
/// no packages (e.g., manifest or pre-rustc Cargo errors).
#[cfg(test)]
pub(crate) fn parse_cargo_json_diagnostics(
    stdout: &str,
    stderr_fallback: &str,
) -> CargoDiagnosticTargets {
    parse_cargo_json_diagnostics_with_rendered(stdout, stderr_fallback).0
}

fn parse_cargo_json_diagnostics_with_rendered(
    stdout: &str,
    stderr_fallback: &str,
) -> (CargoDiagnosticTargets, String) {
    let mut packages = Vec::new();
    let mut seen_pkgs = HashSet::new();
    let mut files = Vec::new();
    let mut seen_files = HashSet::new();
    let mut rendered_errors = String::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if val.get("reason").and_then(|v| v.as_str()) != Some("compiler-message") {
            continue;
        }
        let Some(msg) = val.get("message") else {
            continue;
        };
        if msg.get("level").and_then(|v| v.as_str()) != Some("error") {
            continue;
        }

        if let Some(rendered) = msg.get("rendered").and_then(|v| v.as_str()) {
            if !rendered.is_empty() {
                rendered_errors.push_str(rendered);
                if !rendered.ends_with('\n') {
                    rendered_errors.push('\n');
                }
            }
        }

        let pkg_name = val
            .get("package_id")
            .and_then(|v| v.as_str())
            .and_then(extract_package_name_from_pkg_id)
            .or_else(|| {
                val.get("target")
                    .and_then(|t| t.get("name"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            });
        if let Some(pkg) = pkg_name {
            if seen_pkgs.insert(pkg.clone()) {
                packages.push(pkg);
            }
        }

        if let Some(spans) = msg.get("spans").and_then(|v| v.as_array()) {
            for span in spans {
                if span.get("is_primary").and_then(|v| v.as_bool()) != Some(true) {
                    continue;
                }
                if let Some(file_name) = span.get("file_name").and_then(|v| v.as_str()) {
                    if let Some(norm) = normalize_diag_file_path(file_name) {
                        if seen_files.insert(norm.clone()) {
                            files.push(norm);
                        }
                    }
                }
            }
        }
    }

    if packages.is_empty() && !stderr_fallback.is_empty() {
        parse_text_failed_packages(stderr_fallback, &mut packages, &mut seen_pkgs);
    }

    (CargoDiagnosticTargets { packages, files }, rendered_errors)
}

const DEFAULT_CARGO_TIMEOUT_SECS: u64 = 600;
const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;

fn resolve_cargo_timeout() -> Duration {
    let secs = std::env::var("RUSOB_CARGO_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_CARGO_TIMEOUT_SECS)
        .max(5);
    Duration::from_secs(secs)
}

fn read_pipe_bounded<R: std::io::Read>(mut reader: R) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < MAX_CAPTURE_BYTES {
                    let take = n.min(MAX_CAPTURE_BYTES - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if truncated {
        buf.extend_from_slice(b"\n... [output truncated at 8 MiB]\n");
    }
    buf
}

fn kill_child_process_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pgid = format!("-{}", child.id());
        let _ = Command::new("kill").args(["-KILL", &pgid]).status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn run_command_bounded_capture(
    mut cmd: Command,
    cmd_label: &str,
    timeout: Duration,
) -> Result<String, (ValidatorError, String)> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| (e.into(), String::new()))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle =
        std::thread::spawn(move || stdout_pipe.map(read_pipe_bounded).unwrap_or_default());
    let stderr_handle =
        std::thread::spawn(move || stderr_pipe.map(read_pipe_bounded).unwrap_or_default());

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    kill_child_process_tree(&mut child);
                    break Err(format!("command timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                kill_child_process_tree(&mut child);
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err((e.into(), String::new()));
            }
        }
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

    match status {
        Ok(st) if st.success() => Ok(stdout),
        Ok(_) => Err((
            ValidatorError::CargoFailed {
                cmd: cmd_label.to_string(),
                stderr,
            },
            stdout,
        )),
        Err(timeout_msg) => Err((
            ValidatorError::CargoFailed {
                cmd: cmd_label.to_string(),
                stderr: if stderr.is_empty() {
                    timeout_msg
                } else {
                    format!("{timeout_msg}\n{stderr}")
                },
            },
            stdout,
        )),
    }
}

fn run_command_bounded_with_timeout(
    cmd: Command,
    cmd_label: &str,
    timeout: Duration,
) -> Result<(), ValidatorError> {
    run_command_bounded_capture(cmd, cmd_label, timeout)
        .map(|_| ())
        .map_err(|(e, _)| e)
}

fn run_cargo_command_bounded(cmd: Command, cmd_label: &str) -> Result<(), ValidatorError> {
    run_command_bounded_with_timeout(cmd, cmd_label, resolve_cargo_timeout())
}

fn resolve_abs_project_dir(project_dir: &Path) -> Result<PathBuf, ValidatorError> {
    if project_dir.is_absolute() {
        Ok(project_dir.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(project_dir))
    }
}

fn read_workspace_rustflags(project_dir: &Path) -> Vec<String> {
    let config_path = project_dir.join(".cargo").join("config.toml");
    let Ok(text) = std::fs::read_to_string(config_path) else {
        return Vec::new();
    };
    let Ok(doc) = toml::from_str::<toml::Table>(&text) else {
        return Vec::new();
    };
    doc.get("build")
        .and_then(|b| b.get("rustflags"))
        .and_then(|r| r.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn parse_shell_words(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => {
                    if let Some(&next) = chars.peek() {
                        if matches!(next, '"' | '\\' | '$' | '`') {
                            current.push(next);
                            chars.next();
                        } else {
                            current.push('\\');
                        }
                    } else {
                        current.push('\\');
                    }
                }
                _ => current.push(ch),
            }
            continue;
        }

        match ch {
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            '\\' => {
                in_token = true;
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            c if c.is_ascii_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            c => {
                in_token = true;
                current.push(c);
            }
        }
    }

    if in_token {
        tokens.push(current);
    }
    tokens
}

fn format_shell_word(token: &str) -> String {
    if token.is_empty() {
        return "\"\"".to_string();
    }
    if token
        .chars()
        .any(|c| c.is_ascii_whitespace() || matches!(c, '"' | '\'' | '\\'))
    {
        let mut out = String::with_capacity(token.len() + 2);
        out.push('"');
        for c in token.chars() {
            if matches!(c, '"' | '\\' | '$' | '`') {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
        out
    } else {
        token.to_string()
    }
}

fn merge_global_rustflags(
    ws_flags: &[String],
    encoded: Option<&str>,
    plain: Option<&str>,
    build_env: Option<&str>,
) -> Option<String> {
    if ws_flags.is_empty() {
        return None;
    }
    let encoded = encoded.filter(|s| !s.is_empty());
    let plain = plain.filter(|s| !s.is_empty());
    let build_env = build_env.filter(|s| !s.is_empty());
    let mut merged: Vec<String> = if let Some(enc) = encoded {
        enc.split('\x1f').map(str::to_string).collect()
    } else if let Some(pl) = plain {
        parse_shell_words(pl)
    } else {
        parse_shell_words(build_env?)
    };
    merged.extend(ws_flags.iter().cloned());
    Some(merged.join("\x1f"))
}

fn merge_target_rustflags(existing: &str, ws_flags: &[String]) -> String {
    let mut tokens = parse_shell_words(existing);
    tokens.extend(ws_flags.iter().cloned());
    tokens
        .into_iter()
        .map(|t| format_shell_word(&t))
        .collect::<Vec<_>>()
        .join(" ")
}

fn build_cargo_command(project_dir: &Path, abs_project: &Path) -> Command {
    let target_dir = abs_project.join("target");
    let mut cmd = Command::new("cargo");
    cmd.current_dir(abs_project)
        .env("CARGO_TARGET_DIR", &target_dir)
        // Neutralize inherited or ancestor `.cargo/config.toml` compiler wrappers unless explicitly bypassed.
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env("CARGO_BUILD_RUSTC_WRAPPER", "")
        .env("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "");

    // If caller set RUSTFLAGS / CARGO_ENCODED_RUSTFLAGS / CARGO_BUILD_RUSTFLAGS /
    // CARGO_TARGET_*_RUSTFLAGS in env, Cargo ignores `.cargo/config.toml`; merge
    // workspace rustflags so `--tiny` `--remap-path-prefix` flags remain active.
    let ws_flags = read_workspace_rustflags(project_dir);
    if !ws_flags.is_empty() {
        let existing_encoded = std::env::var("CARGO_ENCODED_RUSTFLAGS").ok();
        let existing_plain = std::env::var("RUSTFLAGS").ok();
        let existing_build = std::env::var("CARGO_BUILD_RUSTFLAGS").ok();
        if let Some(merged) = merge_global_rustflags(
            &ws_flags,
            existing_encoded.as_deref(),
            existing_plain.as_deref(),
            existing_build.as_deref(),
        ) {
            cmd.env("CARGO_ENCODED_RUSTFLAGS", merged)
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_BUILD_RUSTFLAGS");
        } else {
            for (k, v) in std::env::vars() {
                if k.starts_with("CARGO_TARGET_") && k.ends_with("_RUSTFLAGS") && !v.is_empty() {
                    cmd.env(&k, merge_target_rustflags(&v, &ws_flags));
                }
            }
        }
    }

    cmd
}

pub fn run_cargo_validation(project_dir: &Path, run_tests: bool) -> Result<(), ValidatorError> {
    run_cargo_validation_with_jobs(project_dir, run_tests, None)
}

pub fn run_cargo_validation_with_jobs(
    project_dir: &Path,
    run_tests: bool,
    cargo_jobs: Option<usize>,
) -> Result<(), ValidatorError> {
    run_cargo_validation_for_packages(project_dir, run_tests, cargo_jobs, &[])
}

pub fn run_cargo_validation_for_packages(
    project_dir: &Path,
    run_tests: bool,
    cargo_jobs: Option<usize>,
    packages: &[String],
) -> Result<(), ValidatorError> {
    if !run_tests {
        return run_cargo_check_detailed(project_dir, cargo_jobs, packages).map_err(|(e, _)| e);
    }
    let abs_project = resolve_abs_project_dir(project_dir)?;
    let manifest = abs_project.join("Cargo.toml");

    let mut cmd = build_cargo_command(project_dir, &abs_project);
    if let Some(jobs) = cargo_jobs.filter(|&j| j > 0) {
        cmd.arg("--jobs")
            .arg(jobs.to_string())
            .env("CARGO_BUILD_JOBS", jobs.to_string());
    }
    cmd.arg("test").arg("--manifest-path").arg(&manifest);
    for pkg in packages {
        cmd.arg("-p").arg(pkg);
    }
    run_cargo_command_bounded(cmd, "cargo test")
}

/// Runs `cargo check --message-format=json-render-diagnostics` (optionally scoped to `packages`)
/// and returns structured failing packages and primary error file paths on failure.
pub(crate) fn run_cargo_check_detailed(
    project_dir: &Path,
    cargo_jobs: Option<usize>,
    packages: &[String],
) -> Result<(), (ValidatorError, CargoDiagnosticTargets)> {
    let abs_project =
        resolve_abs_project_dir(project_dir).map_err(|e| (e, CargoDiagnosticTargets::default()))?;
    let manifest = abs_project.join("Cargo.toml");

    let mut cmd = build_cargo_command(project_dir, &abs_project);
    if let Some(jobs) = cargo_jobs.filter(|&j| j > 0) {
        cmd.arg("--jobs")
            .arg(jobs.to_string())
            .env("CARGO_BUILD_JOBS", jobs.to_string());
    }
    cmd.arg("check")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--message-format=json");
    for pkg in packages {
        cmd.arg("-p").arg(pkg);
    }
    let cmd_label = if packages.is_empty() {
        "cargo check".to_string()
    } else {
        format!("cargo check -p {}", packages.join(" -p "))
    };
    run_command_bounded_capture(cmd, &cmd_label, resolve_cargo_timeout())
        .map(|_| ())
        .map_err(|(mut err, stdout)| {
            let stderr_text = match &err {
                ValidatorError::CargoFailed { stderr, .. } => stderr.as_str(),
                _ => "",
            };
            let (diag, rendered_errors) =
                parse_cargo_json_diagnostics_with_rendered(&stdout, stderr_text);
            if !rendered_errors.is_empty() {
                if let ValidatorError::CargoFailed { stderr, .. } = &mut err {
                    if !stderr.is_empty() && !stderr.ends_with('\n') {
                        stderr.push('\n');
                    }
                    stderr.push_str(&rendered_errors);
                }
            }
            (err, diag)
        })
}

pub fn run_cargo_release_build(project_dir: &Path) -> Result<PathBuf, ValidatorError> {
    run_cargo_release_build_with_jobs(project_dir, None)
}

pub fn run_cargo_release_build_with_jobs(
    project_dir: &Path,
    cargo_jobs: Option<usize>,
) -> Result<PathBuf, ValidatorError> {
    let abs_project = resolve_abs_project_dir(project_dir)?;
    let manifest = abs_project.join("Cargo.toml");
    let target_dir = abs_project.join("target");
    let mut cmd = build_cargo_command(project_dir, &abs_project);
    if let Some(jobs) = cargo_jobs.filter(|&j| j > 0) {
        cmd.arg("--jobs")
            .arg(jobs.to_string())
            .env("CARGO_BUILD_JOBS", jobs.to_string());
    }
    cmd.arg("build")
        .arg("--release")
        .arg("--manifest-path")
        .arg(&manifest);
    run_cargo_command_bounded(cmd, "cargo build --release")?;
    Ok(target_dir.join("release"))
}

pub(crate) fn find_largest_release_artifact(release_dir: &Path) -> u64 {
    let mut max_size = 0u64;
    if let Ok(entries) = std::fs::read_dir(release_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
                if ext != "d"
                    && !ext.eq_ignore_ascii_case("pdb")
                    && !path.to_string_lossy().contains(".dSYM")
                {
                    if let Ok(meta) = entry.metadata() {
                        if meta.len() > max_size {
                            max_size = meta.len();
                        }
                    }
                }
            }
        }
    }
    max_size
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_shell_words_preserves_quotes_and_escapes() {
        assert_eq!(
            parse_shell_words(r#"--cfg 'foo="bar baz"' -C opt-level=3"#),
            vec!["--cfg", r#"foo="bar baz""#, "-C", "opt-level=3"]
        );
        assert_eq!(
            parse_shell_words(r#"--cfg foo="bar baz" -C link-arg=foo\ bar"#),
            vec!["--cfg", "foo=bar baz", "-C", "link-arg=foo bar"]
        );
    }

    #[test]
    fn test_merge_global_rustflags_respects_precedence_and_preserves_quoted_cfg() {
        let ws = vec!["--remap-path-prefix=/src=/r".to_string()];

        // RUSTFLAGS with quoted value containing whitespace stays intact in CARGO_ENCODED_RUSTFLAGS.
        let merged = merge_global_rustflags(
            &ws,
            None,
            Some(r#"--cfg 'foo="bar baz"' -C debuginfo=0"#),
            Some("-C opt-level=1"),
        )
        .unwrap();
        let tokens: Vec<&str> = merged.split('\x1f').collect();
        assert_eq!(
            tokens,
            vec![
                "--cfg",
                r#"foo="bar baz""#,
                "-C",
                "debuginfo=0",
                "--remap-path-prefix=/src=/r"
            ]
        );

        // CARGO_ENCODED_RUSTFLAGS takes precedence over RUSTFLAGS & CARGO_BUILD_RUSTFLAGS.
        let from_enc = merge_global_rustflags(
            &ws,
            Some("--cfg\x1fa=b c"),
            Some("-C opt-level=0"),
            Some("-C opt-level=1"),
        )
        .unwrap();
        assert_eq!(
            from_enc.split('\x1f').collect::<Vec<_>>(),
            vec!["--cfg", "a=b c", "--remap-path-prefix=/src=/r"]
        );

        // Falls back to CARGO_BUILD_RUSTFLAGS when CARGO_ENCODED_RUSTFLAGS and RUSTFLAGS are unset.
        let from_build =
            merge_global_rustflags(&ws, None, Some(""), Some(r#"-C link-arg="a b""#)).unwrap();
        assert_eq!(
            from_build.split('\x1f').collect::<Vec<_>>(),
            vec!["-C", "link-arg=a b", "--remap-path-prefix=/src=/r"]
        );
    }

    #[test]
    fn test_merge_target_rustflags_appends_workspace_flags_safely() {
        let ws = vec!["--remap-path-prefix=/src=/r".to_string()];
        let merged = merge_target_rustflags(r#"-C link-arg="a b" -C panic=abort"#, &ws);
        assert_eq!(
            parse_shell_words(&merged),
            vec![
                "-C",
                "link-arg=a b",
                "-C",
                "panic=abort",
                "--remap-path-prefix=/src=/r",
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_run_command_bounded_timeout_kills_process_group_grandchildren() {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg("sleep 30 & wait");
        let start = Instant::now();
        let err =
            run_command_bounded_with_timeout(cmd, "sh-sleep-wait", Duration::from_millis(200))
                .unwrap_err();
        let elapsed = start.elapsed();
        assert!(
            err.to_string().contains("timed out"),
            "expected timeout error, got: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "process group kill must terminate grandchild sleep quickly, took {elapsed:?}"
        );
    }

    #[test]
    fn test_extract_package_name_from_pkg_id_all_v1_and_v2_forms() {
        assert_eq!(
            extract_package_name_from_pkg_id("my-crate 0.1.0 (path+file:///work/my-crate)"),
            Some("my-crate".to_string())
        );
        assert_eq!(
            extract_package_name_from_pkg_id("path+file:///work/crates/foo#foo-pkg@0.2.3"),
            Some("foo-pkg".to_string())
        );
        assert_eq!(
            extract_package_name_from_pkg_id("path+file:///work/crates/foo#foo-pkg"),
            Some("foo-pkg".to_string())
        );
        assert_eq!(
            extract_package_name_from_pkg_id("path+file:///work/crates/bar-pkg#0.1.0"),
            Some("bar-pkg".to_string())
        );
        assert_eq!(extract_package_name_from_pkg_id(""), None);
    }

    #[test]
    fn test_parse_cargo_json_diagnostics_filters_primary_errors_only() {
        let json_lines = [
            // Warning must be ignored
            r#"{"reason":"compiler-message","package_id":"path+file:///ws/crates/a#crate-a@0.1.0","target":{"name":"crate_a"},"message":{"level":"warning","spans":[{"file_name":"crates/a/src/warn.rs","is_primary":true}]}}"#,
            // Error with primary + secondary span (secondary must be ignored) + external registry span (ignored)
            r#"{"reason":"compiler-message","package_id":"path+file:///ws/crates/b#crate-b","target":{"name":"crate_b"},"message":{"level":"error","spans":[{"file_name":"crates\\b\\src\\bad.rs","is_primary":true},{"file_name":"crates/a/src/trait_def.rs","is_primary":false},{"file_name":"/Users/dev/.cargo/registry/src/foo/lib.rs","is_primary":true}]}}"#,
            // Non compiler-message event
            r#"{"reason":"build-finished","success":false}"#,
        ]
        .join("\n");

        let diag = parse_cargo_json_diagnostics(&json_lines, "");
        assert_eq!(diag.packages, vec!["crate-b"]);
        assert_eq!(diag.files, vec!["crates/b/src/bad.rs"]);
    }

    #[test]
    fn test_parse_cargo_json_diagnostics_empty_on_manifest_or_timeout_error() {
        let diag_empty = parse_cargo_json_diagnostics("", "command timed out after 600s");
        assert!(diag_empty.packages.is_empty());
        assert!(diag_empty.files.is_empty());

        let diag_text_fallback = parse_cargo_json_diagnostics(
            "",
            "error: could not compile `crate-x` (lib) due to 1 previous error",
        );
        assert_eq!(diag_text_fallback.packages, vec!["crate-x"]);
        assert!(diag_text_fallback.files.is_empty());
    }
}
