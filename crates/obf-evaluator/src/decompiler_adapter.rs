use std::path::{Path, PathBuf};
use std::process::Command;

/// Supported external decompiler / disassembler backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecompilerKind {
    Rizin,
    GhidraHeadless,
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_file()
        && std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn anchor_cli_path(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    if path.is_relative() {
        let s = path.to_string_lossy();
        if !s.starts_with("./") && !s.starts_with(".\\") {
            return Path::new(".").join(path);
        }
    }
    path.to_path_buf()
}

fn find_on_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for name in names {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// Probes `PATH` and optional `GHIDRA_HEADLESS` configuration for an available decompiler backend.
pub fn detect_decompiler() -> Option<(DecompilerKind, PathBuf)> {
    if std::env::var("OBF_ENABLE_DECOMPILER").ok().as_deref() == Some("0") {
        return None;
    }

    let rizin_names: &[&str] = if cfg!(windows) {
        &["rizin.exe", "rizin"]
    } else {
        &["rizin"]
    };
    if let Some(rizin) = find_on_path(rizin_names) {
        return Some((DecompilerKind::Rizin, rizin));
    }

    if let Ok(ghidra_env) = std::env::var("GHIDRA_HEADLESS") {
        let path = PathBuf::from(ghidra_env);
        if is_executable_file(&path) {
            return Some((DecompilerKind::GhidraHeadless, path));
        }
    }

    let ghidra_names: &[&str] = if cfg!(windows) {
        &["analyzeHeadless.bat", "analyzeHeadless"]
    } else {
        &["analyzeHeadless"]
    };
    find_on_path(ghidra_names).map(|p| (DecompilerKind::GhidraHeadless, p))
}

/// Parses `rizin -q -c "aa; aflj"` JSON array output into a recovered function count.
pub fn parse_rizin_aflj_count(raw_json: &str) -> Option<usize> {
    let val: serde_json::Value = serde_json::from_str(raw_json.trim()).ok()?;
    val.as_array().map(Vec::len)
}

fn drain_bounded<R: std::io::Read + Send + 'static>(
    reader: Option<R>,
    max_bytes: u64,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(r) = reader {
            let _ = r.take(max_bytes).read_to_end(&mut buf);
        }
        buf
    })
}

pub(crate) fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: std::time::Duration,
) -> std::io::Result<Option<std::process::Output>> {
    use std::process::Stdio;
    const MAX_PIPE_BYTES: u64 = 16 * 1024 * 1024;
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let stdout_handle = drain_bounded(child.stdout.take(), MAX_PIPE_BYTES);
    let stderr_handle = drain_bounded(child.stderr.take(), MAX_PIPE_BYTES);
    let start = std::time::Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let stdout = stdout_handle.join().unwrap_or_default();
            let stderr = stderr_handle.join().unwrap_or_default();
            return Ok(Some(std::process::Output {
                status,
                stdout,
                stderr,
            }));
        }
        if start.elapsed() >= timeout {
            #[cfg(unix)]
            {
                let pgid = format!("-{}", child.id());
                let _ = Command::new("kill").args(["-KILL", &pgid]).status();
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Ok(None);
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

fn count_with_rizin(rizin_bin: &Path, binaries: &[PathBuf]) -> Option<usize> {
    let mut total = 0usize;
    let mut analyzed_any = false;
    for bin in binaries {
        let mut cmd = Command::new(rizin_bin);
        cmd.args(["-q", "-c", "aa; aflj", "--"]).arg(bin);
        let Ok(Some(out)) = run_command_with_timeout(&mut cmd, std::time::Duration::from_secs(60))
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if let Some(count) = parse_rizin_aflj_count(&stdout) {
            total += count;
            analyzed_any = true;
        }
    }
    analyzed_any.then_some(total)
}

fn count_with_ghidra_if_configured(ghidra_bin: &Path, binaries: &[PathBuf]) -> Option<usize> {
    let script_path = std::env::var("OBF_GHIDRA_SCRIPT").ok()?;
    let script = PathBuf::from(script_path);
    if !script.is_file() || binaries.is_empty() {
        return None;
    }

    let mut total = 0usize;
    let mut analyzed_any = false;
    for (idx, bin) in binaries.iter().enumerate() {
        let Ok(tmp_dir) = tempfile::Builder::new().prefix("rusob-ghidra-").tempdir() else {
            continue;
        };
        let project_name = format!("rusob_eval_{idx}");
        let anchored_bin = anchor_cli_path(bin);
        let anchored_script = anchor_cli_path(&script);
        let mut cmd = Command::new(ghidra_bin);
        cmd.arg(tmp_dir.path())
            .arg(&project_name)
            .arg("-import")
            .arg(&anchored_bin)
            .arg("-postScript")
            .arg(&anchored_script)
            .arg("-deleteProject");
        let Ok(Some(out)) = run_command_with_timeout(&mut cmd, std::time::Duration::from_secs(120))
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if let Some(count) = stdout.lines().find_map(|line| {
            line.trim()
                .strip_prefix("DECOMPILED_NODES=")
                .and_then(|v| v.trim().parse::<usize>().ok())
        }) {
            total += count;
            analyzed_any = true;
        }
    }

    analyzed_any.then_some(total)
}

/// Optionally probes `rizin` or `analyzeHeadless` on compiled binaries, returning `None` cleanly if unavailable.
pub fn probe_decompiled_nodes(binaries: &[PathBuf]) -> Option<usize> {
    if binaries.is_empty() {
        return None;
    }
    let (kind, tool_path) = detect_decompiler()?;
    match kind {
        DecompilerKind::Rizin => count_with_rizin(&tool_path, binaries),
        DecompilerKind::GhidraHeadless => count_with_ghidra_if_configured(&tool_path, binaries),
    }
}
