use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BAR_WIDTH: usize = 20;
const MIN_RENDER_INTERVAL: Duration = Duration::from_millis(50);

pub(crate) struct ProgressReporter {
    enabled: bool,
    is_tty: bool,
    overall: Mutex<Option<TaskBar>>,
}

struct TaskBarInner {
    label: String,
    total: AtomicU64,
    pos: AtomicU64,
    finished: AtomicBool,
    enabled: bool,
    is_tty: bool,
    render_state: Mutex<RenderState>,
}

struct RenderState {
    stage: String,
    last_render: Option<Instant>,
    last_line_len: usize,
}

/// Thread-safe, zero-dependency single overall progress bar backed purely by `std`.
///
/// Updates directly on one terminal line (Windows, macOS, Linux) from 0% to 100%
/// across all stages without resetting or spawning multiple bars.
#[derive(Clone)]
pub(crate) struct TaskBar {
    inner: Arc<TaskBarInner>,
}

impl TaskBar {
    fn new(label: &str, total: u64, stage: &str, enabled: bool, is_tty: bool) -> Self {
        let bar = Self {
            inner: Arc::new(TaskBarInner {
                label: label.to_string(),
                total: AtomicU64::new(total),
                pos: AtomicU64::new(0),
                finished: AtomicBool::new(false),
                enabled,
                is_tty,
                render_state: Mutex::new(RenderState {
                    stage: stage.to_string(),
                    last_render: None,
                    last_line_len: 0,
                }),
            }),
        };
        if enabled && is_tty && total > 0 {
            bar.render_line(0, None, true, false);
        }
        bar
    }

    fn bar_glyphs() -> (&'static str, &'static str, &'static str) {
        #[cfg(windows)]
        {
            if std::env::var_os("WT_SESSION").is_some() {
                ("█", "░", "·")
            } else {
                ("#", "-", "-")
            }
        }
        #[cfg(not(windows))]
        {
            ("█", "░", "·")
        }
    }

    fn format_bar(label: &str, pos: u64, total: u64, stage: &str, suffix: Option<&str>) -> String {
        let clamped = pos.min(total);
        let filled = ((clamped as usize) * BAR_WIDTH) / (total as usize);
        let empty = BAR_WIDTH.saturating_sub(filled);
        let pct = (clamped * 100) / total;
        let (fill_ch, empty_ch, sep) = Self::bar_glyphs();
        match suffix {
            Some(msg) => format!(
                "  {label} [{}{}] {:>3}% ({}/{}) {msg}",
                fill_ch.repeat(filled),
                empty_ch.repeat(empty),
                pct,
                clamped,
                total
            ),
            None if !stage.is_empty() => format!(
                "  {label} [{}{}] {:>3}% ({}/{}) {sep} {stage}",
                fill_ch.repeat(filled),
                empty_ch.repeat(empty),
                pct,
                clamped,
                total
            ),
            None => format!(
                "  {label} [{}{}] {:>3}% ({}/{})",
                fill_ch.repeat(filled),
                empty_ch.repeat(empty),
                pct,
                clamped,
                total
            ),
        }
    }

    fn render_line(&self, pos: u64, suffix: Option<&str>, force: bool, newline: bool) {
        let total = self.inner.total.load(Ordering::Acquire);
        if !self.inner.enabled || !self.inner.is_tty || total == 0 {
            return;
        }
        let Ok(mut state) = self.inner.render_state.lock() else {
            return;
        };
        let now = Instant::now();
        if !force {
            if let Some(last) = state.last_render {
                if now.duration_since(last) < MIN_RENDER_INTERVAL {
                    return;
                }
            }
        }
        let line = Self::format_bar(&self.inner.label, pos, total, &state.stage, suffix);
        let char_len = line.chars().count();
        let pad = state.last_line_len.saturating_sub(char_len);
        let mut stderr = std::io::stderr().lock();
        if newline {
            let _ = writeln!(stderr, "\r{line}{}", " ".repeat(pad));
            state.last_line_len = 0;
        } else {
            let _ = write!(stderr, "\r{line}{}", " ".repeat(pad));
            let _ = stderr.flush();
            state.last_line_len = char_len;
        }
        state.last_render = Some(now);
    }

    /// Update the stage label displayed next to the single overall progress bar.
    /// Truncates long labels to keep the entire line under 78 columns (prevents 80-col line wrap).
    pub(crate) fn set_stage(&self, stage: &str) {
        if !self.inner.enabled || self.inner.finished.load(Ordering::Acquire) {
            return;
        }
        let short: String = stage.chars().take(18).collect();
        if let Ok(mut state) = self.inner.render_state.lock() {
            state.stage = short;
        }
        let pos = self.inner.pos.load(Ordering::Acquire);
        self.render_line(pos, None, true, false);
    }

    /// Increment completed work units by `delta` (thread-safe across `rayon` workers).
    pub(crate) fn inc(&self, delta: u64) {
        let total = self.inner.total.load(Ordering::Acquire);
        if !self.inner.enabled || total == 0 || self.inner.finished.load(Ordering::Acquire) {
            return;
        }
        let prev = self.inner.pos.fetch_add(delta, Ordering::AcqRel);
        let cur = prev.saturating_add(delta).min(total);
        self.render_line(cur, None, cur == total, false);
    }

    /// Set exact completed work units (thread-safe).
    #[allow(dead_code)]
    pub(crate) fn set_position(&self, pos: u64) {
        let total = self.inner.total.load(Ordering::Acquire);
        if !self.inner.enabled || total == 0 || self.inner.finished.load(Ordering::Acquire) {
            return;
        }
        let clamped = pos.min(total);
        self.inner.pos.store(clamped, Ordering::Release);
        self.render_line(clamped, None, clamped == total, false);
    }

    #[cfg(test)]
    pub(crate) fn position(&self) -> u64 {
        let total = self.inner.total.load(Ordering::Acquire);
        self.inner.pos.load(Ordering::Acquire).min(total)
    }

    #[cfg(test)]
    pub(crate) fn is_finished(&self) -> bool {
        self.inner.finished.load(Ordering::Acquire)
    }

    /// Mark the single overall bar as 100% completed and move to a new line.
    pub(crate) fn finish_ok(&self) {
        let total = self.inner.total.load(Ordering::Acquire);
        if !self.inner.enabled || total == 0 {
            return;
        }
        if self.inner.finished.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Ok(mut state) = self.inner.render_state.lock() {
            state.stage = "done".to_string();
        }
        self.inner.pos.store(total, Ordering::Release);
        if self.inner.is_tty {
            self.render_line(total, None, true, true);
        } else {
            eprintln!("  {} [100%] ({}/{})", self.inner.label, total, total);
        }
    }

    /// Abort the progress bar with an error status at the actual completed count (never 100%).
    pub(crate) fn finish_err(&self, reason: &str) {
        let total = self.inner.total.load(Ordering::Acquire);
        if !self.inner.enabled || total == 0 {
            return;
        }
        if self.inner.finished.swap(true, Ordering::AcqRel) {
            return;
        }
        let raw_pos = self.inner.pos.load(Ordering::Acquire);
        let pos = if total > 1 { raw_pos.min(total - 1) } else { 0 };
        self.inner.pos.store(pos, Ordering::Release);
        if self.inner.is_tty {
            let suffix = format!("✗ {reason}");
            self.render_line(pos, Some(&suffix), true, true);
        } else {
            let pct = (pos * 100) / total;
            eprintln!(
                "  {} [{:>3}%] ({}/{}) ✗ {}",
                self.inner.label, pct, pos, total, reason
            );
        }
    }
}

impl ProgressReporter {
    pub(crate) fn auto() -> Self {
        let is_tty = std::io::stderr().is_terminal();
        let forced = std::env::var_os("RUSOB_PROGRESS")
            .map(|v| v != "0" && !v.is_empty())
            .unwrap_or(false);
        Self {
            enabled: is_tty || forced,
            is_tty,
            overall: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(enabled: bool, is_tty: bool) -> Self {
        Self {
            enabled,
            is_tty,
            overall: Mutex::new(None),
        }
    }

    /// Initialize the single overall progress bar that runs from 0% to 100% on one line.
    pub(crate) fn init_overall(&self, label: &str, total: usize, initial_stage: &str) -> TaskBar {
        let bar = TaskBar::new(
            label,
            total as u64,
            initial_stage,
            self.enabled,
            self.is_tty,
        );
        if let Ok(mut slot) = self.overall.lock() {
            *slot = Some(bar.clone());
        }
        bar
    }

    /// Update the stage label on the single overall progress bar (no new log lines on TTY).
    pub(crate) fn phase(&self, msg: &str) {
        if !self.enabled {
            return;
        }
        if let Ok(slot) = self.overall.lock() {
            if let Some(bar) = slot.as_ref() {
                bar.set_stage(msg);
                return;
            }
        }
        eprintln!("[rust-obfuscator] {msg}");
    }

    /// Get the active overall bar and update its stage label for the current pass/step.
    pub(crate) fn stage_bar(&self, stage: &str) -> TaskBar {
        if let Ok(slot) = self.overall.lock() {
            if let Some(bar) = slot.as_ref() {
                bar.set_stage(stage);
                return bar.clone();
            }
        }
        TaskBar::new(stage, 0, "", false, false)
    }

    pub(crate) fn finish_ok(&self) {
        if let Ok(slot) = self.overall.lock() {
            if let Some(bar) = slot.as_ref() {
                bar.finish_ok();
            }
        }
    }

    pub(crate) fn finish_err(&self, reason: &str) {
        if let Ok(slot) = self.overall.lock() {
            if let Some(bar) = slot.as_ref() {
                bar.finish_err(reason);
            }
        }
    }

    pub(crate) fn pass_done(
        &self,
        _pass_idx: usize,
        _total_passes: usize,
        pass_name: &str,
        _elapsed_ms: u128,
        rolled_back: bool,
    ) {
        if !self.enabled {
            return;
        }
        if rolled_back {
            self.phase(&format!("{pass_name} (rolled back)"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rayon::prelude::*;

    #[test]
    fn test_task_bar_handles_zero_total_safely() {
        let reporter = ProgressReporter::for_test(true, false);
        let bar = reporter.init_overall("rusob", 0, "Parsing");
        bar.inc(1);
        bar.set_position(5);
        bar.finish_ok();
        bar.finish_err("boom");
        assert_eq!(bar.position(), 0);
    }

    #[test]
    fn test_task_bar_tracks_parallel_increments_and_finishes_at_100_percent() {
        let reporter = ProgressReporter::for_test(true, false);
        let total = 256usize;
        let bar = reporter.init_overall("rusob", total, "Parsing");

        (0..total / 2).into_par_iter().for_each(|_| {
            bar.inc(1);
        });
        bar.set_stage("runtime-shield");
        (0..total / 2).into_par_iter().for_each(|_| {
            bar.inc(1);
        });

        assert_eq!(bar.position(), total as u64);
        bar.finish_ok();
        assert_eq!(bar.position(), total as u64);
        assert!(bar.is_finished());
    }

    #[test]
    fn test_task_bar_error_does_not_report_100_percent() {
        let reporter = ProgressReporter::for_test(true, false);
        let bar = reporter.init_overall("rusob", 10, "runtime-shield");
        bar.inc(3);
        bar.finish_err("transform failed");
        assert_eq!(bar.position(), 3);
        assert!(bar.is_finished());

        let bar_full = reporter.init_overall("rusob", 10, "fallback");
        bar_full.inc(10);
        bar_full.finish_err("post-inc failure");
        assert!(bar_full.position() < 10);
        assert!(bar_full.is_finished());
    }
}
