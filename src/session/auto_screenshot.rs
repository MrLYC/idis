use super::flow_control::ActiveCapture;
use super::window_routing::{
    resolve_screen_target_from_parts, ResolvedScreenTarget, StandaloneVirtualDisplayEntry,
};
use super::{unix_now_secs, ClientSession, SessionRegistry};
use crate::platform::DisplayBackend;
use crate::user_config::{AutoScreenshotConfig, AutoScreenshotMode};
use anyhow::{anyhow, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// Hard built-in safety cap for unbounded continuous screenshot runs (`max_count == 0`)
/// so a forgotten background capture can never fill the host disk indefinitely.
const UNBOUNDED_SAFETY_MAX_FRAMES: u64 = 10_000;

/// Serializable runtime snapshot of the continuous screenshot manager.
#[derive(Debug, Clone, Serialize)]
pub struct AutoScreenshotStatus {
    pub running: bool,
    pub screen_id: String,
    pub screen_label: String,
    pub mode: AutoScreenshotMode,
    pub interval_secs: u64,
    pub duration_secs: u64,
    pub remaining_secs: Option<u64>,
    pub max_count: u32,
    pub stop_on_lock: bool,
    pub stop_on_screen_gone: bool,
    pub captured_count: u64,
    pub skipped_unchanged: u64,
    pub waiting_for_change: bool,
    pub started_at_unix: Option<u64>,
    pub last_saved_path: Option<String>,
    pub last_saved_at_unix: Option<u64>,
    pub last_error: Option<String>,
    pub stop_reason: Option<String>,
}

#[derive(Default)]
struct AutoScreenshotInner {
    running: bool,
    generation: u64,
    config: AutoScreenshotConfig,
    screen_label: String,
    captured_count: u64,
    skipped_unchanged: u64,
    waiting_for_change: bool,
    started_at: Option<Instant>,
    started_at_unix: Option<u64>,
    last_saved_path: Option<String>,
    last_saved_at_unix: Option<u64>,
    last_error: Option<String>,
    stop_reason: Option<String>,
    woken: bool,
}

/// Lock ordering invariant: `lifecycle_lock` -> `worker` -> `inner`.
/// The background worker thread ONLY ever acquires `inner`.
pub(super) struct AutoScreenshotManager {
    running_hint: AtomicBool,
    waiting_for_change_hint: AtomicBool,
    lifecycle_lock: Mutex<()>,
    inner: Mutex<AutoScreenshotInner>,
    cvar: Condvar,
    worker: Mutex<Option<thread::JoinHandle<()>>>,
}

impl AutoScreenshotManager {
    pub(super) fn new(initial: AutoScreenshotConfig) -> Self {
        let mut cfg = initial;
        cfg.validate_and_normalize();
        Self {
            running_hint: AtomicBool::new(false),
            waiting_for_change_hint: AtomicBool::new(false),
            lifecycle_lock: Mutex::new(()),
            inner: Mutex::new(AutoScreenshotInner {
                config: cfg,
                ..Default::default()
            }),
            cvar: Condvar::new(),
            worker: Mutex::new(None),
        }
    }

    pub(super) fn is_running(&self) -> bool {
        self.running_hint.load(Ordering::Acquire)
    }

    pub(super) fn config(&self) -> AutoScreenshotConfig {
        self.inner.lock().unwrap().config.clone()
    }

    pub(super) fn set_default_config(&self, mut cfg: AutoScreenshotConfig) {
        cfg.validate_and_normalize();
        let mut g = self.inner.lock().unwrap();
        if !g.running {
            g.config = cfg;
            g.screen_label.clear();
        }
    }

    /// Wake the worker immediately on lifecycle events (host lock, screen destroy, disconnect).
    pub(super) fn notify_wake(&self) {
        if !self.running_hint.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut g) = self.inner.lock() {
            g.woken = true;
            self.cvar.notify_all();
        }
    }

    /// One-shot wake from video stream hot paths ONLY when the worker is paused waiting for
    /// a static stream to resume (`cur_stream_key == last_stream_key`). Uses atomic `swap(false)`
    /// so `--all-intra` or flowing streams NEVER wake-spin the worker.
    pub(super) fn notify_frame_refresh(&self) {
        if !self.waiting_for_change_hint.swap(false, Ordering::AcqRel) {
            return;
        }
        self.notify_wake();
    }

    pub(super) fn status(&self, fallback_label: impl FnOnce(&str) -> String) -> AutoScreenshotStatus {
        let (mut st, need_fallback) = {
            let g = self.inner.lock().unwrap();
            let remaining_secs = if g.running && g.config.duration_secs > 0 {
                g.started_at.map(|st| {
                    let elapsed = st.elapsed().as_secs();
                    g.config.duration_secs.saturating_sub(elapsed)
                })
            } else {
                None
            };
            let need_fallback = g.screen_label.is_empty();
            (
                AutoScreenshotStatus {
                    running: g.running,
                    screen_id: g.config.screen_id.clone(),
                    screen_label: g.screen_label.clone(),
                    mode: g.config.mode,
                    interval_secs: g.config.interval_secs,
                    duration_secs: g.config.duration_secs,
                    remaining_secs,
                    max_count: g.config.max_count,
                    stop_on_lock: g.config.stop_on_lock,
                    stop_on_screen_gone: g.config.stop_on_screen_gone,
                    captured_count: g.captured_count,
                    skipped_unchanged: g.skipped_unchanged,
                    waiting_for_change: g.waiting_for_change,
                    started_at_unix: g.started_at_unix,
                    last_saved_path: g.last_saved_path.clone(),
                    last_saved_at_unix: g.last_saved_at_unix,
                    last_error: g.last_error.clone(),
                    stop_reason: g.stop_reason.clone(),
                },
                need_fallback,
            )
        };
        // Resolve fallback label OUTSIDE `self.inner` lock so lock ordering with `sessions` /
        // `standalone_virtual_displays` is strictly preserved.
        if need_fallback {
            st.screen_label = fallback_label(&st.screen_id);
        }
        st
    }
}

struct AutoScreenshotWorkerCtx {
    manager: Arc<AutoScreenshotManager>,
    backend: Arc<dyn DisplayBackend>,
    sessions: Arc<Mutex<HashMap<String, ClientSession>>>,
    standalone_virtual_displays: Arc<Mutex<Vec<StandaloneVirtualDisplayEntry>>>,
    standalone_web_capture: Arc<Mutex<Option<ActiveCapture>>>,
    custom_web_captures: Arc<Mutex<HashMap<String, ActiveCapture>>>,
    screenshot_dir: Arc<Mutex<String>>,
    ffmpeg_path: Arc<Mutex<String>>,
    host_screen_locked: Arc<AtomicBool>,
}

impl AutoScreenshotWorkerCtx {
    fn is_host_locked(&self) -> bool {
        self.host_screen_locked.load(Ordering::Acquire) || self.backend.is_host_screen_locked()
    }

    fn screenshot_dir(&self) -> String {
        self.screenshot_dir.lock().unwrap().clone()
    }

    fn ffmpeg_path(&self) -> String {
        let cur = self.ffmpeg_path.lock().unwrap().clone();
        if cur.trim().is_empty() {
            "ffmpeg".to_string()
        } else {
            cur
        }
    }

    fn resolve_target(&self, screen_id: &str) -> Option<ResolvedScreenTarget> {
        resolve_screen_target_from_parts(
            screen_id,
            &self.backend,
            &self.sessions,
            &self.standalone_virtual_displays,
            &self.standalone_web_capture,
            &self.custom_web_captures,
        )
    }
}

/// Sanitize `screen_id` into a cross-platform filename-safe ASCII tag (e.g. `vd:1` -> `vd_1`).
fn sanitize_screen_filename_tag(screen_id: &str) -> String {
    let mut out = String::with_capacity(screen_id.len().min(32));
    for ch in screen_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else if !out.ends_with('_') {
            out.push('_');
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "screen".to_string()
    } else {
        trimmed.to_string()
    }
}

impl SessionRegistry {
    /// Current runtime status of continuous scheduled / change-triggered screenshots.
    pub fn auto_screenshot_status(&self) -> AutoScreenshotStatus {
        self.auto_screenshot
            .status(|sid| self.describe_target_screen(Some(sid)))
    }

    pub fn is_auto_screenshot_running(&self) -> bool {
        self.auto_screenshot.is_running()
    }

    /// Wake the continuous screenshot worker on relevant runtime events (host lock, screen destroy,
    /// iPad disconnect).
    pub fn notify_auto_screenshot_wake(&self) {
        self.auto_screenshot.notify_wake();
    }

    /// Start continuous screenshot capture for `cfg` (replaces any currently running task cleanly).
    pub fn start_auto_screenshot(
        &self,
        mut cfg: AutoScreenshotConfig,
    ) -> Result<AutoScreenshotStatus> {
        cfg.validate_and_normalize();
        if cfg.stop_on_lock && (self.is_host_screen_locked() || self.backend.is_host_screen_locked())
        {
            return Err(anyhow!("主机当前处于锁屏状态，请解锁后再开启持续截屏"));
        }
        let target = resolve_screen_target_from_parts(
            &cfg.screen_id,
            &self.backend,
            &self.sessions,
            &self.standalone_virtual_displays,
            &self.standalone_web_capture,
            &self.custom_web_captures,
        )
        .ok_or_else(|| anyhow!("目标屏幕「{}」不存在或未处于活跃状态", cfg.screen_id))?;

        let cfg_persist = cfg.clone();
        self.persist_config_patch(|c| c.auto_screenshot = cfg_persist);

        {
            let _life = self.auto_screenshot.lifecycle_lock.lock().unwrap();
            self.stop_auto_screenshot_locked("restarted");

            let now = Instant::now();
            let now_unix = unix_now_secs();
            let gen_id = {
                let mut g = self.auto_screenshot.inner.lock().unwrap();
                g.generation = g.generation.wrapping_add(1).max(1);
                g.running = true;
                g.config = cfg.clone();
                g.screen_label = target.label.clone();
                g.captured_count = 0;
                g.skipped_unchanged = 0;
                g.waiting_for_change = false;
                g.started_at = Some(now);
                g.started_at_unix = Some(now_unix);
                g.last_saved_path = None;
                g.last_saved_at_unix = None;
                g.last_error = None;
                g.stop_reason = None;
                g.woken = false;
                self.auto_screenshot
                    .waiting_for_change_hint
                    .store(false, Ordering::Release);
                self.auto_screenshot
                    .running_hint
                    .store(true, Ordering::Release);
                g.generation
            };

            let ctx = AutoScreenshotWorkerCtx {
                manager: self.auto_screenshot.clone(),
                backend: self.backend.clone(),
                sessions: self.sessions.clone(),
                standalone_virtual_displays: self.standalone_virtual_displays.clone(),
                standalone_web_capture: self.standalone_web_capture.clone(),
                custom_web_captures: self.custom_web_captures.clone(),
                screenshot_dir: self.screenshot_dir.clone(),
                ffmpeg_path: self.ffmpeg_path.clone(),
                host_screen_locked: self.host_screen_locked.clone(),
            };
            let cfg_log = cfg.clone();
            let handle = thread::Builder::new()
                .name("auto-screenshot-worker".to_string())
                .spawn(move || run_auto_screenshot_worker(ctx, gen_id, cfg))
                .map_err(|e| {
                    let mut g = self.auto_screenshot.inner.lock().unwrap();
                    if g.generation == gen_id {
                        g.running = false;
                        g.stop_reason = Some("spawn_failed".to_string());
                        self.auto_screenshot
                            .running_hint
                            .store(false, Ordering::Release);
                        self.auto_screenshot
                            .waiting_for_change_hint
                            .store(false, Ordering::Release);
                    }
                    anyhow!("启动持续截屏线程失败: {e}")
                })?;
            *self.auto_screenshot.worker.lock().unwrap() = Some(handle);
            info!(
                "Started continuous screenshot (gen={gen_id}, screen={}, mode={:?}, interval={}s, duration={}s, max_count={})",
                target.label,
                cfg_log.mode,
                cfg_log.interval_secs,
                cfg_log.duration_secs,
                cfg_log.max_count,
            );
        }
        self.record_external_activity();
        Ok(self.auto_screenshot_status())
    }

    fn stop_auto_screenshot_locked(&self, reason: &str) -> bool {
        let was_running = {
            let mut g = self.auto_screenshot.inner.lock().unwrap();
            let prev = g.running;
            if prev {
                g.running = false;
                g.waiting_for_change = false;
                g.stop_reason = Some(reason.to_string());
                g.woken = true;
                self.auto_screenshot
                    .running_hint
                    .store(false, Ordering::Release);
                self.auto_screenshot
                    .waiting_for_change_hint
                    .store(false, Ordering::Release);
                self.auto_screenshot.cvar.notify_all();
            }
            prev
        };
        let join_handle = {
            let mut w = self.auto_screenshot.worker.lock().unwrap();
            if let Some(ref h) = *w {
                if h.thread().id() == thread::current().id() {
                    None
                } else {
                    w.take()
                }
            } else {
                None
            }
        };
        if let Some(h) = join_handle {
            let _ = h.join();
        }
        was_running
    }

    /// Stop any running continuous screenshot worker and wait for it to exit cleanly.
    pub fn stop_auto_screenshot(&self, reason: &str) -> AutoScreenshotStatus {
        let was_running = {
            let _life = self.auto_screenshot.lifecycle_lock.lock().unwrap();
            self.stop_auto_screenshot_locked(reason)
        };
        if was_running {
            info!("Stopped continuous screenshot (reason={reason})");
            self.record_external_activity();
        }
        self.auto_screenshot_status()
    }

    /// Stop continuous screenshot if it is currently running with `stop_on_lock = true`
    /// (called when `idis` explicitly locks the host screen, ensuring Linux honors `stop_on_lock`).
    pub fn stop_auto_screenshot_if_stop_on_lock(&self) {
        if self.is_auto_screenshot_running() && self.auto_screenshot.config().stop_on_lock {
            let _ = self.stop_auto_screenshot("host_screen_locked");
        }
    }

    /// Toggle continuous screenshot on/off (used by iPad edge gesture `toggle_auto_screenshot`).
    /// When `prefer_ipad_screen` is `true`, targets `ipad_screen_id` (falling back to the saved
    /// config screen / `"main"` only if unavailable). When `false`, preserves the screen configured
    /// in the "持续截屏" card (falling back to `ipad_screen_id` / `"main"` only if gone).
    /// Returns `(is_now_running, human_detail)`.
    pub fn toggle_auto_screenshot(
        &self,
        ipad_screen_id: &str,
        prefer_ipad_screen: bool,
    ) -> Result<(bool, String)> {
        if self.is_auto_screenshot_running() {
            let st = self.stop_auto_screenshot("gesture_toggle");
            return Ok((
                false,
                format!("已停止持续截屏（共保存 {} 张）", st.captured_count),
            ));
        }
        let mut cfg = self.auto_screenshot.config();
        let ipad_clean = ipad_screen_id.trim();
        let ipad_ok = !ipad_clean.is_empty()
            && resolve_screen_target_from_parts(
                ipad_clean,
                &self.backend,
                &self.sessions,
                &self.standalone_virtual_displays,
                &self.standalone_web_capture,
                &self.custom_web_captures,
            )
            .is_some();
        let saved_ok = resolve_screen_target_from_parts(
            &cfg.screen_id,
            &self.backend,
            &self.sessions,
            &self.standalone_virtual_displays,
            &self.standalone_web_capture,
            &self.custom_web_captures,
        )
        .is_some();
        if prefer_ipad_screen {
            if ipad_ok {
                cfg.screen_id = ipad_clean.to_string();
            } else if !saved_ok {
                cfg.screen_id = "main".to_string();
            }
        } else if !saved_ok {
            cfg.screen_id = if ipad_ok {
                ipad_clean.to_string()
            } else {
                "main".to_string()
            };
        }
        let st = self.start_auto_screenshot(cfg)?;
        Ok((true, format!("已开启持续截屏（{}）", st.screen_label)))
    }
}

fn finish_worker_with_reason(mgr: &AutoScreenshotManager, gen_id: u64, reason: &str) {
    let mut g = mgr.inner.lock().unwrap();
    if g.generation == gen_id && g.running {
        g.running = false;
        g.waiting_for_change = false;
        g.stop_reason = Some(reason.to_string());
        mgr.running_hint.store(false, Ordering::Release);
        mgr.waiting_for_change_hint.store(false, Ordering::Release);
        info!("Continuous screenshot stopped automatically (gen={gen_id}, reason={reason})");
    }
}

fn set_worker_error(mgr: &AutoScreenshotManager, gen_id: u64, msg: String) {
    if let Ok(mut g) = mgr.inner.lock() {
        if g.generation == gen_id {
            g.last_error = Some(msg);
        }
    }
}

fn run_auto_screenshot_worker(
    ctx: AutoScreenshotWorkerCtx,
    gen_id: u64,
    cfg: AutoScreenshotConfig,
) {
    let started_at = Instant::now();
    let interval = Duration::from_secs(cfg.interval_secs.max(1));
    let mut next_capture_at = started_at;
    let mut last_capture_at: Option<Instant> = None;
    let mut last_png_hash: Option<[u8; 32]> = None;
    let mut last_stream_key: Option<(usize, u64)> = None;
    let mut stream_idle_paused = false;
    let mut temp_seq: u64 = 0;

    loop {
        {
            let g = ctx.manager.inner.lock().unwrap();
            if !g.running || g.generation != gen_id {
                return;
            }
        }

        if cfg.duration_secs > 0 && started_at.elapsed() >= Duration::from_secs(cfg.duration_secs) {
            finish_worker_with_reason(&ctx.manager, gen_id, "duration_elapsed");
            return;
        }

        if cfg.stop_on_lock && ctx.is_host_locked() {
            finish_worker_with_reason(&ctx.manager, gen_id, "host_screen_locked");
            return;
        }

        let Some(target) = ctx.resolve_target(&cfg.screen_id) else {
            if cfg.stop_on_screen_gone {
                finish_worker_with_reason(&ctx.manager, gen_id, "target_screen_removed");
                return;
            }
            set_worker_error(&ctx.manager, gen_id, "目标屏幕暂不可用，等待恢复".to_string());
            wait_for_worker_budget(&ctx.manager, gen_id, Duration::from_millis(500));
            continue;
        };

        if let Ok(mut g) = ctx.manager.inner.lock() {
            if g.generation == gen_id && g.screen_label != target.label {
                g.screen_label = target.label.clone();
            }
        }

        let cur_stream_key = target
            .frame_seq
            .as_ref()
            .map(|s| (Arc::as_ptr(s) as usize, s.load(Ordering::Acquire)));

        // If we were paused on a static stream (`stream_idle_paused`) and a new frame/keyframe has
        // arrived after at least `interval` since the last capture, capture immediately!
        let early_resume = stream_idle_paused
            && cur_stream_key.is_some()
            && cur_stream_key != last_stream_key
            && last_capture_at.is_none_or(|t| t.elapsed() >= interval);

        let now = Instant::now();
        if !early_resume && now < next_capture_at {
            let mut wait = next_capture_at.saturating_duration_since(now);
            if cfg.duration_secs > 0 {
                let rem = Duration::from_secs(cfg.duration_secs)
                    .saturating_sub(started_at.elapsed());
                wait = wait.min(rem);
            }
            wait = wait.min(Duration::from_millis(500));
            wait_for_worker_budget(&ctx.manager, gen_id, wait);
            continue;
        }

        if cfg.mode == AutoScreenshotMode::OnChange
            && last_png_hash.is_some()
            && cur_stream_key.is_some()
            && cur_stream_key == last_stream_key
        {
            stream_idle_paused = true;
            if let Ok(mut g) = ctx.manager.inner.lock() {
                if g.generation == gen_id {
                    g.waiting_for_change = true;
                    g.skipped_unchanged = g.skipped_unchanged.saturating_add(1);
                    ctx.manager
                        .waiting_for_change_hint
                        .store(true, Ordering::Release);
                }
            }
            next_capture_at = Instant::now() + interval;
            wait_for_worker_budget(&ctx.manager, gen_id, interval.min(Duration::from_millis(500)));
            continue;
        }
        stream_idle_paused = false;

        let base_dir = crate::user_config::resolve_screenshot_base_dir(&ctx.screenshot_dir());
        let parts = super::gestures::local_date_time_now();
        let dated_dir = super::gestures::dated_screenshot_dir(&base_dir, parts);
        if let Err(e) = super::gestures::ensure_dated_screenshot_dir(&dated_dir) {
            warn!(
                "Continuous screenshot failed to create directory {}: {e:#}",
                dated_dir.display()
            );
            set_worker_error(&ctx.manager, gen_id, format!("创建截屏目录失败: {e}"));
            next_capture_at = Instant::now() + interval;
            continue;
        }

        temp_seq = temp_seq.wrapping_add(1);
        let tmp_path = dated_dir.join(format!(
            ".tmp-auto-{}-{}-{}.png",
            std::process::id(),
            gen_id,
            temp_seq
        ));
        if std::fs::symlink_metadata(&tmp_path).is_ok() {
            let _ = std::fs::remove_file(&tmp_path);
        }

        // On macOS (in-memory GPU frame buffer), prefer the live CaptureHandle; on Linux/Windows
        // (where CaptureHandle::save_screenshot_png spawns blocking ffmpeg), capture directly via
        // `backend.save_display_screenshot_png` so we never hold `SharedCaptureHandle` across a subprocess.
        let use_live_handle = target.handle.is_some()
            && (ctx.backend.supports_virtual_display() || target.display_id == 0);
        let cap_res = if use_live_handle {
            let hdl = target.handle.as_ref().unwrap();
            match hdl.lock() {
                Ok(g) => g.save_screenshot_png(&tmp_path),
                Err(_) => Err(anyhow!("采集句柄不可用")),
            }
        } else {
            ctx.backend
                .save_display_screenshot_png(target.display_id, &ctx.ffmpeg_path(), &tmp_path)
        };

        if let Err(e) = cap_res {
            let _ = std::fs::remove_file(&tmp_path);
            warn!(
                "Continuous screenshot capture failed ({}): {e:#}",
                cfg.screen_id
            );
            set_worker_error(&ctx.manager, gen_id, format!("截屏失败: {e}"));
            next_capture_at = Instant::now() + interval;
            continue;
        }

        if cfg.mode == AutoScreenshotMode::OnChange {
            match std::fs::read(&tmp_path) {
                Ok(bytes) => {
                    let hash = crate::trust::sha256(&bytes);
                    if last_png_hash == Some(hash) {
                        let _ = std::fs::remove_file(&tmp_path);
                        last_stream_key = cur_stream_key;
                        if let Ok(mut g) = ctx.manager.inner.lock() {
                            if g.generation == gen_id {
                                g.waiting_for_change = true;
                                g.skipped_unchanged = g.skipped_unchanged.saturating_add(1);
                                g.last_error = None;
                                // Keep `waiting_for_change_hint` false for flowing identical streams
                                // so constant-FPS encoders (Linux/Windows/--all-intra) never wake-spin.
                                ctx.manager
                                    .waiting_for_change_hint
                                    .store(false, Ordering::Release);
                            }
                        }
                        next_capture_at = Instant::now() + interval;
                        continue;
                    }
                    last_png_hash = Some(hash);
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp_path);
                    set_worker_error(&ctx.manager, gen_id, format!("读取临时截屏失败: {e}"));
                    next_capture_at = Instant::now() + interval;
                    continue;
                }
            }
        }

        // Verify we are still active and unlocked BEFORE committing `tmp_path` -> `dest_path`,
        // so a concurrent stop/lock never leaves an uncounted stray PNG on disk.
        if cfg.stop_on_lock && ctx.is_host_locked() {
            let _ = std::fs::remove_file(&tmp_path);
            finish_worker_with_reason(&ctx.manager, gen_id, "host_screen_locked");
            return;
        }
        {
            let g = ctx.manager.inner.lock().unwrap();
            if g.generation != gen_id || !g.running {
                let _ = std::fs::remove_file(&tmp_path);
                return;
            }
        }

        let tag = sanitize_screen_filename_tag(&cfg.screen_id);
        let stem = format!(
            "auto_{tag}_{:02}{:02}{:02}_{:03}",
            parts.hour, parts.minute, parts.second, parts.millis
        );
        let dest_path = super::gestures::next_unique_png_path(&dated_dir, &stem);
        if let Err(e) = std::fs::rename(&tmp_path, &dest_path) {
            let _ = std::fs::remove_file(&tmp_path);
            warn!("Continuous screenshot rename failed: {e:#}");
            set_worker_error(&ctx.manager, gen_id, format!("保存截屏失败: {e}"));
            next_capture_at = Instant::now() + interval;
            continue;
        }

        last_stream_key = cur_stream_key;
        last_capture_at = Some(Instant::now());
        let saved_str = dest_path.to_string_lossy().into_owned();
        let stop_reason_after = {
            let mut g = ctx.manager.inner.lock().unwrap();
            if g.generation != gen_id || !g.running {
                return;
            }
            g.captured_count = g.captured_count.saturating_add(1);
            g.waiting_for_change = false;
            ctx.manager
                .waiting_for_change_hint
                .store(false, Ordering::Release);
            g.last_saved_path = Some(saved_str);
            g.last_saved_at_unix = Some(unix_now_secs());
            g.last_error = None;
            if cfg.max_count > 0 && g.captured_count >= cfg.max_count as u64 {
                Some("max_count_reached")
            } else if cfg.max_count == 0 && g.captured_count >= UNBOUNDED_SAFETY_MAX_FRAMES {
                Some("safety_limit_reached")
            } else {
                None
            }
        };
        if let Some(reason) = stop_reason_after {
            finish_worker_with_reason(&ctx.manager, gen_id, reason);
            return;
        }
        next_capture_at = Instant::now() + interval;
    }
}

fn wait_for_worker_budget(mgr: &AutoScreenshotManager, gen_id: u64, timeout: Duration) {
    if timeout.is_zero() {
        return;
    }
    let Ok(mut g) = mgr.inner.lock() else {
        return;
    };
    if !g.running || g.generation != gen_id {
        return;
    }
    if g.woken {
        g.woken = false;
        return;
    }
    let Ok((mut g2, _)) = mgr
        .cvar
        .wait_timeout_while(g, timeout, |s| s.running && s.generation == gen_id && !s.woken)
    else {
        return;
    };
    g2.woken = false;
}
