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
use std::path::PathBuf;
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
    pub min_change_percent: u8,
    pub last_change_percent: Option<f32>,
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
    last_change_percent: Option<f32>,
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
                    min_change_percent: g.config.min_change_percent,
                    last_change_percent: g.last_change_percent,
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
    config_path: Option<PathBuf>,
    ffmpeg_path: Arc<Mutex<String>>,
    host_screen_locked: Arc<AtomicBool>,
    last_global_activity: Arc<Mutex<Instant>>,
    activity_signal: Arc<(Mutex<u64>, Condvar)>,
}

impl AutoScreenshotWorkerCtx {
    fn record_activity_and_wake(&self) {
        if let Ok(mut ts) = self.last_global_activity.lock() {
            *ts = Instant::now();
        }
        let (lock, cvar) = &*self.activity_signal;
        if let Ok(mut seq) = lock.lock() {
            *seq = seq.wrapping_add(1);
            cvar.notify_all();
        }
    }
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
        if self.is_low_power_auto_screenshot_paused() {
            return Err(anyhow!("当前处于省电模式（已配置暂停持续截屏），退出省电或在全局配置中放行后可开启"));
        }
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
                g.last_change_percent = None;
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
                config_path: self.config_path.clone(),
                ffmpeg_path: self.ffmpeg_path.clone(),
                host_screen_locked: self.host_screen_locked.clone(),
                last_global_activity: self.last_global_activity.clone(),
                activity_signal: self.activity_signal.clone(),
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
                "Started continuous screenshot (gen={gen_id}, screen={}, mode={:?}, interval={}s, min_change={}%, duration={}s, max_count={})",
                target.label,
                cfg_log.mode,
                cfg_log.interval_secs,
                cfg_log.min_change_percent,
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
            crate::platform::reclaim_idle_memory();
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

fn finish_worker_with_reason(ctx: &AutoScreenshotWorkerCtx, gen_id: u64, reason: &str) {
    let stopped = {
        let mut g = ctx.manager.inner.lock().unwrap();
        if g.generation == gen_id && g.running {
            g.running = false;
            g.waiting_for_change = false;
            g.stop_reason = Some(reason.to_string());
            ctx.manager.running_hint.store(false, Ordering::Release);
            ctx.manager
                .waiting_for_change_hint
                .store(false, Ordering::Release);
            info!("Continuous screenshot stopped automatically (gen={gen_id}, reason={reason})");
            true
        } else {
            false
        }
    };
    // Release `manager.inner` BEFORE touching leaf lifecycle locks so lock order is preserved and
    // `--idle-exit-secs` starts a fresh countdown after continuous screenshot finishes.
    if stopped {
        ctx.record_activity_and_wake();
    }
}

fn set_worker_error(mgr: &AutoScreenshotManager, gen_id: u64, msg: String) {
    if let Ok(mut g) = mgr.inner.lock() {
        if g.generation == gen_id {
            g.last_error = Some(msg);
        }
    }
}

struct AutoScreenshotWorkerState {
    started_at: Instant,
    interval: Duration,
    next_capture_at: Instant,
    last_capture_at: Option<Instant>,
    onchange_state: OnChangeVisualState,
    last_stream_key: Option<(usize, u64)>,
    stream_idle_paused: bool,
    temp_seq: u64,
}

impl AutoScreenshotWorkerState {
    fn new(cfg: &AutoScreenshotConfig) -> Self {
        let started_at = Instant::now();
        Self {
            started_at,
            interval: Duration::from_secs(cfg.interval_secs.max(1)),
            next_capture_at: started_at,
            last_capture_at: None,
            onchange_state: OnChangeVisualState::default(),
            last_stream_key: None,
            stream_idle_paused: false,
            temp_seq: 0,
        }
    }
}

enum PreconditionOutcome {
    Stop,
    RetryLater,
    Ready(ResolvedScreenTarget),
}

enum CaptureSchedule {
    WaitAndContinue,
    CaptureNow { cur_stream_key: Option<(usize, u64)> },
}

struct CapturedTempPng {
    dated_dir: std::path::PathBuf,
    tmp_path: std::path::PathBuf,
    parts: super::gestures::LocalDateTimeParts,
}

enum OnChangeEvalOutcome {
    Proceed(Option<PendingOnChangeCommit>),
    SkipAndContinue,
}

fn check_worker_preconditions(
    ctx: &AutoScreenshotWorkerCtx,
    gen_id: u64,
    cfg: &AutoScreenshotConfig,
    started_at: Instant,
) -> PreconditionOutcome {
    {
        let g = ctx.manager.inner.lock().unwrap();
        if !g.running || g.generation != gen_id {
            return PreconditionOutcome::Stop;
        }
    }

    if cfg.duration_secs > 0 && started_at.elapsed() >= Duration::from_secs(cfg.duration_secs) {
        finish_worker_with_reason(ctx, gen_id, "duration_elapsed");
        return PreconditionOutcome::Stop;
    }

    if cfg.stop_on_lock && ctx.is_host_locked() {
        finish_worker_with_reason(ctx, gen_id, "host_screen_locked");
        return PreconditionOutcome::Stop;
    }

    let Some(target) = ctx.resolve_target(&cfg.screen_id) else {
        if cfg.stop_on_screen_gone {
            finish_worker_with_reason(ctx, gen_id, "target_screen_removed");
            return PreconditionOutcome::Stop;
        }
        set_worker_error(&ctx.manager, gen_id, "目标屏幕暂不可用，等待恢复".to_string());
        wait_for_worker_budget(&ctx.manager, gen_id, Duration::from_millis(500));
        return PreconditionOutcome::RetryLater;
    };

    if let Ok(mut g) = ctx.manager.inner.lock() {
        if g.generation == gen_id && g.screen_label != target.label {
            g.screen_label = target.label.clone();
        }
    }
    PreconditionOutcome::Ready(target)
}

fn check_capture_schedule(
    ctx: &AutoScreenshotWorkerCtx,
    gen_id: u64,
    cfg: &AutoScreenshotConfig,
    target: &ResolvedScreenTarget,
    state: &mut AutoScreenshotWorkerState,
) -> CaptureSchedule {
    let cur_stream_key = target
        .frame_seq
        .as_ref()
        .map(|s| (Arc::as_ptr(s) as usize, s.load(Ordering::Acquire)));

    // If we were paused on a static stream (`stream_idle_paused`) and a new frame/keyframe has
    // arrived after at least `interval` since the last capture, capture immediately!
    let early_resume = state.stream_idle_paused
        && cur_stream_key.is_some()
        && cur_stream_key != state.last_stream_key
        && state
            .last_capture_at
            .is_none_or(|t| t.elapsed() >= state.interval);

    let now = Instant::now();
    if !early_resume && now < state.next_capture_at {
        let mut wait = state.next_capture_at.saturating_duration_since(now);
        if cfg.duration_secs > 0 {
            let rem = Duration::from_secs(cfg.duration_secs)
                .saturating_sub(state.started_at.elapsed());
            wait = wait.min(rem);
        }
        wait = wait.min(Duration::from_millis(500));
        wait_for_worker_budget(&ctx.manager, gen_id, wait);
        return CaptureSchedule::WaitAndContinue;
    }

    if cfg.mode == AutoScreenshotMode::OnChange
        && state.onchange_state.has_saved_frame()
        && cur_stream_key.is_some()
        && cur_stream_key == state.last_stream_key
    {
        state.stream_idle_paused = true;
        if let Ok(mut g) = ctx.manager.inner.lock() {
            if g.generation == gen_id {
                g.waiting_for_change = true;
                g.skipped_unchanged = g.skipped_unchanged.saturating_add(1);
                ctx.manager
                    .waiting_for_change_hint
                    .store(true, Ordering::Release);
            }
        }
        state.next_capture_at = Instant::now() + state.interval;
        wait_for_worker_budget(
            &ctx.manager,
            gen_id,
            state.interval.min(Duration::from_millis(500)),
        );
        return CaptureSchedule::WaitAndContinue;
    }
    state.stream_idle_paused = false;
    CaptureSchedule::CaptureNow { cur_stream_key }
}

fn capture_temp_screenshot(
    ctx: &AutoScreenshotWorkerCtx,
    gen_id: u64,
    cfg: &AutoScreenshotConfig,
    target: &ResolvedScreenTarget,
    state: &mut AutoScreenshotWorkerState,
) -> Option<CapturedTempPng> {
    let base_dir = crate::user_config::resolve_screenshot_base_dir_for_config(
        &ctx.screenshot_dir(),
        ctx.config_path.as_deref(),
    );
    let parts = super::gestures::local_date_time_now();
    let dated_dir = super::gestures::dated_screenshot_dir(&base_dir, parts);
    if let Err(e) = super::gestures::ensure_dated_screenshot_dir(&dated_dir) {
        warn!(
            "Continuous screenshot failed to create directory {}: {e:#}",
            dated_dir.display()
        );
        set_worker_error(&ctx.manager, gen_id, format!("创建截屏目录失败: {e}"));
        state.next_capture_at = Instant::now() + state.interval;
        return None;
    }

    state.temp_seq = state.temp_seq.wrapping_add(1);
    let tmp_path = dated_dir.join(format!(
        ".tmp-auto-{}-{}-{}.png",
        std::process::id(),
        gen_id,
        state.temp_seq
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
        let err_msg = format!("{e:#}");
        crate::log_events::emit(crate::log_events::LogEvent::AutoScreenshotCaptureFailed {
            screen_id: crate::log_events::Public(cfg.screen_id.as_str()),
            err: crate::log_events::Scrubbed(&err_msg),
        });
        set_worker_error(&ctx.manager, gen_id, format!("截屏失败: {e}"));
        state.next_capture_at = Instant::now() + state.interval;
        return None;
    }

    Some(CapturedTempPng {
        dated_dir,
        tmp_path,
        parts,
    })
}

fn evaluate_temp_screenshot_on_change(
    ctx: &AutoScreenshotWorkerCtx,
    gen_id: u64,
    cfg: &AutoScreenshotConfig,
    tmp_path: &std::path::Path,
    cur_stream_key: Option<(usize, u64)>,
    state: &mut AutoScreenshotWorkerState,
) -> OnChangeEvalOutcome {
    if cfg.mode != AutoScreenshotMode::OnChange {
        return OnChangeEvalOutcome::Proceed(None);
    }
    match std::fs::read(tmp_path) {
        Ok(bytes) => match state.onchange_state.evaluate(&bytes, cfg.min_change_percent) {
            OnChangeDecision::Skip { diff_percent } => {
                let _ = std::fs::remove_file(tmp_path);
                state.last_stream_key = cur_stream_key;
                if let Ok(mut g) = ctx.manager.inner.lock() {
                    if g.generation == gen_id {
                        g.waiting_for_change = true;
                        g.skipped_unchanged = g.skipped_unchanged.saturating_add(1);
                        if let Some(pct) = diff_percent {
                            g.last_change_percent = Some(pct);
                        }
                        g.last_error = None;
                        // Keep `waiting_for_change_hint` false for flowing identical streams
                        // so constant-FPS encoders (Linux/Windows/--all-intra) never wake-spin.
                        ctx.manager
                            .waiting_for_change_hint
                            .store(false, Ordering::Release);
                    }
                }
                state.next_capture_at = Instant::now() + state.interval;
                OnChangeEvalOutcome::SkipAndContinue
            }
            OnChangeDecision::Save(commit) => OnChangeEvalOutcome::Proceed(Some(commit)),
        },
        Err(e) => {
            let _ = std::fs::remove_file(tmp_path);
            set_worker_error(&ctx.manager, gen_id, format!("读取临时截屏失败: {e}"));
            state.next_capture_at = Instant::now() + state.interval;
            OnChangeEvalOutcome::SkipAndContinue
        }
    }
}

fn stop_reason_after_capture(max_count: u32, captured_count: u64) -> Option<&'static str> {
    if max_count > 0 && captured_count >= max_count as u64 {
        Some("max_count_reached")
    } else if max_count == 0 && captured_count >= UNBOUNDED_SAFETY_MAX_FRAMES {
        Some("safety_limit_reached")
    } else {
        None
    }
}

fn commit_captured_screenshot(
    ctx: &AutoScreenshotWorkerCtx,
    gen_id: u64,
    cfg: &AutoScreenshotConfig,
    captured: CapturedTempPng,
    pending_commit: Option<PendingOnChangeCommit>,
    cur_stream_key: Option<(usize, u64)>,
    state: &mut AutoScreenshotWorkerState,
) -> bool {
    // Verify we are still active and unlocked BEFORE committing `tmp_path` -> `dest_path`,
    // so a concurrent stop/lock never leaves an uncounted stray PNG on disk.
    if cfg.stop_on_lock && ctx.is_host_locked() {
        let _ = std::fs::remove_file(&captured.tmp_path);
        finish_worker_with_reason(ctx, gen_id, "host_screen_locked");
        return false;
    }
    {
        let g = ctx.manager.inner.lock().unwrap();
        if g.generation != gen_id || !g.running {
            let _ = std::fs::remove_file(&captured.tmp_path);
            return false;
        }
    }

    let tag = sanitize_screen_filename_tag(&cfg.screen_id);
    let ts = super::gestures::format_screenshot_timestamp(captured.parts);
    let stem = format!("auto_{tag}_{ts}");
    let dest_path = super::gestures::next_unique_png_path(&captured.dated_dir, &stem);
    if let Err(e) = std::fs::rename(&captured.tmp_path, &dest_path) {
        let _ = std::fs::remove_file(&captured.tmp_path);
        warn!("Continuous screenshot rename failed: {e:#}");
        set_worker_error(&ctx.manager, gen_id, format!("保存截屏失败: {e}"));
        state.next_capture_at = Instant::now() + state.interval;
        return true;
    }

    let saved_diff_pct = pending_commit.as_ref().and_then(|c| c.diff_percent);
    if let Some(commit) = pending_commit {
        state.onchange_state.commit(commit);
    }
    state.last_stream_key = cur_stream_key;
    state.last_capture_at = Some(Instant::now());
    let saved_str = dest_path.to_string_lossy().into_owned();
    let stop_reason_after = {
        let mut g = ctx.manager.inner.lock().unwrap();
        if g.generation != gen_id || !g.running {
            return false;
        }
        g.captured_count = g.captured_count.saturating_add(1);
        if let Some(pct) = saved_diff_pct {
            g.last_change_percent = Some(pct);
        }
        g.waiting_for_change = false;
        ctx.manager
            .waiting_for_change_hint
            .store(false, Ordering::Release);
        g.last_saved_path = Some(saved_str);
        g.last_saved_at_unix = Some(unix_now_secs());
        g.last_error = None;
        stop_reason_after_capture(cfg.max_count, g.captured_count)
    };
    if let Some(reason) = stop_reason_after {
        finish_worker_with_reason(ctx, gen_id, reason);
        return false;
    }
    state.next_capture_at = Instant::now() + state.interval;
    true
}

struct ScreenshotWorkerReclaimGuard;
impl Drop for ScreenshotWorkerReclaimGuard {
    fn drop(&mut self) {
        crate::platform::reclaim_idle_memory();
    }
}

fn run_auto_screenshot_worker(
    ctx: AutoScreenshotWorkerCtx,
    gen_id: u64,
    cfg: AutoScreenshotConfig,
) {
    // Declare guard BEFORE `state` so `state` (holding previous decoded RGBA frame buffers)
    // is dropped first and `reclaim_idle_memory()` returns the freed pages on worker exit.
    let _reclaim_on_exit = ScreenshotWorkerReclaimGuard;
    let mut state = AutoScreenshotWorkerState::new(&cfg);

    loop {
        let target = match check_worker_preconditions(&ctx, gen_id, &cfg, state.started_at) {
            PreconditionOutcome::Stop => return,
            PreconditionOutcome::RetryLater => continue,
            PreconditionOutcome::Ready(t) => t,
        };
        let cur_stream_key = match check_capture_schedule(&ctx, gen_id, &cfg, &target, &mut state) {
            CaptureSchedule::WaitAndContinue => continue,
            CaptureSchedule::CaptureNow { cur_stream_key } => cur_stream_key,
        };
        let Some(captured) = capture_temp_screenshot(&ctx, gen_id, &cfg, &target, &mut state)
        else {
            continue;
        };
        let pending_commit = match evaluate_temp_screenshot_on_change(
            &ctx,
            gen_id,
            &cfg,
            &captured.tmp_path,
            cur_stream_key,
            &mut state,
        ) {
            OnChangeEvalOutcome::SkipAndContinue => continue,
            OnChangeEvalOutcome::Proceed(commit) => commit,
        };
        if !commit_captured_screenshot(
            &ctx,
            gen_id,
            &cfg,
            captured,
            pending_commit,
            cur_stream_key,
            &mut state,
        ) {
            return;
        }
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

const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
const MAX_PNG_DIM: usize = 16_384;
const MAX_PNG_IDAT_BYTES: usize = 64 * 1024 * 1024;
const MAX_PNG_RAW_BYTES: usize = 128 * 1024 * 1024;
const THUMB_GRID_EDGE: usize = 64;
const THUMB_SAMPLE_EDGE: usize = 256;
/// Sum of |dR| + |dG| + |dB| per 64x64 cell to count as visually changed (~8/255 per channel),
/// filtering out subpixel/codec jitter while detecting real text, UI, or slide changes.
const THUMB_CELL_DIFF_L1_THRESHOLD: u16 = 24;

#[derive(Debug, Clone, PartialEq, Eq)]
struct PngThumb {
    width: u32,
    height: u32,
    grid_w: usize,
    grid_h: usize,
    cells: Vec<[u8; 3]>,
}

struct PendingOnChangeCommit {
    hash: [u8; 32],
    thumb: Option<PngThumb>,
    diff_percent: Option<f32>,
}

enum OnChangeDecision {
    Skip { diff_percent: Option<f32> },
    Save(PendingOnChangeCommit),
}

#[derive(Default)]
struct OnChangeVisualState {
    last_saved_hash: Option<[u8; 32]>,
    last_saved_thumb: Option<PngThumb>,
    last_skipped_hash: Option<[u8; 32]>,
    last_skipped_diff: Option<f32>,
}

impl OnChangeVisualState {
    fn has_saved_frame(&self) -> bool {
        self.last_saved_hash.is_some()
    }

    fn evaluate(&mut self, png_bytes: &[u8], min_change_percent: u8) -> OnChangeDecision {
        let hash = crate::trust::sha256(png_bytes);
        if self.last_saved_hash == Some(hash) {
            return OnChangeDecision::Skip {
                diff_percent: Some(0.0),
            };
        }
        if min_change_percent == 0 {
            return OnChangeDecision::Save(PendingOnChangeCommit {
                hash,
                thumb: None,
                diff_percent: None,
            });
        }
        if self.last_skipped_hash == Some(hash) {
            return OnChangeDecision::Skip {
                diff_percent: self.last_skipped_diff,
            };
        }

        let curr_thumb = extract_png_thumb_64x64(png_bytes);
        if let (Some(prev), Some(curr)) = (&self.last_saved_thumb, &curr_thumb) {
            let diff_pct = compute_thumb_change_percent(prev, curr);
            let rounded = (diff_pct * 10.0).round() / 10.0;
            if diff_pct < min_change_percent as f32 {
                // Remember this skipped hash to avoid redundant PNG decompression while static,
                // WITHOUT overwriting `last_saved_thumb` so cumulative edits still cross the threshold.
                self.last_skipped_hash = Some(hash);
                self.last_skipped_diff = Some(rounded);
                return OnChangeDecision::Skip {
                    diff_percent: Some(rounded),
                };
            }
            return OnChangeDecision::Save(PendingOnChangeCommit {
                hash,
                thumb: curr_thumb,
                diff_percent: Some(rounded),
            });
        }

        OnChangeDecision::Save(PendingOnChangeCommit {
            hash,
            thumb: curr_thumb,
            diff_percent: None,
        })
    }

    fn commit(&mut self, pending: PendingOnChangeCommit) {
        self.last_saved_hash = Some(pending.hash);
        self.last_saved_thumb = pending.thumb;
        self.last_skipped_hash = None;
        self.last_skipped_diff = None;
    }
}

#[inline]
fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a = a as i32;
    let b = b as i32;
    let c = c as i32;
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

struct ParsedPngData {
    width: u32,
    height: u32,
    bpp: usize,
    idat: Vec<u8>,
}

fn parse_png_ihdr(data: &[u8]) -> Option<(u32, u32, usize)> {
    if data.len() != 13 {
        return None;
    }
    let width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let bit_depth = data[8];
    let color_type = data[9];
    let compression = data[10];
    let filter = data[11];
    let interlace = data[12];
    if width == 0
        || height == 0
        || (width as usize) > MAX_PNG_DIM
        || (height as usize) > MAX_PNG_DIM
        || bit_depth != 8
        || compression != 0
        || filter != 0
        || interlace != 0
    {
        return None;
    }
    let bpp = match color_type {
        0 => 1, // Grayscale
        2 => 3, // RGB
        4 => 2, // Grayscale + Alpha
        6 => 4, // RGBA
        _ => return None,
    };
    Some((width, height, bpp))
}

fn parse_png_ihdr_and_idat(png_bytes: &[u8]) -> Option<ParsedPngData> {
    if png_bytes.len() < 33 || png_bytes[..8] != PNG_SIGNATURE {
        return None;
    }

    let mut pos = 8usize;
    let mut ihdr: Option<(u32, u32, usize)> = None;
    let mut idat = Vec::new();

    while pos + 12 <= png_bytes.len() {
        let len = u32::from_be_bytes([
            png_bytes[pos],
            png_bytes[pos + 1],
            png_bytes[pos + 2],
            png_bytes[pos + 3],
        ]) as usize;
        let chunk_type = &png_bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len)?;
        let next_pos = data_end.checked_add(4)?;
        if next_pos > png_bytes.len() {
            return None;
        }
        let data = &png_bytes[data_start..data_end];
        match chunk_type {
            b"IHDR" => {
                if ihdr.is_some() {
                    return None;
                }
                ihdr = Some(parse_png_ihdr(data)?);
            }
            b"IDAT" => {
                if ihdr.is_none() || idat.len().saturating_add(len) > MAX_PNG_IDAT_BYTES {
                    return None;
                }
                idat.extend_from_slice(data);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = next_pos;
    }

    let (width, height, bpp) = ihdr?;
    if idat.is_empty() {
        return None;
    }
    Some(ParsedPngData {
        width,
        height,
        bpp,
        idat,
    })
}

fn unfilter_png_scanline(
    filter: u8,
    src: &[u8],
    prev_row: &[u8],
    curr_row: &mut [u8],
    bpp: usize,
) -> bool {
    let row_bytes = curr_row.len();
    match filter {
        0 => curr_row.copy_from_slice(src),
        1 => {
            for i in 0..row_bytes {
                let a = if i >= bpp { curr_row[i - bpp] } else { 0 };
                curr_row[i] = src[i].wrapping_add(a);
            }
        }
        2 => {
            for i in 0..row_bytes {
                curr_row[i] = src[i].wrapping_add(prev_row[i]);
            }
        }
        3 => {
            for i in 0..row_bytes {
                let a = if i >= bpp { curr_row[i - bpp] as u16 } else { 0 };
                let b = prev_row[i] as u16;
                curr_row[i] = src[i].wrapping_add(((a + b) / 2) as u8);
            }
        }
        4 => {
            for i in 0..row_bytes {
                let (a, c) = if i >= bpp {
                    (curr_row[i - bpp], prev_row[i - bpp])
                } else {
                    (0, 0)
                };
                curr_row[i] = src[i].wrapping_add(paeth_predictor(a, prev_row[i], c));
            }
        }
        _ => return false,
    }
    true
}

struct ThumbGridAccum {
    w: usize,
    h: usize,
    bpp: usize,
    grid_w: usize,
    grid_h: usize,
    x_step: usize,
    y_step: usize,
    sums: Vec<[u64; 3]>,
    counts: Vec<u32>,
}

impl ThumbGridAccum {
    fn new(w: usize, h: usize, bpp: usize) -> Self {
        let grid_w = w.min(THUMB_GRID_EDGE);
        let grid_h = h.min(THUMB_GRID_EDGE);
        Self {
            w,
            h,
            bpp,
            grid_w,
            grid_h,
            x_step: (w / THUMB_SAMPLE_EDGE).max(1),
            y_step: (h / THUMB_SAMPLE_EDGE).max(1),
            sums: vec![[0u64; 3]; grid_w * grid_h],
            counts: vec![0u32; grid_w * grid_h],
        }
    }

    fn accumulate_row(&mut self, y: usize, curr_row: &[u8]) {
        if !y.is_multiple_of(self.y_step) && y + 1 != self.h {
            return;
        }
        let gy = (y * self.grid_h) / self.h;
        let row_offset = gy * self.grid_w;
        let mut x = 0usize;
        while x < self.w {
            let gx = (x * self.grid_w) / self.w;
            let px = x * self.bpp;
            let (r, g, b) = match self.bpp {
                1 | 2 => {
                    let v = curr_row[px];
                    (v, v, v)
                }
                _ => (curr_row[px], curr_row[px + 1], curr_row[px + 2]),
            };
            let idx = row_offset + gx;
            self.sums[idx][0] += r as u64;
            self.sums[idx][1] += g as u64;
            self.sums[idx][2] += b as u64;
            self.counts[idx] += 1;
            x += self.x_step;
        }
    }

    fn into_thumb(self, width: u32, height: u32) -> PngThumb {
        let mut cells = Vec::with_capacity(self.grid_w * self.grid_h);
        for i in 0..(self.grid_w * self.grid_h) {
            let c = self.counts[i].max(1) as u64;
            cells.push([
                (self.sums[i][0] / c) as u8,
                (self.sums[i][1] / c) as u8,
                (self.sums[i][2] / c) as u8,
            ]);
        }
        PngThumb {
            width,
            height,
            grid_w: self.grid_w,
            grid_h: self.grid_h,
            cells,
        }
    }
}

/// Pure-Rust 8-bit PNG decoder -> compact `<= 64x64` RGB area-averaged thumbnail for visual diff.
/// Supports Gray (0), RGB (2), GrayA (4), and RGBA (6) non-interlaced PNGs (all 5 scanline filters).
/// Returns `None` on malformed, oversized, or exotic PNGs so callers safely fall back to SHA-256.
fn extract_png_thumb_64x64(png_bytes: &[u8]) -> Option<PngThumb> {
    let parsed = parse_png_ihdr_and_idat(png_bytes)?;
    let w = parsed.width as usize;
    let h = parsed.height as usize;
    let row_bytes = w.checked_mul(parsed.bpp)?;
    let stride = row_bytes.checked_add(1)?;
    let expected_raw = h.checked_mul(stride)?;
    if expected_raw > MAX_PNG_RAW_BYTES {
        return None;
    }

    let raw =
        miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&parsed.idat, expected_raw).ok()?;
    if raw.len() < expected_raw {
        return None;
    }

    let mut accum = ThumbGridAccum::new(w, h, parsed.bpp);
    let mut prev_row = vec![0u8; row_bytes];
    let mut curr_row = vec![0u8; row_bytes];

    for y in 0..h {
        let row_slice = &raw[y * stride..(y + 1) * stride];
        if !unfilter_png_scanline(
            row_slice[0],
            &row_slice[1..],
            &prev_row,
            &mut curr_row,
            parsed.bpp,
        ) {
            return None;
        }
        accum.accumulate_row(y, &curr_row);
        std::mem::swap(&mut prev_row, &mut curr_row);
    }

    Some(accum.into_thumb(parsed.width, parsed.height))
}

fn compute_thumb_change_percent(prev: &PngThumb, curr: &PngThumb) -> f32 {
    if prev.width != curr.width
        || prev.height != curr.height
        || prev.grid_w != curr.grid_w
        || prev.grid_h != curr.grid_h
        || prev.cells.len() != curr.cells.len()
        || prev.cells.is_empty()
    {
        return 100.0;
    }
    let mut changed = 0usize;
    for (a, b) in prev.cells.iter().zip(curr.cells.iter()) {
        let l1 = (a[0] as i16 - b[0] as i16).unsigned_abs()
            + (a[1] as i16 - b[1] as i16).unsigned_abs()
            + (a[2] as i16 - b[2] as i16).unsigned_abs();
        if l1 >= THUMB_CELL_DIFF_L1_THRESHOLD {
            changed += 1;
        }
    }
    (changed as f32) * 100.0 / (prev.cells.len() as f32)
}

#[cfg(test)]
mod visual_diff_tests {
    use super::*;

    fn crc32(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    fn push_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut crc_buf = Vec::with_capacity(4 + data.len());
        crc_buf.extend_from_slice(kind);
        crc_buf.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_buf).to_be_bytes());
    }

    fn encode_test_png_rgba(w: u32, h: u32, pixels: &[[u8; 4]], filter_mode: u8) -> Vec<u8> {
        let mut raw = Vec::with_capacity((h as usize) * (1 + (w as usize) * 4));
        let row_bytes = (w as usize) * 4;
        let mut prev_row = vec![0u8; row_bytes];
        for y in 0..(h as usize) {
            let mut cur_row = vec![0u8; row_bytes];
            for x in 0..(w as usize) {
                let p = pixels[y * (w as usize) + x];
                cur_row[x * 4..x * 4 + 4].copy_from_slice(&p);
            }
            raw.push(filter_mode);
            match filter_mode {
                0 => raw.extend_from_slice(&cur_row),
                1 => {
                    for i in 0..row_bytes {
                        let a = if i >= 4 { cur_row[i - 4] } else { 0 };
                        raw.push(cur_row[i].wrapping_sub(a));
                    }
                }
                2 => {
                    for i in 0..row_bytes {
                        raw.push(cur_row[i].wrapping_sub(prev_row[i]));
                    }
                }
                4 => {
                    for i in 0..row_bytes {
                        let a = if i >= 4 { cur_row[i - 4] } else { 0 };
                        let b = prev_row[i];
                        let c = if i >= 4 { prev_row[i - 4] } else { 0 };
                        raw.push(cur_row[i].wrapping_sub(paeth_predictor(a, b, c)));
                    }
                }
                _ => raw.extend_from_slice(&cur_row),
            }
            prev_row = cur_row;
        }
        let compressed = miniz_oxide::deflate::compress_to_vec_zlib(&raw, 1);
        let mut png = Vec::new();
        png.extend_from_slice(&PNG_SIGNATURE);
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&w.to_be_bytes());
        ihdr[4..8].copy_from_slice(&h.to_be_bytes());
        ihdr[8] = 8; // bit depth
        ihdr[9] = 6; // RGBA
        push_png_chunk(&mut png, b"IHDR", &ihdr);
        push_png_chunk(&mut png, b"IDAT", &compressed);
        push_png_chunk(&mut png, b"IEND", &[]);
        png
    }

    #[test]
    fn png_visual_diff_handles_all_filters_and_cumulative_threshold() {
        let w = 64u32;
        let h = 64u32;
        let base_pixels = vec![[20, 30, 40, 255]; (w * h) as usize];
        let png_base = encode_test_png_rgba(w, h, &base_pixels, 4); // Paeth filter

        // Frame 1 (initial): always saved.
        let mut state = OnChangeVisualState::default();
        let OnChangeDecision::Save(c1) = state.evaluate(&png_base, 5) else {
            panic!("first frame must be saved");
        };
        state.commit(c1);

        // Identical frame with different PNG filter (different bytes/hash, identical pixels): 0% diff -> skipped.
        let png_same_sub = encode_test_png_rgba(w, h, &base_pixels, 1);
        assert_ne!(png_base, png_same_sub);
        match state.evaluate(&png_same_sub, 5) {
            OnChangeDecision::Skip { diff_percent } => {
                assert_eq!(diff_percent, Some(0.0));
            }
            OnChangeDecision::Save(_) => panic!("visually identical PNG should be skipped"),
        }

        // Tiny change (1.5% of cells = 64 pixels out of 4096, simulating clock/cursor blink):
        // must be SKIPPED when min_change_percent = 5.
        let mut minor_pixels = base_pixels.clone();
        for p in minor_pixels.iter_mut().take(64) {
            *p = [240, 240, 240, 255];
        }
        let png_minor = encode_test_png_rgba(w, h, &minor_pixels, 2);
        match state.evaluate(&png_minor, 5) {
            OnChangeDecision::Skip { diff_percent } => {
                let pct = diff_percent.expect("diff_percent should be reported");
                assert!(
                    (pct - 1.6).abs() < 0.3,
                    "expected ~1.6% diff, got {pct}%"
                );
            }
            OnChangeDecision::Save(_) => panic!("1.6% minor change must be skipped at 5% threshold"),
        }

        // Cumulative edit: add another 4% changed pixels (total ~5.5% vs last SAVED frame):
        // because skipped frames never overwrite `last_saved_thumb`, this MUST now save!
        let mut cum_pixels = minor_pixels.clone();
        for p in cum_pixels.iter_mut().skip(64).take(164) {
            *p = [240, 240, 240, 255];
        }
        let png_cum = encode_test_png_rgba(w, h, &cum_pixels, 0);
        match state.evaluate(&png_cum, 5) {
            OnChangeDecision::Save(commit) => {
                let pct = commit.diff_percent.expect("diff_percent should be reported");
                assert!(pct >= 5.0, "expected >=5% cumulative diff, got {pct}%");
                state.commit(commit);
            }
            OnChangeDecision::Skip { diff_percent } => {
                panic!("cumulative 5.5% diff vs last saved frame must save, got Skip({diff_percent:?})");
            }
        }

        // Dimension change -> 100% diff -> always saved even at threshold 100%.
        let resized_pixels = vec![[20, 30, 40, 255]; (32 * 32) as usize];
        let png_resized = encode_test_png_rgba(32, 32, &resized_pixels, 0);
        match state.evaluate(&png_resized, 100) {
            OnChangeDecision::Save(commit) => {
                assert_eq!(commit.diff_percent, Some(100.0));
            }
            OnChangeDecision::Skip { .. } => panic!("dimension change must be 100% diff"),
        }
    }
}
