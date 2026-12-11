use super::flow_control::{
    broadcast_to_web_subscribers_tagged, send_frame_to_web_subscribers_for_target,
    stable_display_serial, ActiveCapture, StreamTelemetry, WebAbrAccum, WebStreamSubscription,
    WebSubscriberEntry,
};
use super::{SessionRegistry, SessionSnapshot, WebScreenSnapshot, WebViewerSnapshot};
use crate::abr::{AbrController, AbrStatusSnapshot, AbrTargets, AbrWindowSample};
use crate::config::{CaptureMode, WebScreenMode};
use crate::platform::{
    bounded_frame_channel, clamp_pixel_dimensions, latest_frame_channel, CaptureParams,
    EncodedFrame, RecvFrameError,
};
use anyhow::{anyhow, Result};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// Canonical typed representation of a target screen identifier (`main`, `independent`,
/// `vd:<id>`, `display:<id>`, `window:<wid>`, `ipad:<key>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ScreenTarget {
    Main,
    Independent,
    VirtualDisplay(u64),
    Display(u32),
    Window(u32),
    /// Lowercased non-empty key, device fingerprint, or device name.
    Ipad(String),
}

impl ScreenTarget {
    /// Parse a user/API target screen identifier into its canonical typed form (`None` = default/invalid).
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("default") || s.eq_ignore_ascii_case("auto") {
            return None;
        }
        if s.eq_ignore_ascii_case("main") {
            return Some(Self::Main);
        }
        if s.eq_ignore_ascii_case("independent") || s.eq_ignore_ascii_case("web:independent") {
            return Some(Self::Independent);
        }
        if let Some(rest) = s.strip_prefix("vd:").or_else(|| s.strip_prefix("virtual:")) {
            let id = rest.trim().parse::<u64>().ok()?;
            return (id > 0).then_some(Self::VirtualDisplay(id));
        }
        if let Some(rest) = s.strip_prefix("ipad:") {
            let trimmed = rest.trim();
            return (!trimmed.is_empty()).then(|| Self::Ipad(trimmed.to_ascii_lowercase()));
        }
        if let Some(rest) = s.strip_prefix("display:") {
            let did = rest.trim().parse::<u32>().ok()?;
            return (did > 0).then_some(Self::Display(did));
        }
        if let Some(rest) = s.strip_prefix("window:") {
            let wid = rest.trim().parse::<u32>().ok()?;
            return (wid > 0).then_some(Self::Window(wid));
        }
        None
    }

    pub fn is_window(&self) -> bool {
        matches!(self, Self::Window(_))
    }
}

impl std::fmt::Display for ScreenTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Main => f.write_str("main"),
            Self::Independent => f.write_str("independent"),
            Self::VirtualDisplay(id) => write!(f, "vd:{id}"),
            Self::Display(did) => write!(f, "display:{did}"),
            Self::Window(wid) => write!(f, "window:{wid}"),
            Self::Ipad(key) => write!(f, "ipad:{key}"),
        }
    }
}

/// Normalize a user/API target screen identifier into its canonical form (`None` = follow global default).
pub fn normalize_target_screen_id(raw: Option<&str>) -> Option<String> {
    raw.and_then(ScreenTarget::parse).map(|t| t.to_string())
}

/// Returns `true` if `target` refers to a macOS single-window share (`window:<wid>`), which is strictly view-only.
pub fn is_window_target_screen(target: Option<&str>) -> bool {
    target
        .and_then(ScreenTarget::parse)
        .is_some_and(|t| t.is_window())
}

impl SessionRegistry {
    pub fn supports_hidpi(&self) -> bool {
        self.backend.supports_hidpi()
    }

    pub fn supports_window_capture(&self) -> bool {
        self.backend.supports_window_capture()
    }

    pub fn list_shareable_windows(&self) -> Vec<crate::platform::ShareableWindowInfo> {
        if !self.backend.supports_window_capture() {
            return Vec::new();
        }
        let fresh = self.backend.list_shareable_windows();
        if let Ok(mut g) = self.cached_shareable_windows.lock() {
            *g = Some((Instant::now(), fresh.clone()));
        }
        fresh
    }

    /// Return a short-TTL (1.5s) cached window list for background `/api/admin/state` polling so
    /// frequent admin polls do not hammer macOS WindowServer with `CGWindowListCopyWindowInfo`.
    pub fn list_shareable_windows_cached(&self) -> Vec<crate::platform::ShareableWindowInfo> {
        if !self.backend.supports_window_capture() {
            return Vec::new();
        }
        const WINDOW_LIST_CACHE_TTL: Duration = Duration::from_millis(1500);
        if let Ok(g) = self.cached_shareable_windows.lock() {
            if let Some((ts, ref list)) = *g {
                if ts.elapsed() < WINDOW_LIST_CACHE_TTL {
                    return list.clone();
                }
            }
        }
        self.list_shareable_windows()
    }

    /// Bring a shareable macOS window (including Stage Manager / minimized windows) to the foreground
    /// and invalidate the cached window list so the next poll reflects `on_screen = true`.
    pub fn activate_shareable_window(&self, window_id: u32) -> Result<Vec<crate::platform::ShareableWindowInfo>> {
        if !self.backend.supports_window_capture() {
            anyhow::bail!("当前平台暂不支持单窗口唤起（仅 macOS 支持）");
        }
        if window_id == 0 {
            anyhow::bail!("无效的窗口 ID");
        }
        self.backend.activate_shareable_window(window_id)?;
        if let Ok(mut g) = self.cached_shareable_windows.lock() {
            *g = None;
        }
        Ok(self.list_shareable_windows())
    }

    /// Strict 5-layer security gate for controller-only explicit clipboard sync.
    fn assert_web_viewer_clipboard_allowed(&self, viewer_id: u64) -> Result<()> {
        if self.is_low_power() {
            anyhow::bail!("当前处于省电模式，已禁用剪贴板同步");
        }
        if self.is_host_lock_paused_web() || self.is_web_lock_disconnect_blocking() {
            anyhow::bail!("主机已锁屏，禁止读写主机剪贴板");
        }
        let target_screen = {
            let subs = self.web_subscribers.lock().unwrap();
            let Some(sub) = subs.iter().find(|s| s.id == viewer_id) else {
                anyhow::bail!("当前连接无效");
            };
            if sub.is_preview_only {
                anyhow::bail!("本机预览窗为只读模式，不可读写主机剪贴板");
            }
            sub.target_screen.clone()
        };
        if is_window_target_screen(target_screen.as_deref()) {
            anyhow::bail!("单窗口共享为严格只读模式，禁止剪贴板同步");
        }
        if !self.is_web_viewer_controller(viewer_id) {
            anyhow::bail!("剪贴板同步仅限当前主控观众使用");
        }
        Ok(())
    }

    /// Read plain UTF-8 text from host clipboard strictly for the active remote controller.
    pub fn read_host_clipboard_for_viewer(&self, viewer_id: u64) -> Result<String> {
        self.assert_web_viewer_clipboard_allowed(viewer_id)?;
        self.backend.read_clipboard_text()
    }

    /// Write plain UTF-8 text (<= 64 KiB) to host clipboard strictly for the active remote controller.
    pub fn write_host_clipboard_for_viewer(&self, viewer_id: u64, text: &str) -> Result<()> {
        self.assert_web_viewer_clipboard_allowed(viewer_id)?;
        if text.len() > crate::platform::MAX_CLIPBOARD_BYTES {
            anyhow::bail!("剪贴板文本超出 64 KiB 上限");
        }
        self.backend.write_clipboard_text(text)
    }

    /// Returns `true` when `target` is a `window:<wid>` whose latest window-list snapshot
    /// reports `on_screen == false` (minimized to Dock or parked on another macOS Space).
    pub fn is_target_window_offscreen(&self, target: &str) -> bool {
        let Some(wid) = target
            .strip_prefix("window:")
            .and_then(|s| s.parse::<u32>().ok())
        else {
            return false;
        };
        self.list_shareable_windows_cached()
            .into_iter()
            .find(|w| w.id == wid)
            .is_some_and(|w| !w.on_screen)
    }

    pub fn supports_independent_web_screen(&self) -> bool {
        self.backend.supports_virtual_display()
            && self.config.mode == crate::config::CaptureMode::Extend
    }

    pub fn web_screen_mode(&self) -> WebScreenMode {
        WebScreenMode::from_u8(self.web_screen_mode.load(Ordering::Acquire))
    }

    pub fn is_web_independent_screen(&self) -> bool {
        self.web_screen_mode() == WebScreenMode::Independent
    }

    pub fn current_web_stream_source(&self) -> &'static str {
        let standalone = self.standalone_web_capture.lock().unwrap();
        let map = self.sessions.lock().unwrap();
        let mode = self.web_screen_mode();
        if standalone.is_some() {
            if mode == WebScreenMode::Main {
                "main"
            } else {
                "standalone"
            }
        } else if mode == WebScreenMode::FollowIpad && map.values().any(|s| s.capture.is_some()) {
            "ipad"
        } else {
            "idle"
        }
    }

    pub fn web_screen_info(&self) -> WebScreenSnapshot {
        let vs = self.video_settings();
        let low_power = self.is_low_power();
        let trusted_prefs: std::collections::HashMap<String, crate::trust::DevicePreferences> = self
            .trust_store
            .list()
            .into_iter()
            .map(|d| (d.fingerprint, d.prefs))
            .collect();
        let supports_hidpi = self.backend.supports_hidpi();
        let eff_web_hidpi = if supports_hidpi { vs.web_hidpi.max(1) } else { 1 };
        let mode = self.web_screen_mode();
        let independent = mode == WebScreenMode::Independent;
        let supported = self.supports_independent_web_screen();
        // Consistent lock order: `standalone_web_capture` -> `sessions` -> `web_subscribers`.
        let standalone = self.standalone_web_capture.lock().unwrap();
        let map = self.sessions.lock().unwrap();
        let subs = self.web_subscribers.lock().unwrap();

        if let Some(ref cap) = *standalone {
            let (lw, lh) = self.resolve_web_dimensions(&vs);
            let (w, h) = cap
                .actual_size
                .lock()
                .ok()
                .map(|g| *g)
                .filter(|&(aw, ah)| aw > 0 && ah > 0)
                .unwrap_or((lw * eff_web_hidpi, lh * eff_web_hidpi));
            return WebScreenSnapshot {
                mode,
                independent,
                supported,
                active: true,
                source: if mode == WebScreenMode::Main {
                    "main"
                } else {
                    "standalone"
                }
                .to_string(),
                width: w,
                height: h,
                logical_width: lw,
                logical_height: lh,
                hidpi: eff_web_hidpi,
            };
        }

        if mode == WebScreenMode::FollowIpad {
            let follow_sid = self.web_follow_ipad_session_id.load(Ordering::Acquire);
            let owner_sess = if follow_sid != 0 {
                map.values()
                    .find(|s| s.id == follow_sid && s.capture.is_some())
            } else {
                None
            };
            if let Some(sess) = owner_sess.or_else(|| map.values().find(|s| s.capture.is_some())) {
                let dev_prefs = sess
                    .fingerprint
                    .as_deref()
                    .and_then(|fp| trusted_prefs.get(&fp.to_ascii_lowercase()));
                let sess_vs = Self::overlay_device_prefs(vs.clone(), dev_prefs, low_power);
                let eff_ipad_hidpi = if supports_hidpi {
                    sess_vs.hidpi.max(1)
                } else {
                    1
                };
                let (lw, lh) = sess
                    .handshake
                    .as_ref()
                    .map(|hs| Self::resolve_dimensions_for_settings(hs, &sess_vs, supports_hidpi))
                    .unwrap_or((0, 0));
                let (w, h) = sess
                    .capture
                    .as_ref()
                    .and_then(|c| c.actual_size.lock().ok().map(|g| *g))
                    .filter(|&(aw, ah)| aw > 0 && ah > 0)
                    .unwrap_or((lw, lh));
                return WebScreenSnapshot {
                    mode,
                    independent,
                    supported,
                    active: !subs.is_empty(),
                    source: "ipad".to_string(),
                    width: w,
                    height: h,
                    logical_width: lw,
                    logical_height: lh,
                    hidpi: eff_ipad_hidpi,
                };
            }
        }

        let (lw, lh) = self.resolve_web_dimensions(&vs);
        WebScreenSnapshot {
            mode,
            independent,
            supported,
            active: false,
            source: "idle".to_string(),
            width: 0,
            height: 0,
            logical_width: lw,
            logical_height: lh,
            hidpi: eff_web_hidpi,
        }
    }

    /// Toggle whether Web viewers always use an independent virtual extended display (`true`)
    /// or reuse an active iPad extended display when one is connected (`false`).
    pub fn set_web_independent_screen(&self, enabled: bool) -> Result<bool> {
        let target = if enabled {
            WebScreenMode::Independent
        } else {
            WebScreenMode::FollowIpad
        };
        let applied = self.set_web_screen_mode_inner(target, true)?;
        Ok(applied == WebScreenMode::Independent)
    }

    /// Set the Web screen source mode (`follow_ipad`, `independent`, or `main`) live.
    pub fn set_web_screen_mode(&self, mode: WebScreenMode) -> Result<WebScreenMode> {
        self.set_web_screen_mode_inner(mode, true)
    }

    /// Pre-validate whether switching to `mode` is supported and within `max_extended_screens`
    /// BEFORE `handle_admin_settings` mutates unrelated fields (`max_web_viewers`, `p2p_relay_enabled`)
    /// (Iter-7 P2-C3).
    pub fn validate_web_screen_mode_switch(
        &self,
        mode: WebScreenMode,
        pending_max_ext: Option<usize>,
        pending_max_web: Option<usize>,
    ) -> Result<()> {
        if mode != WebScreenMode::Independent {
            return Ok(());
        }
        if !self.supports_independent_web_screen() {
            return Err(anyhow!(
                "当前平台或采集模式不支持独立虚拟扩展屏（仅 macOS Extend 模式支持）"
            ));
        }
        if pending_max_web == Some(0) {
            return Ok(());
        }
        let standalone = self.standalone_web_capture.lock().unwrap();
        let map = self.sessions.lock().unwrap();
        let subs = self.web_subscribers.lock().unwrap();
        let max_ext = pending_max_ext
            .map(|v| v.min(32))
            .unwrap_or_else(|| self.max_extended_screens());
        let auth_sessions = map.values().filter(|s| s.authorized).count();
        let already_has_virtual_standalone =
            standalone.is_some() && self.web_screen_mode() == WebScreenMode::Independent;
        if !subs.is_empty()
            && !already_has_virtual_standalone
            && max_ext > 0
            && (auth_sessions + 1) > max_ext
        {
            return Err(anyhow!(
                "扩展屏数量已达上限（{max_ext}，当前已有 {auth_sessions} 块设备扩展屏，无法切换为独立虚拟扩展屏）"
            ));
        }
        Ok(())
    }

    pub(super) fn set_web_screen_mode_inner(
        &self,
        mode: WebScreenMode,
        persist: bool,
    ) -> Result<WebScreenMode> {
        let _mode_guard = self.web_mode_lock.lock().unwrap();
        if mode == WebScreenMode::Independent && !self.supports_independent_web_screen() {
            return Err(anyhow!(
                "当前平台或采集模式不支持独立虚拟扩展屏（仅 macOS Extend 模式支持）"
            ));
        }
        // Enforce `max_extended_screens` before switching live into Independent mode when
        // Web viewers are connected and authorized iPads already saturate the virtual-screen quota.
        if mode == WebScreenMode::Independent {
            let standalone = self.standalone_web_capture.lock().unwrap();
            let map = self.sessions.lock().unwrap();
            let subs = self.web_subscribers.lock().unwrap();
            let max_ext = self.max_extended_screens();
            let auth_sessions = map.values().filter(|s| s.authorized).count();
            let already_has_virtual_standalone =
                standalone.is_some() && self.web_screen_mode() == WebScreenMode::Independent;
            if !subs.is_empty()
                && !already_has_virtual_standalone
                && max_ext > 0
                && (auth_sessions + 1) > max_ext
            {
                return Err(anyhow!(
                    "扩展屏数量已达上限（{max_ext}，当前已有 {auth_sessions} 块设备扩展屏，无法切换为独立虚拟扩展屏）"
                ));
            }
        }
        let prev_mode = self.web_screen_mode();
        if mode == prev_mode {
            if persist && self.persisted_baseline.lock().unwrap().web_screen_mode != mode {
                self.persist_config_patch(|c| {
                    c.web_screen_mode = mode;
                    c.web_independent_screen = mode == WebScreenMode::Independent;
                });
            }
            return Ok(mode);
        }

        info!("Runtime setting updated: web_screen_mode={:?}", mode);
        // Revoke any active Web controller following the global default screen so switching
        // global screen mode (e.g. virtual -> main) can never escalate control to a different screen.
        self.revoke_web_controller("web_screen_mode_changed");
        crate::debug_trace::record(
            "web_screen",
            "mode_changed",
            serde_json::json!({
                "mode": mode.as_str(),
                "independent": mode == WebScreenMode::Independent,
            }),
        );

        // Under `web_mode_lock`, tear down any existing standalone/main capture BEFORE switching
        // `web_screen_mode` or spawning a replacement capture so frames NEVER interleave.
        let prev_cap = {
            let mut standalone = self.standalone_web_capture.lock().unwrap();
            let map = self.sessions.lock().unwrap();
            let has_ipad = map.values().any(|s| s.capture.is_some());
            // Keep existing standalone virtual screen only when switching FollowIpad <-> Independent
            // with no iPad connected (both use the exact same virtual extended display).
            let same_virtual_backing = matches!(
                (prev_mode, mode),
                (WebScreenMode::FollowIpad, WebScreenMode::Independent)
                    | (WebScreenMode::Independent, WebScreenMode::FollowIpad)
            ) && !has_ipad;
            if same_virtual_backing {
                None
            } else {
                standalone.take()
            }
        };
        let prev_was_independent = prev_cap.as_ref().is_some_and(|c| c.owns_virtual_display);
        let had_prev_cap = prev_cap.is_some();
        if let Some(mut cap) = prev_cap {
            cap.shutdown();
            if let Ok(mut lf) = self.last_standalone_web_frame.lock() {
                *lf = None;
            }
        }

        if mode != WebScreenMode::FollowIpad {
            // Publish the new non-FollowIpad mode FIRST so no racing iPad thread can re-claim
            // `web_follow_ipad_session_id` before clearing owner, cached IDR, and bumping epoch (Iter-8 P2-B3).
            self.web_screen_mode.store(mode.as_u8(), Ordering::Release);
            self.web_follow_ipad_session_id.store(0, Ordering::Release);
            if let Ok(mut g) = self.standalone_web_resume_after.lock() {
                *g = None;
            }
            if let Ok(mut lf) = self.last_ipad_web_frame.lock() {
                *lf = None;
            }
            self.bump_web_source_epoch();
        } else {
            self.bump_web_source_epoch();
            self.web_screen_mode.store(mode.as_u8(), Ordering::Release);
        }
        let (has_default_viewers, has_ipad) = {
            let map = self.sessions.lock().unwrap();
            let subs = self.web_subscribers.lock().unwrap();
            (
                subs.iter().any(|s| s.target_screen.is_none()),
                map.values().any(|s| s.capture.is_some()),
            )
        };
        let need_dedicated = has_default_viewers && (mode != WebScreenMode::FollowIpad || !has_ipad);
        if need_dedicated {
            if let Err(e) = self.ensure_standalone_web_capture_locked() {
                self.web_screen_mode
                    .store(prev_mode.as_u8(), Ordering::Release);
                self.bump_web_source_epoch();
                // Restore previous dedicated standalone/main capture ONLY if we tore one down before
                // the failed switch so active Web viewers never remain stuck black (Iter-6 P2-A4).
                if had_prev_cap {
                    let _ = self.ensure_standalone_web_capture_locked();
                }
                self.sync_capture_pause_states();
                self.request_keyframe_for_target(None);
                drop(_mode_guard);
                if prev_was_independent {
                    self.on_independent_web_capture_stopped();
                }
                return Err(e);
            }
        }
        self.sync_capture_pause_states();
        self.request_keyframe_for_target(None);
        if persist {
            self.persist_config_patch(|c| {
                c.web_screen_mode = mode;
                c.web_independent_screen = mode == WebScreenMode::Independent;
            });
        }
        drop(_mode_guard);
        // Reset any iPads mirroring `"independent"` strictly OUTSIDE `web_mode_lock` whenever an
        // independent virtual Web display was torn down (even if another custom capture exists,
        // because they own distinct CGDirectDisplayIDs).
        if prev_was_independent {
            self.on_independent_web_capture_stopped();
        }
        Ok(mode)
    }

    pub fn list_sessions(&self) -> Vec<SessionSnapshot> {
        let base_vs = self.video_settings();
        let low_power = self.is_low_power();
        let trusted_prefs: std::collections::HashMap<String, crate::trust::DevicePreferences> = self
            .trust_store
            .list()
            .into_iter()
            .map(|d| (d.fingerprint, d.prefs))
            .collect();
        let supports_hidpi = self.backend.supports_hidpi();
        let mut entries: Vec<_> = {
            let map = self.sessions.lock().unwrap();
            map.iter()
                .map(|(key, s)| {
                    let dev_prefs = s
                        .fingerprint
                        .as_deref()
                        .and_then(|fp| trusted_prefs.get(&fp.to_ascii_lowercase()));
                    let vs = Self::overlay_device_prefs(base_vs.clone(), dev_prefs, low_power);
                    let eff_hidpi = if supports_hidpi { vs.hidpi.max(1) } else { 1 };
                    let (phys_w, phys_h) = s
                        .handshake
                        .as_ref()
                        .map(|hs| hs.effective_resolution())
                        .unwrap_or((0, 0));
                    let (lw, lh) = s
                        .handshake
                        .as_ref()
                        .map(|hs| Self::resolve_dimensions_for_settings(hs, &vs, supports_hidpi))
                        .unwrap_or((0, 0));
                    let (w, h) = s
                        .capture
                        .as_ref()
                        .and_then(|c| c.actual_size.lock().ok().map(|g| *g))
                        .filter(|&(aw, ah)| aw > 0 && ah > 0)
                        .unwrap_or((lw, lh));
                    let (display_id, handle_bounds) = s
                        .capture
                        .as_ref()
                        .and_then(|c| {
                            c.handle
                                .try_lock()
                                .ok()
                                .map(|h| (h.display_id(), h.display_bounds()))
                        })
                        .unwrap_or((None, None));
                    let backing_exact =
                        lw > 0 && lh > 0 && w == lw * eff_hidpi && h == lh * eff_hidpi;
                    let panel_exact = if phys_w > 0 && phys_h > 0 && w > 0 && h > 0 {
                        (phys_w % w == 0 || w % phys_w == 0)
                            && (phys_h % h == 0 || h % phys_h == 0)
                    } else {
                        true
                    };
                    let is_pixel_exact = backing_exact && panel_exact;
                    let host_lock_paused = self.host_lock_paused_ipad.load(Ordering::Acquire);
                    let (frames_sent, actual_fps, actual_bitrate_kbps, capture_backend) = s
                        .capture
                        .as_ref()
                        .map(|c| {
                            let fs = c.telemetry.frames_sent.load(Ordering::Relaxed);
                            let fps = c.telemetry.actual_fps_x10.load(Ordering::Relaxed) as f32 / 10.0;
                            let kbps = c.telemetry.actual_bitrate_kbps.load(Ordering::Relaxed);
                            let backend = c
                                .telemetry
                                .backend_label
                                .lock()
                                .ok()
                                .and_then(|g| g.clone());
                            (fs, fps, kbps, backend)
                        })
                        .unwrap_or((0, 0.0, 0, None));
                    (
                        SessionSnapshot {
                            id: s.id,
                            key: key.clone(),
                            transport: if s.is_usb { "usb" } else { "wifi" }.to_string(),
                            fingerprint: s.fingerprint.clone(),
                            uid: s.handshake.as_ref().map(|hs| hs.uid.clone()),
                            name: s.handshake.as_ref().map(|hs| hs.name.clone()),
                            model: s.handshake.as_ref().map(|hs| hs.model.clone()),
                            authorized: s.authorized,
                            awaiting_confirm: s.awaiting_confirm,
                            streaming: s.capture.is_some(),
                            stream_paused: s.stream_paused.load(Ordering::Acquire)
                                || host_lock_paused,
                            width: w,
                            height: h,
                            native_width: phys_w,
                            native_height: phys_h,
                            logical_width: lw,
                            logical_height: lh,
                            hidpi: eff_hidpi,
                            integer_scale: vs.integer_scale,
                            is_pixel_exact,
                            connected_secs: s.connected_at.elapsed().as_secs(),
                            connected_at_unix: s.connected_at_unix,
                            idle_secs: s.last_activity.elapsed().as_secs(),
                            in_flight: s.flow.in_flight(),
                            max_in_flight: s.flow.max_in_flight(),
                            auto_max_in_flight: self.is_auto_max_in_flight(),
                            dropped_frames: s.flow.dropped_frames(),
                            frames_sent,
                            actual_fps,
                            actual_bitrate_kbps,
                            capture_backend,
                            udp_cursor: !s.is_usb
                                && s.handshake.as_ref().is_some_and(|hs| hs.udp_port > 0)
                                && s.udp_cursor_enabled.load(Ordering::Acquire),
                            abr: s
                                .capture
                                .as_ref()
                                .and_then(|c| c.abr_status.lock().ok().map(|g| *g)),
                            target_screen: s.target_screen.clone(),
                            screen_label: String::new(),
                        },
                        display_id,
                        handle_bounds,
                        s.capture.as_ref().map(|c| c.owns_virtual_display),
                    )
                })
                .collect()
        };
        let default_ipad_label = if self.backend.supports_virtual_display()
            && self.effective_ipad_capture_mode() == crate::config::CaptureMode::Extend
        {
            "独立扩展屏"
        } else {
            "电脑主屏幕"
        };
        // Reconcile reported logical dimensions and screen labels OUTSIDE `self.sessions` lock
        // so `describe_target_screen` (which may inspect `sessions` / `standalone_virtual_displays`)
        // can NEVER self-deadlock when iPad A mirrors iPad B.
        for (snap, did_opt, handle_bounds, owns_vd) in &mut entries {
            snap.screen_label = match snap.target_screen.as_deref() {
                Some(t) if t.eq_ignore_ascii_case("extend") => "独立扩展屏".to_string(),
                Some(t) => self.describe_target_screen(Some(t)),
                None => match *owns_vd {
                    Some(true) => "独立扩展屏".to_string(),
                    Some(false) => "电脑主屏幕".to_string(),
                    None => default_ipad_label.to_string(),
                },
            };
            let bounds_opt = did_opt
                .and_then(|did| self.backend.display_bounds(did))
                .or(*handle_bounds);
            if let Some((_, _, bw, bh)) = bounds_opt {
                if bw >= 320 && bh >= 240 {
                    snap.logical_width = bw;
                    snap.logical_height = bh;
                    let backing_exact = snap.width == bw * snap.hidpi
                        && snap.height == bh * snap.hidpi;
                    let panel_exact = if snap.native_width > 0
                        && snap.native_height > 0
                        && snap.width > 0
                        && snap.height > 0
                    {
                        (snap.native_width % snap.width == 0
                            || snap.width % snap.native_width == 0)
                            && (snap.native_height % snap.height == 0
                                || snap.height % snap.native_height == 0)
                    } else {
                        true
                    };
                    snap.is_pixel_exact = backing_exact && panel_exact;
                }
            }
        }
        let mut out: Vec<SessionSnapshot> = entries.into_iter().map(|(s, _, _, _)| s).collect();
        out.sort_by_key(|s| s.id);
        out
    }

    pub fn describe_target_screen(&self, target: Option<&str>) -> String {
        self.describe_target_screen_with_windows(target, None)
    }

    /// Restart the standalone Web capture when the global mirror target changes while in `WebScreenMode::Main`.
    pub(super) fn restart_standalone_web_capture_if_mirror_mode(&self) {
        let _mode_guard = self.web_mode_lock.lock().unwrap();
        if self.web_screen_mode() != WebScreenMode::Main {
            return;
        }
        self.revoke_web_controller("web_mirror_screen_changed");
        let old = {
            let mut standalone = self.standalone_web_capture.lock().unwrap();
            standalone.take()
        };
        if let Some(mut cap) = old {
            self.bump_web_source_epoch();
            if let Ok(mut lf) = self.last_standalone_web_frame.lock() {
                *lf = None;
            }
            cap.shutdown();
        }
        self.screen_label_epoch.fetch_add(1, Ordering::AcqRel);
        let has_default_viewers = self
            .web_subscribers
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.target_screen.is_none());
        if has_default_viewers {
            let _ = self.ensure_standalone_web_capture_locked();
        }
        self.wake_all_web_viewers();
    }

    pub(crate) fn describe_target_screen_with_windows(
        &self,
        target: Option<&str>,
        windows: Option<&[crate::platform::ShareableWindowInfo]>,
    ) -> String {
        let Some(id) = target else {
            return match self.web_screen_mode() {
                WebScreenMode::Main => {
                    let mirror_sid = self.web_mirror_screen();
                    if mirror_sid.is_empty() || mirror_sid == "main" {
                        "跟随默认（电脑主屏幕）".to_string()
                    } else {
                        let label = self.describe_target_screen_with_windows(
                            Some(mirror_sid.as_str()),
                            windows,
                        );
                        format!("跟随默认（镜像：{label}）")
                    }
                }
                WebScreenMode::Independent => "跟随默认（独立网页副屏）".to_string(),
                WebScreenMode::FollowIpad => "跟随默认（跟随 iPad）".to_string(),
            };
        };
        let Some(parsed) = ScreenTarget::parse(id) else {
            return id.to_string();
        };
        match parsed {
            ScreenTarget::Main => "电脑主屏幕".to_string(),
            ScreenTarget::Independent => "独立网页副屏".to_string(),
            ScreenTarget::VirtualDisplay(vd_id) => {
                if let Some(vd) = self
                    .standalone_virtual_displays
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|v| v.id == vd_id)
                {
                    return format!("虚拟屏 · {}", vd.name);
                }
                format!("虚拟屏 #{vd_id}")
            }
            ScreenTarget::Ipad(ref fp_lc) => {
                if let Ok(map) = self.sessions.lock() {
                    if let Some((k, sess)) = map.iter().find(|(k, s)| {
                        s.fingerprint
                            .as_deref()
                            .is_some_and(|fp| fp.eq_ignore_ascii_case(fp_lc))
                            || s.handshake
                                .as_ref()
                                .is_some_and(|h| h.name.trim().eq_ignore_ascii_case(fp_lc))
                            || k.eq_ignore_ascii_case(fp_lc)
                    }) {
                        let name = sess
                            .handshake
                            .as_ref()
                            .map(|h| h.name.trim())
                            .filter(|n| !n.is_empty())
                            .unwrap_or(k.as_str());
                        return format!("iPad · {name}");
                    }
                }
                "iPad 扩展屏".to_string()
            }
            ScreenTarget::Display(did) => {
                if let Some((_, name, _, _, _, _)) = self
                    .backend
                    .list_additional_displays()
                    .into_iter()
                    .find(|(d, _, _, _, _, _)| *d == did)
                {
                    return name;
                }
                format!("显示器 #{did}")
            }
            ScreenTarget::Window(wid) => {
                if let Some(win) = windows.and_then(|list| list.iter().find(|w| w.id == wid)) {
                    return win.display_label();
                }
                if let Some(win) = self.backend.find_shareable_window(wid) {
                    return win.display_label();
                }
                format!("窗口 #{wid}")
            }
        }
    }

    /// Validate a target screen ID for admin "浏览" popup creation and return `(canonical_id, label, width, height)`.
    pub fn resolve_browse_screen(&self, raw: &str) -> Result<(String, String, u32, u32)> {
        let parsed = ScreenTarget::parse(raw)
            .ok_or_else(|| anyhow!("无效的目标屏幕标识: {raw:?}"))?;
        let canonical = parsed.to_string();
        let vs = self.video_settings();
        match parsed {
            ScreenTarget::Main => {
                let main_id = self.backend.main_display_id();
                let (_, _, w, h) = self
                    .backend
                    .display_bounds(main_id)
                    .filter(|(_, _, w, h)| *w >= 320 && *h >= 240)
                    .unwrap_or((0, 0, vs.web_width.max(1280), vs.web_height.max(720)));
                Ok((canonical, "电脑主屏幕".to_string(), w, h))
            }
            ScreenTarget::Independent => {
                if !self.supports_independent_web_screen() {
                    return Err(anyhow!("当前平台或模式不支持独立网页副屏"));
                }
                let (w, h) = self.resolve_web_dimensions(&vs);
                Ok((canonical, "独立网页副屏".to_string(), w, h))
            }
            ScreenTarget::VirtualDisplay(vd_id) => {
                let list = self.standalone_virtual_displays.lock().unwrap();
                let vd = list
                    .iter()
                    .find(|v| v.id == vd_id)
                    .ok_or_else(|| anyhow!("虚拟屏 #{vd_id} 不存在或已销毁"))?;
                if !vd.active || vd.display_id == 0 {
                    return Err(anyhow!(
                        "虚拟屏「{}」当前未激活，请先在「独立虚拟屏」中激活",
                        vd.name
                    ));
                }
                Ok((canonical, vd.name.clone(), vd.width, vd.height))
            }
            ScreenTarget::Ipad(ref fp_lc) => {
                let map = self.sessions.lock().unwrap();
                let sess = map
                    .values()
                    .find(|s| {
                        s.capture.is_some()
                            && (s
                                .fingerprint
                                .as_deref()
                                .is_some_and(|fp| fp.eq_ignore_ascii_case(fp_lc))
                                || s.handshake
                                    .as_ref()
                                    .is_some_and(|h| h.name.trim().eq_ignore_ascii_case(fp_lc)))
                    })
                    .ok_or_else(|| anyhow!("指定的 iPad 屏幕未在线"))?;
                let name = sess
                    .handshake
                    .as_ref()
                    .map(|h| h.name.trim().to_string())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| "iPad".to_string());
                let (w, h) = sess
                    .capture
                    .as_ref()
                    .and_then(|c| c.actual_size.lock().ok().map(|g| *g))
                    .filter(|&(w, h)| w >= 320 && h >= 240)
                    .unwrap_or((1280, 960));
                Ok((canonical, name, w, h))
            }
            ScreenTarget::Display(did) => {
                let (_, _, w, h) = self
                    .backend
                    .display_bounds(did)
                    .ok_or_else(|| anyhow!("显示器 #{did} 不存在"))?;
                Ok((canonical, format!("显示器 #{did}"), w, h))
            }
            ScreenTarget::Window(wid) => {
                if !self.backend.supports_window_capture() {
                    return Err(anyhow!("当前平台不支持单窗口共享（仅 macOS 支持）"));
                }
                let win = self
                    .backend
                    .find_shareable_window(wid)
                    .ok_or_else(|| anyhow!("窗口 #{wid} 不存在或已关闭"))?;
                Ok((
                    canonical,
                    win.display_label(),
                    win.width.max(128),
                    win.height.max(96),
                ))
            }
        }
    }

    pub fn list_web_viewers(&self) -> Vec<WebViewerSnapshot> {
        self.list_web_viewers_internal(None)
    }

    pub fn list_web_viewers_with_windows(
        &self,
        windows: &[crate::platform::ShareableWindowInfo],
    ) -> Vec<WebViewerSnapshot> {
        self.list_web_viewers_internal(Some(windows))
    }

    fn list_web_viewers_internal(
        &self,
        windows: Option<&[crate::platform::ShareableWindowInfo]>,
    ) -> Vec<WebViewerSnapshot> {
        let ctrl_id = self.web_controller_id.load(Ordering::Acquire);
        let raw: Vec<_> = {
            let subs = self.web_subscribers.lock().unwrap();
            subs.iter()
                .map(|s| {
                    (
                        s.id,
                        s.peer.clone(),
                        s.fingerprint.clone(),
                        s.label.clone(),
                        s.connected_at.elapsed().as_secs(),
                        s.connected_at_unix,
                        s.target_screen.clone(),
                        s.is_preview_only,
                        s.is_admin_pip,
                    )
                })
                .collect()
        };
        raw.into_iter()
            .map(
                |(
                    id,
                    peer,
                    fingerprint,
                    label,
                    connected_secs,
                    connected_at_unix,
                    target_screen,
                    is_preview_only,
                    is_admin_pip,
                )| {
                    let screen_label = self
                        .describe_target_screen_with_windows(target_screen.as_deref(), windows);
                    WebViewerSnapshot {
                        id,
                        peer,
                        fingerprint,
                        label,
                        connected_secs,
                        connected_at_unix,
                        target_screen,
                        screen_label,
                        can_control: ctrl_id != 0 && ctrl_id == id && !is_preview_only,
                        is_preview_only,
                        is_admin_pip,
                    }
                },
            )
            .collect()
    }

    pub fn web_controller_id(&self) -> u64 {
        self.web_controller_id.load(Ordering::Acquire)
    }

    /// Mark a live preview-only subscriber as the Admin console's own one-click Video PiP stream.
    pub fn mark_web_subscriber_admin_pip(&self, sub_id: u64) {
        if let Ok(mut subs) = self.web_subscribers.lock() {
            if let Some(s) = subs.iter_mut().find(|s| s.id == sub_id && s.is_preview_only) {
                s.is_admin_pip = true;
            }
        }
    }

    pub fn is_web_viewer_controller(&self, viewer_id: u64) -> bool {
        viewer_id != 0 && self.web_controller_id.load(Ordering::Acquire) == viewer_id
    }

    pub(super) fn release_web_controller_stuck_mouse(&self) {
        let stuck = self
            .web_controller_mouse_down
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        if let Some((_, hdl, x, y)) = stuck {
            Self::release_stuck_mouse_handle(&hdl, Some((x, y)));
        }
    }

    /// Revoke the active Web controller lease (if any), release any held left mouse button,
    /// and wake the revoked viewer's stream loop so it immediately receives `control_state=false`.
    pub fn revoke_web_controller(&self, reason: &str) -> Option<u64> {
        let prev = self.web_controller_id.swap(0, Ordering::AcqRel);
        if prev == 0 {
            return None;
        }
        self.release_web_controller_stuck_mouse();
        let waker = self
            .web_subscribers
            .lock()
            .ok()
            .and_then(|subs| subs.iter().find(|s| s.id == prev).map(|s| s.tx.waker()));
        if let Some(w) = waker {
            w.wake();
        }
        self.sync_web_captures_show_cursor_inner(false, None);
        info!("Web viewer #{prev} remote control revoked ({reason})");
        Some(prev)
    }

    /// Grant or revoke exclusive temporary mouse/keyboard control for a specific Web viewer.
    /// Granting to viewer B automatically revokes any previous viewer A.
    pub fn set_web_viewer_control(&self, viewer_id: u64, grant: bool) -> Result<bool> {
        if !grant {
            if self
                .web_controller_id
                .compare_exchange(viewer_id, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.release_web_controller_stuck_mouse();
                let waker = self
                    .web_subscribers
                    .lock()
                    .ok()
                    .and_then(|subs| subs.iter().find(|s| s.id == viewer_id).map(|s| s.tx.waker()));
                if let Some(w) = waker {
                    w.wake();
                }
                self.sync_web_captures_show_cursor_inner(false, None);
                info!("Web viewer #{viewer_id} remote control revoked by Admin");
            }
            return Ok(false);
        }

        if self.is_low_power() {
            return Err(anyhow!("当前处于低电量省电模式，无法授予网页主控权"));
        }
        if self.is_host_lock_paused_web() || self.is_web_lock_disconnect_blocking() {
            return Err(anyhow!("主机已锁屏，无法授予网页主控权"));
        }
        let (prev, target_waker, prev_waker) = {
            let subs = self.web_subscribers.lock().unwrap();
            let Some(entry) = subs.iter().find(|s| s.id == viewer_id) else {
                return Err(anyhow!("网页观众 #{viewer_id} 不存在或已断开"));
            };
            if entry.is_admin_pip {
                return Err(anyhow!("管理端画中画不支持授予主控权"));
            }
            if entry.is_preview_only {
                return Err(anyhow!("预览窗口不支持授予主控权"));
            }
            if is_window_target_screen(entry.target_screen.as_deref()) {
                return Err(anyhow!("单窗口共享仅支持观看，不支持授予主控权"));
            }
            // Swap controller lease while holding `web_subscribers` lock so this cannot race
            // with `set_web_viewer_target_screen` switching the viewer to a view-only `window:` target.
            let prev = self.web_controller_id.swap(viewer_id, Ordering::AcqRel);
            let prev_waker = if prev != 0 && prev != viewer_id {
                subs.iter().find(|s| s.id == prev).map(|s| s.tx.waker())
            } else {
                None
            };
            (prev, entry.tx.waker(), prev_waker)
        };

        if prev != 0 && prev != viewer_id {
            self.release_web_controller_stuck_mouse();
            if let Some(w) = prev_waker {
                w.wake();
            }
            info!("Web viewer #{prev} remote control transferred -> viewer #{viewer_id}");
        } else {
            info!("Web viewer #{viewer_id} promoted to remote controller by Admin");
        }
        let caps = self.backend.capabilities();
        if caps.accessibility_permission_required && !caps.accessibility_granted {
            let ctx = format!("Web viewer #{viewer_id} granted control");
            crate::log_events::emit(crate::log_events::LogEvent::AccessibilityNotGranted {
                context: crate::log_events::Public(ctx.as_str()),
            });
        }
        self.cancel_auto_lock_on_disconnect("web_controller_granted");
        self.sync_web_captures_show_cursor_inner(false, None);
        target_waker.wake();
        Ok(true)
    }

    /// Returns `true` when `viewer_id` is a non-preview Web viewer whose trusted device fingerprint
    /// is pinned with `auto_web_control = true`.
    pub fn is_web_viewer_auto_control_pinned(&self, viewer_id: u64) -> bool {
        let fp_opt = {
            let subs = self.web_subscribers.lock().unwrap();
            subs.iter()
                .find(|s| {
                    s.id == viewer_id
                        && !s.is_preview_only
                        && !is_window_target_screen(s.target_screen.as_deref())
                })
                .and_then(|s| s.fingerprint.clone())
        };
        fp_opt.is_some_and(|fp| self.trust_store.is_auto_web_control(&fp))
    }

    /// Pin or unpin a trusted device as a fixed Web remote controller.
    /// - When enabled: immediately grants remote control to any currently connected non-preview
    ///   viewer with this fingerprint (if allowed) and wakes its WS stream so the page reflects
    ///   self-toggle control immediately.
    /// - When disabled: revokes active remote control if currently held by a viewer with this
    ///   fingerprint and wakes matching viewers so the self-toggle button disappears immediately.
    pub fn set_trusted_auto_web_control(&self, fingerprint: &str, enabled: bool) -> Result<bool> {
        let updated = self.trust_store.set_auto_web_control(fingerprint, enabled)?;
        if !updated {
            return Ok(false);
        }
        let matching: Vec<(u64, crate::platform::FrameWaker)> = {
            let subs = self.web_subscribers.lock().unwrap();
            subs.iter()
                .filter(|s| {
                    !s.is_preview_only
                        && s.fingerprint
                            .as_deref()
                            .is_some_and(|fp| fp.eq_ignore_ascii_case(fingerprint.trim()))
                })
                .map(|s| (s.id, s.tx.waker()))
                .collect()
        };
        if enabled {
            if let Some((first_id, _)) = matching.first() {
                if !self.is_low_power()
                    && !self.is_host_lock_paused_web()
                    && !self.is_web_lock_disconnect_blocking()
                {
                    let _ = self.set_web_viewer_control(*first_id, true);
                }
            }
        } else {
            let cur_ctrl = self.web_controller_id.load(Ordering::Acquire);
            if matching.iter().any(|(id, _)| *id == cur_ctrl) {
                let _ = self.set_web_viewer_control(cur_ctrl, false);
            }
        }
        for (_, waker) in matching {
            waker.wake();
        }
        info!(
            "Trusted device {} auto_web_control -> {}",
            fingerprint.trim(),
            enabled
        );
        Ok(true)
    }

    /// Allow a pinned trusted Web viewer (`auto_web_control = true`) to toggle its own remote
    /// control lease ON/OFF directly from the `/view` page, or allow any active controller to
    /// voluntarily release its own lease (`enabled = false`).
    pub fn viewer_set_self_control(&self, viewer_id: u64, enabled: bool) -> Result<bool> {
        if !enabled {
            if self
                .web_controller_id
                .compare_exchange(viewer_id, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.release_web_controller_stuck_mouse();
                let waker = self
                    .web_subscribers
                    .lock()
                    .ok()
                    .and_then(|subs| subs.iter().find(|s| s.id == viewer_id).map(|s| s.tx.waker()));
                if let Some(w) = waker {
                    w.wake();
                }
                info!("Web viewer #{viewer_id} turned OFF remote control from viewer page");
            }
            return Ok(false);
        }

        if !self.is_web_viewer_auto_control_pinned(viewer_id) {
            return Ok(false);
        }
        if self.is_low_power()
            || self.is_host_lock_paused_web()
            || self.is_web_lock_disconnect_blocking()
        {
            return Ok(false);
        }
        let (prev, target_waker, prev_waker) = {
            let subs = self.web_subscribers.lock().unwrap();
            let Some(entry) = subs.iter().find(|s| {
                s.id == viewer_id
                    && !s.is_preview_only
                    && !is_window_target_screen(s.target_screen.as_deref())
            }) else {
                return Ok(false);
            };
            // Swap controller lease while holding `web_subscribers` lock so this cannot race
            // with `set_web_viewer_target_screen` switching the viewer to a view-only `window:` target.
            let prev = self.web_controller_id.swap(viewer_id, Ordering::AcqRel);
            let prev_waker = if prev != 0 && prev != viewer_id {
                subs.iter().find(|s| s.id == prev).map(|s| s.tx.waker())
            } else {
                None
            };
            (prev, entry.tx.waker(), prev_waker)
        };
        if prev != 0 && prev != viewer_id {
            self.release_web_controller_stuck_mouse();
            if let Some(w) = prev_waker {
                w.wake();
            }
        }
        info!("Web viewer #{viewer_id} turned ON remote control from viewer page (pinned trusted device)");
        self.cancel_auto_lock_on_disconnect("web_controller_granted");
        self.sync_web_captures_show_cursor_inner(false, None);
        target_waker.wake();
        Ok(true)
    }

    /// Wake all connected Web viewer stream loops so runtime state changes (e.g. cursor mode) push promptly.
    pub(super) fn wake_all_web_viewers(&self) {
        let wakers: Vec<_> = self
            .web_subscribers
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.tx.waker())
            .collect();
        for w in wakers {
            w.wake();
        }
    }

    /// Re-sync `show_cursor` on all Web-owned captures (standalone + non-window custom displays).
    /// When `web_client_cursor` is enabled, hides the OS-composited cursor UNLESS any viewer on
    /// that capture is currently in native Video Picture-in-Picture (which cannot render DOM overlays).
    pub fn sync_web_captures_show_cursor(&self) {
        self.sync_web_captures_show_cursor_inner(true, None);
    }

    fn sync_web_captures_show_cursor_inner(
        &self,
        wake_viewers: bool,
        exclude_viewer_id: Option<u64>,
    ) {
        let web_cc = self.is_web_client_cursor();
        let ipad_cc = self.is_client_cursor();
        let web_mode = self.web_screen_mode();
        let follow_owner_id = self.web_follow_ipad_session_id.load(Ordering::Acquire);
        let ctrl_id = self.web_controller_id.load(Ordering::Acquire);
        let (targets, wakers): (Vec<(super::flow_control::SharedCaptureHandle, bool)>, Vec<_>) = {
            // Canonical lock order: standalone_web_capture -> custom_web_captures -> sessions -> web_subscribers.
            let standalone = self.standalone_web_capture.lock().unwrap();
            let custom = self.custom_web_captures.lock().unwrap();
            let sessions = self.sessions.lock().unwrap();
            let subs = self.web_subscribers.lock().unwrap();
            let mut out = Vec::new();
            if let Some(ref cap) = *standalone {
                let matching: Vec<_> = subs.iter().filter(|s| s.target_screen.is_none()).collect();
                let has_pip = matching
                    .iter()
                    .any(|s| s.is_admin_pip || s.is_video_pip.load(Ordering::Acquire));
                let sole_ctrl_prefers_client = ctrl_id != 0
                    && !has_pip
                    && !matching.is_empty()
                    && matching.iter().all(|s| s.id == ctrl_id)
                    && matching
                        .iter()
                        .any(|s| s.id == ctrl_id && s.prefer_client_cursor.load(Ordering::Acquire));
                let want_show = if has_pip {
                    true
                } else if sole_ctrl_prefers_client {
                    false
                } else {
                    !web_cc
                };
                out.push((cap.handle.clone(), want_show));
            }
            for (tid, cap) in custom.iter() {
                if is_window_target_screen(Some(tid.as_str())) {
                    continue;
                }
                let matching: Vec<_> = subs
                    .iter()
                    .filter(|s| s.target_screen.as_deref() == Some(tid.as_str()))
                    .collect();
                let has_pip = matching
                    .iter()
                    .any(|s| s.is_admin_pip || s.is_video_pip.load(Ordering::Acquire));
                let sole_ctrl_prefers_client = ctrl_id != 0
                    && !has_pip
                    && !matching.is_empty()
                    && matching.iter().all(|s| s.id == ctrl_id)
                    && matching
                        .iter()
                        .any(|s| s.id == ctrl_id && s.prefer_client_cursor.load(Ordering::Acquire));
                let want_show = if has_pip {
                    true
                } else if sole_ctrl_prefers_client {
                    false
                } else {
                    !web_cc
                };
                out.push((cap.handle.clone(), want_show));
            }
            for sess in sessions.values() {
                let Some(ref cap) = sess.capture else {
                    continue;
                };
                let ipad_tid = sess
                    .fingerprint
                    .as_deref()
                    .map(|fp| format!("ipad:{fp}"));
                let is_follow_owner = follow_owner_id == sess.id;
                let has_pip_on_ipad = subs.iter().any(|s| {
                    (s.is_admin_pip || s.is_video_pip.load(Ordering::Acquire))
                        && ((ipad_tid.is_some() && s.target_screen.as_deref() == ipad_tid.as_deref())
                            || (s.target_screen.is_none()
                                && is_follow_owner
                                && web_mode == crate::config::WebScreenMode::FollowIpad))
                });
                let want_show = if has_pip_on_ipad { true } else { !ipad_cc };
                out.push((cap.handle.clone(), want_show));
            }
            let wakers = if wake_viewers {
                subs.iter()
                    .filter(|s| exclude_viewer_id != Some(s.id))
                    .map(|s| s.tx.waker())
                    .collect()
            } else {
                Vec::new()
            };
            (out, wakers)
        };
        for (hdl, want_show) in targets {
            if let Ok(mut g) = hdl.lock() {
                if let Err(e) = g.set_show_cursor(want_show) {
                    warn!("Capture live set_show_cursor({want_show}) failed: {e:#}");
                }
            }
        }
        for w in wakers {
            w.wake();
        }
    }

    /// Record whether a browser viewer prefers its own client cursor (hiding host-composited cursor
    /// when it is the sole active controller on that Web capture) and re-sync `show_cursor`.
    pub fn set_web_viewer_prefer_client_cursor(&self, viewer_id: u64, prefer_client: bool) {
        let changed = {
            let subs = self.web_subscribers.lock().unwrap();
            subs.iter()
                .find(|s| s.id == viewer_id)
                .map(|s| s.prefer_client_cursor.swap(prefer_client, Ordering::AcqRel) != prefer_client)
                .unwrap_or(false)
        };
        if changed {
            self.sync_web_captures_show_cursor();
        }
    }

    /// Record whether a browser viewer currently has `<video>` in native Picture-in-Picture mode
    /// and re-sync `show_cursor` so PiP windows always keep a visible composited cursor.
    pub fn set_web_viewer_pip(&self, viewer_id: u64, active: bool) {
        let changed = {
            let subs = self.web_subscribers.lock().unwrap();
            subs.iter()
                .find(|s| s.id == viewer_id)
                .map(|s| s.is_video_pip.swap(active, Ordering::AcqRel) != active)
                .unwrap_or(false)
        };
        if changed {
            self.sync_web_captures_show_cursor();
        }
    }

    /// Resolve the active cursor source `(handle, (pixel_w, pixel_h), overlay_enabled)` for `viewer_id`.
    /// Works for both read-only and controller viewers; follows canonical lock order.
    pub fn resolve_web_viewer_cursor_source(
        &self,
        viewer_id: u64,
    ) -> Option<(super::flow_control::SharedCaptureHandle, (u32, u32), bool)> {
        let standalone = self.standalone_web_capture.lock().unwrap();
        let custom = self.custom_web_captures.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let subs = self.web_subscribers.lock().unwrap();
        let entry = subs.iter().find(|s| s.id == viewer_id)?;
        if entry.is_admin_pip
            || entry.is_video_pip.load(Ordering::Acquire)
            || is_window_target_screen(entry.target_screen.as_deref())
        {
            return None;
        }
        let pick_cap = |cap: &ActiveCapture, overlay_enabled: bool| {
            let sz = cap.actual_size.lock().map(|g| *g).unwrap_or((1920, 1080));
            (cap.handle.clone(), sz, overlay_enabled)
        };
        let web_cc = self.is_web_client_cursor();
        let ipad_cc = self.is_client_cursor();
        if let Some(ref tid) = entry.target_screen {
            if let Some(ipad_key) = tid.strip_prefix("ipad:") {
                let target_lower = ipad_key.to_ascii_lowercase();
                for sess in sessions.values() {
                    if let Some(ref cap) = sess.capture {
                        let matches_fp = sess
                            .fingerprint
                            .as_deref()
                            .is_some_and(|fp| fp.eq_ignore_ascii_case(&target_lower));
                        let matches_name = sess
                            .handshake
                            .as_ref()
                            .is_some_and(|hs| hs.name.trim().eq_ignore_ascii_case(&target_lower));
                        if matches_fp || matches_name {
                            return Some(pick_cap(cap, ipad_cc));
                        }
                    }
                }
                None
            } else {
                let has_pip = subs.iter().any(|s| {
                    s.target_screen.as_deref() == Some(tid.as_str())
                        && (s.is_admin_pip || s.is_video_pip.load(Ordering::Acquire))
                });
                custom
                    .get(tid)
                    .map(|cap| pick_cap(cap, web_cc && !has_pip))
            }
        } else if let Some(ref cap) = *standalone {
            let has_pip = subs.iter().any(|s| {
                s.target_screen.is_none()
                    && (s.is_admin_pip || s.is_video_pip.load(Ordering::Acquire))
            });
            Some(pick_cap(cap, web_cc && !has_pip))
        } else {
            let owner_id = self.web_follow_ipad_session_id.load(Ordering::Acquire);
            if owner_id != 0 {
                if let Some(cap) = sessions
                    .values()
                    .find(|s| s.id == owner_id)
                    .and_then(|s| s.capture.as_ref())
                {
                    return Some(pick_cap(cap, ipad_cc));
                }
            }
            sessions
                .values()
                .filter_map(|s| s.capture.as_ref())
                .next()
                .map(|cap| pick_cap(cap, ipad_cc))
        }
    }

    /// Resolve the active `(CaptureHandle, (pixel_w, pixel_h))` currently viewed by `viewer_id`.
    /// Follows canonical lock order: `standalone_web_capture` -> `custom_web_captures` -> `sessions` -> `web_subscribers`.
    fn resolve_web_viewer_capture(
        &self,
        viewer_id: u64,
    ) -> Option<(super::flow_control::SharedCaptureHandle, (u32, u32))> {
        let standalone = self.standalone_web_capture.lock().unwrap();
        let custom = self.custom_web_captures.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let subs = self.web_subscribers.lock().unwrap();
        let entry = subs.iter().find(|s| s.id == viewer_id)?;
        if entry.is_preview_only
            || is_window_target_screen(entry.target_screen.as_deref())
            || !self.is_web_viewer_controller(viewer_id)
        {
            return None;
        }
        let pick_cap = |cap: &ActiveCapture| {
            let sz = cap.actual_size.lock().map(|g| *g).unwrap_or((1920, 1080));
            (cap.handle.clone(), sz)
        };
        if let Some(ref tid) = entry.target_screen {
            if let Some(ipad_key) = tid.strip_prefix("ipad:") {
                let target_lower = ipad_key.to_ascii_lowercase();
                for sess in sessions.values() {
                    if let Some(ref cap) = sess.capture {
                        let matches_fp = sess
                            .fingerprint
                            .as_deref()
                            .is_some_and(|fp| fp.eq_ignore_ascii_case(&target_lower));
                        let matches_name = sess
                            .handshake
                            .as_ref()
                            .is_some_and(|hs| hs.name.trim().eq_ignore_ascii_case(&target_lower));
                        if matches_fp || matches_name {
                            return Some(pick_cap(cap));
                        }
                    }
                }
                None
            } else {
                custom.get(tid).map(pick_cap)
            }
        } else if let Some(ref cap) = *standalone {
            Some(pick_cap(cap))
        } else {
            let owner_id = self.web_follow_ipad_session_id.load(Ordering::Acquire);
            if owner_id != 0 {
                if let Some(cap) = sessions
                    .values()
                    .find(|s| s.id == owner_id)
                    .and_then(|s| s.capture.as_ref())
                {
                    return Some(pick_cap(cap));
                }
            }
            sessions
                .values()
                .filter_map(|s| s.capture.as_ref())
                .next()
                .map(pick_cap)
        }
    }

    /// Inject a normalized mouse/keyboard input event from an authorized Web controller viewer.
    /// Coordinates `(nx, ny)` are normalized `[0.0, 1.0]` relative to the active stream pixel frame.
    #[allow(clippy::too_many_arguments)]
    pub fn inject_web_viewer_normalized_input(
        &self,
        viewer_id: u64,
        kind: &str,
        nx: Option<f64>,
        ny: Option<f64>,
        right_click: bool,
        dx: f64,
        dy: f64,
        key_code: Option<u16>,
        ch: Option<u16>,
        text: Option<&str>,
        modifiers: u8,
    ) -> Result<bool> {
        let watching_single_window = self
            .web_subscribers
            .lock()
            .ok()
            .is_some_and(|subs| {
                subs.iter()
                    .find(|s| s.id == viewer_id)
                    .is_some_and(|s| is_window_target_screen(s.target_screen.as_deref()))
            });
        if watching_single_window
            || !self.is_web_viewer_controller(viewer_id)
            || self.is_low_power()
            || self.is_host_lock_paused_web()
            || self.is_web_lock_disconnect_blocking()
        {
            self.input_counters
                .dropped_view_only
                .fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        let Some((handle, (w, h))) = self.resolve_web_viewer_capture(viewer_id) else {
            return Ok(false);
        };
        let to_px = |rx: f64, ry: f64| -> Option<(f64, f64)> {
            if !rx.is_finite() || !ry.is_finite() {
                return None;
            }
            let px = rx.clamp(0.0, 1.0) * w.saturating_sub(1).max(1) as f64;
            let py = ry.clamp(0.0, 1.0) * h.saturating_sub(1).max(1) as f64;
            Some((px, py))
        };

        use crate::protocol::messages::InputEvent;
        let mut pre_move: Option<InputEvent> = None;
        let ev = match kind {
            "move" => {
                let Some((x, y)) = nx.zip(ny).and_then(|(a, b)| to_px(a, b)) else {
                    return Ok(false);
                };
                InputEvent::MouseMoved { x, y }
            }
            "down" => {
                let Some((x, y)) = nx.zip(ny).and_then(|(a, b)| to_px(a, b)) else {
                    return Ok(false);
                };
                if !right_click {
                    if let Ok(mut g) = self.web_controller_mouse_down.lock() {
                        *g = Some((viewer_id, handle.clone(), x, y));
                    }
                }
                InputEvent::MouseDown {
                    x,
                    y,
                    right_click,
                    tap_count: 1,
                }
            }
            "drag" => {
                let Some((x, y)) = nx.zip(ny).and_then(|(a, b)| to_px(a, b)) else {
                    return Ok(false);
                };
                if let Ok(mut g) = self.web_controller_mouse_down.lock() {
                    if g.as_ref().is_some_and(|(vid, _, _, _)| *vid == viewer_id) {
                        *g = Some((viewer_id, handle.clone(), x, y));
                    }
                }
                InputEvent::MouseDragged { x, y }
            }
            "up" => {
                let Some((x, y)) = nx.zip(ny).and_then(|(a, b)| to_px(a, b)) else {
                    return Ok(false);
                };
                if let Ok(mut g) = self.web_controller_mouse_down.lock() {
                    if g.as_ref().is_some_and(|(vid, _, _, _)| *vid == viewer_id) {
                        *g = None;
                    }
                }
                InputEvent::MouseUp {
                    x,
                    y,
                    double_click: false,
                }
            }
            "wheel" => {
                if !dx.is_finite() || !dy.is_finite() {
                    return Ok(false);
                }
                if let Some((x, y)) = nx.zip(ny).and_then(|(a, b)| to_px(a, b)) {
                    pre_move = Some(InputEvent::MouseMoved { x, y });
                }
                InputEvent::Scroll {
                    dx: dx.clamp(-240.0, 240.0),
                    dy: dy.clamp(-240.0, 240.0),
                }
            }
            "key_special" => {
                let Some(kc) = key_code else {
                    return Ok(false);
                };
                InputEvent::KeySpecial { key_code: kc }
            }
            "key_unicode" => {
                let Some(u) = ch else {
                    return Ok(false);
                };
                InputEvent::KeyUnicode { ch: u }
            }
            "key_text" => {
                let Some(t) = text.filter(|s| !s.is_empty()) else {
                    return Ok(false);
                };
                let bounded: String = t.chars().take(64).collect();
                InputEvent::KeyText { text: bounded }
            }
            "key_mod" => InputEvent::KeyModified {
                key_code,
                ch,
                modifiers: modifiers & 0x0F,
            },
            _ => return Ok(false),
        };

        self.input_counters
            .received
            .fetch_add(1, Ordering::Relaxed);
        if let Ok(hdl) = handle.lock() {
            if let Some(mv) = pre_move {
                let _ = hdl.inject_input(&mv);
            }
            hdl.inject_input(&ev)?;
        }
        self.input_counters
            .injected
            .fetch_add(1, Ordering::Relaxed);
        self.record_web_activity();
        Ok(true)
    }

    /// Trigger the host OS Secure Attention Sequence (`Ctrl+Alt+Del`) from the active remote controller
    /// (used on Windows `LocalSystem` service hosts to wake the Winlogon lock-screen password prompt).
    pub fn send_host_sas(&self, viewer_id: u64) -> Result<bool> {
        let watching_single_window = self
            .web_subscribers
            .lock()
            .ok()
            .is_some_and(|subs| {
                subs.iter()
                    .find(|s| s.id == viewer_id)
                    .is_some_and(|s| is_window_target_screen(s.target_screen.as_deref()))
            });
        if watching_single_window
            || !self.is_web_viewer_controller(viewer_id)
            || self.is_low_power()
            || self.is_host_lock_paused_web()
            || self.is_web_lock_disconnect_blocking()
        {
            self.input_counters
                .dropped_view_only
                .fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        if !self.backend.capabilities().can_send_sas {
            return Ok(false);
        }
        {
            let mut last = self.last_sas_sent.lock().unwrap();
            if last.is_some_and(|t| t.elapsed() < Duration::from_millis(1_500)) {
                return Ok(false);
            }
            *last = Some(Instant::now());
        }
        self.backend.send_secure_attention_sequence()?;
        info!("[web-control] Viewer #{viewer_id} triggered host Ctrl+Alt+Del (SAS)");
        self.record_web_activity();
        Ok(true)
    }

    /// Returns the backing preview cookie token if `viewer_id` is an active preview-only viewer.
    pub fn web_viewer_preview_session_tag(&self, viewer_id: u64) -> Option<String> {
        let subs = self.web_subscribers.lock().unwrap();
        subs.iter()
            .find(|s| s.id == viewer_id && s.is_preview_only)
            .and_then(|s| s.session_tag.clone())
    }

    /// Reassign an active Web viewer to watch a specific screen (`None` = follow global default).
    pub fn set_web_viewer_target_screen(
        &self,
        viewer_id: u64,
        raw_target: Option<&str>,
    ) -> Result<Option<String>> {
        let target = normalize_target_screen_id(raw_target);
        if let Some(ref tid) = target {
            let _ = self.resolve_browse_screen(tid)?;
        }
        let (found, prev_target, waker, revoked_ctrl) = {
            let mut subs = self.web_subscribers.lock().unwrap();
            if let Some(entry) = subs.iter_mut().find(|s| s.id == viewer_id) {
                if entry.is_admin_pip {
                    return Err(anyhow!("管理端画中画不支持切换目标屏幕"));
                }
                let prev = entry.target_screen.clone();
                if prev == target {
                    return Ok(target);
                }
                // Atomically revoke remote control BEFORE updating `target_screen` (while holding
                // `web_subscribers` lock) so there is zero TOCTOU window where control carries over
                // onto a view-only `window:<wid>` or different screen.
                let revoked_ctrl = self
                    .web_controller_id
                    .compare_exchange(viewer_id, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok();
                entry.target_screen = target.clone();
                entry.screen_epoch.fetch_add(1, Ordering::AcqRel);
                entry.tx.clear_pending();
                (true, prev, Some(entry.tx.waker()), revoked_ctrl)
            } else {
                (false, None, None, false)
            }
        };
        if !found {
            return Err(anyhow!("网页观众 #{viewer_id} 不存在或已断开"));
        }
        if revoked_ctrl {
            self.release_web_controller_stuck_mouse();
            info!("Web viewer #{viewer_id} remote control revoked (target_screen_changed)");
        }
        let start_res = if let Some(ref tid) = target {
            if !tid.starts_with("ipad:") {
                self.ensure_custom_web_capture(tid)
            } else {
                Ok(())
            }
        } else {
            self.ensure_standalone_web_capture()
        };
        if let Err(e) = start_res {
            let mut subs = self.web_subscribers.lock().unwrap();
            if let Some(entry) = subs.iter_mut().find(|s| s.id == viewer_id) {
                entry.target_screen = prev_target;
                entry.screen_epoch.fetch_add(1, Ordering::AcqRel);
                entry.tx.clear_pending();
            }
            drop(subs);
            self.stop_standalone_web_capture_if_no_viewers();
            self.sync_capture_pause_states();
            return Err(e);
        }
        // Re-sync `show_cursor` when `web_client_cursor` is active (e.g. if an Admin PiP attached
        // to a capture with `web_client_cursor`, or if `web_client_cursor` toggled during blocking
        // `start_capture()`). Exclude `sub_id` from waker notification so its initial `recv_timeout`
        // never returns a spurious early `Timeout`.
        if self.is_web_client_cursor() {
            self.sync_web_captures_show_cursor_inner(true, Some(viewer_id));
        }
        self.stop_standalone_web_capture_if_no_viewers();
        self.sync_capture_pause_states();
        self.request_keyframe_for_target(target.as_deref());
        if let Some(w) = waker {
            w.wake();
        }
        info!(
            "Web viewer #{viewer_id} target screen switched -> {}",
            target.as_deref().unwrap_or("default")
        );
        Ok(target)
    }

    pub fn cached_custom_web_idr_frame(&self, screen_id: &str) -> Option<(u32, Arc<EncodedFrame>)> {
        if self.is_host_lock_paused_web() || self.is_web_lock_disconnect_blocking() {
            return None;
        }
        let cur_epoch = self.web_source_epoch();
        self.custom_web_last_frames
            .lock()
            .ok()
            .and_then(|g| g.get(screen_id).cloned())
            .filter(|(ep, _, _)| *ep == cur_epoch)
            .map(|(_, fps, frame)| (fps, frame))
    }

    pub(super) fn on_standalone_virtual_display_removed(&self, vd_id: u64) {
        let key = format!("vd:{vd_id}");
        let cap_opt = {
            let mut custom = self.custom_web_captures.lock().unwrap();
            custom.remove(&key)
        };
        if let Ok(mut lf) = self.custom_web_last_frames.lock() {
            lf.remove(&key);
        }
        if let Some(mut cap) = cap_opt {
            info!("Stopping on-demand capture for destroyed virtual display '{key}'");
            cap.shutdown();
        }
        let mut need_default_standalone = false;
        let mut wakers = Vec::new();
        let mut revoke_ctrl = false;
        let active_ctrl = self.web_controller_id.load(Ordering::Acquire);
        {
            let mut subs = self.web_subscribers.lock().unwrap();
            subs.retain_mut(|s| {
                if s.target_screen.as_deref() == Some(key.as_str()) {
                    if s.id == active_ctrl {
                        revoke_ctrl = true;
                    }
                    if s.is_preview_only {
                        s.kick();
                        return false;
                    }
                    s.target_screen = None;
                    s.screen_epoch.fetch_add(1, Ordering::AcqRel);
                    s.tx.clear_pending();
                    wakers.push(s.tx.waker());
                    need_default_standalone = true;
                }
                true
            });
        }
        if revoke_ctrl {
            self.revoke_web_controller("virtual_display_removed");
        }
        if need_default_standalone {
            let _ = self.ensure_standalone_web_capture();
        }
        self.sync_capture_pause_states();
        for w in wakers {
            w.wake();
        }
    }

    /// Register an optional lock-free callback invoked when this viewer is kicked, allowing
    /// wedged zero-window WebSocket writers to abort immediately without waiting for `SO_SNDTIMEO`.
    /// Returns `false` if the viewer was already kicked/removed before registration.
    pub fn set_web_viewer_unblock_hook(&self, id: u64, hook: Arc<dyn Fn() + Send + Sync>) -> bool {
        let mut subs = self.web_subscribers.lock().unwrap();
        if let Some(entry) = subs.iter_mut().find(|s| s.id == id) {
            entry.unblock_io = Some(hook);
            true
        } else {
            false
        }
    }

    pub fn kick_web_viewer(&self, id: u64) -> Option<Option<String>> {
        let mut kicked_fp = None;
        let removed = {
            let mut subs = self.web_subscribers.lock().unwrap();
            let before = subs.len();
            subs.retain(|s| {
                if s.id == id {
                    kicked_fp = Some(s.fingerprint.clone());
                    s.kick();
                    false
                } else {
                    true
                }
            });
            subs.len() < before
        };
        self.stop_standalone_web_capture_if_no_viewers();
        if removed { kicked_fp } else { None }
    }

    pub fn kick_web_viewers_by_tag(&self, tag: &str) -> usize {
        let removed = {
            let mut subs = self.web_subscribers.lock().unwrap();
            let before = subs.len();
            subs.retain(|s| {
                if s.session_tag.as_deref() == Some(tag) {
                    s.kick();
                    false
                } else {
                    true
                }
            });
            before - subs.len()
        };
        self.stop_standalone_web_capture_if_no_viewers();
        removed
    }

    pub fn kick_web_viewers_by_fingerprint(&self, fingerprint: &str) -> usize {
        let Some(norm_fp) = crate::trust::normalize_fingerprint(fingerprint) else {
            return 0;
        };
        let removed = {
            let mut subs = self.web_subscribers.lock().unwrap();
            let before = subs.len();
            subs.retain(|s| {
                if s.fingerprint
                    .as_deref()
                    .is_some_and(|fp| fp.eq_ignore_ascii_case(&norm_fp))
                {
                    s.kick();
                    false
                } else {
                    true
                }
            });
            before - subs.len()
        };
        self.stop_standalone_web_capture_if_no_viewers();
        removed
    }

    pub fn kick_web_viewers_unless(&self, keep: impl Fn(bool, Option<&str>) -> bool) -> usize {
        // Snapshot candidates before evaluating `keep(...)` so callbacks that inspect
        // `SessionRegistry` (e.g. `refresh_trusted_devices`) never re-enter `web_subscribers`.
        let snapshot: Vec<(u64, bool, Option<String>)> = {
            let subs = self.web_subscribers.lock().unwrap();
            subs.iter()
                .map(|s| (s.id, s.is_admin, s.fingerprint.clone()))
                .collect()
        };
        let kick_ids: Vec<u64> = snapshot
            .into_iter()
            .filter_map(|(id, is_admin, fp)| (!keep(is_admin, fp.as_deref())).then_some(id))
            .collect();
        if kick_ids.is_empty() {
            return 0;
        }
        let removed = {
            let mut subs = self.web_subscribers.lock().unwrap();
            let before = subs.len();
            subs.retain(|s| {
                if kick_ids.contains(&s.id) {
                    s.kick();
                    false
                } else {
                    true
                }
            });
            before - subs.len()
        };
        self.stop_standalone_web_capture_if_no_viewers();
        removed
    }

    pub fn kick_external_web_viewers_with_fingerprints(&self) -> Vec<String> {
        let fps = {
            let mut subs = self.web_subscribers.lock().unwrap();
            let mut out = Vec::new();
            let mut kept = Vec::with_capacity(subs.len());
            for s in subs.drain(..) {
                if s.is_admin_pip {
                    kept.push(s);
                } else {
                    if let Some(fp) = s.fingerprint {
                        out.push(fp);
                    }
                    s.tx.close();
                    if let Some(f) = s.unblock_io {
                        f();
                    }
                }
            }
            *subs = kept;
            out
        };
        self.stop_standalone_web_capture_if_no_viewers();
        fps
    }

    pub fn kick_external_web_viewers(&self) -> usize {
        let count = {
            let mut subs = self.web_subscribers.lock().unwrap();
            let mut n = 0usize;
            let mut kept = Vec::with_capacity(subs.len());
            for s in subs.drain(..) {
                if s.is_admin_pip {
                    kept.push(s);
                } else {
                    n += 1;
                    s.kick();
                }
            }
            *subs = kept;
            n
        };
        self.stop_standalone_web_capture_if_no_viewers();
        count
    }

    pub fn kick_regular_web_viewers(&self) -> usize {
        let count = {
            let mut subs = self.web_subscribers.lock().unwrap();
            let mut n = 0usize;
            let mut kept = Vec::with_capacity(subs.len());
            for s in subs.drain(..) {
                if s.is_preview_only || s.is_admin_pip {
                    kept.push(s);
                } else {
                    n += 1;
                    s.kick();
                }
            }
            *subs = kept;
            n
        };
        self.stop_standalone_web_capture_if_no_viewers();
        count
    }

    pub fn kick_all_web_viewers_with_fingerprints(&self) -> Vec<String> {
        let fps = {
            let mut subs = self.web_subscribers.lock().unwrap();
            let mut out = Vec::new();
            for s in subs.drain(..) {
                if let Some(fp) = s.fingerprint {
                    out.push(fp);
                }
                s.tx.close();
                if let Some(f) = s.unblock_io {
                    f();
                }
            }
            out
        };
        self.stop_standalone_web_capture_if_no_viewers();
        fps
    }

    pub fn kick_all_web_viewers(&self) -> usize {
        let count = {
            let mut subs = self.web_subscribers.lock().unwrap();
            let n = subs.len();
            for s in subs.drain(..) {
                s.kick();
            }
            n
        };
        self.stop_standalone_web_capture_if_no_viewers();
        count
    }

    pub(super) fn stop_standalone_web_capture_if_no_viewers(&self) {
        let (cap_opt, unused_custom) = {
            let mut cap = self.standalone_web_capture.lock().unwrap();
            let mut custom = self.custom_web_captures.lock().unwrap();
            let subs = self.web_subscribers.lock().unwrap();
            let has_default = subs.iter().any(|s| s.target_screen.is_none());
            let standalone_dead = if !has_default {
                if let Ok(mut g) = self.standalone_web_resume_after.lock() {
                    *g = None;
                }
                cap.take()
            } else {
                None
            };
            let dead_keys: Vec<String> = custom
                .keys()
                .filter(|k| !subs.iter().any(|s| s.target_screen.as_deref() == Some(k.as_str())))
                .cloned()
                .collect();
            let mut dead_caps = Vec::with_capacity(dead_keys.len());
            for k in &dead_keys {
                if let Some(c) = custom.remove(k) {
                    dead_caps.push((k.clone(), c));
                }
            }
            if !dead_keys.is_empty() {
                if let Ok(mut lf) = self.custom_web_last_frames.lock() {
                    for k in &dead_keys {
                        lf.remove(k);
                    }
                }
            }
            (standalone_dead, dead_caps)
        };
        let mut any_stopped = false;
        let mut stopped_independent = false;
        if let Some(mut c) = cap_opt {
            any_stopped = true;
            if c.owns_virtual_display {
                stopped_independent = true;
            }
            c.shutdown();
        }
        for (screen_id, mut c) in unused_custom {
            info!("Stopping unused on-demand Web capture for screen '{screen_id}'");
            any_stopped = true;
            if screen_id == "independent" || c.owns_virtual_display {
                stopped_independent = true;
            }
            c.shutdown();
        }
        if stopped_independent {
            self.on_independent_web_capture_stopped();
        } else if any_stopped {
            self.notify_auto_screenshot_wake();
        }
    }

    pub(super) fn ensure_custom_web_capture(&self, screen_id: &str) -> Result<()> {
        let _mode_guard = self.web_mode_lock.lock().unwrap();
        if self.is_web_lock_disconnect_blocking()
            || self.web_lock_disconnecting.load(Ordering::Acquire)
            || self.is_host_lock_paused_web()
            || self.is_low_power()
        {
            return Ok(());
        }
        {
            let custom = self.custom_web_captures.lock().unwrap();
            if custom.contains_key(screen_id) {
                return Ok(());
            }
            let subs = self.web_subscribers.lock().unwrap();
            let max_web = self.max_web_viewers();
            if !subs.iter().any(|s| {
                s.target_screen.as_deref() == Some(screen_id) && (s.is_preview_only || max_web > 0)
            }) {
                return Ok(());
            }
        }
        let vs = self.video_settings();
        let fps = vs.web_fps.max(1);
        let web_edge = Self::effective_web_max_pixel_edge(&vs);
        let parsed_target = ScreenTarget::parse(screen_id)
            .ok_or_else(|| anyhow!("不支持自定义采集的目标屏幕: {screen_id}"))?;
        let (capture_mode, display_id, window_id, w, h, hidpi, client_name, display_serial) =
            match parsed_target {
                ScreenTarget::Main => {
                    let (rw, rh) = self.resolve_web_dimensions(&vs);
                    (
                        CaptureMode::Main,
                        0u32,
                        0u32,
                        rw,
                        rh,
                        1u32,
                        "Web Main Display".to_string(),
                        0u32,
                    )
                }
                ScreenTarget::Independent => {
                    if !self.supports_independent_web_screen() {
                        return Err(anyhow!("当前平台或模式不支持独立网页副屏"));
                    }
                    let max_ext = self.max_extended_screens();
                    let auth_sessions = self
                        .sessions
                        .lock()
                        .unwrap()
                        .values()
                        .filter(|s| s.authorized)
                        .count();
                    if max_ext > 0 && (auth_sessions + 1) > max_ext {
                        return Err(anyhow!(
                            "扩展屏数量已达上限（{max_ext}，当前已有 {auth_sessions} 块设备扩展屏）"
                        ));
                    }
                    let (rw, rh) = self.resolve_web_dimensions(&vs);
                    let eff_hidpi = if self.backend.supports_hidpi() {
                        vs.web_hidpi.max(1)
                    } else {
                        1
                    };
                    (
                        CaptureMode::Extend,
                        self.config.display_id,
                        0u32,
                        rw,
                        rh,
                        eff_hidpi,
                        "Web Viewer Independent".to_string(),
                        stable_display_serial("idis-web-custom-independent"),
                    )
                }
                ScreenTarget::VirtualDisplay(vd_id) => {
                    let (did, vw, vh, vname) = {
                        let list = self.standalone_virtual_displays.lock().unwrap();
                        let vd = list
                            .iter()
                            .find(|v| v.id == vd_id)
                            .ok_or_else(|| anyhow!("虚拟屏 #{vd_id} 不存在或已销毁"))?;
                        if !vd.active || vd.display_id == 0 {
                            return Err(anyhow!(
                                "虚拟屏「{}」当前未激活，请先在「独立虚拟屏」中激活",
                                vd.name
                            ));
                        }
                        (vd.display_id, vd.width, vd.height, vd.name.clone())
                    };
                    (
                        CaptureMode::Mirror,
                        did,
                        0u32,
                        vw,
                        vh,
                        1u32,
                        format!("Web Virtual ({vname})"),
                        0u32,
                    )
                }
                ScreenTarget::Display(did) => {
                    let (_, _, dw, dh) = self
                        .backend
                        .display_bounds(did)
                        .ok_or_else(|| anyhow!("显示器 #{did} 不存在"))?;
                    (
                        CaptureMode::Mirror,
                        did,
                        0u32,
                        dw.max(320),
                        dh.max(240),
                        1u32,
                        format!("Web Display #{did}"),
                        0u32,
                    )
                }
                ScreenTarget::Window(wid) => {
                    if !self.backend.supports_window_capture() {
                        return Err(anyhow!("当前平台不支持单窗口共享（仅 macOS 支持）"));
                    }
                    let win = self
                        .backend
                        .find_shareable_window(wid)
                        .ok_or_else(|| anyhow!("窗口 #{wid} 不存在或已关闭"))?;
                    let eff_hidpi = if self.backend.supports_hidpi() {
                        vs.web_hidpi.max(1)
                    } else {
                        1
                    };
                    (
                        CaptureMode::Mirror,
                        0u32,
                        wid,
                        win.width.max(128),
                        win.height.max(96),
                        eff_hidpi,
                        win.display_label(),
                        0u32,
                    )
                }
                ScreenTarget::Ipad(_) => {
                    return Err(anyhow!("不支持自定义采集的目标屏幕: {screen_id}"));
                }
            };

        info!(
            "Starting on-demand Web capture for screen '{screen_id}' (mode={capture_mode:?}, display_id={display_id}, window_id={window_id}, {w}x{h} @ {fps}fps, {}Mbps)",
            vs.web_bitrate_mbps
        );
        let initial_show_cursor = is_window_target_screen(Some(screen_id))
            || !self.is_web_client_cursor()
            || self.web_subscribers.lock().unwrap().iter().any(|s| {
                s.target_screen.as_deref() == Some(screen_id)
                    && (s.is_admin_pip || s.is_video_pip.load(Ordering::Acquire))
            });
        let (mut cap_handle, frame_rx) = match self.backend.start_capture(&CaptureParams {
            mode: capture_mode,
            display_id,
            window_id,
            capture_rect: None,
            width: w,
            height: h,
            hidpi,
            max_pixel_edge: web_edge,
            fps,
            bitrate_mbps: vs.web_bitrate_mbps,
            all_intra: self.config.all_intra,
            start_paused: false,
            encoder: self.config.encoder.clone(),
            ffmpeg_path: self.ffmpeg_path(),
            show_cursor: initial_show_cursor,
            client_name,
            display_serial,
        }) {
            Ok(v) => {
                self.clear_capture_error();
                v
            }
            Err(e) => {
                self.record_capture_error("web", &e);
                return Err(e);
            }
        };
        if self.is_low_power() {
            let _ = cap_handle.set_low_power(true);
        }

        let cap_id = self.next_capture_id.fetch_add(1, Ordering::Relaxed);
        let shared_handle = Arc::new(Mutex::new(cap_handle));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let init_pix = clamp_pixel_dimensions(w * hidpi.max(1), h * hidpi.max(1), web_edge);
        let actual_size = Arc::new(Mutex::new(init_pix));
        let frame_seq = Arc::new(AtomicU64::new(0));
        let frame_seq_v = frame_seq.clone();
        let auto_shot_v = self.auto_screenshot.clone();
        let abr_status = Arc::new(Mutex::new(AbrStatusSnapshot {
            enabled: false,
            tier: 0,
            scale_pct: 100,
            target_fps: fps,
            target_bitrate_mbps: vs.web_bitrate_mbps,
            rtt_ms: None,
            unfocused_fps_halved: false,
        }));
        let stop_v = stop_flag.clone();
        let subs_v = self.web_subscribers.clone();
        let custom_caps_v = self.custom_web_captures.clone();
        let custom_last_v = self.custom_web_last_frames.clone();
        let web_source_epoch_v = self.web_source_epoch.clone();
        let size_v = actual_size.clone();
        let host_lock_paused_web_v = self.host_lock_paused_web.clone();
        let web_lock_disconnecting_v = self.web_lock_disconnecting.clone();
        let hdl_v = shared_handle.clone();
        let last_capture_err_v = self.last_capture_error.clone();
        let all_intra_v = self.config.all_intra;
        let screen_id_v = screen_id.to_string();
        let stream_thread = thread::spawn(move || {
            let mut last_logged_size = (0u32, 0u32);
            let mut unexpected_disconnect = false;
            let mut awaiting_idr = true;
            let mut last_kf_req = Instant::now() - Duration::from_secs(1);
            while !stop_v.load(Ordering::SeqCst) {
                match frame_rx.recv_timeout_shared(Duration::from_millis(200)) {
                    Ok((_seq, frame, ov)) => {
                        if stop_v.load(Ordering::Acquire) {
                            break;
                        }
                        if ov > 0 && !all_intra_v {
                            let got_fresh_idr = frame.is_keyframe
                                && crate::protocol::annexb::is_self_contained_idr(&frame.annex_b);
                            if !got_fresh_idr {
                                awaiting_idr = true;
                                if last_kf_req.elapsed() >= Duration::from_millis(250) {
                                    last_kf_req = Instant::now();
                                    if let Ok(hdl) = hdl_v.try_lock() {
                                        hdl.request_keyframe();
                                    }
                                }
                            }
                        }
                        if host_lock_paused_web_v.load(Ordering::Acquire)
                            || web_lock_disconnecting_v.load(Ordering::Acquire)
                        {
                            awaiting_idr = true;
                            continue;
                        }
                        if all_intra_v {
                            if !frame.is_keyframe
                                || !crate::protocol::annexb::is_self_contained_idr(&frame.annex_b)
                            {
                                continue;
                            }
                        } else if frame.is_keyframe {
                            if !crate::protocol::annexb::is_self_contained_idr(&frame.annex_b) {
                                awaiting_idr = true;
                                continue;
                            }
                            awaiting_idr = false;
                        } else if awaiting_idr {
                            if last_kf_req.elapsed() >= Duration::from_millis(250) {
                                last_kf_req = Instant::now();
                                if let Ok(hdl) = hdl_v.try_lock() {
                                    hdl.request_keyframe();
                                }
                            }
                            continue;
                        }
                        frame_seq_v.fetch_add(1, Ordering::Release);
                        if frame.is_keyframe {
                            auto_shot_v.notify_frame_refresh();
                        }
                        if (frame.width, frame.height) != last_logged_size {
                            last_logged_size = (frame.width, frame.height);
                            if let Ok(mut g) = size_v.lock() {
                                *g = last_logged_size;
                            }
                            info!(
                                "[web-screen:{screen_id_v}] Active video stream pixel resolution: {}x{}",
                                frame.width, frame.height
                            );
                        }
                        if frame.is_keyframe {
                            if let Ok(mut lf) = custom_last_v.lock() {
                                let ep = web_source_epoch_v.load(Ordering::Acquire);
                                lf.insert(screen_id_v.clone(), (ep, fps, frame.clone()));
                            }
                        }
                        send_frame_to_web_subscribers_for_target(&subs_v, &screen_id_v, frame);
                    }
                    Err(RecvFrameError::Timeout) => {
                        if stop_v.load(Ordering::Acquire) {
                            break;
                        }
                        let has_visible = subs_v.lock().ok().is_some_and(|s| {
                            s.iter().any(|e| {
                                e.target_screen.as_deref() == Some(screen_id_v.as_str())
                                    && e.visible.load(Ordering::Acquire)
                            })
                        });
                        if !all_intra_v
                            && awaiting_idr
                            && has_visible
                            && !host_lock_paused_web_v.load(Ordering::Acquire)
                            && !web_lock_disconnecting_v.load(Ordering::Acquire)
                            && last_kf_req.elapsed() >= Duration::from_millis(500)
                        {
                            last_kf_req = Instant::now();
                            if let Ok(hdl) = hdl_v.try_lock() {
                                hdl.request_keyframe();
                            }
                        }
                    }
                    Err(RecvFrameError::Disconnected) => {
                        if !stop_v.load(Ordering::SeqCst) {
                            unexpected_disconnect = true;
                        }
                        break;
                    }
                }
            }
            if unexpected_disconnect {
                let is_window_cap = screen_id_v.starts_with("window:");
                let err_detail = hdl_v
                    .try_lock()
                    .ok()
                    .and_then(|h| h.last_runtime_error())
                    .unwrap_or_else(|| {
                        if is_window_cap {
                            "共享的窗口已关闭，在线网页观众已自动切回默认屏幕".to_string()
                        } else {
                            "网页副屏采集进程意外退出".to_string()
                        }
                    });
                warn!(
                    "[web-screen:{screen_id_v}] Capture backend terminated unexpectedly ({err_detail})"
                );
                Self::record_capture_error_raw(&last_capture_err_v, "web", err_detail, false);
                if let Ok(mut lf) = custom_last_v.lock() {
                    lf.remove(&screen_id_v);
                }
                let sid_cleanup = screen_id_v.clone();
                let auto_shot_cleanup = auto_shot_v.clone();
                let subs_cleanup = subs_v.clone();
                thread::spawn(move || {
                    let dead = {
                        let mut guard = custom_caps_v.lock().unwrap();
                        if guard.get(&sid_cleanup).map(|c| c.id) == Some(cap_id) {
                            guard.remove(&sid_cleanup)
                        } else {
                            None
                        }
                    };
                    if let Some(mut c) = dead {
                        c.shutdown();
                        auto_shot_cleanup.notify_wake();
                    }
                    // When a shared macOS window closes, never leave viewers frozen forever:
                    // kick preview-only popups and smoothly return regular viewers to the default screen.
                    if sid_cleanup.starts_with("window:") {
                        let mut wakers = Vec::new();
                        if let Ok(mut subs) = subs_cleanup.lock() {
                            subs.retain_mut(|s| {
                                if s.target_screen.as_deref() == Some(sid_cleanup.as_str()) {
                                    if s.is_preview_only {
                                        s.kick();
                                        return false;
                                    }
                                    s.target_screen = None;
                                    s.screen_epoch.fetch_add(1, Ordering::AcqRel);
                                    s.tx.clear_pending();
                                    wakers.push(s.tx.waker());
                                }
                                true
                            });
                        }
                        for w in wakers {
                            w.wake();
                        }
                    }
                });
            }
        });
        let new_cap = ActiveCapture {
            id: cap_id,
            handle: shared_handle,
            owns_virtual_display: capture_mode == CaptureMode::Extend
                && self.backend.supports_virtual_display(),
            stop_flag,
            actual_size,
            frame_seq,
            abr_status,
            telemetry: Arc::new(StreamTelemetry::default()),
            stream_thread: Some(stream_thread),
            cursor_thread: None,
        };
        let orphan = {
            let mut custom = self.custom_web_captures.lock().unwrap();
            let subs = self.web_subscribers.lock().unwrap();
            let max_web = self.max_web_viewers();
            let still_needed = !custom.contains_key(screen_id)
                && subs.iter().any(|s| {
                    s.target_screen.as_deref() == Some(screen_id)
                        && (s.is_preview_only || max_web > 0)
                })
                && !self.is_low_power()
                && !self.is_web_lock_disconnect_blocking()
                && !self.web_lock_disconnecting.load(Ordering::Acquire)
                && !self.is_host_lock_paused_web();
            if still_needed {
                custom.insert(screen_id.to_string(), new_cap);
                None
            } else {
                Some(new_cap)
            }
        };
        if let Some(mut cap) = orphan {
            cap.shutdown();
        } else {
            self.sync_capture_pause_states();
        }
        Ok(())
    }

    /// Ensure the default Web capture (standalone or follow-iPad) is started and unpaused when
    /// a viewer falls back to the default screen (e.g. after a shared single window closes).
    pub fn ensure_default_web_capture_ready(&self) {
        let _ = self.ensure_standalone_web_capture();
        self.sync_capture_pause_states();
    }

    pub(super) fn ensure_standalone_web_capture(&self) -> Result<()> {
        let _mode_guard = self.web_mode_lock.lock().unwrap();
        self.ensure_standalone_web_capture_locked()
    }

    fn ensure_standalone_web_capture_locked(&self) -> Result<()> {
        // Check under consistent lock order (`standalone_web_capture` -> `sessions` -> `web_subscribers`)
        // then RELEASE all locks BEFORE calling blocking `backend.start_capture()` (outer `web_mode_lock`
        // already serializes standalone capture startup).
        if self.is_web_lock_disconnect_blocking()
            || self.web_lock_disconnecting.load(Ordering::Acquire)
            || self.is_host_lock_paused_web()
            || self.is_low_power()
        {
            return Ok(());
        }
        let screen_mode = self.web_screen_mode();
        {
            let standalone_guard = self.standalone_web_capture.lock().unwrap();
            if standalone_guard.is_some() {
                return Ok(());
            }
            let map = self.sessions.lock().unwrap();
            let subs = self.web_subscribers.lock().unwrap();
            let max_web = self.max_web_viewers();
            let has_default_subs = subs
                .iter()
                .any(|s| s.target_screen.is_none() && (s.is_preview_only || max_web > 0));
            if !has_default_subs
                || (screen_mode == WebScreenMode::FollowIpad
                    && map.values().any(|s| s.capture.is_some()))
            {
                return Ok(());
            }
            if screen_mode != WebScreenMode::Main {
                let max_ext = self.max_extended_screens();
                let auth_sessions = map.values().filter(|s| s.authorized).count();
                if max_ext > 0 && (auth_sessions + 1) > max_ext {
                    return Err(anyhow!(
                        "扩展屏数量已达上限（{max_ext}，当前已有 {auth_sessions} 块设备扩展屏）"
                    ));
                }
            }
        }
        if let Ok(mut lf) = self.last_standalone_web_frame.lock() {
            *lf = None;
        }
        let vs = self.video_settings();
        let (w, h) = self.resolve_web_dimensions(&vs);
        let eff_hidpi = if self.backend.supports_hidpi() {
            vs.web_hidpi
        } else {
            1
        };
        let web_edge = Self::effective_web_max_pixel_edge(&vs);
        let fps = vs.web_fps.max(1);
        let watch_main = screen_mode == WebScreenMode::Main;
        let (capture_mode, resolved_display_id, resolved_mirror_label) = if watch_main {
            let mirror_sid = self.web_mirror_screen();
            if !mirror_sid.is_empty() && mirror_sid != "main" {
                if let Some(resolved) = super::window_routing::resolve_screen_target_from_parts(
                    &mirror_sid,
                    &self.backend,
                    &self.sessions,
                    &self.standalone_virtual_displays,
                    &self.standalone_web_capture,
                    &self.custom_web_captures,
                ) {
                    (CaptureMode::Mirror, resolved.display_id, resolved.label)
                } else {
                    (CaptureMode::Main, 0, "host main display".to_string())
                }
            } else {
                (CaptureMode::Main, 0, "host main display".to_string())
            }
        } else {
            (
                self.config.mode,
                self.config.display_id,
                "standalone extended display".to_string(),
            )
        };
        info!(
            "Starting {} capture for Web viewer ({w}x{h} @ {fps}fps, {}Mbps, hidpi={}x, max_edge={web_edge}px, {:?}, display_id={resolved_display_id})",
            resolved_mirror_label,
            vs.web_bitrate_mbps,
            eff_hidpi,
            capture_mode
        );
        let initial_show_cursor = !self.is_web_client_cursor()
            || self.web_subscribers.lock().unwrap().iter().any(|s| {
                s.target_screen.is_none()
                    && (s.is_admin_pip || s.is_video_pip.load(Ordering::Acquire))
            });
        let (mut cap_handle, frame_rx) = match self.backend.start_capture(&CaptureParams {
            mode: capture_mode,
            display_id: resolved_display_id,
            window_id: 0,
            capture_rect: if watch_main {
                None
            } else {
                self.config.capture_rect
            },
            width: w,
            height: h,
            hidpi: eff_hidpi,
            max_pixel_edge: web_edge,
            fps,
            bitrate_mbps: vs.web_bitrate_mbps,
            all_intra: self.config.all_intra,
            start_paused: false,
            encoder: self.config.encoder.clone(),
            ffmpeg_path: self.ffmpeg_path(),
            show_cursor: initial_show_cursor,
            client_name: if watch_main {
                format!("Web Mirror ({resolved_mirror_label})")
            } else {
                "Web Viewer".to_string()
            },
            display_serial: if watch_main {
                0
            } else {
                stable_display_serial("idis-web-viewer")
            },
        }) {
            Ok(v) => {
                self.clear_capture_error();
                v
            }
            Err(e) => {
                self.record_capture_error("web", &e);
                return Err(e);
            }
        };
        if self.is_low_power() {
            let _ = cap_handle.set_low_power(true);
        }

        let cap_id = self.next_capture_id.fetch_add(1, Ordering::Relaxed);
        let shared_handle = Arc::new(Mutex::new(cap_handle));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let init_pix = clamp_pixel_dimensions(w * eff_hidpi.max(1), h * eff_hidpi.max(1), web_edge);
        let actual_size = Arc::new(Mutex::new(init_pix));
        let frame_seq = Arc::new(AtomicU64::new(0));
        let frame_seq_v = frame_seq.clone();
        let auto_shot_v = self.auto_screenshot.clone();
        let supports_live_abr_v = self.backend.capabilities().live_abr_quality;
        let abr_status = Arc::new(Mutex::new(AbrStatusSnapshot {
            enabled: supports_live_abr_v && vs.adaptive_quality,
            tier: 0,
            scale_pct: 100,
            target_fps: fps,
            target_bitrate_mbps: vs.web_bitrate_mbps,
            rtt_ms: None,
            unfocused_fps_halved: false,
        }));
        let stop_v = stop_flag.clone();
        let subs_v = self.web_subscribers.clone();
        let last_f = self.last_standalone_web_frame.clone();
        let standalone_arc = self.standalone_web_capture.clone();
        let size_v = actual_size.clone();
        let host_lock_paused_web_v = self.host_lock_paused_web.clone();
        let web_lock_disconnecting_v = self.web_lock_disconnecting.clone();
        let hdl_v = shared_handle.clone();
        let last_capture_err_v = self.last_capture_error.clone();
        let all_intra_v = self.config.all_intra;
        let video_v = self.video.clone();
        let video_gen_v = self.web_video_settings_gen.clone();
        let web_source_epoch_v = self.web_source_epoch.clone();
        let capture_epoch = self.bump_web_source_epoch();
        let web_abr_acc_v = self.web_abr_accum.clone();
        let abr_status_v = abr_status.clone();
        let stream_thread = thread::spawn(move || {
            let mut last_logged_size = (0u32, 0u32);
            let mut unexpected_disconnect = false;
            let mut awaiting_idr = true;
            let mut last_web_source_epoch = capture_epoch;
            let mut last_kf_req = Instant::now() - Duration::from_secs(1);
            let mut abr = AbrController::new(Instant::now());
            let mut last_video_gen = video_gen_v.load(Ordering::Acquire);
            let mut abr_win_start = Instant::now();
            let mut pending_abr_apply: Option<(u8, u8, AbrTargets)> = None;
            while !stop_v.load(Ordering::SeqCst) {
                match frame_rx.recv_timeout_shared(Duration::from_millis(200)) {
                    Ok((_seq, frame, ov)) => {
                        if stop_v.load(Ordering::Acquire) {
                            break;
                        }
                        let cur_epoch = web_source_epoch_v.load(Ordering::Acquire);
                        if cur_epoch != last_web_source_epoch {
                            // Live epoch bump (e.g. host lock-pause -> unlock, or FollowIpad <->
                            // Independent sharing the same virtual backing): re-sync our producer
                            // tag and require a fresh self-contained IDR so viewers never drop
                            // every post-transition frame forever (Iter-6 P0-B1).
                            last_web_source_epoch = cur_epoch;
                            awaiting_idr = true;
                        }
                        if ov > 0 && !all_intra_v {
                            let got_fresh_idr = frame.is_keyframe
                                && crate::protocol::annexb::is_self_contained_idr(&frame.annex_b);
                            if !got_fresh_idr {
                                awaiting_idr = true;
                                if last_kf_req.elapsed() >= Duration::from_millis(250) {
                                    last_kf_req = Instant::now();
                                    if let Ok(hdl) = hdl_v.try_lock() {
                                        hdl.request_keyframe();
                                    }
                                }
                            }
                        }
                        if host_lock_paused_web_v.load(Ordering::Acquire)
                            || web_lock_disconnecting_v.load(Ordering::Acquire)
                        {
                            awaiting_idr = true;
                            continue;
                        }
                        if all_intra_v {
                            if !frame.is_keyframe
                                || !crate::protocol::annexb::is_self_contained_idr(&frame.annex_b)
                            {
                                continue;
                            }
                        } else if frame.is_keyframe {
                            if !crate::protocol::annexb::is_self_contained_idr(&frame.annex_b) {
                                awaiting_idr = true;
                                continue;
                            }
                            awaiting_idr = false;
                        } else if awaiting_idr {
                            if last_kf_req.elapsed() >= Duration::from_millis(250) {
                                last_kf_req = Instant::now();
                                if let Ok(hdl) = hdl_v.try_lock() {
                                    hdl.request_keyframe();
                                }
                            }
                            continue;
                        }
                        frame_seq_v.fetch_add(1, Ordering::Release);
                        if frame.is_keyframe {
                            auto_shot_v.notify_frame_refresh();
                        }
                        if (frame.width, frame.height) != last_logged_size {
                            last_logged_size = (frame.width, frame.height);
                            if let Ok(mut g) = size_v.lock() {
                                *g = last_logged_size;
                            }
                            info!(
                                "[web-stream] Active video stream pixel resolution: {}x{}",
                                frame.width, frame.height
                            );
                        }
                        if stop_v.load(Ordering::Acquire)
                            || host_lock_paused_web_v.load(Ordering::Acquire)
                            || web_lock_disconnecting_v.load(Ordering::Acquire)
                        {
                            if stop_v.load(Ordering::Acquire) {
                                break;
                            }
                            awaiting_idr = true;
                            continue;
                        }
                        broadcast_to_web_subscribers_tagged(
                            &subs_v,
                            &last_f,
                            last_web_source_epoch,
                            frame,
                        );
                    }
                    Err(RecvFrameError::Timeout) => {
                        if stop_v.load(Ordering::Acquire) {
                            break;
                        }
                        let cur_epoch = web_source_epoch_v.load(Ordering::Acquire);
                        if cur_epoch != last_web_source_epoch {
                            last_web_source_epoch = cur_epoch;
                            awaiting_idr = true;
                        }
                        if host_lock_paused_web_v.load(Ordering::Acquire)
                            || web_lock_disconnecting_v.load(Ordering::Acquire)
                        {
                            awaiting_idr = true;
                        }
                        let has_visible_viewer = subs_v
                            .lock()
                            .ok()
                            .is_some_and(|s| s.iter().any(|e| e.visible.load(Ordering::Acquire)));
                        if !all_intra_v
                            && awaiting_idr
                            && has_visible_viewer
                            && !host_lock_paused_web_v.load(Ordering::Acquire)
                            && !web_lock_disconnecting_v.load(Ordering::Acquire)
                            && last_kf_req.elapsed() >= Duration::from_millis(500)
                        {
                            last_kf_req = Instant::now();
                            if let Ok(hdl) = hdl_v.try_lock() {
                                hdl.request_keyframe();
                            }
                        }
                    }
                    Err(RecvFrameError::Disconnected) => {
                        if !stop_v.load(Ordering::SeqCst) {
                            unexpected_disconnect = true;
                        }
                        break;
                    }
                }

                // Evaluate standalone Web ABR once per second based on direct WS viewer write latency & drops.
                if abr_win_start.elapsed() >= Duration::from_secs(1) {
                    let now = Instant::now();
                    let has_visible_viewer = subs_v
                        .lock()
                        .ok()
                        .is_some_and(|s| s.iter().any(|e| e.visible.load(Ordering::Acquire)));
                    if host_lock_paused_web_v.load(Ordering::Acquire)
                        || web_lock_disconnecting_v.load(Ordering::Acquire)
                        || !has_visible_viewer
                    {
                        if let Ok(mut acc) = web_abr_acc_v.lock() {
                            *acc = WebAbrAccum::default();
                        }
                        abr_win_start = now;
                        continue;
                    }
                    let cur_gen = video_gen_v.load(Ordering::Acquire);
                    let cur_vs = video_v.lock().unwrap().clone();
                    let base_edge = Self::effective_web_max_pixel_edge(&cur_vs);
                    let (sent, drops, sum_ms, max_ms) = {
                        let mut acc = web_abr_acc_v.lock().unwrap();
                        let out = (
                            acc.sent_frames,
                            acc.dropped_frames,
                            acc.send_ms_sum,
                            acc.max_send_ms,
                        );
                        *acc = WebAbrAccum::default();
                        out
                    };
                    let avg_send_ms = if sent > 0 {
                        sum_ms as f64 / sent as f64
                    } else {
                        0.0
                    };
                    let sample = AbrWindowSample {
                        sent_frames: sent,
                        dropped_frames: drops,
                        avg_send_ms,
                        max_send_ms: max_ms,
                        avg_ack_rtt_ms: None,
                        in_flight_saturated: false,
                    };
                    let abr_active = supports_live_abr_v && cur_vs.adaptive_quality;
                    abr.set_sensitivity(cur_vs.abr_sensitivity);
                    let mut target_change: Option<(u8, u8)> = None;
                    if cur_gen != last_video_gen {
                        last_video_gen = cur_gen;
                        abr.reset(now);
                        pending_abr_apply = None;
                    } else if !abr_active {
                        let prev_t = abr.tier();
                        if abr.reset(now) {
                            target_change = Some((prev_t, 0));
                        }
                    } else {
                        let prev_t = abr.tier();
                        if let Some(new_t) = abr.evaluate(&sample, now) {
                            target_change = Some((prev_t, new_t));
                        }
                    }
                    let targets = AbrTargets::compute(
                        abr.tier(),
                        cur_vs.web_fps.max(5),
                        cur_vs.web_bitrate_mbps.max(2),
                        base_edge,
                    );
                    if let Ok(mut st) = abr_status_v.lock() {
                        *st = AbrStatusSnapshot {
                            enabled: abr_active,
                            tier: targets.tier,
                            scale_pct: targets.scale_pct,
                            target_fps: targets.fps,
                            target_bitrate_mbps: targets.bitrate_mbps,
                            rtt_ms: None,
                            unfocused_fps_halved: false,
                        };
                    }
                    if let Some((old_t, new_t)) = target_change {
                        pending_abr_apply = Some((old_t, new_t, targets));
                    }
                    if let Some((old_t, new_t, apply_t)) = pending_abr_apply {
                        if !stop_v.load(Ordering::SeqCst) {
                            if let Ok(mut hdl) = hdl_v.try_lock() {
                                info!(
                                    "[web-stream] Standalone Web ABR tier {old_t} -> {new_t}: {}fps, {}Mbps, max_edge={}px (sent={sent}, drops={drops}, avg_write={avg_send_ms:.1}ms)",
                                    apply_t.fps, apply_t.bitrate_mbps, apply_t.max_pixel_edge
                                );
                                if let Err(e) = hdl.update_stream_quality(
                                    apply_t.fps,
                                    apply_t.bitrate_mbps,
                                    apply_t.max_pixel_edge,
                                ) {
                                    let err_msg = format!("{e:#}");
                                    crate::log_events::emit(
                                        crate::log_events::LogEvent::AbrQualityUpdateFailed {
                                            scope: crate::log_events::Sensitive("web-stream"),
                                            err: crate::log_events::Scrubbed(&err_msg),
                                        },
                                    );
                                } else {
                                    pending_abr_apply = None;
                                }
                            }
                        }
                    }
                    abr_win_start = now;
                }
            }
            if unexpected_disconnect {
                let err_detail = hdl_v
                    .try_lock()
                    .ok()
                    .and_then(|h| h.last_runtime_error())
                    .unwrap_or_else(|| "网页独立采集进程意外退出".to_string());
                crate::log_events::emit(
                    crate::log_events::LogEvent::StandaloneCaptureTerminated {
                        detail: crate::log_events::Scrubbed(err_detail.as_str()),
                    },
                );
                Self::record_capture_error_raw(&last_capture_err_v, "web", err_detail, false);
                if let Ok(mut lf) = last_f.lock() {
                    *lf = None;
                }
                // Spawn cleanup on a separate thread so ActiveCapture::shutdown() never joins itself.
                let auto_shot_cleanup = auto_shot_v.clone();
                thread::spawn(move || {
                    let dead = {
                        let mut guard = standalone_arc.lock().unwrap();
                        if guard.as_ref().map(|c| c.id) == Some(cap_id) {
                            guard.take()
                        } else {
                            None
                        }
                    };
                    if let Some(mut c) = dead {
                        c.shutdown();
                        auto_shot_cleanup.notify_wake();
                    }
                });
            }
        });
        let new_cap = ActiveCapture {
            id: cap_id,
            handle: shared_handle,
            owns_virtual_display: capture_mode == CaptureMode::Extend
                && self.backend.supports_virtual_display(),
            stop_flag,
            actual_size,
            frame_seq,
            abr_status,
            telemetry: Arc::new(StreamTelemetry::default()),
            stream_thread: Some(stream_thread),
            cursor_thread: None,
        };
        let (orphan, quota_exceeded) = {
            let mut standalone_guard = self.standalone_web_capture.lock().unwrap();
            let map = self.sessions.lock().unwrap();
            let subs = self.web_subscribers.lock().unwrap();
            let within_quota = screen_mode == WebScreenMode::Main || {
                let max_ext = self.max_extended_screens();
                let auth_sessions = map.values().filter(|s| s.authorized).count();
                max_ext == 0 || (auth_sessions + 1) <= max_ext
            };
            let max_web = self.max_web_viewers();
            let still_needed = standalone_guard.is_none()
                && subs
                    .iter()
                    .any(|s| s.target_screen.is_none() && (s.is_preview_only || max_web > 0))
                && within_quota
                && !self.is_low_power()
                && !self.is_web_lock_disconnect_blocking()
                && !self.web_lock_disconnecting.load(Ordering::Acquire)
                && !self.is_host_lock_paused_web()
                && self.web_screen_mode() == screen_mode
                && (screen_mode != WebScreenMode::FollowIpad
                    || !map.values().any(|s| s.capture.is_some()));
            if still_needed {
                *standalone_guard = Some(new_cap);
                (None, false)
            } else {
                (Some(new_cap), !within_quota)
            }
        };
        if let Some(mut cap) = orphan {
            cap.shutdown();
            if self.web_lock_disconnecting.load(Ordering::Acquire)
                || self.is_host_lock_paused_web()
            {
                if let Ok(mut lf) = self.last_standalone_web_frame.lock() {
                    *lf = None;
                }
            }
            if quota_exceeded {
                return Err(anyhow!("扩展屏数量已达上限"));
            }
        } else {
            // Immediately pause hardware capture if all viewers are already hidden or host is lock-paused.
            self.sync_capture_pause_states();
        }
        Ok(())
    }

    pub(super) fn stop_standalone_web_capture_if_following_ipad(&self) {
        let (stopped, stopped_independent) = {
            let _mode_guard = self.web_mode_lock.lock().unwrap();
            let prev = {
                let mut guard = self.standalone_web_capture.lock().unwrap();
                if self.web_screen_mode() != WebScreenMode::FollowIpad {
                    None
                } else {
                    guard.take()
                }
            };
            if let Some(mut cap) = prev {
                let was_indep = cap.owns_virtual_display;
                // Shut down the old standalone thread BEFORE bumping `web_source_epoch` so it can never
                // observe the bumped epoch while exiting (Iter-6 P0-B1).
                cap.shutdown();
                self.bump_web_source_epoch();
                if let Ok(mut lf) = self.last_standalone_web_frame.lock() {
                    *lf = None;
                }
                (true, was_indep)
            } else {
                (false, false)
            }
        };
        // Reset any iPads mirroring `"independent"` strictly OUTSIDE `web_mode_lock` to prevent
        // same-thread re-entry deadlock (`reset_ipad_sessions_targeting` -> `attach_data_channel_inner`
        // -> `stop_standalone_web_capture_if_following_ipad`).
        if stopped_independent {
            self.on_independent_web_capture_stopped();
        } else if stopped {
            self.notify_auto_screenshot_wake();
        }
    }

    /// Subscribe a browser viewer to the extended display H.264 stream.
    /// Enforces `max_web_viewers` (0 = Web viewing disabled) and `max_extended_screens` when
    /// spawning a standalone virtual extended display (host main-screen viewing does not consume
    /// a virtual extended display slot).
    pub fn subscribe_web_stream(
        &self,
        peer: String,
        session_tag: Option<String>,
    ) -> Result<WebStreamSubscription> {
        self.subscribe_web_stream_with_identity(peer, session_tag, None, None, false)
    }

    /// Start any missing on-demand custom captures for pinned Web viewers (e.g. viewers that joined
    /// while host lock paused Web transmission and must resume cleanly upon unlock).
    pub(super) fn resume_custom_web_captures_if_needed(&self) {
        let can_capture_while_locked =
            !cfg!(target_os = "windows") || self.backend.capabilities().secure_desktop_capture;
        if self.is_host_lock_paused_web()
            || self.is_web_lock_disconnect_blocking()
            || self.is_low_power()
            || (self.is_host_screen_locked()
                && (self.lock_action_web() != crate::config::LockAction::Keep
                    || !can_capture_while_locked))
        {
            return;
        }
        let missing: Vec<String> = {
            let custom = self.custom_web_captures.lock().unwrap();
            let subs = self.web_subscribers.lock().unwrap();
            let max_web = self.max_web_viewers();
            let mut needed = std::collections::HashSet::new();
            for s in subs.iter() {
                if s.is_preview_only || max_web > 0 {
                    if let Some(ref tid) = s.target_screen {
                        if !tid.starts_with("ipad:") && !custom.contains_key(tid) {
                            needed.insert(tid.clone());
                        }
                    }
                }
            }
            needed.into_iter().collect()
        };
        for tid in missing {
            if let Err(e) = self.ensure_custom_web_capture(&tid) {
                let err_msg = format!("{e:#}");
                crate::log_events::emit(
                    crate::log_events::LogEvent::CustomWebCaptureResumeFailed {
                        target_id: crate::log_events::Scrubbed(tid.as_str()),
                        err: crate::log_events::Scrubbed(&err_msg),
                    },
                );
            }
        }
    }

    pub fn subscribe_web_stream_with_identity(
        &self,
        peer: String,
        session_tag: Option<String>,
        fingerprint: Option<String>,
        label: Option<String>,
        is_admin: bool,
    ) -> Result<WebStreamSubscription> {
        self.subscribe_web_stream_for_screen(
            peer,
            session_tag,
            fingerprint,
            label,
            is_admin,
            None,
            false,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn subscribe_web_stream_for_screen(
        &self,
        peer: String,
        session_tag: Option<String>,
        fingerprint: Option<String>,
        label: Option<String>,
        is_admin: bool,
        raw_target_screen: Option<&str>,
        is_preview_only: bool,
        is_admin_pip: bool,
    ) -> Result<WebStreamSubscription> {
        self.record_external_activity();
        self.refresh_host_lock_state_now(true);
        if self.is_web_lock_disconnect_admit_blocked() {
            return Err(anyhow!("host screen is locked (on_lock_web=disconnect)"));
        }
        const PINNED_SCREEN_EPOCH_BASE: u64 = 1u64 << 62;
        const MAX_PREVIEW_POPUPS: usize = 8;
        if !is_preview_only {
            let max_viewers = self.max_web_viewers();
            if max_viewers == 0 {
                return Err(anyhow!(
                    "网页观看已关闭（当前网页观看上限为 0，请在管理后台「网页副屏配置」调大观看上限）"
                ));
            }
        }
        let target_screen = normalize_target_screen_id(raw_target_screen);
        if let Some(ref tid) = target_screen {
            let _ = self.resolve_browse_screen(tid)?;
        }
        let sub_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let screen_epoch = Arc::new(AtomicU64::new(PINNED_SCREEN_EPOCH_BASE));
        // Use an 8-frame bounded consecutive FIFO in IPPP mode so transient Wi-Fi TCP write
        // micro-stalls (>33ms) never overwrite in-flight P-frames or trigger 300-1000ms IDR storms.
        let (tx, rx) = if self.config.all_intra {
            latest_frame_channel()
        } else {
            bounded_frame_channel(8)
        };
        let (use_standalone, replaced_id) = {
            // Consistent lock order: `standalone_web_capture` -> `sessions` -> `web_subscribers`.
            let standalone = self.standalone_web_capture.lock().unwrap();
            let map = self.sessions.lock().unwrap();
            let mut subs = self.web_subscribers.lock().unwrap();
            let mut replaced_viewer_id: Option<u64> = None;
            // Re-check lock-disconnect, low_power, and live `max_web_viewers` INSIDE `web_subscribers`
            // lock so admission is totally ordered against `kick_all_web_viewers()` and `set_low_power(true)`!
            if self.is_web_lock_disconnect_admit_blocked() {
                return Err(anyhow!("host screen is locked (on_lock_web=disconnect)"));
            }
            if self.is_low_power() {
                return Err(anyhow!(
                    "网页观看已关闭（当前处于低电量模式，请退出低电量模式后再试）"
                ));
            }
            let effective_admin_pip = is_preview_only && is_admin_pip;
            if is_preview_only {
                let preview_count = subs.iter().filter(|s| s.is_preview_only).count();
                if preview_count >= MAX_PREVIEW_POPUPS {
                    // If Admin is rapidly switching local PiP screens before the previous WS teardown
                    // finishes, evict the oldest stale Admin PiP stream instead of failing with 429.
                    let stale_pip_idx = if effective_admin_pip {
                        subs.iter()
                            .position(|s| {
                                s.is_admin_pip && s.session_tag.as_deref() == session_tag.as_deref()
                            })
                            .or_else(|| subs.iter().position(|s| s.is_admin_pip))
                    } else {
                        None
                    };
                    if let Some(idx) = stale_pip_idx {
                        let old = subs.remove(idx);
                        old.kick();
                    } else {
                        return Err(anyhow!("虚拟屏浏览弹窗已达上限（{MAX_PREVIEW_POPUPS}）"));
                    }
                }
            } else {
                let max_viewers = self.max_web_viewers();
                if max_viewers == 0 {
                    return Err(anyhow!(
                        "网页观看已关闭（当前网页观看上限为 0，请在管理后台「网页副屏配置」调大观看上限）"
                    ));
                }
                let regular_count = subs.iter().filter(|s| !s.is_preview_only).count();
                if regular_count >= max_viewers {
                    // If the same authenticated browser session is reconnecting/switching tabs before
                    // its previous WebSocket finishes tearing down, replace that stale viewer cleanly
                    // instead of rejecting the user's own reconnect with HTTP 429.
                    let same_idx = if let Some(ref tag) = session_tag {
                        subs.iter()
                            .position(|s| !s.is_preview_only && s.session_tag.as_deref() == Some(tag.as_str()))
                    } else {
                        let parse_peer_ip = |p: &str| -> Option<IpAddr> {
                            p.parse::<SocketAddr>()
                                .map(|sa| sa.ip())
                                .ok()
                                .or_else(|| {
                                    p.rsplit_once(':')
                                        .map(|(ip, _)| ip.trim_matches(['[', ']']))
                                        .unwrap_or(p)
                                        .parse::<IpAddr>()
                                        .ok()
                                })
                        };
                        let peer_ip_opt = parse_peer_ip(&peer);
                        let peer_raw = peer.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(&peer);
                        subs.iter().position(|s| {
                            if s.is_preview_only || s.session_tag.is_some() {
                                return false;
                            }
                            if let (Some(a), Some(b)) = (peer_ip_opt, parse_peer_ip(&s.peer)) {
                                a == b || (a.is_loopback() && b.is_loopback())
                            } else {
                                s.peer.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(&s.peer) == peer_raw
                            }
                        })
                    };
                    if let Some(idx) = same_idx {
                        let old = subs.remove(idx);
                        replaced_viewer_id = Some(old.id);
                        old.kick();
                    }
                }
                let regular_count = subs.iter().filter(|s| !s.is_preview_only).count();
                if regular_count >= max_viewers {
                    return Err(anyhow!("网页观看人数已达上限（{max_viewers}）"));
                }
            }
            let want_standalone = if target_screen.is_none() {
                let screen_mode = self.web_screen_mode();
                let has_ipad = map.values().any(|s| s.capture.is_some());
                let want = screen_mode != WebScreenMode::FollowIpad || !has_ipad;
                let consumes_virtual_slot = want && screen_mode != WebScreenMode::Main;
                let max_ext = self.max_extended_screens();
                let auth_sessions = map.values().filter(|s| s.authorized).count();
                if consumes_virtual_slot
                    && standalone.is_none()
                    && max_ext > 0
                    && (auth_sessions + 1) > max_ext
                {
                    return Err(anyhow!(
                        "扩展屏数量已达上限（{max_ext}，当前已有 {auth_sessions} 块设备扩展屏）"
                    ));
                }
                want
            } else {
                false
            };
            let fp_for_auto_ctrl = fingerprint.clone();
            subs.push(WebSubscriberEntry {
                id: sub_id,
                peer,
                session_tag,
                fingerprint,
                label,
                is_admin,
                is_preview_only,
                is_admin_pip: effective_admin_pip,
                is_video_pip: Arc::new(AtomicBool::new(false)),
                prefer_client_cursor: Arc::new(AtomicBool::new(false)),
                target_screen: target_screen.clone(),
                screen_epoch: screen_epoch.clone(),
                connected_at: Instant::now(),
                connected_at_unix: super::unix_now_secs(),
                visible: Arc::new(AtomicBool::new(true)),
                tx,
                unblock_io: None,
            });
            let _ = fp_for_auto_ctrl;
            (want_standalone, replaced_viewer_id)
        };
        // Wake the idle main loop AFTER inserting into `web_subscribers` so `wait_idle()` never
        // misses the newly active viewer (prevents lost-wakeup race).
        self.record_web_activity();
        self.notify_lifecycle_wakeup();

        let cap_start_res = if let Some(ref tid) = target_screen {
            if !tid.starts_with("ipad:") {
                self.ensure_custom_web_capture(tid)
            } else {
                Ok(())
            }
        } else if use_standalone {
            self.ensure_standalone_web_capture()
        } else {
            Ok(())
        };
        if let Err(e) = cap_start_res {
            {
                let mut subs = self.web_subscribers.lock().unwrap();
                subs.retain(|s| s.id != sub_id);
            }
            self.stop_standalone_web_capture_if_no_viewers();
            self.sync_capture_pause_states();
            return Err(e);
        }
        // Re-sync `show_cursor` when `web_client_cursor` is active (e.g. if an Admin PiP attached
        // to a capture with `web_client_cursor`, or if `web_client_cursor` toggled during blocking
        // `start_capture()`). Exclude `sub_id` from waker notification so its initial `recv_timeout`
        // never returns a spurious early `Timeout`.
        if self.is_web_client_cursor() {
            self.sync_web_captures_show_cursor_inner(is_admin_pip, Some(sub_id));
        }
        // Auto-grant remote control when a pinned trusted Web device (`auto_web_control = true`)
        // connects and no other controller holds the lease (or it replaced its own stale session).
        if !is_preview_only
            && self.is_web_viewer_auto_control_pinned(sub_id)
            && !self.is_low_power()
            && !self.is_host_lock_paused_web()
            && !self.is_web_lock_disconnect_blocking()
        {
            let cur_ctrl = self.web_controller_id.load(Ordering::Acquire);
            if (cur_ctrl == 0 || replaced_id == Some(cur_ctrl))
                && self
                    .web_controller_id
                    .compare_exchange(cur_ctrl, sub_id, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                self.cancel_auto_lock_on_disconnect("pinned_web_controller_connected");
                info!("Auto-granted remote control to pinned trusted Web viewer #{sub_id}");
            }
        }
        // Always sync capture pause states on viewer join (e.g. Viewer 2 joining while Viewer 1
        // had paused standalone capture in a background tab, or shared-mode iPad paused).
        self.sync_capture_pause_states();
        self.request_keyframe_for_target(target_screen.as_deref());

        Ok(WebStreamSubscription {
            id: sub_id,
            rx,
            screen_epoch,
            subscribers: self.web_subscribers.clone(),
            standalone_capture: self.standalone_web_capture.clone(),
            custom_captures: self.custom_web_captures.clone(),
            custom_last_frames: self.custom_web_last_frames.clone(),
            sessions: self.sessions.clone(),
            web_screen_mode: self.web_screen_mode.clone(),
            web_follow_ipad_session_id: self.web_follow_ipad_session_id.clone(),
            web_controller_id: self.web_controller_id.clone(),
            web_controller_mouse_down: self.web_controller_mouse_down.clone(),
            web_source_epoch: self.web_source_epoch.clone(),
            last_ipad_web_frame: self.last_ipad_web_frame.clone(),
            host_lock_paused_ipad: self.host_lock_paused_ipad.clone(),
            host_lock_paused_web: self.host_lock_paused_web.clone(),
            web_lock_disconnecting: self.web_lock_disconnecting.clone(),
            last_global_activity: self.last_global_activity.clone(),
            last_web_activity: self.last_web_activity.clone(),
            activity_signal: self.activity_signal.clone(),
            auto_lock_on_disconnect_secs: self.auto_lock_on_disconnect_secs.clone(),
            auto_lock_deadline: self.auto_lock_deadline.clone(),
            host_screen_locked: self.host_screen_locked.clone(),
            auto_screenshot: self.auto_screenshot.clone(),
            finished: false,
        })
    }

}
