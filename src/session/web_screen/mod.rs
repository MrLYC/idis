mod capture;
mod control;

use crate::config::WebScreenMode;
use crate::session::window_routing::resolve_screen_target_from_parts;
use crate::session::{SessionRegistry, SessionSnapshot, WebScreenSnapshot, WebViewerSnapshot};
use anyhow::{anyhow, Result};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tracing::info;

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

    /// Bring a shareable desktop window to the foreground on its current display.
    pub fn activate_shareable_window(
        &self,
        window_id: u32,
    ) -> Result<Vec<crate::platform::ShareableWindowInfo>> {
        self.activate_shareable_window_on_screen(window_id, None)
    }

    /// Bring a shareable desktop window (including Stage Manager / minimized windows) to the
    /// foreground, optionally moving it onto `target_screen` (physical display, virtual display,
    /// or active iPad extended display), and invalidate the cached window list.
    pub fn activate_shareable_window_on_screen(
        &self,
        window_id: u32,
        target_screen: Option<&str>,
    ) -> Result<Vec<crate::platform::ShareableWindowInfo>> {
        if !self.backend.supports_window_capture() {
            anyhow::bail!("当前平台暂不支持唤起应用窗口");
        }
        if window_id == 0 {
            anyhow::bail!("无效的窗口 ID");
        }
        let clean_target = target_screen
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("current"));
        let target_display_id = if let Some(sid) = clean_target {
            if is_window_target_screen(Some(sid)) {
                anyhow::bail!("目标屏幕不能是应用窗口");
            }
            let resolved = resolve_screen_target_from_parts(
                sid,
                &self.backend,
                &self.sessions,
                &self.standalone_virtual_displays,
                &self.standalone_web_capture,
                &self.custom_web_captures,
            )
            .ok_or_else(|| {
                if sid.starts_with("vd:") {
                    anyhow!("目标虚拟屏未激活或不存在，请先在「独立虚拟屏」中激活后再唤起窗口")
                } else {
                    anyhow!("目标屏幕不存在或当前未在线: {sid}")
                }
            })?;
            if resolved.display_id == 0 {
                anyhow::bail!("目标屏幕尚未就绪（无有效显示器标识）");
            }
            Some(resolved.display_id)
        } else {
            None
        };
        self.backend
            .activate_shareable_window_on_display(window_id, target_display_id)?;
        if let Ok(mut g) = self.cached_shareable_windows.lock() {
            *g = None;
        }
        Ok(self.list_shareable_windows())
    }

    /// Strict 5-layer security gate for controller-only explicit clipboard sync.
    fn assert_web_viewer_clipboard_allowed(&self, viewer_id: u64) -> Result<()> {
        if self.is_low_power_web_paused() {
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
        let low_power = self.is_low_power_video_overridden();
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

    pub(in crate::session) fn set_web_screen_mode_inner(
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
        let low_power = self.is_low_power_video_overridden();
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
    pub(in crate::session) fn restart_standalone_web_capture_if_mirror_mode(&self) {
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

}
