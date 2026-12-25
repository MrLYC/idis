mod capture;
mod control;

use crate::config::WebScreenMode;
pub(in crate::session) use crate::session::window_routing::resolve_screen_target_from_parts;
use crate::session::{SessionRegistry, SessionSnapshot, WebScreenSnapshot, WebViewerSnapshot};
use anyhow::{anyhow, Result};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tracing::info;

#[derive(Debug, Clone, serde::Serialize)]
pub struct AnnotationAdminView {
    pub enabled: bool,
    pub require_approval: bool,
    pub exit_hotkey: String,
    pub native_overlay_supported: bool,
    pub host_hotkeys_supported: bool,
    pub host_brush_color: String,
    pub host_brush_laser: bool,
    pub host_draw: Option<crate::session::annotation::HostDrawState>,
    pub screens: Vec<crate::session::annotation::AnnotationScreenSummary>,
    pub total_strokes: usize,
    pub palette: &'static [&'static str],
    pub palette_names: &'static [&'static str],
}

struct HotkeyIpadTarget {
    key: String,
    session_id: u64,
    handle: Option<crate::session::flow_control::SharedCaptureHandle>,
    size: (u32, u32),
}

struct SessionListContext<'a> {
    base_vs: &'a crate::session::VideoSettings,
    trusted_prefs: &'a std::collections::HashMap<String, crate::trust::DevicePreferences>,
    low_power: bool,
    supports_hidpi: bool,
}

struct RawSessionEntry {
    snap: SessionSnapshot,
    display_id: Option<u32>,
    handle_bounds: Option<(i32, i32, u32, u32)>,
    owns_vd: Option<bool>,
}

struct HotkeyActionOutcome {
    detail: Option<String>,
    blocked_reason: Option<String>,
}

impl HotkeyActionOutcome {
    fn done(msg: impl Into<String>) -> Self {
        Self {
            detail: Some(msg.into()),
            blocked_reason: None,
        }
    }

    fn blocked(reason: impl Into<String>) -> Self {
        Self {
            detail: None,
            blocked_reason: Some(reason.into()),
        }
    }

    fn none() -> Self {
        Self {
            detail: None,
            blocked_reason: None,
        }
    }
}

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
            anyhow::bail!("剪贴板同步仅限当前控制观众使用");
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
        self.finish_default_viewers_annotations();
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

    fn is_panel_pixel_exact(phys_w: u32, phys_h: u32, w: u32, h: u32) -> bool {
        if phys_w == 0 || phys_h == 0 || w == 0 || h == 0 {
            return true;
        }
        (phys_w.is_multiple_of(w) || w.is_multiple_of(phys_w))
            && (phys_h.is_multiple_of(h) || h.is_multiple_of(phys_h))
    }

    fn build_session_snapshot_entry(
        &self,
        key: &str,
        s: &crate::session::ClientSession,
        ctx: &SessionListContext<'_>,
    ) -> RawSessionEntry {
        let dev_prefs = s
            .fingerprint
            .as_deref()
            .and_then(|fp| ctx.trusted_prefs.get(&fp.to_ascii_lowercase()));
        let vs = Self::overlay_device_prefs(ctx.base_vs.clone(), dev_prefs, ctx.low_power);
        let eff_hidpi = if ctx.supports_hidpi {
            vs.hidpi.max(1)
        } else {
            1
        };
        let (phys_w, phys_h) = s
            .handshake
            .as_ref()
            .map(|hs| hs.effective_resolution())
            .unwrap_or((0, 0));
        let (lw, lh) = s
            .handshake
            .as_ref()
            .map(|hs| Self::resolve_dimensions_for_settings(hs, &vs, ctx.supports_hidpi))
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
        let backing_exact = lw > 0 && lh > 0 && w == lw * eff_hidpi && h == lh * eff_hidpi;
        let is_pixel_exact = backing_exact && Self::is_panel_pixel_exact(phys_w, phys_h, w, h);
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
        RawSessionEntry {
            snap: SessionSnapshot {
                id: s.id,
                key: key.to_string(),
                transport: if s.is_usb { "usb" } else { "wifi" }.to_string(),
                fingerprint: s.fingerprint.clone(),
                uid: s.handshake.as_ref().map(|hs| hs.uid.clone()),
                name: s.handshake.as_ref().map(|hs| hs.name.clone()),
                model: s.handshake.as_ref().map(|hs| hs.model.clone()),
                authorized: s.authorized,
                awaiting_confirm: s.awaiting_confirm,
                streaming: s.capture.is_some(),
                stream_paused: s.stream_paused.load(Ordering::Acquire) || host_lock_paused,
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
                annotation_color: s.annotation_color.clone(),
                annotation_draw_mode: s.annotation_draw_mode.load(Ordering::Acquire),
                annotation_strokes: 0,
            },
            display_id,
            handle_bounds,
            owns_vd: s.capture.as_ref().map(|c| c.owns_virtual_display),
        }
    }

    fn reconcile_session_snapshot_entry(
        &self,
        entry: &mut RawSessionEntry,
        default_ipad_label: &str,
    ) {
        let snap = &mut entry.snap;
        snap.screen_label = match snap.target_screen.as_deref() {
            Some(t) if t.eq_ignore_ascii_case("extend") => "独立扩展屏".to_string(),
            Some(t) => self.describe_target_screen(Some(t)),
            None => match entry.owns_vd {
                Some(true) => "独立扩展屏".to_string(),
                Some(false) => "电脑主屏幕".to_string(),
                None => default_ipad_label.to_string(),
            },
        };
        let bounds_opt = entry
            .display_id
            .and_then(|did| self.backend.display_bounds(did))
            .or(entry.handle_bounds);
        if let Some((_, _, bw, bh)) = bounds_opt {
            if bw >= 320 && bh >= 240 {
                snap.logical_width = bw;
                snap.logical_height = bh;
                let backing_exact =
                    snap.width == bw * snap.hidpi && snap.height == bh * snap.hidpi;
                let panel_exact = Self::is_panel_pixel_exact(
                    snap.native_width,
                    snap.native_height,
                    snap.width,
                    snap.height,
                );
                snap.is_pixel_exact = backing_exact && panel_exact;
            }
        }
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
        let ctx = SessionListContext {
            base_vs: &base_vs,
            trusted_prefs: &trusted_prefs,
            low_power,
            supports_hidpi: self.backend.supports_hidpi(),
        };
        let mut entries: Vec<RawSessionEntry> = {
            let map = self.sessions.lock().unwrap();
            map.iter()
                .map(|(key, s)| self.build_session_snapshot_entry(key, s, &ctx))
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
        for entry in &mut entries {
            self.reconcile_session_snapshot_entry(entry, default_ipad_label);
        }
        let now_ms = crate::session::annotation::now_unix_ms();
        if let Ok(store) = self.annotations.lock() {
            for entry in &mut entries {
                let author_id = crate::session::annotation::ipad_author_id(entry.snap.id);
                entry.snap.annotation_strokes =
                    store.active_stroke_count_for_author(author_id, now_ms);
            }
        }
        let mut out: Vec<SessionSnapshot> = entries.into_iter().map(|e| e.snap).collect();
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
        self.finish_default_viewers_annotations();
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
                self.ensure_screen_target_not_privacy_blocked(&canonical)?;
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
        let annot_grants = self.viewer_annotation_grants.lock().unwrap().clone();
        let annot_requests = self.viewer_annotation_requests.lock().unwrap().clone();
        let raw: Vec<_> = {
            let subs = self.web_subscribers.lock().unwrap();
            subs.iter()
                .map(|s| {
                    (
                        s.id,
                        s.peer.clone(),
                        s.fingerprint.clone(),
                        s.label.clone(),
                        s.annotation_color.clone(),
                        s.connected_at.elapsed().as_secs(),
                        s.connected_at_unix,
                        s.target_screen.clone(),
                        s.is_preview_only,
                        s.is_admin_pip,
                    )
                })
                .collect()
        };
        let now_ms = crate::session::annotation::now_unix_ms();
        let stroke_counts: Vec<usize> = {
            let store = self.annotations.lock().unwrap();
            raw.iter()
                .map(|item| store.active_stroke_count_for_author(item.0, now_ms))
                .collect()
        };
        raw.into_iter()
            .zip(stroke_counts)
            .map(
                |(
                    (
                        id,
                        peer,
                        fingerprint,
                        label,
                        annotation_color,
                        connected_secs,
                        connected_at_unix,
                        target_screen,
                        is_preview_only,
                        is_admin_pip,
                    ),
                    annotation_strokes,
                )| {
                    let screen_label = self
                        .describe_target_screen_with_windows(target_screen.as_deref(), windows);
                    WebViewerSnapshot {
                        id,
                        peer,
                        fingerprint,
                        label,
                        annotation_color,
                        annotation_strokes,
                        connected_secs,
                        connected_at_unix,
                        target_screen,
                        screen_label,
                        can_control: ctrl_id != 0 && ctrl_id == id && !is_preview_only,
                        can_annotate: !is_preview_only && annot_grants.contains(&id),
                        annotation_requested: !is_preview_only && annot_requests.contains(&id),
                        is_preview_only,
                        is_admin_pip,
                    }
                },
            )
            .collect()
    }

    fn resolve_ipad_session_view_screen(
        &self,
        sess: &crate::session::SessionSnapshot,
    ) -> String {
        if let Some(ts) = sess.target_screen.as_deref().map(str::trim) {
            if !ts.is_empty() && !ts.eq_ignore_ascii_case("extend") {
                return ts.to_string();
            }
        }
        let key_screen = format!("ipad:{}", sess.key);
        let name_screen = sess.name.as_deref().map(|n| format!("ipad:{n}"));
        let screens = self.list_target_screens();
        if let Some(found) = screens.iter().find(|scr| {
            scr.kind == "ipad"
                && (sess
                    .fingerprint
                    .as_deref()
                    .zip(scr.device_fingerprint.as_deref())
                    .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                    || scr.id.eq_ignore_ascii_case(&key_screen)
                    || name_screen
                        .as_deref()
                        .is_some_and(|ns| scr.id.eq_ignore_ascii_case(ns)))
        }) {
            return found.id.clone();
        }
        "main".to_string()
    }

    fn resolve_web_viewer_view_screen(
        &self,
        viewer: &crate::session::WebViewerSnapshot,
    ) -> String {
        if let Some(ts) = viewer.target_screen.as_deref().map(str::trim) {
            if !ts.is_empty() {
                return ts.to_string();
            }
        }
        match self.web_screen_mode() {
            crate::config::WebScreenMode::Independent => "independent".to_string(),
            crate::config::WebScreenMode::Main => {
                let mirror = self.web_mirror_screen();
                if mirror.trim().is_empty() {
                    "main".to_string()
                } else {
                    mirror
                }
            }
            crate::config::WebScreenMode::FollowIpad => "main".to_string(),
        }
    }

    /// Resolve the default target screen when Admin opens `GET /view` without `?id=` / `?screen=`.
    /// Priority order:
    /// 1. Active streaming iPad sessions (top-to-bottom in `list_sessions()`)
    /// 2. Active Web controller (`!is_preview_only && !is_admin_pip && can_control`)
    /// 3. Active Web viewers (top-to-bottom in `list_web_viewers()`)
    /// 4. Host primary screen (`"main"`)
    pub fn resolve_default_admin_view_screen(&self) -> String {
        if let Some(sess) = self
            .list_sessions()
            .into_iter()
            .find(|s| s.authorized && s.streaming)
        {
            return self.resolve_ipad_session_view_screen(&sess);
        }
        let viewers = self.list_web_viewers();
        if let Some(ctrl) = viewers
            .iter()
            .find(|v| !v.is_preview_only && !v.is_admin_pip && v.can_control)
        {
            return self.resolve_web_viewer_view_screen(ctrl);
        }
        if let Some(viewer) = viewers
            .iter()
            .find(|v| !v.is_preview_only && !v.is_admin_pip)
        {
            return self.resolve_web_viewer_view_screen(viewer);
        }
        "main".to_string()
    }

    // ==================== Screen Annotations ====================

    pub fn is_annotations_allowed(&self) -> bool {
        self.allow_annotations.load(Ordering::Acquire)
    }

    pub fn is_annotation_approval_required(&self) -> bool {
        self.annotation_require_approval.load(Ordering::Acquire)
    }

    pub fn web_control_toggle_hotkey(&self) -> String {
        self.web_control_toggle_hotkey.lock().unwrap().clone()
    }

    pub fn exit_annotation_hotkey(&self) -> String {
        self.exit_annotation_hotkey.lock().unwrap().clone()
    }

    pub(in crate::session) fn bump_and_notify_annotation_config_change(&self) {
        let (ver, active_host_draw) = {
            let mut store = self.annotations.lock().unwrap();
            let hd = store
                .host_draw
                .as_ref()
                .map(|h| (h.screen_id.clone(), h.display_id));
            (store.touch(), hd)
        };
        self.annotation_version.store(ver, Ordering::Release);
        if let Some((sid, did)) = active_host_draw {
            self.push_native_overlay_for_screen(&sid, Some(did));
        }
        self.wake_web_annotation_subscribers();
        self.notify_lifecycle_wakeup();
    }

    pub fn set_annotation_require_approval(&self, required: bool) {
        let prev = self
            .annotation_require_approval
            .swap(required, Ordering::AcqRel);
        if prev != required {
            info!("Runtime setting updated: annotation_require_approval={required}");
            self.persist_config_patch(|c| c.annotation_require_approval = required);
            self.bump_and_notify_annotation_config_change();
        }
    }

    pub fn set_web_control_toggle_hotkey(&self, raw: &str) -> Result<String> {
        let normalized = crate::user_config::normalize_web_control_toggle_hotkey(raw)?;
        let changed = {
            let mut g = self.web_control_toggle_hotkey.lock().unwrap();
            if *g == normalized {
                false
            } else {
                *g = normalized.clone();
                true
            }
        };
        if changed {
            info!("Runtime setting updated: web_control_toggle_hotkey={normalized:?}");
            self.persist_config_patch(|c| c.web_control_toggle_hotkey = normalized.clone());
            self.bump_and_notify_annotation_config_change();
        }
        Ok(normalized)
    }

    pub fn set_exit_annotation_hotkey(&self, raw: &str) -> Result<String> {
        let normalized = crate::user_config::normalize_exit_annotation_hotkey(raw)?;
        let changed = {
            let mut g = self.exit_annotation_hotkey.lock().unwrap();
            if *g == normalized {
                false
            } else {
                *g = normalized.clone();
                true
            }
        };
        if changed {
            info!("Runtime setting updated: exit_annotation_hotkey={normalized:?}");
            self.persist_config_patch(|c| c.exit_annotation_hotkey = normalized.clone());
            self.bump_and_notify_annotation_config_change();
            self.refresh_all_host_huds();
        }
        Ok(normalized)
    }

    pub fn set_hotkey_record_cancel_key(&self, raw: &str) -> Result<String> {
        let normalized = crate::user_config::normalize_hotkey_record_cancel_key(raw)?;
        let changed = {
            let mut g = self.hotkey_record_cancel_key.lock().unwrap();
            if *g == normalized {
                false
            } else {
                *g = normalized.clone();
                true
            }
        };
        if changed {
            info!("Runtime setting updated: hotkey_record_cancel_key={normalized:?}");
            self.persist_config_patch(|c| c.hotkey_record_cancel_key = normalized.clone());
            self.notify_lifecycle_wakeup();
        }
        Ok(normalized)
    }

    pub fn is_viewer_annotation_granted(&self, viewer_id: u64) -> bool {
        viewer_id != 0
            && self
                .viewer_annotation_grants
                .lock()
                .ok()
                .is_some_and(|g| g.contains(&viewer_id))
    }

    pub fn is_viewer_annotation_requested(&self, viewer_id: u64) -> bool {
        viewer_id != 0
            && self
                .viewer_annotation_requests
                .lock()
                .ok()
                .is_some_and(|r| r.contains(&viewer_id))
    }

    pub fn viewer_can_annotate(&self, viewer_id: u64) -> bool {
        self.is_annotations_allowed()
            && (!self.is_annotation_approval_required()
                || self.is_viewer_annotation_granted(viewer_id)
                || self.is_web_viewer_controller(viewer_id))
    }

    pub fn cleanup_viewer_annotation_state(&self, viewer_id: u64) {
        if let Ok(mut g) = self.viewer_annotation_grants.lock() {
            g.remove(&viewer_id);
        }
        if let Ok(mut r) = self.viewer_annotation_requests.lock() {
            r.remove(&viewer_id);
        }
        self.refresh_all_host_huds();
    }

    pub fn viewer_request_annotation(&self, viewer_id: u64) -> bool {
        if !self.is_annotations_allowed() || self.viewer_can_annotate(viewer_id) {
            return false;
        }
        let is_active_viewer = self.web_subscribers.lock().ok().is_some_and(|subs| {
            subs.iter()
                .any(|s| s.id == viewer_id && !s.is_preview_only && !s.is_admin_pip)
        });
        if !is_active_viewer {
            return false;
        }
        let inserted = self
            .viewer_annotation_requests
            .lock()
            .unwrap()
            .insert(viewer_id);
        if inserted {
            let ver = {
                let mut store = self.annotations.lock().unwrap();
                store.touch()
            };
            self.annotation_version.store(ver, Ordering::Release);
            let label = self.viewer_display_label(viewer_id);
            self.emit_host_hud_osd(0, format!("观众申请屏幕涂鸦 · {label}"), "request");
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
            info!("Web viewer #{viewer_id} requested screen annotation permission");
        }
        inserted
    }

    pub fn admin_set_viewer_annotation(&self, viewer_id: u64, action: &str) -> Result<bool> {
        let is_active_viewer = self.web_subscribers.lock().unwrap().iter().any(|s| {
            s.id == viewer_id && !s.is_preview_only && !s.is_admin_pip
        });
        if !is_active_viewer {
            anyhow::bail!("网页观众 #{viewer_id} 不存在或已断开");
        }
        let granted = match action.trim().to_ascii_lowercase().as_str() {
            "grant" => {
                self.viewer_annotation_grants.lock().unwrap().insert(viewer_id);
                self.viewer_annotation_requests
                    .lock()
                    .unwrap()
                    .remove(&viewer_id);
                true
            }
            "deny" | "revoke" => {
                self.viewer_annotation_grants
                    .lock()
                    .unwrap()
                    .remove(&viewer_id);
                self.viewer_annotation_requests
                    .lock()
                    .unwrap()
                    .remove(&viewer_id);
                let sid = self.viewer_effective_annotation_screen(viewer_id);
                let _ = self.finish_viewer_annotation_on_screen(viewer_id, &sid);
                false
            }
            other => anyhow::bail!("不支持的屏幕涂鸦权限操作: {other}"),
        };
        let ver = {
            let mut store = self.annotations.lock().unwrap();
            store.touch()
        };
        self.annotation_version.store(ver, Ordering::Release);
        self.wake_web_annotation_subscribers();
        self.notify_lifecycle_wakeup();
        Ok(granted)
    }

    pub(in crate::session) fn finish_viewer_annotation_on_screen(
        &self,
        viewer_id: u64,
        screen_id: &str,
    ) -> bool {
        let now_ms = crate::session::annotation::now_unix_ms();
        let changed = {
            let mut store = self.annotations.lock().unwrap();
            let ok = store.finish_stroke(screen_id, viewer_id, now_ms);
            if ok {
                self.annotation_version
                    .store(store.version(), Ordering::Release);
                sync_annotation_active_strokes_metric(&store, now_ms);
            }
            ok
        };
        if changed {
            self.push_native_overlay_for_screen(screen_id, None);
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
        }
        changed
    }

    pub(in crate::session) fn finish_default_viewers_annotations(&self) {
        let viewer_ids: Vec<u64> = self
            .web_subscribers
            .lock()
            .unwrap()
            .iter()
            .filter(|s| !s.is_preview_only && s.target_screen.is_none())
            .map(|s| s.id)
            .collect();
        for vid in viewer_ids {
            let sid = self.viewer_effective_annotation_screen(vid);
            let _ = self.finish_viewer_annotation_on_screen(vid, &sid);
        }
    }

    pub(in crate::session) fn wake_web_annotation_subscribers(&self) {
        let wakers: Vec<_> = self
            .web_subscribers
            .lock()
            .ok()
            .map(|subs| {
                subs.iter()
                    .filter(|s| !s.is_preview_only)
                    .map(|s| s.tx.waker())
                    .collect()
            })
            .unwrap_or_default();
        for w in wakers {
            w.wake();
        }
    }

    pub fn set_allow_annotations(&self, enabled: bool) {
        let prev = self.allow_annotations.swap(enabled, Ordering::AcqRel);
        if prev != enabled {
            info!("Runtime setting updated: allow_annotations={enabled}");
            self.persist_config_patch(|c| c.allow_annotations = enabled);
            let mut restore_screens: Vec<String> = Vec::new();
            let ver = {
                let mut store = self.annotations.lock().unwrap();
                if !enabled {
                    store.host_draw = None;
                } else {
                    let (summaries, _) =
                        store.screen_summaries(crate::session::annotation::now_unix_ms());
                    restore_screens = summaries.into_iter().map(|s| s.screen_id).collect();
                }
                store.touch()
            };
            if !enabled {
                if self.has_active_privacy_blur() || self.has_any_ipad_annotation_drawing() {
                    self.push_all_collaboration_overlays();
                } else {
                    self.backend.clear_all_screen_annotations();
                }
            } else {
                for sid in &restore_screens {
                    self.push_native_overlay_for_screen(sid, None);
                }
            }
            self.refresh_all_host_huds();
            self.annotation_version.store(ver, Ordering::Release);
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
        }
    }

    pub fn global_hotkeys(&self) -> Vec<crate::user_config::GlobalHotkeyEntry> {
        self.global_hotkeys.lock().unwrap().clone()
    }

    pub fn supports_global_hotkeys(&self) -> bool {
        self.backend.supports_global_hotkeys()
    }

    pub fn last_hotkey_snapshot(&self) -> Option<crate::session::annotation::LastHotkeySnapshot> {
        self.last_hotkey.lock().unwrap().clone()
    }

    pub fn set_global_hotkeys(
        &self,
        mut entries: Vec<crate::user_config::GlobalHotkeyEntry>,
    ) -> Result<Vec<crate::user_config::GlobalHotkeyEntry>> {
        crate::user_config::validate_global_hotkeys(&mut entries)?;
        let changed = {
            let mut g = self.global_hotkeys.lock().unwrap();
            if *g == entries {
                false
            } else {
                *g = entries.clone();
                true
            }
        };
        if changed {
            info!(
                "Global hotkeys updated: {} entries ({} enabled)",
                entries.len(),
                entries.iter().filter(|e| e.enabled).count()
            );
            let persist_entries = entries.clone();
            self.persist_config_patch(|c| c.global_hotkeys = persist_entries.clone());
            self.sync_global_hotkeys_to_backend(&entries);
            self.notify_lifecycle_wakeup();
        }
        Ok(entries)
    }

    pub(in crate::session) fn sync_global_hotkeys_to_backend(
        &self,
        entries: &[crate::user_config::GlobalHotkeyEntry],
    ) {
        if !self.backend.supports_global_hotkeys() {
            if let Ok(mut g) = self.global_hotkey_failures.lock() {
                g.clear();
            }
            crate::metrics::set_global_hotkeys_state(0, 0);
            return;
        }
        let mut bindings: Vec<(usize, u32, u8)> = Vec::new();
        let mut failures: Vec<String> = Vec::new();
        for (idx, entry) in entries.iter().enumerate() {
            if !entry.enabled {
                continue;
            }
            let key_label = if entry.keys.trim().is_empty() {
                entry.id.clone()
            } else {
                entry.keys.clone()
            };
            if bindings.len() >= crate::user_config::MAX_GLOBAL_HOTKEYS {
                failures.push(key_label.clone());
                crate::metrics::inc_global_hotkeys_failed();
                crate::log_events::emit(crate::log_events::LogEvent::GlobalHotkeyRegisterFailed {
                    keys: crate::log_events::Public(key_label),
                    action: crate::log_events::Public(entry.action.describe()),
                    reason: crate::log_events::Scrubbed("max_global_hotkeys_exceeded".to_string()),
                });
                continue;
            }
            if let Some((vk, mods)) = entry.resolved_binding() {
                bindings.push((idx, vk, mods));
            } else {
                failures.push(key_label.clone());
                crate::metrics::inc_global_hotkeys_failed();
                crate::log_events::emit(crate::log_events::LogEvent::GlobalHotkeyRegisterFailed {
                    keys: crate::log_events::Public(key_label),
                    action: crate::log_events::Public(entry.action.describe()),
                    reason: crate::log_events::Scrubbed("unresolvable_hotkey_binding".to_string()),
                });
            }
        }
        self.backend.set_global_hotkeys(&bindings);
        let failed_count = failures.len();
        if let Ok(mut g) = self.global_hotkey_failures.lock() {
            *g = failures;
        }
        crate::metrics::set_global_hotkeys_state(bindings.len(), failed_count);
    }

    pub fn has_global_hotkeys_configured(&self) -> bool {
        self.backend.supports_global_hotkeys()
            && self
                .global_hotkeys
                .lock()
                .map(|g| g.iter().any(|e| e.resolved_binding().is_some()))
                .unwrap_or(false)
    }

    /// Attach a lightweight non-blocking background dispatcher so native OS global hotkeys
    /// (macOS Carbon `RegisterEventHotKey`) return to the main RunLoop in <2us and execute
    /// any annotation or edge-gesture action safely off the main thread.
    pub fn attach_global_hotkey_dispatcher(this: &std::sync::Arc<Self>) {
        if let Ok(mut guard) = this.host_annot_weak_reg.lock() {
            *guard = Some(std::sync::Arc::downgrade(this));
        }
        if !this.backend.supports_global_hotkeys() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::sync_channel::<(usize, u32)>(16);
        let weak = std::sync::Arc::downgrade(this);
        let _ = std::thread::Builder::new()
            .name("global-hotkey-exec".to_string())
            .spawn(move || {
                while let Ok((slot_idx, cursor_did)) = rx.recv() {
                    let Some(reg) = weak.upgrade() else {
                        break;
                    };
                    let _ = reg.execute_global_hotkey_slot(slot_idx, cursor_did);
                }
            });
        this.backend
            .install_global_hotkey_callback(std::sync::Arc::new(move |slot_idx, cursor_did| {
                let _ = tx.try_send((slot_idx, cursor_did));
            }));
    }

    pub fn execute_global_hotkey_slot(
        &self,
        slot_idx: usize,
        cursor_display_id: u32,
    ) -> Option<crate::session::annotation::LastHotkeySnapshot> {
        let entry = self.global_hotkeys.lock().ok()?.get(slot_idx)?.clone();
        if !entry.enabled {
            return None;
        }
        Some(self.execute_global_hotkey_entry(&entry, cursor_display_id))
    }

    pub fn trigger_global_hotkey_by_id(
        &self,
        id: &str,
        cursor_display_id: u32,
    ) -> Result<crate::session::annotation::LastHotkeySnapshot> {
        let entry = self
            .global_hotkeys
            .lock()
            .unwrap()
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .ok_or_else(|| anyhow!("未找到快捷键配置: {id}"))?;
        Ok(self.execute_global_hotkey_entry(&entry, cursor_display_id))
    }

    fn pick_target_ipad_for_hotkey(
        &self,
        cursor_display_id: u32,
    ) -> Option<HotkeyIpadTarget> {
        let map = self.sessions.lock().ok()?;
        let mut best: Option<(u8, HotkeyIpadTarget)> = None;
        for (k, s) in map.iter() {
            if !s.authorized {
                continue;
            }
            let (hdl, did, sz) = if let Some(ref c) = s.capture {
                let d = c.handle.lock().ok().and_then(|h| h.display_id()).unwrap_or(0);
                let size = *c.actual_size.lock().unwrap();
                (Some(c.handle.clone()), d, size)
            } else {
                (None, 0, (1024, 768))
            };
            let priority = if cursor_display_id != 0 && did == cursor_display_id {
                3
            } else if hdl.is_some() {
                2
            } else {
                1
            };
            if best.as_ref().is_none_or(|b| priority > b.0) {
                best = Some((
                    priority,
                    HotkeyIpadTarget {
                        key: k.clone(),
                        session_id: s.id,
                        handle: hdl,
                        size: sz,
                    },
                ));
            }
        }
        best.map(|(_, t)| t)
    }

    fn resolve_screen_id_for_cursor(&self, cursor_display_id: u32) -> (String, u32) {
        resolve_screen_id_for_display_id_from_parts(
            cursor_display_id,
            &self.backend,
            &self.sessions,
            &self.standalone_virtual_displays,
            &self.standalone_web_capture,
            &self.custom_web_captures,
        )
    }

    fn hotkey_start_host_draw(
        &self,
        cursor_display_id: u32,
        success_prefix: &str,
    ) -> HotkeyActionOutcome {
        let (sid, _did) = self.resolve_screen_id_for_cursor(cursor_display_id);
        match self.admin_set_host_draw(
            &sid,
            true,
            Some(crate::session::annotation::HOST_ANNOTATION_COLOR),
            Some(4.5),
            Some(false),
        ) {
            Ok(_) => HotkeyActionOutcome::done(format!("{success_prefix} ({sid})")),
            Err(e) => HotkeyActionOutcome::blocked(format!("{e:#}")),
        }
    }

    fn exec_hotkey_annotation(
        &self,
        action: &crate::user_config::GlobalHotkeyAction,
        cursor_display_id: u32,
    ) -> HotkeyActionOutcome {
        use crate::user_config::GlobalHotkeyAction;
        match action {
            GlobalHotkeyAction::ToggleHostDraw => {
                if self.is_host_annotation_drawing() {
                    let _ = self.admin_set_host_draw("main", false, None, None, None);
                    HotkeyActionOutcome::done("已暂停本机屏幕涂鸦")
                } else if !self.is_annotations_allowed() {
                    HotkeyActionOutcome::blocked("全局涂鸦当前已暂停")
                } else {
                    self.hotkey_start_host_draw(cursor_display_id, "已开启本机涂鸦")
                }
            }
            GlobalHotkeyAction::ToggleAnnotationsEnabled => {
                let next = !self.is_annotations_allowed();
                self.set_allow_annotations(next);
                HotkeyActionOutcome::done(if next {
                    "已启用全局涂鸦功能"
                } else {
                    "已暂停全局涂鸦功能"
                })
            }
            GlobalHotkeyAction::ClearAllAnnotations => {
                self.admin_clear_annotations(None);
                HotkeyActionOutcome::done("已清理全部屏幕涂鸦")
            }
            GlobalHotkeyAction::ToggleAnnotation => {
                if let Some(target) = self.pick_target_ipad_for_hotkey(cursor_display_id) {
                    let key = target.key;
                    match self.toggle_ipad_annotation_draw(&key) {
                        Ok(active) => HotkeyActionOutcome::done(if active {
                            format!("已开启 iPad 涂鸦模式 ({key})")
                        } else {
                            format!("已退出 iPad 涂鸦模式 ({key})")
                        }),
                        Err(e) => HotkeyActionOutcome::blocked(format!("{e:#}")),
                    }
                } else if self.is_host_annotation_drawing() {
                    let _ = self.admin_set_host_draw("main", false, None, None, None);
                    HotkeyActionOutcome::done("已暂停本机屏幕涂鸦")
                } else {
                    self.hotkey_start_host_draw(cursor_display_id, "当前无在线 iPad，已开启本机涂鸦")
                }
            }
            GlobalHotkeyAction::ClearAnnotations => {
                let (sid, _) = self.resolve_screen_id_for_cursor(cursor_display_id);
                self.admin_clear_annotations(Some(&sid));
                HotkeyActionOutcome::done(format!("已清空屏幕 {sid} 的涂鸦"))
            }
            _ => HotkeyActionOutcome::none(),
        }
    }

    fn hotkey_toggle_pause(&self, cursor_display_id: u32) -> HotkeyActionOutcome {
        let Some(target) = self.pick_target_ipad_for_hotkey(cursor_display_id) else {
            return HotkeyActionOutcome::blocked("当前无在线 iPad 会话");
        };
        let key = target.key;
        let sid = target.session_id;
        let toggled = {
            let map = self.sessions.lock().unwrap();
            if let Some(sess) = map.get(&key).filter(|s| s.id == sid) {
                let next = !sess.stream_paused.load(Ordering::Acquire);
                sess.stream_paused.store(next, Ordering::Release);
                if !next {
                    sess.flow.reset_in_flight();
                }
                Some(next)
            } else {
                None
            }
        };
        if let Some(paused) = toggled {
            self.sync_capture_pause_states();
            return HotkeyActionOutcome::done(if paused {
                format!("已暂停 iPad 投屏 ({key})")
            } else {
                format!("已恢复 iPad 投屏 ({key})")
            });
        }
        HotkeyActionOutcome::none()
    }

    fn hotkey_cycle_preset(&self) -> HotkeyActionOutcome {
        let (active, custom_presets) = self.list_presets();
        let mut merged: Vec<String> = crate::user_config::ConfigPreset::builtin_presets()
            .into_iter()
            .map(|p| p.name)
            .collect();
        for p in custom_presets {
            if !merged.iter().any(|n| n == &p.name) {
                merged.push(p.name);
            }
        }
        if merged.is_empty() {
            return HotkeyActionOutcome::none();
        }
        let next_idx = active
            .as_deref()
            .and_then(|cur| merged.iter().position(|n| n == cur))
            .map(|i| (i + 1) % merged.len())
            .unwrap_or(0);
        let next_name = &merged[next_idx];
        match self.apply_preset(next_name) {
            Ok(_) => HotkeyActionOutcome::done(format!("已切换预设：{next_name}")),
            Err(e) => HotkeyActionOutcome::blocked(format!("切换预设失败: {e}")),
        }
    }

    fn hotkey_request_keyframe(&self, cursor_display_id: u32) -> HotkeyActionOutcome {
        let mut count = 0usize;
        if let Some(hdl) = self
            .pick_target_ipad_for_hotkey(cursor_display_id)
            .and_then(|t| t.handle)
        {
            if let Ok(g) = hdl.lock() {
                g.request_keyframe();
                count += 1;
            }
        }
        self.request_keyframe_for_target(None);
        HotkeyActionOutcome::done(if count > 0 {
            "已刷新 iPad 与网页关键帧"
        } else {
            "已刷新活跃画面关键帧"
        })
    }

    fn exec_hotkey_session_or_preset(
        &self,
        action: &crate::user_config::GlobalHotkeyAction,
        cursor_display_id: u32,
    ) -> HotkeyActionOutcome {
        use crate::user_config::GlobalHotkeyAction;
        match action {
            GlobalHotkeyAction::TogglePause => self.hotkey_toggle_pause(cursor_display_id),
            GlobalHotkeyAction::Disconnect => {
                if let Some(target) = self.pick_target_ipad_for_hotkey(cursor_display_id) {
                    let key = target.key;
                    self.close_session_if_id(&key, target.session_id);
                    HotkeyActionOutcome::done(format!("已断开 iPad 投屏 ({key})"))
                } else {
                    HotkeyActionOutcome::blocked("当前无在线 iPad 会话")
                }
            }
            GlobalHotkeyAction::ToggleInput => {
                let next = !self.is_input_allowed();
                self.set_input_allowed(next);
                HotkeyActionOutcome::done(if next {
                    "已开启远程控屏"
                } else {
                    "已切换为仅观看模式"
                })
            }
            GlobalHotkeyAction::ToggleLowPower => {
                let next = !self.is_low_power();
                self.set_low_power(next);
                HotkeyActionOutcome::done(if next {
                    "已开启极简省电模式"
                } else {
                    "已关闭省电模式"
                })
            }
            GlobalHotkeyAction::CyclePreset => self.hotkey_cycle_preset(),
            GlobalHotkeyAction::ApplyPreset { preset } => match self.apply_preset(preset) {
                Ok(_) => HotkeyActionOutcome::done(format!("已应用预设：{preset}")),
                Err(e) => HotkeyActionOutcome::blocked(format!("应用预设失败: {e}")),
            },
            GlobalHotkeyAction::RequestKeyframe => self.hotkey_request_keyframe(cursor_display_id),
            _ => HotkeyActionOutcome::none(),
        }
    }

    fn hotkey_save_screenshot(&self, cursor_display_id: u32) -> HotkeyActionOutcome {
        let (sid, _) = self.resolve_screen_id_for_cursor(cursor_display_id);
        let target_hdl = resolve_screen_target_from_parts(
            &sid,
            &self.backend,
            &self.sessions,
            &self.standalone_virtual_displays,
            &self.standalone_web_capture,
            &self.custom_web_captures,
        )
        .and_then(|r| r.handle)
        .or_else(|| {
            self.pick_target_ipad_for_hotkey(cursor_display_id)
                .and_then(|t| t.handle)
        });
        let Some(hdl) = target_hdl else {
            return HotkeyActionOutcome::blocked(
                "当前无活跃画面采集（请先连接 iPad 或开启网页预览）",
            );
        };
        let dir_raw = self.screenshot_dir();
        let base_dir = crate::user_config::resolve_screenshot_base_dir(&dir_raw);
        let parts = crate::session::gestures::local_date_time_now();
        let dated_dir = crate::session::gestures::dated_screenshot_dir(&base_dir, parts);
        let stem = format!(
            "idis-{}",
            crate::session::gestures::format_screenshot_timestamp(parts)
        );
        let dest_path = crate::session::gestures::next_unique_png_path(&dated_dir, &stem);
        if let Err(e) = crate::session::gestures::ensure_dated_screenshot_dir(&dated_dir) {
            return HotkeyActionOutcome::blocked(format!("创建截屏目录失败: {e}"));
        }
        let Ok(g) = hdl.lock() else {
            return HotkeyActionOutcome::blocked("采集句柄不可用");
        };
        match g.save_screenshot_png(&dest_path) {
            Ok(()) => HotkeyActionOutcome::done(dest_path.to_string_lossy().into_owned()),
            Err(e) => HotkeyActionOutcome::blocked(format!("截屏保存失败: {e}")),
        }
    }

    fn exec_hotkey_host_or_web(
        &self,
        action: &crate::user_config::GlobalHotkeyAction,
        cursor_display_id: u32,
    ) -> HotkeyActionOutcome {
        use crate::user_config::GlobalHotkeyAction;
        match action {
            GlobalHotkeyAction::Screenshot => self.hotkey_save_screenshot(cursor_display_id),
            GlobalHotkeyAction::ToggleAutoScreenshot { use_ipad_screen } => {
                let ipad_opt = self
                    .pick_target_ipad_for_hotkey(cursor_display_id)
                    .map(|t| self.ipad_effective_annotation_screen(&t.key));
                let prefer_ipad = *use_ipad_screen && ipad_opt.is_some();
                let screen_hint = ipad_opt.unwrap_or_else(|| "main".to_string());
                match self.toggle_auto_screenshot(&screen_hint, prefer_ipad) {
                    Ok((running, label)) => HotkeyActionOutcome::done(if running {
                        format!("已开启持续截屏 ({label})")
                    } else {
                        "已停止持续截屏".to_string()
                    }),
                    Err(e) => HotkeyActionOutcome::blocked(format!("{e:#}")),
                }
            }
            GlobalHotkeyAction::LockHost => {
                if let Err(e) = self.backend.lock_host_screen() {
                    HotkeyActionOutcome::blocked(format!("锁屏失败: {e:#}"))
                } else {
                    self.stop_auto_screenshot_if_stop_on_lock();
                    self.admin_clear_annotations(None);
                    HotkeyActionOutcome::done("已锁定电脑屏幕")
                }
            }
            GlobalHotkeyAction::CloseWebSharing => {
                let prev_viewers = self.active_web_viewers();
                let was_open = self.trigger_close_web_sharing();
                self.kick_external_web_viewers();
                HotkeyActionOutcome::done(if prev_viewers > 0 {
                    format!("已暂停网页分享并断开 {prev_viewers} 个观众")
                } else if was_open {
                    "已暂停网页分享入口".to_string()
                } else {
                    "网页分享当前未开启".to_string()
                })
            }
            GlobalHotkeyAction::TogglePrivacyBlur => {
                let (enabled, wins, evicted) = self.toggle_privacy_blur_enabled();
                let msg = if enabled {
                    let (active_groups, matched) = self.window_mask_summary_counts();
                    let protected = matched.max(wins.len());
                    if evicted > 0 {
                        format!(
                            "已开启窗口遮罩（{active_groups} 组 / {protected} 窗口，已移出 {evicted} 名单窗口观众）"
                        )
                    } else {
                        format!("已开启窗口遮罩（{active_groups} 组 / {protected} 窗口）")
                    }
                } else {
                    "已暂停窗口遮罩".to_string()
                };
                HotkeyActionOutcome::done(msg)
            }
            GlobalHotkeyAction::IdentifyDisplays => {
                let displays = self.trigger_identify_displays();
                HotkeyActionOutcome::done(format!("已触发 {} 块屏幕识别卡片", displays.len()))
            }
            GlobalHotkeyAction::ShowScreenStatus => {
                self.show_host_screen_status(cursor_display_id)
            }
            GlobalHotkeyAction::ShowWebQr => self.toggle_host_web_qr_hud(),
            _ => HotkeyActionOutcome::none(),
        }
    }

    fn hotkey_resolve_pending_head(
        &self,
        decision: crate::session::ConfirmDecision,
    ) -> HotkeyActionOutcome {
        let verb = match decision {
            crate::session::ConfirmDecision::AllowAndTrust => "已允许并信任",
            crate::session::ConfirmDecision::AllowOnce => "已允许一次",
            crate::session::ConfirmDecision::Deny => "已拒绝",
        };
        match self.resolve_pending_approval_head(decision) {
            Some(head) => HotkeyActionOutcome::done(format!("{verb}：{}", head.name)),
            // Queue drained between inspection and resolution (decided elsewhere / timed out).
            None => HotkeyActionOutcome::done("当前无待审批请求"),
        }
    }

    fn hotkey_toggle_pause_web_viewers(&self) -> HotkeyActionOutcome {
        if self.max_web_viewers() > 0 {
            // Runtime-only slot clamp (persisted YAML baseline untouched) so toggling back
            // restores the exact prior capacity; listener port & passcode are preserved
            // (distinct from `CloseWebSharing`, which rotates/closes the viewer port).
            self.set_max_web_viewers_runtime(0);
            HotkeyActionOutcome::done("已暂停网页观众接入（保留端口与口令）")
        } else {
            match self.auto_open_web_viewers_runtime() {
                0 => HotkeyActionOutcome::blocked(
                    "无法恢复网页观众接入（省电模式暂停中或基准额度为 0）",
                ),
                _ => HotkeyActionOutcome::done("已恢复网页观众接入"),
            }
        }
    }

    fn hotkey_revoke_active_web_controller(&self) -> HotkeyActionOutcome {
        let controller = self.web_controller_id();
        if controller == 0 {
            return HotkeyActionOutcome::done("当前无网页主控");
        }
        match self.set_web_viewer_control(controller, false) {
            Ok(_) => HotkeyActionOutcome::done("已收回网页主控权"),
            Err(e) => HotkeyActionOutcome::blocked(format!("收回网页主控失败: {e:#}")),
        }
    }

    fn hotkey_toggle_wifi_port(&self) -> HotkeyActionOutcome {
        let handler = self
            .wifi_port_toggle_handler
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let Some(toggle_fn) = handler else {
            return HotkeyActionOutcome::blocked("当前未启用 iPad 无线端口控制器");
        };
        match toggle_fn() {
            Ok(Some(port)) => HotkeyActionOutcome::done(format!("已开启 iPad 无线端口（端口 {port}）")),
            Ok(None) => HotkeyActionOutcome::done("已关闭 iPad 无线端口"),
            Err(msg) => HotkeyActionOutcome::blocked(msg),
        }
    }

    fn exec_hotkey_web_admin(
        &self,
        action: &crate::user_config::GlobalHotkeyAction,
        cursor_display_id: u32,
    ) -> HotkeyActionOutcome {
        use crate::user_config::GlobalHotkeyAction;
        match action {
            GlobalHotkeyAction::ApprovePendingOnce => self
                .hotkey_resolve_pending_head(crate::session::ConfirmDecision::AllowOnce),
            GlobalHotkeyAction::DenyPendingRequest => {
                self.hotkey_resolve_pending_head(crate::session::ConfirmDecision::Deny)
            }
            GlobalHotkeyAction::UndoLastAnnotation => {
                let (sid, _) = self.resolve_screen_id_for_cursor(cursor_display_id);
                if self.admin_undo_annotation(&sid) {
                    HotkeyActionOutcome::done("已撤销上一笔涂鸦")
                } else {
                    HotkeyActionOutcome::done("当前屏幕无可撤销涂鸦")
                }
            }
            GlobalHotkeyAction::TogglePauseWebViewers => self.hotkey_toggle_pause_web_viewers(),
            GlobalHotkeyAction::RevokeActiveWebController => self.hotkey_revoke_active_web_controller(),
            GlobalHotkeyAction::ToggleWifiPort => self.hotkey_toggle_wifi_port(),
            GlobalHotkeyAction::ClaimDisplay { input_code } => {
                let ov = (*input_code > 0).then_some(*input_code);
                match self.claim_shared_display(ov, "hotkey", true) {
                    Ok(msg) => HotkeyActionOutcome::done(msg),
                    Err(e) => HotkeyActionOutcome::blocked(format!("{e}")),
                }
            }
            GlobalHotkeyAction::SwitchDisplayToPeer {
                peer_id,
                input_code,
            } => {
                let pid = (!peer_id.trim().is_empty()).then_some(peer_id.as_str());
                let ov = (*input_code > 0).then_some(*input_code);
                match self.switch_display_to_peer(pid, ov) {
                    Ok(msg) => HotkeyActionOutcome::done(msg),
                    Err(e) => HotkeyActionOutcome::blocked(format!("{e}")),
                }
            }
            GlobalHotkeyAction::CycleDisplayHost => match self.cycle_display_host() {
                Ok(msg) => HotkeyActionOutcome::done(msg),
                Err(e) => HotkeyActionOutcome::blocked(format!("{e}")),
            },
            _ => HotkeyActionOutcome::none(),
        }
    }

    fn hotkey_send_keys(
        &self,
        keys: &str,
        move_cursor_to_ipad: Option<bool>,
        cursor_display_id: u32,
    ) -> HotkeyActionOutcome {
        let Some(hdl) = self
            .pick_target_ipad_for_hotkey(cursor_display_id)
            .and_then(|t| t.handle)
        else {
            return HotkeyActionOutcome::blocked("当前无活跃 iPad 画面可接收按键转发");
        };
        let parsed = match crate::user_config::parse_hotkey_spec(keys) {
            Ok(p) => p,
            Err(e) => return HotkeyActionOutcome::blocked(format!("{e:#}")),
        };
        let move_cursor =
            move_cursor_to_ipad.unwrap_or_else(|| self.gestures_config().move_cursor_on_hotkey);
        let Ok(g) = hdl.lock() else {
            return HotkeyActionOutcome::none();
        };
        let need_restore = if move_cursor {
            g.move_cursor_to_display_with_sidecar_touch(self.is_sidecar_touch())
                .unwrap_or(false)
        } else {
            false
        };
        let outcome = match g.inject_input(&parsed.to_input_event()) {
            Ok(()) => HotkeyActionOutcome::done(format!("已发送快捷键 {keys}")),
            Err(e) => HotkeyActionOutcome::blocked(format!("发送快捷键失败: {e:#}")),
        };
        if need_restore {
            self.backend.restore_sidecar_cursor();
        }
        outcome
    }

    fn exec_hotkey_input_forward(
        &self,
        action: &crate::user_config::GlobalHotkeyAction,
        cursor_display_id: u32,
        has_accessibility: bool,
    ) -> HotkeyActionOutcome {
        use crate::user_config::GlobalHotkeyAction;
        if !self.is_input_allowed() {
            return HotkeyActionOutcome::blocked("已关闭远程控屏");
        }
        if !has_accessibility {
            return HotkeyActionOutcome::blocked("缺少系统辅助功能权限");
        }
        match action {
            GlobalHotkeyAction::Hotkey {
                keys,
                move_cursor_to_ipad,
            } => self.hotkey_send_keys(keys, *move_cursor_to_ipad, cursor_display_id),
            GlobalHotkeyAction::RightClick => {
                let Some((hdl, size)) = self
                    .pick_target_ipad_for_hotkey(cursor_display_id)
                    .and_then(|t| t.handle.map(|h| (h, t.size)))
                else {
                    return HotkeyActionOutcome::blocked("当前无活跃 iPad 画面");
                };
                let (cx, cy) = ((size.0 as f64) * 0.5, (size.1 as f64) * 0.5);
                let Ok(g) = hdl.lock() else {
                    return HotkeyActionOutcome::none();
                };
                match g.inject_input_with_sidecar_touch(
                    &crate::protocol::messages::InputEvent::MouseDown {
                        x: cx,
                        y: cy,
                        right_click: true,
                        tap_count: 1,
                    },
                    self.is_sidecar_touch(),
                ) {
                    Ok(()) => HotkeyActionOutcome::done("已触发模拟鼠标右键"),
                    Err(e) => HotkeyActionOutcome::blocked(format!("模拟右键失败: {e:#}")),
                }
            }
            GlobalHotkeyAction::Scroll { delta } => {
                let Some(hdl) = self
                    .pick_target_ipad_for_hotkey(cursor_display_id)
                    .and_then(|t| t.handle)
                else {
                    return HotkeyActionOutcome::blocked("当前无活跃 iPad 画面");
                };
                let Ok(g) = hdl.lock() else {
                    return HotkeyActionOutcome::none();
                };
                match g.inject_input_with_sidecar_touch(
                    &crate::protocol::messages::InputEvent::Scroll {
                        dx: 0.0,
                        dy: *delta as f64,
                    },
                    self.is_sidecar_touch(),
                ) {
                    Ok(()) => HotkeyActionOutcome::done(format!("已触发滚动 ({delta})")),
                    Err(e) => HotkeyActionOutcome::blocked(format!("滚动失败: {e:#}")),
                }
            }
            _ => HotkeyActionOutcome::none(),
        }
    }

    pub fn execute_global_hotkey_entry(
        &self,
        entry: &crate::user_config::GlobalHotkeyEntry,
        cursor_display_id: u32,
    ) -> crate::session::annotation::LastHotkeySnapshot {
        use crate::user_config::GlobalHotkeyAction;

        let caps = self.backend.capabilities();
        let has_accessibility =
            !caps.accessibility_permission_required || caps.accessibility_granted;

        crate::metrics::inc_global_hotkeys_triggered();
        info!(
            "Global hotkey triggered: [{}] ({}) -> {}",
            entry.id,
            entry.keys,
            entry.action.describe()
        );
        crate::debug_trace::record(
            "hotkey",
            "triggered",
            serde_json::json!({
                "id": entry.id,
                "keys": entry.keys,
                "action": entry.action.describe(),
            }),
        );

        let outcome = match &entry.action {
            GlobalHotkeyAction::ToggleHostDraw
            | GlobalHotkeyAction::ToggleAnnotationsEnabled
            | GlobalHotkeyAction::ClearAllAnnotations
            | GlobalHotkeyAction::ToggleAnnotation
            | GlobalHotkeyAction::ClearAnnotations => {
                self.exec_hotkey_annotation(&entry.action, cursor_display_id)
            }
            GlobalHotkeyAction::TogglePause
            | GlobalHotkeyAction::Disconnect
            | GlobalHotkeyAction::ToggleInput
            | GlobalHotkeyAction::ToggleLowPower
            | GlobalHotkeyAction::CyclePreset
            | GlobalHotkeyAction::ApplyPreset { .. }
            | GlobalHotkeyAction::RequestKeyframe => {
                self.exec_hotkey_session_or_preset(&entry.action, cursor_display_id)
            }
            GlobalHotkeyAction::Screenshot
            | GlobalHotkeyAction::ToggleAutoScreenshot { .. }
            | GlobalHotkeyAction::LockHost
            | GlobalHotkeyAction::CloseWebSharing
            | GlobalHotkeyAction::TogglePrivacyBlur
            | GlobalHotkeyAction::IdentifyDisplays
            | GlobalHotkeyAction::ShowScreenStatus
            | GlobalHotkeyAction::ShowWebQr => {
                self.exec_hotkey_host_or_web(&entry.action, cursor_display_id)
            }
            GlobalHotkeyAction::Hotkey { .. }
            | GlobalHotkeyAction::RightClick
            | GlobalHotkeyAction::Scroll { .. } => {
                self.exec_hotkey_input_forward(&entry.action, cursor_display_id, has_accessibility)
            }
            GlobalHotkeyAction::ApprovePendingOnce
            | GlobalHotkeyAction::DenyPendingRequest
            | GlobalHotkeyAction::UndoLastAnnotation
            | GlobalHotkeyAction::TogglePauseWebViewers
            | GlobalHotkeyAction::RevokeActiveWebController
            | GlobalHotkeyAction::ToggleWifiPort
            | GlobalHotkeyAction::ClaimDisplay { .. }
            | GlobalHotkeyAction::SwitchDisplayToPeer { .. }
            | GlobalHotkeyAction::CycleDisplayHost => {
                self.exec_hotkey_web_admin(&entry.action, cursor_display_id)
            }
        };

        let snap = crate::session::annotation::LastHotkeySnapshot {
            id: entry.id.clone(),
            keys: entry.keys.clone(),
            action: entry.action.describe(),
            detail: outcome.detail,
            ok: outcome.blocked_reason.is_none(),
            blocked_reason: outcome.blocked_reason,
            triggered_at_unix_ms: crate::session::annotation::now_unix_ms(),
        };
        if let Ok(mut g) = self.last_hotkey.lock() {
            *g = Some(snap.clone());
        }
        let suppress_osd = matches!(entry.action, GlobalHotkeyAction::ShowScreenStatus)
            || (matches!(entry.action, GlobalHotkeyAction::ShowWebQr) && snap.ok);
        if !suppress_osd {
            let osd_text = snap
                .blocked_reason
                .as_deref()
                .or(snap.detail.as_deref())
                .unwrap_or(&snap.action)
                .to_string();
            let osd_kind = if snap.ok { "hotkey" } else { "warning" };
            self.emit_host_hud_osd(cursor_display_id, osd_text, osd_kind);
        }
        self.notify_lifecycle_wakeup();
        snap
    }

    pub fn is_host_annotation_drawing(&self) -> bool {
        self.reconcile_host_draw_after_lock();
        !self.is_host_screen_locked()
            && self
                .annotations
                .lock()
                .map(|s| s.host_draw.is_some())
                .unwrap_or(false)
    }

    pub fn is_host_draw_active(&self) -> bool {
        self.is_host_annotation_drawing()
    }

    pub fn annotation_version(&self) -> u64 {
        self.annotation_version.load(Ordering::Acquire)
    }

    pub fn supports_native_annotation_overlay(&self) -> bool {
        self.backend.supports_native_annotation_overlay()
    }

    pub fn viewer_annotation_color(&self, viewer_id: u64) -> String {
        self.web_subscribers
            .lock()
            .ok()
            .and_then(|subs| {
                subs.iter()
                    .find(|s| s.id == viewer_id)
                    .map(|s| s.annotation_color.clone())
            })
            .unwrap_or_else(|| {
                crate::session::annotation::pick_unique_viewer_color(&[], viewer_id).to_string()
            })
    }

    pub fn viewer_display_label(&self, viewer_id: u64) -> String {
        self.web_subscribers
            .lock()
            .ok()
            .and_then(|subs| {
                subs.iter()
                    .find(|s| s.id == viewer_id)
                    .and_then(|s| s.label.clone())
            })
            .unwrap_or_else(|| format!("观众 #{viewer_id}"))
    }

    pub(in crate::session) fn canonical_ipad_screen_id(key: &str, fingerprint: Option<&str>) -> String {
        if let Some(fp) = fingerprint {
            format!("ipad:{}", fp.to_ascii_lowercase())
        } else {
            format!("ipad:{}", key.to_ascii_lowercase())
        }
    }

    pub fn ipad_effective_annotation_screen(&self, key: &str) -> String {
        if let Ok(map) = self.sessions.lock() {
            if let Some(s) = map.get(key) {
                if let Some(ref ts) = s.target_screen {
                    if !ts.eq_ignore_ascii_case("extend") {
                        return ts.clone();
                    }
                }
                return Self::canonical_ipad_screen_id(key, s.fingerprint.as_deref());
            }
        }
        format!("ipad:{}", key.to_ascii_lowercase())
    }

    /// Resolve a viewer's effective canonical screen ID for annotation grouping so explicit
    /// `main` / `vd:<id>` viewers, `ipad:<fp>` viewers, and default-screen viewers viewing the same screen share one canvas.
    pub fn viewer_effective_annotation_screen(&self, viewer_id: u64) -> String {
        let target = self.web_subscribers.lock().ok().and_then(|subs| {
            subs.iter()
                .find(|s| s.id == viewer_id)
                .and_then(|s| s.target_screen.clone())
        });
        if let Some(tid) = target {
            if let Some(rest) = tid.strip_prefix("ipad:") {
                let needle = rest.to_ascii_lowercase();
                if let Ok(map) = self.sessions.lock() {
                    if let Some((k, s)) = map.iter().find(|(k, s)| {
                        s.authorized && s.ipad_aliases(k).iter().any(|a| a == &needle)
                    }) {
                        return Self::canonical_ipad_screen_id(k, s.fingerprint.as_deref());
                    }
                }
            }
            return tid;
        }
        match self.web_screen_mode() {
            WebScreenMode::Main => self.web_mirror_screen(),
            WebScreenMode::Independent => "independent".to_string(),
            WebScreenMode::FollowIpad => {
                let follow_sid = self.web_follow_ipad_session_id.load(Ordering::Acquire);
                if follow_sid != 0 {
                    if let Ok(map) = self.sessions.lock() {
                        if let Some((k, s)) = map.iter().find(|(_, s)| s.id == follow_sid && s.authorized) {
                            return Self::canonical_ipad_screen_id(k, s.fingerprint.as_deref());
                        }
                    }
                }
                self.web_mirror_screen()
            }
        }
    }

    pub fn set_ipad_annotation_draw(&self, key: &str, enabled: bool) -> Result<bool> {
        if enabled && self.is_host_screen_locked() {
            anyhow::bail!("主机已锁屏，暂不可涂鸦");
        }
        let (sid, did, session_id) = {
            let map = self.sessions.lock().unwrap();
            let Some(s) = map.get(key) else {
                anyhow::bail!("未找到活跃的 iPad 会话: {key}");
            };
            if !s.authorized {
                anyhow::bail!("该 iPad 尚未完成授权");
            }
            s.annotation_draw_mode.store(enabled, Ordering::Release);
            let sid = if let Some(ref ts) = s.target_screen {
                if !ts.eq_ignore_ascii_case("extend") {
                    ts.clone()
                } else {
                    Self::canonical_ipad_screen_id(key, s.fingerprint.as_deref())
                }
            } else {
                Self::canonical_ipad_screen_id(key, s.fingerprint.as_deref())
            };
            let did = s
                .capture
                .as_ref()
                .and_then(|c| c.handle.lock().ok().and_then(|h| h.display_id()))
                .filter(|&d| d != 0);
            (sid, did, s.id)
        };
        if !enabled {
            let _ = self.ipad_annotation_finish(key);
            // Exiting iPad annotation mode must also remove that iPad's strokes and refresh
            // every overlay, mirroring the native host-draw exit ("已退出涂鸦并清屏").
            // Otherwise finished strokes linger on the native overlay / Web viewers until a
            // manual clear — the reported "退出涂鸦后笔迹不清理" bug.
            let author_id = crate::session::annotation::IPAD_ANNOTATION_AUTHOR_BASE
                .saturating_add(session_id);
            let cleared = {
                let mut store = self.annotations.lock().unwrap();
                let (removed, affected) = store.clear_by_author(author_id);
                if removed > 0 {
                    self.annotation_version
                        .store(store.version(), Ordering::Release);
                    sync_annotation_active_strokes_metric(
                        &store,
                        crate::session::annotation::now_unix_ms(),
                    );
                }
                (removed, affected)
            };
            if cleared.0 > 0 {
                for sid in &cleared.1 {
                    self.push_native_overlay_for_screen(sid, None);
                }
                self.wake_web_annotation_subscribers();
            }
        }
        let ver = {
            let mut store = self.annotations.lock().unwrap();
            store.touch()
        };
        self.annotation_version.store(ver, Ordering::Release);
        self.push_native_overlay_for_screen(&sid, did);
        self.refresh_all_host_huds();
        self.wake_web_annotation_subscribers();
        self.notify_lifecycle_wakeup();
        info!("[{key}] iPad direct annotation draw mode -> {enabled} (screen={})", sid);
        Ok(enabled)
    }

    pub fn toggle_ipad_annotation_draw(&self, key: &str) -> Result<bool> {
        let cur = self
            .sessions
            .lock()
            .ok()
            .and_then(|m| m.get(key).map(|s| s.annotation_draw_mode.load(Ordering::Acquire)))
            .unwrap_or(false);
        self.set_ipad_annotation_draw(key, !cur)
    }

    pub fn is_ipad_annotation_drawing(&self, key: &str) -> bool {
        !self.is_host_screen_locked()
            && self
                .sessions
                .lock()
                .ok()
                .and_then(|m| m.get(key).map(|s| s.annotation_draw_mode.load(Ordering::Acquire)))
                .unwrap_or(false)
    }

    fn has_any_ipad_annotation_drawing(&self) -> bool {
        !self.is_host_screen_locked()
            && self.sessions.lock().ok().is_some_and(|m| {
                m.values()
                    .any(|s| s.authorized && s.annotation_draw_mode.load(Ordering::Acquire))
            })
    }

    pub fn ipad_annotation_start(&self, key: &str, nx: f32, ny: f32) -> bool {
        if self.is_host_screen_locked() {
            crate::metrics::inc_annotations_rejected();
            return false;
        }
        let info = {
            let map = self.sessions.lock().unwrap();
            map.get(key).map(|s| {
                let author_id = crate::session::annotation::IPAD_ANNOTATION_AUTHOR_BASE
                    .saturating_add(s.id);
                let label = s
                    .handshake
                    .as_ref()
                    .map(|h| h.name.clone())
                    .unwrap_or_else(|| format!("iPad #{key}"));
                let color = s.annotation_color.clone();
                let sid = if let Some(ref ts) = s.target_screen {
                    if !ts.eq_ignore_ascii_case("extend") {
                        ts.clone()
                    } else {
                        Self::canonical_ipad_screen_id(key, s.fingerprint.as_deref())
                    }
                } else {
                    Self::canonical_ipad_screen_id(key, s.fingerprint.as_deref())
                };
                let did = s
                    .capture
                    .as_ref()
                    .and_then(|c| c.handle.lock().ok().and_then(|h| h.display_id()))
                    .filter(|&d| d != 0);
                (author_id, label, color, sid, did)
            })
        };
        let Some((author_id, label, color, sid, did)) = info else {
            return false;
        };
        let now_ms = crate::session::annotation::now_unix_ms();
        let ver = {
            let mut store = self.annotations.lock().unwrap();
            if store
                .start_stroke(&sid, author_id, &label, &color, 4.5, false, nx, ny, now_ms)
                .is_none()
            {
                return false;
            }
            crate::metrics::inc_annotations_strokes();
            sync_annotation_active_strokes_metric(&store, now_ms);
            store.version()
        };
        self.annotation_version.store(ver, Ordering::Release);
        self.push_native_overlay_for_screen(&sid, did);
        self.refresh_all_host_huds();
        self.wake_web_annotation_subscribers();
        self.notify_lifecycle_wakeup();
        true
    }

    pub fn ipad_annotation_append(&self, key: &str, nx: f32, ny: f32) -> bool {
        if self.is_host_screen_locked() {
            return false;
        }
        let info = {
            let map = self.sessions.lock().unwrap();
            map.get(key).map(|s| {
                let author_id = crate::session::annotation::IPAD_ANNOTATION_AUTHOR_BASE
                    .saturating_add(s.id);
                let sid = if let Some(ref ts) = s.target_screen {
                    if !ts.eq_ignore_ascii_case("extend") {
                        ts.clone()
                    } else {
                        Self::canonical_ipad_screen_id(key, s.fingerprint.as_deref())
                    }
                } else {
                    Self::canonical_ipad_screen_id(key, s.fingerprint.as_deref())
                };
                let did = s
                    .capture
                    .as_ref()
                    .and_then(|c| c.handle.lock().ok().and_then(|h| h.display_id()))
                    .filter(|&d| d != 0);
                (author_id, sid, did)
            })
        };
        let Some((author_id, sid, did)) = info else {
            return false;
        };
        let now_ms = crate::session::annotation::now_unix_ms();
        let changed = {
            let mut store = self.annotations.lock().unwrap();
            let ok = store.append_points(&sid, author_id, &[[nx, ny]], now_ms);
            if ok {
                self.annotation_version
                    .store(store.version(), Ordering::Release);
            }
            ok
        };
        if changed {
            self.push_native_overlay_for_screen(&sid, did);
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
        }
        changed
    }

    pub fn ipad_annotation_finish(&self, key: &str) -> bool {
        let info = {
            let map = self.sessions.lock().unwrap();
            map.get(key).map(|s| {
                let author_id = crate::session::annotation::IPAD_ANNOTATION_AUTHOR_BASE
                    .saturating_add(s.id);
                let sid = if let Some(ref ts) = s.target_screen {
                    if !ts.eq_ignore_ascii_case("extend") {
                        ts.clone()
                    } else {
                        Self::canonical_ipad_screen_id(key, s.fingerprint.as_deref())
                    }
                } else {
                    Self::canonical_ipad_screen_id(key, s.fingerprint.as_deref())
                };
                let did = s
                    .capture
                    .as_ref()
                    .and_then(|c| c.handle.lock().ok().and_then(|h| h.display_id()))
                    .filter(|&d| d != 0);
                (author_id, sid, did)
            })
        };
        let Some((author_id, sid, did)) = info else {
            return false;
        };
        let now_ms = crate::session::annotation::now_unix_ms();
        let changed = {
            let mut store = self.annotations.lock().unwrap();
            let ok = store.finish_stroke(&sid, author_id, now_ms);
            if ok {
                self.annotation_version
                    .store(store.version(), Ordering::Release);
                sync_annotation_active_strokes_metric(&store, now_ms);
            }
            ok
        };
        if changed {
            self.push_native_overlay_for_screen(&sid, did);
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
        }
        changed
    }

    pub(in crate::session) fn ipad_annotation_screen_id(
        key: &str,
        target_screen: Option<&str>,
        fingerprint: Option<&str>,
    ) -> String {
        match target_screen {
            Some(ts) if !ts.eq_ignore_ascii_case("extend") => ts.to_string(),
            _ => Self::canonical_ipad_screen_id(key, fingerprint),
        }
    }

    pub(in crate::session) fn finish_ipad_annotation_for_screen(
        &self,
        screen_id: &str,
        author_id: u64,
    ) -> bool {
        let now_ms = crate::session::annotation::now_unix_ms();
        let mut store = self.annotations.lock().unwrap();
        let ok = store.finish_stroke(screen_id, author_id, now_ms);
        if ok {
            self.annotation_version
                .store(store.version(), Ordering::Release);
            sync_annotation_active_strokes_metric(&store, now_ms);
        }
        ok
    }

    pub(in crate::session) fn cleanup_ipad_overlays_after_teardown(
        &self,
        old_screen: &str,
        old_display_id: Option<u32>,
        was_annot_draw: bool,
    ) {
        self.refresh_all_host_huds();
        let old_did_gone = old_display_id.filter(|&did| {
            !self
                .list_target_screens()
                .iter()
                .any(|s| s.display_id == did)
        });
        if let Some(did) = old_did_gone {
            self.push_host_hud_for_display(did);
        }
        if was_annot_draw {
            let ver = {
                let mut store = self.annotations.lock().unwrap();
                store.touch()
            };
            self.annotation_version.store(ver, Ordering::Release);
            if let Some(did) = old_did_gone {
                self.push_native_overlay_for_screen(old_screen, Some(did));
            }
            self.push_all_collaboration_overlays();
            self.wake_web_annotation_subscribers();
        }
    }

    fn active_ipad_draw_for_screen(&self, screen_id: &str) -> Option<String> {
        if self.is_host_screen_locked() {
            return None;
        }
        let map = self.sessions.lock().ok()?;
        for (k, s) in map.iter() {
            if !s.authorized || !s.annotation_draw_mode.load(Ordering::Acquire) {
                continue;
            }
            let sid = if let Some(ref ts) = s.target_screen {
                if !ts.eq_ignore_ascii_case("extend") {
                    ts.clone()
                } else {
                    Self::canonical_ipad_screen_id(k, s.fingerprint.as_deref())
                }
            } else {
                Self::canonical_ipad_screen_id(k, s.fingerprint.as_deref())
            };
            if sid == screen_id {
                return Some(s.annotation_color.clone());
            }
        }
        None
    }

    fn resolve_annotation_display_id(&self, screen_id: &str) -> Option<u32> {
        if is_window_target_screen(Some(screen_id)) {
            return None;
        }
        resolve_screen_target_from_parts(
            screen_id,
            &self.backend,
            &self.sessions,
            &self.standalone_virtual_displays,
            &self.standalone_web_capture,
            &self.custom_web_captures,
        )
        .map(|r| r.display_id)
        .filter(|&did| did != 0)
    }

    pub(in crate::session) fn push_native_overlay_for_screen(&self, screen_id: &str, display_id_override: Option<u32>) {
        if !self.backend.supports_native_annotation_overlay() {
            return;
        }
        let now_ms = crate::session::annotation::now_unix_ms();
        let ipad_draw_color = self.active_ipad_draw_for_screen(screen_id);
        let exit_hk = self.exit_annotation_hotkey();
        let (exit_vk, exit_mods, exit_label) = resolve_exit_hotkey_overlay_fields(&exit_hk);
        let ripples = self.active_click_ripples_for_screen(screen_id, now_ms);
        let privacy_blur_enabled = self.is_privacy_blur_enabled();
        let privacy_window_ids = self.privacy_blurred_windows();
        let privacy_mask_label = self.window_mask_label();
        let privacy_mask_style = self.window_mask_style();
        let privacy_mask_color = self.window_mask_color();
        let privacy_window_rules = build_privacy_window_rules_json(&self.window_mask_groups());
        let low_power = self.is_low_power();
        let locked = self.is_host_screen_locked();
        let (display_id, payload) = {
            let store = self.annotations.lock().unwrap();
            let draw_now = (!locked)
                .then(|| {
                    store
                        .host_draw
                        .as_ref()
                        .filter(|h| h.screen_id == screen_id)
                })
                .flatten();
            let did = display_id_override
                .or_else(|| draw_now.map(|h| h.display_id))
                .or_else(|| self.resolve_annotation_display_id(screen_id));
            let Some(did) = did.filter(|&d| d != 0) else {
                return;
            };
            let strokes = store.strokes_for_screen(screen_id, now_ms);
            let json = serde_json::json!({
                "draw_mode": draw_now.is_some(),
                "draw_color": draw_now
                    .map(|h| h.color.as_str())
                    .unwrap_or(crate::session::annotation::HOST_ANNOTATION_COLOR),
                "draw_laser": draw_now.is_some_and(|h| h.laser),
                "ipad_draw_mode": ipad_draw_color.is_some(),
                "ipad_draw_color": ipad_draw_color.as_deref().unwrap_or(crate::session::annotation::ANNOTATION_PALETTE[1]),
                "exit_hotkey_vk": exit_vk,
                "exit_hotkey_mods": exit_mods,
                "exit_hotkey_label": exit_label,
                "strokes": strokes,
                "ripples": ripples,
                "privacy_blur_enabled": privacy_blur_enabled,
                "privacy_window_ids": privacy_window_ids,
                "privacy_mask_label": privacy_mask_label,
                "privacy_mask_style": privacy_mask_style,
                "privacy_mask_color": privacy_mask_color,
                "privacy_window_rules": privacy_window_rules,
                "low_power": low_power,
            })
            .to_string();
            (did, json)
        };
        self.backend.update_screen_annotations(display_id, &payload);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn viewer_annotation_start(
        &self,
        viewer_id: u64,
        color: Option<&str>,
        width: f32,
        laser: bool,
        x: f32,
        y: f32,
    ) -> Result<()> {
        if !self.is_annotations_allowed() {
            crate::metrics::inc_annotations_rejected();
            anyhow::bail!("主机已关闭观众屏幕涂鸦功能");
        }
        if !self.viewer_can_annotate(viewer_id) {
            crate::metrics::inc_annotations_rejected();
            anyhow::bail!("当前需管理员批准后才可使用屏幕涂鸦");
        }
        if self.is_host_screen_locked() {
            crate::metrics::inc_annotations_rejected();
            anyhow::bail!("主机已锁屏，暂不可涂鸦");
        }
        let screen_id = self.viewer_effective_annotation_screen(viewer_id);
        let fallback_color = self.viewer_annotation_color(viewer_id);
        let eff_color = crate::session::annotation::sanitize_hex_color(color, &fallback_color);
        let author_label = self.viewer_display_label(viewer_id);
        let now_ms = crate::session::annotation::now_unix_ms();
        let ver = {
            let mut store = self.annotations.lock().unwrap();
            if store
                .start_stroke(
                    &screen_id,
                    viewer_id,
                    &author_label,
                    &eff_color,
                    width,
                    laser,
                    x,
                    y,
                    now_ms,
                )
                .is_none()
            {
                return Ok(());
            }
            crate::metrics::inc_annotations_strokes();
            sync_annotation_active_strokes_metric(&store, now_ms);
            store.version()
        };
        self.annotation_version.store(ver, Ordering::Release);
        self.push_native_overlay_for_screen(&screen_id, None);
        self.wake_web_annotation_subscribers();
        self.notify_lifecycle_wakeup();
        Ok(())
    }

    pub fn viewer_annotation_append(&self, viewer_id: u64, pts: &[[f32; 2]]) -> bool {
        if !self.viewer_can_annotate(viewer_id) || self.is_host_screen_locked() || pts.is_empty() {
            return false;
        }
        let screen_id = self.viewer_effective_annotation_screen(viewer_id);
        let now_ms = crate::session::annotation::now_unix_ms();
        let changed = {
            let mut store = self.annotations.lock().unwrap();
            let ok = store.append_points(&screen_id, viewer_id, pts, now_ms);
            if ok {
                self.annotation_version
                    .store(store.version(), Ordering::Release);
            }
            ok
        };
        if changed {
            self.push_native_overlay_for_screen(&screen_id, None);
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
        }
        changed
    }

    pub fn viewer_annotation_finish(&self, viewer_id: u64) -> bool {
        let screen_id = self.viewer_effective_annotation_screen(viewer_id);
        let now_ms = crate::session::annotation::now_unix_ms();
        let changed = {
            let mut store = self.annotations.lock().unwrap();
            let ok = store.finish_stroke(&screen_id, viewer_id, now_ms);
            if ok {
                self.annotation_version
                    .store(store.version(), Ordering::Release);
                sync_annotation_active_strokes_metric(&store, now_ms);
            }
            ok
        };
        if changed {
            self.push_native_overlay_for_screen(&screen_id, None);
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
        }
        changed
    }

    pub fn viewer_annotation_undo(&self, viewer_id: u64) -> bool {
        if !self.viewer_can_annotate(viewer_id) || self.is_host_screen_locked() {
            return false;
        }
        let screen_id = self.viewer_effective_annotation_screen(viewer_id);
        let now_ms = crate::session::annotation::now_unix_ms();
        let changed = {
            let mut store = self.annotations.lock().unwrap();
            let ok = store.undo_last(&screen_id, Some(viewer_id), now_ms);
            if ok {
                self.annotation_version
                    .store(store.version(), Ordering::Release);
                sync_annotation_active_strokes_metric(&store, now_ms);
            }
            ok
        };
        if changed {
            self.push_native_overlay_for_screen(&screen_id, None);
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
        }
        changed
    }

    pub fn viewer_annotation_clear(&self, viewer_id: u64, clear_all_authors: bool) -> bool {
        if !self.viewer_can_annotate(viewer_id) || self.is_host_screen_locked() {
            return false;
        }
        let screen_id = self.viewer_effective_annotation_screen(viewer_id);
        let eff_clear_all = clear_all_authors && self.is_web_viewer_controller(viewer_id);
        let author = if eff_clear_all {
            None
        } else {
            Some(viewer_id)
        };
        let affected = {
            let mut store = self.annotations.lock().unwrap();
            let aff = store.clear(Some(&screen_id), author);
            if !aff.is_empty() {
                self.annotation_version
                    .store(store.version(), Ordering::Release);
                sync_annotation_active_strokes_metric(
                    &store,
                    crate::session::annotation::now_unix_ms(),
                );
            }
            aff
        };
        for sid in &affected {
            self.push_native_overlay_for_screen(sid, None);
        }
        if !affected.is_empty() {
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
            true
        } else {
            false
        }
    }

    pub fn admin_update_host_brush(
        &self,
        color: Option<&str>,
        width: Option<f32>,
        laser: Option<bool>,
    ) -> AnnotationAdminView {
        let active_target = {
            let mut store = self.annotations.lock().unwrap();
            if let Some(raw_c) = color {
                store.host_brush_color = crate::session::annotation::sanitize_hex_color(
                    Some(raw_c),
                    &store.host_brush_color,
                );
            }
            if let Some(w) = width {
                store.host_brush_width = crate::session::annotation::clamp_stroke_width(w);
            }
            if let Some(l) = laser {
                store.host_brush_laser = l;
            }
            let next_color = store.host_brush_color.clone();
            let next_width = store.host_brush_width;
            let next_laser = store.host_brush_laser;
            if let Some(ref mut hd) = store.host_draw {
                hd.color = next_color;
                hd.width = next_width;
                hd.laser = next_laser;
                let target = (hd.screen_id.clone(), hd.display_id);
                let ver = store.touch();
                self.annotation_version.store(ver, Ordering::Release);
                Some(target)
            } else {
                None
            }
        };
        if let Some((sid, did)) = active_target {
            self.push_native_overlay_for_screen(&sid, Some(did));
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
        }
        self.annotation_admin_snapshot()
    }

    pub fn admin_set_host_draw(
        &self,
        screen_id: &str,
        enabled: bool,
        color: Option<&str>,
        width: Option<f32>,
        laser: Option<bool>,
    ) -> Result<AnnotationAdminView> {
        let sid = normalize_target_screen_id(Some(screen_id)).unwrap_or_else(|| "main".to_string());
        if enabled {
            if self.is_host_screen_locked() {
                anyhow::bail!("主机已锁屏，暂不可涂鸦");
            }
            if !self.backend.supports_native_annotation_overlay() {
                anyhow::bail!("当前平台暂不支持宿主机屏幕直接涂鸦（网页观众仍可使用共享画板涂鸦）");
            }
            if is_window_target_screen(Some(&sid)) {
                anyhow::bail!("本机直接涂鸦仅支持完整显示器或虚拟屏");
            }
            let display_id = self
                .resolve_annotation_display_id(&sid)
                .ok_or_else(|| anyhow!("目标屏幕当前未在线或未激活: {sid}"))?;
            // Release any held remote mouse drag when host enters local drawing mode.
            self.release_web_controller_stuck_mouse();
            let prev_hd = {
                let mut store = self.annotations.lock().unwrap();
                if let Some(raw_c) = color {
                    store.host_brush_color = crate::session::annotation::sanitize_hex_color(
                        Some(raw_c),
                        &store.host_brush_color,
                    );
                }
                if let Some(w) = width {
                    store.host_brush_width = crate::session::annotation::clamp_stroke_width(w);
                }
                if let Some(l) = laser {
                    store.host_brush_laser = l;
                }
                let eff_color = store.host_brush_color.clone();
                let eff_width = store.host_brush_width;
                let eff_laser = store.host_brush_laser;
                let prev = store.host_draw.take();
                self.host_draw_lock_epoch
                    .store(self.lock_state_epoch.load(Ordering::Acquire), Ordering::Release);
                store.host_draw = Some(crate::session::annotation::HostDrawState {
                    screen_id: sid.clone(),
                    display_id,
                    color: eff_color,
                    width: eff_width,
                    laser: eff_laser,
                    active_stroke_id: None,
                });
                let ver = store.touch();
                self.annotation_version.store(ver, Ordering::Release);
                prev
            };
            let was_same_display = prev_hd
                .as_ref()
                .is_some_and(|prev| prev.display_id == display_id);
            if let Some(prev) = prev_hd {
                if prev.display_id != display_id {
                    self.push_native_overlay_for_screen(&prev.screen_id, Some(prev.display_id));
                }
            }
            self.push_native_overlay_for_screen(&sid, Some(display_id));
            if !was_same_display {
                let (_, _, exit_label) =
                    resolve_exit_hotkey_overlay_fields(&self.exit_annotation_hotkey());
                self.emit_host_hud_osd_with_duration(
                    display_id,
                    format!("已开启本机涂鸦（按 {exit_label} 退出）"),
                    "annotation",
                    1_600,
                );
            }
            self.refresh_all_host_huds();
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
        } else {
            let prev_hd = {
                let mut store = self.annotations.lock().unwrap();
                let prev = store.host_draw.take();
                if prev.is_some() {
                    let ver = store.touch();
                    self.annotation_version.store(ver, Ordering::Release);
                }
                prev
            };
            if let Some(prev) = prev_hd {
                self.push_native_overlay_for_screen(&prev.screen_id, Some(prev.display_id));
                self.emit_host_hud_osd_with_duration(
                    prev.display_id,
                    "已退出本机涂鸦",
                    "annotation",
                    1_600,
                );
                self.refresh_all_host_huds();
                self.wake_web_annotation_subscribers();
                self.notify_lifecycle_wakeup();
            }
        }
        Ok(self.annotation_admin_snapshot())
    }

    pub fn admin_undo_annotation(&self, screen_id: &str) -> bool {
        let sid = normalize_target_screen_id(Some(screen_id)).unwrap_or_else(|| "main".to_string());
        let now_ms = crate::session::annotation::now_unix_ms();
        let changed = {
            let mut store = self.annotations.lock().unwrap();
            let ok = store.undo_last(&sid, None, now_ms);
            if ok {
                self.annotation_version
                    .store(store.version(), Ordering::Release);
                sync_annotation_active_strokes_metric(&store, now_ms);
            }
            ok
        };
        if changed {
            self.push_native_overlay_for_screen(&sid, None);
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
        }
        changed
    }

    pub fn admin_clear_annotations(&self, screen_id: Option<&str>) {
        let norm = screen_id.and_then(|s| normalize_target_screen_id(Some(s)));
        let (affected, prev_hd) = {
            let mut store = self.annotations.lock().unwrap();
            let prev_hd = if norm.is_none() {
                store.host_draw.take()
            } else {
                None
            };
            let aff = store.clear(norm.as_deref(), None);
            if !aff.is_empty() || prev_hd.is_some() {
                let ver = store.touch();
                self.annotation_version.store(ver, Ordering::Release);
                sync_annotation_active_strokes_metric(
                    &store,
                    crate::session::annotation::now_unix_ms(),
                );
            }
            (aff, prev_hd)
        };
        if norm.is_none() {
            if let Ok(map) = self.sessions.lock() {
                for s in map.values() {
                    s.annotation_draw_mode.store(false, Ordering::Release);
                }
            }
            if self.has_active_privacy_blur() {
                self.push_all_collaboration_overlays();
            } else {
                self.backend.clear_all_screen_annotations();
            }
            self.refresh_all_host_huds();
        } else {
            for sid in &affected {
                self.push_native_overlay_for_screen(sid, None);
            }
            if let Some(ref hd) = prev_hd {
                self.push_native_overlay_for_screen(&hd.screen_id, Some(hd.display_id));
                self.refresh_all_host_huds();
            }
        }
        if !affected.is_empty() || prev_hd.is_some() {
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
        }
    }

    fn clear_annotations_for_author_id(&self, author_id: u64) -> (usize, AnnotationAdminView) {
        let now_ms = crate::session::annotation::now_unix_ms();
        let (removed, affected) = {
            let mut store = self.annotations.lock().unwrap();
            let (removed, affected) = store.clear_by_author(author_id);
            if removed > 0 {
                self.annotation_version
                    .store(store.version(), Ordering::Release);
                sync_annotation_active_strokes_metric(&store, now_ms);
            }
            (removed, affected)
        };
        if removed > 0 {
            for sid in &affected {
                self.push_native_overlay_for_screen(sid, None);
            }
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
        }
        (removed, self.annotation_admin_snapshot())
    }

    pub fn admin_clear_annotations_by_session(
        &self,
        session_key: &str,
    ) -> Result<(usize, AnnotationAdminView)> {
        let key = session_key.trim();
        let session_id = {
            let map = self.sessions.lock().unwrap();
            map.get(key).map(|s| s.id)
        };
        let Some(sid) = session_id else {
            anyhow::bail!("未找到活跃的 iPad 会话: {key}");
        };
        let author_id = crate::session::annotation::ipad_author_id(sid);
        Ok(self.clear_annotations_for_author_id(author_id))
    }

    pub fn admin_clear_annotations_by_viewer(
        &self,
        viewer_id: u64,
    ) -> (usize, AnnotationAdminView) {
        self.clear_annotations_for_author_id(viewer_id)
    }

    pub fn annotation_state_for_viewer(&self, viewer_id: u64) -> serde_json::Value {
        let screen_id = self.viewer_effective_annotation_screen(viewer_id);
        let my_color = self.viewer_annotation_color(viewer_id);
        let now_ms = crate::session::annotation::now_unix_ms();
        let native_overlay = self.backend.supports_native_annotation_overlay()
            && self.resolve_annotation_display_id(&screen_id).is_some();
        let (strokes, host_drawing, host_draw_active) = {
            let mut store = self.annotations.lock().unwrap();
            store.prune_expired_lasers(now_ms);
            let hd_active = store.host_draw.is_some();
            let hd = store
                .host_draw
                .as_ref()
                .is_some_and(|h| h.screen_id == screen_id);
            let st = store.strokes_for_screen(&screen_id, now_ms);
            (st, hd, hd_active)
        };
        let ipad_drawing = self.active_ipad_draw_for_screen(&screen_id).is_some();
        serde_json::json!({
            "type": "annotation_state",
            "enabled": self.is_annotations_allowed(),
            "require_approval": self.is_annotation_approval_required(),
            "can_annotate": self.viewer_can_annotate(viewer_id),
            "annotation_requested": self.is_viewer_annotation_requested(viewer_id),
            "can_clear_all": self.is_web_viewer_controller(viewer_id),
            "host_draw_active": host_draw_active,
            "control_toggle_hotkey": self.web_control_toggle_hotkey(),
            "exit_annotation_hotkey": self.exit_annotation_hotkey(),
            "native_overlay": native_overlay,
            "my_color": my_color,
            "my_color_name": crate::session::annotation::annotation_color_name(&my_color),
            "my_author_id": viewer_id,
            "screen_id": screen_id,
            "host_drawing": host_drawing,
            "ipad_drawing": ipad_drawing,
            "palette": crate::session::annotation::ANNOTATION_PALETTE,
            "palette_names": crate::session::annotation::ANNOTATION_PALETTE_NAMES,
            "strokes": strokes,
        })
    }

    pub fn annotation_admin_snapshot(&self) -> AnnotationAdminView {
        self.reconcile_host_draw_after_lock();
        let now_ms = crate::session::annotation::now_unix_ms();
        let mut store = self.annotations.lock().unwrap();
        store.prune_expired_lasers(now_ms);
        let (screens, total_strokes) = store.screen_summaries(now_ms);
        let host_draw = store.host_draw.clone();
        let host_brush_color = store.host_brush_color.clone();
        let host_brush_laser = store.host_brush_laser;
        drop(store);
        AnnotationAdminView {
            enabled: self.is_annotations_allowed(),
            require_approval: self.is_annotation_approval_required(),
            exit_hotkey: self.exit_annotation_hotkey(),
            native_overlay_supported: self.backend.supports_native_annotation_overlay(),
            host_hotkeys_supported: self.backend.supports_global_hotkeys(),
            host_brush_color,
            host_brush_laser,
            host_draw,
            screens,
            total_strokes,
            palette: crate::session::annotation::ANNOTATION_PALETTE,
            palette_names: crate::session::annotation::ANNOTATION_PALETTE_NAMES,
        }
    }
}

/// Mask a peer IP for host-HUD display so raw network identifiers are never shown or persisted.
pub(crate) fn mask_peer_ip_for_hud(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.*.*", o[0], o[1])
        }
        std::net::IpAddr::V6(_) => "<redacted>".to_string(),
    }
}

/// Mask a peer address string (bare IP or `host:port`) for host-HUD display; anything that
/// is not a parseable IP/SocketAddr (e.g. USB session keys) renders as `<redacted>`.
pub(crate) fn mask_peer_addr_for_hud(addr: &str) -> String {
    let trimmed = addr.trim();
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return mask_peer_ip_for_hud(ip);
    }
    if let Ok(sa) = trimmed.parse::<std::net::SocketAddr>() {
        return mask_peer_ip_for_hud(sa.ip());
    }
    "<redacted>".to_string()
}

fn format_hotkey_token_pretty(token: &str) -> String {
    const TABLE: &[(&str, &str)] = &[
        ("shift", "Shift"),
        ("ctrl", "Ctrl"),
        ("alt", "Opt"),
        ("opt", "Opt"),
        ("option", "Opt"),
        ("cmd", "Cmd"),
        ("meta", "Cmd"),
        ("esc", "Esc"),
        ("escape", "Esc"),
        ("space", "Space"),
        ("tab", "Tab"),
        ("enter", "Enter"),
        ("return", "Enter"),
        ("backspace", "Backspace"),
        ("delete", "Delete"),
    ];
    let lower = token.trim().to_ascii_lowercase();
    if let Some((_, pretty)) = TABLE.iter().find(|&&(k, _)| k == lower) {
        return (*pretty).to_string();
    }
    if lower.starts_with('f') && lower[1..].parse::<u8>().is_ok() {
        return lower.to_ascii_uppercase();
    }
    let mut chars = lower.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

pub(in crate::session) fn resolve_exit_hotkey_overlay_fields(spec: &str) -> (u32, u8, String) {
    let parsed = crate::user_config::parse_hotkey_spec(spec).ok();
    let vk = parsed
        .as_ref()
        .and_then(|p| p.macos_virtual_keycode())
        .unwrap_or(53);
    let mods = parsed.as_ref().map(|p| p.modifiers).unwrap_or(0);
    let canonical = parsed
        .as_ref()
        .map(|p| p.canonical.as_str())
        .unwrap_or("esc");
    let label = canonical
        .split('+')
        .filter(|s| !s.is_empty())
        .map(format_hotkey_token_pretty)
        .collect::<Vec<_>>()
        .join("+");
    let label = if label.is_empty() {
        "Esc".to_string()
    } else {
        label
    };
    (vk, mods, label)
}

/// Map a macOS `CGDirectDisplayID` (e.g. the display under the Host mouse cursor) back to
/// its canonical annotation `screen_id` (`main`, `ipad:<fp>`, `vd:<id>`, `independent`, `display:<id>`).
pub(in crate::session) fn resolve_screen_id_for_display_id_from_parts(
    display_id: u32,
    backend: &std::sync::Arc<dyn crate::platform::DisplayBackend>,
    sessions: &std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, crate::session::ClientSession>>>,
    standalone_virtual_displays: &std::sync::Arc<std::sync::Mutex<Vec<crate::session::StandaloneVirtualDisplayEntry>>>,
    standalone_web_capture: &std::sync::Arc<std::sync::Mutex<Option<crate::session::ActiveCapture>>>,
    custom_web_captures: &std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, crate::session::ActiveCapture>>>,
) -> (String, u32) {
    let main_id = backend.main_display_id();
    let eff_did = if display_id == 0 { main_id } else { display_id };
    if let Ok(map) = sessions.lock() {
        for (k, s) in map.iter() {
            if s.authorized {
                if let Some(ref c) = s.capture {
                    let c_did = c.handle.lock().ok().and_then(|h| h.display_id()).unwrap_or(0);
                    if c_did == eff_did && c.owns_virtual_display {
                        let sid = if let Some(ref fp) = s.fingerprint {
                            format!("ipad:{}", fp.to_ascii_lowercase())
                        } else {
                            format!("ipad:{}", k.to_ascii_lowercase())
                        };
                        return (sid, eff_did);
                    }
                }
            }
        }
    }
    if let Ok(vds) = standalone_virtual_displays.lock() {
        for vd in vds.iter() {
            if vd.active && vd.display_id == eff_did {
                return (format!("vd:{}", vd.id), eff_did);
            }
        }
    }
    if let Ok(sc) = standalone_web_capture.lock() {
        if let Some(ref c) = *sc {
            let c_did = c.handle.lock().ok().and_then(|h| h.display_id()).unwrap_or(0);
            if c_did == eff_did && c.owns_virtual_display {
                return ("independent".to_string(), eff_did);
            }
        }
    }
    if let Ok(custom) = custom_web_captures.lock() {
        for (sid, c) in custom.iter() {
            let c_did = c.handle.lock().ok().and_then(|h| h.display_id()).unwrap_or(0);
            if c_did == eff_did {
                return (sid.clone(), eff_did);
            }
        }
    }
    if eff_did == main_id {
        ("main".to_string(), eff_did)
    } else {
        (format!("display:{eff_did}"), eff_did)
    }
}

fn sync_annotation_active_strokes_metric(
    store: &crate::session::annotation::AnnotationStore,
    now_ms: u64,
) {
    let (_, total) = store.screen_summaries(now_ms);
    crate::metrics::set_annotations_active_strokes(total);
}

fn sanitize_window_mask_label_allow_empty(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(crate::user_config::MAX_WINDOW_MASK_LABEL_CHARS)
        .collect()
}

pub fn window_matches_mask_group(
    win: &crate::platform::ShareableWindowInfo,
    groups: &[crate::user_config::WindowMaskGroup],
) -> bool {
    let app_lc = win.app.trim().to_lowercase();
    if app_lc.is_empty() {
        return false;
    }
    let title_lc = win.title.to_lowercase();
    groups.iter().filter(|g| g.enabled).any(|g| {
        g.targets.iter().any(|t| {
            let t_app = t.app.trim().to_lowercase();
            if t_app.is_empty() || t_app != app_lc {
                return false;
            }
            match t.title.as_deref().map(str::trim) {
                Some(sub) if !sub.is_empty() => title_lc.contains(&sub.to_lowercase()),
                _ => true,
            }
        })
    })
}

pub(in crate::session) fn build_privacy_window_rules_json(
    groups: &[crate::user_config::WindowMaskGroup],
) -> Vec<serde_json::Value> {
    let mut rules = Vec::new();
    for group in groups.iter().filter(|g| g.enabled) {
        let group_label = group
            .label
            .as_deref()
            .map(str::trim)
            .filter(|l| !l.is_empty());
        for target in &group.targets {
            let app = target.app.trim();
            if app.is_empty() {
                continue;
            }
            let mut obj = serde_json::Map::new();
            obj.insert("app".to_string(), serde_json::json!(app));
            if let Some(title) = target.title.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
                obj.insert("title".to_string(), serde_json::json!(title));
            }
            if let Some(label) = group_label {
                obj.insert("label".to_string(), serde_json::json!(label));
            }
            rules.push(serde_json::Value::Object(obj));
        }
    }
    rules
}

#[derive(Debug, Default, Clone)]
pub struct WindowMaskUpdate {
    pub window_id: Option<u32>,
    pub blurred: Option<bool>,
    pub enabled: Option<bool>,
    pub clear_all: bool,
    pub window_mask_label: Option<String>,
    pub window_mask_style: Option<String>,
    pub window_mask_color: Option<String>,
    pub window_mask_groups: Option<Vec<crate::user_config::WindowMaskGroup>>,
    pub toggle_group_id: Option<String>,
    pub group_enabled: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct WindowMaskUpdateResult {
    pub enabled: bool,
    pub blurred_windows: Vec<u32>,
    pub window_mask_label: String,
    pub window_mask_style: String,
    pub window_mask_color: String,
    pub window_mask_groups: Vec<crate::user_config::WindowMaskGroup>,
    pub evicted_viewers: usize,
}

fn parse_window_target_id(target: &str) -> Option<u32> {
    let trimmed = target.trim();
    if let Some(ScreenTarget::Window(wid)) = ScreenTarget::parse(trimmed) {
        return Some(wid);
    }
    if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("window:") {
        return trimmed[7..].trim().parse::<u32>().ok().filter(|&w| w > 0);
    }
    None
}

impl SessionRegistry {
    /// Hard-block single-window sharing (`window:<wid>`) whenever window mask protects `wid`.
    pub fn ensure_screen_target_not_privacy_blocked(&self, target: &str) -> Result<()> {
        if let Some(wid) = parse_window_target_id(target) {
            if self.is_window_privacy_protected(wid) {
                crate::metrics::inc_window_mask_blocked_shares();
                crate::log_events::emit(crate::log_events::LogEvent::WindowMaskBlockedShare {
                    target: crate::log_events::Public(format!("window:{wid}")),
                    reason: crate::log_events::Public("single_window_share_blocked".to_string()),
                });
                anyhow::bail!("该窗口已开启窗口遮罩保护，禁止单窗口共享");
            }
        }
        Ok(())
    }

    pub(in crate::session) fn ensure_optional_screen_target_not_privacy_blocked(
        &self,
        raw: Option<&str>,
    ) -> Result<()> {
        if let Some(target) = raw {
            self.ensure_screen_target_not_privacy_blocked(target)?;
        }
        Ok(())
    }

    fn has_active_privacy_blur(&self) -> bool {
        if !self.is_privacy_blur_enabled() {
            return false;
        }
        let has_adhoc = self
            .privacy_blurred_windows
            .lock()
            .ok()
            .is_some_and(|s| !s.is_empty());
        if has_adhoc {
            return true;
        }
        self.window_mask_groups
            .lock()
            .ok()
            .is_some_and(|gs| gs.iter().any(|g| g.enabled && !g.targets.is_empty()))
    }

    pub(in crate::session) fn sync_window_mask_metrics(&self) {
        let enabled = self.is_privacy_blur_enabled();
        let groups = self.window_mask_groups();
        let active_groups = groups.iter().filter(|g| g.enabled).count();
        let total_targets: usize = groups
            .iter()
            .filter(|g| g.enabled)
            .map(|g| g.targets.len())
            .sum();
        crate::metrics::set_window_mask_state(enabled, active_groups, total_targets);
    }

    pub(in crate::session) fn maybe_warn_window_mask_overlay_unavailable(&self) {
        if self.has_active_privacy_blur() {
            if !self.backend.supports_native_annotation_overlay()
                && !self.window_mask_overlay_warned.swap(true, Ordering::AcqRel)
            {
                crate::log_events::emit(
                    crate::log_events::LogEvent::WindowMaskOverlayUnavailable {
                        reason: crate::log_events::Public(
                            "native_annotation_overlay_unsupported".to_string(),
                        ),
                    },
                );
            }
        } else {
            self.window_mask_overlay_warned.store(false, Ordering::Release);
        }
    }

    pub(in crate::session) fn sync_window_mask_after_config_apply(&self) {
        self.sync_window_mask_metrics();
        self.maybe_warn_window_mask_overlay_unavailable();
        if self.has_active_privacy_blur() {
            let _ = self.evict_privacy_blocked_window_shares();
        }
        self.push_all_collaboration_overlays();
    }

    /// Return `(active_groups, matched_windows)` for live HUD status & notifications.
    pub fn window_mask_summary_counts(&self) -> (usize, usize) {
        let groups = self.window_mask_groups();
        let active_groups = groups.iter().filter(|g| g.enabled).count();
        let adhoc = self.privacy_blurred_windows();
        let windows = self.list_shareable_windows_cached();
        let mut matched = 0usize;
        for w in &windows {
            if adhoc.binary_search(&w.id).is_ok() || window_matches_mask_group(w, &groups) {
                matched += 1;
            }
        }
        (active_groups, matched.max(adhoc.len()))
    }

    /// Return `(active_rules, matched_windows)` for runtime diagnostics probes.
    pub fn window_mask_diagnostic_counts(&self) -> (usize, usize) {
        if !self.is_privacy_blur_enabled() {
            return (0, 0);
        }
        let groups = self.window_mask_groups();
        let rule_targets: usize = groups
            .iter()
            .filter(|g| g.enabled)
            .map(|g| g.targets.len())
            .sum();
        let adhoc = self.privacy_blurred_windows();
        let active_rules = rule_targets.saturating_add(adhoc.len());
        if active_rules == 0 {
            return (0, 0);
        }
        let windows = self.list_shareable_windows_cached();
        let matched = windows
            .iter()
            .filter(|w| adhoc.binary_search(&w.id).is_ok() || window_matches_mask_group(w, &groups))
            .count();
        (active_rules, matched)
    }

    /// Exit active host draw mode if the host screen locked or a lock transition occurred since activation.
    pub(in crate::session) fn reconcile_host_draw_after_lock(&self) {
        let stale = self.is_host_screen_locked()
            || self.lock_state_epoch.load(Ordering::Acquire)
                != self.host_draw_lock_epoch.load(Ordering::Acquire);
        if stale {
            self.exit_host_draw_keep_strokes();
        }
    }

    /// Exit active host draw mode while keeping all existing annotation strokes & privacy blur intact.
    pub(in crate::session) fn exit_host_draw_keep_strokes(&self) {
        let prev_hd = {
            let mut store = self.annotations.lock().unwrap();
            let prev = store.host_draw.take();
            if prev.is_some() {
                let ver = store.touch();
                self.annotation_version.store(ver, Ordering::Release);
            }
            prev
        };
        if let Some(prev) = prev_hd {
            self.push_native_overlay_for_screen(&prev.screen_id, Some(prev.display_id));
            self.refresh_all_host_huds();
            self.wake_web_annotation_subscribers();
            self.notify_lifecycle_wakeup();
        }
    }

    fn stop_privacy_blocked_custom_captures(&self) {
        let mut to_stop: Vec<(String, crate::session::ActiveCapture)> = Vec::new();
        if let Ok(mut custom) = self.custom_web_captures.lock() {
            let blocked_keys: Vec<String> = custom
                .keys()
                .filter(|k| {
                    parse_window_target_id(k)
                        .is_some_and(|wid| self.is_window_privacy_protected(wid))
                })
                .cloned()
                .collect();
            for k in blocked_keys {
                if let Some(cap) = custom.remove(&k) {
                    to_stop.push((k, cap));
                }
            }
        }
        if !to_stop.is_empty() {
            if let Ok(mut lf) = self.custom_web_last_frames.lock() {
                for (k, _) in &to_stop {
                    lf.remove(k);
                }
            }
            for (k, mut cap) in to_stop {
                info!("Stopping custom capture for window-masked target '{k}'");
                cap.shutdown();
            }
        }
    }

    fn evict_privacy_blocked_window_shares(&self) -> usize {
        let affected: Vec<(u64, u32, bool)> = self
            .web_subscribers
            .lock()
            .ok()
            .map(|subs| {
                subs.iter()
                    .filter_map(|s| {
                        let wid = s
                            .target_screen
                            .as_deref()
                            .and_then(parse_window_target_id)?;
                        self.is_window_privacy_protected(wid)
                            .then_some((s.id, wid, s.is_preview_only))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut evicted = 0usize;
        for (vid, wid, is_preview) in affected {
            let did_evict = if is_preview {
                self.kick_web_viewer(vid).is_some()
            } else {
                self.set_web_viewer_target_screen(vid, None).is_ok()
                    || self.kick_web_viewer(vid).is_some()
            };
            if did_evict {
                evicted += 1;
                crate::metrics::inc_window_mask_blocked_shares();
                crate::log_events::emit(crate::log_events::LogEvent::WindowMaskBlockedShare {
                    target: crate::log_events::Public(format!("window:{wid}")),
                    reason: crate::log_events::Public("viewer_evicted".to_string()),
                });
            }
        }
        self.stop_privacy_blocked_custom_captures();
        if self
            .ensure_screen_target_not_privacy_blocked(&self.web_mirror_screen())
            .is_err()
        {
            let _ = self.set_web_mirror_screen("main");
        }
        evicted
    }

    fn apply_window_mask_groups_update(
        &self,
        new_groups: Option<Vec<crate::user_config::WindowMaskGroup>>,
        toggle_group_id: Option<&str>,
        group_enabled: Option<bool>,
    ) -> Result<bool> {
        let mut guard = self.window_mask_groups.lock().unwrap();
        let mut changed = false;
        if let Some(groups) = new_groups {
            *guard = groups;
            changed = true;
        }
        if let Some(gid) = toggle_group_id.map(str::trim).filter(|s| !s.is_empty()) {
            let Some(group) = guard.iter_mut().find(|g| g.id == gid) else {
                anyhow::bail!("未找到窗口遮罩规则组: {gid}");
            };
            group.enabled = group_enabled.unwrap_or(!group.enabled);
            changed = true;
        }
        Ok(changed)
    }

    fn apply_adhoc_window_mask_update(
        &self,
        window_id: Option<u32>,
        blurred: Option<bool>,
        clear_all: bool,
    ) {
        let mut set = self.privacy_blurred_windows.lock().unwrap();
        if clear_all {
            set.clear();
        } else if let Some(wid) = window_id.filter(|&w| w > 0) {
            let want = blurred.unwrap_or_else(|| !set.contains(&wid));
            if want {
                set.insert(wid);
            } else {
                set.remove(&wid);
            }
        }
    }

    /// Update persistent & ad-hoc window mask configuration, immediately evict any viewers/captures
    /// targeting newly protected windows, persist YAML changes, update metrics, push overlays & emit OSD.
    pub fn update_window_mask(&self, mut req: WindowMaskUpdate) -> Result<WindowMaskUpdateResult> {
        if let Some(ref mut groups) = req.window_mask_groups {
            crate::user_config::validate_and_normalize_window_mask_groups(groups)?;
        }
        let groups_changed = self.apply_window_mask_groups_update(
            req.window_mask_groups,
            req.toggle_group_id.as_deref(),
            req.group_enabled,
        )?;
        let mut persist_needed = groups_changed;
        if let Some(en) = req.enabled {
            self.privacy_blur_enabled.store(en, Ordering::Release);
            persist_needed = true;
        }
        if let Some(raw_label) = req.window_mask_label {
            *self.window_mask_label.lock().unwrap() =
                sanitize_window_mask_label_allow_empty(&raw_label);
            persist_needed = true;
        }
        if let Some(raw_style) = req.window_mask_style {
            *self.window_mask_style.lock().unwrap() =
                crate::user_config::normalize_window_mask_style(&raw_style);
            persist_needed = true;
        }
        if let Some(raw_color) = req.window_mask_color {
            *self.window_mask_color.lock().unwrap() =
                crate::user_config::normalize_window_mask_color(&raw_color);
            persist_needed = true;
        }
        self.apply_adhoc_window_mask_update(req.window_id, req.blurred, req.clear_all);

        let is_enabled = self.is_privacy_blur_enabled();
        let window_ids = self.privacy_blurred_windows();
        let mask_label = self.window_mask_label();
        let mask_style = self.window_mask_style();
        let mask_color = self.window_mask_color();
        let mask_groups = self.window_mask_groups();
        if persist_needed {
            let en_snap = is_enabled;
            let lbl_snap = mask_label.clone();
            let style_snap = mask_style.clone();
            let color_snap = mask_color.clone();
            let grp_snap = mask_groups.clone();
            self.persist_config_patch(|c| {
                c.window_mask_enabled = en_snap;
                c.window_mask_label = lbl_snap;
                c.window_mask_style = style_snap;
                c.window_mask_color = color_snap;
                c.window_mask_groups = grp_snap;
            });
        }
        self.sync_window_mask_metrics();
        self.maybe_warn_window_mask_overlay_unavailable();
        let evicted_viewers = if self.has_active_privacy_blur() {
            self.evict_privacy_blocked_window_shares()
        } else {
            0
        };
        self.refresh_all_privacy_blur_overlays();
        let (active_groups, matched) = self.window_mask_summary_counts();
        let toast = if is_enabled {
            format!("窗口遮罩已开启（{active_groups} 组 / {matched} 窗口）")
        } else {
            "窗口遮罩已暂停".to_string()
        };
        self.emit_host_hud_osd(0, toast, "privacy");
        self.notify_lifecycle_wakeup();
        info!(
            "Window mask updated: enabled={}, adhoc_windows={:?}, active_groups={}, evicted_viewers={}",
            is_enabled, window_ids, active_groups, evicted_viewers
        );
        Ok(WindowMaskUpdateResult {
            enabled: is_enabled,
            blurred_windows: window_ids,
            window_mask_label: mask_label,
            window_mask_style: mask_style,
            window_mask_color: mask_color,
            window_mask_groups: mask_groups,
            evicted_viewers,
        })
    }

    pub fn refresh_all_privacy_blur_overlays(&self) {
        self.push_all_collaboration_overlays();
    }

    pub fn set_window_mask_style(&self, raw: &str, persist: bool) -> String {
        let norm = crate::user_config::normalize_window_mask_style(raw);
        *self.window_mask_style.lock().unwrap() = norm.clone();
        if persist {
            let snap = norm.clone();
            self.persist_config_patch(|c| {
                c.window_mask_style = snap;
            });
        }
        self.refresh_all_privacy_blur_overlays();
        self.notify_lifecycle_wakeup();
        norm
    }

    pub fn set_window_mask_color(&self, raw: &str, persist: bool) -> String {
        let norm = crate::user_config::normalize_window_mask_color(raw);
        *self.window_mask_color.lock().unwrap() = norm.clone();
        if persist {
            let snap = norm.clone();
            self.persist_config_patch(|c| {
                c.window_mask_color = snap;
            });
        }
        self.refresh_all_privacy_blur_overlays();
        self.notify_lifecycle_wakeup();
        norm
    }

    /// Backwards-compatible wrapper around [`update_window_mask`] for ad-hoc window masking and global toggle.
    pub fn update_privacy_blur(
        &self,
        window_id: Option<u32>,
        blurred: Option<bool>,
        enabled: Option<bool>,
        clear_all: bool,
    ) -> (bool, Vec<u32>, usize) {
        let res = self
            .update_window_mask(WindowMaskUpdate {
                window_id,
                blurred,
                enabled,
                clear_all,
                ..Default::default()
            })
            .expect("ad-hoc window mask update is infallible");
        (res.enabled, res.blurred_windows, res.evicted_viewers)
    }

    pub fn toggle_privacy_blur_enabled(&self) -> (bool, Vec<u32>, usize) {
        let next = !self.is_privacy_blur_enabled();
        self.update_privacy_blur(None, None, Some(next), false)
    }

    fn active_click_ripples_for_screen(
        &self,
        screen_id: &str,
        now_ms: u64,
    ) -> Vec<crate::session::ClickRipple> {
        let Ok(mut map) = self.click_ripples.lock() else {
            return Vec::new();
        };
        if self.is_low_power() || !self.host_hud_config().show_click_ripples {
            map.remove(screen_id);
            return Vec::new();
        }
        let Some(list) = map.get_mut(screen_id) else {
            return Vec::new();
        };
        list.retain(|r| now_ms.saturating_sub(r.ts_ms) <= 600);
        let out = list.clone();
        if list.is_empty() {
            map.remove(screen_id);
        }
        out
    }

    pub(in crate::session) fn record_click_ripple_for_viewer(
        &self,
        viewer_id: u64,
        nx: f32,
        ny: f32,
    ) {
        if self.is_low_power() || !self.host_hud_config().show_click_ripples {
            return;
        }
        let screen_id = self.viewer_effective_annotation_screen(viewer_id);
        if is_window_target_screen(Some(&screen_id)) {
            return;
        }
        let color = self.viewer_annotation_color(viewer_id);
        let now_ms = crate::session::annotation::now_unix_ms();
        {
            let mut map = self.click_ripples.lock().unwrap();
            let list = map.entry(screen_id.clone()).or_default();
            list.retain(|r| now_ms.saturating_sub(r.ts_ms) <= 600);
            if list.len() >= 16 {
                list.remove(0);
            }
            list.push(crate::session::ClickRipple {
                x: nx.clamp(0.0, 1.0),
                y: ny.clamp(0.0, 1.0),
                color,
                ts_ms: now_ms,
            });
        }
        self.push_native_overlay_for_screen(&screen_id, None);
    }

    /// Push collaboration overlays (strokes, ripples, window mask rules/ids, low_power) to every active display.
    pub fn push_all_collaboration_overlays(&self) {
        if !self.backend.supports_native_annotation_overlay() {
            return;
        }
        for screen in self.list_target_screens() {
            if screen.display_id != 0 {
                self.push_native_overlay_for_screen(&screen.id, Some(screen.display_id));
            }
        }
    }

    /// Install a provider that returns the number of currently rate-limit banned peer IPs.
    pub fn set_banned_ip_count_provider(
        &self,
        provider: Option<std::sync::Arc<dyn Fn() -> usize + Send + Sync>>,
    ) {
        if let Ok(mut guard) = self.banned_ip_count_provider.lock() {
            *guard = provider;
        }
    }

    pub fn current_banned_ip_count(&self) -> usize {
        self.banned_ip_count_provider
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|p| p()))
            .unwrap_or(0)
    }

    /// Trigger a prominent, host-only brute-force alert card on the main display (~18s auto-expiry).
    /// The peer IP is masked (`a.b.*.*` / `<redacted>`) so no raw address is rendered or persisted.
    pub fn notify_brute_force_ban(&self, peer: std::net::IpAddr, ban_secs: u64) {
        let now_ms = crate::session::annotation::now_unix_ms();
        let attempt_count = self.auth_fail_max_attempts();
        let banned_ip_count = self.current_banned_ip_count();
        let masked_peer = mask_peer_ip_for_hud(peer);
        let lines = vec![
            format!("来源 {masked_peer} 连续 {attempt_count} 次口令错误"),
            format!("已封禁 {} 秒 · 当前封禁 {banned_ip_count} 个来源 IP", ban_secs.max(1)),
        ];
        let duration_ms = 18_000;
        if let Ok(mut guard) = self.host_hud_security_alert.lock() {
            *guard = Some(crate::session::HostHudSecurityAlertState {
                title: "检测到口令爆破攻击".to_string(),
                lines,
                attempt_count,
                ban_secs: ban_secs.max(1),
                banned_ip_count,
                ts_ms: now_ms,
                duration_ms,
            });
        }
        let main_did = self.backend.main_display_id();
        if main_did != 0 {
            self.push_host_hud_for_display(main_did);
        }
    }

    fn host_hud_security_alert_for_display(
        &self,
        display_id: u32,
        main_did: u32,
        now_ms: u64,
    ) -> Option<serde_json::Value> {
        let mut guard = self.host_hud_security_alert.lock().ok()?;
        let alert = guard.as_ref()?;
        if alert.ts_ms.saturating_add(alert.duration_ms) <= now_ms {
            *guard = None;
            return None;
        }
        (display_id == main_did).then(|| {
            serde_json::json!({
                "title": alert.title,
                "lines": alert.lines,
                "attempt_count": alert.attempt_count,
                "ban_secs": alert.ban_secs,
                "banned_ip_count": alert.banned_ip_count,
                "ts_ms": alert.ts_ms,
                "duration_ms": alert.duration_ms,
            })
        })
    }

    fn host_hud_osd_for_display(
        &self,
        display_id: u32,
        main_did: u32,
        now_ms: u64,
        hud_cfg: &crate::user_config::HostHudConfig,
    ) -> Option<serde_json::Value> {
        if !hud_cfg.show_osd {
            return None;
        }
        let mut guard = self.host_hud_osd.lock().ok()?;
        let osd = guard.as_ref()?;
        if osd.expires_ms <= now_ms {
            *guard = None;
            return None;
        }
        let matches_display =
            osd.display_id == display_id || (osd.display_id == 0 && display_id == main_did);
        matches_display.then(|| {
            serde_json::json!({
                "text": osd.text,
                "kind": osd.kind,
                "expires_ms": osd.expires_ms,
            })
        })
    }

    /// Render the pending-approval card (always on the host main display). The card is
    /// re-stamped on every queue mutation and cleared explicitly when the queue drains, so
    /// it never outlives the request it describes.
    fn host_hud_pending_approval_for_display(
        &self,
        display_id: u32,
        main_did: u32,
        now_ms: u64,
    ) -> Option<serde_json::Value> {
        let mut guard = self.host_hud_pending_approval.lock().ok()?;
        let card = guard.as_ref()?;
        if card.ts_ms.saturating_add(card.duration_ms) <= now_ms {
            *guard = None;
            return None;
        }
        (display_id == main_did).then(|| {
            serde_json::json!({
                "title": card.title,
                "lines": card.lines,
                "ts_ms": card.ts_ms,
                "duration_ms": card.duration_ms,
            })
        })
    }

    fn host_hud_status_card_for_display(
        &self,
        display_id: u32,
        main_did: u32,
        now_ms: u64,
    ) -> Option<serde_json::Value> {
        let mut guard = self.host_hud_status_card.lock().ok()?;
        let card = guard.as_ref()?;
        if card.ts_ms.saturating_add(card.duration_ms) <= now_ms {
            *guard = None;
            return None;
        }
        let matches_display =
            card.display_id == display_id || (card.display_id == 0 && display_id == main_did);
        matches_display.then(|| {
            serde_json::json!({
                "title": card.title,
                "lines": card.lines,
                "ts_ms": card.ts_ms,
                "duration_ms": card.duration_ms,
            })
        })
    }

    fn host_hud_identify_for_display(
        &self,
        display_id: u32,
        now_ms: u64,
    ) -> Option<serde_json::Value> {
        let mut guard = self.host_hud_identify.lock().ok()?;
        let id_state = guard.as_ref()?;
        if id_state.expires_ms <= now_ms {
            *guard = None;
            return None;
        }
        id_state
            .items
            .iter()
            .find(|(did, _, _, _)| *did == display_id)
            .map(|(_, number, label, detail)| {
                serde_json::json!({
                    "number": number,
                    "label": label,
                    "detail": detail,
                    "expires_ms": id_state.expires_ms,
                })
            })
    }

    fn global_ipad_vd_status_line(&self) -> String {
        let ipad_names: Vec<String> = self
            .sessions
            .lock()
            .ok()
            .map(|m| {
                m.values()
                    .filter(|s| s.authorized)
                    .map(|s| {
                        s.handshake
                            .as_ref()
                            .map(|h| h.name.trim())
                            .filter(|n| !n.is_empty())
                            .unwrap_or("iPad")
                            .to_string()
                    })
                    .collect()
            })
            .unwrap_or_default();
        let vds = self.list_standalone_virtual_displays();
        let ipad_total = ipad_names.len();
        let mut parts: Vec<String> = ipad_names.into_iter().take(2).collect();
        parts.extend(vds.iter().take(2).map(|v| v.name.clone()));
        let extra = ipad_total.saturating_sub(2) + vds.len().saturating_sub(2);
        let mut line = format!("iPad/虚拟屏：{ipad_total} 台 iPad · {} 块虚拟屏", vds.len());
        if !parts.is_empty() {
            line.push_str(&format!(" · {}", parts.join("、")));
            if extra > 0 {
                line.push_str(&format!(" 等 +{extra}"));
            }
        }
        line
    }

    fn global_viewer_status_line(&self) -> String {
        let ctrl_id = self.web_controller_id.load(Ordering::Acquire);
        let mut total = 0usize;
        let mut ctrl_count = 0usize;
        let mut watched: Vec<String> = Vec::new();
        if let Ok(subs) = self.web_subscribers.lock() {
            for s in subs.iter().filter(|s| !s.is_preview_only && !s.is_admin_pip) {
                total += 1;
                if s.id == ctrl_id {
                    ctrl_count += 1;
                }
                if watched.len() < 3 {
                    let label = self.describe_target_screen(s.target_screen.as_deref());
                    if !watched.contains(&label) {
                        watched.push(label);
                    }
                }
            }
        }
        if total == 0 {
            return "网页观众：无".to_string();
        }
        let breakdown = if ctrl_count > 0 {
            format!("控制 {ctrl_count} / 观看 {}", total - ctrl_count)
        } else {
            format!("全部观看 {total}")
        };
        format!("网页观众：{total} 人（{breakdown}）· {}", watched.join("、"))
    }

    fn global_annotation_status_line(&self) -> String {
        let snap = self.annotation_admin_snapshot();
        let screens_with_strokes = snap
            .screens
            .iter()
            .filter(|s| s.stroke_count > 0)
            .count();
        let host_draw = if snap.host_draw.is_some() {
            "本机涂鸦中"
        } else {
            "本机未涂鸦"
        };
        let viewer_policy = if !snap.enabled {
            "观众关闭"
        } else if snap.require_approval {
            "观众需申请"
        } else {
            "观众自由"
        };
        format!(
            "屏幕涂鸦：{host_draw} · {viewer_policy} · 笔迹 {} 条 / {screens_with_strokes} 块屏",
            snap.total_strokes
        )
    }

    fn global_security_status_line(&self, now_ms: u64) -> String {
        let banned = self.current_banned_ip_count();
        let recent = self
            .host_hud_security_alert
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|a| (a.ts_ms, a.duration_ms, a.ban_secs)))
            .filter(|(ts, dur, _)| ts.saturating_add(*dur) > now_ms)
            .map(|(_, _, secs)| format!(" · 最近爆破封禁 {secs}s"));
        match (banned > 0, recent) {
            (true, Some(r)) => format!("安全状态：封禁中 {banned} 个来源 IP{r}"),
            (true, None) => format!("安全状态：封禁中 {banned} 个来源 IP"),
            (false, Some(r)) => format!("安全状态：当前无封禁{r}"),
            (false, None) => "安全状态：正常（0 个封禁 IP）".to_string(),
        }
    }

    fn global_host_flags_status_line(&self) -> String {
        let mut flags: Vec<&str> = Vec::new();
        if self.is_low_power() {
            flags.push("低电量省电");
        }
        if self.is_auto_screenshot_running() {
            flags.push("持续截屏中");
        }
        if self.is_host_screen_locked() {
            flags.push("主机已锁屏");
        }
        if flags.is_empty() {
            "主机模式：正常运行".to_string()
        } else {
            format!("主机模式：{}", flags.join(" · "))
        }
    }

    fn build_host_screen_status_lines(&self) -> Vec<String> {
        let now_ms = crate::session::annotation::now_unix_ms();
        let mask_line = if self.is_privacy_blur_enabled() {
            let (active_groups, matched_windows) = self.window_mask_summary_counts();
            format!("窗口遮罩：已开启（{active_groups} 组 / {matched_windows} 窗口）")
        } else {
            "窗口遮罩：已暂停".to_string()
        };
        vec![
            self.global_ipad_vd_status_line(),
            self.global_viewer_status_line(),
            self.global_annotation_status_line(),
            mask_line,
            self.global_security_status_line(now_ms),
            self.global_host_flags_status_line(),
        ]
    }

    fn show_host_screen_status(&self, _cursor_display_id: u32) -> HotkeyActionOutcome {
        let now_ms = crate::session::annotation::now_unix_ms();
        let outcome = {
            let Ok(mut guard) = self.host_hud_status_card.lock() else {
                return HotkeyActionOutcome::blocked("无法读取主机状态");
            };
            if guard.as_ref().is_some_and(|c| c.ts_ms.saturating_add(c.duration_ms) > now_ms) {
                *guard = None;
                None
            } else {
                let lines = self.build_host_screen_status_lines();
                let summary = lines.join(" | ");
                *guard = Some(crate::session::HostHudStatusCardState {
                    display_id: 0, // Always show the global overview on the host main display
                    title: "全局屏幕状态总览".to_string(),
                    lines,
                    ts_ms: now_ms,
                    duration_ms: 7_000,
                });
                Some(summary)
            }
        };
        self.refresh_all_host_huds();
        match outcome {
            Some(summary) => HotkeyActionOutcome::done(summary),
            None => HotkeyActionOutcome::done("已关闭全局屏幕状态总览"),
        }
    }

    fn host_hud_qr_card_for_display(
        &self,
        display_id: u32,
        main_did: u32,
        now_ms: u64,
    ) -> Option<serde_json::Value> {
        let mut guard = self.host_hud_qr_card.lock().ok()?;
        let card = guard.as_ref()?;
        if card.ts_ms.saturating_add(card.duration_ms) <= now_ms {
            *guard = None;
            return None;
        }
        let matches_display =
            card.display_id == display_id || (card.display_id == 0 && display_id == main_did);
        matches_display.then(|| {
            serde_json::json!({
                "title": card.title,
                "subtitle": card.subtitle,
                "url": card.url,
                "token": card.token,
                "size": card.size,
                "modules": card.modules,
                "ts_ms": card.ts_ms,
                "duration_ms": card.duration_ms,
            })
        })
    }

    fn toggle_host_web_qr_hud(&self) -> HotkeyActionOutcome {
        let now_ms = crate::session::annotation::now_unix_ms();
        if let Ok(mut guard) = self.host_hud_qr_card.lock() {
            if let Some(card) = guard.as_ref() {
                if card.ts_ms.saturating_add(card.duration_ms) > now_ms {
                    *guard = None;
                    drop(guard);
                    self.refresh_all_host_huds();
                    return HotkeyActionOutcome::done("已关闭主屏网页连接二维码");
                }
            }
            *guard = None;
        }
        let handler = self
            .quick_open_web_qr_handler
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let Some(open_fn) = handler else {
            return HotkeyActionOutcome::blocked("网页控制服务未启动，无法生成网页连接二维码");
        };
        let info = match open_fn() {
            Ok(i) => i,
            Err(msg) => return HotkeyActionOutcome::blocked(msg),
        };
        let qr = match crate::qr::QrCode::encode(&info.qr_url) {
            Ok(q) => q,
            Err(e) => return HotkeyActionOutcome::blocked(format!("生成二维码失败: {e:#}")),
        };
        let size = qr.size();
        let mut modules = String::with_capacity(size * size);
        for y in 0..size {
            for x in 0..size {
                modules.push(if qr.get(x, y) { '1' } else { '0' });
            }
        }
        let subtitle = if info.exited_low_power {
            "已退出省电并开启 · 再次按快捷键可关闭".to_string()
        } else if info.opened_now {
            "已开启网页副屏 · 再次按快捷键可关闭".to_string()
        } else {
            "扫码免密直连 · 再次按快捷键可关闭".to_string()
        };
        if let Ok(mut guard) = self.host_hud_qr_card.lock() {
            *guard = Some(crate::session::HostHudQrCardState {
                display_id: 0, // Always show on the host main display
                title: "网页副屏扫码连接".to_string(),
                subtitle,
                url: info.display_url.clone(),
                token: info.token.clone(),
                size,
                modules,
                ts_ms: now_ms,
                duration_ms: 20_000,
            });
        }
        self.refresh_all_host_huds();
        HotkeyActionOutcome::done(format!("已在主屏显示网页连接二维码：{}", info.display_url))
    }

    pub fn push_host_hud_for_display(&self, display_id: u32) {
        if !self.backend.supports_native_annotation_overlay() || display_id == 0 {
            return;
        }
        let now_ms = crate::session::annotation::now_unix_ms();
        let main_did = self.backend.main_display_id();
        let hud_cfg = self.host_hud_config();
        // Persistent "watching / sharing" corner pills were removed: ordinary web viewing keeps
        // the host HUD panel completely destroyed unless a transient card/OSD/alert is active.
        let status_card = self
            .host_hud_pending_approval_for_display(display_id, main_did, now_ms)
            .or_else(|| self.host_hud_status_card_for_display(display_id, main_did, now_ms));
        let security_alert = self.host_hud_security_alert_for_display(display_id, main_did, now_ms);
        let qr_card = self.host_hud_qr_card_for_display(display_id, main_did, now_ms);
        let osd = self.host_hud_osd_for_display(display_id, main_did, now_ms, &hud_cfg);
        let identify = self.host_hud_identify_for_display(display_id, now_ms);
        let payload = serde_json::json!({
            "share_badge": serde_json::Value::Null,
            "status_card": status_card,
            "security_alert": security_alert,
            "qr_card": qr_card,
            "osd": osd,
            "identify": identify,
        })
        .to_string();
        self.backend.update_host_hud(display_id, &payload);
    }

    pub fn refresh_all_host_huds(&self) {
        if !self.backend.supports_native_annotation_overlay() {
            return;
        }
        for screen in self.list_target_screens() {
            if screen.display_id != 0 {
                self.push_host_hud_for_display(screen.display_id);
            }
        }
    }

    pub fn emit_host_hud_osd(
        &self,
        display_id: u32,
        text: impl Into<String>,
        kind: impl Into<String>,
    ) {
        self.emit_host_hud_osd_with_duration(display_id, text, kind, 2_000);
    }

    pub fn emit_host_hud_osd_with_duration(
        &self,
        display_id: u32,
        text: impl Into<String>,
        kind: impl Into<String>,
        duration_ms: u64,
    ) {
        let now_ms = crate::session::annotation::now_unix_ms();
        let expires_ms = now_ms.saturating_add(duration_ms.max(500));
        if let Ok(mut guard) = self.host_hud_osd.lock() {
            *guard = Some(crate::session::HostHudOsdState {
                display_id,
                text: text.into(),
                kind: kind.into(),
                expires_ms,
            });
        }
        if !self.host_hud_config().show_osd {
            return;
        }
        let target_did = if display_id == 0 {
            self.backend.main_display_id()
        } else {
            display_id
        };
        if target_did != 0 {
            self.push_host_hud_for_display(target_did);
        }
    }

    /// Flash big display-number identification cards across all active physical/virtual/iPad displays.
    pub fn trigger_identify_displays(&self) -> Vec<serde_json::Value> {
        let now_ms = crate::session::annotation::now_unix_ms();
        let expires_ms = now_ms.saturating_add(2_500);
        let screens = self.list_target_screens();
        let mut items: Vec<(u32, usize, String, String)> = Vec::new();
        let mut displays_json: Vec<serde_json::Value> = Vec::new();
        for screen in screens {
            if screen.display_id == 0 {
                continue;
            }
            let number = items.len() + 1;
            let detail = if screen.width > 0 && screen.height > 0 {
                format!("{}×{} · {}", screen.width, screen.height, screen.id)
            } else {
                screen.id.clone()
            };
            items.push((screen.display_id, number, screen.name.clone(), detail.clone()));
            displays_json.push(serde_json::json!({
                "number": number,
                "id": screen.id,
                "kind": screen.kind,
                "label": screen.name,
                "detail": detail,
                "display_id": screen.display_id,
                "width": screen.width,
                "height": screen.height,
                "is_main": screen.is_main,
            }));
        }
        if let Ok(mut guard) = self.host_hud_identify.lock() {
            *guard = Some(crate::session::HostHudIdentifyState {
                expires_ms,
                items: items.clone(),
            });
        }
        for (did, _, _, _) in &items {
            self.push_host_hud_for_display(*did);
        }
        displays_json
    }
}

#[cfg(test)]
mod phase2_tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::platform::mock::MockBackend;
    use crate::platform::ShareableWindowInfo;
    use crate::user_config::{GlobalHotkeyAction, GlobalHotkeyEntry, HostHudConfig};
    use std::sync::Arc;

    fn make_phase2_registry() -> (SessionRegistry, Arc<MockBackend>) {
        use clap::Parser;
        let mut cfg = AppConfig::try_parse_from(["idis", "--config", "none"]).unwrap();
        cfg.max_web_viewers = 4;
        cfg.web_screen_mode = Some(crate::config::WebScreenMode::Main);
        let backend = Arc::new(MockBackend::new());
        backend.shareable_windows.lock().unwrap().push(ShareableWindowInfo {
            id: 4242,
            app: "SecretApp".to_string(),
            title: "Vault".to_string(),
            width: 800,
            height: 600,
            on_screen: true,
        });
        let reg = SessionRegistry::new(cfg, backend.clone());
        (reg, backend)
    }

    #[test]
    fn privacy_blur_hard_blocks_all_window_share_paths_and_evicts_viewers() {
        let (reg, backend) = make_phase2_registry();
        let sub_reg = reg
            .subscribe_web_stream_for_screen(
                "127.0.0.1:10001".to_string(),
                None,
                None,
                Some("ViewerA".to_string()),
                false,
                Some("window:4242"),
                false,
                false,
            )
            .expect("regular viewer subscribes to unblurred window");
        let sub_preview = reg
            .subscribe_web_stream_for_screen(
                "127.0.0.1:10002".to_string(),
                Some("preview-tag".to_string()),
                None,
                Some("PreviewA".to_string()),
                true,
                Some("window:4242"),
                true,
                false,
            )
            .expect("preview viewer subscribes to unblurred window");

        let (enabled, wins, evicted) = reg.update_privacy_blur(Some(4242), Some(true), None, false);
        assert!(enabled);
        assert_eq!(wins, vec![4242]);
        assert_eq!(evicted, 2);

        // Preview viewer was kicked; regular viewer switched off window:4242 back to default.
        let viewers = reg.list_web_viewers();
        assert!(!viewers.iter().any(|v| v.id == sub_preview.id));
        let v_reg = viewers
            .iter()
            .find(|v| v.id == sub_reg.id)
            .expect("regular viewer remains connected on default screen");
        assert_eq!(v_reg.target_screen, None);

        // Hard-block enforced across every single-window share entry point.
        assert!(reg.resolve_browse_screen("window:4242").is_err());
        assert!(reg.set_web_viewer_target_screen(sub_reg.id, Some("window:4242")).is_err());
        assert!(reg.set_web_mirror_screen("window:4242").is_err());
        assert!(reg.set_ipad_mirror_screen("window:4242").is_err());
        assert!(reg
            .subscribe_web_stream_for_screen(
                "127.0.0.1:10003".to_string(),
                None,
                None,
                None,
                false,
                Some("window:4242"),
                false,
                false,
            )
            .is_err());
        assert!(reg.ensure_custom_web_capture("window:4242").is_err());

        // Collaboration overlay payload includes privacy_blur_enabled & privacy_window_ids.
        {
            let annot_updates = backend.recorded_annotation_updates.lock().unwrap();
            let last_annot: serde_json::Value =
                serde_json::from_str(&annot_updates.last().unwrap().1).unwrap();
            assert_eq!(last_annot["privacy_blur_enabled"], true);
            assert_eq!(last_annot["privacy_window_ids"], serde_json::json!([4242]));
        }

        // Pausing privacy blur allows single-window share again.
        let (en2, wins2, _) = reg.toggle_privacy_blur_enabled();
        assert!(!en2);
        assert_eq!(wins2, vec![4242]);
        assert!(reg.resolve_browse_screen("window:4242").is_ok());
        drop(sub_reg);
        drop(sub_preview);
    }

    #[test]
    fn lock_and_low_power_preserve_privacy_blur_strokes_and_suppress_ripples() {
        let (reg, backend) = make_phase2_registry();
        let _ = reg.update_privacy_blur(Some(4242), Some(true), Some(true), false);
        let sub = reg
            .subscribe_web_stream_for_screen(
                "127.0.0.1:10010".to_string(),
                None,
                None,
                Some("Alice".to_string()),
                false,
                None,
                false,
                false,
            )
            .unwrap();
        reg.viewer_annotation_start(sub.id, Some("#ff0000"), 4.0, false, 0.2, 0.2)
            .unwrap();
        let _ = reg.viewer_annotation_finish(sub.id);
        reg.admin_set_host_draw("main", true, None, None, None)
            .unwrap();
        assert!(reg.is_host_annotation_drawing());

        // Q13 A: Lock screen exits active host draw & blocks new writes while keeping privacy blur & strokes intact.
        reg.on_host_screen_lock_changed(true);
        assert!(!reg.is_host_annotation_drawing());
        assert!(reg.is_privacy_blur_enabled());
        assert_eq!(reg.privacy_blurred_windows(), vec![4242]);
        assert!(reg.is_window_privacy_protected(4242));
        assert!(reg
            .viewer_annotation_start(sub.id, Some("#00ff00"), 4.0, false, 0.5, 0.5)
            .is_err());
        let snap = reg.annotation_admin_snapshot();
        assert_eq!(snap.total_strokes, 1);

        reg.on_host_screen_lock_changed(false);
        assert!(!reg.is_host_annotation_drawing());

        // Remote click ripple pushes when normal, suppressed in low_power, and low_power keeps privacy blur enabled.
        reg.set_web_viewer_control(sub.id, true).unwrap();
        backend.recorded_annotation_updates.lock().unwrap().clear();
        let injected = reg
            .inject_web_viewer_normalized_input(
                sub.id,
                "down",
                Some(0.4),
                Some(0.6),
                false,
                0.0,
                0.0,
                None,
                None,
                None,
                0,
            )
            .unwrap();
        assert!(injected);
        let has_ripple = backend
            .recorded_annotation_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(_, j)| {
                serde_json::from_str::<serde_json::Value>(j)
                    .ok()
                    .and_then(|v| v["ripples"].as_array().map(|a| !a.is_empty()))
                    .unwrap_or(false)
            });
        assert!(has_ripple);

        backend.recorded_annotation_updates.lock().unwrap().clear();
        reg.set_low_power(true);
        assert!(reg.is_privacy_blur_enabled());
        assert!(reg.is_window_privacy_protected(4242));
        let last_lp: serde_json::Value = serde_json::from_str(
            &backend
                .recorded_annotation_updates
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .1,
        )
        .unwrap();
        assert_eq!(last_lp["low_power"], true);
        assert_eq!(last_lp["privacy_blur_enabled"], true);
        assert_eq!(last_lp["ripples"], serde_json::json!([]));
        drop(sub);
    }

    #[test]
    fn host_hud_config_identify_displays_hotkeys_and_osd_triggers_work() {
        let (reg, backend) = make_phase2_registry();
        backend.additional_displays.lock().unwrap().push((
            2,
            "Studio Display".to_string(),
            1920,
            0,
            2560,
            1440,
        ));

        // HostHudConfig persistence round-trip.
        let custom_hud = HostHudConfig {
            show_osd: true,
            show_share_badge: true,
            show_click_ripples: false,
        };
        reg.set_host_hud_config(custom_hud);
        let exported = reg.export_user_config();
        assert_eq!(exported.host_hud, custom_hud);

        // Identify Displays across main (1) + additional display (2).
        backend.recorded_host_hud_updates.lock().unwrap().clear();
        let displays = reg.trigger_identify_displays();
        assert_eq!(displays.len(), 2);
        let hud_updates = backend.recorded_host_hud_updates.lock().unwrap().clone();
        assert!(hud_updates.iter().any(|(did, j)| {
            *did == 1
                && serde_json::from_str::<serde_json::Value>(j)
                    .ok()
                    .and_then(|v| v["identify"]["number"].as_u64())
                    == Some(1)
        }));
        assert!(hud_updates.iter().any(|(did, j)| {
            *did == 2
                && serde_json::from_str::<serde_json::Value>(j)
                    .ok()
                    .and_then(|v| v["identify"]["number"].as_u64())
                    == Some(2)
        }));

        // Global hotkey TogglePrivacyBlur + IdentifyDisplays emit Host HUD OSD.
        let hk_blur = GlobalHotkeyEntry {
            id: "hk-blur".to_string(),
            enabled: true,
            keys: "ctrl+opt+b".to_string(),
            action: GlobalHotkeyAction::TogglePrivacyBlur,
        };
        let snap_blur = reg.execute_global_hotkey_entry(&hk_blur, 1);
        assert!(snap_blur.ok);
        assert!(!reg.is_privacy_blur_enabled());

        let hk_id = GlobalHotkeyEntry {
            id: "hk-id".to_string(),
            enabled: true,
            keys: "ctrl+opt+i".to_string(),
            action: GlobalHotkeyAction::IdentifyDisplays,
        };
        let snap_id = reg.execute_global_hotkey_entry(&hk_id, 1);
        assert!(snap_id.ok);

        // Viewer requesting annotation emits Host HUD OSD.
        reg.set_annotation_require_approval(true);
        let sub = reg
            .subscribe_web_stream_for_screen(
                "127.0.0.1:10020".to_string(),
                None,
                None,
                Some("Bob".to_string()),
                false,
                None,
                false,
                false,
            )
            .unwrap();
        backend.recorded_host_hud_updates.lock().unwrap().clear();
        assert!(reg.viewer_request_annotation(sub.id));
        let has_req_osd = backend
            .recorded_host_hud_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(_, j)| j.contains("观众申请屏幕涂鸦"));
        assert!(has_req_osd);

        drop(sub);
        drop(reg);
        let cleared = backend
            .recorded_host_hud_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(did, j)| *did == 0 && j.contains("clear_all"));
        assert!(cleared);
    }
}
