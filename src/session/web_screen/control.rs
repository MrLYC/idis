use super::{is_window_target_screen, normalize_target_screen_id};
use crate::platform::EncodedFrame;
use crate::session::flow_control::{ActiveCapture, WebSubscriberEntry};
use crate::session::SessionRegistry;
use anyhow::{anyhow, Result};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};

impl SessionRegistry {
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

    pub(in crate::session) fn release_web_controller_stuck_mouse(&self) {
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
        if reason == "host_locked" || self.is_host_screen_locked() {
            self.exit_host_draw_keep_strokes();
        }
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
        self.bump_and_notify_annotation_config_change();
        self.refresh_all_host_huds();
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
                self.bump_and_notify_annotation_config_change();
                self.refresh_all_host_huds();
                info!("Web viewer #{viewer_id} remote control revoked by Admin");
            }
            return Ok(false);
        }

        if self.is_low_power_web_paused() {
            return Err(anyhow!("当前处于低电量省电模式，无法授予网页键鼠控制权"));
        }
        if self.is_host_lock_paused_web() || self.is_web_lock_disconnect_blocking() {
            return Err(anyhow!("主机已锁屏，无法授予网页键鼠控制权"));
        }
        let (prev, target_waker, prev_waker) = {
            let subs = self.web_subscribers.lock().unwrap();
            let Some(entry) = subs.iter().find(|s| s.id == viewer_id) else {
                return Err(anyhow!("网页观众 #{viewer_id} 不存在或已断开"));
            };
            if entry.is_admin_pip {
                return Err(anyhow!("管理端画中画不支持授予键鼠控制权"));
            }
            if entry.is_preview_only {
                return Err(anyhow!("预览窗口不支持授予键鼠控制权"));
            }
            if is_window_target_screen(entry.target_screen.as_deref()) {
                return Err(anyhow!("单窗口共享仅支持观看，不支持授予键鼠控制权"));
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
        self.bump_and_notify_annotation_config_change();
        self.refresh_all_host_huds();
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
                if !self.is_low_power_web_paused()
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
                self.bump_and_notify_annotation_config_change();
                self.refresh_all_host_huds();
                info!("Web viewer #{viewer_id} turned OFF remote control from viewer page");
            }
            return Ok(false);
        }

        if !self.is_web_viewer_auto_control_pinned(viewer_id) {
            return Ok(false);
        }
        if self.is_low_power_web_paused()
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
        self.bump_and_notify_annotation_config_change();
        self.refresh_all_host_huds();
        target_waker.wake();
        Ok(true)
    }

    /// Wake all connected Web viewer stream loops so runtime state changes (e.g. cursor mode) push promptly.
    pub(in crate::session) fn wake_all_web_viewers(&self) {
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

    fn compute_web_capture_show_cursor(
        subs: &[WebSubscriberEntry],
        target_screen: Option<&str>,
        ctrl_id: u64,
        default_show: bool,
        force_server: bool,
    ) -> bool {
        if force_server {
            return true;
        }
        let mut count = 0usize;
        let mut has_pip_or_preview = false;
        let mut all_are_ctrl = ctrl_id != 0;
        let mut ctrl_cursor_pref = 0u8;
        for s in subs
            .iter()
            .filter(|s| s.target_screen.as_deref() == target_screen)
        {
            count += 1;
            if s.is_admin_pip || s.is_preview_only || s.is_video_pip.load(Ordering::Acquire) {
                has_pip_or_preview = true;
            }
            if s.id != ctrl_id {
                all_are_ctrl = false;
            } else {
                ctrl_cursor_pref = s.cursor_pref.load(Ordering::Acquire);
            }
        }
        if has_pip_or_preview {
            true
        } else if count > 0 && all_are_ctrl {
            match ctrl_cursor_pref {
                1 => false,
                2 => true,
                _ => default_show,
            }
        } else {
            default_show
        }
    }

    fn compute_ipad_capture_show_cursor(
        subs: &[WebSubscriberEntry],
        sess: &crate::session::ClientSession,
        follow_owner_id: u64,
        web_mode: crate::config::WebScreenMode,
        ipad_cc: bool,
        force_server: bool,
    ) -> bool {
        if force_server {
            return true;
        }
        let ipad_tid = sess
            .fingerprint
            .as_deref()
            .map(|fp| format!("ipad:{fp}"));
        let is_follow_owner =
            follow_owner_id == sess.id && web_mode == crate::config::WebScreenMode::FollowIpad;
        let has_pip_on_ipad = subs.iter().any(|s| {
            let is_pip = s.is_admin_pip || s.is_video_pip.load(Ordering::Acquire);
            let watches_direct =
                ipad_tid.is_some() && s.target_screen.as_deref() == ipad_tid.as_deref();
            let watches_follow = is_follow_owner && s.target_screen.is_none();
            is_pip && (watches_direct || watches_follow)
        });
        has_pip_on_ipad || !ipad_cc
    }

    pub(super) fn sync_web_captures_show_cursor_inner(
        &self,
        wake_viewers: bool,
        exclude_viewer_id: Option<u64>,
    ) {
        let web_cc = self.is_web_client_cursor();
        let ipad_cc = self.is_client_cursor();
        let web_mode = self.web_screen_mode();
        let follow_owner_id = self.web_follow_ipad_session_id.load(Ordering::Acquire);
        let ctrl_id = self.web_controller_id.load(Ordering::Acquire);
        let (targets, wakers): (Vec<(crate::session::flow_control::SharedCaptureHandle, bool)>, Vec<_>) = {
            // Canonical lock order: standalone_web_capture -> custom_web_captures -> sessions -> web_subscribers.
            let standalone = self.standalone_web_capture.lock().unwrap();
            let custom = self.custom_web_captures.lock().unwrap();
            let sessions = self.sessions.lock().unwrap();
            let subs = self.web_subscribers.lock().unwrap();
            let mut out = Vec::new();
            if let Some(ref cap) = *standalone {
                let force_vd = cap.owns_virtual_display;
                let want_show = Self::compute_web_capture_show_cursor(
                    &subs,
                    None,
                    ctrl_id,
                    force_vd || !web_cc,
                    force_vd,
                );
                out.push((cap.handle.clone(), want_show));
            }
            for (tid, cap) in custom.iter() {
                if is_window_target_screen(Some(tid.as_str())) {
                    continue;
                }
                // Virtual displays always composite the host cursor into the video stream to
                // avoid dual-cursor conflicts / invisible cursors on the host virtual screen.
                let force_vd =
                    cap.owns_virtual_display || tid.starts_with("vd:") || tid == "independent";
                let want_show = Self::compute_web_capture_show_cursor(
                    &subs,
                    Some(tid.as_str()),
                    ctrl_id,
                    force_vd || !web_cc,
                    force_vd,
                );
                out.push((cap.handle.clone(), want_show));
            }
            for sess in sessions.values() {
                let Some(ref cap) = sess.capture else {
                    continue;
                };
                let force_vd = cap.owns_virtual_display;
                let want_show = Self::compute_ipad_capture_show_cursor(
                    &subs,
                    sess,
                    follow_owner_id,
                    web_mode,
                    ipad_cc || force_vd,
                    force_vd,
                );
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

    /// Record whether a browser viewer prefers its own client cursor (`1`) or host-composited
    /// server cursor (`2`) when it is the sole active controller on that Web capture, and re-sync `show_cursor`.
    pub fn set_web_viewer_prefer_client_cursor(&self, viewer_id: u64, prefer_client: bool) {
        let next_pref: u8 = if prefer_client { 1 } else { 2 };
        let changed = {
            let subs = self.web_subscribers.lock().unwrap();
            subs.iter()
                .find(|s| s.id == viewer_id)
                .map(|s| s.cursor_pref.swap(next_pref, Ordering::AcqRel) != next_pref)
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

    /// Return whether client-side cursor mode (server hides OS cursor in video so the browser uses
    /// its own native cursor) is currently active for `viewer_id`. Follows canonical lock order.
    pub fn is_web_viewer_client_cursor_enabled(&self, viewer_id: u64) -> bool {
        let standalone = self.standalone_web_capture.lock().unwrap();
        let custom = self.custom_web_captures.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let subs = self.web_subscribers.lock().unwrap();
        let Some(entry) = subs.iter().find(|s| s.id == viewer_id) else {
            return false;
        };
        if entry.is_admin_pip
            || entry.is_video_pip.load(Ordering::Acquire)
            || is_window_target_screen(entry.target_screen.as_deref())
        {
            return false;
        }
        let web_cc = self.is_web_client_cursor();
        let ipad_cc = self.is_client_cursor();
        let ctrl_id = self.web_controller_id.load(Ordering::Acquire);
        if let Some(ref tid) = entry.target_screen {
            return Self::target_screen_client_cursor_enabled(
                tid, &custom, &sessions, &subs, ctrl_id, web_cc, ipad_cc,
            );
        }
        if let Some(ref cap) = *standalone {
            return !Self::compute_web_capture_show_cursor(
                &subs,
                None,
                ctrl_id,
                cap.owns_virtual_display || !web_cc,
                cap.owns_virtual_display,
            );
        }
        let owner_id = self.web_follow_ipad_session_id.load(Ordering::Acquire);
        if owner_id != 0 {
            if let Some(sess) = sessions.values().find(|s| s.id == owner_id && s.capture.is_some()) {
                return Self::ipad_capture_client_cursor_enabled(sess, ipad_cc);
            }
        }
        sessions
            .values()
            .any(|s| Self::ipad_capture_client_cursor_enabled(s, ipad_cc))
    }

    fn ipad_capture_client_cursor_enabled(sess: &crate::session::ClientSession, ipad_cc: bool) -> bool {
        sess.capture.as_ref().is_some_and(|c| !c.owns_virtual_display) && ipad_cc
    }

    fn target_screen_client_cursor_enabled(
        tid: &str,
        custom: &std::collections::HashMap<String, crate::session::flow_control::ActiveCapture>,
        sessions: &std::collections::HashMap<String, crate::session::ClientSession>,
        subs: &[WebSubscriberEntry],
        ctrl_id: u64,
        web_cc: bool,
        ipad_cc: bool,
    ) -> bool {
        if let Some(ipad_key) = tid.strip_prefix("ipad:") {
            let target_lower = ipad_key.to_ascii_lowercase();
            return sessions.values().any(|sess| {
                Self::ipad_capture_client_cursor_enabled(sess, ipad_cc)
                    && Self::session_matches_ipad_key(sess, &target_lower)
            });
        }
        let Some(cap) = custom.get(tid) else {
            return false;
        };
        let force_vd = cap.owns_virtual_display || tid.starts_with("vd:") || tid == "independent";
        !Self::compute_web_capture_show_cursor(
            subs,
            Some(tid),
            ctrl_id,
            force_vd || !web_cc,
            force_vd,
        )
    }

    fn session_matches_ipad_key(sess: &crate::session::ClientSession, target_lower: &str) -> bool {
        sess.fingerprint
            .as_deref()
            .is_some_and(|fp| fp.eq_ignore_ascii_case(target_lower))
            || sess
                .handshake
                .as_ref()
                .is_some_and(|hs| hs.name.trim().eq_ignore_ascii_case(target_lower))
    }

    /// Whether `viewer_id` is currently viewing an `idis`-owned virtual display (standalone VD,
    /// independent web screen, or iPad extended display), which always uses server-rendered cursor.
    pub fn is_web_viewer_virtual_display_target(&self, viewer_id: u64) -> bool {
        let standalone = self.standalone_web_capture.lock().unwrap();
        let custom = self.custom_web_captures.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let subs = self.web_subscribers.lock().unwrap();
        let Some(entry) = subs.iter().find(|s| s.id == viewer_id) else {
            return false;
        };
        let Some(ref tid) = entry.target_screen else {
            if let Some(ref cap) = *standalone {
                return cap.owns_virtual_display;
            }
            let owner_id = self.web_follow_ipad_session_id.load(Ordering::Acquire);
            return sessions.values().any(|s| {
                (owner_id == 0 || s.id == owner_id)
                    && s.capture.as_ref().is_some_and(|c| c.owns_virtual_display)
            });
        };
        if let Some(ipad_key) = tid.strip_prefix("ipad:") {
            let target_lower = ipad_key.to_ascii_lowercase();
            return sessions.values().any(|s| {
                s.capture.as_ref().is_some_and(|c| c.owns_virtual_display)
                    && (s.fingerprint.as_deref().is_some_and(|fp| fp.eq_ignore_ascii_case(&target_lower))
                        || s.handshake.as_ref().is_some_and(|hs| hs.name.trim().eq_ignore_ascii_case(&target_lower)))
            });
        }
        tid.starts_with("vd:")
            || tid == "independent"
            || custom.get(tid).is_some_and(|c| c.owns_virtual_display)
    }

    /// Resolve the active `(CaptureHandle, (pixel_w, pixel_h))` currently viewed by `viewer_id`.
    /// Follows canonical lock order: `standalone_web_capture` -> `custom_web_captures` -> `sessions` -> `web_subscribers`.
    fn resolve_web_viewer_capture(
        &self,
        viewer_id: u64,
    ) -> Option<(crate::session::flow_control::SharedCaptureHandle, (u32, u32))> {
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

    fn can_viewer_inject_remote_input(&self, viewer_id: u64) -> bool {
        let watching_single_window = self
            .web_subscribers
            .lock()
            .ok()
            .is_some_and(|subs| {
                subs.iter()
                    .find(|s| s.id == viewer_id)
                    .is_some_and(|s| is_window_target_screen(s.target_screen.as_deref()))
            });
        !watching_single_window
            && self.is_web_viewer_controller(viewer_id)
            && !self.is_host_draw_active()
            && !self.is_low_power_web_paused()
            && !self.is_host_lock_paused_web()
            && !self.is_web_lock_disconnect_blocking()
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
        if !self.can_viewer_inject_remote_input(viewer_id) {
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
        self.maybe_record_click_ripple_from_input(viewer_id, kind, nx, ny);
        self.record_web_activity();
        Ok(true)
    }

    fn maybe_record_click_ripple_from_input(
        &self,
        viewer_id: u64,
        kind: &str,
        nx: Option<f64>,
        ny: Option<f64>,
    ) {
        if kind != "down" {
            return;
        }
        if let (Some(rx), Some(ry)) = (nx, ny) {
            if rx.is_finite() && ry.is_finite() {
                self.record_click_ripple_for_viewer(viewer_id, rx as f32, ry as f32);
            }
        }
    }

    /// Trigger the host OS Secure Attention Sequence (`Ctrl+Alt+Del`) from the active remote controller
    /// (used on Windows `LocalSystem` service hosts to wake the Winlogon lock-screen password prompt).
    pub fn send_host_sas(&self, viewer_id: u64) -> Result<bool> {
        if !self.can_viewer_inject_remote_input(viewer_id) {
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
        self.ensure_optional_screen_target_not_privacy_blocked(raw_target)?;
        let target = normalize_target_screen_id(raw_target);
        if let Some(ref tid) = target {
            self.ensure_screen_target_not_privacy_blocked(tid)?;
            let _ = self.resolve_browse_screen(tid)?;
        }
        let prev_annot_screen = self.viewer_effective_annotation_screen(viewer_id);
        let (found, prev_target, waker, revoked_ctrl) = {
            let mut subs = self.web_subscribers.lock().unwrap();
            self.ensure_optional_screen_target_not_privacy_blocked(target.as_deref())?;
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
        let _ = self.finish_viewer_annotation_on_screen(viewer_id, &prev_annot_screen);
        if revoked_ctrl {
            self.release_web_controller_stuck_mouse();
            self.bump_and_notify_annotation_config_change();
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
        // Always re-sync `show_cursor` on screen switch so per-viewer `prefer_client_cursor`
        // overrides never leave `showsCursor` desynced.
        self.sync_web_captures_show_cursor_inner(true, Some(viewer_id));
        self.stop_standalone_web_capture_if_no_viewers();
        self.sync_capture_pause_states();
        self.refresh_all_host_huds();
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

    pub(in crate::session) fn on_standalone_virtual_display_removed(&self, vd_id: u64) {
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
        let mut affected_viewer_ids = Vec::new();
        let mut revoke_ctrl = false;
        let active_ctrl = self.web_controller_id.load(Ordering::Acquire);
        {
            let mut subs = self.web_subscribers.lock().unwrap();
            subs.retain_mut(|s| {
                if s.target_screen.as_deref() == Some(key.as_str()) {
                    affected_viewer_ids.push(s.id);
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
        for vid in affected_viewer_ids {
            let _ = self.finish_viewer_annotation_on_screen(vid, &key);
        }
        if revoke_ctrl {
            self.revoke_web_controller("virtual_display_removed");
        }
        if need_default_standalone {
            let _ = self.ensure_standalone_web_capture();
        }
        self.sync_capture_pause_states();
        self.refresh_all_host_huds();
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

    fn kick_web_viewers_where(&self, mut should_kick: impl FnMut(&WebSubscriberEntry) -> bool) -> usize {
        let removed = {
            let mut subs = self.web_subscribers.lock().unwrap();
            let before = subs.len();
            subs.retain(|s| {
                if should_kick(s) {
                    s.kick();
                    false
                } else {
                    true
                }
            });
            before - subs.len()
        };
        if removed > 0 {
            self.stop_standalone_web_capture_if_no_viewers();
            self.refresh_all_host_huds();
        }
        removed
    }

    fn kick_web_viewers_collecting_fingerprints(
        &self,
        mut should_kick: impl FnMut(&WebSubscriberEntry) -> bool,
    ) -> Vec<String> {
        let (fps, kicked_any) = {
            let mut subs = self.web_subscribers.lock().unwrap();
            let before = subs.len();
            let mut out = Vec::new();
            let mut kept = Vec::with_capacity(subs.len());
            for s in subs.drain(..) {
                if should_kick(&s) {
                    if let Some(fp) = s.fingerprint.clone() {
                        out.push(fp);
                    }
                    s.kick();
                } else {
                    kept.push(s);
                }
            }
            *subs = kept;
            let kicked_any = subs.len() < before;
            (out, kicked_any)
        };
        self.stop_standalone_web_capture_if_no_viewers();
        if kicked_any {
            self.refresh_all_host_huds();
        }
        fps
    }

    pub fn kick_web_viewer(&self, id: u64) -> Option<Option<String>> {
        let mut kicked_fp = None;
        let removed = self.kick_web_viewers_where(|s| {
            if s.id == id {
                kicked_fp = Some(s.fingerprint.clone());
                true
            } else {
                false
            }
        });
        if removed > 0 { kicked_fp } else { None }
    }

    pub fn kick_web_viewers_by_tag(&self, tag: &str) -> usize {
        self.kick_web_viewers_where(|s| s.session_tag.as_deref() == Some(tag))
    }

    pub fn kick_web_viewers_by_fingerprint(&self, fingerprint: &str) -> usize {
        let Some(norm_fp) = crate::trust::normalize_fingerprint(fingerprint) else {
            return 0;
        };
        self.kick_web_viewers_where(|s| {
            s.fingerprint
                .as_deref()
                .is_some_and(|fp| fp.eq_ignore_ascii_case(&norm_fp))
        })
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
        self.kick_web_viewers_where(|s| kick_ids.contains(&s.id))
    }

    pub fn kick_external_web_viewers_with_fingerprints(&self) -> Vec<String> {
        self.kick_web_viewers_collecting_fingerprints(|s| !s.is_admin_pip)
    }

    pub fn kick_external_web_viewers(&self) -> usize {
        self.kick_web_viewers_where(|s| !s.is_admin_pip)
    }

    pub fn kick_regular_web_viewers(&self) -> usize {
        self.kick_web_viewers_where(|s| !s.is_preview_only && !s.is_admin_pip)
    }

    pub fn kick_all_web_viewers_with_fingerprints(&self) -> Vec<String> {
        self.kick_web_viewers_collecting_fingerprints(|_| true)
    }

    pub fn kick_all_web_viewers(&self) -> usize {
        self.kick_web_viewers_where(|_| true)
    }

}
