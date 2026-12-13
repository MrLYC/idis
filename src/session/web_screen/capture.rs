use super::{is_window_target_screen, normalize_target_screen_id, ScreenTarget};
use crate::abr::{AbrController, AbrStatusSnapshot, AbrTargets, AbrWindowSample};
use crate::config::{CaptureMode, WebScreenMode};
use crate::platform::{
    bounded_frame_channel, clamp_pixel_dimensions, latest_frame_channel, CaptureParams,
    RecvFrameError,
};
use crate::session::flow_control::{
    broadcast_to_web_subscribers_tagged, send_frame_to_web_subscribers_for_target,
    stable_display_serial, ActiveCapture, StreamTelemetry, WebStreamSubscription,
    WebSubscriberEntry,
};
use crate::session::SessionRegistry;
use anyhow::{anyhow, Result};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{info, warn};

impl SessionRegistry {
    pub(in crate::session) fn stop_standalone_web_capture_if_no_viewers(&self) {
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

    pub(in crate::session) fn ensure_custom_web_capture(&self, screen_id: &str) -> Result<()> {
        let _mode_guard = self.web_mode_lock.lock().unwrap();
        if self.is_web_lock_disconnect_blocking()
            || self.web_lock_disconnecting.load(Ordering::Acquire)
            || self.is_host_lock_paused_web()
            || self.is_low_power_web_paused()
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
        let is_standalone_vd = screen_id.starts_with("vd:");
        let initial_show_cursor = is_window_target_screen(Some(screen_id))
            || is_standalone_vd
            || !self.is_web_client_cursor()
            || self.web_subscribers.lock().unwrap().iter().any(|s| {
                s.target_screen.as_deref() == Some(screen_id)
                    && (s.is_admin_pip || s.is_preview_only || s.is_video_pip.load(Ordering::Acquire))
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
        if self.is_low_power_web_paused() {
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
            cursor_wake: None,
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
                && !self.is_low_power_web_paused()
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

    pub(in crate::session) fn ensure_standalone_web_capture(&self) -> Result<()> {
        let _mode_guard = self.web_mode_lock.lock().unwrap();
        self.ensure_standalone_web_capture_locked()
    }

    pub(super) fn ensure_standalone_web_capture_locked(&self) -> Result<()> {
        // Check under consistent lock order (`standalone_web_capture` -> `sessions` -> `web_subscribers`)
        // then RELEASE all locks BEFORE calling blocking `backend.start_capture()` (outer `web_mode_lock`
        // already serializes standalone capture startup).
        if self.is_web_lock_disconnect_blocking()
            || self.web_lock_disconnecting.load(Ordering::Acquire)
            || self.is_host_lock_paused_web()
            || self.is_low_power_web_paused()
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
                if let Some(resolved) = crate::session::window_routing::resolve_screen_target_from_parts(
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
                    && (s.is_admin_pip || s.is_preview_only || s.is_video_pip.load(Ordering::Acquire))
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
        if self.is_low_power_web_paused() {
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
                        web_abr_acc_v.reset();
                        abr_win_start = now;
                        continue;
                    }
                    let cur_gen = video_gen_v.load(Ordering::Acquire);
                    let cur_vs = video_v.lock().unwrap().clone();
                    let base_edge = Self::effective_web_max_pixel_edge(&cur_vs);
                    let (sent, drops, sum_ms, max_ms) = web_abr_acc_v.take_snapshot();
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
            cursor_wake: None,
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
                && !self.is_low_power_web_paused()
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

    pub(in crate::session) fn stop_standalone_web_capture_if_following_ipad(&self) {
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
    pub(in crate::session) fn resume_custom_web_captures_if_needed(&self) {
        let can_capture_while_locked =
            !cfg!(target_os = "windows") || self.backend.capabilities().secure_desktop_capture;
        if self.is_host_lock_paused_web()
            || self.is_web_lock_disconnect_blocking()
            || self.is_low_power_web_paused()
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
            if self.is_low_power_web_paused() {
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
            let mut used_colors: Vec<&str> = subs
                .iter()
                .filter(|s| !s.is_admin_pip)
                .map(|s| s.annotation_color.as_str())
                .collect();
            for s in map.values().filter(|s| s.authorized) {
                used_colors.push(s.annotation_color.as_str());
            }
            let annotation_color =
                crate::session::annotation::pick_unique_viewer_color(&used_colors, sub_id)
                    .to_string();
            let fp_for_auto_ctrl = fingerprint.clone();
            subs.push(WebSubscriberEntry {
                id: sub_id,
                peer,
                session_tag,
                fingerprint,
                label,
                annotation_color,
                is_admin,
                is_preview_only,
                is_admin_pip: effective_admin_pip,
                is_video_pip: Arc::new(AtomicBool::new(false)),
                prefer_client_cursor: Arc::new(AtomicBool::new(false)),
                target_screen: target_screen.clone(),
                screen_epoch: screen_epoch.clone(),
                connected_at: Instant::now(),
                connected_at_unix: crate::session::unix_now_secs(),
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
        // Always re-sync `show_cursor` on viewer join so per-viewer `prefer_client_cursor`
        // overrides and Admin preview / PiP attachments never leave `showsCursor` stuck at false.
        // Exclude `sub_id` from waker notification so its initial `recv_timeout` never returns early.
        self.sync_web_captures_show_cursor_inner(is_admin_pip, Some(sub_id));
        // Auto-grant remote control when a pinned trusted Web device (`auto_web_control = true`)
        // connects and no other controller holds the lease (or it replaced its own stale session).
        if !is_preview_only
            && self.is_web_viewer_auto_control_pinned(sub_id)
            && !self.is_low_power_web_paused()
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
