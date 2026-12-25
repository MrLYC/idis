use super::flow_control::{
    extract_sps_hex, send_frame_to_web_subscribers_for_target,
    send_frame_to_web_subscribers_tagged, stable_display_serial, ActiveCapture,
    SharedCaptureHandle, StreamTelemetry, WebSubscriberEntry,
};
use super::{
    CachedWebFrameSlot, CaptureErrorNotice, ClientSession, CustomWebLastFramesMap, FlowControl,
    SessionRegistry, VideoSettings,
};
use crate::abr::{
    tier_spec, AbrController, AbrStatusSnapshot, AbrTargets, AbrWindowSample, InFlightController,
};
use crate::config::WebScreenMode;
use crate::platform::{
    clamp_pixel_dimensions, CaptureParams, CursorState, EncodedFrame, FrameReceiver, FrameWaker,
    RecvFrameError,
};
use crate::protocol::messages::{
    build_cursor_image_packet, build_cursor_position_packet, build_cursor_visible_packet,
    build_udp_cursor_position_packet, decode_input_event, describe_archived_bplist,
    ClientHandshake, InputEvent,
};
use crate::protocol::video::{build_video_header, COMPRESSION_H264};
use crate::transport::{SendReadiness, SharedFrameWriter};
use crate::trust::TrustStore;
use crate::user_config::{
    EdgeGestureSlot, EdgeGesturesConfig, GestureAction, LowPowerConfig, PollingConfigSection,
};
use anyhow::{anyhow, Result};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

impl SessionRegistry {
    pub fn attach_data_channel(&self, key: &str, data_writer: SharedFrameWriter) -> Result<(u64, u64)> {
        self.attach_data_channel_checked(key, None, data_writer)
    }

    /// Checked variant validating optional `expected_session_id` (USB race guard) and session
    /// authorization before attaching the Data channel.
    pub fn attach_data_channel_checked(
        &self,
        key: &str,
        expected_session_id: Option<u64>,
        data_writer: SharedFrameWriter,
    ) -> Result<(u64, u64)> {
        self.attach_data_channel_inner(key, expected_session_id, data_writer, true)
    }

    /// Assign (or clear) a live target screen for a connected iPad session:
    /// - `None` / `"default"`: follow global `ipad_screen_mode`
    /// - `"extend"`: force independent virtual extended display (macOS)
    /// - `"main"` / `"vd:<id>"` / `"display:<id>"` / `"independent"` / `"ipad:<fp>"`: mirror that display live
    pub fn set_ipad_session_target_screen(
        &self,
        key: &str,
        raw_screen: Option<&str>,
    ) -> Result<Option<String>> {
        self.ensure_optional_screen_target_not_privacy_blocked(raw_screen)?;
        let normalized = normalize_ipad_target_screen(raw_screen);
        let own_extend_display_id = self.own_extend_display_id(key);
        if let Some(ref sid) = normalized {
            self.validate_ipad_target_screen(key, sid, own_extend_display_id)?;
        }
        let (prev_target_screen, restart_info) = {
            let mut map = self.sessions.lock().unwrap();
            let sess = map
                .get_mut(key)
                .ok_or_else(|| anyhow!("未找到对应的远程设备会话（{key}）"))?;
            if sess.target_screen == normalized
                && (sess.capture.is_some() || sess.data_writer.is_none())
            {
                return Ok(normalized);
            }
            let prev_target = sess.target_screen.clone();
            sess.target_screen = normalized.clone();
            let restart = if sess.authorized {
                sess.data_writer.clone().map(|dw| (sess.id, dw))
            } else {
                None
            };
            (prev_target, restart)
        };
        if let Some((sid, dw)) = restart_info {
            if let Err(e) = self.attach_data_channel_inner(key, Some(sid), dw.clone(), false) {
                self.rollback_failed_target_screen_switch(
                    key,
                    sid,
                    dw,
                    &normalized,
                    prev_target_screen,
                );
                return Err(e);
            }
        }
        info!("iPad session [{key}] target screen updated -> {:?}", normalized);
        self.notify_auto_screenshot_wake();
        self.record_external_activity();
        Ok(normalized)
    }

    fn own_extend_display_id(&self, key: &str) -> Option<u32> {
        let hdl_opt = self.sessions.lock().ok().and_then(|map| {
            map.get(key).and_then(|s| {
                s.capture
                    .as_ref()
                    .filter(|c| c.owns_virtual_display)
                    .map(|c| c.handle.clone())
            })
        });
        hdl_opt.and_then(|hdl| hdl.lock().ok().and_then(|g| g.display_id()))
    }

    fn validate_ipad_target_screen(
        &self,
        key: &str,
        sid: &str,
        own_extend_display_id: Option<u32>,
    ) -> Result<()> {
        self.ensure_screen_target_not_privacy_blocked(sid)?;
        if let Some(target_ipad) = sid.strip_prefix("ipad:") {
            self.validate_ipad_mirror_source(key, target_ipad.trim())?;
        }
        if sid.eq_ignore_ascii_case("extend") {
            if !self.backend.supports_virtual_display() {
                return Err(anyhow!("当前平台不支持独立虚拟扩展屏，仅支持镜像屏幕"));
            }
            return Ok(());
        }
        let Some(resolved) = super::window_routing::resolve_screen_target_from_parts(
            sid,
            &self.backend,
            &self.sessions,
            &self.standalone_virtual_displays,
            &self.standalone_web_capture,
            &self.custom_web_captures,
        ) else {
            return Err(anyhow!("目标屏幕「{sid}」不存在或未处于活跃状态"));
        };
        if own_extend_display_id
            .is_some_and(|own_did| own_did != 0 && own_did == resolved.display_id)
        {
            return Err(anyhow!("不能将 iPad 镜像到它自身的屏幕"));
        }
        Ok(())
    }

    fn validate_ipad_mirror_source(&self, key: &str, target_clean: &str) -> Result<()> {
        let Ok(map) = self.sessions.lock() else {
            return Ok(());
        };
        if let Some(sess) = map.get(key) {
            if session_matches_ipad_target(key, sess, target_clean, true) {
                return Err(anyhow!("不能将 iPad 镜像到它自身的屏幕"));
            }
        }
        // Reject mirroring another iPad that does not own an independent virtual display
        // (prevents cycles and mirror-of-mirror chains across all platforms).
        let target_is_mirror = map.iter().find_map(|(k, s)| {
            if s.capture.is_some() && session_matches_ipad_target(k, s, target_clean, false) {
                Some(
                    s.capture
                        .as_ref()
                        .is_some_and(|c| !c.owns_virtual_display),
                )
            } else {
                None
            }
        });
        if target_is_mirror == Some(true) {
            return Err(anyhow!("目标 iPad 当前处于镜像模式，无法被二次镜像"));
        }
        Ok(())
    }

    fn rollback_failed_target_screen_switch(
        &self,
        key: &str,
        sid: u64,
        dw: SharedFrameWriter,
        normalized: &Option<String>,
        prev_target_screen: Option<String>,
    ) {
        let should_restore = {
            let mut map = self.sessions.lock().unwrap();
            if let Some(sess) = map.get_mut(key).filter(|s| s.id == sid) {
                if sess.target_screen == *normalized {
                    sess.target_screen = prev_target_screen;
                    sess.capture.is_none()
                } else {
                    false
                }
            } else {
                false
            }
        };
        // Re-attach previous capture so the iPad is never left frozen on an open socket;
        // if fallback capture also fails, close the socket so the iPad cleanly reconnects.
        if should_restore
            && self
                .attach_data_channel_inner(key, Some(sid), dw, false)
                .is_err()
        {
            let failed_dw = {
                let mut map = self.sessions.lock().unwrap();
                map.get_mut(key)
                    .filter(|s| s.id == sid && s.capture.is_none())
                    .and_then(|s| {
                        s.data_detached_at = Some(Instant::now());
                        s.data_writer.take()
                    })
            };
            if let Some(close_dw) = failed_dw {
                close_dw.close();
            }
        }
    }

    pub(super) fn restart_default_following_ipad_captures(&self) {
        let targets: Vec<(String, u64, SharedFrameWriter)> = {
            let map = self.sessions.lock().unwrap();
            map.iter()
                .filter_map(|(k, s)| {
                    if !s.authorized || s.target_screen.is_some() {
                        return None;
                    }
                    Some((k.clone(), s.id, s.data_writer.clone()?))
                })
                .collect()
        };
        for (key, sid, dw) in targets {
            if let Err(e) = self.attach_data_channel_inner(&key, Some(sid), dw, false) {
                warn!("[{key}] Live mirror target switch failed: {e:#}");
            }
        }
    }

    fn resolve_ipad_capture_target(
        &self,
        target_screen: Option<&str>,
    ) -> (crate::config::CaptureMode, u32) {
        if let Some(sid) = target_screen {
            if sid.eq_ignore_ascii_case("extend") {
                return (crate::config::CaptureMode::Extend, self.config.display_id);
            }
            if let Some(resolved) = super::window_routing::resolve_screen_target_from_parts(
                sid,
                &self.backend,
                &self.sessions,
                &self.standalone_virtual_displays,
                &self.standalone_web_capture,
                &self.custom_web_captures,
            ) {
                return (crate::config::CaptureMode::Mirror, resolved.display_id);
            }
        }
        let eff_mode = self.effective_ipad_capture_mode();
        if eff_mode == crate::config::CaptureMode::Main {
            let mirror_sid = self.ipad_mirror_screen();
            if !mirror_sid.is_empty() && mirror_sid != "main" {
                if let Some(resolved) = super::window_routing::resolve_screen_target_from_parts(
                    &mirror_sid,
                    &self.backend,
                    &self.sessions,
                    &self.standalone_virtual_displays,
                    &self.standalone_web_capture,
                    &self.custom_web_captures,
                ) {
                    return (crate::config::CaptureMode::Mirror, resolved.display_id);
                }
            }
        }
        (eff_mode, self.config.display_id)
    }

    fn attach_data_channel_inner(
        &self,
        key: &str,
        expected_session_id: Option<u64>,
        data_writer: SharedFrameWriter,
        close_prev_writer: bool,
    ) -> Result<(u64, u64)> {
        let capture_gen = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let mut prep = self.prepare_data_channel_attachment(
            key,
            expected_session_id,
            &data_writer,
            close_prev_writer,
            capture_gen,
        )?;
        self.teardown_previous_attachment(key, &mut prep);
        let (started, frame_rx) =
            self.start_ipad_capture_backend(key, &prep, capture_gen, close_prev_writer)?;
        let stream_thread = self.spawn_ipad_stream_thread(
            key,
            &prep,
            &started,
            &data_writer,
            frame_rx,
            capture_gen,
        );
        let cursor_thread = self.spawn_ipad_cursor_thread(key, &prep, &started);
        self.install_active_capture(
            key,
            InstallCaptureParams {
                session_id: prep.session_id,
                capture_gen,
                close_prev_writer,
                data_writer,
                initial_show_cursor: started.initial_show_cursor,
                frame_waker: started.frame_waker,
                active: ActiveCapture {
                    id: started.cap_id,
                    handle: started.shared_handle,
                    owns_virtual_display: started.owns_virtual_display,
                    stop_flag: started.stop_flag,
                    actual_size: started.actual_size,
                    frame_seq: started.frame_seq,
                    abr_status: started.abr_status,
                    telemetry: started.telemetry,
                    stream_thread: Some(stream_thread),
                    cursor_thread,
                    cursor_wake: Some(self.client_cursor_wake.clone()),
                },
            },
        )?;
        Ok((prep.session_id, prep.transport_data_gen))
    }

    fn prepare_data_channel_attachment(
        &self,
        key: &str,
        expected_session_id: Option<u64>,
        data_writer: &SharedFrameWriter,
        close_prev_writer: bool,
        capture_gen: u64,
    ) -> Result<PreparedAttachment> {
        let mut map = self.sessions.lock().unwrap();
        let sess = map
            .get_mut(key)
            .ok_or_else(|| anyhow!("data channel arrived for unknown client {key}"))?;
        if let Some(eid) = expected_session_id {
            if sess.id != eid {
                return Err(anyhow!(
                    "data channel rejected: session_id mismatch for {key} (expected {eid}, current {})",
                    sess.id
                ));
            }
        }
        if !sess.authorized {
            return Err(anyhow!("data channel rejected: session {key} not authorized"));
        }
        let hs = sess
            .handshake
            .clone()
            .ok_or_else(|| anyhow!("data channel arrived before Handshake for {key}"))?;
        let prev_capture = sess.capture.take();
        let prev_dw = if close_prev_writer {
            sess.data_generation = capture_gen;
            sess.data_writer.replace(data_writer.clone())
        } else {
            None
        };
        let prev_stuck_mouse = sess.mouse_left_down.take();
        sess.suppress_right_click_tail = false;
        sess.capture_generation = capture_gen;
        sess.flow.reset_in_flight();
        sess.stream_paused.store(false, Ordering::Release);
        sess.data_detached_at = None;
        sess.last_activity = Instant::now();
        Ok(PreparedAttachment {
            session_id: sess.id,
            transport_data_gen: sess.data_generation,
            hs,
            fingerprint: sess.fingerprint.clone(),
            target_screen: sess.target_screen.clone(),
            tel_writer: sess.telemetry_writer.clone(),
            flow: sess.flow.clone(),
            is_usb: sess.is_usb,
            udp_cursor_enabled: sess.udp_cursor_enabled.clone(),
            stream_paused: sess.stream_paused.clone(),
            prev_capture,
            prev_dw,
            prev_stuck_mouse,
        })
    }

    fn teardown_previous_attachment(&self, key: &str, prep: &mut PreparedAttachment) {
        // Close old socket FIRST (lock-free shutdown), release any stuck mouse button, join old
        // capture threads, and release FollowIpad ownership before starting the replacement capture.
        if let Some(old_dw) = prep.prev_dw.take() {
            old_dw.close();
        }
        if let Some(mut prev) = prep.prev_capture.take() {
            // Reset any OTHER iPads mirroring this iPad BEFORE destroying its virtual display.
            let self_aliases = ClientSession::build_ipad_aliases(
                key,
                prep.fingerprint.as_deref(),
                Some(prep.hs.name.as_str()),
            );
            self.reset_ipad_sessions_targeting(&self_aliases);
            Self::release_stuck_mouse_handle(&prev.handle, prep.prev_stuck_mouse.take());
            prev.shutdown();
            if self
                .web_follow_ipad_session_id
                .compare_exchange(prep.session_id, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if self.web_screen_mode() == WebScreenMode::FollowIpad {
                    self.bump_web_source_epoch();
                }
                if let Ok(mut lf) = self.last_ipad_web_frame.lock() {
                    *lf = None;
                }
            }
        }
        // Cancel any pending follow-iPad standalone Web fallback grace timer and stop standalone Web
        // capture before starting the iPad capture so both pipelines never interleave frames.
        if let Ok(mut g) = self.standalone_web_resume_after.lock() {
            *g = None;
        }
        self.stop_standalone_web_capture_if_following_ipad();
    }

    fn start_ipad_capture_backend(
        &self,
        key: &str,
        prep: &PreparedAttachment,
        capture_gen: u64,
        close_prev_writer: bool,
    ) -> Result<(StartedCapture, FrameReceiver)> {
        let vs = self.effective_video_for_fingerprint(prep.fingerprint.as_deref());
        if !self.is_low_power_video_overridden() {
            if let Some(dev) = prep
                .fingerprint
                .as_deref()
                .and_then(|fp| self.trust_store.get_device(fp))
            {
                if !dev.prefs.is_empty() {
                    info!(
                        "[{key}] Applied per-device saved preferences for {} ({}x{}, {}fps, {}Mbps, {}x HiDPI)",
                        dev.fingerprint, vs.width, vs.height, vs.fps, vs.bitrate_mbps, vs.hidpi
                    );
                }
            }
        }
        let eff_hidpi = if self.backend.supports_hidpi() {
            vs.hidpi
        } else {
            1
        };
        let (w, h) =
            Self::resolve_dimensions_for_settings(&prep.hs, &vs, self.backend.supports_hidpi());
        let eff_edge = Self::effective_ipad_max_pixel_edge(&prep.hs, &vs);
        let fps = vs.fps.max(1);
        let (eff_capture_mode, eff_display_id) =
            self.resolve_ipad_capture_target(prep.target_screen.as_deref());
        info!(
            "[{key}] Starting capture ({:?}, display_id={eff_display_id}) at {w}x{h} @ {fps}fps, {}Mbps H.264 (hidpi={}x, integer_scale={}, max_edge={eff_edge}px, proto v{}, max_in_flight={})",
            eff_capture_mode,
            vs.bitrate_mbps,
            eff_hidpi,
            vs.integer_scale,
            prep.hs.data_protocol_version,
            if self.is_auto_max_in_flight() {
                "auto".to_string()
            } else {
                self.max_in_flight().to_string()
            }
        );

        let owns_virtual_display = eff_capture_mode == crate::config::CaptureMode::Extend
            && self.backend.supports_virtual_display();
        let initial_show_cursor = owns_virtual_display || !self.is_client_cursor();
        let initial_start_paused = self.is_host_lock_paused_ipad()
            || (cfg!(target_os = "windows")
                && self.is_host_screen_locked()
                && !self.backend.capabilities().secure_desktop_capture);
        let serial_seed = if !prep.hs.uid.is_empty() {
            &prep.hs.uid
        } else {
            &prep.hs.name
        };
        let (mut cap_handle, frame_rx) = match self.backend.start_capture(&CaptureParams {
            mode: eff_capture_mode,
            display_id: eff_display_id,
            window_id: 0,
            capture_rect: self.config.capture_rect,
            width: w,
            height: h,
            hidpi: eff_hidpi,
            max_pixel_edge: eff_edge,
            fps,
            bitrate_mbps: vs.bitrate_mbps,
            all_intra: self.config.all_intra,
            start_paused: initial_start_paused,
            encoder: self.config.encoder.clone(),
            ffmpeg_path: self.ffmpeg_path(),
            show_cursor: initial_show_cursor,
            client_name: prep.hs.name.clone(),
            display_serial: stable_display_serial(serial_seed),
        }) {
            Ok(v) => {
                self.clear_capture_error();
                v
            }
            Err(e) => {
                self.handle_capture_start_failure(
                    key,
                    prep.session_id,
                    capture_gen,
                    close_prev_writer,
                    &e,
                );
                return Err(e);
            }
        };
        let lp_flags = self.capture_low_power_flags();
        if lp_flags != 0 {
            let _ = cap_handle.set_low_power_flags(lp_flags);
        }
        let initial_backend_label = cap_handle.backend_label();
        let frame_waker = frame_rx.waker();
        let cap_id = self.next_capture_id.fetch_add(1, Ordering::Relaxed);
        let shared_handle = Arc::new(Mutex::new(cap_handle));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let init_pix = clamp_pixel_dimensions(w * eff_hidpi.max(1), h * eff_hidpi.max(1), eff_edge);
        let actual_size = Arc::new(Mutex::new(init_pix));
        let frame_seq = Arc::new(AtomicU64::new(0));
        let telemetry = Arc::new(StreamTelemetry::default());
        if let Ok(mut b) = telemetry.backend_label.lock() {
            *b = initial_backend_label;
        }
        let supports_live_abr = self.backend.capabilities().live_abr_quality;
        let abr_status = Arc::new(Mutex::new(AbrStatusSnapshot {
            enabled: supports_live_abr && vs.adaptive_quality,
            tier: 0,
            scale_pct: 100,
            target_fps: fps,
            target_bitrate_mbps: vs.bitrate_mbps,
            rtt_ms: None,
            unfocused_fps_halved: false,
        }));
        Ok((
            StartedCapture {
                cap_id,
                shared_handle,
                owns_virtual_display,
                stop_flag,
                actual_size,
                frame_seq,
                abr_status,
                telemetry,
                frame_waker,
                initial_show_cursor,
                supports_live_abr,
            },
            frame_rx,
        ))
    }

    fn handle_capture_start_failure(
        &self,
        key: &str,
        session_id: u64,
        capture_gen: u64,
        close_prev_writer: bool,
        e: &anyhow::Error,
    ) {
        self.record_capture_error("ipad", e);
        let err_msg = format!("{e:#}");
        crate::log_events::emit(crate::log_events::LogEvent::DisplayCaptureStartFailed {
            session: crate::log_events::Sensitive(key),
            err: crate::log_events::Scrubbed(&err_msg),
        });
        // Clear & close the stored data_writer ONLY for new socket attachments (not live screen switches)
        // so a failed live screen switch never kills the healthy iPad TCP/USB socket.
        if close_prev_writer {
            let failed_dw = {
                let mut map = self.sessions.lock().unwrap();
                map.get_mut(key)
                    .filter(|s| s.id == session_id && s.capture_generation == capture_gen)
                    .and_then(|s| {
                        s.data_detached_at = Some(Instant::now());
                        s.data_writer.take()
                    })
            };
            if let Some(dw) = failed_dw {
                dw.close();
            }
        }
        self.resume_standalone_web_capture_if_needed();
        self.sync_capture_pause_states();
    }

    fn spawn_ipad_stream_thread(
        &self,
        key: &str,
        prep: &PreparedAttachment,
        started: &StartedCapture,
        data_writer: &SharedFrameWriter,
        frame_rx: FrameReceiver,
        capture_gen: u64,
    ) -> thread::JoinHandle<()> {
        let my_ipad_screen_id = format!(
            "ipad:{}",
            prep.fingerprint
                .as_deref()
                .map(|fp| fp.to_ascii_lowercase())
                .unwrap_or_else(|| prep.hs.name.trim().to_string())
        );
        let cfg = IpadStreamConfig {
            key: key.to_string(),
            session_id: prep.session_id,
            capture_gen,
            proto_ver: prep.hs.data_protocol_version,
            is_usb: prep.is_usb,
            all_intra: self.config.all_intra,
            supports_live_abr: started.supports_live_abr,
            my_ipad_screen_id,
            fingerprint: prep.fingerprint.clone(),
            hs: prep.hs.clone(),
            stop: started.stop_flag.clone(),
            dw: data_writer.clone(),
            flow: prep.flow.clone(),
            hdl: started.shared_handle.clone(),
            frame_rx,
            paused: prep.stream_paused.clone(),
            host_lock_paused_ipad: self.host_lock_paused_ipad.clone(),
            host_lock_paused_web: self.host_lock_paused_web.clone(),
            web_lock_disconnecting: self.web_lock_disconnecting.clone(),
            web_subs: self.web_subscribers.clone(),
            last_ipad_web_frame: self.last_ipad_web_frame.clone(),
            custom_web_last_frames: self.custom_web_last_frames.clone(),
            web_screen_mode: self.web_screen_mode.clone(),
            web_follow_sid: self.web_follow_ipad_session_id.clone(),
            web_source_epoch: self.web_source_epoch.clone(),
            sessions: self.sessions.clone(),
            actual_size: started.actual_size.clone(),
            frame_seq: started.frame_seq.clone(),
            auto_shot: self.auto_screenshot.clone(),
            telemetry: started.telemetry.clone(),
            last_capture_err: self.last_capture_error.clone(),
            abr_status: started.abr_status.clone(),
            video: self.video.clone(),
            video_gen: self.ipad_video_settings_gen.clone(),
            trust_store: self.trust_store.clone(),
            low_power: self.low_power.clone(),
            auto_mif: self.auto_max_in_flight.clone(),
            wifi_send_timeout_secs: self.wifi_send_timeout_secs.clone(),
        };
        // Video frame streaming thread with ACK backpressure, Web viewer fan-out, tiered ABR,
        // and optional cursor-focus half-FPS power saving.
        thread::spawn(move || IpadStreamLoop::new(cfg).run())
    }

    fn spawn_ipad_cursor_thread(
        &self,
        key: &str,
        prep: &PreparedAttachment,
        started: &StartedCapture,
    ) -> Option<thread::JoinHandle<()>> {
        // Cursor handling (hot-toggleable at runtime via Web Admin `client_cursor`):
        // - `client_cursor == false` (default): OS cursor is composited directly into video frames;
        //   cursor thread stays idle (0 cursor polling) and hides any client-side overlay on iPad.
        // - `client_cursor == true`: 120Hz (8ms) ultra-low-latency cursor updates using the 9-byte
        //   native UDP cursor channel on Wi-Fi (when `udp_port > 0` and not disabled) or Telemetry
        //   fallback, throttling cursor PNG polling to ~8Hz so touch input never contends on locks.
        if !prep.hs.supports_telemetry_cursor && (prep.is_usb || prep.hs.udp_port == 0) {
            return None;
        }
        let udp_target = if !prep.is_usb && prep.hs.udp_port > 0 {
            key.parse::<IpAddr>()
                .ok()
                .map(|ip| SocketAddr::new(ip, prep.hs.udp_port))
        } else {
            None
        };
        let udp_sock = udp_target.and_then(|addr| {
            let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            UdpSocket::bind(bind_addr).ok().map(|s| (s, addr))
        });
        if udp_sock.is_none() {
            prep.udp_cursor_enabled.store(false, Ordering::Release);
        }
        let cfg = IpadCursorConfig {
            key: key.to_string(),
            is_usb: prep.is_usb,
            supports_tel_cursor: prep.hs.supports_telemetry_cursor,
            udp_sock,
            stop: started.stop_flag.clone(),
            hdl: started.shared_handle.clone(),
            tw: prep.tel_writer.clone(),
            udp_flag: prep.udp_cursor_enabled.clone(),
            paused: prep.stream_paused.clone(),
            host_lock_paused: self.host_lock_paused_ipad.clone(),
            client_cursor: self.client_cursor.clone(),
            cursor_wake: self.client_cursor_wake.clone(),
            polling: self.polling.clone(),
            low_power: self.low_power.clone(),
            low_power_policy: self.low_power_policy.clone(),
            size: started.actual_size.clone(),
            flow: prep.flow.clone(),
        };
        Some(thread::spawn(move || IpadCursorLoop::new(cfg).run()))
    }

    fn install_active_capture(&self, key: &str, params: InstallCaptureParams) -> Result<()> {
        let mut active = Some(params.active);
        let displaced = {
            let mut map = self.sessions.lock().unwrap();
            if let Some(sess) = map.get_mut(key) {
                if sess.id == params.session_id && sess.capture_generation == params.capture_gen {
                    sess.flow
                        .set_waker_for_gen(params.capture_gen, params.frame_waker);
                    std::mem::replace(&mut sess.capture, active.take())
                } else {
                    None
                }
            } else {
                None
            }
        };
        // Always shut down any displaced or orphaned ActiveCapture OUTSIDE `sessions` lock!
        if let Some(mut prev) = displaced {
            prev.shutdown();
        }
        if let Some(mut orphan) = active {
            if params.close_prev_writer {
                params.data_writer.close();
            }
            orphan.shutdown();
            self.schedule_standalone_web_resume_after(Duration::from_secs(6));
            return Err(anyhow!(
                "data channel attachment superseded or closed during start_capture"
            ));
        }
        // Re-sync OS cursor visibility in case `client_cursor` was toggled during blocking `start_capture()` (P2-B3).
        // Virtual displays always composite the host cursor to prevent dual-cursor conflicts.
        let want_show_cursor = params.initial_show_cursor || !self.is_client_cursor();
        if want_show_cursor != params.initial_show_cursor {
            let hdl_opt = self
                .sessions
                .lock()
                .unwrap()
                .get(key)
                .filter(|s| s.id == params.session_id && s.capture_generation == params.capture_gen)
                .and_then(|s| s.capture.as_ref().map(|c| c.handle.clone()));
            if let Some(hdl) = hdl_opt {
                if let Ok(mut g) = hdl.lock() {
                    let _ = g.set_show_cursor(want_show_cursor);
                }
            }
        }
        // Re-stop standalone Web capture in follow-iPad mode in case a Web viewer subscribed during `start_capture()`.
        self.stop_standalone_web_capture_if_following_ipad();
        // Immediately sync hardware capture pause state in case host lock or stream pause is already active.
        self.sync_capture_pause_states();
        // Wake main thread so macOS immediately pumps CoreGraphics display reconfiguration notifications.
        self.notify_lifecycle_wakeup();
        Ok(())
    }

    /// Synthesize a safety `MouseUp` outside `self.sessions` lock so an abrupt disconnect,
    /// screen lock, or view-only switch mid-drag never leaves the host left mouse button stuck.
    pub(super) fn release_stuck_mouse_handle(
        handle: &super::flow_control::SharedCaptureHandle,
        pos: Option<(f64, f64)>,
    ) {
        if let Some((x, y)) = pos {
            if let Ok(g) = handle.lock() {
                let _ = g.inject_input(&crate::protocol::messages::InputEvent::MouseUp {
                    x,
                    y,
                    double_click: false,
                });
            }
        }
    }

    /// Release any held left mouse buttons across all active iPad sessions (used when toggling
    /// view-only or pausing iPad input on host screen lock).
    pub(super) fn release_all_stuck_mouse_buttons(&self) {
        let pending: Vec<(super::flow_control::SharedCaptureHandle, (f64, f64))> = {
            let mut map = self.sessions.lock().unwrap();
            let mut out = Vec::new();
            for sess in map.values_mut() {
                sess.suppress_right_click_tail = false;
                sess.edge_gesture.reset();
                if let Some(pos) = sess.mouse_left_down.take() {
                    if let Some(ref cap) = sess.capture {
                        out.push((cap.handle.clone(), pos));
                    }
                }
            }
            out
        };
        for (hdl, pos) in pending {
            Self::release_stuck_mouse_handle(&hdl, Some(pos));
        }
        self.backend.restore_sidecar_cursor();
    }

    /// Detach a session's Data channel & capture only if both `session_id` and `data_generation`
    /// still match (preserves healthy Telemetry so legacy iDisplay can reopen Data on resume/blip).
    pub fn close_data_attachment_if_match(&self, key: &str, session_id: u64, data_gen: u64) {
        let (cap_opt, dw_opt, stuck_mouse, mirror_aliases) = {
            let mut map = self.sessions.lock().unwrap();
            if let Some(sess) = map
                .get_mut(key)
                .filter(|s| s.id == session_id && s.data_generation == data_gen)
            {
                sess.data_detached_at = Some(Instant::now());
                sess.suppress_right_click_tail = false;
                sess.edge_gesture.reset();
                let aliases = sess.ipad_aliases(key);
                (
                    sess.capture.take(),
                    sess.data_writer.take(),
                    sess.mouse_left_down.take(),
                    aliases,
                )
            } else {
                (None, None, None, Vec::new())
            }
        };
        let detached = cap_opt.is_some() || dw_opt.is_some();
        if detached {
            self.record_external_activity();
            self.reset_ipad_sessions_targeting(&mirror_aliases);
        }
        // Close socket and release any stuck mouse button + join capture/writer threads BEFORE
        // releasing `web_follow_ipad_session_id`, bumping `web_source_epoch`, and clearing
        // `last_ipad_web_frame` so the dying iPad thread can NEVER re-claim ownership or poison
        // the cache under the new epoch (Iter-8 P1-B2).
        if let Some(dw) = dw_opt {
            dw.close();
        }
        if let Some(mut cap) = cap_opt {
            Self::release_stuck_mouse_handle(&cap.handle, stuck_mouse);
            cap.shutdown();
        }
        let mut was_follow_owner = false;
        if detached {
            if self
                .web_follow_ipad_session_id
                .compare_exchange(session_id, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                was_follow_owner = true;
                if self.web_screen_mode() == crate::config::WebScreenMode::FollowIpad {
                    self.bump_web_source_epoch();
                }
                if let Ok(mut lf) = self.last_ipad_web_frame.lock() {
                    *lf = None;
                }
            }
            if was_follow_owner {
                self.sync_capture_pause_states();
                self.request_keyframe_for_target(None);
            }
            // Delay standalone Web virtual display spin-up by 6s in follow-iPad mode so a brief
            // iPad Wi-Fi blip/reconnect does not thrash macOS virtual displays (`168 -> 169 -> 170`).
            self.schedule_standalone_web_resume_after(Duration::from_secs(6));
        }
    }

    /// Handle incoming client-to-host bytes on the Data channel (`MSMTouchEvent` / `MSMKeyboardEvent` / `MSMWheelEvent`).
    pub fn handle_data_bytes(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.handle_data_bytes_for_session(key, None, None, bytes)
    }

    /// Session/generation-scoped data input handler so displaced Data sockets cannot inject input
    /// or refresh activity on a newer reconnected session.
    pub fn handle_data_bytes_for_session(
        &self,
        key: &str,
        expected_session_id: Option<u64>,
        expected_data_gen: Option<u64>,
        bytes: &[u8],
    ) -> Result<()> {
        let (handle_opt, actual_session_id, stream_size) = {
            let mut map = self.sessions.lock().unwrap();
            let Some(sess) = map.get_mut(key).filter(|s| {
                expected_session_id.is_none_or(|eid| s.id == eid)
                    && expected_data_gen.is_none_or(|dg| s.data_generation == dg)
            }) else {
                return Ok(());
            };
            sess.last_activity = Instant::now();
            let sz = sess
                .capture
                .as_ref()
                .and_then(|c| c.actual_size.lock().ok().map(|g| *g))
                .unwrap_or((0, 0));
            (sess.capture.as_ref().map(|c| c.handle.clone()), sess.id, sz)
        };
        if handle_opt.is_none() {
            return Ok(());
        }
        self.input_counters.received.fetch_add(1, Ordering::Relaxed);
        if self.host_lock_paused_ipad.load(Ordering::Acquire)
            || self.is_ipad_lock_disconnect_blocking()
        {
            self.input_counters
                .dropped_locked
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let gestures_cfg = self.gestures_config();
        let caps = self.backend.capabilities();
        let has_accessibility =
            !caps.accessibility_permission_required || caps.accessibility_granted;
        if !self.check_data_input_gates(key, bytes.len(), &gestures_cfg, has_accessibility) {
            return Ok(());
        }
        let dispatch_ctx = DataInputDispatchCtx {
            key,
            expected_session_id,
            expected_data_gen,
            stream_size,
            has_accessibility,
            handle_opt: &handle_opt,
        };
        // Extract 1 or more `bplist` input payloads from USB PeerTalk / Wi-Fi Canal framing:
        // handles raw `bplist`, single or coalesced `[u32_le len][bplist...]`, single or coalesced
        // `[u32_be len][bplist...]`, and small (<=32B) protocol prefix headers before `bplist`.
        let payloads = extract_bplist_payloads(bytes);
        let mut last_err: Option<anyhow::Error> = None;
        for payload in payloads {
            let event = match self.decode_data_input_payload(key, bytes, payload) {
                Ok(Some(ev)) => ev,
                Ok(None) => continue,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            // Edge gestures (all 12 straight & 90°-bend slots) always run BEFORE iPad
            // direct-draw annotation interception so `Swallow` / `Trigger` never leak
            // stray strokes onto the annotation canvas while non-edge touches draw freely.
            let decision =
                self.evaluate_edge_gesture_decision(&dispatch_ctx, &event, &gestures_cfg);
            let events_to_inject = match decision {
                super::gestures::GestureDecision::Swallow => continue,
                super::gestures::GestureDecision::Trigger {
                    slot,
                    action,
                    start_x,
                    start_y,
                } => {
                    let disconnected = self.execute_edge_gesture(EdgeGestureCtx {
                        key,
                        session_id: actual_session_id,
                        handle_opt: &handle_opt,
                        slot,
                        action,
                        start_x,
                        start_y,
                        has_accessibility,
                    })?;
                    if disconnected {
                        break;
                    }
                    continue;
                }
                super::gestures::GestureDecision::Passthrough => vec![event],
                super::gestures::GestureDecision::Replay(evts) => evts,
            };
            for ev in events_to_inject {
                self.dispatch_decoded_input_event(&dispatch_ctx, &ev)?;
            }
        }
        if let Some(e) = last_err {
            return Err(e);
        }
        Ok(())
    }

    fn check_data_input_gates(
        &self,
        key: &str,
        bytes_len: usize,
        gestures_cfg: &EdgeGesturesConfig,
        has_accessibility: bool,
    ) -> bool {
        let input_allowed = self.is_input_allowed();
        let ipad_annot_draw = self.is_ipad_annotation_drawing(key);
        if !input_allowed && !ipad_annot_draw && !gestures_cfg.has_any_active_action() {
            let n = self
                .input_counters
                .dropped_view_only
                .fetch_add(1, Ordering::Relaxed);
            if n == 0 || n == 20 {
                warn!(
                    "[{key}] Ignoring incoming remote touch/keyboard input because remote input is disabled (pass --allow-input or enable it in Web Admin Console)"
                );
                crate::debug_trace::record(
                    "input",
                    "ignored_view_only",
                    serde_json::json!({ "key": key, "len": bytes_len, "dropped_count": n + 1 }),
                );
            }
            return false;
        }
        if input_allowed
            && !has_accessibility
            && !ipad_annot_draw
            && !gestures_cfg.has_any_session_control_action()
        {
            let n = self
                .input_counters
                .dropped_no_permission
                .fetch_add(1, Ordering::Relaxed);
            if n == 0 || n == 20 {
                crate::log_events::emit(
                    crate::log_events::LogEvent::RemoteInputDroppedNoPermission {
                        session: crate::log_events::Sensitive(key),
                    },
                );
                crate::debug_trace::record(
                    "input",
                    "dropped_no_accessibility",
                    serde_json::json!({ "key": key, "len": bytes_len, "dropped_count": n + 1 }),
                );
            }
            return false;
        }
        true
    }

    fn decode_data_input_payload(
        &self,
        key: &str,
        bytes: &[u8],
        payload: &[u8],
    ) -> Result<Option<InputEvent>> {
        match decode_input_event(payload) {
            Ok(Some(ev)) => Ok(Some(ev)),
            Ok(None) => {
                self.input_counters
                    .decode_errors
                    .fetch_add(1, Ordering::Relaxed);
                static UNKNOWN_INPUT_LOGS: AtomicU32 = AtomicU32::new(0);
                if UNKNOWN_INPUT_LOGS.fetch_add(1, Ordering::Relaxed) < 8 {
                    let head_hex: String = payload
                        .iter()
                        .take(16)
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    let desc = describe_archived_bplist(payload)
                        .unwrap_or_else(|| "unparseable".to_string());
                    warn!(
                        "[{key}] Received unrecognized input object on Data channel (len={}, head={head_hex}, {desc})",
                        payload.len()
                    );
                    crate::debug_trace::record(
                        "input",
                        "unrecognized_object",
                        serde_json::json!({ "key": key, "len": payload.len(), "head_hex": head_hex, "desc": desc }),
                    );
                }
                Ok(None)
            }
            Err(e) => {
                self.input_counters
                    .decode_errors
                    .fetch_add(1, Ordering::Relaxed);
                static DECODE_ERR_LOGS: AtomicU32 = AtomicU32::new(0);
                if DECODE_ERR_LOGS.fetch_add(1, Ordering::Relaxed) < 8 {
                    let head_hex: String = bytes
                        .iter()
                        .take(24)
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    let err_msg = format!("{e:#}");
                    crate::log_events::emit(
                        crate::log_events::LogEvent::RemoteInputDecodeFailed {
                            session: crate::log_events::Sensitive(key),
                            len: crate::log_events::Public(bytes.len()),
                            head_hex: crate::log_events::Public(head_hex.as_str()),
                            err: crate::log_events::Scrubbed(&err_msg),
                        },
                    );
                    crate::debug_trace::record(
                        "input",
                        "decode_error",
                        serde_json::json!({ "key": key, "len": bytes.len(), "head_hex": head_hex, "err": format!("{e:#}") }),
                    );
                }
                Err(e)
            }
        }
    }

    fn evaluate_edge_gesture_decision(
        &self,
        ctx: &DataInputDispatchCtx<'_>,
        event: &InputEvent,
        gestures_cfg: &EdgeGesturesConfig,
    ) -> super::gestures::GestureDecision {
        let mut map = self.sessions.lock().unwrap();
        if self.host_lock_paused_ipad.load(Ordering::Acquire)
            || self.is_ipad_lock_disconnect_blocking()
        {
            return super::gestures::GestureDecision::Swallow;
        }
        if let Some(sess) = map.get_mut(ctx.key).filter(|s| {
            ctx.expected_session_id.is_none_or(|eid| s.id == eid)
                && ctx.expected_data_gen.is_none_or(|dg| s.data_generation == dg)
        }) {
            sess.edge_gesture
                .on_event(event, ctx.stream_size, gestures_cfg, Instant::now())
        } else {
            super::gestures::GestureDecision::Swallow
        }
    }

    fn try_intercept_ipad_annotation(
        &self,
        key: &str,
        stream_size: (u32, u32),
        ev: &InputEvent,
    ) -> bool {
        if !self.is_ipad_annotation_drawing(key) {
            return false;
        }
        let (sw, sh) = ((stream_size.0.max(1)) as f64, (stream_size.1.max(1)) as f64);
        match ev {
            InputEvent::MouseDown {
                x, y, right_click, ..
            } => {
                if !*right_click {
                    self.ipad_annotation_start(key, (*x / sw) as f32, (*y / sh) as f32);
                }
                true
            }
            InputEvent::MouseDragged { x, y } => {
                self.ipad_annotation_append(key, (*x / sw) as f32, (*y / sh) as f32);
                true
            }
            InputEvent::MouseUp { .. } => {
                self.ipad_annotation_finish(key);
                true
            }
            _ => false,
        }
    }

    fn dispatch_decoded_input_event(
        &self,
        ctx: &DataInputDispatchCtx<'_>,
        ev: &InputEvent,
    ) -> Result<()> {
        if self.try_intercept_ipad_annotation(ctx.key, ctx.stream_size, ev) {
            return Ok(());
        }
        if !self.is_input_allowed() {
            self.input_counters
                .dropped_view_only
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        if !ctx.has_accessibility {
            self.input_counters
                .dropped_no_permission
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        if self.update_mouse_state_for_injection(ctx, ev) {
            if let Some(ref hdl) = ctx.handle_opt {
                if let Ok(g) = hdl.lock() {
                    g.inject_input_with_sidecar_touch(ev, self.is_sidecar_touch())?;
                    self.input_counters.injected.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        Ok(())
    }

    fn update_mouse_state_for_injection(
        &self,
        ctx: &DataInputDispatchCtx<'_>,
        ev: &InputEvent,
    ) -> bool {
        let mut map = self.sessions.lock().unwrap();
        if !self.is_input_allowed()
            || self.host_lock_paused_ipad.load(Ordering::Acquire)
            || self.is_ipad_lock_disconnect_blocking()
        {
            return false;
        }
        let Some(sess) = map.get_mut(ctx.key).filter(|s| {
            ctx.expected_session_id.is_none_or(|eid| s.id == eid)
                && ctx.expected_data_gen.is_none_or(|dg| s.data_generation == dg)
        }) else {
            return false;
        };
        apply_mouse_event_to_session(sess, ev)
    }

    fn execute_edge_gesture(&self, ctx: EdgeGestureCtx<'_>) -> Result<bool> {
        if ctx.action.is_none() {
            return Ok(false);
        }
        if !self.check_edge_gesture_permission(&ctx) {
            return Ok(false);
        }

        self.input_counters
            .gestures_triggered
            .fetch_add(1, Ordering::Relaxed);
        if ctx.slot.bend_slots().is_some() {
            crate::metrics::inc_edge_gesture_straight();
        } else {
            crate::metrics::inc_edge_gesture_bent();
        }
        info!(
            "[{}] Edge gesture triggered: {} -> {}",
            ctx.key,
            ctx.slot.as_str(),
            ctx.action.describe()
        );
        crate::debug_trace::record(
            "gesture",
            "triggered",
            serde_json::json!({
                "key": ctx.key,
                "slot": ctx.slot.as_str(),
                "action": ctx.action.describe(),
            }),
        );

        let outcome = match self.execute_session_control_gesture(&ctx) {
            Some(outcome) => outcome,
            None => self.execute_host_and_input_gesture(&ctx)?,
        };

        let osd_text = outcome
            .blocked_reason
            .as_deref()
            .or(outcome.detail.as_deref())
            .map(ToString::to_string)
            .unwrap_or_else(|| ctx.action.describe());
        let osd_kind = if outcome.blocked_reason.is_some() {
            "warning"
        } else {
            "gesture"
        };
        *self.last_gesture.lock().unwrap() = Some(super::gestures::LastGestureSnapshot::now(
            ctx.slot,
            &ctx.action,
            ctx.key,
            outcome.detail,
            outcome.blocked_reason,
        ));
        self.emit_host_hud_osd(0, osd_text, osd_kind);
        Ok(outcome.disconnected)
    }

    fn check_edge_gesture_permission(&self, ctx: &EdgeGestureCtx<'_>) -> bool {
        if !ctx.action.requires_host_input() {
            return true;
        }
        if !self.is_input_allowed() {
            self.input_counters
                .dropped_view_only
                .fetch_add(1, Ordering::Relaxed);
            *self.last_gesture.lock().unwrap() = Some(super::gestures::LastGestureSnapshot::now(
                ctx.slot,
                &ctx.action,
                ctx.key,
                None,
                Some("已关闭远程触控".to_string()),
            ));
            self.emit_host_hud_osd(0, "已关闭远程触控", "warning");
            return false;
        }
        if !ctx.has_accessibility {
            self.input_counters
                .dropped_no_permission
                .fetch_add(1, Ordering::Relaxed);
            *self.last_gesture.lock().unwrap() = Some(super::gestures::LastGestureSnapshot::now(
                ctx.slot,
                &ctx.action,
                ctx.key,
                None,
                Some("缺少系统辅助功能权限".to_string()),
            ));
            self.emit_host_hud_osd(0, "缺少系统辅助功能权限", "warning");
            return false;
        }
        true
    }

    fn execute_session_control_gesture(&self, ctx: &EdgeGestureCtx<'_>) -> Option<GestureOutcome> {
        let mut outcome = GestureOutcome::default();
        match &ctx.action {
            GestureAction::None => {}
            GestureAction::TogglePause => {
                self.gesture_toggle_pause(ctx.key, ctx.session_id);
            }
            GestureAction::Disconnect => {
                info!("[{}] Gesture Disconnect -> closing iPad session", ctx.key);
                self.close_session_if_id(ctx.key, ctx.session_id);
                outcome.disconnected = true;
            }
            GestureAction::ToggleInput => {
                let next = !self.is_input_allowed();
                self.set_input_allowed(next);
            }
            GestureAction::ToggleLowPower => {
                let next = !self.is_low_power();
                self.set_low_power(next);
            }
            GestureAction::CyclePreset => {
                outcome.blocked_reason = self.gesture_cycle_preset(ctx.key);
            }
            GestureAction::ApplyPreset { preset } => {
                if let Err(e) = self.apply_preset(preset) {
                    warn!("[{}] Gesture ApplyPreset({preset}) failed: {e:#}", ctx.key);
                    outcome.blocked_reason = Some(format!("应用预设失败: {e}"));
                }
            }
            GestureAction::RequestKeyframe => {
                if let Some(ref hdl) = ctx.handle_opt {
                    if let Ok(g) = hdl.lock() {
                        g.request_keyframe();
                    }
                }
            }
            GestureAction::Screenshot => {
                return Some(self.gesture_screenshot(ctx.key, ctx.handle_opt));
            }
            GestureAction::ToggleAutoScreenshot { use_ipad_screen } => {
                return Some(self.gesture_toggle_auto_screenshot(ctx.key, *use_ipad_screen));
            }
            GestureAction::LockHost
            | GestureAction::CloseWebSharing
            | GestureAction::ToggleAnnotation
            | GestureAction::ClearAnnotations
            | GestureAction::Hotkey { .. }
            | GestureAction::RightClick
            | GestureAction::Scroll { .. } => return None,
        }
        Some(outcome)
    }

    fn execute_host_and_input_gesture(&self, ctx: &EdgeGestureCtx<'_>) -> Result<GestureOutcome> {
        let mut outcome = GestureOutcome::default();
        match &ctx.action {
            GestureAction::LockHost => return Ok(self.gesture_lock_host(ctx.key)),
            GestureAction::CloseWebSharing => return Ok(self.gesture_close_web_sharing(ctx.key)),
            GestureAction::ToggleAnnotation => match self.toggle_ipad_annotation_draw(ctx.key) {
                Ok(active) => {
                    outcome.detail = Some(if active {
                        "已开启 iPad 涂鸦模式".to_string()
                    } else {
                        "已退出 iPad 涂鸦模式".to_string()
                    });
                }
                Err(e) => {
                    outcome.blocked_reason = Some(format!("{e:#}"));
                }
            },
            GestureAction::ClearAnnotations => {
                let sid = self.ipad_effective_annotation_screen(ctx.key);
                self.admin_clear_annotations(Some(&sid));
                outcome.detail = Some(format!("已清空屏幕 {sid} 的涂鸦"));
            }
            GestureAction::Hotkey {
                keys,
                move_cursor_to_ipad,
            } => {
                return self.gesture_hotkey(ctx.key, ctx.handle_opt, keys, *move_cursor_to_ipad);
            }
            GestureAction::RightClick => {
                self.gesture_inject_handle_input(
                    ctx.handle_opt,
                    &InputEvent::MouseDown {
                        x: ctx.start_x,
                        y: ctx.start_y,
                        right_click: true,
                        tap_count: 1,
                    },
                )?;
            }
            GestureAction::Scroll { delta } => {
                self.gesture_inject_handle_input(
                    ctx.handle_opt,
                    &InputEvent::Scroll {
                        dx: 0.0,
                        dy: *delta as f64,
                    },
                )?;
            }
            GestureAction::None
            | GestureAction::TogglePause
            | GestureAction::Disconnect
            | GestureAction::ToggleInput
            | GestureAction::ToggleLowPower
            | GestureAction::CyclePreset
            | GestureAction::ApplyPreset { .. }
            | GestureAction::RequestKeyframe
            | GestureAction::Screenshot
            | GestureAction::ToggleAutoScreenshot { .. } => {}
        }
        Ok(outcome)
    }

    fn gesture_toggle_pause(&self, key: &str, session_id: u64) {
        let toggled = {
            let map = self.sessions.lock().unwrap();
            if let Some(sess) = map.get(key).filter(|s| s.id == session_id) {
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
            info!("[{key}] Gesture TogglePause -> stream_paused={paused}");
            self.sync_capture_pause_states();
        }
    }

    fn gesture_cycle_preset(&self, key: &str) -> Option<String> {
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
            return None;
        }
        let next_idx = active
            .as_deref()
            .and_then(|cur| merged.iter().position(|n| n == cur))
            .map(|i| (i + 1) % merged.len())
            .unwrap_or(0);
        let next_name = &merged[next_idx];
        if let Err(e) = self.apply_preset(next_name) {
            warn!("[{key}] Gesture CyclePreset({next_name}) failed: {e:#}");
            return Some(format!("切换预设失败: {e}"));
        }
        None
    }

    fn gesture_screenshot(
        &self,
        key: &str,
        handle_opt: &Option<SharedCaptureHandle>,
    ) -> GestureOutcome {
        let dir_raw = self.screenshot_dir();
        let base_dir = crate::user_config::resolve_screenshot_base_dir(&dir_raw);
        let parts = super::gestures::local_date_time_now();
        let dated_dir = super::gestures::dated_screenshot_dir(&base_dir, parts);
        let stem = format!(
            "idis-{}",
            super::gestures::format_screenshot_timestamp(parts)
        );
        let dest_path = super::gestures::next_unique_png_path(&dated_dir, &stem);
        let mut outcome = GestureOutcome::default();
        if let Err(e) = super::gestures::ensure_dated_screenshot_dir(&dated_dir) {
            warn!(
                "[{key}] Gesture Screenshot failed to create directory {}: {e:#}",
                dated_dir.display()
            );
            outcome.blocked_reason = Some(format!("创建目录失败: {e}"));
            return outcome;
        }
        if std::fs::symlink_metadata(&dest_path).is_ok() {
            outcome.blocked_reason = Some("目标截屏路径已存在或为符号链接".to_string());
            return outcome;
        }
        let Some(ref hdl) = handle_opt else {
            outcome.blocked_reason = Some("当前无活跃画面采集".to_string());
            return outcome;
        };
        let Ok(g) = hdl.lock() else {
            outcome.blocked_reason = Some("采集句柄不可用".to_string());
            return outcome;
        };
        match g.save_screenshot_png(&dest_path) {
            Ok(()) => {
                let saved = dest_path.to_string_lossy().into_owned();
                info!("[{key}] Gesture Screenshot saved to {saved}");
                outcome.detail = Some(saved);
            }
            Err(e) => {
                warn!("[{key}] Gesture Screenshot failed: {e:#}");
                outcome.blocked_reason = Some(format!("截屏保存失败: {e}"));
            }
        }
        outcome
    }

    fn gesture_toggle_auto_screenshot(&self, key: &str, use_ipad_screen: bool) -> GestureOutcome {
        let ipad_sid = {
            let map = self.sessions.lock().unwrap();
            map.get(key)
                .map(|s| {
                    if let Some(ref ts) = s.target_screen {
                        ts.clone()
                    } else if let Some(ref fp) = s.fingerprint {
                        format!("ipad:{}", fp.to_ascii_lowercase())
                    } else {
                        format!("ipad:{key}")
                    }
                })
                .unwrap_or_else(|| "main".to_string())
        };
        let mut outcome = GestureOutcome::default();
        match self.toggle_auto_screenshot(&ipad_sid, use_ipad_screen) {
            Ok((_running, msg)) => outcome.detail = Some(msg),
            Err(e) => {
                warn!("[{key}] Gesture ToggleAutoScreenshot failed: {e:#}");
                outcome.blocked_reason = Some(format!("开启持续截屏失败: {e}"));
            }
        }
        outcome
    }

    fn gesture_lock_host(&self, key: &str) -> GestureOutcome {
        let mut outcome = GestureOutcome::default();
        self.release_all_stuck_mouse_buttons();
        match self.backend.lock_host_screen() {
            Ok(()) => {
                info!("[{key}] Gesture LockHost -> locked host screen");
                self.refresh_host_lock_state_now(true);
                self.stop_auto_screenshot_if_stop_on_lock();
                outcome.detail = Some("已锁定主机屏幕".to_string());
            }
            Err(e) => {
                warn!("[{key}] Gesture LockHost failed: {e:#}");
                outcome.blocked_reason = Some(format!("锁屏失败: {e}"));
            }
        }
        outcome
    }

    fn gesture_close_web_sharing(&self, key: &str) -> GestureOutcome {
        let prev_viewers = self.active_web_viewers();
        let was_open = self.trigger_close_web_sharing();
        self.kick_external_web_viewers();
        info!(
            "[{key}] Gesture CloseWebSharing -> was_open={was_open}, disconnected_viewers={prev_viewers}"
        );
        let detail = if prev_viewers > 0 {
            format!("已关闭网页分享并断开 {prev_viewers} 个观看端")
        } else if was_open {
            "已关闭网页分享入口".to_string()
        } else {
            "网页分享当前未开启".to_string()
        };
        GestureOutcome {
            detail: Some(detail),
            blocked_reason: None,
            disconnected: false,
        }
    }

    fn gesture_hotkey(
        &self,
        key: &str,
        handle_opt: &Option<SharedCaptureHandle>,
        keys: &str,
        move_cursor_to_ipad: Option<bool>,
    ) -> Result<GestureOutcome> {
        let mut outcome = GestureOutcome::default();
        let parsed = match crate::user_config::parse_hotkey_spec(keys) {
            Ok(p) => p,
            Err(e) => {
                warn!("[{key}] Gesture Hotkey({keys}) invalid: {e:#}");
                outcome.blocked_reason = Some(format!("快捷键无效: {e}"));
                return Ok(outcome);
            }
        };
        let move_cursor =
            move_cursor_to_ipad.unwrap_or_else(|| self.gestures_config().move_cursor_on_hotkey);
        if let Some(ref hdl) = handle_opt {
            if let Ok(g) = hdl.lock() {
                let fallback_restore = if move_cursor {
                    match g.move_cursor_to_display_with_sidecar_touch(self.is_sidecar_touch()) {
                        Ok(need_restore) => need_restore,
                        Err(e) => {
                            warn!(
                                "[{key}] Gesture Hotkey({keys}) move_cursor_to_display failed: {e:#}"
                            );
                            false
                        }
                    }
                } else {
                    false
                };
                let inject_res = g.inject_input(&parsed.to_input_event());
                if fallback_restore {
                    self.backend.restore_sidecar_cursor();
                } else if move_cursor && self.is_sidecar_touch() {
                    self.backend.finish_sidecar_hotkey();
                }
                inject_res?;
                self.input_counters.injected.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(outcome)
    }

    fn gesture_inject_handle_input(
        &self,
        handle_opt: &Option<SharedCaptureHandle>,
        event: &InputEvent,
    ) -> Result<()> {
        if let Some(ref hdl) = handle_opt {
            if let Ok(g) = hdl.lock() {
                g.inject_input_with_sidecar_touch(event, self.is_sidecar_touch())?;
                self.input_counters.injected.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }
}

struct DataInputDispatchCtx<'a> {
    key: &'a str,
    expected_session_id: Option<u64>,
    expected_data_gen: Option<u64>,
    stream_size: (u32, u32),
    has_accessibility: bool,
    handle_opt: &'a Option<SharedCaptureHandle>,
}

struct EdgeGestureCtx<'a> {
    key: &'a str,
    session_id: u64,
    handle_opt: &'a Option<SharedCaptureHandle>,
    slot: EdgeGestureSlot,
    action: GestureAction,
    start_x: f64,
    start_y: f64,
    has_accessibility: bool,
}

#[derive(Default)]
struct GestureOutcome {
    detail: Option<String>,
    blocked_reason: Option<String>,
    disconnected: bool,
}

fn normalize_ipad_target_screen(raw_screen: Option<&str>) -> Option<String> {
    raw_screen
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("default"))
        .map(|s| {
            if s.eq_ignore_ascii_case("extend") {
                "extend".to_string()
            } else if let Some(canon) = super::web_screen::normalize_target_screen_id(Some(s)) {
                canon
            } else {
                s.to_string()
            }
        })
}

fn session_matches_ipad_target(
    key: &str,
    sess: &ClientSession,
    target_clean: &str,
    require_non_empty: bool,
) -> bool {
    let fp_match = sess.fingerprint.as_deref().is_some_and(|fp| {
        (!require_non_empty || !fp.is_empty()) && fp.eq_ignore_ascii_case(target_clean)
    });
    let name_match = sess.handshake.as_ref().is_some_and(|h| {
        let name = h.name.trim();
        (!require_non_empty || !name.is_empty()) && name.eq_ignore_ascii_case(target_clean)
    });
    fp_match || name_match || key.eq_ignore_ascii_case(target_clean)
}

fn apply_mouse_event_to_session(sess: &mut ClientSession, ev: &InputEvent) -> bool {
    match ev {
        InputEvent::MouseDown {
            x, y, right_click, ..
        } => {
            if *right_click {
                sess.suppress_right_click_tail = true;
                sess.mouse_left_down = None;
            } else {
                sess.suppress_right_click_tail = false;
                sess.mouse_left_down = Some((*x, *y));
            }
            true
        }
        InputEvent::MouseDragged { x, y } => {
            if sess.suppress_right_click_tail {
                false
            } else {
                if sess.mouse_left_down.is_some() {
                    sess.mouse_left_down = Some((*x, *y));
                }
                true
            }
        }
        InputEvent::MouseUp { .. } => {
            if sess.suppress_right_click_tail {
                sess.suppress_right_click_tail = false;
                false
            } else {
                sess.mouse_left_down = None;
                true
            }
        }
        _ => true,
    }
}

struct PreparedAttachment {
    session_id: u64,
    transport_data_gen: u64,
    hs: ClientHandshake,
    fingerprint: Option<String>,
    target_screen: Option<String>,
    tel_writer: SharedFrameWriter,
    flow: Arc<FlowControl>,
    is_usb: bool,
    udp_cursor_enabled: Arc<AtomicBool>,
    stream_paused: Arc<AtomicBool>,
    prev_capture: Option<ActiveCapture>,
    prev_dw: Option<SharedFrameWriter>,
    prev_stuck_mouse: Option<(f64, f64)>,
}

struct StartedCapture {
    cap_id: u64,
    shared_handle: SharedCaptureHandle,
    owns_virtual_display: bool,
    stop_flag: Arc<AtomicBool>,
    actual_size: Arc<Mutex<(u32, u32)>>,
    frame_seq: Arc<AtomicU64>,
    abr_status: Arc<Mutex<AbrStatusSnapshot>>,
    telemetry: Arc<StreamTelemetry>,
    frame_waker: FrameWaker,
    initial_show_cursor: bool,
    supports_live_abr: bool,
}

struct InstallCaptureParams {
    session_id: u64,
    capture_gen: u64,
    close_prev_writer: bool,
    data_writer: SharedFrameWriter,
    initial_show_cursor: bool,
    frame_waker: FrameWaker,
    active: ActiveCapture,
}

struct IpadCursorConfig {
    key: String,
    is_usb: bool,
    supports_tel_cursor: bool,
    udp_sock: Option<(UdpSocket, SocketAddr)>,
    stop: Arc<AtomicBool>,
    hdl: SharedCaptureHandle,
    tw: SharedFrameWriter,
    udp_flag: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    host_lock_paused: Arc<AtomicBool>,
    client_cursor: Arc<AtomicBool>,
    cursor_wake: Arc<(Mutex<()>, Condvar)>,
    polling: Arc<Mutex<PollingConfigSection>>,
    low_power: Arc<AtomicBool>,
    low_power_policy: Arc<Mutex<LowPowerConfig>>,
    size: Arc<Mutex<(u32, u32)>>,
    flow: Arc<FlowControl>,
}

struct IpadCursorState {
    prev: Option<CursorState>,
    prev_png_hash: u64,
    prev_stream_size: (u32, u32),
    last_png_poll: Instant,
    udp_err_streak: u32,
    last_motion: Instant,
    was_enabled: bool,
}

struct IpadCursorLoop {
    cfg: IpadCursorConfig,
    st: IpadCursorState,
}

impl IpadCursorLoop {
    fn new(cfg: IpadCursorConfig) -> Self {
        let now = Instant::now();
        let was_enabled = cfg.client_cursor.load(Ordering::Acquire);
        Self {
            cfg,
            st: IpadCursorState {
                prev: None,
                prev_png_hash: 0,
                prev_stream_size: (0, 0),
                last_png_poll: now - Duration::from_secs(1),
                udp_err_streak: 0,
                last_motion: now,
                was_enabled,
            },
        }
    }

    fn run(mut self) {
        if self.st.was_enabled {
            if let Some((_, addr)) = &self.cfg.udp_sock {
                info!(
                    "[{}] Enabled 120Hz ultra-low-latency UDP cursor channel -> {addr}",
                    self.cfg.key
                );
            }
        } else if self.cfg.supports_tel_cursor {
            if let Ok(bytes) = build_cursor_visible_packet(false).encode() {
                let _ = self.cfg.tw.send_frame(&bytes);
            }
        }
        while !self.cfg.stop.load(Ordering::SeqCst) {
            if !self.cfg.client_cursor.load(Ordering::Acquire) {
                self.handle_disabled_wait();
                continue;
            }
            if !self.st.was_enabled {
                self.st.was_enabled = true;
                self.st.prev = None;
                self.st.prev_png_hash = 0;
                if let Some((_, addr)) = &self.cfg.udp_sock {
                    info!(
                        "[{}] Enabled 120Hz ultra-low-latency UDP cursor channel -> {addr}",
                        self.cfg.key
                    );
                }
            }
            if self.cfg.paused.load(Ordering::Acquire)
                || self.cfg.host_lock_paused.load(Ordering::Acquire)
            {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            // Non-blocking lock for position (~10us) so `SCStream updateConfiguration:`
            // during ABR/focus shifts never blocks cursor_thread or piles up contention.
            let cur = match self.cfg.hdl.try_lock() {
                Ok(g) => g.query_cursor(),
                Err(_) => {
                    thread::sleep(Duration::from_millis(4));
                    continue;
                }
            };
            if let Some(c) = cur {
                if !self.process_cursor_sample(c) {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(self.compute_poll_sleep_ms()));
        }
    }

    fn handle_disabled_wait(&mut self) {
        if self.st.was_enabled {
            self.st.was_enabled = false;
            self.st.prev = None;
            self.st.prev_png_hash = 0;
            if let Some((ref sock, target)) = self.cfg.udp_sock {
                if self.cfg.udp_flag.load(Ordering::Acquire) {
                    let hide_pkt = build_udp_cursor_position_packet(0, 0, false);
                    let _ = sock.send_to(&hide_pkt, target);
                }
            }
            if self.cfg.supports_tel_cursor {
                if let Ok(bytes) = build_cursor_visible_packet(false).encode() {
                    let _ = self.cfg.tw.send_frame(&bytes);
                }
            }
        }
        let (ref lk, ref cv) = *self.cfg.cursor_wake;
        if let Ok(g) = lk.lock() {
            if !self.cfg.stop.load(Ordering::SeqCst)
                && !self.cfg.client_cursor.load(Ordering::Acquire)
            {
                let _ = cv.wait_timeout(g, Duration::from_secs(10));
            }
        }
    }

    fn process_cursor_sample(&mut self, mut c: CursorState) -> bool {
        let Ok(png_updated) = self.maybe_send_cursor_png(&mut c) else {
            return false;
        };
        let vis_changed = self.st.prev.map(|p| p.visible != c.visible).unwrap_or(true);
        let pos_changed =
            png_updated || self.st.prev.map(|p| p.x != c.x || p.y != c.y).unwrap_or(true);
        let mut pos_suppressed = false;
        if vis_changed || (c.visible && pos_changed) {
            self.st.last_motion = Instant::now();
            let use_udp =
                self.cfg.udp_sock.is_some() && self.cfg.udp_flag.load(Ordering::Acquire);
            if use_udp {
                if !self.send_cursor_udp(c, vis_changed) {
                    return false;
                }
            } else if self.cfg.supports_tel_cursor {
                match self.send_cursor_telemetry(c, vis_changed, pos_changed) {
                    Ok(suppressed) => pos_suppressed = suppressed,
                    Err(()) => return false,
                }
            }
        }
        if pos_suppressed {
            let (last_x, last_y) = self
                .st
                .prev
                .map(|p| (p.x, p.y))
                .unwrap_or((u32::MAX, u32::MAX));
            self.st.prev = Some(CursorState {
                x: last_x,
                y: last_y,
                visible: c.visible,
            });
        } else {
            self.st.prev = Some(c);
        }
        true
    }

    fn maybe_send_cursor_png(&mut self, c: &mut CursorState) -> std::result::Result<bool, ()> {
        let cur_stream_size = self.cfg.size.lock().map(|g| *g).unwrap_or((0, 0));
        let size_changed = cur_stream_size != self.st.prev_stream_size;
        // Poll cursor PNG only when Telemetry cursor is supported, on first
        // visibility, stream resolution/ABR change, or every ~125ms wall-clock
        // (independent of active cursor_poll_ms so 50ms Wi-Fi fallback stays snappy).
        if !self.cfg.supports_tel_cursor
            || !c.visible
            || (self.st.prev_png_hash != 0
                && !size_changed
                && self.st.last_png_poll.elapsed() < Duration::from_millis(125))
        {
            return Ok(false);
        }
        let Ok(g) = self.cfg.hdl.try_lock() else {
            return Ok(false);
        };
        self.st.prev_stream_size = cur_stream_size;
        self.st.last_png_poll = Instant::now();
        let png = g.cursor_image_png_if_changed(&mut self.st.prev_png_hash);
        drop(g);
        let Some(img) = png else {
            if self.st.prev_png_hash == 0 {
                debug!(
                    "[{}] cursor_image_png_if_changed() returned None while cursor visible",
                    self.cfg.key
                );
            }
            return Ok(false);
        };
        let img_len = img.len();
        if let Ok(bytes) = build_cursor_image_packet(img).encode() {
            if self.cfg.tw.send_frame(&bytes).is_err() {
                return Err(());
            }
        }
        debug!(
            "[{}] Sent ChangeCursorImage ({img_len}B PNG, stream={}x{})",
            self.cfg.key, cur_stream_size.0, cur_stream_size.1
        );
        // Re-query cursor position once so the hotspot offset matches the newly pushed PNG.
        if let Some(fresh) = self.cfg.hdl.try_lock().ok().and_then(|g2| g2.query_cursor()) {
            *c = fresh;
        }
        Ok(true)
    }

    fn send_cursor_udp(&mut self, c: CursorState, vis_changed: bool) -> bool {
        if let Some((ref sock, target)) = self.cfg.udp_sock {
            let pkt = build_udp_cursor_position_packet(c.x, c.y, c.visible);
            match sock.send_to(&pkt, target) {
                Ok(_) => self.st.udp_err_streak = 0,
                Err(e) => {
                    self.st.udp_err_streak += 1;
                    let fatal = matches!(
                        e.kind(),
                        io::ErrorKind::PermissionDenied
                            | io::ErrorKind::InvalidInput
                            | io::ErrorKind::AddrNotAvailable
                    );
                    if fatal || self.st.udp_err_streak >= 5 {
                        let reason = format!("to {target}: {e}");
                        crate::log_events::emit(
                            crate::log_events::LogEvent::UdpCursorFallbackTelemetry {
                                session: crate::log_events::Sensitive(self.cfg.key.as_str()),
                                reason: crate::log_events::Scrubbed(reason.as_str()),
                                is_client_request: crate::log_events::Public(false),
                            },
                        );
                        self.cfg.udp_flag.store(false, Ordering::Release);
                    }
                }
            }
        }
        if vis_changed && self.cfg.supports_tel_cursor {
            if let Ok(bytes) = build_cursor_visible_packet(c.visible).encode() {
                if self.cfg.tw.send_frame(&bytes).is_err() {
                    return false;
                }
            }
        }
        true
    }

    fn send_cursor_telemetry(
        &self,
        c: CursorState,
        vis_changed: bool,
        pos_changed: bool,
    ) -> std::result::Result<bool, ()> {
        if vis_changed {
            if let Ok(bytes) = build_cursor_visible_packet(c.visible).encode() {
                if self.cfg.tw.send_frame(&bytes).is_err() {
                    return Err(());
                }
            }
            debug!(
                "[{}] Sent ChangeCursorVisible({}) via telemetry (pos={},{})",
                self.cfg.key, c.visible, c.x, c.y
            );
        }
        // Telemetry TCP shares the exact runloop and socket that carries
        // video `PictureRendered` ACKs on legacy iOS clients (`udp_port=0`).
        // Defer intermediate position bplists while the video ACK window is
        // saturated so cursor traffic never starves video ACKs, preserving
        // `prev`'s last sent (x,y) so the final resting position flushes
        // immediately once ACKs drain.
        let flow_lim = self.cfg.flow.max_in_flight();
        let video_ack_saturated =
            !self.cfg.is_usb && flow_lim > 0 && self.cfg.flow.in_flight() >= flow_lim;
        if c.visible && pos_changed {
            if video_ack_saturated {
                return Ok(true);
            }
            if let Ok(bytes) = build_cursor_position_packet(c.x, c.y).encode() {
                if self.cfg.tw.send_frame(&bytes).is_err() {
                    return Err(());
                }
            }
        }
        Ok(false)
    }

    fn compute_poll_sleep_ms(&self) -> u64 {
        let base_ms = self
            .cfg
            .polling
            .lock()
            .map(|p| p.cursor_poll_ms)
            .unwrap_or(8);
        let using_udp = self.cfg.udp_sock.is_some() && self.cfg.udp_flag.load(Ordering::Acquire);
        // Wi-Fi Telemetry TCP fallback (`udp_port=0`) serializes ~600B bplists on the
        // same runloop as video ACKs — cap fallback polling to <=20Hz (50ms); keep USB
        // responsive (>=60Hz / 16ms) and native 9-byte UDP at full `base_ms` (125Hz).
        let active_ms = if using_udp {
            base_ms
        } else if self.cfg.is_usb {
            base_ms.max(16)
        } else {
            base_ms.max(50)
        };
        let idle_elapsed = self.st.last_motion.elapsed();
        let lp_backoff = self.cfg.low_power.load(Ordering::Acquire)
            && self
                .cfg
                .low_power_policy
                .lock()
                .map(|p| p.idle_cursor_backoff)
                .unwrap_or(true);
        if lp_backoff && idle_elapsed > Duration::from_secs(2) {
            // Under low-power mode, back off stationary cursor polling to 5Hz (200ms)
            // and snap right back to active cadence on the first pixel of movement.
            active_ms.max(200)
        } else if idle_elapsed > Duration::from_millis(500) {
            active_ms.max(50)
        } else {
            active_ms
        }
    }
}

struct IpadStreamConfig {
    key: String,
    session_id: u64,
    capture_gen: u64,
    proto_ver: u32,
    is_usb: bool,
    all_intra: bool,
    supports_live_abr: bool,
    my_ipad_screen_id: String,
    fingerprint: Option<String>,
    hs: ClientHandshake,
    stop: Arc<AtomicBool>,
    dw: SharedFrameWriter,
    flow: Arc<FlowControl>,
    hdl: SharedCaptureHandle,
    frame_rx: FrameReceiver,
    paused: Arc<AtomicBool>,
    host_lock_paused_ipad: Arc<AtomicBool>,
    host_lock_paused_web: Arc<AtomicBool>,
    web_lock_disconnecting: Arc<AtomicBool>,
    web_subs: Arc<Mutex<Vec<WebSubscriberEntry>>>,
    last_ipad_web_frame: CachedWebFrameSlot,
    custom_web_last_frames: CustomWebLastFramesMap,
    web_screen_mode: Arc<AtomicU8>,
    web_follow_sid: Arc<AtomicU64>,
    web_source_epoch: Arc<AtomicU64>,
    sessions: Arc<Mutex<HashMap<String, ClientSession>>>,
    actual_size: Arc<Mutex<(u32, u32)>>,
    frame_seq: Arc<AtomicU64>,
    auto_shot: Arc<super::auto_screenshot::AutoScreenshotManager>,
    telemetry: Arc<StreamTelemetry>,
    last_capture_err: Arc<Mutex<Option<CaptureErrorNotice>>>,
    abr_status: Arc<Mutex<AbrStatusSnapshot>>,
    video: Arc<Mutex<VideoSettings>>,
    video_gen: Arc<AtomicU64>,
    trust_store: Arc<TrustStore>,
    low_power: Arc<AtomicBool>,
    auto_mif: Arc<AtomicBool>,
    wifi_send_timeout_secs: Arc<AtomicU64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WifiTxGate {
    Proceed,
    Hold,
    Disconnect,
}

struct IpadStreamState {
    sent_frames: u64,
    last_sent_frame_at: Option<Instant>,
    last_logged_size: (u32, u32),
    pending_cap: usize,
    max_pending_age: Duration,
    pending_queue: VecDeque<(Instant, Arc<EncodedFrame>)>,
    last_sent_idr: Option<Arc<EncodedFrame>>,
    slot_awaiting_idr: bool,
    ipad_awaiting_idr: bool,
    last_kf_req: Instant,
    was_paused: bool,
    stats_started: Instant,
    stats_frames: u64,
    stats_bytes: u64,
    stats_max_bytes: usize,
    stats_non_idr_drops: u64,
    abr: AbrController,
    inflight_ctrl: InFlightController,
    last_video_gen: u64,
    abr_win_start: Instant,
    abr_win_sent: u64,
    abr_win_bytes: u64,
    abr_win_flow_blocked: u64,
    abr_win_send_ms_sum: u64,
    abr_win_max_send_ms: u64,
    abr_prev_drops_total: u64,
    pending_abr_apply: Option<(u8, u8, AbrTargets)>,
    last_focus_check: Instant,
    last_cursor_on_ipad: Instant,
    desired_unfocused_halved: bool,
    applied_unfocused_halved: bool,
    last_applied_stream: Option<(u32, u32, u32)>,
    web_follow_needs_idr: bool,
    last_web_source_epoch: u64,
    tx_stall_since: Option<Instant>,
    tx_stall_dropped_frames: u64,
    tx_stall_escalated: bool,
}

struct IpadStreamLoop {
    cfg: IpadStreamConfig,
    st: IpadStreamState,
}

impl IpadStreamLoop {
    const UNFOCUSED_GRACE: Duration = Duration::from_millis(2000);
    /// Hold brief `<200ms` Wi-Fi TX backpressure silently (letting normal keyframes drain)
    /// before escalating to ABR step-down, `max_in_flight=1`, queue drops, and WARN logs.
    const WIFI_TX_STALL_ESCALATE_GRACE: Duration = Duration::from_millis(200);

    fn new(cfg: IpadStreamConfig) -> Self {
        let now = Instant::now();
        // Bounded consecutive-frame pacing queue for iPad:
        // - All-intra mode keeps cap=1 (latest independent IDR only, zero lag).
        // - IPPP mode starts at 4 consecutive P-frames / 180ms and elastically expands up to
        //   8 frames / 300ms under fluctuating Wi-Fi RTT (`inflight_ctrl.suggested_pending_budget`)
        //   to absorb brief jitter spikes without breaking the P-frame chain into IDR snowballs.
        let pending_cap = if cfg.all_intra { 1 } else { 4 };
        let last_video_gen = cfg.video_gen.load(Ordering::Acquire);
        let abr_prev_drops_total = cfg.flow.dropped_frames();
        let last_web_source_epoch = cfg.web_source_epoch.load(Ordering::Acquire);
        let inflight_ctrl = InFlightController::new(cfg.is_usb, now);
        Self {
            cfg,
            st: IpadStreamState {
                sent_frames: 0,
                last_sent_frame_at: None,
                last_logged_size: (0, 0),
                pending_cap,
                max_pending_age: Duration::from_millis(180),
                pending_queue: VecDeque::with_capacity(8),
                last_sent_idr: None,
                // Separate upstream slot DPB gate (affects both iPad & shared Web) from iPad-local
                // DPB gate (StopStream / iPad lock-pause / iPad pending_queue overflow) so iPad congestion
                // or pause NEVER starves shared-mode Web viewers!
                slot_awaiting_idr: true,
                ipad_awaiting_idr: true,
                last_kf_req: now - Duration::from_secs(1),
                was_paused: false,
                stats_started: now,
                stats_frames: 0,
                stats_bytes: 0,
                stats_max_bytes: 0,
                stats_non_idr_drops: 0,
                abr: AbrController::new(now),
                inflight_ctrl,
                last_video_gen,
                abr_win_start: now,
                abr_win_sent: 0,
                abr_win_bytes: 0,
                abr_win_flow_blocked: 0,
                abr_win_send_ms_sum: 0,
                abr_win_max_send_ms: 0,
                abr_prev_drops_total,
                pending_abr_apply: None,
                last_focus_check: now - Duration::from_secs(1),
                last_cursor_on_ipad: now,
                desired_unfocused_halved: false,
                applied_unfocused_halved: false,
                last_applied_stream: None,
                web_follow_needs_idr: true,
                last_web_source_epoch,
                tx_stall_since: None,
                tx_stall_dropped_frames: 0,
                tx_stall_escalated: false,
            },
        }
    }

    fn run(mut self) {
        while !self.cfg.stop.load(Ordering::SeqCst) {
            let is_paused = self.is_ipad_paused();
            let wait = if !is_paused && self.st.tx_stall_since.is_some() {
                Duration::from_millis(20)
            } else if !is_paused && !self.st.pending_queue.is_empty() {
                Duration::from_millis(2)
            } else {
                Duration::from_millis(120)
            };
            let Some(mut skip_send_phase) = self.poll_frame_step(wait, is_paused) else {
                break;
            };
            let is_paused = self.reconcile_pause_state(&mut skip_send_phase);
            if !skip_send_phase {
                self.enforce_pending_age_cap();
                if !self.drain_pending_frames() {
                    break;
                }
            }
            self.check_video_gen_bump();
            if !is_paused {
                self.maybe_tick_focus_fps();
            }
            self.maybe_tick_abr_window();
            self.maybe_record_debug_stats(is_paused);
        }
        self.cfg.flow.clear_waker_if_gen(self.cfg.capture_gen);
        debug!(
            "[{}] video streaming loop stopped (sent={}, backpressure_drops={})",
            self.cfg.key,
            self.st.sent_frames,
            self.cfg.flow.dropped_frames()
        );
    }

    fn is_ipad_paused(&self) -> bool {
        self.cfg.paused.load(Ordering::Acquire)
            || self.cfg.host_lock_paused_ipad.load(Ordering::Acquire)
    }

    fn request_keyframe_throttled(&mut self, min_interval: Duration) {
        if self.st.last_kf_req.elapsed() >= min_interval {
            self.st.last_kf_req = Instant::now();
            if let Ok(hdl) = self.cfg.hdl.try_lock() {
                hdl.request_keyframe();
            }
        }
    }

    fn ipad_kf_interval(&self) -> Duration {
        let lim = self.cfg.flow.max_in_flight();
        if lim == 0 || self.cfg.flow.in_flight() < lim {
            Duration::from_millis(120)
        } else {
            Duration::from_millis(250)
        }
    }

    fn poll_frame_step(&mut self, wait: Duration, is_paused: bool) -> Option<bool> {
        match self.cfg.frame_rx.recv_timeout_shared(wait) {
            Ok((_seq, frame, slot_overwritten)) => {
                Some(self.handle_received_frame(frame, slot_overwritten, is_paused))
            }
            Err(RecvFrameError::Timeout) => {
                self.handle_recv_timeout(is_paused);
                Some(false)
            }
            Err(RecvFrameError::Disconnected) => {
                self.handle_recv_disconnected();
                None
            }
        }
    }

    fn handle_received_frame(
        &mut self,
        frame: Arc<EncodedFrame>,
        slot_overwritten: u64,
        is_paused: bool,
    ) -> bool {
        if slot_overwritten > 0 {
            self.handle_slot_overwritten(&frame, slot_overwritten, is_paused);
        }
        // Load `web_source_epoch` BEFORE lock flags (preserving Release-Acquire order with
        // `lock_policy.rs`, which sets lock flags before bumping `web_source_epoch`; Iter-8 P1-B1).
        let cur_web_epoch = self.cfg.web_source_epoch.load(Ordering::Acquire);
        let ipad_locked_pause = self.cfg.host_lock_paused_ipad.load(Ordering::Acquire);
        let web_locked_pause = self.cfg.host_lock_paused_web.load(Ordering::Acquire);
        let web_locked_disc = self.cfg.web_lock_disconnecting.load(Ordering::Acquire);
        if ipad_locked_pause && (web_locked_pause || web_locked_disc) {
            self.st.was_paused = true;
            self.st.pending_queue.clear();
            self.st.tx_stall_since = None;
            self.st.tx_stall_dropped_frames = 0;
            self.st.tx_stall_escalated = false;
            self.st.last_sent_idr = None;
            self.st.slot_awaiting_idr = true;
            self.st.ipad_awaiting_idr = true;
            return true;
        }
        if !self.validate_frame_dpb(&frame) {
            return false;
        }
        self.cfg.frame_seq.fetch_add(1, Ordering::Release);
        if frame.is_keyframe {
            self.cfg.auto_shot.notify_frame_refresh();
        }
        self.record_resolution_if_changed(&frame);
        self.fan_out_follow_ipad_web(&frame, cur_web_epoch, web_locked_pause, web_locked_disc);
        self.fan_out_pinned_ipad_web(&frame);
        self.enqueue_frame_for_ipad(frame, ipad_locked_pause)
    }

    fn handle_slot_overwritten(
        &mut self,
        frame: &EncodedFrame,
        slot_overwritten: u64,
        is_paused: bool,
    ) {
        if !is_paused {
            self.cfg.flow.record_drops(slot_overwritten);
        }
        if self.cfg.all_intra {
            return;
        }
        if !self.st.pending_queue.is_empty() {
            if !is_paused {
                self.cfg.flow.record_drops(self.st.pending_queue.len() as u64);
            }
            self.st.pending_queue.clear();
        }
        let got_fresh_idr =
            frame.is_keyframe && crate::protocol::annexb::is_self_contained_idr(&frame.annex_b);
        if !got_fresh_idr {
            self.st.slot_awaiting_idr = true;
            self.st.ipad_awaiting_idr = true;
            self.request_keyframe_throttled(Duration::from_millis(250));
        }
    }

    fn validate_frame_dpb(&mut self, frame: &EncodedFrame) -> bool {
        if self.cfg.all_intra {
            if !frame.is_keyframe
                || !crate::protocol::annexb::is_self_contained_idr(&frame.annex_b)
            {
                self.st.stats_non_idr_drops += 1;
                debug!(
                    "[{}] Dropping non-IDR / incomplete H.264 frame ({}B) in --all-intra mode",
                    self.cfg.key,
                    frame.annex_b.len()
                );
                return false;
            }
            return true;
        }
        if frame.is_keyframe {
            if !crate::protocol::annexb::is_self_contained_idr(&frame.annex_b) {
                self.st.stats_non_idr_drops += 1;
                self.st.slot_awaiting_idr = true;
                self.st.ipad_awaiting_idr = true;
                return false;
            }
            self.st.slot_awaiting_idr = false;
            self.st.ipad_awaiting_idr = false;
            return true;
        }
        if self.st.slot_awaiting_idr {
            self.st.stats_non_idr_drops += 1;
            self.request_keyframe_throttled(Duration::from_millis(250));
            return false;
        }
        true
    }

    fn record_resolution_if_changed(&mut self, frame: &EncodedFrame) {
        if (frame.width, frame.height) == self.st.last_logged_size {
            return;
        }
        self.st.last_logged_size = (frame.width, frame.height);
        if let Ok(mut g) = self.cfg.actual_size.lock() {
            *g = self.st.last_logged_size;
        }
        info!(
            "[{}] Active video stream pixel resolution: {}x{}",
            self.cfg.key, frame.width, frame.height
        );
        crate::debug_trace::record(
            "stream",
            "resolution_changed",
            serde_json::json!({
                "key": self.cfg.key,
                "pixel_width": frame.width,
                "pixel_height": frame.height,
                "frame_bytes": frame.annex_b.len(),
                "sps_hex": extract_sps_hex(&frame.annex_b),
            }),
        );
    }

    fn is_web_follow_active_owner(&self, owner: u64) -> bool {
        owner == self.cfg.session_id
            && !self.cfg.stop.load(Ordering::Acquire)
            && !self.cfg.host_lock_paused_web.load(Ordering::Acquire)
            && !self.cfg.web_lock_disconnecting.load(Ordering::Acquire)
            && WebScreenMode::from_u8(self.cfg.web_screen_mode.load(Ordering::Acquire))
                == WebScreenMode::FollowIpad
            && self.cfg.web_follow_sid.load(Ordering::Acquire) == self.cfg.session_id
    }

    fn fan_out_follow_ipad_web(
        &mut self,
        frame: &Arc<EncodedFrame>,
        cur_web_epoch: u64,
        web_locked_pause: bool,
        web_locked_disc: bool,
    ) {
        // Fan out to shared-mode Web viewers BEFORE iPad-local pause/congestion gates!
        // Only ONE primary iPad session fans out in FollowIpad mode so multiple
        // concurrent iPads never interleave incompatible IPPP GOPs into one MSE decoder.
        if cur_web_epoch != self.st.last_web_source_epoch {
            self.st.last_web_source_epoch = cur_web_epoch;
            self.st.web_follow_needs_idr = true;
        }
        let web_blocked_now = web_locked_pause
            || web_locked_disc
            || self.cfg.host_lock_paused_web.load(Ordering::Acquire)
            || self.cfg.web_lock_disconnecting.load(Ordering::Acquire);
        if web_blocked_now
            || self.cfg.stop.load(Ordering::Acquire)
            || WebScreenMode::from_u8(self.cfg.web_screen_mode.load(Ordering::Acquire))
                != WebScreenMode::FollowIpad
        {
            // Leaving FollowIpad mode (Main/Independent) or host-locked Web pause:
            // require a fresh IDR before resuming FollowIpad Web fan-out (P1-B1).
            self.st.web_follow_needs_idr = true;
            return;
        }
        let (owner, broadcast_epoch) = self.resolve_follow_ipad_owner(cur_web_epoch);
        if self.is_web_follow_active_owner(owner) {
            self.deliver_follow_ipad_frame(frame, broadcast_epoch);
        } else {
            // Not currently the FollowIpad owner; require a fresh IDR before
            // fanning out if we later take over ownership.
            self.st.web_follow_needs_idr = true;
        }
    }

    fn resolve_follow_ipad_owner(&mut self, cur_web_epoch: u64) -> (u64, u64) {
        let mut owner = self.cfg.web_follow_sid.load(Ordering::Acquire);
        let mut broadcast_epoch = cur_web_epoch;
        if owner == self.cfg.session_id {
            return (owner, broadcast_epoch);
        }
        let (owner_alive, self_alive) = self
            .cfg
            .sessions
            .try_lock()
            .map(|m| {
                let oa = owner != 0 && m.values().any(|s| s.id == owner && s.capture.is_some());
                let sa = m
                    .values()
                    .any(|s| s.id == self.cfg.session_id && s.capture.is_some());
                (oa, sa)
            })
            .unwrap_or((true, false));
        if !owner_alive
            && self_alive
            && !self.cfg.stop.load(Ordering::Acquire)
            && self
                .cfg
                .web_follow_sid
                .compare_exchange(
                    owner,
                    self.cfg.session_id,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            // Re-verify mode & stop AFTER CAS so a concurrent mode leave
            // or teardown never leaves `web_follow_ipad_session_id` stuck (Iter-8 P2-B3).
            if self.cfg.stop.load(Ordering::Acquire)
                || WebScreenMode::from_u8(self.cfg.web_screen_mode.load(Ordering::Acquire))
                    != WebScreenMode::FollowIpad
            {
                let _ = self.cfg.web_follow_sid.compare_exchange(
                    self.cfg.session_id,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                owner = 0;
            } else {
                owner = self.cfg.session_id;
                broadcast_epoch = self.cfg.web_source_epoch.fetch_add(1, Ordering::AcqRel) + 1;
                self.st.last_web_source_epoch = broadcast_epoch;
                // Freshly claimed FollowIpad ownership (failover from dead iPad):
                // clear stale cached IDR and gate Web fan-out until THIS iPad emits a live IDR!
                self.st.web_follow_needs_idr = true;
                if let Ok(mut lf) = self.cfg.last_ipad_web_frame.lock() {
                    *lf = None;
                }
                if let Ok(hdl) = self.cfg.hdl.try_lock() {
                    hdl.request_keyframe();
                }
            }
        }
        (owner, broadcast_epoch)
    }

    fn deliver_follow_ipad_frame(&mut self, frame: &Arc<EncodedFrame>, broadcast_epoch: u64) {
        if frame.is_keyframe {
            self.st.web_follow_needs_idr = false;
            if let Ok(mut lf) = self.cfg.last_ipad_web_frame.lock() {
                *lf = Some((broadcast_epoch, frame.clone()));
            }
            send_frame_to_web_subscribers_tagged(
                &self.cfg.web_subs,
                broadcast_epoch,
                frame.clone(),
            );
        } else if !self.st.web_follow_needs_idr {
            send_frame_to_web_subscribers_tagged(
                &self.cfg.web_subs,
                broadcast_epoch,
                frame.clone(),
            );
        } else {
            self.request_keyframe_throttled(Duration::from_millis(250));
        }
    }

    fn fan_out_pinned_ipad_web(&self, frame: &Arc<EncodedFrame>) {
        // Fan out directly to any Web viewer explicitly pinned to THIS iPad screen.
        if self.cfg.stop.load(Ordering::Acquire)
            || self.cfg.host_lock_paused_web.load(Ordering::Acquire)
            || self.cfg.web_lock_disconnecting.load(Ordering::Acquire)
        {
            return;
        }
        if frame.is_keyframe {
            if let Ok(mut cf) = self.cfg.custom_web_last_frames.lock() {
                let cur_fps = self.cfg.video.lock().map(|v| v.fps.max(1)).unwrap_or(30);
                let ep = self.cfg.web_source_epoch.load(Ordering::Acquire);
                cf.insert(self.cfg.my_ipad_screen_id.clone(), (ep, cur_fps, frame.clone()));
            }
        }
        send_frame_to_web_subscribers_for_target(
            &self.cfg.web_subs,
            &self.cfg.my_ipad_screen_id,
            frame.clone(),
        );
    }

    fn enqueue_frame_for_ipad(&mut self, frame: Arc<EncodedFrame>, ipad_locked_pause: bool) -> bool {
        if ipad_locked_pause || self.cfg.paused.load(Ordering::Acquire) {
            self.st.was_paused = true;
            self.st.pending_queue.clear();
            self.st.tx_stall_since = None;
            self.st.tx_stall_dropped_frames = 0;
            self.st.tx_stall_escalated = false;
            if ipad_locked_pause {
                self.st.last_sent_idr = None;
            }
            self.st.ipad_awaiting_idr = true;
            return true;
        }
        if self.st.tx_stall_escalated && !frame.is_keyframe {
            // While Wi-Fi TX is stalled, drop incoming P-frames cleanly before committing
            // without spamming keyframe requests; `drain_pending_frames()` probes readiness right after.
            self.cfg.flow.record_drops(1);
            self.st.stats_non_idr_drops += 1;
            self.st.tx_stall_dropped_frames = self.st.tx_stall_dropped_frames.saturating_add(1);
            return false;
        }
        if !self.cfg.all_intra && !frame.is_keyframe && self.st.ipad_awaiting_idr {
            self.st.stats_non_idr_drops += 1;
            self.request_keyframe_throttled(self.ipad_kf_interval());
            return false;
        }
        if frame.is_keyframe {
            // Fresh self-contained IDR resets the iPad queue cleanly to latest state.
            if !self.st.pending_queue.is_empty() {
                self.cfg
                    .flow
                    .record_drops(self.st.pending_queue.len() as u64);
                self.st.pending_queue.clear();
            }
            self.st.pending_queue.push_back((Instant::now(), frame));
            return false;
        }
        if self.st.pending_queue.len() < self.st.pending_cap {
            // Keep consecutive P-frame chain intact while waiting briefly for iPad ACK.
            self.st.pending_queue.push_back((Instant::now(), frame));
            return false;
        }
        // Sustained iPad stall (>4 consecutive frames): count ALL dropped
        // frames accurately (queued + incoming) and resync on IDR.
        let dropped_now = (self.st.pending_queue.len() as u64) + 1;
        self.cfg.flow.record_drops(dropped_now);
        self.st.stats_non_idr_drops += dropped_now;
        self.st.pending_queue.clear();
        if !self.cfg.all_intra {
            self.st.ipad_awaiting_idr = true;
            self.request_keyframe_throttled(self.ipad_kf_interval());
        }
        false
    }

    fn handle_recv_timeout(&mut self, is_paused: bool) {
        let cur_web_epoch = self.cfg.web_source_epoch.load(Ordering::Acquire);
        let follow_owner = self.cfg.web_follow_sid.load(Ordering::Acquire);
        let in_follow_mode =
            WebScreenMode::from_u8(self.cfg.web_screen_mode.load(Ordering::Acquire))
                == WebScreenMode::FollowIpad;
        let web_locked = self.cfg.host_lock_paused_web.load(Ordering::Acquire)
            || self.cfg.web_lock_disconnecting.load(Ordering::Acquire);
        if cur_web_epoch != self.st.last_web_source_epoch
            || !in_follow_mode
            || web_locked
            || (follow_owner != 0 && follow_owner != self.cfg.session_id)
        {
            self.st.last_web_source_epoch = cur_web_epoch;
            self.st.web_follow_needs_idr = true;
        }
        let owner_or_unclaimed = follow_owner == self.cfg.session_id || follow_owner == 0;
        let web_wants_idr =
            self.st.slot_awaiting_idr || (self.st.web_follow_needs_idr && owner_or_unclaimed);
        let shared_web_needs_kf = web_wants_idr
            && in_follow_mode
            && !web_locked
            && self.has_visible_web_subscriber();
        let ipad_needs_kf = !is_paused
            && self.st.tx_stall_since.is_none()
            && (self.st.ipad_awaiting_idr || self.st.slot_awaiting_idr);
        if !self.cfg.all_intra && (ipad_needs_kf || shared_web_needs_kf) {
            self.request_keyframe_throttled(Duration::from_millis(500));
        }
    }

    fn has_visible_web_subscriber(&self) -> bool {
        self.cfg
            .web_subs
            .lock()
            .ok()
            .is_some_and(|s| s.iter().any(|e| e.visible.load(Ordering::Acquire)))
    }

    fn handle_recv_disconnected(&self) {
        // Capture backend terminated unexpectedly — record runtime stderr & close data writer so session tears down.
        if self.cfg.stop.load(Ordering::SeqCst) {
            return;
        }
        let err_detail = self
            .cfg
            .hdl
            .try_lock()
            .ok()
            .and_then(|h| h.last_runtime_error())
            .unwrap_or_else(|| "采集/编码进程意外退出，视频流已中断".to_string());
        crate::log_events::emit(crate::log_events::LogEvent::CaptureFrameChannelClosed {
            session: crate::log_events::Sensitive(self.cfg.key.as_str()),
            detail: crate::log_events::Scrubbed(err_detail.as_str()),
        });
        SessionRegistry::record_capture_error_raw(
            &self.cfg.last_capture_err,
            "ipad",
            err_detail,
            false,
        );
        self.cfg.dw.close();
    }

    fn reconcile_pause_state(&mut self, skip_send_phase: &mut bool) -> bool {
        // Re-read pause state AFTER recv_timeout so a `StartStream` or host unlock wakeup
        // resumes immediately without waiting an extra 120ms cycle.
        let is_paused = self.is_ipad_paused();
        if is_paused {
            self.st.was_paused = true;
            self.st.pending_queue.clear();
            self.st.tx_stall_since = None;
            self.st.tx_stall_dropped_frames = 0;
            self.st.tx_stall_escalated = false;
            if self.cfg.host_lock_paused_ipad.load(Ordering::Acquire) {
                // Clear cached pre-lock IDR even on the quiet/Timeout path (when hardware
                // SCStream pause prevents any frames from arriving) so unlock never flashes
                // a stale pre-lock frame before a live post-unlock IDR arrives.
                self.st.last_sent_idr = None;
            }
            self.st.ipad_awaiting_idr = true;
            *skip_send_phase = true;
        } else if self.st.was_paused {
            // On StartStream resume, if a fresh live IDR did not already arrive in this tick,
            // seed pending_queue from THIS session's own last sent IDR for instant static display
            // while keeping `ipad_awaiting_idr = true` until a live IDR arrives!
            self.st.was_paused = false;
            let already_got_live_idr = self
                .st
                .pending_queue
                .back()
                .is_some_and(|(_, f)| f.is_keyframe);
            if !already_got_live_idr {
                self.st.ipad_awaiting_idr = true;
                if self.st.pending_queue.is_empty() {
                    if let Some(idr) = self.st.last_sent_idr.clone() {
                        self.st.pending_queue.push_back((Instant::now(), idr));
                    }
                }
                if let Ok(hdl) = self.cfg.hdl.try_lock() {
                    hdl.request_keyframe();
                }
            }
        }
        is_paused
    }

    fn enforce_pending_age_cap(&mut self) {
        // Enforce wall-clock age cap on queued IPPP frames (protects low-FPS 10-15fps modes
        // from delivering 267-400ms stale frames).
        if self.cfg.all_intra {
            return;
        }
        let is_stale = self
            .st
            .pending_queue
            .front()
            .is_some_and(|(enqueued_at, first_f)| {
                !first_f.is_keyframe && enqueued_at.elapsed() > self.st.max_pending_age
            });
        if is_stale {
            let stale_n = self.st.pending_queue.len() as u64;
            self.cfg.flow.record_drops(stale_n);
            self.st.stats_non_idr_drops += stale_n;
            self.st.pending_queue.clear();
            self.st.ipad_awaiting_idr = true;
            self.request_keyframe_throttled(Duration::from_millis(120));
        }
    }

    fn check_wifi_tx_readiness_before_send(&mut self) -> WifiTxGate {
        if self.cfg.is_usb {
            return WifiTxGate::Proceed;
        }
        match self.cfg.dw.send_readiness() {
            SendReadiness::Closed => {
                self.cfg.dw.close();
                crate::metrics::inc_wifi_disconnect("data_eof");
                info!(
                    "[{}] Wi-Fi data peer closed before frame commit; disconnecting",
                    self.cfg.key
                );
                WifiTxGate::Disconnect
            }
            SendReadiness::Congested { unsent_bytes } => {
                self.handle_wifi_tx_congested(unsent_bytes)
            }
            SendReadiness::Ready => {
                if let Some(since) = self.st.tx_stall_since.take() {
                    let dur_ms = since.elapsed().as_millis() as u64;
                    let dropped = std::mem::take(&mut self.st.tx_stall_dropped_frames);
                    let escalated = std::mem::take(&mut self.st.tx_stall_escalated);
                    if !escalated {
                        debug!(
                            "[{}] Wi-Fi TX transient backpressure cleared after {}ms",
                            self.cfg.key, dur_ms
                        );
                        return WifiTxGate::Proceed;
                    }
                    crate::metrics::inc_wifi_stall_recovery();
                    info!(
                        "[{}] Wi-Fi TX congestion auto-recovered after {}ms (dropped {} queued frames); requesting fresh IDR",
                        self.cfg.key, dur_ms, dropped
                    );
                    crate::debug_trace::record(
                        "abr",
                        "wifi_stall_recovered",
                        serde_json::json!({
                            "key": self.cfg.key,
                            "duration_ms": dur_ms,
                            "dropped_frames": dropped,
                            "abr_tier": self.st.abr.tier(),
                            "max_in_flight": self.cfg.flow.max_in_flight(),
                        }),
                    );
                    let has_fresh_idr = self
                        .st
                        .pending_queue
                        .front()
                        .is_some_and(|(_, f)| f.is_keyframe);
                    if !has_fresh_idr {
                        self.st.pending_queue.clear();
                        self.st.ipad_awaiting_idr = true;
                    }
                    self.request_keyframe_throttled(Duration::ZERO);
                }
                WifiTxGate::Proceed
            }
        }
    }

    fn handle_wifi_tx_congested(&mut self, unsent_bytes: usize) -> WifiTxGate {
        let since = match self.st.tx_stall_since {
            Some(ts) => ts,
            None => {
                let now = Instant::now();
                self.st.tx_stall_since = Some(now);
                self.st.tx_stall_dropped_frames = 0;
                self.st.tx_stall_escalated = false;
                return WifiTxGate::Hold;
            }
        };
        if !self.st.tx_stall_escalated {
            if since.elapsed() < Self::WIFI_TX_STALL_ESCALATE_GRACE {
                return WifiTxGate::Hold;
            }
            self.st.tx_stall_escalated = true;
            self.trigger_wifi_stall_emergency_step_down(unsent_bytes);
            warn!(
                "[{}] Wi-Fi TX queue congested (unsent={}B, elapsed={}ms) — holding new frames and stepping down ABR for automatic recovery",
                self.cfg.key,
                unsent_bytes,
                since.elapsed().as_millis()
            );
            crate::debug_trace::record(
                "abr",
                "wifi_stall_entered",
                serde_json::json!({
                    "key": self.cfg.key,
                    "unsent_bytes": unsent_bytes,
                    "abr_tier": self.st.abr.tier(),
                    "max_in_flight": self.cfg.flow.max_in_flight(),
                }),
            );
        }
        self.handle_wifi_tx_escalated(since, unsent_bytes)
    }

    fn handle_wifi_tx_escalated(&mut self, since: Instant, unsent_bytes: usize) -> WifiTxGate {
        let dropped_now = self.st.pending_queue.len() as u64;
        if dropped_now > 0 {
            self.cfg.flow.record_drops(dropped_now);
            self.st.stats_non_idr_drops += dropped_now;
            self.st.tx_stall_dropped_frames =
                self.st.tx_stall_dropped_frames.saturating_add(dropped_now);
            self.st.pending_queue.clear();
        }
        self.st.ipad_awaiting_idr = true;
        let timeout_secs = self
            .cfg
            .wifi_send_timeout_secs
            .load(Ordering::Acquire)
            .clamp(
                crate::user_config::MIN_WIFI_SEND_TIMEOUT_SECS,
                crate::user_config::MAX_WIFI_SEND_TIMEOUT_SECS,
            );
        let dead_link_ceiling = Duration::from_secs(timeout_secs.saturating_mul(2).max(20));
        if since.elapsed() >= dead_link_ceiling {
            let err_msg = format!(
                "TX queue remained congested for {}ms (unsent={}B, deadline={}s, SO_SNDTIMEO={}s) — write timeout",
                since.elapsed().as_millis(),
                unsent_bytes,
                dead_link_ceiling.as_secs(),
                timeout_secs,
            );
            crate::metrics::inc_wifi_disconnect("send_timeout");
            crate::log_events::emit(crate::log_events::LogEvent::WifiVideoSendFailed {
                session: crate::log_events::Sensitive(&self.cfg.key),
                sent_frames: crate::log_events::Public(self.st.sent_frames),
                err: crate::log_events::Scrubbed(&err_msg),
            });
            self.cfg.dw.close();
            return WifiTxGate::Disconnect;
        }
        WifiTxGate::Hold
    }

    fn trigger_wifi_stall_emergency_step_down(&mut self, unsent_bytes: usize) {
        let now = Instant::now();
        let (cur_vs, base_edge) = self.resolve_effective_video_and_edge();
        let abr_active = self.cfg.supports_live_abr && cur_vs.adaptive_quality;
        if abr_active {
            if let Some((old_t, new_t)) = self.st.abr.emergency_step_down(2, now) {
                let targets = AbrTargets::compute(
                    new_t,
                    cur_vs.fps.max(5),
                    cur_vs.bitrate_mbps.max(2),
                    base_edge,
                );
                self.st.pending_abr_apply = Some((old_t, new_t, targets));
                let sample = AbrWindowSample::default();
                let rtt_ms = self.cfg.flow.ewma_rtt_ms();
                self.maybe_apply_pending_abr(&sample, rtt_ms);
            }
        }
        if self.cfg.auto_mif.load(Ordering::Acquire) {
            if let Some((old_limit, new_limit)) = self.st.inflight_ctrl.emergency_shrink(1, now) {
                self.cfg.flow.set_max_in_flight(new_limit);
                info!(
                    "[{}] Emergency auto max_in_flight {old_limit} -> {new_limit} (Wi-Fi TX stall, unsent={}B)",
                    self.cfg.key, unsent_bytes
                );
            } else if self.cfg.flow.max_in_flight() != self.st.inflight_ctrl.limit() {
                self.cfg.flow.set_max_in_flight(self.st.inflight_ctrl.limit());
            }
        }
    }

    fn drain_pending_frames(&mut self) -> bool {
        if self.st.pending_queue.is_empty() {
            if self.st.tx_stall_since.is_some() {
                return self.check_wifi_tx_readiness_before_send() != WifiTxGate::Disconnect;
            }
            return true;
        }
        // Drain at most 2 queued frames per loop iteration so `frame_rx` is polled promptly
        // and shared-mode Web viewers never suffer `slot_overwritten > 0` during catch-up bursts.
        let mut drained_this_tick: usize = 0;
        let mut prev_drained_bytes: usize = 0;
        while drained_this_tick < 2 {
            if self.st.pending_queue.is_empty() {
                break;
            }
            match self.check_wifi_tx_readiness_before_send() {
                WifiTxGate::Proceed => {}
                WifiTxGate::Hold => return true,
                WifiTxGate::Disconnect => return false,
            }
            let Some((_, frame)) = self.st.pending_queue.front().cloned() else {
                break;
            };
            if !self.cfg.flow.try_acquire_send_no_drop_count() {
                // Hold consecutive P-frames so once an ACK wakes us, the intact chain drains smoothly!
                self.st.abr_win_flow_blocked = self.st.abr_win_flow_blocked.saturating_add(1);
                break;
            }
            // Gentle Wi-Fi burst pacing: avoid slamming two large frames back-to-back into
            // a shallow AP TX queue right after a jitter recovery wakeup.
            if !self.cfg.is_usb && drained_this_tick > 0 && prev_drained_bytes >= 32 * 1024 {
                thread::sleep(Duration::from_millis(2));
            }
            self.st.pending_queue.pop_front();
            drained_this_tick += 1;
            prev_drained_bytes = frame.annex_b.len();
            if !self.send_single_video_frame(frame) {
                return false;
            }
        }
        true
    }

    fn send_single_video_frame(&mut self, frame: Arc<EncodedFrame>) -> bool {
        let frame_len = frame.annex_b.len();
        let (hdr, hdr_len) = build_video_header(
            frame.width,
            frame.height,
            frame.bytes_per_row,
            COMPRESSION_H264,
            self.cfg.proto_ver,
        );
        let send_t0 = Instant::now();
        if let Err(e) = self
            .cfg
            .dw
            .send_frame_parts(&[&hdr[..hdr_len], &frame.annex_b])
        {
            let err_msg = format!("{e:#}");
            if self.cfg.is_usb {
                crate::metrics::inc_usb_disconnect("write_error");
                crate::log_events::emit(crate::log_events::LogEvent::UsbVideoSendFailed {
                    session: crate::log_events::Sensitive(&self.cfg.key),
                    sent_frames: crate::log_events::Public(self.st.sent_frames),
                    err: crate::log_events::Scrubbed(&err_msg),
                });
            } else {
                let reason = if is_wifi_send_timeout_err(&e, &err_msg) {
                    "send_timeout"
                } else {
                    "write_error"
                };
                crate::metrics::inc_wifi_disconnect(reason);
                crate::log_events::emit(crate::log_events::LogEvent::WifiVideoSendFailed {
                    session: crate::log_events::Sensitive(&self.cfg.key),
                    sent_frames: crate::log_events::Public(self.st.sent_frames),
                    err: crate::log_events::Scrubbed(&err_msg),
                });
            }
            self.cfg.dw.close();
            return false;
        }
        let send_elapsed = send_t0.elapsed();
        let send_ms = send_elapsed.as_millis() as u64;
        let now_sent = Instant::now();
        if let Some(prev) = self.st.last_sent_frame_at {
            crate::metrics::observe_frame_interval(
                "ipad",
                now_sent.saturating_duration_since(prev),
            );
        }
        self.st.last_sent_frame_at = Some(now_sent);
        crate::metrics::inc_frames_sent("ipad");
        crate::metrics::observe_frame_bytes(frame.is_keyframe, frame_len);
        crate::metrics::observe_frame_write_duration("ipad", send_elapsed);
        self.st.abr_win_sent += 1;
        self.st.abr_win_bytes += frame_len as u64;
        self.st.abr_win_send_ms_sum += send_ms;
        self.st.abr_win_max_send_ms = self.st.abr_win_max_send_ms.max(send_ms);

        if frame.is_keyframe {
            self.st.last_sent_idr = Some(frame);
        }
        self.st.sent_frames += 1;
        self.cfg
            .telemetry
            .frames_sent
            .store(self.st.sent_frames, Ordering::Relaxed);
        self.st.stats_frames += 1;
        self.st.stats_bytes += frame_len as u64;
        self.st.stats_max_bytes = self.st.stats_max_bytes.max(frame_len);
        if self.st.sent_frames == 1 || self.st.sent_frames.is_multiple_of(300) {
            debug!(
                "[{}] streamed frame #{} ({}x{}, {}B H.264, in_flight={}, backpressure_drops={})",
                self.cfg.key,
                self.st.sent_frames,
                self.st.last_logged_size.0,
                self.st.last_logged_size.1,
                frame_len,
                self.cfg.flow.in_flight(),
                self.cfg.flow.dropped_frames()
            );
        }
        true
    }

    fn check_video_gen_bump(&mut self) {
        // Check for runtime video setting / ResolutionChange / OrientationChange generation bumps
        // BEFORE the 200ms focus-FPS check so a stale ABR tier can never overwrite a fresh
        // `reconfigure()` (P1-B3).
        let cur_video_gen = self.cfg.video_gen.load(Ordering::Acquire);
        if cur_video_gen != self.st.last_video_gen {
            self.st.last_video_gen = cur_video_gen;
            self.st.abr.reset(Instant::now());
            self.st.pending_abr_apply = None;
            self.st.last_applied_stream = None;
            self.st.applied_unfocused_halved = false;
            self.st.last_sent_idr = None;
        }
    }

    fn resolve_effective_video_and_edge(&self) -> (VideoSettings, u32) {
        let dev_prefs = self
            .cfg
            .fingerprint
            .as_deref()
            .and_then(|fp| self.cfg.trust_store.get_device(fp))
            .map(|d| d.prefs);
        let cur_vs = SessionRegistry::overlay_device_prefs(
            self.cfg.video.lock().unwrap().clone(),
            dev_prefs.as_ref(),
            self.cfg.low_power.load(Ordering::Acquire),
        );
        let live_hs = self
            .cfg
            .sessions
            .try_lock()
            .ok()
            .and_then(|m| m.get(&self.cfg.key).and_then(|s| s.handshake.clone()))
            .unwrap_or_else(|| self.cfg.hs.clone());
        let base_edge = SessionRegistry::effective_ipad_max_pixel_edge(&live_hs, &cur_vs);
        (cur_vs, base_edge)
    }

    fn maybe_tick_focus_fps(&mut self) {
        // Fast cursor-focus check (~200ms): halve iPad FPS after 1.5s unfocused and restore
        // full FPS instantaneously (<200ms) the moment the cursor enters the iPad display.
        // Only runs on backends that support live stream FPS/quality updates (`live_abr_quality`)
        // so Linux/Windows FFmpeg backends never waste cursor polling or misreport halved FPS.
        if !self.cfg.supports_live_abr
            || self.st.last_focus_check.elapsed() < Duration::from_millis(200)
        {
            return;
        }
        self.st.last_focus_check = Instant::now();
        let want_half_unfocused = self
            .cfg
            .video
            .lock()
            .map(|v| v.half_fps_when_unfocused)
            .unwrap_or(false);
        if !want_half_unfocused {
            self.st.desired_unfocused_halved = false;
            self.st.last_cursor_on_ipad = Instant::now();
        } else if let Ok(hdl) = self.cfg.hdl.try_lock() {
            if let Some(cur) = hdl.query_cursor() {
                if cur.visible {
                    self.st.last_cursor_on_ipad = Instant::now();
                    self.st.desired_unfocused_halved = false;
                } else if !self.st.desired_unfocused_halved
                    && self.st.last_cursor_on_ipad.elapsed() >= Self::UNFOCUSED_GRACE
                {
                    self.st.desired_unfocused_halved = true;
                }
            }
        }
        if self.st.desired_unfocused_halved != self.st.applied_unfocused_halved
            && !self.cfg.stop.load(Ordering::SeqCst)
        {
            self.apply_focus_fps_change();
        }
    }

    fn apply_focus_fps_change(&mut self) {
        let (cur_vs, base_edge) = self.resolve_effective_video_and_edge();
        let targets = AbrTargets::compute(
            self.st.abr.tier(),
            cur_vs.fps.max(5),
            cur_vs.bitrate_mbps.max(2),
            base_edge,
        );
        let eff_fps = if self.st.desired_unfocused_halved {
            (targets.fps / 2).max(5)
        } else {
            targets.fps
        };
        let Ok(mut hdl) = self.cfg.hdl.try_lock() else {
            return;
        };
        if self.st.last_applied_stream == Some((eff_fps, targets.bitrate_mbps, targets.max_pixel_edge))
        {
            self.st.applied_unfocused_halved = self.st.desired_unfocused_halved;
            return;
        }
        debug!(
            "[{}] Cursor focus {}: streaming FPS -> {eff_fps}fps (base={}fps)",
            self.cfg.key,
            if self.st.desired_unfocused_halved {
                "left iPad"
            } else {
                "entered iPad"
            },
            targets.fps
        );
        if let Err(e) =
            hdl.update_stream_quality(eff_fps, targets.bitrate_mbps, targets.max_pixel_edge)
        {
            warn!(
                "[{}] Focus FPS update failed (will retry): {e:#}",
                self.cfg.key
            );
        } else {
            self.st.last_applied_stream =
                Some((eff_fps, targets.bitrate_mbps, targets.max_pixel_edge));
            self.st.applied_unfocused_halved = self.st.desired_unfocused_halved;
            if let Ok(mut st) = self.cfg.abr_status.lock() {
                st.target_fps = eff_fps;
                st.unfocused_fps_halved = eff_fps < targets.fps;
            }
        }
    }

    fn maybe_tick_abr_window(&mut self) {
        // Evaluate network-adaptive quality (ABR) once per second.
        if self.st.abr_win_start.elapsed() < Duration::from_secs(1) {
            return;
        }
        let now = Instant::now();
        let cur_gen = self.cfg.video_gen.load(Ordering::Acquire);
        let (cur_vs, base_edge) = self.resolve_effective_video_and_edge();
        let cur_drops_total = self.cfg.flow.dropped_frames();
        let win_drops = cur_drops_total.saturating_sub(self.st.abr_prev_drops_total);
        self.st.abr_prev_drops_total = cur_drops_total;

        let avg_send_ms = if self.st.abr_win_sent > 0 {
            self.st.abr_win_send_ms_sum as f64 / self.st.abr_win_sent as f64
        } else {
            0.0
        };
        let rtt_ms = self.cfg.flow.ewma_rtt_ms();
        let limit = self.cfg.flow.max_in_flight();
        let sample = AbrWindowSample {
            sent_frames: self.st.abr_win_sent,
            dropped_frames: win_drops,
            avg_send_ms,
            max_send_ms: self.st.abr_win_max_send_ms,
            avg_ack_rtt_ms: rtt_ms,
            in_flight_saturated: limit > 0 && self.st.abr_win_flow_blocked > 0,
        };

        let (abr_active, target_change) =
            self.evaluate_abr_tier_step(cur_gen, &cur_vs, &sample, now);
        let targets = AbrTargets::compute(
            self.st.abr.tier(),
            cur_vs.fps.max(5),
            cur_vs.bitrate_mbps.max(2),
            base_edge,
        );
        let eff_fps = if self.st.applied_unfocused_halved {
            (targets.fps / 2).max(5)
        } else {
            targets.fps
        };
        self.update_abr_telemetry(abr_active, targets, eff_fps, rtt_ms);
        // Use `targets.fps` (not unfocused-halved `eff_fps`) so cursor moves between Mac and iPad
        // do not shrink/expand `max_in_flight` back and forth.
        self.tick_auto_max_in_flight(&sample, targets.fps, rtt_ms, now);
        if !self.cfg.all_intra {
            let (next_cap, next_age) = self.st.inflight_ctrl.suggested_pending_budget();
            self.st.pending_cap = next_cap;
            self.st.max_pending_age = next_age;
        }
        if let Some((old_t, new_t)) = target_change {
            self.st.pending_abr_apply = Some((old_t, new_t, targets));
        }
        self.maybe_apply_pending_abr(&sample, rtt_ms);

        self.st.abr_win_start = now;
        self.st.abr_win_sent = 0;
        self.st.abr_win_bytes = 0;
        self.st.abr_win_flow_blocked = 0;
        self.st.abr_win_send_ms_sum = 0;
        self.st.abr_win_max_send_ms = 0;
    }

    fn evaluate_abr_tier_step(
        &mut self,
        cur_gen: u64,
        cur_vs: &VideoSettings,
        sample: &AbrWindowSample,
        now: Instant,
    ) -> (bool, Option<(u8, u8)>) {
        let abr_active = self.cfg.supports_live_abr && cur_vs.adaptive_quality;
        self.st.abr.set_sensitivity(cur_vs.abr_sensitivity);
        let mut target_change: Option<(u8, u8)> = None;
        if cur_gen != self.st.last_video_gen {
            self.st.last_video_gen = cur_gen;
            self.st.abr.reset(now);
            self.st.pending_abr_apply = None;
            self.st.last_applied_stream = None;
            self.st.applied_unfocused_halved = false;
            self.st.last_sent_idr = None;
        } else if !abr_active {
            let prev_t = self.st.abr.tier();
            if self.st.abr.reset(now) {
                target_change = Some((prev_t, 0));
            }
        } else {
            let prev_t = self.st.abr.tier();
            if let Some(new_t) = self.st.abr.evaluate(sample, now) {
                target_change = Some((prev_t, new_t));
            }
        }
        (abr_active, target_change)
    }

    fn update_abr_telemetry(
        &self,
        abr_active: bool,
        targets: AbrTargets,
        eff_fps: u32,
        rtt_ms: Option<f64>,
    ) {
        if let Ok(mut st) = self.cfg.abr_status.lock() {
            *st = AbrStatusSnapshot {
                enabled: abr_active,
                tier: targets.tier,
                scale_pct: targets.scale_pct,
                target_fps: eff_fps,
                target_bitrate_mbps: targets.bitrate_mbps,
                rtt_ms: rtt_ms.map(|r| r.round() as u32),
                unfocused_fps_halved: eff_fps < targets.fps,
            };
        }
        let win_secs = self.st.abr_win_start.elapsed().as_secs_f64().max(0.2);
        let fps_x10 = ((self.st.abr_win_sent as f64 / win_secs) * 10.0).round() as u32;
        let kbps = ((self.st.abr_win_bytes as f64 * 8.0) / (win_secs * 1000.0)).round() as u32;
        self.cfg
            .telemetry
            .actual_fps_x10
            .store(fps_x10, Ordering::Relaxed);
        self.cfg
            .telemetry
            .actual_bitrate_kbps
            .store(kbps, Ordering::Relaxed);
        if let Ok(hdl) = self.cfg.hdl.try_lock() {
            if let Some(lbl) = hdl.backend_label() {
                if let Ok(mut b) = self.cfg.telemetry.backend_label.lock() {
                    *b = Some(lbl);
                }
            }
        }
    }

    fn tick_auto_max_in_flight(
        &mut self,
        sample: &AbrWindowSample,
        eff_fps: u32,
        rtt_ms: Option<f64>,
        now: Instant,
    ) {
        // Adaptive in-flight window control (when auto mode is active).
        if !self.cfg.auto_mif.load(Ordering::Acquire) {
            self.st
                .inflight_ctrl
                .sync_manual(self.cfg.flow.max_in_flight(), now);
            return;
        }
        // Reconcile live flow window with controller state after manual -> auto transitions (Iter-9 P2-C1).
        if self.cfg.flow.max_in_flight() != self.st.inflight_ctrl.limit() {
            self.cfg
                .flow
                .set_max_in_flight(self.st.inflight_ctrl.limit());
        }
        if let Some(new_limit) = self.st.inflight_ctrl.evaluate(sample, eff_fps, now) {
            let old_limit = self.cfg.flow.max_in_flight();
            self.cfg.flow.set_max_in_flight(new_limit);
            debug!(
                "[{}] Auto max_in_flight {old_limit} -> {new_limit} ({}, fps={}, avg_send={:.1}ms, rtt={})",
                self.cfg.key,
                if self.cfg.is_usb { "USB" } else { "Wi-Fi" },
                eff_fps,
                sample.avg_send_ms,
                rtt_ms
                    .map(|r| format!("{r:.0}ms"))
                    .unwrap_or_else(|| "n/a".to_string())
            );
            crate::debug_trace::record(
                "abr",
                "in_flight_window_change",
                serde_json::json!({
                    "key": self.cfg.key,
                    "transport": if self.cfg.is_usb { "usb" } else { "wifi" },
                    "from": old_limit,
                    "to": new_limit,
                    "target_fps": eff_fps,
                    "avg_send_ms": sample.avg_send_ms,
                    "rtt_ms": rtt_ms,
                }),
            );
        }
    }

    fn maybe_apply_pending_abr(&mut self, sample: &AbrWindowSample, rtt_ms: Option<f64>) {
        let Some((old_t, new_t, apply_t)) = self.st.pending_abr_apply else {
            return;
        };
        if self.cfg.stop.load(Ordering::SeqCst) {
            return;
        }
        let Ok(mut hdl) = self.cfg.hdl.try_lock() else {
            return;
        };
        let spec = tier_spec(new_t);
        if new_t > old_t {
            crate::metrics::inc_abr_downgrade();
        }
        info!(
            "[{}] ABR tier {old_t} -> {new_t} ({}): {}% stream, {}fps, {}Mbps, max_edge={}px (win sent={}, drops={}, avg_send={:.1}ms, rtt={})",
            self.cfg.key,
            spec.label,
            apply_t.scale_pct,
            apply_t.fps,
            apply_t.bitrate_mbps,
            apply_t.max_pixel_edge,
            sample.sent_frames,
            sample.dropped_frames,
            sample.avg_send_ms,
            rtt_ms
                .map(|r| format!("{r:.0}ms"))
                .unwrap_or_else(|| "n/a".to_string())
        );
        crate::debug_trace::record(
            "abr",
            "tier_change",
            serde_json::json!({
                "key": self.cfg.key,
                "from_tier": old_t,
                "to_tier": new_t,
                "scale_pct": apply_t.scale_pct,
                "target_fps": apply_t.fps,
                "target_bitrate_mbps": apply_t.bitrate_mbps,
                "target_max_edge": apply_t.max_pixel_edge,
                "win_sent": sample.sent_frames,
                "win_drops": sample.dropped_frames,
                "avg_send_ms": sample.avg_send_ms,
                "max_send_ms": sample.max_send_ms,
                "rtt_ms": rtt_ms,
            }),
        );
        let apply_fps = if self.st.desired_unfocused_halved {
            (apply_t.fps / 2).max(5)
        } else {
            apply_t.fps
        };
        if let Err(e) =
            hdl.update_stream_quality(apply_fps, apply_t.bitrate_mbps, apply_t.max_pixel_edge)
        {
            let err_msg = format!("{e:#}");
            crate::log_events::emit(crate::log_events::LogEvent::AbrQualityUpdateFailed {
                scope: crate::log_events::Sensitive(self.cfg.key.as_str()),
                err: crate::log_events::Scrubbed(&err_msg),
            });
        } else {
            self.st.last_applied_stream =
                Some((apply_fps, apply_t.bitrate_mbps, apply_t.max_pixel_edge));
            self.st.applied_unfocused_halved = self.st.desired_unfocused_halved;
            self.st.pending_abr_apply = None;
            if let Ok(mut st) = self.cfg.abr_status.lock() {
                st.enabled = true;
                st.tier = apply_t.tier;
                st.scale_pct = apply_t.scale_pct;
                st.target_fps = apply_fps;
                st.target_bitrate_mbps = apply_t.bitrate_mbps;
                st.unfocused_fps_halved = apply_fps < apply_t.fps;
            }
        }
    }

    fn maybe_record_debug_stats(&mut self, is_paused: bool) {
        if !crate::debug_trace::is_enabled()
            || self.st.stats_started.elapsed() < Duration::from_secs(2)
        {
            return;
        }
        let elapsed_ms = self.st.stats_started.elapsed().as_millis() as u64;
        let avg_bytes = self
            .st
            .stats_bytes
            .checked_div(self.st.stats_frames)
            .unwrap_or(0);
        crate::debug_trace::record(
            "stream",
            "stats",
            serde_json::json!({
                "key": self.cfg.key,
                "window_ms": elapsed_ms,
                "pixel_width": self.st.last_logged_size.0,
                "pixel_height": self.st.last_logged_size.1,
                "sent_frames_window": self.st.stats_frames,
                "sent_frames_total": self.st.sent_frames,
                "avg_frame_bytes": avg_bytes,
                "max_frame_bytes": self.st.stats_max_bytes,
                "in_flight": self.cfg.flow.in_flight(),
                "backpressure_drops_total": self.cfg.flow.dropped_frames(),
                "non_idr_drops_window": self.st.stats_non_idr_drops,
                "abr_tier": self.st.abr.tier(),
                "paused": is_paused,
            }),
        );
        self.st.stats_started = Instant::now();
        self.st.stats_frames = 0;
        self.st.stats_bytes = 0;
        self.st.stats_max_bytes = 0;
        self.st.stats_non_idr_drops = 0;
    }
}

/// Extract one or more `bplist` payloads from a Data-channel / USB PeerTalk frame.
pub(super) fn extract_bplist_payloads(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.starts_with(b"bplist") {
        return vec![bytes];
    }
    // Try coalesced `[u32_le len][bplist...]` and `[u32_be len][bplist...]` streams.
    // If a trailing coalesced chunk is truncated, preserve any already-validated leading chunks.
    let mut best_prefix: Vec<&[u8]> = Vec::new();
    for big_endian in [false, true] {
        let mut out = Vec::new();
        let mut off = 0usize;
        let mut ok = true;
        while off + 4 <= bytes.len() {
            let len = if big_endian {
                u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
                    as usize
            } else {
                u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
                    as usize
            };
            off += 4;
            if len < 8 || off + len > bytes.len() || !bytes[off..off + len].starts_with(b"bplist") {
                ok = false;
                break;
            }
            out.push(&bytes[off..off + len]);
            off += len;
        }
        if ok && off == bytes.len() && !out.is_empty() {
            return out;
        }
        if out.len() > best_prefix.len() {
            best_prefix = out;
        }
    }
    if !best_prefix.is_empty() {
        return best_prefix;
    }
    // Fallback: locate an embedded `bplist` marker after a small (<=32B) transport header.
    let scan_limit = bytes.len().min(38);
    if let Some(pos) = bytes[..scan_limit]
        .windows(6)
        .position(|w| w == b"bplist")
    {
        return vec![&bytes[pos..]];
    }
    vec![bytes]
}

fn is_wifi_send_timeout_err(err: &anyhow::Error, err_msg: &str) -> bool {
    crate::diagnostics::parse_wifi_send_timeout_evidence(err_msg).is_some()
        || err.chain().any(|cause| {
            cause.downcast_ref::<std::io::Error>().is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                )
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AbrSensitivity, QualityPreset};
    use crate::platform::{bounded_frame_channel, CaptureHandle};
    use crate::transport::FrameWriter;

    struct StallableMockWriter {
        readiness: Mutex<SendReadiness>,
        sent_frames: AtomicU64,
        closed: AtomicBool,
    }

    impl StallableMockWriter {
        fn new() -> Self {
            Self {
                readiness: Mutex::new(SendReadiness::Ready),
                sent_frames: AtomicU64::new(0),
                closed: AtomicBool::new(false),
            }
        }

        fn set_readiness(&self, state: SendReadiness) {
            *self.readiness.lock().unwrap() = state;
        }
    }

    impl FrameWriter for StallableMockWriter {
        fn send_frame(&self, _payload: &[u8]) -> Result<()> {
            if self.closed.load(Ordering::Acquire) {
                anyhow::bail!("mock writer closed");
            }
            self.sent_frames.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }

        fn send_frame_parts(&self, _parts: &[&[u8]]) -> Result<()> {
            if self.closed.load(Ordering::Acquire) {
                anyhow::bail!("mock writer closed");
            }
            self.sent_frames.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }

        fn close(&self) {
            self.closed.store(true, Ordering::Release);
        }

        fn send_readiness(&self) -> SendReadiness {
            if self.closed.load(Ordering::Acquire) {
                SendReadiness::Closed
            } else {
                *self.readiness.lock().unwrap()
            }
        }
    }

    struct MockCaptureHandle {
        kf_requests: Arc<AtomicU64>,
        quality_updates: Arc<Mutex<Vec<(u32, u32, u32)>>>,
    }

    impl CaptureHandle for MockCaptureHandle {
        fn resize(&mut self, _width: u32, _height: u32) -> Result<()> {
            Ok(())
        }
        fn request_keyframe(&self) {
            self.kf_requests.fetch_add(1, Ordering::AcqRel);
        }
        fn update_stream_quality(
            &mut self,
            fps: u32,
            bitrate_mbps: u32,
            max_pixel_edge: u32,
        ) -> Result<()> {
            self.quality_updates
                .lock()
                .unwrap()
                .push((fps, bitrate_mbps, max_pixel_edge));
            Ok(())
        }
        fn inject_input(&self, _event: &InputEvent) -> Result<()> {
            Ok(())
        }
        fn query_cursor(&self) -> Option<CursorState> {
            None
        }
        fn stop(&mut self) {}
    }

    fn make_idr_frame() -> Arc<EncodedFrame> {
        // Valid Annex-B SPS (type 7, len >= 4) + PPS (type 8) + IDR slice (type 5, len >= 2)
        Arc::new(EncodedFrame {
            width: 1024,
            height: 768,
            bytes_per_row: 1024 * 4,
            is_keyframe: true,
            annex_b: vec![
                0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1E, 0x88, // SPS
                0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, // PPS
                0, 0, 0, 1, 0x65, 0x88, 0x84, 0x21, // IDR
            ],
        })
    }

    fn make_p_frame() -> Arc<EncodedFrame> {
        Arc::new(EncodedFrame {
            width: 1024,
            height: 768,
            bytes_per_row: 1024 * 4,
            is_keyframe: false,
            annex_b: vec![0, 0, 0, 1, 0x41, 0x9A, 0x24, 0x6C],
        })
    }

    fn test_video_settings() -> VideoSettings {
        VideoSettings {
            width: 0,
            height: 0,
            fps: 60,
            bitrate_mbps: 16,
            hidpi: 2,
            integer_scale: false,
            max_pixel_edge: 0,
            adaptive_quality: true,
            abr_sensitivity: AbrSensitivity::Balanced,
            half_fps_when_unfocused: false,
            quality: QualityPreset::Balanced,
            web_width: 1280,
            web_height: 720,
            web_fps: 30,
            web_bitrate_mbps: 16,
            web_hidpi: 1,
            web_max_pixel_edge: 0,
            web_quality: QualityPreset::Balanced,
        }
    }

    fn test_handshake() -> ClientHandshake {
        ClientHandshake {
            uid: "test-ipad-uid".into(),
            name: "Test iPad".into(),
            model: "iPad".into(),
            system_name: "iPadOS".into(),
            system_version: "17.0".into(),
            client_version: "2.0".into(),
            data_protocol_version: 5,
            orientation: 0,
            screen_width: 1024,
            screen_height: 768,
            udp_port: 0,
            supports_telemetry_cursor: false,
            supports_mirror_mode: true,
            supports_shared_main_mode: true,
            max_compression: None,
            preferred_compression: None,
            preferred_fps: Some(60),
        }
    }

    fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        pred()
    }

    #[test]
    fn wifi_tx_stall_auto_recovers_without_disconnect_and_requests_idr() {
        let before = crate::metrics::wifi_abr_metrics_snapshot();
        let (frame_tx, frame_rx) = bounded_frame_channel(8);
        let writer = Arc::new(StallableMockWriter::new());
        let flow = Arc::new(FlowControl::new(4));
        let stop = Arc::new(AtomicBool::new(false));
        let kf_requests = Arc::new(AtomicU64::new(0));
        let quality_updates = Arc::new(Mutex::new(Vec::new()));
        let hdl: SharedCaptureHandle = Arc::new(Mutex::new(Box::new(MockCaptureHandle {
            kf_requests: kf_requests.clone(),
            quality_updates: quality_updates.clone(),
        })));
        let abr_status = Arc::new(Mutex::new(AbrStatusSnapshot::default()));

        let cfg = IpadStreamConfig {
            key: "192.168.1.99".into(),
            session_id: 1,
            capture_gen: 1,
            proto_ver: 5,
            is_usb: false,
            all_intra: false,
            supports_live_abr: true,
            my_ipad_screen_id: "ipad:test".into(),
            fingerprint: None,
            hs: test_handshake(),
            stop: stop.clone(),
            dw: writer.clone(),
            flow: flow.clone(),
            hdl,
            frame_rx,
            paused: Arc::new(AtomicBool::new(false)),
            host_lock_paused_ipad: Arc::new(AtomicBool::new(false)),
            host_lock_paused_web: Arc::new(AtomicBool::new(false)),
            web_lock_disconnecting: Arc::new(AtomicBool::new(false)),
            web_subs: Arc::new(Mutex::new(Vec::new())),
            last_ipad_web_frame: Arc::new(Mutex::new(None)),
            custom_web_last_frames: Arc::new(Mutex::new(HashMap::new())),
            web_screen_mode: Arc::new(AtomicU8::new(WebScreenMode::FollowIpad.as_u8())),
            web_follow_sid: Arc::new(AtomicU64::new(0)),
            web_source_epoch: Arc::new(AtomicU64::new(1)),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            actual_size: Arc::new(Mutex::new((0, 0))),
            frame_seq: Arc::new(AtomicU64::new(0)),
            auto_shot: Arc::new(super::super::auto_screenshot::AutoScreenshotManager::new(
                crate::user_config::AutoScreenshotConfig::default(),
            )),
            telemetry: Arc::new(StreamTelemetry::default()),
            last_capture_err: Arc::new(Mutex::new(None)),
            abr_status: abr_status.clone(),
            video: Arc::new(Mutex::new(test_video_settings())),
            video_gen: Arc::new(AtomicU64::new(1)),
            trust_store: Arc::new(TrustStore::load(None)),
            low_power: Arc::new(AtomicBool::new(false)),
            auto_mif: Arc::new(AtomicBool::new(true)),
            wifi_send_timeout_secs: Arc::new(AtomicU64::new(8)),
        };

        let handle = thread::spawn(move || IpadStreamLoop::new(cfg).run());

        // 1. Send initial IDR + P-frame while socket is Ready.
        frame_tx.send_latest_shared(1, make_idr_frame());
        frame_tx.send_latest_shared(2, make_p_frame());
        assert!(
            wait_until(Duration::from_secs(1), || {
                writer.sent_frames.load(Ordering::Acquire) >= 2
            }),
            "initial IDR + P-frame should be sent when Ready"
        );
        let sent_before_stall = writer.sent_frames.load(Ordering::Acquire);

        // 2. Simulate Wi-Fi TX queue saturation (128 KiB unsent) and push several frames.
        writer.set_readiness(SendReadiness::Congested {
            unsent_bytes: 128 * 1024,
        });
        for seq in 3..=7 {
            let f = if seq == 3 { make_idr_frame() } else { make_p_frame() };
            frame_tx.send_latest_shared(seq, f);
            thread::sleep(Duration::from_millis(8));
        }

        // Wait past the 200ms transient grace until the loop escalates, drops stale frames & steps down ABR.
        assert!(
            wait_until(Duration::from_secs(1), || {
                flow.dropped_frames() >= 3
                    && flow.max_in_flight() == 1
                    && abr_status.lock().unwrap().tier >= 2
            }),
            "sustained congested TX queue must drop stale frames and escalate ABR/in_flight after grace"
        );
        assert!(
            !writer.closed.load(Ordering::Acquire),
            "Wi-Fi TX stall must NOT disconnect the session"
        );
        assert_eq!(
            writer.sent_frames.load(Ordering::Acquire),
            sent_before_stall,
            "zero frames may be committed to writer while TX queue is congested"
        );
        assert_eq!(
            flow.max_in_flight(),
            1,
            "auto_mif must shrink max_in_flight to 1 on Wi-Fi TX stall"
        );
        assert!(
            abr_status.lock().unwrap().tier >= 2,
            "emergency ABR step-down must advance tier >= 2 on Wi-Fi TX stall"
        );
        assert!(
            !quality_updates.lock().unwrap().is_empty(),
            "emergency ABR step-down must invoke update_stream_quality"
        );

        // 3. Socket drains back to Ready -> auto-recovery triggers without disconnecting!
        let kf_before_recovery = kf_requests.load(Ordering::Acquire);
        writer.set_readiness(SendReadiness::Ready);
        assert!(
            wait_until(Duration::from_secs(2), || {
                crate::metrics::wifi_abr_metrics_snapshot().wifi_stall_recoveries_total
                    > before.wifi_stall_recoveries_total
                    && kf_requests.load(Ordering::Acquire) > kf_before_recovery
            }),
            "auto-recovery must increment idis_wifi_stall_recoveries_total and request a fresh IDR keyframe"
        );

        // 4. Stale P-frame before fresh IDR must be dropped; fresh IDR + P-frame must resume cleanly.
        frame_tx.send_latest_shared(8, make_p_frame());
        thread::sleep(Duration::from_millis(25));
        assert_eq!(
            writer.sent_frames.load(Ordering::Acquire),
            sent_before_stall,
            "P-frame prior to recovery IDR must be gated until fresh IDR arrives"
        );

        frame_tx.send_latest_shared(9, make_idr_frame());
        frame_tx.send_latest_shared(10, make_p_frame());
        assert!(
            wait_until(Duration::from_secs(1), || {
                writer.sent_frames.load(Ordering::Acquire) >= sent_before_stall + 2
            }),
            "stream must resume smoothly once fresh recovery IDR arrives"
        );
        assert!(!writer.closed.load(Ordering::Acquire));

        stop.store(true, Ordering::SeqCst);
        frame_tx.close();
        handle.join().unwrap();
    }

    #[test]
    fn wifi_tx_brief_backpressure_under_200ms_does_not_step_down_abr() {
        let before = crate::metrics::wifi_abr_metrics_snapshot();
        let (frame_tx, frame_rx) = bounded_frame_channel(8);
        let writer = Arc::new(StallableMockWriter::new());
        let flow = Arc::new(FlowControl::new(4));
        let stop = Arc::new(AtomicBool::new(false));
        let kf_requests = Arc::new(AtomicU64::new(0));
        let quality_updates = Arc::new(Mutex::new(Vec::new()));
        let hdl: SharedCaptureHandle = Arc::new(Mutex::new(Box::new(MockCaptureHandle {
            kf_requests: kf_requests.clone(),
            quality_updates: quality_updates.clone(),
        })));
        let abr_status = Arc::new(Mutex::new(AbrStatusSnapshot::default()));
        let cfg = IpadStreamConfig {
            key: "192.168.1.98".into(),
            session_id: 2,
            capture_gen: 1,
            proto_ver: 5,
            is_usb: false,
            all_intra: false,
            supports_live_abr: true,
            my_ipad_screen_id: "ipad:brief".into(),
            fingerprint: None,
            hs: test_handshake(),
            stop: stop.clone(),
            dw: writer.clone(),
            flow: flow.clone(),
            hdl,
            frame_rx,
            paused: Arc::new(AtomicBool::new(false)),
            host_lock_paused_ipad: Arc::new(AtomicBool::new(false)),
            host_lock_paused_web: Arc::new(AtomicBool::new(false)),
            web_lock_disconnecting: Arc::new(AtomicBool::new(false)),
            web_subs: Arc::new(Mutex::new(Vec::new())),
            last_ipad_web_frame: Arc::new(Mutex::new(None)),
            custom_web_last_frames: Arc::new(Mutex::new(HashMap::new())),
            web_screen_mode: Arc::new(AtomicU8::new(WebScreenMode::FollowIpad.as_u8())),
            web_follow_sid: Arc::new(AtomicU64::new(0)),
            web_source_epoch: Arc::new(AtomicU64::new(1)),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            actual_size: Arc::new(Mutex::new((0, 0))),
            frame_seq: Arc::new(AtomicU64::new(0)),
            auto_shot: Arc::new(super::super::auto_screenshot::AutoScreenshotManager::new(
                crate::user_config::AutoScreenshotConfig::default(),
            )),
            telemetry: Arc::new(StreamTelemetry::default()),
            last_capture_err: Arc::new(Mutex::new(None)),
            abr_status: abr_status.clone(),
            video: Arc::new(Mutex::new(test_video_settings())),
            video_gen: Arc::new(AtomicU64::new(1)),
            trust_store: Arc::new(TrustStore::load(None)),
            low_power: Arc::new(AtomicBool::new(false)),
            auto_mif: Arc::new(AtomicBool::new(true)),
            wifi_send_timeout_secs: Arc::new(AtomicU64::new(8)),
        };
        let handle = thread::spawn(move || IpadStreamLoop::new(cfg).run());

        frame_tx.send_latest_shared(1, make_idr_frame());
        assert!(wait_until(Duration::from_secs(1), || {
            writer.sent_frames.load(Ordering::Acquire) >= 1
        }));

        // Brief 50ms transient backpressure (typical single Retina IDR on Wi-Fi).
        writer.set_readiness(SendReadiness::Congested {
            unsent_bytes: 160 * 1024,
        });
        frame_tx.send_latest_shared(2, make_p_frame());
        thread::sleep(Duration::from_millis(50));
        writer.set_readiness(SendReadiness::Ready);

        assert!(wait_until(Duration::from_secs(1), || {
            writer.sent_frames.load(Ordering::Acquire) >= 2
        }));
        assert_eq!(
            abr_status.lock().unwrap().tier,
            0,
            "brief <200ms TX backpressure must NOT step down ABR"
        );
        assert_eq!(
            flow.max_in_flight(),
            4,
            "brief <200ms TX backpressure must NOT shrink max_in_flight"
        );
        assert!(
            quality_updates.lock().unwrap().is_empty(),
            "brief <200ms TX backpressure must NOT call update_stream_quality"
        );
        assert_eq!(
            crate::metrics::wifi_abr_metrics_snapshot().wifi_stall_recoveries_total,
            before.wifi_stall_recoveries_total,
            "brief <200ms TX backpressure must NOT count as a stall recovery"
        );

        stop.store(true, Ordering::SeqCst);
        frame_tx.close();
        handle.join().unwrap();
    }
}
