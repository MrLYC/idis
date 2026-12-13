use super::flow_control::{
    extract_sps_hex, send_frame_to_web_subscribers_for_target,
    send_frame_to_web_subscribers_tagged, stable_display_serial, ActiveCapture, StreamTelemetry,
};
use super::SessionRegistry;
use crate::abr::{
    tier_spec, AbrController, AbrStatusSnapshot, AbrTargets, AbrWindowSample, InFlightController,
};
use crate::config::WebScreenMode;
use crate::platform::{
    clamp_pixel_dimensions, CaptureParams, CursorState, EncodedFrame, RecvFrameError,
};
use crate::protocol::messages::{
    build_cursor_image_packet, build_cursor_position_packet, build_cursor_visible_packet,
    build_udp_cursor_position_packet, decode_input_event, describe_archived_bplist,
};
use crate::protocol::video::{build_video_header, COMPRESSION_H264};
use crate::transport::SharedFrameWriter;
use anyhow::{anyhow, Result};
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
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
        let normalized = raw_screen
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
            });
        let own_extend_display_id = {
            let hdl_opt = self.sessions.lock().ok().and_then(|map| {
                map.get(key).and_then(|s| {
                    s.capture
                        .as_ref()
                        .filter(|c| c.owns_virtual_display)
                        .map(|c| c.handle.clone())
                })
            });
            hdl_opt.and_then(|hdl| hdl.lock().ok().and_then(|g| g.display_id()))
        };
        if let Some(ref sid) = normalized {
            if let Some(target_ipad) = sid.strip_prefix("ipad:") {
                let target_clean = target_ipad.trim();
                if let Ok(map) = self.sessions.lock() {
                    if let Some(sess) = map.get(key) {
                        let is_self = sess
                            .fingerprint
                            .as_deref()
                            .is_some_and(|fp| !fp.is_empty() && fp.eq_ignore_ascii_case(target_clean))
                            || sess
                                .handshake
                                .as_ref()
                                .is_some_and(|h| !h.name.trim().is_empty() && h.name.trim().eq_ignore_ascii_case(target_clean))
                            || key.eq_ignore_ascii_case(target_clean);
                        if is_self {
                            return Err(anyhow!("不能将 iPad 镜像到它自身的屏幕"));
                        }
                    }
                    // Reject mirroring another iPad that does not own an independent virtual display
                    // (prevents cycles and mirror-of-mirror chains across all platforms).
                    if let Some((_, target_sess)) = map.iter().find(|(k, s)| {
                        s.capture.is_some()
                            && (s
                                .fingerprint
                                .as_deref()
                                .is_some_and(|f| f.eq_ignore_ascii_case(target_clean))
                                || s.handshake
                                    .as_ref()
                                    .is_some_and(|h| h.name.trim().eq_ignore_ascii_case(target_clean))
                                || k.eq_ignore_ascii_case(target_clean))
                    }) {
                        if target_sess
                            .capture
                            .as_ref()
                            .is_some_and(|c| !c.owns_virtual_display)
                        {
                            return Err(anyhow!("目标 iPad 当前处于镜像模式，无法被二次镜像"));
                        }
                    }
                }
            }
            if sid.eq_ignore_ascii_case("extend") {
                if !self.backend.supports_virtual_display() {
                    return Err(anyhow!("当前平台不支持独立虚拟扩展屏，仅支持镜像屏幕"));
                }
            } else {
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
                if own_extend_display_id.is_some_and(|own_did| own_did != 0 && own_did == resolved.display_id) {
                    return Err(anyhow!("不能将 iPad 镜像到它自身的屏幕"));
                }
            }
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
                let should_restore = {
                    let mut map = self.sessions.lock().unwrap();
                    if let Some(sess) = map.get_mut(key).filter(|s| s.id == sid) {
                        if sess.target_screen == normalized {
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
                return Err(e);
            }
        }
        info!("iPad session [{key}] target screen updated -> {:?}", normalized);
        self.notify_auto_screenshot_wake();
        self.record_external_activity();
        Ok(normalized)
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
        let (
            session_id,
            transport_data_gen,
            hs,
            fingerprint,
            target_screen,
            tel_writer,
            flow,
            is_usb,
            udp_cursor_enabled,
            stream_paused,
            prev_capture,
            prev_dw,
            prev_stuck_mouse,
        ) = {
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
            (
                sess.id,
                sess.data_generation,
                hs,
                sess.fingerprint.clone(),
                sess.target_screen.clone(),
                sess.telemetry_writer.clone(),
                sess.flow.clone(),
                sess.is_usb,
                sess.udp_cursor_enabled.clone(),
                sess.stream_paused.clone(),
                prev_capture,
                prev_dw,
                prev_stuck_mouse,
            )
        };
        // Close old socket FIRST (lock-free shutdown), release any stuck mouse button, join old
        // capture threads, and release FollowIpad ownership before starting the replacement capture.
        if let Some(old_dw) = prev_dw {
            old_dw.close();
        }
        if let Some(mut prev) = prev_capture {
            // Reset any OTHER iPads mirroring this iPad BEFORE destroying its virtual display.
            let self_aliases = super::ClientSession::build_ipad_aliases(
                key,
                fingerprint.as_deref(),
                Some(hs.name.as_str()),
            );
            self.reset_ipad_sessions_targeting(&self_aliases);
            Self::release_stuck_mouse_handle(&prev.handle, prev_stuck_mouse);
            prev.shutdown();
            if self
                .web_follow_ipad_session_id
                .compare_exchange(session_id, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if self.web_screen_mode() == crate::config::WebScreenMode::FollowIpad {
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

        let vs = self.effective_video_for_fingerprint(fingerprint.as_deref());
        let trust_store_v = self.trust_store.clone();
        let fingerprint_v = fingerprint.clone();
        let low_power_v = self.low_power.clone();
        if !self.is_low_power_video_overridden() {
            if let Some(dev) = fingerprint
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
        let (w, h) = Self::resolve_dimensions_for_settings(&hs, &vs, self.backend.supports_hidpi());
        let eff_edge = Self::effective_ipad_max_pixel_edge(&hs, &vs);
        let fps = vs.fps.max(1);
        let (eff_capture_mode, eff_display_id) =
            self.resolve_ipad_capture_target(target_screen.as_deref());
        info!(
            "[{key}] Starting capture ({:?}, display_id={eff_display_id}) at {w}x{h} @ {fps}fps, {}Mbps H.264 (hidpi={}x, integer_scale={}, max_edge={eff_edge}px, proto v{}, max_in_flight={})",
            eff_capture_mode,
            vs.bitrate_mbps,
            eff_hidpi,
            vs.integer_scale,
            hs.data_protocol_version,
            if self.is_auto_max_in_flight() {
                "auto".to_string()
            } else {
                self.max_in_flight().to_string()
            }
        );

        let initial_show_cursor = !self.is_client_cursor();
        let initial_start_paused = self.is_host_lock_paused_ipad()
            || (cfg!(target_os = "windows")
                && self.is_host_screen_locked()
                && !self.backend.capabilities().secure_desktop_capture);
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
            client_name: hs.name.clone(),
            display_serial: stable_display_serial(if !hs.uid.is_empty() {
                &hs.uid
            } else {
                &hs.name
            }),
        }) {
            Ok(v) => {
                self.clear_capture_error();
                v
            }
            Err(e) => {
                self.record_capture_error("ipad", &e);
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
        let frame_seq_v = frame_seq.clone();
        let auto_shot_v = self.auto_screenshot.clone();
        let telemetry = Arc::new(StreamTelemetry::default());
        if let Ok(mut b) = telemetry.backend_label.lock() {
            *b = initial_backend_label;
        }
        let telemetry_v = telemetry.clone();
        let last_capture_err_v = self.last_capture_error.clone();
        let supports_live_abr_v = self.backend.capabilities().live_abr_quality;
        let abr_status = Arc::new(Mutex::new(AbrStatusSnapshot {
            enabled: supports_live_abr_v && vs.adaptive_quality,
            tier: 0,
            scale_pct: 100,
            target_fps: fps,
            target_bitrate_mbps: vs.bitrate_mbps,
            rtt_ms: None,
            unfocused_fps_halved: false,
        }));

        // Video frame streaming thread with ACK backpressure, Web viewer fan-out, tiered ABR,
        // and optional cursor-focus half-FPS power saving.
        let proto_ver = hs.data_protocol_version;
        let stop_v = stop_flag.clone();
        let dw = data_writer.clone();
        let key_v = key.to_string();
        let flow_v = flow.clone();
        let web_subs_v = self.web_subscribers.clone();
        let last_ipad_f_v = self.last_ipad_web_frame.clone();
        let custom_last_f_v = self.custom_web_last_frames.clone();
        let my_ipad_screen_id_v = format!(
            "ipad:{}",
            fingerprint
                .as_deref()
                .map(|fp| fp.to_ascii_lowercase())
                .unwrap_or_else(|| hs.name.trim().to_string())
        );
        let web_screen_mode_v = self.web_screen_mode.clone();
        let web_follow_sid_v = self.web_follow_ipad_session_id.clone();
        let web_source_epoch_v = self.web_source_epoch.clone();
        let sessions_v = self.sessions.clone();
        let my_session_id_v = session_id;
        let paused_v = stream_paused.clone();
        let host_lock_paused_ipad_v = self.host_lock_paused_ipad.clone();
        let host_lock_paused_web_v = self.host_lock_paused_web.clone();
        let web_lock_disconnecting_v = self.web_lock_disconnecting.clone();
        let size_v = actual_size.clone();
        let abr_status_v = abr_status.clone();
        let hdl_v = shared_handle.clone();
        let video_v = self.video.clone();
        let video_gen_v = self.ipad_video_settings_gen.clone();
        let auto_mif_v = self.auto_max_in_flight.clone();
        let all_intra_v = self.config.all_intra;
        let is_usb_v = is_usb;
        let hs_v = hs.clone();
        let stream_thread = thread::spawn(move || {
            let mut sent_frames: u64 = 0;
            let mut last_sent_frame_at: Option<Instant> = None;
            let mut last_logged_size = (0u32, 0u32);
            // Bounded consecutive-frame pacing queue for iPad:
            // - All-intra mode keeps cap=1 (latest independent IDR only, zero lag).
            // - IPPP mode starts at 4 consecutive P-frames / 180ms and elastically expands up to
            //   8 frames / 300ms under fluctuating Wi-Fi RTT (`inflight_ctrl.suggested_pending_budget`)
            //   to absorb brief jitter spikes without breaking the P-frame chain into IDR snowballs.
            let mut pending_cap: usize = if all_intra_v { 1 } else { 4 };
            let mut max_pending_age: Duration = Duration::from_millis(180);
            let mut pending_queue: VecDeque<(Instant, Arc<EncodedFrame>)> =
                VecDeque::with_capacity(8);
            let mut last_sent_idr: Option<Arc<EncodedFrame>> = None;
            // Separate upstream slot DPB gate (affects both iPad & shared Web) from iPad-local
            // DPB gate (StopStream / iPad lock-pause / iPad pending_queue overflow) so iPad congestion
            // or pause NEVER starves shared-mode Web viewers!
            let mut slot_awaiting_idr = true;
            let mut ipad_awaiting_idr = true;
            let mut last_kf_req = Instant::now() - Duration::from_secs(1);
            let mut was_paused = false;
            let mut stats_started = Instant::now();
            let mut stats_frames: u64 = 0;
            let mut stats_bytes: u64 = 0;
            let mut stats_max_bytes: usize = 0;
            let mut stats_non_idr_drops: u64 = 0;

            // ABR & adaptive in-flight window 1s sliding accumulators
            let mut abr = AbrController::new(Instant::now());
            let mut inflight_ctrl = InFlightController::new(is_usb_v, Instant::now());
            let mut last_video_gen = video_gen_v.load(Ordering::Acquire);
            let mut abr_win_start = Instant::now();
            let mut abr_win_sent: u64 = 0;
            let mut abr_win_bytes: u64 = 0;
            let mut abr_win_flow_blocked: u64 = 0;
            let mut abr_win_send_ms_sum: u64 = 0;
            let mut abr_win_max_send_ms: u64 = 0;
            let mut abr_prev_drops_total: u64 = flow_v.dropped_frames();
            let mut pending_abr_apply: Option<(u8, u8, AbrTargets)> = None;
            let mut last_focus_check = Instant::now() - Duration::from_secs(1);
            let mut last_cursor_on_ipad = Instant::now();
            let mut desired_unfocused_halved = false;
            let mut applied_unfocused_halved = false;
            let mut last_applied_stream: Option<(u32, u32, u32)> = None;
            let mut web_follow_needs_idr = true;
            let mut last_web_source_epoch = web_source_epoch_v.load(Ordering::Acquire);
            const UNFOCUSED_GRACE: Duration = Duration::from_millis(2000);

            while !stop_v.load(Ordering::SeqCst) {
                let is_paused = paused_v.load(Ordering::Acquire)
                    || host_lock_paused_ipad_v.load(Ordering::Acquire);
                let wait = if !is_paused && !pending_queue.is_empty() {
                    Duration::from_millis(2)
                } else {
                    Duration::from_millis(120)
                };
                let mut skip_send_phase = false;
                match frame_rx.recv_timeout_shared(wait) {
                    Ok((_seq, frame, slot_overwritten)) => {
                        if slot_overwritten > 0 {
                            if !is_paused {
                                flow_v.record_drops(slot_overwritten);
                            }
                            if !all_intra_v {
                                if !pending_queue.is_empty() {
                                    if !is_paused {
                                        flow_v.record_drops(pending_queue.len() as u64);
                                    }
                                    pending_queue.clear();
                                }
                                let got_fresh_idr = frame.is_keyframe
                                    && crate::protocol::annexb::is_self_contained_idr(&frame.annex_b);
                                if !got_fresh_idr {
                                    slot_awaiting_idr = true;
                                    ipad_awaiting_idr = true;
                                    if last_kf_req.elapsed() >= Duration::from_millis(250) {
                                        last_kf_req = Instant::now();
                                        if let Ok(hdl) = hdl_v.try_lock() {
                                            hdl.request_keyframe();
                                        }
                                    }
                                }
                            }
                        }
                        // Load `web_source_epoch` BEFORE lock flags (preserving Release-Acquire order with
                        // `lock_policy.rs`, which sets lock flags before bumping `web_source_epoch`; Iter-8 P1-B1).
                        let cur_web_epoch = web_source_epoch_v.load(Ordering::Acquire);
                        let ipad_locked_pause = host_lock_paused_ipad_v.load(Ordering::Acquire);
                        let web_locked_pause = host_lock_paused_web_v.load(Ordering::Acquire);
                        let web_locked_disc = web_lock_disconnecting_v.load(Ordering::Acquire);
                        if ipad_locked_pause && (web_locked_pause || web_locked_disc) {
                            was_paused = true;
                            pending_queue.clear();
                            last_sent_idr = None;
                            slot_awaiting_idr = true;
                            ipad_awaiting_idr = true;
                            skip_send_phase = true;
                        } else {
                            let mut accept_frame = true;
                            if all_intra_v {
                                if !frame.is_keyframe
                                    || !crate::protocol::annexb::is_self_contained_idr(
                                        &frame.annex_b,
                                    )
                                {
                                    stats_non_idr_drops += 1;
                                    debug!(
                                        "[{key_v}] Dropping non-IDR / incomplete H.264 frame ({}B) in --all-intra mode",
                                        frame.annex_b.len()
                                    );
                                    accept_frame = false;
                                }
                            } else if frame.is_keyframe {
                                if !crate::protocol::annexb::is_self_contained_idr(&frame.annex_b) {
                                    stats_non_idr_drops += 1;
                                    slot_awaiting_idr = true;
                                    ipad_awaiting_idr = true;
                                    accept_frame = false;
                                } else {
                                    slot_awaiting_idr = false;
                                    ipad_awaiting_idr = false;
                                }
                            } else if slot_awaiting_idr {
                                stats_non_idr_drops += 1;
                                if last_kf_req.elapsed() >= Duration::from_millis(250) {
                                    last_kf_req = Instant::now();
                                    if let Ok(hdl) = hdl_v.try_lock() {
                                        hdl.request_keyframe();
                                    }
                                }
                                accept_frame = false;
                            }

                            if accept_frame {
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
                                        "[{key_v}] Active video stream pixel resolution: {}x{}",
                                        frame.width, frame.height
                                    );
                                    crate::debug_trace::record(
                                        "stream",
                                        "resolution_changed",
                                        serde_json::json!({
                                            "key": key_v,
                                            "pixel_width": frame.width,
                                            "pixel_height": frame.height,
                                            "frame_bytes": frame.annex_b.len(),
                                            "sps_hex": extract_sps_hex(&frame.annex_b),
                                        }),
                                    );
                                }
                                // Fan out to shared-mode Web viewers BEFORE iPad-local pause/congestion gates!
                                // Only ONE primary iPad session fans out in FollowIpad mode so multiple
                                // concurrent iPads never interleave incompatible IPPP GOPs into one MSE decoder.
                                if cur_web_epoch != last_web_source_epoch {
                                    last_web_source_epoch = cur_web_epoch;
                                    web_follow_needs_idr = true;
                                }
                                let web_blocked_now = web_locked_pause
                                    || web_locked_disc
                                    || host_lock_paused_web_v.load(Ordering::Acquire)
                                    || web_lock_disconnecting_v.load(Ordering::Acquire);
                                if !web_blocked_now
                                    && !stop_v.load(Ordering::Acquire)
                                    && WebScreenMode::from_u8(
                                        web_screen_mode_v.load(Ordering::Acquire),
                                    ) == WebScreenMode::FollowIpad
                                {
                                    let mut owner = web_follow_sid_v.load(Ordering::Acquire);
                                    let mut broadcast_epoch = cur_web_epoch;
                                    if owner != my_session_id_v {
                                        let (owner_alive, self_alive) = sessions_v
                                            .try_lock()
                                            .map(|m| {
                                                let oa = owner != 0
                                                    && m.values().any(|s| {
                                                        s.id == owner && s.capture.is_some()
                                                    });
                                                let sa = m.values().any(|s| {
                                                    s.id == my_session_id_v && s.capture.is_some()
                                                });
                                                (oa, sa)
                                            })
                                            .unwrap_or((true, false));
                                        if !owner_alive
                                            && self_alive
                                            && !stop_v.load(Ordering::Acquire)
                                            && web_follow_sid_v
                                                .compare_exchange(
                                                    owner,
                                                    my_session_id_v,
                                                    Ordering::AcqRel,
                                                    Ordering::Acquire,
                                                )
                                                .is_ok()
                                        {
                                            // Re-verify mode & stop AFTER CAS so a concurrent mode leave
                                            // or teardown never leaves `web_follow_ipad_session_id` stuck (Iter-8 P2-B3).
                                            if stop_v.load(Ordering::Acquire)
                                                || WebScreenMode::from_u8(
                                                    web_screen_mode_v.load(Ordering::Acquire),
                                                ) != WebScreenMode::FollowIpad
                                            {
                                                let _ = web_follow_sid_v.compare_exchange(
                                                    my_session_id_v,
                                                    0,
                                                    Ordering::AcqRel,
                                                    Ordering::Acquire,
                                                );
                                                owner = 0;
                                            } else {
                                                owner = my_session_id_v;
                                                broadcast_epoch =
                                                    web_source_epoch_v.fetch_add(1, Ordering::AcqRel) + 1;
                                                last_web_source_epoch = broadcast_epoch;
                                                // Freshly claimed FollowIpad ownership (failover from dead iPad):
                                                // clear stale cached IDR and gate Web fan-out until THIS iPad emits a live IDR!
                                                web_follow_needs_idr = true;
                                                if let Ok(mut lf) = last_ipad_f_v.lock() {
                                                    *lf = None;
                                                }
                                                if let Ok(hdl) = hdl_v.try_lock() {
                                                    hdl.request_keyframe();
                                                }
                                            }
                                        }
                                    }
                                    if owner == my_session_id_v
                                        && !stop_v.load(Ordering::Acquire)
                                        && !host_lock_paused_web_v.load(Ordering::Acquire)
                                        && !web_lock_disconnecting_v.load(Ordering::Acquire)
                                        && WebScreenMode::from_u8(
                                            web_screen_mode_v.load(Ordering::Acquire),
                                        ) == WebScreenMode::FollowIpad
                                        && web_follow_sid_v.load(Ordering::Acquire)
                                            == my_session_id_v
                                    {
                                        if frame.is_keyframe {
                                            web_follow_needs_idr = false;
                                            if let Ok(mut lf) = last_ipad_f_v.lock() {
                                                *lf = Some((broadcast_epoch, frame.clone()));
                                            }
                                            send_frame_to_web_subscribers_tagged(
                                                &web_subs_v,
                                                broadcast_epoch,
                                                frame.clone(),
                                            );
                                        } else if !web_follow_needs_idr {
                                            send_frame_to_web_subscribers_tagged(
                                                &web_subs_v,
                                                broadcast_epoch,
                                                frame.clone(),
                                            );
                                        } else if last_kf_req.elapsed() >= Duration::from_millis(250) {
                                            last_kf_req = Instant::now();
                                            if let Ok(hdl) = hdl_v.try_lock() {
                                                hdl.request_keyframe();
                                            }
                                        }
                                    } else {
                                        // Not currently the FollowIpad owner; require a fresh IDR before
                                        // fanning out if we later take over ownership.
                                        web_follow_needs_idr = true;
                                    }
                                } else {
                                    // Leaving FollowIpad mode (Main/Independent) or host-locked Web pause:
                                    // require a fresh IDR before resuming FollowIpad Web fan-out (P1-B1).
                                    web_follow_needs_idr = true;
                                }
                                // Fan out directly to any Web viewer explicitly pinned to THIS iPad screen.
                                if !stop_v.load(Ordering::Acquire)
                                    && !host_lock_paused_web_v.load(Ordering::Acquire)
                                    && !web_lock_disconnecting_v.load(Ordering::Acquire)
                                {
                                    if frame.is_keyframe {
                                        if let Ok(mut cf) = custom_last_f_v.lock() {
                                            let cur_fps = video_v.lock().map(|v| v.fps.max(1)).unwrap_or(30);
                                            let ep = web_source_epoch_v.load(Ordering::Acquire);
                                            cf.insert(
                                                my_ipad_screen_id_v.clone(),
                                                (ep, cur_fps, frame.clone()),
                                            );
                                        }
                                    }
                                    send_frame_to_web_subscribers_for_target(
                                        &web_subs_v,
                                        &my_ipad_screen_id_v,
                                        frame.clone(),
                                    );
                                }
                                if ipad_locked_pause || paused_v.load(Ordering::Acquire) {
                                    was_paused = true;
                                    pending_queue.clear();
                                    if ipad_locked_pause {
                                        last_sent_idr = None;
                                    }
                                    ipad_awaiting_idr = true;
                                    skip_send_phase = true;
                                } else if !all_intra_v && !frame.is_keyframe && ipad_awaiting_idr {
                                    stats_non_idr_drops += 1;
                                    let lim = flow_v.max_in_flight();
                                    let kf_interval = if lim == 0 || flow_v.in_flight() < lim {
                                        Duration::from_millis(120)
                                    } else {
                                        Duration::from_millis(250)
                                    };
                                    if last_kf_req.elapsed() >= kf_interval {
                                        last_kf_req = Instant::now();
                                        if let Ok(hdl) = hdl_v.try_lock() {
                                            hdl.request_keyframe();
                                        }
                                    }
                                } else if frame.is_keyframe {
                                    // Fresh self-contained IDR resets the iPad queue cleanly to latest state.
                                    if !pending_queue.is_empty() {
                                        flow_v.record_drops(pending_queue.len() as u64);
                                        pending_queue.clear();
                                    }
                                    pending_queue.push_back((Instant::now(), frame));
                                } else if pending_queue.len() < pending_cap {
                                    // Keep consecutive P-frame chain intact while waiting briefly for iPad ACK.
                                    pending_queue.push_back((Instant::now(), frame));
                                } else {
                                    // Sustained iPad stall (>4 consecutive frames): count ALL dropped
                                    // frames accurately (queued + incoming) and resync on IDR.
                                    let dropped_now = (pending_queue.len() as u64) + 1;
                                    flow_v.record_drops(dropped_now);
                                    stats_non_idr_drops += dropped_now;
                                    pending_queue.clear();
                                    if !all_intra_v {
                                        ipad_awaiting_idr = true;
                                        let lim = flow_v.max_in_flight();
                                        let kf_interval = if lim == 0 || flow_v.in_flight() < lim {
                                            Duration::from_millis(120)
                                        } else {
                                            Duration::from_millis(250)
                                        };
                                        if last_kf_req.elapsed() >= kf_interval {
                                            last_kf_req = Instant::now();
                                            if let Ok(hdl) = hdl_v.try_lock() {
                                                hdl.request_keyframe();
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(RecvFrameError::Timeout) => {
                        let cur_web_epoch = web_source_epoch_v.load(Ordering::Acquire);
                        let follow_owner = web_follow_sid_v.load(Ordering::Acquire);
                        let in_follow_mode =
                            WebScreenMode::from_u8(web_screen_mode_v.load(Ordering::Acquire))
                                == WebScreenMode::FollowIpad;
                        if cur_web_epoch != last_web_source_epoch
                            || !in_follow_mode
                            || host_lock_paused_web_v.load(Ordering::Acquire)
                            || web_lock_disconnecting_v.load(Ordering::Acquire)
                            || (follow_owner != 0 && follow_owner != my_session_id_v)
                        {
                            last_web_source_epoch = cur_web_epoch;
                            web_follow_needs_idr = true;
                        }
                        let shared_web_needs_kf = (slot_awaiting_idr
                            || (web_follow_needs_idr
                                && (follow_owner == my_session_id_v || follow_owner == 0)))
                            && in_follow_mode
                            && !host_lock_paused_web_v.load(Ordering::Acquire)
                            && !web_lock_disconnecting_v.load(Ordering::Acquire)
                            && web_subs_v
                                .lock()
                                .ok()
                                .is_some_and(|s| s.iter().any(|e| e.visible.load(Ordering::Acquire)));
                        let ipad_needs_kf =
                            !is_paused && (ipad_awaiting_idr || slot_awaiting_idr);
                        if !all_intra_v
                            && (ipad_needs_kf || shared_web_needs_kf)
                            && last_kf_req.elapsed() >= Duration::from_millis(500)
                        {
                            last_kf_req = Instant::now();
                            if let Ok(hdl) = hdl_v.try_lock() {
                                hdl.request_keyframe();
                            }
                        }
                    }
                    Err(RecvFrameError::Disconnected) => {
                        // Capture backend terminated unexpectedly — record runtime stderr & close data writer so session tears down.
                        if !stop_v.load(Ordering::SeqCst) {
                            let err_detail = hdl_v
                                .try_lock()
                                .ok()
                                .and_then(|h| h.last_runtime_error())
                                .unwrap_or_else(|| {
                                    "采集/编码进程意外退出，视频流已中断".to_string()
                                });
                            crate::log_events::emit(
                                crate::log_events::LogEvent::CaptureFrameChannelClosed {
                                    session: crate::log_events::Sensitive(key_v.as_str()),
                                    detail: crate::log_events::Scrubbed(err_detail.as_str()),
                                },
                            );
                            Self::record_capture_error_raw(
                                &last_capture_err_v,
                                "ipad",
                                err_detail,
                                false,
                            );
                            dw.close();
                        }
                        break;
                    }
                }

                // Re-read pause state AFTER recv_timeout so a `StartStream` or host unlock wakeup
                // resumes immediately without waiting an extra 120ms cycle.
                let is_paused = paused_v.load(Ordering::Acquire)
                    || host_lock_paused_ipad_v.load(Ordering::Acquire);
                if is_paused {
                    was_paused = true;
                    pending_queue.clear();
                    if host_lock_paused_ipad_v.load(Ordering::Acquire) {
                        // Clear cached pre-lock IDR even on the quiet/Timeout path (when hardware
                        // SCStream pause prevents any frames from arriving) so unlock never flashes
                        // a stale pre-lock frame before a live post-unlock IDR arrives.
                        last_sent_idr = None;
                    }
                    ipad_awaiting_idr = true;
                    skip_send_phase = true;
                } else if was_paused {
                    // On StartStream resume, if a fresh live IDR did not already arrive in this tick,
                    // seed pending_queue from THIS session's own last sent IDR for instant static display
                    // while keeping `ipad_awaiting_idr = true` until a live IDR arrives!
                    was_paused = false;
                    let already_got_live_idr = pending_queue
                        .back()
                        .is_some_and(|(_, f)| f.is_keyframe);
                    if !already_got_live_idr {
                        ipad_awaiting_idr = true;
                        if pending_queue.is_empty() {
                            if let Some(idr) = last_sent_idr.clone() {
                                pending_queue.push_back((Instant::now(), idr));
                            }
                        }
                        if let Ok(hdl) = hdl_v.try_lock() {
                            hdl.request_keyframe();
                        }
                    }
                }

                // Enforce wall-clock age cap on queued IPPP frames (protects low-FPS 10-15fps modes
                // from delivering 267-400ms stale frames).
                if !skip_send_phase && !all_intra_v {
                    if let Some((enqueued_at, first_f)) = pending_queue.front() {
                        if !first_f.is_keyframe && enqueued_at.elapsed() > max_pending_age {
                            let stale_n = pending_queue.len() as u64;
                            flow_v.record_drops(stale_n);
                            stats_non_idr_drops += stale_n;
                            pending_queue.clear();
                            ipad_awaiting_idr = true;
                            if last_kf_req.elapsed() >= Duration::from_millis(120) {
                                last_kf_req = Instant::now();
                                if let Ok(hdl) = hdl_v.try_lock() {
                                    hdl.request_keyframe();
                                }
                            }
                        }
                    }
                }

                // Drain at most 2 queued frames per loop iteration so `frame_rx` is polled promptly
                // and shared-mode Web viewers never suffer `slot_overwritten > 0` during catch-up bursts.
                let mut send_failed = false;
                let mut drained_this_tick: usize = 0;
                let mut prev_drained_bytes: usize = 0;
                while !skip_send_phase && drained_this_tick < 2 {
                    let Some((_, frame)) = pending_queue.front().cloned() else {
                        break;
                    };
                    if !flow_v.try_acquire_send_no_drop_count() {
                        // Hold consecutive P-frames so once an ACK wakes us, the intact chain drains smoothly!
                        abr_win_flow_blocked = abr_win_flow_blocked.saturating_add(1);
                        break;
                    }
                    // Gentle Wi-Fi burst pacing: avoid slamming two large frames back-to-back into
                    // a shallow AP TX queue right after a jitter recovery wakeup.
                    if !is_usb_v && drained_this_tick > 0 && prev_drained_bytes >= 32 * 1024 {
                        thread::sleep(Duration::from_millis(2));
                    }
                    pending_queue.pop_front();
                    drained_this_tick += 1;
                    let frame_len = frame.annex_b.len();
                    prev_drained_bytes = frame_len;
                    let (hdr, hdr_len) = build_video_header(
                        frame.width,
                        frame.height,
                        frame.bytes_per_row,
                        COMPRESSION_H264,
                        proto_ver,
                    );
                    let send_t0 = Instant::now();
                    if let Err(e) = dw.send_frame_parts(&[&hdr[..hdr_len], &frame.annex_b]) {
                        let err_msg = format!("{e:#}");
                        if is_usb_v {
                            crate::metrics::inc_usb_disconnect("write_error");
                            crate::log_events::emit(crate::log_events::LogEvent::UsbVideoSendFailed {
                                session: crate::log_events::Sensitive(&key_v),
                                sent_frames: crate::log_events::Public(sent_frames),
                                err: crate::log_events::Scrubbed(&err_msg),
                            });
                        } else {
                            crate::log_events::emit(crate::log_events::LogEvent::WifiVideoSendFailed {
                                session: crate::log_events::Sensitive(&key_v),
                                sent_frames: crate::log_events::Public(sent_frames),
                                err: crate::log_events::Scrubbed(&err_msg),
                            });
                        }
                        dw.close();
                        send_failed = true;
                        break;
                    }
                    let send_elapsed = send_t0.elapsed();
                    let send_ms = send_elapsed.as_millis() as u64;
                    let now_sent = Instant::now();
                    if let Some(prev) = last_sent_frame_at {
                        crate::metrics::observe_frame_interval("ipad", now_sent.saturating_duration_since(prev));
                    }
                    last_sent_frame_at = Some(now_sent);
                    crate::metrics::inc_frames_sent("ipad");
                    crate::metrics::observe_frame_bytes(frame.is_keyframe, frame_len);
                    crate::metrics::observe_frame_write_duration("ipad", send_elapsed);
                    abr_win_sent += 1;
                    abr_win_bytes += frame_len as u64;
                    abr_win_send_ms_sum += send_ms;
                    abr_win_max_send_ms = abr_win_max_send_ms.max(send_ms);

                    if frame.is_keyframe {
                        last_sent_idr = Some(frame);
                    }
                    sent_frames += 1;
                    telemetry_v.frames_sent.store(sent_frames, Ordering::Relaxed);
                    stats_frames += 1;
                    stats_bytes += frame_len as u64;
                    stats_max_bytes = stats_max_bytes.max(frame_len);
                    if sent_frames == 1 || sent_frames.is_multiple_of(300) {
                        debug!(
                            "[{key_v}] streamed frame #{sent_frames} ({}x{}, {}B H.264, in_flight={}, backpressure_drops={})",
                            last_logged_size.0,
                            last_logged_size.1,
                            frame_len,
                            flow_v.in_flight(),
                            flow_v.dropped_frames()
                        );
                    }
                }
                if send_failed {
                    break;
                }

                // Check for runtime video setting / ResolutionChange / OrientationChange generation bumps
                // BEFORE the 200ms focus-FPS check so a stale ABR tier can never overwrite a fresh
                // `reconfigure()` (P1-B3).
                let cur_video_gen = video_gen_v.load(Ordering::Acquire);
                if cur_video_gen != last_video_gen {
                    last_video_gen = cur_video_gen;
                    abr.reset(Instant::now());
                    pending_abr_apply = None;
                    last_applied_stream = None;
                    applied_unfocused_halved = false;
                    last_sent_idr = None;
                }

                // Fast cursor-focus check (~200ms): halve iPad FPS after 1.5s unfocused and restore
                // full FPS instantaneously (<200ms) the moment the cursor enters the iPad display.
                // Only runs on backends that support live stream FPS/quality updates (`live_abr_quality`)
                // so Linux/Windows FFmpeg backends never waste cursor polling or misreport halved FPS.
                if supports_live_abr_v
                    && !is_paused
                    && last_focus_check.elapsed() >= Duration::from_millis(200)
                {
                    last_focus_check = Instant::now();
                    let want_half_unfocused = video_v
                        .lock()
                        .map(|v| v.half_fps_when_unfocused)
                        .unwrap_or(false);
                    if !want_half_unfocused {
                        desired_unfocused_halved = false;
                        last_cursor_on_ipad = Instant::now();
                    } else if let Ok(hdl) = hdl_v.try_lock() {
                        if let Some(cur) = hdl.query_cursor() {
                            if cur.visible {
                                last_cursor_on_ipad = Instant::now();
                                desired_unfocused_halved = false;
                            } else if !desired_unfocused_halved
                                && last_cursor_on_ipad.elapsed() >= UNFOCUSED_GRACE
                            {
                                desired_unfocused_halved = true;
                            }
                        }
                    }
                    if desired_unfocused_halved != applied_unfocused_halved
                        && !stop_v.load(Ordering::SeqCst)
                    {
                        let dev_prefs = fingerprint_v
                            .as_deref()
                            .and_then(|fp| trust_store_v.get_device(fp))
                            .map(|d| d.prefs);
                        let cur_vs = Self::overlay_device_prefs(
                            video_v.lock().unwrap().clone(),
                            dev_prefs.as_ref(),
                            low_power_v.load(Ordering::Acquire),
                        );
                        let live_hs = sessions_v
                            .try_lock()
                            .ok()
                            .and_then(|m| m.get(&key_v).and_then(|s| s.handshake.clone()))
                            .unwrap_or_else(|| hs_v.clone());
                        let base_edge = Self::effective_ipad_max_pixel_edge(&live_hs, &cur_vs);
                        let targets = AbrTargets::compute(
                            abr.tier(),
                            cur_vs.fps.max(5),
                            cur_vs.bitrate_mbps.max(2),
                            base_edge,
                        );
                        let eff_fps = if desired_unfocused_halved {
                            (targets.fps / 2).max(5)
                        } else {
                            targets.fps
                        };
                        if let Ok(mut hdl) = hdl_v.try_lock() {
                            if last_applied_stream
                                == Some((eff_fps, targets.bitrate_mbps, targets.max_pixel_edge))
                            {
                                applied_unfocused_halved = desired_unfocused_halved;
                            } else {
                                debug!(
                                    "[{key_v}] Cursor focus {}: streaming FPS -> {eff_fps}fps (base={}fps)",
                                    if desired_unfocused_halved { "left iPad" } else { "entered iPad" },
                                    targets.fps
                                );
                                if let Err(e) = hdl.update_stream_quality(
                                    eff_fps,
                                    targets.bitrate_mbps,
                                    targets.max_pixel_edge,
                                ) {
                                    warn!("[{key_v}] Focus FPS update failed (will retry): {e:#}");
                                } else {
                                    last_applied_stream = Some((
                                        eff_fps,
                                        targets.bitrate_mbps,
                                        targets.max_pixel_edge,
                                    ));
                                    applied_unfocused_halved = desired_unfocused_halved;
                                    if let Ok(mut st) = abr_status_v.lock() {
                                        st.target_fps = eff_fps;
                                        st.unfocused_fps_halved = eff_fps < targets.fps;
                                    }
                                }
                            }
                        }
                    }
                }

                // Evaluate network-adaptive quality (ABR) once per second.
                if abr_win_start.elapsed() >= Duration::from_secs(1) {
                    let now = Instant::now();
                    let cur_gen = video_gen_v.load(Ordering::Acquire);
                    let dev_prefs = fingerprint_v
                        .as_deref()
                        .and_then(|fp| trust_store_v.get_device(fp))
                        .map(|d| d.prefs);
                    let cur_vs = Self::overlay_device_prefs(
                        video_v.lock().unwrap().clone(),
                        dev_prefs.as_ref(),
                        low_power_v.load(Ordering::Acquire),
                    );
                    let live_hs = sessions_v
                        .try_lock()
                        .ok()
                        .and_then(|m| m.get(&key_v).and_then(|s| s.handshake.clone()))
                        .unwrap_or_else(|| hs_v.clone());
                    let base_edge = Self::effective_ipad_max_pixel_edge(&live_hs, &cur_vs);
                    let cur_drops_total = flow_v.dropped_frames();
                    let win_drops = cur_drops_total.saturating_sub(abr_prev_drops_total);
                    abr_prev_drops_total = cur_drops_total;

                    let avg_send_ms = if abr_win_sent > 0 {
                        abr_win_send_ms_sum as f64 / abr_win_sent as f64
                    } else {
                        0.0
                    };
                    let rtt_ms = flow_v.ewma_rtt_ms();
                    let limit = flow_v.max_in_flight();
                    let sample = AbrWindowSample {
                        sent_frames: abr_win_sent,
                        dropped_frames: win_drops,
                        avg_send_ms,
                        max_send_ms: abr_win_max_send_ms,
                        avg_ack_rtt_ms: rtt_ms,
                        in_flight_saturated: limit > 0 && abr_win_flow_blocked > 0,
                    };

                    let abr_active = supports_live_abr_v && cur_vs.adaptive_quality;
                    abr.set_sensitivity(cur_vs.abr_sensitivity);
                    let mut target_change: Option<(u8, u8)> = None;
                    if cur_gen != last_video_gen {
                        last_video_gen = cur_gen;
                        abr.reset(now);
                        pending_abr_apply = None;
                        last_applied_stream = None;
                        applied_unfocused_halved = false;
                        last_sent_idr = None;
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
                        cur_vs.fps.max(5),
                        cur_vs.bitrate_mbps.max(2),
                        base_edge,
                    );
                    let eff_fps = if applied_unfocused_halved {
                        (targets.fps / 2).max(5)
                    } else {
                        targets.fps
                    };
                    if let Ok(mut st) = abr_status_v.lock() {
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
                    let win_secs = abr_win_start.elapsed().as_secs_f64().max(0.2);
                    let fps_x10 = ((abr_win_sent as f64 / win_secs) * 10.0).round() as u32;
                    let kbps = ((abr_win_bytes as f64 * 8.0) / (win_secs * 1000.0)).round() as u32;
                    telemetry_v.actual_fps_x10.store(fps_x10, Ordering::Relaxed);
                    telemetry_v.actual_bitrate_kbps.store(kbps, Ordering::Relaxed);
                    if let Ok(hdl) = hdl_v.try_lock() {
                        if let Some(lbl) = hdl.backend_label() {
                            if let Ok(mut b) = telemetry_v.backend_label.lock() {
                                *b = Some(lbl);
                            }
                        }
                    }

                    // Adaptive in-flight window control (when auto mode is active).
                    if auto_mif_v.load(Ordering::Acquire) {
                        // Reconcile live flow window with controller state after manual -> auto transitions (Iter-9 P2-C1).
                        if flow_v.max_in_flight() != inflight_ctrl.limit() {
                            flow_v.set_max_in_flight(inflight_ctrl.limit());
                        }
                        if let Some(new_limit) = inflight_ctrl.evaluate(&sample, eff_fps, now) {
                            let old_limit = flow_v.max_in_flight();
                            flow_v.set_max_in_flight(new_limit);
                            info!(
                                "[{key_v}] Auto max_in_flight {old_limit} -> {new_limit} ({}, fps={}, avg_send={:.1}ms, rtt={})",
                                if is_usb_v { "USB" } else { "Wi-Fi" },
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
                                    "key": key_v,
                                    "transport": if is_usb_v { "usb" } else { "wifi" },
                                    "from": old_limit,
                                    "to": new_limit,
                                    "target_fps": eff_fps,
                                    "avg_send_ms": sample.avg_send_ms,
                                    "rtt_ms": rtt_ms,
                                }),
                            );
                        }
                    } else {
                        inflight_ctrl.sync_manual(flow_v.max_in_flight(), now);
                    }
                    if !all_intra_v {
                        let (next_cap, next_age) = inflight_ctrl.suggested_pending_budget();
                        pending_cap = next_cap;
                        max_pending_age = next_age;
                    }

                    if let Some((old_t, new_t)) = target_change {
                        pending_abr_apply = Some((old_t, new_t, targets));
                    }
                    if let Some((old_t, new_t, apply_t)) = pending_abr_apply {
                        if !stop_v.load(Ordering::SeqCst) {
                            if let Ok(mut hdl) = hdl_v.try_lock() {
                                let spec = tier_spec(new_t);
                                info!(
                                    "[{key_v}] ABR tier {old_t} -> {new_t} ({}): {}% stream, {}fps, {}Mbps, max_edge={}px (win sent={}, drops={}, avg_send={:.1}ms, rtt={})",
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
                                        "key": key_v,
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
                                let apply_fps = if desired_unfocused_halved {
                                    (apply_t.fps / 2).max(5)
                                } else {
                                    apply_t.fps
                                };
                                if let Err(e) = hdl.update_stream_quality(
                                    apply_fps,
                                    apply_t.bitrate_mbps,
                                    apply_t.max_pixel_edge,
                                ) {
                                    let err_msg = format!("{e:#}");
                                    crate::log_events::emit(
                                        crate::log_events::LogEvent::AbrQualityUpdateFailed {
                                            scope: crate::log_events::Sensitive(key_v.as_str()),
                                            err: crate::log_events::Scrubbed(&err_msg),
                                        },
                                    );
                                } else {
                                    last_applied_stream = Some((
                                        apply_fps,
                                        apply_t.bitrate_mbps,
                                        apply_t.max_pixel_edge,
                                    ));
                                    applied_unfocused_halved = desired_unfocused_halved;
                                    pending_abr_apply = None;
                                    if let Ok(mut st) = abr_status_v.lock() {
                                        st.target_fps = apply_fps;
                                        st.target_bitrate_mbps = apply_t.bitrate_mbps;
                                        st.unfocused_fps_halved = apply_fps < apply_t.fps;
                                    }
                                }
                            }
                        }
                    }

                    abr_win_start = now;
                    abr_win_sent = 0;
                    abr_win_bytes = 0;
                    abr_win_flow_blocked = 0;
                    abr_win_send_ms_sum = 0;
                    abr_win_max_send_ms = 0;
                }

                if crate::debug_trace::is_enabled()
                    && stats_started.elapsed() >= Duration::from_secs(2)
                {
                    let elapsed_ms = stats_started.elapsed().as_millis() as u64;
                    let avg_bytes = stats_bytes.checked_div(stats_frames).unwrap_or(0);
                    crate::debug_trace::record(
                        "stream",
                        "stats",
                        serde_json::json!({
                            "key": key_v,
                            "window_ms": elapsed_ms,
                            "pixel_width": last_logged_size.0,
                            "pixel_height": last_logged_size.1,
                            "sent_frames_window": stats_frames,
                            "sent_frames_total": sent_frames,
                            "avg_frame_bytes": avg_bytes,
                            "max_frame_bytes": stats_max_bytes,
                            "in_flight": flow_v.in_flight(),
                            "backpressure_drops_total": flow_v.dropped_frames(),
                            "non_idr_drops_window": stats_non_idr_drops,
                            "abr_tier": abr.tier(),
                            "paused": is_paused,
                        }),
                    );
                    stats_started = Instant::now();
                    stats_frames = 0;
                    stats_bytes = 0;
                    stats_max_bytes = 0;
                    stats_non_idr_drops = 0;
                }
            }
            flow_v.clear_waker_if_gen(capture_gen);
            debug!(
                "[{key_v}] video streaming loop stopped (sent={sent_frames}, backpressure_drops={})",
                flow_v.dropped_frames()
            );
        });

        // Cursor handling (hot-toggleable at runtime via Web Admin `client_cursor`):
        // - `client_cursor == false` (default): OS cursor is composited directly into video frames;
        //   cursor thread stays idle (0 cursor polling) and hides any client-side overlay on iPad.
        // - `client_cursor == true`: 120Hz (8ms) ultra-low-latency cursor updates using the 9-byte
        //   native UDP cursor channel on Wi-Fi (when `udp_port > 0` and not disabled) or Telemetry
        //   fallback, throttling cursor PNG polling to ~8Hz so touch input never contends on locks.
        let cursor_thread = if hs.supports_telemetry_cursor || (!is_usb && hs.udp_port > 0) {
            let stop_c = stop_flag.clone();
            let hdl_c = shared_handle.clone();
            let tw_c = tel_writer.clone();
            let udp_flag = udp_cursor_enabled.clone();
            let paused_c = stream_paused.clone();
            let host_lock_paused_c = self.host_lock_paused_ipad.clone();
            let client_cursor_c = self.client_cursor.clone();
            let cursor_wake_c = self.client_cursor_wake.clone();
            let supports_tel_cursor = hs.supports_telemetry_cursor;
            let udp_target = if !is_usb && hs.udp_port > 0 {
                key.parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, hs.udp_port))
            } else {
                None
            };
            let udp_sock = udp_target.and_then(|addr| {
                let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                UdpSocket::bind(bind_addr).ok().map(|s| (s, addr))
            });
            if udp_sock.is_none() {
                udp_flag.store(false, Ordering::Release);
            }
            let key_c = key.to_string();
            let polling_c = self.polling.clone();
            let low_power_c = self.low_power.clone();
            let low_power_policy_c = self.low_power_policy.clone();
            let size_c = actual_size.clone();
            let flow_c = flow.clone();
            let is_usb_c = is_usb;
            Some(thread::spawn(move || {
                let mut prev: Option<CursorState> = None;
                let mut prev_png_hash: u64 = 0;
                let mut prev_stream_size: (u32, u32) = (0, 0);
                let mut last_png_poll = Instant::now() - Duration::from_secs(1);
                let mut udp_err_streak: u32 = 0;
                let mut last_motion = Instant::now();
                let mut was_enabled = client_cursor_c.load(Ordering::Acquire);
                if was_enabled {
                    if let Some((_, addr)) = &udp_sock {
                        info!("[{key_c}] Enabled 120Hz ultra-low-latency UDP cursor channel -> {addr}");
                    }
                } else if supports_tel_cursor {
                    if let Ok(bytes) = build_cursor_visible_packet(false).encode() {
                        let _ = tw_c.send_frame(&bytes);
                    }
                }
                while !stop_c.load(Ordering::SeqCst) {
                    let enabled = client_cursor_c.load(Ordering::Acquire);
                    if !enabled {
                        if was_enabled {
                            was_enabled = false;
                            prev = None;
                            prev_png_hash = 0;
                            if let Some((ref sock, target)) = udp_sock {
                                if udp_flag.load(Ordering::Acquire) {
                                    let hide_pkt = build_udp_cursor_position_packet(0, 0, false);
                                    let _ = sock.send_to(&hide_pkt, target);
                                }
                            }
                            if supports_tel_cursor {
                                if let Ok(bytes) = build_cursor_visible_packet(false).encode() {
                                    let _ = tw_c.send_frame(&bytes);
                                }
                            }
                        }
                        let (ref lk, ref cv) = *cursor_wake_c;
                        if let Ok(g) = lk.lock() {
                            if !stop_c.load(Ordering::SeqCst)
                                && !client_cursor_c.load(Ordering::Acquire)
                            {
                                let _ = cv.wait_timeout(g, Duration::from_secs(10));
                            }
                        }
                        continue;
                    }
                    if !was_enabled {
                        was_enabled = true;
                        prev = None;
                        prev_png_hash = 0;
                        if let Some((_, addr)) = &udp_sock {
                            info!("[{key_c}] Enabled 120Hz ultra-low-latency UDP cursor channel -> {addr}");
                        }
                    }
                    if paused_c.load(Ordering::Acquire)
                        || host_lock_paused_c.load(Ordering::Acquire)
                    {
                        thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                    // Non-blocking lock for position (~10us) so `SCStream updateConfiguration:`
                    // during ABR/focus shifts never blocks cursor_thread or piles up contention.
                    let cur = match hdl_c.try_lock() {
                        Ok(g) => g.query_cursor(),
                        Err(_) => {
                            thread::sleep(Duration::from_millis(4));
                            continue;
                        }
                    };
                    if let Some(mut c) = cur {
                        let cur_stream_size = size_c.lock().map(|g| *g).unwrap_or((0, 0));
                        let size_changed = cur_stream_size != prev_stream_size;
                        let mut png_updated = false;

                        // Poll cursor PNG only when Telemetry cursor is supported, on first
                        // visibility, stream resolution/ABR change, or every ~125ms wall-clock
                        // (independent of active cursor_poll_ms so 50ms Wi-Fi fallback stays snappy).
                        if supports_tel_cursor
                            && c.visible
                            && (prev_png_hash == 0
                                || size_changed
                                || last_png_poll.elapsed() >= Duration::from_millis(125))
                        {
                            if let Ok(g) = hdl_c.try_lock() {
                                prev_stream_size = cur_stream_size;
                                last_png_poll = Instant::now();
                                let png = g.cursor_image_png_if_changed(&mut prev_png_hash);
                                drop(g);
                                if let Some(img) = png {
                                    let img_len = img.len();
                                    if let Ok(bytes) = build_cursor_image_packet(img).encode() {
                                        if tw_c.send_frame(&bytes).is_err() {
                                            break;
                                        }
                                    }
                                    debug!(
                                        "[{key_c}] Sent ChangeCursorImage ({img_len}B PNG, stream={}x{})",
                                        cur_stream_size.0, cur_stream_size.1
                                    );
                                    png_updated = true;
                                    // Re-query cursor position once so the hotspot offset matches the newly pushed PNG.
                                    if let Some(fresh) =
                                        hdl_c.try_lock().ok().and_then(|g2| g2.query_cursor())
                                    {
                                        c = fresh;
                                    }
                                } else if prev_png_hash == 0 {
                                    debug!("[{key_c}] cursor_image_png_if_changed() returned None while cursor visible");
                                }
                            }
                        }

                        let vis_changed = prev.map(|p| p.visible != c.visible).unwrap_or(true);
                        let pos_changed = png_updated
                            || prev.map(|p| p.x != c.x || p.y != c.y).unwrap_or(true);

                        let mut pos_suppressed = false;
                        if vis_changed || (c.visible && pos_changed) {
                            last_motion = Instant::now();
                            let use_udp = udp_sock.is_some() && udp_flag.load(Ordering::Acquire);
                            if use_udp {
                                if let Some((ref sock, target)) = udp_sock {
                                    let pkt = build_udp_cursor_position_packet(c.x, c.y, c.visible);
                                    match sock.send_to(&pkt, target) {
                                        Ok(_) => udp_err_streak = 0,
                                        Err(e) => {
                                            udp_err_streak += 1;
                                            let fatal = matches!(
                                                e.kind(),
                                                io::ErrorKind::PermissionDenied
                                                    | io::ErrorKind::InvalidInput
                                                    | io::ErrorKind::AddrNotAvailable
                                            );
                                            if fatal || udp_err_streak >= 5 {
                                                let reason = format!("to {target}: {e}");
                                                crate::log_events::emit(
                                                    crate::log_events::LogEvent::UdpCursorFallbackTelemetry {
                                                        session: crate::log_events::Sensitive(key_c.as_str()),
                                                        reason: crate::log_events::Scrubbed(reason.as_str()),
                                                        is_client_request: crate::log_events::Public(false),
                                                    },
                                                );
                                                udp_flag.store(false, Ordering::Release);
                                            }
                                        }
                                    }
                                }
                                if vis_changed && supports_tel_cursor {
                                    if let Ok(bytes) =
                                        build_cursor_visible_packet(c.visible).encode()
                                    {
                                        if tw_c.send_frame(&bytes).is_err() {
                                            break;
                                        }
                                    }
                                }
                            } else if supports_tel_cursor {
                                if vis_changed {
                                    if let Ok(bytes) =
                                        build_cursor_visible_packet(c.visible).encode()
                                    {
                                        if tw_c.send_frame(&bytes).is_err() {
                                            break;
                                        }
                                    }
                                    debug!(
                                        "[{key_c}] Sent ChangeCursorVisible({}) via telemetry (pos={},{})",
                                        c.visible, c.x, c.y
                                    );
                                }
                                // Telemetry TCP shares the exact runloop and socket that carries
                                // video `PictureRendered` ACKs on legacy iOS clients (`udp_port=0`).
                                // Defer intermediate position bplists while the video ACK window is
                                // saturated so cursor traffic never starves video ACKs, preserving
                                // `prev`'s last sent (x,y) so the final resting position flushes
                                // immediately once ACKs drain.
                                let flow_lim = flow_c.max_in_flight();
                                let video_ack_saturated =
                                    !is_usb_c && flow_lim > 0 && flow_c.in_flight() >= flow_lim;
                                if c.visible && pos_changed {
                                    if video_ack_saturated {
                                        pos_suppressed = true;
                                    } else if let Ok(bytes) =
                                        build_cursor_position_packet(c.x, c.y).encode()
                                    {
                                        if tw_c.send_frame(&bytes).is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        if pos_suppressed {
                            let (last_x, last_y) = prev
                                .map(|p| (p.x, p.y))
                                .unwrap_or((u32::MAX, u32::MAX));
                            prev = Some(CursorState {
                                x: last_x,
                                y: last_y,
                                visible: c.visible,
                            });
                        } else {
                            prev = Some(c);
                        }
                    }
                    let base_ms = polling_c
                        .lock()
                        .map(|p| p.cursor_poll_ms)
                        .unwrap_or(8);
                    let using_udp = udp_sock.is_some() && udp_flag.load(Ordering::Acquire);
                    // Wi-Fi Telemetry TCP fallback (`udp_port=0`) serializes ~600B bplists on the
                    // same runloop as video ACKs — cap fallback polling to <=20Hz (50ms); keep USB
                    // responsive (>=60Hz / 16ms) and native 9-byte UDP at full `base_ms` (125Hz).
                    let active_ms = if using_udp {
                        base_ms
                    } else if is_usb_c {
                        base_ms.max(16)
                    } else {
                        base_ms.max(50)
                    };
                    let idle_elapsed = last_motion.elapsed();
                    let lp_backoff = low_power_c.load(Ordering::Acquire)
                        && low_power_policy_c
                            .lock()
                            .map(|p| p.idle_cursor_backoff)
                            .unwrap_or(true);
                    let sleep_ms = if lp_backoff && idle_elapsed > Duration::from_secs(2) {
                        // Under low-power mode, back off stationary cursor polling to 5Hz (200ms)
                        // and snap right back to active cadence on the first pixel of movement.
                        active_ms.max(200)
                    } else if idle_elapsed > Duration::from_millis(500) {
                        active_ms.max(50)
                    } else {
                        active_ms
                    };
                    thread::sleep(Duration::from_millis(sleep_ms));
                }
            }))
        } else {
            None
        };

        let mut active = Some(ActiveCapture {
            id: cap_id,
            handle: shared_handle,
            owns_virtual_display: eff_capture_mode == crate::config::CaptureMode::Extend
                && self.backend.supports_virtual_display(),
            stop_flag,
            actual_size,
            frame_seq,
            abr_status,
            telemetry,
            stream_thread: Some(stream_thread),
            cursor_thread,
            cursor_wake: Some(self.client_cursor_wake.clone()),
        });
        let displaced = {
            let mut map = self.sessions.lock().unwrap();
            if let Some(sess) = map.get_mut(key) {
                if sess.id == session_id && sess.capture_generation == capture_gen {
                    sess.flow.set_waker_for_gen(capture_gen, frame_waker);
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
            if close_prev_writer {
                data_writer.close();
            }
            orphan.shutdown();
            self.schedule_standalone_web_resume_after(Duration::from_secs(6));
            return Err(anyhow!(
                "data channel attachment superseded or closed during start_capture"
            ));
        } else {
            // Re-sync OS cursor visibility in case `client_cursor` was toggled during blocking `start_capture()` (P2-B3).
            let want_show_cursor = !self.is_client_cursor();
            if want_show_cursor != initial_show_cursor {
                let hdl_opt = self
                    .sessions
                    .lock()
                    .unwrap()
                    .get(key)
                    .filter(|s| s.id == session_id && s.capture_generation == capture_gen)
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
        }
        Ok((session_id, transport_data_gen))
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
                    serde_json::json!({ "key": key, "len": bytes.len(), "dropped_count": n + 1 }),
                );
            }
            return Ok(());
        }
        let caps = self.backend.capabilities();
        let has_accessibility =
            !caps.accessibility_permission_required || caps.accessibility_granted;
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
                    serde_json::json!({ "key": key, "len": bytes.len(), "dropped_count": n + 1 }),
                );
            }
            return Ok(());
        }
        // Extract 1 or more `bplist` input payloads from USB PeerTalk / Wi-Fi Canal framing:
        // handles raw `bplist`, single or coalesced `[u32_le len][bplist...]`, single or coalesced
        // `[u32_be len][bplist...]`, and small (<=32B) protocol prefix headers before `bplist`.
        let payloads = extract_bplist_payloads(bytes);
        let mut last_err: Option<anyhow::Error> = None;
        for payload in payloads {
            let event = match decode_input_event(payload) {
                Ok(Some(ev)) => ev,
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
                    continue;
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
                    last_err = Some(e);
                    continue;
                }
            };

            let decision = {
                let mut map = self.sessions.lock().unwrap();
                if self.host_lock_paused_ipad.load(Ordering::Acquire)
                    || self.is_ipad_lock_disconnect_blocking()
                {
                    super::gestures::GestureDecision::Swallow
                } else if let Some(sess) = map.get_mut(key).filter(|s| {
                    expected_session_id.is_none_or(|eid| s.id == eid)
                        && expected_data_gen.is_none_or(|dg| s.data_generation == dg)
                }) {
                    sess.edge_gesture
                        .on_event(&event, stream_size, &gestures_cfg, Instant::now())
                } else {
                    super::gestures::GestureDecision::Swallow
                }
            };

            let events_to_inject: Vec<crate::protocol::messages::InputEvent> = match decision {
                super::gestures::GestureDecision::Swallow => continue,
                super::gestures::GestureDecision::Trigger {
                    slot,
                    action,
                    start_x,
                    start_y,
                } => {
                    let disconnected = self.execute_edge_gesture(
                        key,
                        actual_session_id,
                        &handle_opt,
                        slot,
                        action,
                        start_x,
                        start_y,
                        has_accessibility,
                    )?;
                    if disconnected {
                        break;
                    }
                    continue;
                }
                super::gestures::GestureDecision::Passthrough => vec![event],
                super::gestures::GestureDecision::Replay(evts) => evts,
            };

            for ev in events_to_inject {
                if self.is_ipad_annotation_drawing(key) {
                    let (sw, sh) = (
                        (stream_size.0.max(1)) as f64,
                        (stream_size.1.max(1)) as f64,
                    );
                    match &ev {
                        crate::protocol::messages::InputEvent::MouseDown {
                            x,
                            y,
                            right_click,
                            ..
                        } => {
                            if !*right_click {
                                self.ipad_annotation_start(key, (*x / sw) as f32, (*y / sh) as f32);
                            }
                            continue;
                        }
                        crate::protocol::messages::InputEvent::MouseDragged { x, y } => {
                            self.ipad_annotation_append(key, (*x / sw) as f32, (*y / sh) as f32);
                            continue;
                        }
                        crate::protocol::messages::InputEvent::MouseUp { .. } => {
                            self.ipad_annotation_finish(key);
                            continue;
                        }
                        _ => {}
                    }
                }
                if !self.is_input_allowed() {
                    self.input_counters
                        .dropped_view_only
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if !has_accessibility {
                    self.input_counters
                        .dropped_no_permission
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let should_inject = {
                    let mut map = self.sessions.lock().unwrap();
                    if !self.is_input_allowed()
                        || self.host_lock_paused_ipad.load(Ordering::Acquire)
                        || self.is_ipad_lock_disconnect_blocking()
                    {
                        false
                    } else if let Some(sess) = map.get_mut(key).filter(|s| {
                        expected_session_id.is_none_or(|eid| s.id == eid)
                            && expected_data_gen.is_none_or(|dg| s.data_generation == dg)
                    }) {
                        match &ev {
                            crate::protocol::messages::InputEvent::MouseDown {
                                x,
                                y,
                                right_click,
                                ..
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
                            crate::protocol::messages::InputEvent::MouseDragged { x, y } => {
                                if sess.suppress_right_click_tail {
                                    false
                                } else {
                                    if sess.mouse_left_down.is_some() {
                                        sess.mouse_left_down = Some((*x, *y));
                                    }
                                    true
                                }
                            }
                            crate::protocol::messages::InputEvent::MouseUp { .. } => {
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
                    } else {
                        false
                    }
                };
                if should_inject {
                    if let Some(ref hdl) = handle_opt {
                        if let Ok(g) = hdl.lock() {
                            g.inject_input_with_sidecar_touch(&ev, self.is_sidecar_touch())?;
                            self.input_counters.injected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
        if let Some(e) = last_err {
            return Err(e);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_edge_gesture(
        &self,
        key: &str,
        session_id: u64,
        handle_opt: &Option<super::flow_control::SharedCaptureHandle>,
        slot: crate::user_config::EdgeGestureSlot,
        action: crate::user_config::GestureAction,
        start_x: f64,
        start_y: f64,
        has_accessibility: bool,
    ) -> Result<bool> {
        use crate::user_config::{parse_hotkey_spec, GestureAction};

        if action.is_none() {
            return Ok(false);
        }
        if action.requires_host_input() {
            if !self.is_input_allowed() {
                self.input_counters
                    .dropped_view_only
                    .fetch_add(1, Ordering::Relaxed);
                *self.last_gesture.lock().unwrap() = Some(super::gestures::LastGestureSnapshot::now(
                    slot,
                    &action,
                    key,
                    None,
                    Some("已关闭远程触控".to_string()),
                ));
                return Ok(false);
            }
            if !has_accessibility {
                self.input_counters
                    .dropped_no_permission
                    .fetch_add(1, Ordering::Relaxed);
                *self.last_gesture.lock().unwrap() = Some(super::gestures::LastGestureSnapshot::now(
                    slot,
                    &action,
                    key,
                    None,
                    Some("缺少系统辅助功能权限".to_string()),
                ));
                return Ok(false);
            }
        }

        self.input_counters
            .gestures_triggered
            .fetch_add(1, Ordering::Relaxed);
        info!(
            "[{key}] Edge gesture triggered: {} -> {}",
            slot.as_str(),
            action.describe()
        );
        crate::debug_trace::record(
            "gesture",
            "triggered",
            serde_json::json!({
                "key": key,
                "slot": slot.as_str(),
                "action": action.describe(),
            }),
        );

        let mut detail: Option<String> = None;
        let mut blocked_reason: Option<String> = None;
        let mut disconnected = false;
        match &action {
            GestureAction::None => {}
            GestureAction::TogglePause => {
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
            GestureAction::Disconnect => {
                info!("[{key}] Gesture Disconnect -> closing iPad session");
                self.close_session_if_id(key, session_id);
                disconnected = true;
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
                if let Some(next_name) = if merged.is_empty() {
                    None
                } else {
                    let next_idx = active
                        .as_deref()
                        .and_then(|cur| merged.iter().position(|n| n == cur))
                        .map(|i| (i + 1) % merged.len())
                        .unwrap_or(0);
                    Some(merged[next_idx].clone())
                } {
                    if let Err(e) = self.apply_preset(&next_name) {
                        warn!("[{key}] Gesture CyclePreset({next_name}) failed: {e:#}");
                        blocked_reason = Some(format!("切换预设失败: {e}"));
                    }
                }
            }
            GestureAction::ApplyPreset { preset } => {
                if let Err(e) = self.apply_preset(preset) {
                    warn!("[{key}] Gesture ApplyPreset({preset}) failed: {e:#}");
                    blocked_reason = Some(format!("应用预设失败: {e}"));
                }
            }
            GestureAction::RequestKeyframe => {
                if let Some(ref hdl) = handle_opt {
                    if let Ok(g) = hdl.lock() {
                        g.request_keyframe();
                    }
                }
            }
            GestureAction::Screenshot => {
                let dir_raw = self.screenshot_dir();
                let base_dir = crate::user_config::resolve_screenshot_base_dir(&dir_raw);
                let parts = super::gestures::local_date_time_now();
                let dated_dir = super::gestures::dated_screenshot_dir(&base_dir, parts);
                let stem = format!("idis-{}", super::gestures::format_screenshot_timestamp(parts));
                let dest_path = super::gestures::next_unique_png_path(&dated_dir, &stem);
                match super::gestures::ensure_dated_screenshot_dir(&dated_dir) {
                    Ok(()) => {
                        if std::fs::symlink_metadata(&dest_path).is_ok() {
                            blocked_reason = Some("目标截屏路径已存在或为符号链接".to_string());
                        } else if let Some(ref hdl) = handle_opt {
                            match hdl.lock() {
                                Ok(g) => match g.save_screenshot_png(&dest_path) {
                                    Ok(()) => {
                                        let saved = dest_path.to_string_lossy().into_owned();
                                        info!("[{key}] Gesture Screenshot saved to {saved}");
                                        detail = Some(saved);
                                    }
                                    Err(e) => {
                                        warn!("[{key}] Gesture Screenshot failed: {e:#}");
                                        blocked_reason = Some(format!("截屏保存失败: {e}"));
                                    }
                                },
                                Err(_) => {
                                    blocked_reason = Some("采集句柄不可用".to_string());
                                }
                            }
                        } else {
                            blocked_reason = Some("当前无活跃画面采集".to_string());
                        }
                    }
                    Err(e) => {
                        warn!(
                            "[{key}] Gesture Screenshot failed to create directory {}: {e:#}",
                            dated_dir.display()
                        );
                        blocked_reason = Some(format!("创建目录失败: {e}"));
                    }
                }
            }
            GestureAction::ToggleAutoScreenshot { use_ipad_screen } => {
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
                match self.toggle_auto_screenshot(&ipad_sid, *use_ipad_screen) {
                    Ok((_running, msg)) => {
                        detail = Some(msg);
                    }
                    Err(e) => {
                        warn!("[{key}] Gesture ToggleAutoScreenshot failed: {e:#}");
                        blocked_reason = Some(format!("开启持续截屏失败: {e}"));
                    }
                }
            }
            GestureAction::LockHost => {
                self.release_all_stuck_mouse_buttons();
                match self.backend.lock_host_screen() {
                    Ok(()) => {
                        info!("[{key}] Gesture LockHost -> locked host screen");
                        self.refresh_host_lock_state_now(true);
                        self.stop_auto_screenshot_if_stop_on_lock();
                        detail = Some("已锁定主机屏幕".to_string());
                    }
                    Err(e) => {
                        warn!("[{key}] Gesture LockHost failed: {e:#}");
                        blocked_reason = Some(format!("锁屏失败: {e}"));
                    }
                }
            }
            GestureAction::CloseWebSharing => {
                let prev_viewers = self.active_web_viewers();
                let was_open = self.trigger_close_web_sharing();
                self.kick_external_web_viewers();
                info!(
                    "[{key}] Gesture CloseWebSharing -> was_open={was_open}, disconnected_viewers={prev_viewers}"
                );
                detail = Some(if prev_viewers > 0 {
                    format!("已关闭网页分享并断开 {prev_viewers} 个观看端")
                } else if was_open {
                    "已关闭网页分享入口".to_string()
                } else {
                    "网页分享当前未开启".to_string()
                });
            }
            GestureAction::ToggleAnnotation => {
                match self.toggle_ipad_annotation_draw(key) {
                    Ok(active) => {
                        detail = Some(if active {
                            "已开启 iPad 涂鸦模式".to_string()
                        } else {
                            "已退出 iPad 涂鸦模式".to_string()
                        });
                    }
                    Err(e) => {
                        blocked_reason = Some(format!("{e:#}"));
                    }
                }
            }
            GestureAction::ClearAnnotations => {
                let sid = self.ipad_effective_annotation_screen(key);
                self.admin_clear_annotations(Some(&sid));
                detail = Some(format!("已清空屏幕 {sid} 的涂鸦"));
            }
            GestureAction::Hotkey {
                keys,
                move_cursor_to_ipad,
            } => match parse_hotkey_spec(keys) {
                Ok(parsed) => {
                    let move_cursor = move_cursor_to_ipad
                        .unwrap_or_else(|| self.gestures_config().move_cursor_on_hotkey);
                    if let Some(ref hdl) = handle_opt {
                        if let Ok(g) = hdl.lock() {
                            let fallback_restore = if move_cursor {
                                match g.move_cursor_to_display_with_sidecar_touch(
                                    self.is_sidecar_touch(),
                                ) {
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
                }
                Err(e) => {
                    warn!("[{key}] Gesture Hotkey({keys}) invalid: {e:#}");
                    blocked_reason = Some(format!("快捷键无效: {e}"));
                }
            },
            GestureAction::RightClick => {
                if let Some(ref hdl) = handle_opt {
                    if let Ok(g) = hdl.lock() {
                        g.inject_input_with_sidecar_touch(
                            &crate::protocol::messages::InputEvent::MouseDown {
                                x: start_x,
                                y: start_y,
                                right_click: true,
                                tap_count: 1,
                            },
                            self.is_sidecar_touch(),
                        )?;
                        self.input_counters.injected.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            GestureAction::Scroll { delta } => {
                if let Some(ref hdl) = handle_opt {
                    if let Ok(g) = hdl.lock() {
                        g.inject_input_with_sidecar_touch(
                            &crate::protocol::messages::InputEvent::Scroll {
                                dx: 0.0,
                                dy: *delta as f64,
                            },
                            self.is_sidecar_touch(),
                        )?;
                        self.input_counters.injected.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }

        *self.last_gesture.lock().unwrap() = Some(super::gestures::LastGestureSnapshot::now(
            slot,
            &action,
            key,
            detail,
            blocked_reason,
        ));
        Ok(disconnected)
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
