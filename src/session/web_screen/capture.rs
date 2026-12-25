use super::{is_window_target_screen, normalize_target_screen_id, ScreenTarget};
use crate::abr::{AbrController, AbrStatusSnapshot, AbrTargets, AbrWindowSample};
use crate::config::{CaptureMode, WebScreenMode};
use crate::session::VideoSettings;
use crate::platform::{
    bounded_frame_channel, clamp_pixel_dimensions, latest_frame_channel, CaptureHandle,
    CaptureParams, EncodedFrame, FrameReceiver, RecvFrameError,
};
use crate::session::auto_screenshot::AutoScreenshotManager;
use crate::session::flow_control::{
    broadcast_to_web_subscribers_tagged, send_frame_to_web_subscribers_for_target,
    stable_display_serial, ActiveCapture, SharedCaptureHandle, StreamTelemetry, WebAbrAccum,
    WebStreamSubscription, WebSubscriberEntry,
};
use crate::session::{
    CachedWebFrameSlot, CaptureErrorNotice, ClientSession, CustomWebLastFramesMap, SessionRegistry,
};
use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{info, warn};

const PINNED_SCREEN_EPOCH_BASE: u64 = 1u64 << 62;
const MAX_PREVIEW_POPUPS: usize = 8;

struct CustomWebCaptureSpec {
    capture_mode: CaptureMode,
    display_id: u32,
    window_id: u32,
    width: u32,
    height: u32,
    hidpi: u32,
    client_name: String,
    display_serial: u32,
}

enum StreamStep {
    Continue,
    SkipAbr,
    Break,
}

fn request_keyframe_throttled(
    handle: &SharedCaptureHandle,
    last_kf_req: &mut Instant,
    min_interval: Duration,
) {
    if last_kf_req.elapsed() >= min_interval {
        *last_kf_req = Instant::now();
        if let Ok(hdl) = handle.try_lock() {
            hdl.request_keyframe();
        }
    }
}

struct WebFrameGateState {
    awaiting_idr: bool,
    last_kf_req: Instant,
    last_logged_size: (u32, u32),
}

impl WebFrameGateState {
    fn new() -> Self {
        Self {
            awaiting_idr: true,
            last_kf_req: Instant::now() - Duration::from_secs(1),
            last_logged_size: (0, 0),
        }
    }

    fn accept_frame(
        &mut self,
        frame: &EncodedFrame,
        ov: u64,
        all_intra: bool,
        lock_blocked: bool,
        handle: &SharedCaptureHandle,
    ) -> bool {
        let is_self_contained_idr =
            frame.is_keyframe && crate::protocol::annexb::is_self_contained_idr(&frame.annex_b);
        if ov > 0 && !all_intra && !is_self_contained_idr {
            self.awaiting_idr = true;
            request_keyframe_throttled(handle, &mut self.last_kf_req, Duration::from_millis(250));
        }
        if lock_blocked {
            self.awaiting_idr = true;
            return false;
        }
        if all_intra {
            return is_self_contained_idr;
        }
        if frame.is_keyframe {
            if !is_self_contained_idr {
                self.awaiting_idr = true;
                return false;
            }
            self.awaiting_idr = false;
            return true;
        }
        if self.awaiting_idr {
            request_keyframe_throttled(handle, &mut self.last_kf_req, Duration::from_millis(250));
            return false;
        }
        true
    }

    fn update_logged_size(
        &mut self,
        size_lock: &Arc<Mutex<(u32, u32)>>,
        width: u32,
        height: u32,
        log_prefix: &str,
    ) {
        if (width, height) != self.last_logged_size {
            self.last_logged_size = (width, height);
            if let Ok(mut g) = size_lock.lock() {
                *g = self.last_logged_size;
            }
            info!("{log_prefix} Active video stream pixel resolution: {width}x{height}");
        }
    }
}

struct CustomWebStreamCtx {
    cap_id: u64,
    fps: u32,
    all_intra: bool,
    screen_id: String,
    log_prefix: String,
    frame_rx: FrameReceiver,
    stop_flag: Arc<AtomicBool>,
    subs: Arc<Mutex<Vec<WebSubscriberEntry>>>,
    custom_caps: Arc<Mutex<HashMap<String, ActiveCapture>>>,
    custom_last: CustomWebLastFramesMap,
    web_source_epoch: Arc<AtomicU64>,
    actual_size: Arc<Mutex<(u32, u32)>>,
    frame_seq: Arc<AtomicU64>,
    auto_shot: Arc<AutoScreenshotManager>,
    host_lock_paused_web: Arc<AtomicBool>,
    web_lock_disconnecting: Arc<AtomicBool>,
    handle: SharedCaptureHandle,
    last_capture_err: Arc<Mutex<Option<CaptureErrorNotice>>>,
}

impl CustomWebStreamCtx {
    fn is_lock_blocked(&self) -> bool {
        self.host_lock_paused_web.load(Ordering::Acquire)
            || self.web_lock_disconnecting.load(Ordering::Acquire)
    }

    fn handle_frame(
        &self,
        gate: &mut WebFrameGateState,
        last_disc: &mut u64,
        frame: Arc<EncodedFrame>,
        ov: u64,
    ) -> bool {
        if self.stop_flag.load(Ordering::Acquire) {
            return false;
        }
        self.sync_discontinuity(last_disc, gate);
        if !gate.accept_frame(
            &frame,
            ov,
            self.all_intra,
            self.is_lock_blocked(),
            &self.handle,
        ) {
            return true;
        }
        self.frame_seq.fetch_add(1, Ordering::Release);
        if frame.is_keyframe {
            self.auto_shot.notify_frame_refresh();
        }
        gate.update_logged_size(&self.actual_size, frame.width, frame.height, &self.log_prefix);
        if frame.is_keyframe {
            if let Ok(mut lf) = self.custom_last.lock() {
                let ep = self.web_source_epoch.load(Ordering::Acquire);
                lf.insert(self.screen_id.clone(), (ep, self.fps, frame.clone()));
            }
        }
        send_frame_to_web_subscribers_for_target(&self.subs, &self.screen_id, frame);
        true
    }

    fn sync_discontinuity(&self, last_disc: &mut u64, gate: &mut WebFrameGateState) {
        let cur_disc = self.frame_rx.discontinuity_gen();
        if cur_disc == *last_disc {
            return;
        }
        *last_disc = cur_disc;
        gate.awaiting_idr = true;
        if let Ok(mut lf) = self.custom_last.lock() {
            lf.remove(&self.screen_id);
        }
        let mut wakers = Vec::new();
        if let Ok(guard) = self.subs.lock() {
            for s in guard.iter() {
                if s.target_screen.as_deref() == Some(self.screen_id.as_str()) {
                    s.screen_epoch.fetch_add(1, Ordering::AcqRel);
                    s.tx.clear_pending();
                    wakers.push(s.tx.waker());
                }
            }
        }
        for w in wakers {
            w.wake();
        }
    }

    fn handle_timeout(&self, gate: &mut WebFrameGateState, last_disc: &mut u64) -> bool {
        if self.stop_flag.load(Ordering::Acquire) {
            return false;
        }
        self.sync_discontinuity(last_disc, gate);
        let has_visible = self.subs.lock().ok().is_some_and(|s| {
            s.iter().any(|e| {
                e.target_screen.as_deref() == Some(self.screen_id.as_str())
                    && e.visible.load(Ordering::Acquire)
            })
        });
        if !self.all_intra && gate.awaiting_idr && has_visible && !self.is_lock_blocked() {
            request_keyframe_throttled(
                &self.handle,
                &mut gate.last_kf_req,
                Duration::from_millis(500),
            );
        }
        true
    }

    fn handle_unexpected_disconnect(self) {
        let is_window_cap = self.screen_id.starts_with("window:");
        let err_detail = self
            .handle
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
            "[web-screen:{}] Capture backend terminated unexpectedly ({err_detail})",
            self.screen_id
        );
        SessionRegistry::record_capture_error_raw(&self.last_capture_err, "web", err_detail, false);
        if let Ok(mut lf) = self.custom_last.lock() {
            lf.remove(&self.screen_id);
        }
        let sid_cleanup = self.screen_id;
        let auto_shot_cleanup = self.auto_shot;
        let subs_cleanup = self.subs;
        let custom_caps_v = self.custom_caps;
        let cap_id = self.cap_id;
        thread::spawn(move || {
            cleanup_custom_capture_after_disconnect(
                &custom_caps_v,
                &subs_cleanup,
                &auto_shot_cleanup,
                &sid_cleanup,
                cap_id,
            );
        });
    }
}

fn cleanup_custom_capture_after_disconnect(
    custom_caps: &Arc<Mutex<HashMap<String, ActiveCapture>>>,
    subs: &Arc<Mutex<Vec<WebSubscriberEntry>>>,
    auto_shot: &Arc<AutoScreenshotManager>,
    sid_cleanup: &str,
    cap_id: u64,
) {
    let dead = {
        let mut guard = custom_caps.lock().unwrap();
        if guard.get(sid_cleanup).map(|c| c.id) == Some(cap_id) {
            guard.remove(sid_cleanup)
        } else {
            None
        }
    };
    if let Some(mut c) = dead {
        c.shutdown();
        auto_shot.notify_wake();
    }
    // When a shared macOS window closes, never leave viewers frozen forever:
    // kick preview-only popups and smoothly return regular viewers to the default screen.
    if !sid_cleanup.starts_with("window:") {
        return;
    }
    let mut wakers = Vec::new();
    if let Ok(mut guard) = subs.lock() {
        guard.retain_mut(|s| {
            if s.target_screen.as_deref() == Some(sid_cleanup) {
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

fn run_custom_web_stream_loop(ctx: CustomWebStreamCtx) {
    let mut gate = WebFrameGateState::new();
    let mut last_disc = ctx.frame_rx.discontinuity_gen();
    let mut unexpected_disconnect = false;
    while !ctx.stop_flag.load(Ordering::SeqCst) {
        match ctx.frame_rx.recv_timeout_shared(Duration::from_millis(200)) {
            Ok((_seq, frame, ov)) => {
                if !ctx.handle_frame(&mut gate, &mut last_disc, frame, ov) {
                    break;
                }
            }
            Err(RecvFrameError::Timeout) => {
                if !ctx.handle_timeout(&mut gate, &mut last_disc) {
                    break;
                }
            }
            Err(RecvFrameError::Disconnected) => {
                if !ctx.stop_flag.load(Ordering::SeqCst) {
                    unexpected_disconnect = true;
                }
                break;
            }
        }
    }
    if unexpected_disconnect {
        ctx.handle_unexpected_disconnect();
    }
}

struct StandaloneWebStreamCtx {
    cap_id: u64,
    capture_epoch: u64,
    all_intra: bool,
    supports_live_abr: bool,
    frame_rx: FrameReceiver,
    stop_flag: Arc<AtomicBool>,
    subs: Arc<Mutex<Vec<WebSubscriberEntry>>>,
    last_frame: CachedWebFrameSlot,
    standalone_cap: Arc<Mutex<Option<ActiveCapture>>>,
    actual_size: Arc<Mutex<(u32, u32)>>,
    frame_seq: Arc<AtomicU64>,
    auto_shot: Arc<AutoScreenshotManager>,
    host_lock_paused_web: Arc<AtomicBool>,
    web_lock_disconnecting: Arc<AtomicBool>,
    handle: SharedCaptureHandle,
    last_capture_err: Arc<Mutex<Option<CaptureErrorNotice>>>,
    video: Arc<Mutex<VideoSettings>>,
    video_gen: Arc<AtomicU64>,
    web_source_epoch: Arc<AtomicU64>,
    web_abr_acc: Arc<WebAbrAccum>,
    abr_status: Arc<Mutex<AbrStatusSnapshot>>,
}

impl StandaloneWebStreamCtx {
    fn is_lock_blocked(&self) -> bool {
        self.host_lock_paused_web.load(Ordering::Acquire)
            || self.web_lock_disconnecting.load(Ordering::Acquire)
    }

    fn has_visible_viewer(&self) -> bool {
        self.subs
            .lock()
            .ok()
            .is_some_and(|s| s.iter().any(|e| e.visible.load(Ordering::Acquire)))
    }

    fn sync_epoch(&self, last_epoch: &mut u64, last_disc: &mut u64, gate: &mut WebFrameGateState) {
        let cur_disc = self.frame_rx.discontinuity_gen();
        if cur_disc != *last_disc {
            *last_disc = cur_disc;
            // Upstream FFmpeg hot-swap/restart (e.g. Windows Default <-> Winlogon):
            // bump `web_source_epoch` so SharedWebMuxer and all viewers cleanly reset to tfdt=0.
            self.web_source_epoch.fetch_add(1, Ordering::AcqRel);
            if let Ok(mut lf) = self.last_frame.lock() {
                *lf = None;
            }
        }
        let cur_epoch = self.web_source_epoch.load(Ordering::Acquire);
        if cur_epoch != *last_epoch {
            // Live epoch bump (e.g. host lock-pause -> unlock, or FollowIpad <->
            // Independent sharing the same virtual backing): re-sync our producer
            // tag and require a fresh self-contained IDR so viewers never drop
            // every post-transition frame forever (Iter-6 P0-B1).
            *last_epoch = cur_epoch;
            gate.awaiting_idr = true;
        }
    }

    fn handle_frame(
        &self,
        gate: &mut WebFrameGateState,
        last_epoch: &mut u64,
        last_disc: &mut u64,
        frame: Arc<EncodedFrame>,
        ov: u64,
    ) -> StreamStep {
        if self.stop_flag.load(Ordering::Acquire) {
            return StreamStep::Break;
        }
        self.sync_epoch(last_epoch, last_disc, gate);
        if !gate.accept_frame(
            &frame,
            ov,
            self.all_intra,
            self.is_lock_blocked(),
            &self.handle,
        ) {
            return StreamStep::SkipAbr;
        }
        self.frame_seq.fetch_add(1, Ordering::Release);
        if frame.is_keyframe {
            self.auto_shot.notify_frame_refresh();
        }
        gate.update_logged_size(&self.actual_size, frame.width, frame.height, "[web-stream]");
        if self.stop_flag.load(Ordering::Acquire) {
            return StreamStep::Break;
        }
        if self.is_lock_blocked() {
            gate.awaiting_idr = true;
            return StreamStep::SkipAbr;
        }
        broadcast_to_web_subscribers_tagged(&self.subs, &self.last_frame, *last_epoch, frame);
        StreamStep::Continue
    }

    fn handle_timeout(
        &self,
        gate: &mut WebFrameGateState,
        last_epoch: &mut u64,
        last_disc: &mut u64,
    ) -> bool {
        if self.stop_flag.load(Ordering::Acquire) {
            return false;
        }
        self.sync_epoch(last_epoch, last_disc, gate);
        if self.is_lock_blocked() {
            gate.awaiting_idr = true;
        }
        if !self.all_intra
            && gate.awaiting_idr
            && self.has_visible_viewer()
            && !self.is_lock_blocked()
        {
            request_keyframe_throttled(
                &self.handle,
                &mut gate.last_kf_req,
                Duration::from_millis(500),
            );
        }
        true
    }

    fn handle_unexpected_disconnect(self) {
        let err_detail = self
            .handle
            .try_lock()
            .ok()
            .and_then(|h| h.last_runtime_error())
            .unwrap_or_else(|| "网页独立采集进程意外退出".to_string());
        crate::log_events::emit(crate::log_events::LogEvent::StandaloneCaptureTerminated {
            detail: crate::log_events::Scrubbed(err_detail.as_str()),
        });
        SessionRegistry::record_capture_error_raw(&self.last_capture_err, "web", err_detail, false);
        if let Ok(mut lf) = self.last_frame.lock() {
            *lf = None;
        }
        // Spawn cleanup on a separate thread so ActiveCapture::shutdown() never joins itself.
        let standalone_arc = self.standalone_cap;
        let auto_shot_cleanup = self.auto_shot;
        let cap_id = self.cap_id;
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
}

struct StandaloneAbrState {
    abr: AbrController,
    last_video_gen: u64,
    win_start: Instant,
    pending_apply: Option<(u8, u8, AbrTargets)>,
}

impl StandaloneAbrState {
    fn new(initial_video_gen: u64) -> Self {
        let now = Instant::now();
        Self {
            abr: AbrController::new(now),
            last_video_gen: initial_video_gen,
            win_start: now,
            pending_apply: None,
        }
    }

    /// Evaluate standalone Web ABR once per second based on direct WS viewer write latency & drops.
    fn tick_if_due(&mut self, ctx: &StandaloneWebStreamCtx) {
        if self.win_start.elapsed() < Duration::from_secs(1) {
            return;
        }
        let now = Instant::now();
        if ctx.is_lock_blocked() || !ctx.has_visible_viewer() {
            ctx.web_abr_acc.reset();
            self.win_start = now;
            return;
        }
        let cur_gen = ctx.video_gen.load(Ordering::Acquire);
        let cur_vs = ctx.video.lock().unwrap().clone();
        let base_edge = SessionRegistry::effective_web_max_pixel_edge(&cur_vs);
        let (sent, drops, sum_ms, max_ms) = ctx.web_abr_acc.take_snapshot();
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
        let abr_active = ctx.supports_live_abr && cur_vs.adaptive_quality;
        self.abr.set_sensitivity(cur_vs.abr_sensitivity);
        let target_change = self.evaluate_tier(cur_gen, abr_active, &sample, now);
        let targets = AbrTargets::compute(
            self.abr.tier(),
            cur_vs.web_fps.max(5),
            cur_vs.web_bitrate_mbps.max(2),
            base_edge,
        );
        if let Ok(mut st) = ctx.abr_status.lock() {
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
            self.pending_apply = Some((old_t, new_t, targets));
        }
        apply_pending_standalone_abr(&mut self.pending_apply, ctx, sent, drops, avg_send_ms);
        self.win_start = now;
    }

    fn evaluate_tier(
        &mut self,
        cur_gen: u64,
        abr_active: bool,
        sample: &AbrWindowSample,
        now: Instant,
    ) -> Option<(u8, u8)> {
        if cur_gen != self.last_video_gen {
            self.last_video_gen = cur_gen;
            self.abr.reset(now);
            self.pending_apply = None;
            None
        } else if !abr_active {
            let prev_t = self.abr.tier();
            self.abr.reset(now).then_some((prev_t, 0))
        } else {
            let prev_t = self.abr.tier();
            self.abr.evaluate(sample, now).map(|new_t| (prev_t, new_t))
        }
    }
}

fn apply_pending_standalone_abr(
    pending: &mut Option<(u8, u8, AbrTargets)>,
    ctx: &StandaloneWebStreamCtx,
    sent: u64,
    drops: u64,
    avg_send_ms: f64,
) {
    let Some((old_t, new_t, apply_t)) = *pending else {
        return;
    };
    if ctx.stop_flag.load(Ordering::SeqCst) {
        return;
    }
    let Ok(mut hdl) = ctx.handle.try_lock() else {
        return;
    };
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
        crate::log_events::emit(crate::log_events::LogEvent::AbrQualityUpdateFailed {
            scope: crate::log_events::Sensitive("web-stream"),
            err: crate::log_events::Scrubbed(&err_msg),
        });
    } else {
        *pending = None;
    }
}

fn run_standalone_web_stream_loop(ctx: StandaloneWebStreamCtx) {
    let mut gate = WebFrameGateState::new();
    let mut unexpected_disconnect = false;
    let mut last_epoch = ctx.capture_epoch;
    let mut last_disc = ctx.frame_rx.discontinuity_gen();
    let mut abr_state = StandaloneAbrState::new(ctx.video_gen.load(Ordering::Acquire));
    while !ctx.stop_flag.load(Ordering::SeqCst) {
        match ctx.frame_rx.recv_timeout_shared(Duration::from_millis(200)) {
            Ok((_seq, frame, ov)) => {
                match ctx.handle_frame(&mut gate, &mut last_epoch, &mut last_disc, frame, ov) {
                    StreamStep::Continue => {}
                    StreamStep::SkipAbr => continue,
                    StreamStep::Break => break,
                }
            }
            Err(RecvFrameError::Timeout) => {
                if !ctx.handle_timeout(&mut gate, &mut last_epoch, &mut last_disc) {
                    break;
                }
            }
            Err(RecvFrameError::Disconnected) => {
                if !ctx.stop_flag.load(Ordering::SeqCst) {
                    unexpected_disconnect = true;
                }
                break;
            }
        }
        abr_state.tick_if_due(&ctx);
    }
    if unexpected_disconnect {
        ctx.handle_unexpected_disconnect();
    }
}

fn parse_peer_ip(p: &str) -> Option<IpAddr> {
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
}

fn admit_preview_subscriber(
    subs: &mut Vec<WebSubscriberEntry>,
    effective_admin_pip: bool,
    session_tag: Option<&str>,
) -> Result<()> {
    let preview_count = subs.iter().filter(|s| s.is_preview_only).count();
    if preview_count < MAX_PREVIEW_POPUPS {
        return Ok(());
    }
    // If Admin is rapidly switching local PiP screens before the previous WS teardown
    // finishes, evict the oldest stale Admin PiP stream instead of failing with 429.
    let stale_pip_idx = if effective_admin_pip {
        subs.iter()
            .position(|s| s.is_admin_pip && s.session_tag.as_deref() == session_tag)
            .or_else(|| subs.iter().position(|s| s.is_admin_pip))
    } else {
        None
    };
    if let Some(idx) = stale_pip_idx {
        let old = subs.remove(idx);
        old.kick();
        Ok(())
    } else {
        Err(anyhow!("虚拟屏浏览弹窗已达上限（{MAX_PREVIEW_POPUPS}）"))
    }
}

fn find_stale_regular_subscriber(
    subs: &[WebSubscriberEntry],
    session_tag: Option<&str>,
    peer: &str,
) -> Option<usize> {
    if let Some(tag) = session_tag {
        return subs
            .iter()
            .position(|s| !s.is_preview_only && s.session_tag.as_deref() == Some(tag));
    }
    let peer_ip_opt = parse_peer_ip(peer);
    let peer_raw = peer.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(peer);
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
}

fn admit_regular_subscriber(
    subs: &mut Vec<WebSubscriberEntry>,
    max_viewers: usize,
    session_tag: Option<&str>,
    peer: &str,
) -> Result<Option<u64>> {
    if max_viewers == 0 {
        return Err(anyhow!(
            "网页观看已关闭（当前网页观看上限为 0，请在管理后台「网页副屏配置」调大观看上限）"
        ));
    }
    let mut replaced_viewer_id = None;
    let regular_count = subs.iter().filter(|s| !s.is_preview_only).count();
    if regular_count >= max_viewers {
        // If the same authenticated browser session is reconnecting/switching tabs before
        // its previous WebSocket finishes tearing down, replace that stale viewer cleanly
        // instead of rejecting the user's own reconnect with HTTP 429.
        if let Some(idx) = find_stale_regular_subscriber(subs, session_tag, peer) {
            let old = subs.remove(idx);
            replaced_viewer_id = Some(old.id);
            old.kick();
        }
    }
    let regular_count = subs.iter().filter(|s| !s.is_preview_only).count();
    if regular_count >= max_viewers {
        return Err(anyhow!("网页观看人数已达上限（{max_viewers}）"));
    }
    Ok(replaced_viewer_id)
}

fn pick_viewer_annotation_color(
    subs: &[WebSubscriberEntry],
    sessions: &HashMap<String, ClientSession>,
    sub_id: u64,
) -> String {
    let mut used_colors: Vec<&str> = subs
        .iter()
        .filter(|s| !s.is_admin_pip)
        .map(|s| s.annotation_color.as_str())
        .collect();
    for s in sessions.values().filter(|s| s.authorized) {
        used_colors.push(s.annotation_color.as_str());
    }
    crate::session::annotation::pick_unique_viewer_color(&used_colors, sub_id).to_string()
}

fn has_default_web_viewer(subs: &[WebSubscriberEntry], max_web: usize) -> bool {
    subs.iter()
        .any(|s| s.target_screen.is_none() && (s.is_preview_only || max_web > 0))
}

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
                    if lf.is_empty() {
                        lf.shrink_to_fit();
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
        if any_stopped {
            crate::platform::reclaim_idle_memory();
        }
    }

    fn is_web_capture_blocked(&self) -> bool {
        self.is_web_lock_disconnect_blocking()
            || self.web_lock_disconnecting.load(Ordering::Acquire)
            || self.is_host_lock_paused_web()
            || self.is_low_power_web_paused()
    }

    fn has_pip_or_preview_subscriber(&self, target_screen: Option<&str>) -> bool {
        self.web_subscribers.lock().unwrap().iter().any(|s| {
            s.target_screen.as_deref() == target_screen
                && (s.is_admin_pip || s.is_preview_only || s.is_video_pip.load(Ordering::Acquire))
        })
    }

    fn start_web_capture_handle(
        &self,
        params: &CaptureParams,
    ) -> Result<(Box<dyn CaptureHandle>, FrameReceiver)> {
        let (mut cap_handle, frame_rx) = match self.backend.start_capture(params) {
            Ok(v) => {
                self.clear_capture_error();
                v
            }
            Err(e) => {
                self.record_capture_error("web", &e);
                return Err(e);
            }
        };
        let lp_flags = self.capture_low_power_flags();
        if lp_flags != 0 {
            let _ = cap_handle.set_low_power_flags(lp_flags);
        }
        Ok((cap_handle, frame_rx))
    }

    fn should_start_custom_web_capture(&self, screen_id: &str) -> bool {
        if self.is_web_capture_blocked() {
            return false;
        }
        let custom = self.custom_web_captures.lock().unwrap();
        if custom.contains_key(screen_id) {
            return false;
        }
        let subs = self.web_subscribers.lock().unwrap();
        let max_web = self.max_web_viewers();
        subs.iter().any(|s| {
            s.target_screen.as_deref() == Some(screen_id) && (s.is_preview_only || max_web > 0)
        })
    }

    fn resolve_independent_custom_spec(
        &self,
        vs: &VideoSettings,
        eff_hidpi: u32,
    ) -> Result<CustomWebCaptureSpec> {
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
        let (rw, rh) = self.resolve_web_dimensions(vs);
        Ok(CustomWebCaptureSpec {
            capture_mode: CaptureMode::Extend,
            display_id: self.config.display_id,
            window_id: 0,
            width: rw,
            height: rh,
            hidpi: eff_hidpi,
            client_name: "Web Viewer Independent".to_string(),
            display_serial: stable_display_serial("idis-web-custom-independent"),
        })
    }

    fn resolve_virtual_display_custom_spec(&self, vd_id: u64) -> Result<CustomWebCaptureSpec> {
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
        Ok(CustomWebCaptureSpec {
            capture_mode: CaptureMode::Mirror,
            display_id: did,
            window_id: 0,
            width: vw,
            height: vh,
            hidpi: 1,
            client_name: format!("Web Virtual ({vname})"),
            display_serial: 0,
        })
    }

    fn resolve_custom_web_capture_spec(
        &self,
        screen_id: &str,
        vs: &VideoSettings,
    ) -> Result<CustomWebCaptureSpec> {
        self.ensure_screen_target_not_privacy_blocked(screen_id)?;
        let parsed_target = ScreenTarget::parse(screen_id)
            .ok_or_else(|| anyhow!("不支持自定义采集的目标屏幕: {screen_id}"))?;
        let eff_hidpi = if self.backend.supports_hidpi() {
            vs.web_hidpi.max(1)
        } else {
            1
        };
        match parsed_target {
            ScreenTarget::Main => {
                let (rw, rh) = self.resolve_web_dimensions(vs);
                Ok(CustomWebCaptureSpec {
                    capture_mode: CaptureMode::Main,
                    display_id: 0,
                    window_id: 0,
                    width: rw,
                    height: rh,
                    hidpi: 1,
                    client_name: "Web Main Display".to_string(),
                    display_serial: 0,
                })
            }
            ScreenTarget::Independent => self.resolve_independent_custom_spec(vs, eff_hidpi),
            ScreenTarget::VirtualDisplay(vd_id) => self.resolve_virtual_display_custom_spec(vd_id),
            ScreenTarget::Display(did) => {
                let (_, _, dw, dh) = self
                    .backend
                    .display_bounds(did)
                    .ok_or_else(|| anyhow!("显示器 #{did} 不存在"))?;
                Ok(CustomWebCaptureSpec {
                    capture_mode: CaptureMode::Mirror,
                    display_id: did,
                    window_id: 0,
                    width: dw.max(320),
                    height: dh.max(240),
                    hidpi: 1,
                    client_name: format!("Web Display #{did}"),
                    display_serial: 0,
                })
            }
            ScreenTarget::Window(wid) => {
                if !self.backend.supports_window_capture() {
                    return Err(anyhow!("当前平台不支持单窗口共享（仅 macOS 支持）"));
                }
                let win = self
                    .backend
                    .find_shareable_window(wid)
                    .ok_or_else(|| anyhow!("窗口 #{wid} 不存在或已关闭"))?;
                Ok(CustomWebCaptureSpec {
                    capture_mode: CaptureMode::Mirror,
                    display_id: 0,
                    window_id: wid,
                    width: win.width.max(128),
                    height: win.height.max(96),
                    hidpi: eff_hidpi,
                    client_name: win.display_label(),
                    display_serial: 0,
                })
            }
            ScreenTarget::Ipad(_) => Err(anyhow!("不支持自定义采集的目标屏幕: {screen_id}")),
        }
    }

    fn commit_custom_web_capture(&self, screen_id: &str, new_cap: ActiveCapture) {
        let orphan = {
            let mut custom = self.custom_web_captures.lock().unwrap();
            let subs = self.web_subscribers.lock().unwrap();
            let max_web = self.max_web_viewers();
            let still_needed = !custom.contains_key(screen_id)
                && subs.iter().any(|s| {
                    s.target_screen.as_deref() == Some(screen_id)
                        && (s.is_preview_only || max_web > 0)
                })
                && !self.is_web_capture_blocked();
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
            self.sync_web_captures_show_cursor_inner(false, None);
            self.sync_capture_pause_states();
        }
    }

    pub(in crate::session) fn ensure_custom_web_capture(&self, screen_id: &str) -> Result<()> {
        self.ensure_screen_target_not_privacy_blocked(screen_id)?;
        let _mode_guard = self.web_mode_lock.lock().unwrap();
        if !self.should_start_custom_web_capture(screen_id) {
            return Ok(());
        }
        let vs = self.video_settings();
        let fps = vs.web_fps.max(1);
        let web_edge = Self::effective_web_max_pixel_edge(&vs);
        let spec = self.resolve_custom_web_capture_spec(screen_id, &vs)?;

        info!(
            "Starting on-demand Web capture for screen '{screen_id}' (mode={:?}, display_id={}, window_id={}, {}x{} @ {fps}fps, {}Mbps)",
            spec.capture_mode,
            spec.display_id,
            spec.window_id,
            spec.width,
            spec.height,
            vs.web_bitrate_mbps
        );
        let initial_show_cursor = is_window_target_screen(Some(screen_id))
            || screen_id.starts_with("vd:")
            || screen_id == "independent"
            || !self.is_web_client_cursor()
            || self.has_pip_or_preview_subscriber(Some(screen_id));
        let (cap_handle, frame_rx) = self.start_web_capture_handle(&CaptureParams {
            mode: spec.capture_mode,
            display_id: spec.display_id,
            window_id: spec.window_id,
            capture_rect: None,
            width: spec.width,
            height: spec.height,
            hidpi: spec.hidpi,
            max_pixel_edge: web_edge,
            fps,
            bitrate_mbps: vs.web_bitrate_mbps,
            all_intra: self.config.all_intra,
            start_paused: false,
            encoder: self.config.encoder.clone(),
            ffmpeg_path: self.ffmpeg_path(),
            show_cursor: initial_show_cursor,
            client_name: spec.client_name,
            display_serial: spec.display_serial,
        })?;

        let cap_id = self.next_capture_id.fetch_add(1, Ordering::Relaxed);
        let shared_handle = Arc::new(Mutex::new(cap_handle));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let init_pix = clamp_pixel_dimensions(
            spec.width * spec.hidpi.max(1),
            spec.height * spec.hidpi.max(1),
            web_edge,
        );
        let actual_size = Arc::new(Mutex::new(init_pix));
        let frame_seq = Arc::new(AtomicU64::new(0));
        let abr_status = Arc::new(Mutex::new(AbrStatusSnapshot {
            enabled: false,
            tier: 0,
            scale_pct: 100,
            target_fps: fps,
            target_bitrate_mbps: vs.web_bitrate_mbps,
            rtt_ms: None,
            unfocused_fps_halved: false,
        }));
        let worker_ctx = CustomWebStreamCtx {
            cap_id,
            fps,
            all_intra: self.config.all_intra,
            screen_id: screen_id.to_string(),
            log_prefix: format!("[web-screen:{screen_id}]"),
            frame_rx,
            stop_flag: stop_flag.clone(),
            subs: self.web_subscribers.clone(),
            custom_caps: self.custom_web_captures.clone(),
            custom_last: self.custom_web_last_frames.clone(),
            web_source_epoch: self.web_source_epoch.clone(),
            actual_size: actual_size.clone(),
            frame_seq: frame_seq.clone(),
            auto_shot: self.auto_screenshot.clone(),
            host_lock_paused_web: self.host_lock_paused_web.clone(),
            web_lock_disconnecting: self.web_lock_disconnecting.clone(),
            handle: shared_handle.clone(),
            last_capture_err: self.last_capture_error.clone(),
        };
        let stream_thread = thread::spawn(move || run_custom_web_stream_loop(worker_ctx));
        let new_cap = ActiveCapture {
            id: cap_id,
            handle: shared_handle,
            owns_virtual_display: spec.capture_mode == CaptureMode::Extend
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
        self.commit_custom_web_capture(screen_id, new_cap);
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

    fn check_standalone_web_capture_needed(&self, screen_mode: WebScreenMode) -> Result<bool> {
        // Check under consistent lock order (`standalone_web_capture` -> `sessions` -> `web_subscribers`)
        // then RELEASE all locks BEFORE calling blocking `backend.start_capture()` (outer `web_mode_lock`
        // already serializes standalone capture startup).
        if self.is_web_capture_blocked() {
            return Ok(false);
        }
        let standalone_guard = self.standalone_web_capture.lock().unwrap();
        if standalone_guard.is_some() {
            return Ok(false);
        }
        let map = self.sessions.lock().unwrap();
        let subs = self.web_subscribers.lock().unwrap();
        let max_web = self.max_web_viewers();
        if !has_default_web_viewer(&subs, max_web)
            || (screen_mode == WebScreenMode::FollowIpad
                && map.values().any(|s| s.capture.is_some()))
        {
            return Ok(false);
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
        Ok(true)
    }

    fn resolve_standalone_capture_target(&self, watch_main: bool) -> (CaptureMode, u32, String) {
        if !watch_main {
            return (
                self.config.mode,
                self.config.display_id,
                "standalone extended display".to_string(),
            );
        }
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
                return (CaptureMode::Mirror, resolved.display_id, resolved.label);
            }
        }
        (CaptureMode::Main, 0, "host main display".to_string())
    }

    fn within_extended_screen_quota(&self, map: &HashMap<String, ClientSession>) -> bool {
        let max_ext = self.max_extended_screens();
        let auth_sessions = map.values().filter(|s| s.authorized).count();
        max_ext == 0 || (auth_sessions + 1) <= max_ext
    }

    fn commit_standalone_web_capture(
        &self,
        screen_mode: WebScreenMode,
        new_cap: ActiveCapture,
    ) -> Result<()> {
        let (orphan, quota_exceeded) = {
            let mut standalone_guard = self.standalone_web_capture.lock().unwrap();
            let map = self.sessions.lock().unwrap();
            let subs = self.web_subscribers.lock().unwrap();
            let within_quota =
                screen_mode == WebScreenMode::Main || self.within_extended_screen_quota(&map);
            let max_web = self.max_web_viewers();
            let follow_free = screen_mode != WebScreenMode::FollowIpad
                || !map.values().any(|s| s.capture.is_some());
            let still_needed = standalone_guard.is_none()
                && has_default_web_viewer(&subs, max_web)
                && within_quota
                && !self.is_web_capture_blocked()
                && self.web_screen_mode() == screen_mode
                && follow_free;
            if still_needed {
                *standalone_guard = Some(new_cap);
                (None, false)
            } else {
                (Some(new_cap), !within_quota)
            }
        };
        if let Some(mut cap) = orphan {
            cap.shutdown();
            if self.web_lock_disconnecting.load(Ordering::Acquire) || self.is_host_lock_paused_web()
            {
                if let Ok(mut lf) = self.last_standalone_web_frame.lock() {
                    *lf = None;
                }
            }
            if quota_exceeded {
                return Err(anyhow!("扩展屏数量已达上限"));
            }
        } else {
            self.sync_web_captures_show_cursor_inner(false, None);
            // Immediately pause hardware capture if all viewers are already hidden or host is lock-paused.
            self.sync_capture_pause_states();
        }
        Ok(())
    }

    pub(super) fn ensure_standalone_web_capture_locked(&self) -> Result<()> {
        let screen_mode = self.web_screen_mode();
        if !self.check_standalone_web_capture_needed(screen_mode)? {
            return Ok(());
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
        let (capture_mode, resolved_display_id, resolved_mirror_label) =
            self.resolve_standalone_capture_target(watch_main);
        info!(
            "Starting {} capture for Web viewer ({w}x{h} @ {fps}fps, {}Mbps, hidpi={}x, max_edge={web_edge}px, {:?}, display_id={resolved_display_id})",
            resolved_mirror_label,
            vs.web_bitrate_mbps,
            eff_hidpi,
            capture_mode
        );
        let owns_virtual_display =
            capture_mode == CaptureMode::Extend && self.backend.supports_virtual_display();
        let initial_show_cursor = owns_virtual_display
            || !self.is_web_client_cursor()
            || self.has_pip_or_preview_subscriber(None);
        let (capture_rect, client_name, display_serial) = if watch_main {
            (None, format!("Web Mirror ({resolved_mirror_label})"), 0)
        } else {
            (
                self.config.capture_rect,
                "Web Viewer".to_string(),
                stable_display_serial("idis-web-viewer"),
            )
        };
        let (cap_handle, frame_rx) = self.start_web_capture_handle(&CaptureParams {
            mode: capture_mode,
            display_id: resolved_display_id,
            window_id: 0,
            capture_rect,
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
            client_name,
            display_serial,
        })?;

        let cap_id = self.next_capture_id.fetch_add(1, Ordering::Relaxed);
        let shared_handle = Arc::new(Mutex::new(cap_handle));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let init_pix = clamp_pixel_dimensions(w * eff_hidpi.max(1), h * eff_hidpi.max(1), web_edge);
        let actual_size = Arc::new(Mutex::new(init_pix));
        let frame_seq = Arc::new(AtomicU64::new(0));
        let supports_live_abr = self.backend.capabilities().live_abr_quality;
        let abr_status = Arc::new(Mutex::new(AbrStatusSnapshot {
            enabled: supports_live_abr && vs.adaptive_quality,
            tier: 0,
            scale_pct: 100,
            target_fps: fps,
            target_bitrate_mbps: vs.web_bitrate_mbps,
            rtt_ms: None,
            unfocused_fps_halved: false,
        }));
        let capture_epoch = self.bump_web_source_epoch();
        let worker_ctx = StandaloneWebStreamCtx {
            cap_id,
            capture_epoch,
            all_intra: self.config.all_intra,
            supports_live_abr,
            frame_rx,
            stop_flag: stop_flag.clone(),
            subs: self.web_subscribers.clone(),
            last_frame: self.last_standalone_web_frame.clone(),
            standalone_cap: self.standalone_web_capture.clone(),
            actual_size: actual_size.clone(),
            frame_seq: frame_seq.clone(),
            auto_shot: self.auto_screenshot.clone(),
            host_lock_paused_web: self.host_lock_paused_web.clone(),
            web_lock_disconnecting: self.web_lock_disconnecting.clone(),
            handle: shared_handle.clone(),
            last_capture_err: self.last_capture_error.clone(),
            video: self.video.clone(),
            video_gen: self.web_video_settings_gen.clone(),
            web_source_epoch: self.web_source_epoch.clone(),
            web_abr_acc: self.web_abr_accum.clone(),
            abr_status: abr_status.clone(),
        };
        let stream_thread = thread::spawn(move || run_standalone_web_stream_loop(worker_ctx));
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
        self.commit_standalone_web_capture(screen_mode, new_cap)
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
    fn sync_lock_host_draw_before_resume(&self) {
        if self.is_host_screen_locked() {
            self.exit_host_draw_keep_strokes();
        }
    }

    pub(in crate::session) fn resume_custom_web_captures_if_needed(&self) {
        self.sync_lock_host_draw_before_resume();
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

    fn decide_want_standalone_for_subscribe(
        &self,
        target_screen: Option<&str>,
        standalone_active: bool,
        map: &HashMap<String, ClientSession>,
    ) -> Result<bool> {
        if target_screen.is_some() {
            return Ok(false);
        }
        let screen_mode = self.web_screen_mode();
        let has_ipad = map.values().any(|s| s.capture.is_some());
        let want = screen_mode != WebScreenMode::FollowIpad || !has_ipad;
        let consumes_virtual_slot = want && screen_mode != WebScreenMode::Main;
        let max_ext = self.max_extended_screens();
        let auth_sessions = map.values().filter(|s| s.authorized).count();
        if consumes_virtual_slot
            && !standalone_active
            && max_ext > 0
            && (auth_sessions + 1) > max_ext
        {
            return Err(anyhow!(
                "扩展屏数量已达上限（{max_ext}，当前已有 {auth_sessions} 块设备扩展屏）"
            ));
        }
        Ok(want)
    }

    fn maybe_auto_grant_pinned_web_control(
        &self,
        sub_id: u64,
        is_preview_only: bool,
        replaced_id: Option<u64>,
    ) {
        if is_preview_only
            || !self.is_web_viewer_auto_control_pinned(sub_id)
            || self.is_low_power_web_paused()
            || self.is_host_lock_paused_web()
            || self.is_web_lock_disconnect_blocking()
        {
            return;
        }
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
        if !is_preview_only && self.max_web_viewers() == 0 {
            return Err(anyhow!(
                "网页观看已关闭（当前网页观看上限为 0，请在管理后台「网页副屏配置」调大观看上限）"
            ));
        }
        self.ensure_optional_screen_target_not_privacy_blocked(raw_target_screen)?;
        let target_screen = normalize_target_screen_id(raw_target_screen);
        if let Some(ref tid) = target_screen {
            self.ensure_screen_target_not_privacy_blocked(tid)?;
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
            self.ensure_optional_screen_target_not_privacy_blocked(target_screen.as_deref())?;
            let effective_admin_pip = is_preview_only && is_admin_pip;
            let replaced_viewer_id = if is_preview_only {
                admit_preview_subscriber(&mut subs, effective_admin_pip, session_tag.as_deref())?;
                None
            } else {
                admit_regular_subscriber(
                    &mut subs,
                    self.max_web_viewers(),
                    session_tag.as_deref(),
                    &peer,
                )?
            };
            let want_standalone = self.decide_want_standalone_for_subscribe(
                target_screen.as_deref(),
                standalone.is_some(),
                &map,
            )?;
            let annotation_color = pick_viewer_annotation_color(&subs, &map, sub_id);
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
                cursor_pref: Arc::new(std::sync::atomic::AtomicU8::new(0)),
                target_screen: target_screen.clone(),
                screen_epoch: screen_epoch.clone(),
                connected_at: Instant::now(),
                connected_at_unix: crate::session::unix_now_secs(),
                visible: Arc::new(AtomicBool::new(true)),
                tx,
                unblock_io: None,
            });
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
            self.sync_sidecar_tap_active();
            return Err(e);
        }
        self.sync_sidecar_tap_active();
        // Always re-sync `show_cursor` on viewer join so per-viewer `prefer_client_cursor`
        // overrides and Admin preview / PiP attachments never leave `showsCursor` stuck at false.
        // Exclude `sub_id` from waker notification so its initial `recv_timeout` never returns early.
        self.sync_web_captures_show_cursor_inner(is_admin_pip, Some(sub_id));
        // Auto-grant remote control when a pinned trusted Web device (`auto_web_control = true`)
        // connects and no other controller holds the lease (or it replaced its own stale session).
        self.maybe_auto_grant_pinned_web_control(sub_id, is_preview_only, replaced_id);
        // Always sync capture pause states on viewer join (e.g. Viewer 2 joining while Viewer 1
        // had paused standalone capture in a background tab, or shared-mode iPad paused).
        self.sync_capture_pause_states();
        self.refresh_all_host_huds();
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
            backend: self.backend.clone(),
            sidecar_tap_sync_lock: self.sidecar_tap_sync_lock.clone(),
            finished: false,
        })
    }

}
