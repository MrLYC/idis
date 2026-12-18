use super::ClientSession;
use crate::abr::AbrStatusSnapshot;
use crate::config::WebScreenMode;
use crate::platform::{CaptureHandle, EncodedFrame, FrameReceiver, FrameSender, FrameWaker};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Instant;
use tracing::{info, warn};


#[derive(Default)]
struct RttTracker {
    /// Bounded FIFO of `(sent_at_ms, counted_in_flight)` for in-flight frames so pipelined sends
    /// (`in_flight >= 2`) match each ACK against the oldest in-flight frame, while clamped 120ms
    /// safety probes (`counted_in_flight == false`) never over-reclaim live `in_flight` tokens.
    send_times_ms: VecDeque<(u64, bool)>,
    ewma_rtt_ms_x10: Option<u64>,
    /// Timestamp (ms since `epoch`) of the most recent EWMA update so stale samples expire
    /// instead of freezing ABR on an old congestion spike.
    last_rtt_sample_ms: Option<u64>,
    /// Suppress ACK RTT histogram/EWMA samples until this timestamp after a host sleep/wake.
    skip_rtt_until_ms: Option<u64>,
}

const MAX_RTT_TIMESTAMP_QUEUE: usize = 16;
const RTT_STALE_EXPIRY_MS: u64 = 3000;
pub const WAKE_RTT_GRACE_MS: u64 = 5_000;

/// Client-ACK backpressure controller (`FrameReceived` / `PictureRendered`).
///
/// Only strictly throttles once the client has actually sent at least one ACK (so older
/// clients that don't emit ACKs are never stalled), avoids double-counting clients that emit
/// both `FrameReceived` and `PictureRendered`, wakes the streaming thread immediately on ACK,
/// and includes a 120ms safety probe so packet loss never deadlocks the stream.
pub struct FlowControl {
    max_in_flight: AtomicU32,
    in_flight: AtomicU32,
    acked_ever: AtomicBool,
    seen_picture_rendered: AtomicBool,
    epoch: Instant,
    last_sent_ms: AtomicU64,
    last_ack_ms: AtomicU64,
    rtt: Mutex<RttTracker>,
    dropped_frames: AtomicU64,
    waker: Mutex<Option<(u64, FrameWaker)>>,
}

impl FlowControl {
    pub fn new(max_in_flight: u32) -> Self {
        Self {
            max_in_flight: AtomicU32::new(max_in_flight),
            in_flight: AtomicU32::new(0),
            acked_ever: AtomicBool::new(false),
            seen_picture_rendered: AtomicBool::new(false),
            epoch: Instant::now(),
            last_sent_ms: AtomicU64::new(0),
            last_ack_ms: AtomicU64::new(0),
            rtt: Mutex::new(RttTracker::default()),
            dropped_frames: AtomicU64::new(0),
            waker: Mutex::new(None),
        }
    }

    pub fn set_waker_for_gen(&self, gen: u64, waker: FrameWaker) {
        if let Ok(mut g) = self.waker.lock() {
            *g = Some((gen, waker));
        }
    }

    pub fn clear_waker_if_gen(&self, gen: u64) {
        if let Ok(mut g) = self.waker.lock() {
            if g.as_ref().map(|(cur_gen, _)| *cur_gen) == Some(gen) {
                *g = None;
            }
        }
    }

    pub(super) fn wake_streamer(&self) {
        if let Ok(g) = self.waker.lock() {
            if let Some((_, ref w)) = *g {
                w.wake();
            }
        }
    }

    pub fn set_max_in_flight(&self, max_in_flight: u32) {
        self.max_in_flight.store(max_in_flight, Ordering::Relaxed);
        self.wake_streamer();
    }

    pub fn max_in_flight(&self) -> u32 {
        self.max_in_flight.load(Ordering::Relaxed)
    }

    fn elapsed_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Returns `true` if a new frame may be sent now, or `false` if it should wait for backpressure.
    pub fn try_acquire_send(&self) -> bool {
        self.try_acquire_send_at(self.elapsed_ms(), true)
    }

    /// Acquire a send slot without falsely inflating `dropped_frames` when a held `pending_frame`
    /// is merely re-checking readiness (real overwrites are counted via [`Self::record_drops`]).
    pub fn try_acquire_send_no_drop_count(&self) -> bool {
        self.try_acquire_send_at(self.elapsed_ms(), false)
    }

    /// Logical-clock variant of [`Self::try_acquire_send`] for zero-sleep deterministic fuzzing.
    pub fn try_acquire_send_at(&self, now: u64, count_drop: bool) -> bool {
        let limit = self.max_in_flight.load(Ordering::Relaxed);
        if limit == 0 || !self.acked_ever.load(Ordering::Acquire) {
            self.last_sent_ms.store(now, Ordering::Relaxed);
            self.record_send_timestamp(now, false);
            return true;
        }
        const ACK_EXPIRE_MS: u64 = 500;
        let last = self.last_sent_ms.load(Ordering::Relaxed);
        let last_ack = self.last_ack_ms.load(Ordering::Relaxed);
        let mut cur = self.in_flight.load(Ordering::Acquire);
        // Idle decay: if >500ms passed since the last transmitted frame, reset leftover in_flight.
        if cur > 0 && now.saturating_sub(last) >= ACK_EXPIRE_MS {
            self.in_flight.store(0, Ordering::Release);
            if let Ok(mut g) = self.rtt.lock() {
                g.send_times_ms.clear();
            }
            cur = 0;
        } else if cur > 0 {
            // Prune expired send timestamps (>500ms) from dropped ACKs; when ACKs are actively
            // flowing, reclaim leaked phantom `in_flight` tokens (only for entries that actually
            // incremented `in_flight`, never for clamped probes!).
            let mut expired = 0u32;
            if let Ok(mut g) = self.rtt.lock() {
                while let Some(&(oldest, counted)) = g.send_times_ms.front() {
                    if now.saturating_sub(oldest) >= ACK_EXPIRE_MS {
                        g.send_times_ms.pop_front();
                        if counted {
                            expired = expired.saturating_add(1);
                        }
                    } else {
                        break;
                    }
                }
            }
            if expired > 0 && now.saturating_sub(last_ack) < ACK_EXPIRE_MS {
                cur = self.subtract_in_flight(expired);
            }
        }
        if cur < limit {
            self.in_flight.fetch_add(1, Ordering::AcqRel);
            self.last_sent_ms.store(now, Ordering::Relaxed);
            self.record_send_timestamp(now, true);
            return true;
        }
        // Safety release: if >120ms passed without any ACK, allow 1 probe frame without clobbering
        // any concurrent ACK decrements (atomic CAS bounded to `limit`).
        // - During a true >=500ms blackhole (`now - last_ack >= ACK_EXPIRE_MS`), reset stale queue
        //   entries so the first recovery ACK measures fresh live RTT instead of a blackhole probe.
        // - During a brief 120-499ms stall, preserve non-expired in-flight timestamps so delayed
        //   ACKs measure true RTT instead of a bogus 15-25ms probe delta.
        if now.saturating_sub(last) >= 120 {
            let incremented = loop {
                let next = (cur + 1).min(limit);
                match self.in_flight.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break next > cur,
                    Err(actual) => cur = actual,
                }
            };
            self.last_sent_ms.store(now, Ordering::Relaxed);
            let in_blackhole = now.saturating_sub(last_ack) >= ACK_EXPIRE_MS;
            self.record_probe_send_timestamp(now, ACK_EXPIRE_MS, in_blackhole, incremented);
            return true;
        }
        if count_drop {
            self.dropped_frames.fetch_add(1, Ordering::Relaxed);
            crate::metrics::inc_frames_dropped("ipad", 1);
        }
        false
    }

    fn subtract_in_flight(&self, delta: u32) -> u32 {
        let mut cur = self.in_flight.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(delta);
            match self.in_flight.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    fn record_send_timestamp(&self, now: u64, counted_in_flight: bool) {
        if let Ok(mut g) = self.rtt.lock() {
            while g.send_times_ms.len() >= MAX_RTT_TIMESTAMP_QUEUE {
                g.send_times_ms.pop_front();
            }
            g.send_times_ms.push_back((now, counted_in_flight));
        }
    }

    fn record_probe_send_timestamp(
        &self,
        now: u64,
        ack_expire_ms: u64,
        in_blackhole: bool,
        counted_in_flight: bool,
    ) {
        if let Ok(mut g) = self.rtt.lock() {
            if in_blackhole {
                g.send_times_ms.clear();
            } else {
                while let Some(&(oldest, _)) = g.send_times_ms.front() {
                    if now.saturating_sub(oldest) >= ack_expire_ms {
                        g.send_times_ms.pop_front();
                    } else {
                        break;
                    }
                }
                while g.send_times_ms.len() >= MAX_RTT_TIMESTAMP_QUEUE {
                    g.send_times_ms.pop_front();
                }
            }
            g.send_times_ms.push_back((now, counted_in_flight));
        }
    }

    pub fn record_drops(&self, n: u64) {
        if n > 0 {
            self.dropped_frames.fetch_add(n, Ordering::Relaxed);
            crate::metrics::inc_frames_dropped("ipad", n);
        }
    }

    fn decrement_in_flight_at(&self, now: u64) {
        const ACK_EXPIRE_MS: u64 = 500;
        self.acked_ever.store(true, Ordering::Release);
        self.last_ack_ms.store(now, Ordering::Relaxed);
        let mut expired = 0u32;
        if let Ok(mut g) = self.rtt.lock() {
            // Discard expired timestamps (>500ms) from lost ACKs and reclaim only tokens that
            // actually incremented `in_flight` (never clamped safety probes).
            while let Some(&(oldest, counted)) = g.send_times_ms.front() {
                let age = now.saturating_sub(oldest);
                if (age > ACK_EXPIRE_MS && g.send_times_ms.len() > 1) || age > 2000 {
                    g.send_times_ms.pop_front();
                    if counted {
                        expired = expired.saturating_add(1);
                    }
                } else {
                    break;
                }
            }
            if let Some((sent_at, _)) = g.send_times_ms.pop_front() {
                let sample_ms = now.saturating_sub(sent_at);
                let in_wake_grace = g.skip_rtt_until_ms.is_some_and(|until| now < until);
                if !in_wake_grace && sample_ms <= 2000 {
                    crate::metrics::observe_ack_rtt_ms(sample_ms as f64);
                    let sample_x10 = sample_ms * 10;
                    let next = match g.ewma_rtt_ms_x10 {
                        None => sample_x10,
                        Some(prev) => (prev * 3 + sample_x10) / 4,
                    };
                    g.ewma_rtt_ms_x10 = Some(next);
                    g.last_rtt_sample_ms = Some(now);
                }
            }
        }
        let _ = self.subtract_in_flight(1u32.saturating_add(expired));
        self.wake_streamer();
    }

    /// Smoothed client ACK round-trip latency (milliseconds), if a fresh ACK sample arrived
    /// within the last 3 seconds (stale samples expire so old spikes never trap ABR).
    pub fn ewma_rtt_ms(&self) -> Option<f64> {
        self.ewma_rtt_ms_at(self.elapsed_ms())
    }

    pub fn ewma_rtt_ms_at(&self, now: u64) -> Option<f64> {
        self.rtt
            .lock()
            .ok()
            .and_then(|g| {
                let last_ms = g.last_rtt_sample_ms?;
                if now.saturating_sub(last_ms) > RTT_STALE_EXPIRY_MS {
                    return None;
                }
                g.ewma_rtt_ms_x10
            })
            .map(|v| v as f64 / 10.0)
    }

    /// Record a `FrameReceived` acknowledgment from the client.
    /// Ignored once the client has demonstrated `PictureRendered` end-to-end ACKs to prevent double-counting.
    pub fn on_frame_received(&self) {
        self.on_frame_received_at(self.elapsed_ms());
    }

    pub fn on_frame_received_at(&self, now: u64) {
        if self.seen_picture_rendered.load(Ordering::Acquire) {
            return;
        }
        self.decrement_in_flight_at(now);
    }

    /// Record a `PictureRendered` end-to-end acknowledgment from the client.
    pub fn on_picture_rendered(&self) {
        self.on_picture_rendered_at(self.elapsed_ms());
    }

    pub fn on_picture_rendered_at(&self, now: u64) {
        let was_seen = self.seen_picture_rendered.swap(true, Ordering::AcqRel);
        if !was_seen {
            // Reset EWMA when transitioning from network-only `FrameReceived` to end-to-end
            // `PictureRendered` so early low-RTT transport ACKs never poison render-RTT baselines.
            if let Ok(mut g) = self.rtt.lock() {
                g.ewma_rtt_ms_x10 = None;
                g.last_rtt_sample_ms = None;
            }
        }
        self.decrement_in_flight_at(now);
    }

    /// Record a generic ACK (used in tests).
    pub fn on_ack(&self) {
        self.decrement_in_flight_at(self.elapsed_ms());
    }

    pub fn in_flight(&self) -> u32 {
        self.in_flight.load(Ordering::Acquire)
    }

    /// Discard pre-sleep send timestamps and suppress ACK RTT metrics/ABR EWMA during the
    /// post-wake grace window so host sleep freezes never pollute latency or trigger false ABR downgrades.
    pub fn on_system_wake(&self) {
        self.on_system_wake_at(self.elapsed_ms());
    }

    pub fn on_system_wake_at(&self, now_ms: u64) {
        self.in_flight.store(0, Ordering::Release);
        if let Ok(mut g) = self.rtt.lock() {
            g.send_times_ms.clear();
            g.ewma_rtt_ms_x10 = None;
            g.last_rtt_sample_ms = None;
            g.skip_rtt_until_ms = Some(now_ms.saturating_add(WAKE_RTT_GRACE_MS));
        }
        self.wake_streamer();
    }

    /// Clear in-flight counter and stale RTT samples when attaching a new data channel or resuming (`StartStream`).
    pub fn reset_in_flight(&self) {
        self.in_flight.store(0, Ordering::Release);
        if let Ok(mut g) = self.rtt.lock() {
            g.send_times_ms.clear();
            g.ewma_rtt_ms_x10 = None;
            g.last_rtt_sample_ms = None;
        }
        self.wake_streamer();
    }

    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn clear_send_timestamps_for_test(&self) {
        if let Ok(mut g) = self.rtt.lock() {
            g.send_times_ms.clear();
        }
    }
}

pub(super) type SharedCaptureHandle = Arc<Mutex<Box<dyn CaptureHandle>>>;

#[derive(Debug, Default)]
pub(super) struct StreamTelemetry {
    pub(super) frames_sent: AtomicU64,
    pub(super) actual_fps_x10: AtomicU32,
    pub(super) actual_bitrate_kbps: AtomicU32,
    pub(super) backend_label: Mutex<Option<String>>,
}

pub(super) struct ActiveCapture {
    pub(super) id: u64,
    pub(super) handle: SharedCaptureHandle,
    /// True ONLY when this capture actually created/owns a virtual extended display
    /// (`CaptureMode::Extend && backend.supports_virtual_display()`).
    pub(super) owns_virtual_display: bool,
    pub(super) stop_flag: Arc<AtomicBool>,
    pub(super) actual_size: Arc<Mutex<(u32, u32)>>,
    pub(super) frame_seq: Arc<AtomicU64>,
    pub(super) abr_status: Arc<Mutex<AbrStatusSnapshot>>,
    pub(super) telemetry: Arc<StreamTelemetry>,
    pub(super) stream_thread: Option<thread::JoinHandle<()>>,
    pub(super) cursor_thread: Option<thread::JoinHandle<()>>,
    pub(super) cursor_wake: Option<Arc<(Mutex<()>, std::sync::Condvar)>>,
}

impl ActiveCapture {
    pub(super) fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(ref wake) = self.cursor_wake {
            if let Ok(_g) = wake.0.lock() {
                wake.1.notify_all();
            }
        }
        if let Ok(mut h) = self.handle.lock() {
            h.stop();
        }
        if let Some(t) = self.stream_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.cursor_thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for ActiveCapture {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Debug, Clone)]
pub(super) struct LowPowerSnapshot {
    pub(super) p2p_relay_enabled: bool,
    pub(super) max_web_viewers: usize,
    pub(super) fps: u32,
    pub(super) bitrate_mbps: u32,
    pub(super) hidpi: u32,
    pub(super) max_pixel_edge: u32,
    pub(super) polling: crate::user_config::PollingConfigSection,
}

/// Lock-free Web ABR sample accumulator updated on every WebSocket frame write.
#[derive(Default)]
pub(super) struct WebAbrAccum {
    sent_frames: AtomicU64,
    dropped_frames: AtomicU64,
    send_ms_sum: AtomicU64,
    max_send_ms: AtomicU64,
}

impl WebAbrAccum {
    #[inline]
    pub(super) fn record_sample(&self, write_ms: u64, dropped: u64) {
        if write_ms > 0 || dropped == 0 {
            self.sent_frames.fetch_add(1, Ordering::Relaxed);
            self.send_ms_sum.fetch_add(write_ms, Ordering::Relaxed);
            self.max_send_ms.fetch_max(write_ms, Ordering::Relaxed);
        }
        if dropped > 0 {
            self.dropped_frames.fetch_add(dropped, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(super) fn take_snapshot(&self) -> (u64, u64, u64, u64) {
        let sent = self.sent_frames.swap(0, Ordering::Relaxed);
        let drops = self.dropped_frames.swap(0, Ordering::Relaxed);
        let sum_ms = self.send_ms_sum.swap(0, Ordering::Relaxed);
        let max_ms = self.max_send_ms.swap(0, Ordering::Relaxed);
        (sent, drops, sum_ms, max_ms)
    }

    #[inline]
    pub(super) fn reset(&self) {
        let _ = self.take_snapshot();
    }
}

pub(super) struct WebSubscriberEntry {
    pub(super) id: u64,
    pub(super) peer: String,
    pub(super) session_tag: Option<String>,
    pub(super) fingerprint: Option<String>,
    pub(super) label: Option<String>,
    pub(super) annotation_color: String,
    pub(super) is_admin: bool,
    pub(super) is_preview_only: bool,
    /// Admin console's own one-click Video PiP stream (`/api/admin/screens/ws`): hidden from the
    /// Admin viewer list / push targets so pushing a window never hijacks the admin's own PiP.
    pub(super) is_admin_pip: bool,
    /// Browser viewer currently presenting `<video>` in native Picture-in-Picture (cannot render DOM cursor overlay).
    pub(super) is_video_pip: Arc<AtomicBool>,
    /// Active Web controller per-viewer cursor override:
    /// `0` = inherit global `web_client_cursor`, `1` = prefer client cursor, `2` = prefer server cursor.
    pub(super) cursor_pref: Arc<std::sync::atomic::AtomicU8>,
    pub(super) target_screen: Option<String>,
    pub(super) screen_epoch: Arc<AtomicU64>,
    pub(super) connected_at: Instant,
    pub(super) connected_at_unix: u64,
    pub(super) visible: Arc<AtomicBool>,
    pub(super) tx: FrameSender,
    pub(super) unblock_io: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl WebSubscriberEntry {
    pub(super) fn kick(&self) {
        self.tx.close();
        if let Some(ref f) = self.unblock_io {
            f();
        }
    }
}

/// RAII subscription to the extended display's H.264 Annex-B frame broadcast for a Web viewer.
pub struct WebStreamSubscription {
    pub id: u64,
    pub rx: FrameReceiver,
    pub(super) screen_epoch: Arc<AtomicU64>,
    pub(super) subscribers: Arc<Mutex<Vec<WebSubscriberEntry>>>,
    pub(super) standalone_capture: Arc<Mutex<Option<ActiveCapture>>>,
    pub(super) custom_captures: Arc<Mutex<HashMap<String, ActiveCapture>>>,
    pub(super) custom_last_frames: super::CustomWebLastFramesMap,
    pub(super) sessions: Arc<Mutex<HashMap<String, ClientSession>>>,
    pub(super) web_screen_mode: Arc<AtomicU8>,
    pub(super) web_follow_ipad_session_id: Arc<AtomicU64>,
    pub(super) web_controller_id: Arc<AtomicU64>,
    pub(super) web_controller_mouse_down: super::WebControllerMouseSlot,
    pub(super) web_source_epoch: Arc<AtomicU64>,
    pub(super) last_ipad_web_frame: super::CachedWebFrameSlot,
    pub(super) host_lock_paused_ipad: Arc<AtomicBool>,
    pub(super) host_lock_paused_web: Arc<AtomicBool>,
    pub(super) web_lock_disconnecting: Arc<AtomicBool>,
    pub(super) last_global_activity: Arc<Mutex<Instant>>,
    pub(super) last_web_activity: Arc<Mutex<std::time::SystemTime>>,
    pub(super) activity_signal: Arc<(Mutex<u64>, Condvar)>,
    pub(super) auto_lock_on_disconnect_secs: Arc<AtomicU64>,
    pub(super) auto_lock_deadline: Arc<Mutex<Option<Instant>>>,
    pub(super) host_screen_locked: Arc<AtomicBool>,
    pub(super) auto_screenshot: Arc<super::auto_screenshot::AutoScreenshotManager>,
    pub(super) backend: Arc<dyn crate::platform::DisplayBackend>,
    pub(super) sidecar_tap_sync_lock: Arc<Mutex<bool>>,
    pub(super) finished: bool,
}

impl WebStreamSubscription {
    pub fn screen_epoch(&self) -> u64 {
        self.screen_epoch.load(Ordering::Acquire)
    }

    pub fn target_screen(&self) -> Option<String> {
        self.subscribers
            .lock()
            .ok()
            .and_then(|subs| subs.iter().find(|s| s.id == self.id)?.target_screen.clone())
    }
}

struct FollowIpadOwnerCtx<'a> {
    sess_map: &'a HashMap<String, ClientSession>,
    dedicated_web: bool,
    web_wants_frames: bool,
    web_screen_mode: &'a Arc<AtomicU8>,
    web_follow_ipad_session_id: &'a Arc<AtomicU64>,
    web_source_epoch: &'a Arc<AtomicU64>,
    last_ipad_web_frame: &'a super::CachedWebFrameSlot,
}

struct IpadPauseContext {
    dedicated_web: bool,
    first_active_sid: u64,
    web_wants_frames: bool,
    web_allowed: bool,
    ipad_lock_paused: bool,
}

fn has_active_capture(sess_map: &HashMap<String, ClientSession>, session_id: u64) -> bool {
    session_id != 0
        && sess_map
            .values()
            .any(|s| s.id == session_id && s.capture.is_some())
}

fn collect_web_capture_pause_updates(
    standalone: &Option<ActiveCapture>,
    custom: &HashMap<String, ActiveCapture>,
    subs: &[WebSubscriberEntry],
    web_allowed: bool,
    web_wants_frames: bool,
    updates: &mut Vec<(SharedCaptureHandle, bool)>,
) {
    if let Some(ref cap) = *standalone {
        updates.push((cap.handle.clone(), !web_wants_frames));
    }
    for (screen_id, cap) in custom.iter() {
        let has_visible = web_allowed
            && subs.iter().any(|s| {
                s.target_screen.as_deref() == Some(screen_id.as_str())
                    && s.visible.load(Ordering::Acquire)
            });
        updates.push((cap.handle.clone(), !has_visible));
    }
}

fn commit_follow_ipad_owner(
    ctx: &FollowIpadOwnerCtx<'_>,
    follow_owner: u64,
    candidate: u64,
) -> u64 {
    match ctx.web_follow_ipad_session_id.compare_exchange(
        follow_owner,
        candidate,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => {
            // Re-verify mode AFTER CAS (Iter-9 P2-B1) and bump `web_source_epoch` +
            // clear `last_ipad_web_frame` on ownership handover so dead iPad #1's
            // cached IDR can NEVER be served under iPad #2's stream (Iter-9 P1-B1).
            if WebScreenMode::from_u8(ctx.web_screen_mode.load(Ordering::Acquire))
                != WebScreenMode::FollowIpad
            {
                let _ = ctx.web_follow_ipad_session_id.compare_exchange(
                    candidate,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                0
            } else {
                ctx.web_source_epoch.fetch_add(1, Ordering::AcqRel);
                if let Ok(mut lf) = ctx.last_ipad_web_frame.lock() {
                    *lf = None;
                }
                candidate
            }
        }
        Err(actual) if has_active_capture(ctx.sess_map, actual) => actual,
        Err(_) => candidate,
    }
}

fn resolve_follow_ipad_owner(ctx: &FollowIpadOwnerCtx<'_>) -> u64 {
    let follow_owner = ctx.web_follow_ipad_session_id.load(Ordering::Acquire);
    if has_active_capture(ctx.sess_map, follow_owner) {
        return follow_owner;
    }
    let candidate = ctx
        .sess_map
        .values()
        .filter(|s| s.capture.is_some())
        .map(|s| s.id)
        .min()
        .unwrap_or(0);
    if !ctx.dedicated_web && ctx.web_wants_frames && candidate != 0 {
        // Deterministically commit the chosen FollowIpad owner so `flow_control` and
        // `data_channel` never disagree on which iPad stays unpaused for Web viewers.
        commit_follow_ipad_owner(ctx, follow_owner, candidate)
    } else {
        if follow_owner != 0 {
            let _ = ctx.web_follow_ipad_session_id.compare_exchange(
                follow_owner,
                0,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
        candidate
    }
}

fn ipad_screen_id_for_session(sess: &ClientSession) -> String {
    format!(
        "ipad:{}",
        sess.fingerprint
            .as_deref()
            .map(|fp| fp.to_ascii_lowercase())
            .unwrap_or_else(|| {
                sess.handshake
                    .as_ref()
                    .map(|h| h.name.trim().to_string())
                    .unwrap_or_default()
            })
    )
}

fn collect_ipad_capture_pause_updates(
    sess_map: &HashMap<String, ClientSession>,
    subs: &[WebSubscriberEntry],
    ctx: &IpadPauseContext,
    updates: &mut Vec<(SharedCaptureHandle, bool)>,
) {
    for sess in sess_map.values() {
        let Some(ref cap) = sess.capture else {
            continue;
        };
        let ipad_paused = sess.stream_paused.load(Ordering::Acquire) || ctx.ipad_lock_paused;
        let my_screen_id = ipad_screen_id_for_session(sess);
        let has_pinned_web = ctx.web_allowed
            && subs.iter().any(|s| {
                s.target_screen.as_deref() == Some(my_screen_id.as_str())
                    && s.visible.load(Ordering::Acquire)
            });
        // Only the single FollowIpad owner iPad (or an iPad explicitly pinned by a viewer)
        // needs to stay unpaused for visible Web viewers; non-owner paused iPads can cleanly
        // pause & release their IOPMAssertion (PWR-1).
        let is_web_owner = !ctx.dedicated_web && sess.id == ctx.first_active_sid;
        let should_pause = if (is_web_owner && ctx.web_wants_frames) || has_pinned_web {
            false
        } else {
            ipad_paused
        };
        updates.push((cap.handle.clone(), should_pause));
    }
}

fn apply_capture_pause_updates(updates: Vec<(SharedCaptureHandle, bool)>) {
    for (hdl, paused) in updates {
        if let Ok(mut g) = hdl.lock() {
            if let Err(e) = g.set_paused(paused) {
                warn!("Capture set_paused({paused}) failed: {e:#}");
            }
            if !paused {
                g.request_keyframe();
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn sync_capture_pause_states_inner(
    standalone_capture: &Arc<Mutex<Option<ActiveCapture>>>,
    custom_captures: &Arc<Mutex<HashMap<String, ActiveCapture>>>,
    sessions: &Arc<Mutex<HashMap<String, ClientSession>>>,
    subscribers: &Arc<Mutex<Vec<WebSubscriberEntry>>>,
    web_screen_mode: &Arc<AtomicU8>,
    web_follow_ipad_session_id: &Arc<AtomicU64>,
    web_source_epoch: &Arc<AtomicU64>,
    last_ipad_web_frame: &super::CachedWebFrameSlot,
    host_lock_paused_ipad: &Arc<AtomicBool>,
    host_lock_paused_web: &Arc<AtomicBool>,
    web_lock_disconnect_blocking: bool,
) {
    let mut updates: Vec<(SharedCaptureHandle, bool)> = Vec::new();
    {
        // Consistent lock order: `standalone_web_capture` -> `custom_web_captures` -> `sessions` -> `web_subscribers`.
        let standalone = standalone_capture.lock().unwrap();
        let custom = custom_captures.lock().unwrap();
        let sess_map = sessions.lock().unwrap();
        let subs = subscribers.lock().unwrap();
        let web_allowed =
            !host_lock_paused_web.load(Ordering::Acquire) && !web_lock_disconnect_blocking;
        let visible_default_viewers = subs
            .iter()
            .filter(|s| s.target_screen.is_none() && s.visible.load(Ordering::Acquire))
            .count();
        let web_wants_frames = visible_default_viewers > 0 && web_allowed;
        collect_web_capture_pause_updates(
            &standalone,
            &custom,
            &subs,
            web_allowed,
            web_wants_frames,
            &mut updates,
        );
        let dedicated_web = WebScreenMode::from_u8(web_screen_mode.load(Ordering::Acquire))
            != WebScreenMode::FollowIpad;
        let owner_ctx = FollowIpadOwnerCtx {
            sess_map: &sess_map,
            dedicated_web,
            web_wants_frames,
            web_screen_mode,
            web_follow_ipad_session_id,
            web_source_epoch,
            last_ipad_web_frame,
        };
        let first_active_sid = resolve_follow_ipad_owner(&owner_ctx);
        let ipad_ctx = IpadPauseContext {
            dedicated_web,
            first_active_sid,
            web_wants_frames,
            web_allowed,
            ipad_lock_paused: host_lock_paused_ipad.load(Ordering::Acquire),
        };
        collect_ipad_capture_pause_updates(&sess_map, &subs, &ipad_ctx, &mut updates);
    }
    apply_capture_pause_updates(updates);
}

impl WebStreamSubscription {
    /// Explicitly tear down this Web viewer subscription and return `true` if teardown destroyed
    /// an independent virtual Web display (so callers can reset any iPads mirroring `"independent"`).
    pub fn finish(mut self) -> bool {
        self.teardown_inner()
    }

    fn teardown_inner(&mut self) -> bool {
        if self.finished {
            return false;
        }
        self.finished = true;
        let now = Instant::now();
        let now_wall = std::time::SystemTime::now();
        if let Ok(mut ts) = self.last_global_activity.lock() {
            *ts = now;
        }
        if let Ok(mut ts) = self.last_web_activity.lock() {
            *ts = now_wall;
        }
        {
            let mut subs = self.subscribers.lock().unwrap();
            subs.retain(|s| s.id != self.id);
        }
        // If this disconnecting viewer held the Web controller lease, revoke it and release any
        // held left mouse button immediately outside all registry locks.
        if self
            .web_controller_id
            .compare_exchange(self.id, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let stuck = self
                .web_controller_mouse_down
                .lock()
                .ok()
                .and_then(|mut g| g.take());
            if let Some((_, hdl, x, y)) = stuck {
                super::SessionRegistry::release_stuck_mouse_handle(&hdl, Some((x, y)));
            }
            info!("Web viewer #{} disconnected — remote control lease revoked", self.id);
            let secs = self.auto_lock_on_disconnect_secs.load(Ordering::Acquire);
            if secs > 0 && !self.host_screen_locked.load(Ordering::Acquire) {
                let has_auth_ipad = self
                    .sessions
                    .lock()
                    .map(|m| m.values().any(|s| s.authorized))
                    .unwrap_or(false);
                let has_web_ctrl = self.web_controller_id.load(Ordering::Acquire) != 0;
                if !has_auth_ipad && !has_web_ctrl {
                    if let Ok(mut dl) = self.auto_lock_deadline.lock() {
                        *dl = Some(Instant::now() + std::time::Duration::from_secs(secs));
                    }
                    info!(
                        "Disconnect auto-lock armed ({secs}s after Web controller #{} disconnected)",
                        self.id
                    );
                }
            }
        }
        {
            let (lock, cvar) = &*self.activity_signal;
            if let Ok(mut seq) = lock.lock() {
                *seq = seq.wrapping_add(1);
            }
            cvar.notify_all();
        }
        // Lock order: `standalone_capture` -> `custom_captures` -> `subscribers` (never held by stream_thread).
        // Re-check subscribers under capture locks to eliminate TOCTOU races with concurrently joining viewers.
        let (cap_opt, unused_custom) = {
            let mut cap_guard = self.standalone_capture.lock().unwrap();
            let mut custom_guard = self.custom_captures.lock().unwrap();
            let subs = self.subscribers.lock().unwrap();
            let has_default_viewer = subs.iter().any(|s| s.target_screen.is_none());
            let standalone_dead = if !has_default_viewer {
                cap_guard.take()
            } else {
                None
            };
            let dead_keys: Vec<String> = custom_guard
                .keys()
                .filter(|k| !subs.iter().any(|s| s.target_screen.as_deref() == Some(k.as_str())))
                .cloned()
                .collect();
            let mut dead_caps = Vec::with_capacity(dead_keys.len());
            for k in &dead_keys {
                if let Some(c) = custom_guard.remove(k) {
                    dead_caps.push((k.clone(), c));
                }
            }
            if !dead_keys.is_empty() {
                if let Ok(mut lf) = self.custom_last_frames.lock() {
                    for k in &dead_keys {
                        lf.remove(k);
                    }
                }
            }
            (standalone_dead, dead_caps)
        };
        let mut stopped_independent = false;
        let mut any_stopped = false;
        if let Some(mut cap) = cap_opt {
            any_stopped = true;
            if cap.owns_virtual_display {
                stopped_independent = true;
                info!("Last default Web viewer disconnected — releasing standalone extended virtual display");
            } else {
                info!("Last default Web viewer disconnected — stopping standalone host screen capture");
            }
            cap.shutdown();
        }
        for (screen_id, mut cap) in unused_custom {
            any_stopped = true;
            if screen_id == "independent" || cap.owns_virtual_display {
                stopped_independent = true;
            }
            info!("Last Web viewer for screen '{screen_id}' disconnected — stopping on-demand capture");
            cap.shutdown();
        }
        if any_stopped {
            self.auto_screenshot.notify_wake();
        }
        // In shared (follow-iPad) mode, if the last Web viewer disconnected while the iPad was
        // paused (StopStream / lock-pause), immediately pause the iPad capture & release IOPMAssertion.
        sync_capture_pause_states_inner(
            &self.standalone_capture,
            &self.custom_captures,
            &self.sessions,
            &self.subscribers,
            &self.web_screen_mode,
            &self.web_follow_ipad_session_id,
            &self.web_source_epoch,
            &self.last_ipad_web_frame,
            &self.host_lock_paused_ipad,
            &self.host_lock_paused_web,
            self.web_lock_disconnecting.load(Ordering::Acquire),
        );
        super::sync_sidecar_tap_active_inner(
            &self.backend,
            &self.sessions,
            &self.subscribers,
            &self.sidecar_tap_sync_lock,
        );
        stopped_independent
    }
}

impl Drop for WebStreamSubscription {
    fn drop(&mut self) {
        let _ = self.teardown_inner();
    }
}

/// Compute a deterministic non-zero 32-bit FNV-1a serial number from a device identifier
/// so macOS WindowServer recognizes the same virtual display across reconnects and preserves
/// display arrangement, scaling, and window positions.
pub(super) fn extract_sps_hex(annex_b: &[u8]) -> Option<String> {
    let nals = crate::fmp4::split_annexb_nals(annex_b);
    let sps = nals
        .into_iter()
        .find(|n| !n.is_empty() && (n[0] & 0x1F) == 7)?;
    let mut s = String::with_capacity(sps.len() * 2);
    for b in sps {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    Some(s)
}

pub(super) fn stable_display_serial(seed: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for b in seed.as_bytes() {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    if hash == 0 {
        0x4944_0001
    } else {
        hash
    }
}

static NEXT_WEB_FRAME_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) fn send_frame_to_web_subscribers_tagged(
    subscribers: &Arc<Mutex<Vec<WebSubscriberEntry>>>,
    source_epoch: u64,
    frame: Arc<EncodedFrame>,
) {
    let Ok(mut subs) = subscribers.lock() else {
        return;
    };
    if subs.is_empty() {
        return;
    }
    let seq = NEXT_WEB_FRAME_SEQ.fetch_add(1, Ordering::Relaxed);
    subs.retain(|s| {
        if s.target_screen.is_some() {
            return true;
        }
        if !s.visible.load(Ordering::Acquire) {
            // Hidden tab paused: skip waking WS writer while keeping the subscription alive
            // (`WebStreamSubscription::drop` removes entries on disconnect).
            return true;
        }
        s.tx.send_latest_shared_tagged(seq, source_epoch, frame.clone())
    });
}

pub(super) fn send_frame_to_web_subscribers_for_target(
    subscribers: &Arc<Mutex<Vec<WebSubscriberEntry>>>,
    target_screen: &str,
    frame: Arc<EncodedFrame>,
) {
    let Ok(mut subs) = subscribers.lock() else {
        return;
    };
    if subs.is_empty() {
        return;
    }
    let seq = NEXT_WEB_FRAME_SEQ.fetch_add(1, Ordering::Relaxed);
    subs.retain(|s| {
        if s.target_screen.as_deref() != Some(target_screen) {
            return true;
        }
        if !s.visible.load(Ordering::Acquire) {
            return true;
        }
        let tag = s.screen_epoch.load(Ordering::Acquire);
        s.tx.send_latest_shared_tagged(seq, tag, frame.clone())
    });
}

pub(super) fn broadcast_to_web_subscribers_tagged(
    subscribers: &Arc<Mutex<Vec<WebSubscriberEntry>>>,
    last_frame: &super::CachedWebFrameSlot,
    source_epoch: u64,
    frame: Arc<EncodedFrame>,
) {
    // Only cache IDR keyframes tagged with `source_epoch` so joining/resuming viewers never receive
    // a bare P-frame or a stale IDR from a previous epoch (Iter-7 P1-B1).
    if frame.is_keyframe {
        if let Ok(mut lf) = last_frame.lock() {
            *lf = Some((source_epoch, frame.clone()));
        }
    }
    send_frame_to_web_subscribers_tagged(subscribers, source_epoch, frame);
}

#[cfg(test)]
mod flow_control_probe_tests {
    use super::*;

    #[test]
    fn sleep_wake_transition_excludes_straddling_acks_and_post_wake_grace_from_rtt() {
        let fc = FlowControl::new(2);
        assert!(fc.try_acquire_send_at(0, true));
        fc.on_frame_received_at(20);
        assert_eq!(fc.ewma_rtt_ms_at(20), Some(20.0));
        let count_before = crate::metrics::ack_rtt_count_for_test();

        // Frame sent before host sleep; host wakes at t=100ms. Pre-sleep timestamps and EWMA
        // must be discarded immediately so the post-wake ACK cannot alias a stale send time.
        fc.on_system_wake_at(100);
        assert_eq!(fc.ewma_rtt_ms_at(100), None);
        assert!(fc.try_acquire_send_at(110, true));
        fc.on_frame_received_at(130);
        assert_eq!(
            fc.ewma_rtt_ms_at(130),
            None,
            "ACK arriving inside 5s post-wake grace must not seed ABR RTT"
        );
        assert_eq!(
            crate::metrics::ack_rtt_count_for_test(),
            count_before,
            "ACK inside post-wake grace must not pollute frame_ack_rtt histogram"
        );

        // Fresh frame after the 5s grace window records RTT normally again.
        assert!(fc.try_acquire_send_at(5_200, true));
        fc.on_frame_received_at(5_235);
        assert_eq!(fc.ewma_rtt_ms_at(5_235), Some(35.0));
        assert_eq!(crate::metrics::ack_rtt_count_for_test(), count_before + 1);
    }

    #[test]
    fn safety_probe_preserves_inflight_timestamp_and_prunes_post_blackhole_stale() {
        let fc = FlowControl::new(2);
        // Arm ACK tracking with 1 normal frame (50ms RTT)
        assert!(fc.try_acquire_send_at(0, true));
        fc.on_frame_received_at(50);
        assert_eq!(fc.ewma_rtt_ms_at(50), Some(50.0));

        // Fill window (limit=2) at t=100, t=116
        assert!(fc.try_acquire_send_at(100, true));
        assert!(fc.try_acquire_send_at(116, true));
        // Stall until t=240 (124ms since last send): 120ms safety probe fires!
        assert!(fc.try_acquire_send_at(240, true));
        // Delayed ACK for the t=100 frame arrives 17ms later at t=257.
        // MUST measure true 157ms latency (EWMA = (50*3 + 157)/4 = 76.7ms), NOT bogus 17ms!
        fc.on_frame_received_at(257);
        let rtt = fc.ewma_rtt_ms_at(257).expect("fresh EWMA RTT");
        assert!(
            rtt >= 70.0,
            "120ms probe must not evict non-expired in-flight timestamp (got bogus low rtt={rtt:.1}ms)"
        );

        // Next normal send right after 1st delayed ACK MUST NOT evict the 2nd delayed frame (t=116)!
        assert!(fc.try_acquire_send_at(258, true));
        fc.on_frame_received_at(260); // ACK for t=116 (144ms true RTT, NOT 20ms from t=240 probe)
        let rtt2 = fc.ewma_rtt_ms_at(260).expect("2nd delayed ACK RTT");
        assert!(
            rtt2 >= 85.0,
            "normal send after probe must preserve remaining in-flight timestamps (got {rtt2:.1}ms)"
        );

        // Continuous 2s blackhole with intermediate 120ms probes: recovery ACK must still measure
        // fresh live RTT (not a 400ms-old intermediate probe) and never over-reclaim in_flight!
        let mut t = 400u64;
        while t <= 2200 {
            let _ = fc.try_acquire_send_at(t, true);
            t += 120;
        }
        let recovery_probe_t = 2320u64;
        assert!(fc.try_acquire_send_at(recovery_probe_t, true));
        fc.on_frame_received_at(recovery_probe_t + 40);
        let recovered = fc
            .ewma_rtt_ms_at(recovery_probe_t + 40)
            .expect("recovered EWMA RTT");
        assert!(
            recovered < 85.0,
            "post-blackhole recovery ACK must measure fresh ~40ms RTT (got {recovered:.1}ms)"
        );
    }
}

