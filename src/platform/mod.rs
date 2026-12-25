use crate::config::{CaptureMode, CaptureRect};
use crate::protocol::messages::InputEvent;
use anyhow::Result;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod ffmpeg_capture;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(not(target_os = "macos"))]
pub mod mdns;
pub mod mock;
pub mod touch_cursor;
#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(target_os = "windows")]
pub mod windows_service;
pub mod windows_service_args;

/// Maximum encoded long-edge pixel dimension supported by legacy iPad Air (A7 / iOS 12).
pub const IPAD_MAX_PIXEL_EDGE: u32 = 2048;
/// Maximum encoded long-edge pixel dimension for standalone Web viewers.
pub const WEB_MAX_PIXEL_EDGE: u32 = 3840;
/// Maximum plain UTF-8 clipboard payload size synchronized between host and active remote controller.
pub const MAX_CLIPBOARD_BYTES: usize = 64 * 1024;

/// An encoded H.264 Annex-B video frame ready to be packetized for legacy iDisplay.
#[derive(Debug, Clone)]
pub struct EncodedFrame {
    pub width: u32,
    pub height: u32,
    pub bytes_per_row: u32,
    pub annex_b: Vec<u8>,
    /// True when this frame is a self-contained IDR keyframe (with SPS+PPS).
    pub is_keyframe: bool,
}

/// Error returned by [`FrameReceiver::recv_timeout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvFrameError {
    Timeout,
    Disconnected,
}

struct FrameSlotInner {
    queue: VecDeque<(u64, u64, Arc<EncodedFrame>)>,
    capacity: usize,
    closed: bool,
    woken: bool,
    overwritten: u64,
    discontinuity_gen: u64,
}

struct FrameSlot {
    state: Mutex<FrameSlotInner>,
    cvar: Condvar,
    senders: AtomicUsize,
}

/// Latest-frame overwrite sender: pushing a new frame always replaces any unread older frame
/// instead of tail-dropping the newest frame. This guarantees that idle sharpening refine IDRs
/// are never discarded behind an older blurry motion frame.
pub struct FrameSender {
    slot: Arc<FrameSlot>,
}

impl FrameSender {
    /// Store `frame` as the latest available frame, overwriting any unread older frame.
    /// Returns `false` if the receiver has been disconnected/closed.
    pub fn send_latest(&self, frame: EncodedFrame) -> bool {
        self.send_latest_shared(0, Arc::new(frame))
    }

    /// Zero-copy broadcast variant: store an `Arc<EncodedFrame>` paired with a monotonic sequence
    /// number so N subscribers share a single buffer without cloning H.264 bytes.
    pub fn send_latest_shared(&self, seq: u64, frame: Arc<EncodedFrame>) -> bool {
        self.send_latest_shared_tagged(seq, 0, frame)
    }

    /// Zero-copy broadcast variant with an explicit producer `tag` (e.g. `web_source_epoch`) so
    /// downstream WebSocket streams deterministically drop stale pre-switch / old-owner frames.
    pub fn send_latest_shared_tagged(&self, seq: u64, tag: u64, frame: Arc<EncodedFrame>) -> bool {
        let Ok(mut guard) = self.slot.state.lock() else {
            return false;
        };
        if guard.closed {
            return false;
        }
        if guard.capacity <= 1 {
            if !guard.queue.is_empty() {
                guard.overwritten = guard.overwritten.saturating_add(guard.queue.len() as u64);
                guard.queue.clear();
            }
            guard.queue.push_back((seq, tag, frame));
        } else {
            if guard.queue.len() >= guard.capacity {
                if frame.is_keyframe {
                    // Self-contained IDR supersedes queued stale frames cleanly when full.
                    let dropped = guard.queue.len() as u64;
                    guard.overwritten = guard.overwritten.saturating_add(dropped);
                    guard.queue.clear();
                } else {
                    guard.queue.pop_front();
                    guard.overwritten = guard.overwritten.saturating_add(1);
                }
            }
            guard.queue.push_back((seq, tag, frame));
        }
        self.slot.cvar.notify_one();
        true
    }

    /// Explicitly close the channel so waiting receivers wake immediately with `Disconnected`.
    pub fn close(&self) {
        if let Ok(mut guard) = self.slot.state.lock() {
            guard.closed = true;
            self.slot.cvar.notify_all();
        }
    }

    /// Discard any queued unread frames without closing the channel (e.g. on live target-screen switch).
    pub fn clear_pending(&self) {
        if let Ok(mut guard) = self.slot.state.lock() {
            guard.queue.clear();
        }
    }

    /// Mark an encoder/stream discontinuity (e.g. Windows `Default <-> Winlogon` FFmpeg hot-swap):
    /// increments `discontinuity_gen`, drops stale queued frames from the old subprocess, and wakes
    /// waiting consumers so downstream muxers reset cleanly to `tfdt = 0` on the next IDR.
    pub fn mark_stream_discontinuity(&self) {
        if let Ok(mut guard) = self.slot.state.lock() {
            guard.discontinuity_gen = guard.discontinuity_gen.saturating_add(1);
            guard.queue.clear();
            guard.woken = true;
            self.slot.cvar.notify_all();
        }
    }

    /// Return a lightweight wake handle to unblock a receiver waiting in `recv_timeout*`.
    pub fn waker(&self) -> FrameWaker {
        FrameWaker {
            slot: self.slot.clone(),
        }
    }
}

impl Clone for FrameSender {
    fn clone(&self) -> Self {
        self.slot.senders.fetch_add(1, Ordering::AcqRel);
        Self {
            slot: self.slot.clone(),
        }
    }
}

impl Drop for FrameSender {
    fn drop(&mut self) {
        if self.slot.senders.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.close();
        }
    }
}

/// Cloneable wakeup handle paired with a [`FrameReceiver`] so external events (e.g. ACK arrival)
/// can wake a waiting streaming thread immediately with zero lost wakeups.
#[derive(Clone)]
pub struct FrameWaker {
    slot: Arc<FrameSlot>,
}

impl FrameWaker {
    pub fn wake(&self) {
        if let Ok(mut guard) = self.slot.state.lock() {
            guard.woken = true;
            self.slot.cvar.notify_all();
        }
    }
}

/// Receiver paired with [`FrameSender`]; always yields the newest available frame.
pub struct FrameReceiver {
    slot: Arc<FrameSlot>,
}

impl FrameReceiver {
    pub fn waker(&self) -> FrameWaker {
        FrameWaker {
            slot: self.slot.clone(),
        }
    }

    /// Return the current encoder discontinuity generation bumped by [`FrameSender::mark_stream_discontinuity`].
    pub fn discontinuity_gen(&self) -> u64 {
        self.slot
            .state
            .lock()
            .map(|g| g.discontinuity_gen)
            .unwrap_or(0)
    }

    /// Drain and return how many unread frames were overwritten by newer frames since the last call.
    pub fn take_overwritten(&self) -> u64 {
        self.slot
            .state
            .lock()
            .map(|mut g| std::mem::take(&mut g.overwritten))
            .unwrap_or(0)
    }

    pub fn recv_timeout(&self, timeout: Duration) -> std::result::Result<EncodedFrame, RecvFrameError> {
        self.recv_timeout_shared(timeout)
            .map(|(_, frame, _)| Arc::unwrap_or_clone(frame))
    }

    /// Zero-copy receive returning `(seq, Arc<EncodedFrame>, overwritten_since_last_take)` atomically
    /// under the same lock, eliminating any TOCTOU drop-counting window for IPPP DPB gating.
    pub fn recv_timeout_shared(
        &self,
        timeout: Duration,
    ) -> std::result::Result<(u64, Arc<EncodedFrame>, u64), RecvFrameError> {
        self.recv_timeout_shared_tagged(timeout)
            .map(|(seq, _tag, frame, ov)| (seq, frame, ov))
    }

    /// Tagged zero-copy receive returning `(seq, tag, Arc<EncodedFrame>, overwritten_since_last_take)`.
    pub fn recv_timeout_shared_tagged(
        &self,
        timeout: Duration,
    ) -> std::result::Result<(u64, u64, Arc<EncodedFrame>, u64), RecvFrameError> {
        let Ok(guard) = self.slot.state.lock() else {
            return Err(RecvFrameError::Disconnected);
        };
        // Use `wait_timeout_while` so OS spurious Condvar wakeups (especially on Windows
        // `SleepConditionVariableSRW`) never return `RecvFrameError::Timeout` prematurely.
        let Ok((mut g, _)) = self.slot.cvar.wait_timeout_while(guard, timeout, |s| {
            s.queue.is_empty() && !s.closed && !s.woken
        }) else {
            return Err(RecvFrameError::Disconnected);
        };
        if let Some((seq, tag, frame)) = g.queue.pop_front() {
            let ov = std::mem::take(&mut g.overwritten);
            g.woken = false;
            return Ok((seq, tag, frame, ov));
        }
        g.woken = false;
        if g.closed {
            Err(RecvFrameError::Disconnected)
        } else {
            Err(RecvFrameError::Timeout)
        }
    }

    pub fn try_recv(&self) -> std::result::Result<EncodedFrame, RecvFrameError> {
        let Ok(mut guard) = self.slot.state.lock() else {
            return Err(RecvFrameError::Disconnected);
        };
        if let Some((_, _, frame)) = guard.queue.pop_front() {
            return Ok(Arc::unwrap_or_clone(frame));
        }
        if guard.closed {
            Err(RecvFrameError::Disconnected)
        } else {
            Err(RecvFrameError::Timeout)
        }
    }
}

impl Drop for FrameReceiver {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.slot.state.lock() {
            guard.closed = true;
            guard.queue.clear();
            self.slot.cvar.notify_all();
        }
    }
}

/// Create a bounded consecutive FIFO frame channel (`capacity >= 1`).
///
/// - `capacity == 1` behaves as a latest-frame overwrite slot (`--all-intra` / Web fan-out).
/// - `capacity > 1` (e.g. `6` for IPPP temporal streams) buffers brief TCP/Wi-Fi send micro-stalls
///   in strict decode order without overwriting P-frames or triggering 200-400ms IDR resync freezes.
pub fn bounded_frame_channel(capacity: usize) -> (FrameSender, FrameReceiver) {
    let cap = capacity.max(1);
    let slot = Arc::new(FrameSlot {
        state: Mutex::new(FrameSlotInner {
            queue: VecDeque::with_capacity(cap),
            capacity: cap,
            closed: false,
            woken: false,
            overwritten: 0,
            discontinuity_gen: 0,
        }),
        cvar: Condvar::new(),
        senders: AtomicUsize::new(1),
    });
    (
        FrameSender { slot: slot.clone() },
        FrameReceiver { slot },
    )
}

/// Create a latest-frame-overwrite channel pair (capacity = 1).
pub fn latest_frame_channel() -> (FrameSender, FrameReceiver) {
    bounded_frame_channel(1)
}

fn round_even(v: u64) -> u32 {
    (v.div_ceil(2) * 2) as u32
}

fn scale_even_rounded(num: u32, mul: u32, div: u32) -> u32 {
    let d = (div as u64).max(1);
    let rounded = ((num as u64) * (mul as u64) + d / 2) / d;
    round_even(rounded)
}

/// Clamp `(width, height)` proportionally so the long edge does not exceed `max_edge`,
/// keeping both dimensions even (rounded to nearest even to preserve aspect ratio) and at least `320x240`.
pub fn clamp_pixel_dimensions(width: u32, height: u32, max_edge: u32) -> (u32, u32) {
    let mut w = (width & !1).max(320);
    let mut h = (height & !1).max(240);
    let cap = (max_edge & !1).max(320);
    if w > cap {
        h = scale_even_rounded(h, cap, w).min(cap);
        w = cap;
    }
    if h > cap {
        w = scale_even_rounded(w, cap, h).min(cap);
        h = cap;
    }
    ((w & !1).max(320), (h & !1).max(240))
}

/// Compute a 1:1 integer-scaled logical resolution `(logical_w, logical_h)` such that
/// `logical_w * scale <= max_pixel_edge` and `logical_h * scale <= max_pixel_edge`,
/// ensuring zero fractional downscaling between virtual display rendering and H.264 encoding.
///
/// - When `override_logical` is `None` (auto mode): divides the device's physical panel resolution
///   `(phys_w, phys_h)` (clamped to `max_pixel_edge`) cleanly by `scale`:
///   - iPad `2048x1536` @ `2x` => `1024x768` (backing `2048x1536` == stream `2048x1536`, 1:1)
///   - iPad `2048x1536` @ `1x` => `2048x1536` (backing `2048x1536` == stream `2048x1536`, 1:1)
/// - When `override_logical` is `Some((ow, oh))`: preserves aspect ratio and snaps down only if
///   `max(ow, oh) * scale > max_pixel_edge`, guaranteeing exact integer pixel alignment.
pub fn compute_integer_scaled_logical(
    phys_w: u32,
    phys_h: u32,
    override_logical: Option<(u32, u32)>,
    hidpi: u32,
    max_pixel_edge: u32,
) -> (u32, u32) {
    let scale = if hidpi >= 2 { 2 } else { 1 };
    let cap = (max_pixel_edge & !1).max(640);
    let max_logical = (cap / scale) & !1;
    let (lw, lh) = match override_logical {
        None => {
            let (cw, ch) = clamp_pixel_dimensions(phys_w, phys_h, cap);
            (
                scale_even_rounded(cw, 1, scale).min(max_logical),
                scale_even_rounded(ch, 1, scale).min(max_logical),
            )
        }
        Some((ow, oh)) => {
            let mut w = (ow & !1).max(320);
            let mut h = (oh & !1).max(240);
            if w > max_logical {
                h = scale_even_rounded(h, max_logical, w).min(max_logical);
                w = max_logical;
            }
            if h > max_logical {
                w = scale_even_rounded(w, max_logical, h).min(max_logical);
                h = max_logical;
            }
            (w & !1, h & !1)
        }
    };
    (lw.max(320), lh.max(240))
}

/// Cursor position relative to the streamed display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorState {
    pub x: u32,
    pub y: u32,
    pub visible: bool,
}

/// System metadata returned in `AccessConfirmed.serverInfo`.
#[derive(Debug, Clone)]
pub struct HostSystemInfo {
    pub user_name: String,
    pub host_name: String,
    pub os_version: String,
    pub physical_memory: u64,
    pub cpu_count: u64,
}

/// A shareable desktop application window (macOS ScreenCaptureKit single-window sharing).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShareableWindowInfo {
    pub id: u32,
    pub app: String,
    pub title: String,
    pub width: u32,
    pub height: u32,
    pub on_screen: bool,
}

impl ShareableWindowInfo {
    pub fn display_label(&self) -> String {
        let app = self.app.trim();
        let title = self.title.trim();
        if title.is_empty() || title.eq_ignore_ascii_case(app) {
            if app.is_empty() {
                format!("窗口 #{}", self.id)
            } else {
                format!("窗口 · {app}")
            }
        } else {
            let short_title: String = title.chars().take(48).collect();
            let suffix = if title.chars().count() > 48 { "…" } else { "" };
            format!("窗口 · {app} - {short_title}{suffix}")
        }
    }
}

/// Parameters for starting display capture and H.264 encoding.
#[derive(Debug, Clone)]
pub struct CaptureParams {
    pub mode: CaptureMode,
    pub display_id: u32,
    /// Optional OS window ID (`0` = display capture, `> 0` = macOS single-window view-only capture).
    pub window_id: u32,
    pub capture_rect: Option<CaptureRect>,
    pub width: u32,
    pub height: u32,
    pub hidpi: u32,
    pub max_pixel_edge: u32,
    pub fps: u32,
    pub bitrate_mbps: u32,
    pub encoder: String,
    pub ffmpeg_path: String,
    pub show_cursor: bool,
    pub client_name: String,
    /// Stable non-zero virtual display serial number so macOS WindowServer remembers
    /// display arrangement, scaling, and window positions across reconnects.
    pub display_serial: u32,
    /// When `true`, force every frame to be an IDR keyframe; when `false` (default), use IPPP
    /// temporal compression with on-demand keyframes (cuts bandwidth/power 60-80%).
    pub all_intra: bool,
    /// When `true`, construct the capture handle in a paused state without probing hardware
    /// capture or spawning external encoder subprocesses until `set_paused(false)` is called
    /// (prevents lock-screen probe failures and spawn-then-pause races on Windows).
    pub start_paused: bool,
}

/// Active headless/standalone virtual display handle (zero video capture or encoding overhead).
/// Dropping immediately destroys the virtual display cleanly.
pub trait StandaloneVirtualDisplayHandle: Send {
    fn display_id(&self) -> u32;
    fn stop(&mut self);
}

/// Active screen capture & H.264 encoder handle. Dropping stops capture and removes any virtual display.
pub trait CaptureHandle: Send {
    fn resize(&mut self, width: u32, height: u32) -> Result<()>;

    /// Live OS display ID backing this capture when known (e.g. macOS `CGDirectDisplayID`).
    fn display_id(&self) -> Option<u32> {
        None
    }

    /// Current logical desktop bounds `(x, y, width, height)` of the captured display, if known
    /// (allows macOS to fall back to `SCDisplay.frame` when `CGDisplayBounds` is stale).
    fn display_bounds(&self) -> Option<(i32, i32, u32, u32)> {
        None
    }

    /// Request an immediate IDR keyframe from the encoder (used on drop recovery, new viewer join,
    /// or resume from pause in IPPP temporal compression mode).
    fn request_keyframe(&self) {}

    /// Suspend/resume screen capture & host display-sleep assertion while keeping any virtual
    /// display alive so desktop windows remain in place during lock-screen Pause or `StopStream`.
    fn set_paused(&mut self, _paused: bool) -> Result<()> {
        Ok(())
    }

    /// Notify capture/encoder pipeline of runtime low-power mode transitions.
    fn set_low_power(&mut self, _enabled: bool) -> Result<()> {
        Ok(())
    }

    /// Fine-grained low-power capture flags (bit 0 = low-power active, bit 1 = allow display sleep,
    /// bit 2 = hardware power efficiency). Defaults to delegating to `set_low_power(flags != 0)`.
    fn set_low_power_flags(&mut self, flags: u32) -> Result<()> {
        self.set_low_power(flags != 0)
    }

    /// Live-toggle whether the OS cursor is composited into captured video frames.
    fn set_show_cursor(&mut self, _show_cursor: bool) -> Result<()> {
        Ok(())
    }

    /// Live-reconfigure output resolution, FPS, H.264 bitrate (Mbps), HiDPI scale, and max streaming pixel edge without disconnecting.
    fn reconfigure(
        &mut self,
        width: u32,
        height: u32,
        _fps: u32,
        _bitrate_mbps: u32,
        _hidpi: u32,
        _max_pixel_edge: u32,
    ) -> Result<()> {
        self.resize(width, height)
    }

    /// Lightweight ABR fast-path: dynamically adjust streaming FPS, H.264 bitrate, and encoded
    /// pixel ceiling WITHOUT mutating the virtual display's logical desktop resolution or layout.
    fn update_stream_quality(
        &mut self,
        _fps: u32,
        _bitrate_mbps: u32,
        _max_pixel_edge: u32,
    ) -> Result<()> {
        Ok(())
    }

    fn inject_input(&self, event: &InputEvent) -> Result<()>;
    /// Inject an input event from an iPad touch session.
    /// When `sidecar_touch` is `true` on macOS, hides the host cursor during iPad touch and
    /// restores it to the prior screen/position as soon as the physical Mac mouse moves.
    fn inject_input_with_sidecar_touch(
        &self,
        event: &InputEvent,
        _sidecar_touch: bool,
    ) -> Result<()> {
        self.inject_input(event)
    }
    /// Move the host mouse cursor onto this captured display (no-op if already within this display).
    fn move_cursor_to_display(&self) -> Result<()> {
        Ok(())
    }
    /// Sidecar-aware variant of [`Self::move_cursor_to_display`] used by iPad edge-gesture hotkeys.
    /// Returns `Ok(true)` only when the backend fell back to non-tap mode and expects the caller
    /// to invoke `DisplayBackend::restore_sidecar_cursor()` right after injecting the hotkey.
    fn move_cursor_to_display_with_sidecar_touch(&self, _sidecar_touch: bool) -> Result<bool> {
        self.move_cursor_to_display()?;
        Ok(false)
    }
    fn query_cursor(&self) -> Option<CursorState>;
    fn cursor_image_png(&self) -> Option<Vec<u8>> {
        None
    }
    /// Capture a lossless PNG screenshot of this display and write it to `dest`.
    fn save_screenshot_png(&self, _dest: &std::path::Path) -> Result<()> {
        anyhow::bail!("当前平台暂不支持截屏保存")
    }
    /// Hash-deduplicated cursor PNG fetch: returns `Some(png)` only when the cursor image or
    /// hotspot changed compared to `*last_hash` (updating `*last_hash` on change). Backends with
    /// expensive PNG encoding (e.g. macOS) override this to hash raw pixels BEFORE PNG compression.
    fn cursor_image_png_if_changed(&self, last_hash: &mut u64) -> Option<Vec<u8>> {
        let png = self.cursor_image_png()?;
        let mut h: u64 = 0xcbf29ce484222325;
        for &b in &png {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        if h == 0 {
            h = 1;
        }
        if *last_hash == h {
            return None;
        }
        *last_hash = h;
        Some(png)
    }
    fn stop(&mut self);

    /// Human-readable active capture/encoder label for diagnostics (e.g. `"DXGI ddagrab / libx264"`).
    fn backend_label(&self) -> Option<String> {
        None
    }

    /// Most recent runtime capture/encoder error captured asynchronously (e.g. FFmpeg stderr).
    fn last_runtime_error(&self) -> Option<String> {
        None
    }
}

/// Active Bonjour/mDNS publisher handle. Dropping unpublishes services.
pub trait BonjourHandle: Send {
    fn stop(&mut self);
}

/// Host AC / battery power-source classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerSourceKind {
    AcPower,
    Battery,
    Unknown,
}

/// Snapshot of host external power / battery status for power-policy automation & Admin UI display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HostPowerStatus {
    pub supported: bool,
    pub has_battery: bool,
    pub source: PowerSourceKind,
    pub is_charging: bool,
    pub battery_percent: Option<u8>,
}

impl HostPowerStatus {
    pub fn unsupported() -> Self {
        Self {
            supported: false,
            has_battery: false,
            source: PowerSourceKind::Unknown,
            is_charging: false,
            battery_percent: None,
        }
    }
}

/// Windows Defender Firewall inbound rule health for the currently running `idis.exe` path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WindowsFirewallInboundStatus {
    /// Not on Windows, or probe unavailable/indeterminate.
    #[default]
    NotApplicable,
    /// Firewall is disabled across active profiles, or an active inbound TCP/any allow rule
    /// matches the current executable path (without an overriding block rule).
    Allowed,
    /// Firewall is enabled and no active inbound TCP/any allow rule matches the current exe path.
    MissingAllowRule,
    /// An explicit active inbound TCP/any block rule matches the current exe path.
    ExplicitlyBlocked,
}

impl WindowsFirewallInboundStatus {
    pub fn is_blocking(self) -> bool {
        matches!(self, Self::MissingAllowRule | Self::ExplicitlyBlocked)
    }

    pub(crate) fn as_u8(self) -> u8 {
        match self {
            Self::NotApplicable => 0,
            Self::Allowed => 1,
            Self::MissingAllowRule => 2,
            Self::ExplicitlyBlocked => 3,
        }
    }

    pub(crate) fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Allowed,
            2 => Self::MissingAllowRule,
            3 => Self::ExplicitlyBlocked,
            _ => Self::NotApplicable,
        }
    }
}

fn normalize_windows_exe_path(path: &str) -> String {
    let replaced = path.trim().replace('/', "\\");
    let stripped = if let Some(rest) = replaced.strip_prefix("\\\\?\\") {
        if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("UNC\\") {
            format!("\\\\{}", &rest[4..])
        } else {
            rest.to_string()
        }
    } else {
        replaced
    };
    stripped.to_lowercase()
}

#[derive(Default)]
struct ParsedFwRule {
    active: bool,
    dir_in: bool,
    protocol_ok: bool,
    has_lport: bool,
    app_matches: bool,
    action: Option<bool>,
}

fn is_tcp_or_any_protocol(val: &str) -> bool {
    val == "6" || val == "*" || val.eq_ignore_ascii_case("any")
}

fn apply_fw_rule_field(parsed: &mut ParsedFwRule, key: &str, val: &str, normalized_exe: &str) {
    if key.eq_ignore_ascii_case("Active") {
        parsed.active = val.eq_ignore_ascii_case("TRUE");
    } else if key.eq_ignore_ascii_case("Dir") {
        parsed.dir_in = val.eq_ignore_ascii_case("In");
    } else if key.eq_ignore_ascii_case("Protocol") {
        parsed.protocol_ok = is_tcp_or_any_protocol(val);
    } else if key.eq_ignore_ascii_case("LPort") {
        parsed.has_lport = true;
    } else if key.eq_ignore_ascii_case("App") {
        parsed.app_matches = !val.is_empty() && normalize_windows_exe_path(val) == normalized_exe;
    } else if key.eq_ignore_ascii_case("Action") {
        parsed.action = if val.eq_ignore_ascii_case("Allow") {
            Some(true)
        } else if val.eq_ignore_ascii_case("Block") {
            Some(false)
        } else {
            None
        };
    }
}

fn classify_windows_firewall_rule(rule: &str, normalized_exe: &str) -> Option<bool> {
    let mut parsed = ParsedFwRule {
        protocol_ok: true,
        ..Default::default()
    };
    for part in rule.split('|') {
        if let Some((k, v)) = part.split_once('=') {
            apply_fw_rule_field(&mut parsed, k.trim(), v.trim(), normalized_exe);
        }
    }
    if parsed.active
        && parsed.dir_in
        && parsed.protocol_ok
        && !parsed.has_lport
        && parsed.app_matches
    {
        parsed.action
    } else {
        None
    }
}

/// Pure-Rust, locale-independent evaluator for Windows Defender Firewall registry rules
/// (`HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`).
pub fn evaluate_windows_firewall_rules_for_exe(
    firewall_enabled: bool,
    rules: &[&str],
    exe_path: &str,
) -> WindowsFirewallInboundStatus {
    if !firewall_enabled {
        return WindowsFirewallInboundStatus::Allowed;
    }
    let normalized_exe = normalize_windows_exe_path(exe_path);
    if normalized_exe.is_empty() {
        return WindowsFirewallInboundStatus::MissingAllowRule;
    }
    let mut has_allow = false;
    let mut explicit_block = false;
    for &rule in rules {
        match classify_windows_firewall_rule(rule, &normalized_exe) {
            Some(true) => has_allow = true,
            Some(false) => explicit_block = true,
            None => {}
        }
    }
    if explicit_block {
        WindowsFirewallInboundStatus::ExplicitlyBlocked
    } else if has_allow {
        WindowsFirewallInboundStatus::Allowed
    } else {
        WindowsFirewallInboundStatus::MissingAllowRule
    }
}

/// Live Linux host firewall (UFW / firewalld) inbound rule assessment for `idis` dynamic TCP ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LinuxFirewallInboundStatus {
    /// Not on Linux, or probe unavailable.
    #[default]
    NotApplicable,
    /// Firewall is inactive, default-ACCEPT, or readable UFW rules cover the configured TCP range.
    Allowed,
    /// UFW is enabled with default DROP/REJECT and readable `/etc/ufw/user.rules` lacks a covering rule.
    UfwConfirmedBlocked,
    /// UFW is enabled with default DROP/REJECT, but `/etc/ufw/user.rules` is unreadable (non-root).
    UfwUnverifiedDefaultDrop,
    /// `firewalld` is running and rules cannot be verified without elevated privileges.
    FirewalldActive,
}

impl LinuxFirewallInboundStatus {
    pub fn is_confirmed_blocking(self) -> bool {
        matches!(self, Self::UfwConfirmedBlocked)
    }

    pub fn is_unverified_blocking(self) -> bool {
        matches!(self, Self::UfwUnverifiedDefaultDrop | Self::FirewalldActive)
    }

    pub(crate) fn as_u8(self) -> u8 {
        match self {
            Self::NotApplicable => 0,
            Self::Allowed => 1,
            Self::UfwConfirmedBlocked => 2,
            Self::UfwUnverifiedDefaultDrop => 3,
            Self::FirewalldActive => 4,
        }
    }

    pub(crate) fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Allowed,
            2 => Self::UfwConfirmedBlocked,
            3 => Self::UfwUnverifiedDefaultDrop,
            4 => Self::FirewalldActive,
            _ => Self::NotApplicable,
        }
    }
}

fn parse_shell_kv<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                let val = v.split('#').next().unwrap_or(v).trim();
                return Some(val.trim_matches(|c| c == '"' || c == '\''));
            }
        }
    }
    None
}

fn parse_port_spec_covers(spec: &str, port_min: u16, port_max: u16) -> bool {
    for part in spec.split(',') {
        let p = part.trim();
        if let Some((lo_s, hi_s)) = p.split_once(':') {
            if let (Ok(lo), Ok(hi)) = (lo_s.trim().parse::<u16>(), hi_s.trim().parse::<u16>()) {
                if lo <= port_min && hi >= port_max {
                    return true;
                }
            }
        } else if let Ok(single) = p.parse::<u16>() {
            if single == port_min && single == port_max {
                return true;
            }
        }
    }
    false
}

fn ufw_rule_allows_tcp_range(line: &str, port_min: u16, port_max: u16) -> bool {
    let trimmed = line.trim();
    if !trimmed.starts_with("-A ufw-user-input ") {
        return false;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let has_accept = tokens
        .windows(2)
        .any(|w| w[0] == "-j" && w[1].eq_ignore_ascii_case("ACCEPT"));
    if !has_accept {
        return false;
    }
    let proto_is_non_tcp = tokens
        .windows(2)
        .any(|w| w[0] == "-p" && !w[1].eq_ignore_ascii_case("tcp") && !w[1].eq_ignore_ascii_case("all"));
    if proto_is_non_tcp {
        return false;
    }
    let mut saw_dport = false;
    for w in tokens.windows(2) {
        if w[0] == "--dport" || w[0] == "--dports" {
            saw_dport = true;
            if parse_port_spec_covers(w[1], port_min, port_max) {
                return true;
            }
        }
    }
    // Blanket `-A ufw-user-input -j ACCEPT` (or `-p tcp -j ACCEPT`) without port restriction.
    !saw_dport
}

/// Pure-Rust evaluator for Linux UFW / firewalld state against the configured dynamic TCP port range.
pub fn evaluate_linux_firewall_state(
    ufw_conf: Option<&str>,
    default_ufw: Option<&str>,
    ufw_user_rules: Option<&str>,
    firewalld_running: bool,
    port_min: u16,
    port_max: u16,
) -> LinuxFirewallInboundStatus {
    let ufw_enabled = ufw_conf
        .and_then(|c| parse_shell_kv(c, "ENABLED"))
        .is_some_and(|v| v.eq_ignore_ascii_case("yes"));
    if ufw_enabled {
        let default_accept = default_ufw
            .and_then(|c| parse_shell_kv(c, "DEFAULT_INPUT_POLICY"))
            .is_some_and(|v| v.eq_ignore_ascii_case("ACCEPT"));
        if default_accept {
            return LinuxFirewallInboundStatus::Allowed;
        }
        if let Some(rules) = ufw_user_rules {
            let covered = rules
                .lines()
                .any(|line| ufw_rule_allows_tcp_range(line, port_min, port_max));
            return if covered {
                LinuxFirewallInboundStatus::Allowed
            } else {
                LinuxFirewallInboundStatus::UfwConfirmedBlocked
            };
        }
        return LinuxFirewallInboundStatus::UfwUnverifiedDefaultDrop;
    }
    if firewalld_running {
        return LinuxFirewallInboundStatus::FirewalldActive;
    }
    LinuxFirewallInboundStatus::Allowed
}

/// Proactive Linux capture environment probe (FFmpeg binary, X11 DISPLAY, Wayland session).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LinuxCaptureEnvStatus {
    pub checked: bool,
    pub ffmpeg_available: bool,
    pub display_missing: bool,
    pub is_wayland: bool,
}

/// Pure-Rust evaluator for Linux X11/Wayland/FFmpeg capture prerequisites.
pub fn evaluate_linux_capture_env(
    ffmpeg_available: bool,
    display_env: Option<&str>,
    xdg_session_type: Option<&str>,
    wayland_display: Option<&str>,
) -> LinuxCaptureEnvStatus {
    let display_missing = display_env.map(|s| s.trim().is_empty()).unwrap_or(true);
    let is_wayland = xdg_session_type
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("wayland"))
        || wayland_display.is_some_and(|s| !s.trim().is_empty());
    LinuxCaptureEnvStatus {
        checked: true,
        ffmpeg_available,
        display_missing,
        is_wayland,
    }
}

/// Runtime platform capability matrix advertised by the active [`DisplayBackend`].
/// Eliminates scattered `#[cfg(target_os = ...)]` checks across session, main, and Web UI layers.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct PlatformCapabilities {
    pub hidpi: bool,
    pub virtual_display: bool,
    pub screen_lock_detection: bool,
    pub live_abr_quality: bool,
    pub true_capture_pause: bool,
    pub accessibility_permission_required: bool,
    pub accessibility_granted: bool,
    pub screen_recording_permission_required: bool,
    pub screen_recording_granted: bool,
    pub secure_desktop_capture: bool,
    pub can_send_sas: bool,
    pub sidecar_touch: bool,
}

/// Information about a physical monitor attached to this host (including DDC/CI VCP `0x60` status).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PhysicalMonitorInfo {
    pub index: u32,
    pub id: String,
    pub name: String,
    pub ddc_supported: bool,
    pub current_input: Option<u8>,
    pub current_input_label: String,
}

/// Format a standard MCCS VCP `0x60` display input source code into a concise UI label.
pub fn format_vcp_input_label(code: u8) -> String {
    match code {
        0 => "未设置".to_string(),
        0x01 => "VGA1".to_string(),
        0x03 => "DVI1".to_string(),
        0x04 => "DVI2".to_string(),
        0x0F => "DP1".to_string(),
        0x10 => "DP2".to_string(),
        0x11 => "HDMI1".to_string(),
        0x12 => "HDMI2".to_string(),
        0x1B => "USB-C".to_string(),
        _ => format!("0x{code:02X} ({code})"),
    }
}

/// Parse an input source preset name (`dp1`, `hdmi1`, `hdmi2`, `usbc`) or numeric VCP `0x60` code.
pub fn parse_vcp_input_code(raw: &str) -> Option<u8> {
    let s = raw.trim().to_ascii_lowercase();
    match s.as_str() {
        "dp" | "dp1" | "displayport" | "displayport1" => Some(0x0F),
        "dp2" | "displayport2" => Some(0x10),
        "hdmi" | "hdmi1" => Some(0x11),
        "hdmi2" => Some(0x12),
        "usbc" | "usb-c" | "typec" | "type-c" => Some(0x1B),
        "vga" | "vga1" => Some(0x01),
        "dvi" | "dvi1" => Some(0x03),
        "dvi2" => Some(0x04),
        _ => {
            if let Some(hex) = s.strip_prefix("0x") {
                u8::from_str_radix(hex, 16).ok().filter(|&v| v > 0)
            } else {
                s.parse::<u8>().ok().filter(|&v| v > 0)
            }
        }
    }
}

/// Platform abstraction implemented natively on macOS, Linux, and Windows, plus Mock for tests.
pub trait DisplayBackend: Send + Sync {
    /// Whether this backend natively renders Retina 2x HiDPI backing pixels (true on macOS).
    fn supports_hidpi(&self) -> bool {
        false
    }

    /// Whether this backend can create independent virtual displays on demand (true on macOS / Mock).
    fn supports_virtual_display(&self) -> bool {
        false
    }

    /// Structured capability snapshot for runtime decisions and Web Admin feature disclosure.
    fn capabilities(&self) -> PlatformCapabilities {
        PlatformCapabilities {
            hidpi: self.supports_hidpi(),
            virtual_display: self.supports_virtual_display(),
            screen_lock_detection: false,
            live_abr_quality: false,
            true_capture_pause: false,
            accessibility_permission_required: false,
            accessibility_granted: true,
            screen_recording_permission_required: false,
            screen_recording_granted: true,
            secure_desktop_capture: false,
            can_send_sas: false,
            sidecar_touch: false,
        }
    }

    /// Enable or disable Sidecar-style iPad touch cursor hiding & physical-mouse restore (macOS only).
    fn set_sidecar_touch_enabled(&self, _enabled: bool) {}

    /// Activate or park the macOS Sidecar `CGEventTap` based on whether any iPad or Web viewer
    /// session is currently connected (eliminates idle MouseMoved/ScrollWheel Mach IPC).
    fn set_sidecar_tap_active(&self, _active: bool) {}

    /// Live readiness of the macOS Sidecar `CGEventTap` (`None` on platforms without Sidecar touch).
    fn sidecar_tap_ready(&self) -> Option<bool> {
        None
    }

    /// Immediately restore any hidden Sidecar-style cursor (e.g. on iPad disconnect or shutdown).
    fn restore_sidecar_cursor(&self) {}

    /// Re-assert Sidecar-style cursor hiding & schedule post-animation guards right after an iPad
    /// edge-gesture hotkey (such as macOS Spaces `Ctrl+Left/Right`) finishes injecting.
    fn finish_sidecar_hotkey(&self) {}

    /// Trigger Windows Secure Attention Sequence (`Ctrl+Alt+Del`) to wake/unlock the lock screen.
    fn send_secure_attention_sequence(&self) -> Result<()> {
        anyhow::bail!("当前平台或运行模式不支持发送 Ctrl+Alt+Del (SAS)")
    }

    /// Prompt the OS permission dialog / open System Settings for `"screen_recording"` or `"accessibility"`.
    fn request_permission(&self, _kind: &str) -> Result<String> {
        Ok("当前平台无需额外系统权限授权".to_string())
    }

    /// Actively re-probe OS capture/input permissions on demand (used by Web Admin "重新检测" button).
    fn recheck_permissions(&self) {}

    /// Live OS screen-lock query (overridable by MockBackend for deterministic lock-policy tests).
    fn is_host_screen_locked(&self) -> bool {
        is_host_screen_locked()
    }

    /// Trigger the host OS screen lock immediately (invoked by the iPad `lock_host` edge gesture).
    fn lock_host_screen(&self) -> Result<()> {
        anyhow::bail!("当前平台暂不支持一键锁屏")
    }

    /// OS display ID for the host primary screen (`0` when unsupported).
    fn main_display_id(&self) -> u32 {
        0
    }

    /// Current logical desktop bounds `(x, y, width, height)` for an OS display ID.
    fn display_bounds(&self, _display_id: u32) -> Option<(i32, i32, u32, u32)> {
        None
    }

    /// Additional non-primary OS displays `(display_id, name, x, y, width, height)` available for window routing.
    fn list_additional_displays(&self) -> Vec<(u32, String, i32, i32, u32, u32)> {
        Vec::new()
    }

    /// Whether this platform supports sharing a single desktop application window (`window:<wid>`, view-only).
    fn supports_window_capture(&self) -> bool {
        false
    }

    /// Enumerate currently shareable desktop windows (macOS only; empty on other platforms).
    fn list_shareable_windows(&self) -> Vec<ShareableWindowInfo> {
        Vec::new()
    }

    /// Look up one exact shareable window by ID without being affected by list truncation caps.
    fn find_shareable_window(&self, window_id: u32) -> Option<ShareableWindowInfo> {
        self.list_shareable_windows()
            .into_iter()
            .find(|w| w.id == window_id)
    }

    /// Bring a shareable desktop window (e.g. minimized or docked in macOS Stage Manager) to the foreground.
    fn activate_shareable_window(&self, window_id: u32) -> Result<()> {
        self.activate_shareable_window_on_display(window_id, None)
    }

    /// Bring a shareable desktop window to the foreground, optionally moving it onto `target_display_id`.
    fn activate_shareable_window_on_display(
        &self,
        _window_id: u32,
        _target_display_id: Option<u32>,
    ) -> Result<()> {
        anyhow::bail!("当前平台暂不支持唤起应用窗口")
    }

    /// Read plain UTF-8 text from the host clipboard (capped at 64 KiB).
    fn read_clipboard_text(&self) -> Result<String> {
        read_host_clipboard_fallback()
    }

    /// Write plain UTF-8 text (<= 64 KiB) to the host clipboard.
    fn write_clipboard_text(&self, text: &str) -> Result<()> {
        write_host_clipboard_fallback(text)
    }

    /// Capture a lossless PNG screenshot of an arbitrary OS display (`display_id == 0` -> primary)
    /// without requiring an active H.264 streaming session.
    fn save_display_screenshot_png(
        &self,
        _display_id: u32,
        _ffmpeg_path: &str,
        _dest: &std::path::Path,
    ) -> Result<()> {
        anyhow::bail!("当前平台暂不支持指定屏幕截屏")
    }

    /// Create a zero-encode standalone virtual display (without screen capture or H.264 encoding).
    fn create_standalone_virtual_display(
        &self,
        _name: &str,
        _width: u32,
        _height: u32,
        _serial_num: u32,
    ) -> Result<Box<dyn StandaloneVirtualDisplayHandle>> {
        anyhow::bail!("当前平台暂不支持创建独立虚拟屏（仅 macOS 支持）")
    }

    fn host_system_info(&self, override_host_name: &str) -> HostSystemInfo;

    fn publish_bonjour(
        &self,
        service_name: &str,
        telemetry_port: u16,
        data_port: u16,
    ) -> Result<Box<dyn BonjourHandle>>;

    /// Query current host AC / battery power status (overridable in `MockBackend` for tests).
    fn power_status(&self) -> HostPowerStatus {
        query_host_power_status()
    }

    /// Install an event-driven OS callback invoked immediately when host AC <-> Battery power
    /// source changes (macOS Darwin `com.apple.system.powersources.source`).
    /// Returns `true` if event-driven notifications are active (callers may use a long safety
    /// fallback interval instead of 2s polling).
    fn install_power_source_callback(&self, _cb: std::sync::Arc<dyn Fn() + Send + Sync>) -> bool {
        false
    }

    /// Whether the platform renders native per-display transparent click-through annotation overlays.
    fn supports_native_annotation_overlay(&self) -> bool {
        false
    }

    /// Push updated collaboration overlay JSON (`{draw_mode, strokes, ripples, privacy_blur_enabled, privacy_window_ids, ...}`) to `display_id`.
    fn update_screen_annotations(&self, _display_id: u32, _payload_json: &str) {}

    /// Clear & hide all native collaboration overlays.
    fn clear_all_screen_annotations(&self) {}

    /// Push updated Host-only HUD JSON (`NSWindowSharingNone`: status_card, security_alert, qr_card, osd, identify) to `display_id`.
    fn update_host_hud(&self, _display_id: u32, _payload_json: &str) {}

    /// Clear & hide all native Host-only HUD overlays.
    fn clear_all_host_huds(&self) {}

    /// Register callback for Host local mouse/trackpad drawing events on the native overlay:
    /// `(display_id, kind: 0=down 1=drag 2=up 3=esc_exit, norm_x, norm_y)`.
    fn install_host_annotation_callback(
        &self,
        _cb: std::sync::Arc<dyn Fn(u32, i32, f32, f32) + Send + Sync>,
    ) -> bool {
        false
    }

    /// Whether the platform supports host-side global hotkeys.
    fn supports_global_hotkeys(&self) -> bool {
        false
    }

    /// Register callback for host global hotkeys: `(slot_index, cursor_display_id)`.
    fn install_global_hotkey_callback(
        &self,
        _cb: std::sync::Arc<dyn Fn(usize, u32) + Send + Sync>,
    ) -> bool {
        false
    }

    /// Register active host global hotkey bindings: `(slot_index, macos_vk, modifiers_mask)`.
    fn set_global_hotkeys(&self, _bindings: &[(usize, u32, u8)]) {}

    /// Live Windows Defender Firewall inbound rule status for the current executable path
    /// (`NotApplicable` on non-Windows platforms or when the registry probe is indeterminate).
    fn windows_firewall_inbound_status(&self) -> WindowsFirewallInboundStatus {
        WindowsFirewallInboundStatus::NotApplicable
    }

    /// Live Linux host firewall (UFW / firewalld) inbound assessment for the dynamic TCP port range.
    fn linux_firewall_inbound_status(
        &self,
        _port_min: u16,
        _port_max: u16,
    ) -> LinuxFirewallInboundStatus {
        LinuxFirewallInboundStatus::NotApplicable
    }

    /// Proactive Linux capture environment status (`ffmpeg`, `DISPLAY`, Wayland).
    fn linux_capture_env_status(&self, _ffmpeg_path: &str) -> LinuxCaptureEnvStatus {
        LinuxCaptureEnvStatus::default()
    }

    /// Whether host capture is currently running in a degraded fallback mode (e.g. Windows `gdigrab`).
    fn is_capture_degraded(&self) -> bool {
        false
    }

    /// Whether Windows DXGI capture currently detects no active display output.
    fn is_win_no_active_display(&self) -> bool {
        false
    }

    /// Enumerate physical monitors and their DDC/CI VCP `0x60` input source when supported.
    fn list_physical_monitors(&self) -> Vec<PhysicalMonitorInfo> {
        Vec::new()
    }

    /// Switch a physical monitor's input source via DDC/CI VCP `0x60`.
    fn set_monitor_input(&self, _monitor_match: &str, _input_code: u8) -> Result<String> {
        anyhow::bail!("当前平台暂不支持本机 DDC/CI 切源")
    }

    /// Register a callback invoked when host displays wake from display sleep (e.g. macOS
    /// `NSWorkspaceScreensDidWakeNotification`).
    fn register_display_wake_callback(&self, _cb: Arc<dyn Fn() + Send + Sync>) {}

    fn start_capture(
        &self,
        params: &CaptureParams,
    ) -> Result<(Box<dyn CaptureHandle>, FrameReceiver)>;
}

/// Cross-platform CLI fallback for host clipboard read (used on Linux/Windows; macOS uses native `NSPasteboard`).
pub fn read_host_clipboard_fallback() -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        for (bin, args) in [
            ("wl-paste", &["--no-newline"][..]),
            ("xclip", &["-o", "-selection", "clipboard"][..]),
            ("xsel", &["--clipboard", "--output"][..]),
        ] {
            if let Ok(out) = std::process::Command::new(bin).args(args).output() {
                if out.status.success() {
                    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
                    truncate_utf8_bytes(&mut s, MAX_CLIPBOARD_BYTES);
                    return Ok(s);
                }
            }
        }
        anyhow::bail!("Linux 读取剪贴板失败（请安装 wl-clipboard / xclip / xsel）")
    }
    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-Clipboard -Raw",
            ])
            .output()?;
        if !out.status.success() {
            anyhow::bail!("Windows 读取剪贴板失败");
        }
        let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
        truncate_utf8_bytes(&mut s, MAX_CLIPBOARD_BYTES);
        Ok(s)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        anyhow::bail!("当前平台暂不支持剪贴板同步")
    }
}

/// Cross-platform CLI fallback for host clipboard write (used on Linux/Windows; macOS uses native `NSPasteboard`).
pub fn write_host_clipboard_fallback(text: &str) -> Result<()> {
    if text.len() > MAX_CLIPBOARD_BYTES {
        anyhow::bail!("剪贴板文本超出 64 KiB 上限");
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Write as _;
        use std::process::Stdio;
        for (bin, args) in [
            ("wl-copy", &[][..]),
            ("xclip", &["-i", "-selection", "clipboard"][..]),
            ("xsel", &["--clipboard", "--input"][..]),
        ] {
            if let Ok(mut child) = std::process::Command::new(bin)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                if child.wait().is_ok_and(|st| st.success()) {
                    return Ok(());
                }
            }
        }
        anyhow::bail!("Linux 写入剪贴板失败（请安装 wl-clipboard / xclip / xsel）")
    }
    #[cfg(target_os = "windows")]
    {
        use std::io::Write as _;
        use std::process::Stdio;
        let mut child = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; Set-Clipboard -Value ([Console]::In.ReadToEnd())",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(text.as_bytes())?;
        }
        if child.wait()?.success() {
            Ok(())
        } else {
            anyhow::bail!("Windows 写入剪贴板失败")
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = text;
        anyhow::bail!("当前平台暂不支持剪贴板同步")
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn truncate_utf8_bytes(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

/// Returns `true` while the host OS console screen is locked (native on macOS & Windows).
pub fn is_host_screen_locked() -> bool {
    #[cfg(target_os = "macos")]
    {
        macos::is_screen_locked()
    }
    #[cfg(target_os = "windows")]
    {
        windows::is_screen_locked()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// Query host external power / battery state natively (macOS IOKit, Linux sysfs, Windows Win32).
pub fn query_host_power_status() -> HostPowerStatus {
    #[cfg(target_os = "macos")]
    {
        macos::query_power_status()
    }
    #[cfg(target_os = "linux")]
    {
        query_linux_power_status()
    }
    #[cfg(target_os = "windows")]
    {
        query_windows_power_status()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        HostPowerStatus::unsupported()
    }
}

#[cfg(target_os = "linux")]
fn query_linux_power_status() -> HostPowerStatus {
    let Ok(entries) = std::fs::read_dir("/sys/class/power_supply") else {
        return HostPowerStatus::unsupported();
    };
    let mut has_battery = false;
    let mut mains_online: Option<bool> = None;
    let mut is_charging = false;
    let mut battery_percent: Option<u8> = None;
    let mut battery_discharging = false;
    let mut battery_not_discharging = false;

    for entry in entries.flatten() {
        let dir = entry.path();
        let kind = std::fs::read_to_string(dir.join("type"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if kind == "battery" {
            has_battery = true;
            if let Ok(cap) = std::fs::read_to_string(dir.join("capacity")) {
                if let Ok(v) = cap.trim().parse::<u8>() {
                    battery_percent = Some(v.min(100));
                }
            }
            let st = std::fs::read_to_string(dir.join("status"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if st == "charging" {
                is_charging = true;
                battery_not_discharging = true;
            } else if st == "discharging" {
                battery_discharging = true;
            } else if st == "full" || st == "not charging" {
                battery_not_discharging = true;
            }
        } else if kind == "mains" || kind == "usb" {
            if let Ok(online) = std::fs::read_to_string(dir.join("online")) {
                match online.trim() {
                    "1" => mains_online = Some(true),
                    "0" if mains_online != Some(true) => mains_online = Some(false),
                    _ => {}
                }
            }
        }
    }

    if !has_battery && mains_online.is_none() {
        return HostPowerStatus::unsupported();
    }
    let source = match mains_online {
        Some(true) => PowerSourceKind::AcPower,
        Some(false) => PowerSourceKind::Battery,
        None => {
            if battery_discharging {
                PowerSourceKind::Battery
            } else if battery_not_discharging {
                PowerSourceKind::AcPower
            } else {
                PowerSourceKind::Unknown
            }
        }
    };
    HostPowerStatus {
        supported: true,
        has_battery,
        source,
        is_charging,
        battery_percent,
    }
}

#[cfg(target_os = "windows")]
fn query_windows_power_status() -> HostPowerStatus {
    #[repr(C)]
    struct SystemPowerStatus {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemPowerStatus(lp_system_power_status: *mut SystemPowerStatus) -> i32;
    }
    let mut sps = SystemPowerStatus {
        ac_line_status: 255,
        battery_flag: 255,
        battery_life_percent: 255,
        system_status_flag: 0,
        battery_life_time: u32::MAX,
        battery_full_life_time: u32::MAX,
    };
    let ok = unsafe { GetSystemPowerStatus(&mut sps) };
    if ok == 0 {
        return HostPowerStatus::unsupported();
    }
    let source = match sps.ac_line_status {
        1 => PowerSourceKind::AcPower,
        0 => PowerSourceKind::Battery,
        _ => PowerSourceKind::Unknown,
    };
    let has_battery = sps.battery_flag != 255 && (sps.battery_flag & 128) == 0;
    let is_charging = has_battery && (sps.battery_flag & 8) != 0;
    let battery_percent = if sps.battery_life_percent <= 100 {
        Some(sps.battery_life_percent)
    } else {
        None
    };
    HostPowerStatus {
        supported: true,
        has_battery,
        source,
        is_charging,
        battery_percent,
    }
}

/// Initialize early per-process platform settings before spawning threads or querying displays.
/// On Windows, enables Per-Monitor DPI Awareness v2 so display/cursor/window APIs use physical pixels.
pub fn init_process_runtime() {
    #[cfg(target_os = "windows")]
    windows::init_process_dpi_awareness();
}

/// Optional startup environment warning (e.g., Windows non-service process launched in Session 0 /
/// non-interactive WindowStation via OpenSSH or background task scheduler).
pub fn startup_environment_warning() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        windows_service::non_interactive_desktop_warning()
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

pub fn enable_platform_diagnostics() {
    #[cfg(target_os = "macos")]
    macos::enable_native_diagnostics();
}

/// Perform a non-blocking main-thread platform event pump when active (no-op on Linux/Windows).
/// On macOS, drains pending CoreGraphics display-reconfiguration notifications without ever
/// adding idle wakeups (Invariant CON-3 / PWR-1 / PLT-2).
pub fn pump_main_runloop() {
    let t0 = std::time::Instant::now();
    #[cfg(target_os = "macos")]
    macos::pump_main_runloop();
    crate::metrics::observe_main_runloop_tick(t0.elapsed());
}

/// Ask the platform allocator to return cached idle dirty pages to the OS kernel
/// (macOS `malloc_zone_pressure_relief(NULL, 0)`). Safe no-op on other targets.
pub fn reclaim_idle_memory() {
    #[cfg(target_os = "macos")]
    macos::reclaim_idle_memory();
}

pub fn default_backend(force_mock: bool) -> Arc<dyn DisplayBackend> {
    if force_mock {
        return Arc::new(mock::MockBackend::new());
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(macos::MacOsBackend::new())
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(linux::LinuxBackend::new())
    }
    #[cfg(target_os = "windows")]
    {
        Arc::new(windows::WindowsBackend::new())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Arc::new(mock::MockBackend::new())
    }
}

/// Cross-platform Windows power execution-state mode aggregated across active capture streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinKeepAwakeMode {
    Off,
    SystemOnly,
    DisplayAndSystem,
}

/// Pure reference-counted keep-awake aggregator so a single dedicated thread on Windows owns
/// all `SetThreadExecutionState` calls (preventing per-thread leaks across capture worker threads).
#[derive(Debug, Default)]
pub struct KeepAwakeRegistry {
    next_id: u64,
    // token -> (active, allow_display_sleep)
    streams: std::collections::HashMap<u64, (bool, bool)>,
}

impl KeepAwakeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn alloc(&mut self) -> u64 {
        self.next_id = self.next_id.saturating_add(1).max(1);
        self.next_id
    }

    pub fn update(&mut self, id: u64, active: bool, allow_display_sleep: bool) -> WinKeepAwakeMode {
        if active {
            self.streams.insert(id, (true, allow_display_sleep));
        } else {
            self.streams.remove(&id);
        }
        self.mode()
    }

    pub fn release(&mut self, id: u64) -> WinKeepAwakeMode {
        self.streams.remove(&id);
        self.mode()
    }

    pub fn mode(&self) -> WinKeepAwakeMode {
        let mut any_active = false;
        for &(active, allow_display_sleep) in self.streams.values() {
            if !active {
                continue;
            }
            any_active = true;
            if !allow_display_sleep {
                return WinKeepAwakeMode::DisplayAndSystem;
            }
        }
        if any_active {
            WinKeepAwakeMode::SystemOnly
        } else {
            WinKeepAwakeMode::Off
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_channel_discontinuity_clears_stale_queue_and_bumps_gen() {
        let (tx, rx) = bounded_frame_channel(4);
        assert_eq!(rx.discontinuity_gen(), 0);
        assert!(tx.send_latest(EncodedFrame {
            width: 1280,
            height: 720,
            bytes_per_row: 1280 * 4,
            annex_b: vec![0, 0, 0, 1, 0x41],
            is_keyframe: false,
        }));
        tx.mark_stream_discontinuity();
        assert_eq!(rx.discontinuity_gen(), 1);
        assert_eq!(rx.try_recv().unwrap_err(), RecvFrameError::Timeout);
        tx.mark_stream_discontinuity();
        assert_eq!(rx.discontinuity_gen(), 2);
    }

    #[test]
    fn keep_awake_registry_aggregates_multi_stream_modes_without_leaks() {
        let mut reg = KeepAwakeRegistry::new();
        assert_eq!(reg.mode(), WinKeepAwakeMode::Off);
        let t1 = reg.alloc();
        let t2 = reg.alloc();
        assert_ne!(t1, t2);

        assert_eq!(reg.update(t1, true, true), WinKeepAwakeMode::SystemOnly);
        assert_eq!(
            reg.update(t2, true, false),
            WinKeepAwakeMode::DisplayAndSystem
        );
        // Releasing the display-required stream drops back to SystemOnly while t1 stays active.
        assert_eq!(reg.release(t2), WinKeepAwakeMode::SystemOnly);
        // Toggling allow_display_sleep off upgrades t1 cleanly.
        assert_eq!(
            reg.update(t1, true, false),
            WinKeepAwakeMode::DisplayAndSystem
        );
        // Pausing t1 clears keep-awake entirely.
        assert_eq!(reg.update(t1, false, false), WinKeepAwakeMode::Off);
        // Re-activating then releasing drops back to Off.
        assert_eq!(reg.update(t1, true, true), WinKeepAwakeMode::SystemOnly);
        assert_eq!(reg.release(t1), WinKeepAwakeMode::Off);
    }

    #[test]
    fn vcp_input_code_parse_and_format_round_trip() {
        assert_eq!(parse_vcp_input_code("dp1"), Some(0x0F));
        assert_eq!(parse_vcp_input_code("DP2"), Some(0x10));
        assert_eq!(parse_vcp_input_code("hdmi"), Some(0x11));
        assert_eq!(parse_vcp_input_code("hdmi2"), Some(0x12));
        assert_eq!(parse_vcp_input_code("usb-c"), Some(0x1B));
        assert_eq!(parse_vcp_input_code("0x11"), Some(0x11));
        assert_eq!(parse_vcp_input_code("15"), Some(0x0F));
        assert_eq!(parse_vcp_input_code("0"), None);
        assert_eq!(parse_vcp_input_code("bogus"), None);
        assert_eq!(format_vcp_input_label(0x0F), "DP1");
        assert_eq!(format_vcp_input_label(0x11), "HDMI1");
        assert_eq!(format_vcp_input_label(0x1B), "USB-C");
        assert_eq!(format_vcp_input_label(0x27), "0x27 (39)");
    }

    #[test]
    fn latest_frame_channel_overwrites_stale_with_newest() {
        let (tx, rx) = latest_frame_channel();
        let mk = |w: u32| EncodedFrame {
            width: w,
            height: 768,
            bytes_per_row: w * 4,
            annex_b: vec![0, 0, 0, 1, 0x65],
            is_keyframe: true,
        };
        assert!(tx.send_latest(mk(640)));
        assert!(tx.send_latest(mk(1024)));
        assert!(tx.send_latest(mk(2048)));
        let got = rx.recv_timeout(Duration::from_millis(50)).unwrap();
        assert_eq!(got.width, 2048, "must always deliver the newest frame (e.g. refine IDR)");
        assert_eq!(rx.try_recv().unwrap_err(), RecvFrameError::Timeout);
        drop(tx);
        assert_eq!(
            rx.recv_timeout(Duration::from_millis(50)).unwrap_err(),
            RecvFrameError::Disconnected
        );
    }

    #[test]
    fn bounded_frame_channel_preserves_ippp_fifo_and_resets_cleanly_on_full_idr() {
        let (tx, rx) = bounded_frame_channel(4);
        let mk = |seq: u32, idr: bool| EncodedFrame {
            width: 1000 + seq,
            height: 768,
            bytes_per_row: (1000 + seq) * 4,
            annex_b: vec![0, 0, 0, 1, if idr { 0x65 } else { 0x41 }],
            is_keyframe: idr,
        };
        // Push 4 consecutive IPPP frames: zero overwrites, strict FIFO order preserved!
        for i in 1..=4 {
            assert!(tx.send_latest(mk(i, i == 1)));
        }
        for i in 1..=4 {
            let (_seq, frame, ov) = rx.recv_timeout_shared(Duration::from_millis(50)).unwrap();
            assert_eq!(ov, 0, "within capacity must report zero overwrites");
            assert_eq!(frame.width, 1000 + i, "must preserve strict FIFO DPB order");
        }

        // Push 5 P-frames into cap=4: oldest (1) evicted, ov=1 reported on first take.
        for i in 1..=5 {
            assert!(tx.send_latest(mk(i, false)));
        }
        let (_seq, frame, ov) = rx.recv_timeout_shared(Duration::from_millis(50)).unwrap();
        assert_eq!(ov, 1);
        assert_eq!(frame.width, 1002);
        // Drain remaining 3 frames
        for expected in 3..=5 {
            let (_s, f, ov2) = rx.recv_timeout_shared(Duration::from_millis(50)).unwrap();
            assert_eq!(ov2, 0);
            assert_eq!(f.width, 1000 + expected);
        }

        // Fill queue with 4 P-frames then push a fresh IDR: IDR supersedes all 4 cleanly.
        for i in 1..=4 {
            assert!(tx.send_latest(mk(i, false)));
        }
        assert!(tx.send_latest(mk(99, true)));
        let (_s, idr_f, ov) = rx.recv_timeout_shared(Duration::from_millis(50)).unwrap();
        assert_eq!(ov, 4);
        assert!(idr_f.is_keyframe);
        assert_eq!(idr_f.width, 1099);
        assert_eq!(rx.try_recv().unwrap_err(), RecvFrameError::Timeout);
    }

    #[test]
    fn latest_frame_channel_ignores_spurious_cvar_wakeup_and_honors_waker() {
        let (tx, rx) = latest_frame_channel();
        let slot_for_spurious = rx.slot.clone();
        let tx_bg = tx.clone();
        let producer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            // Simulate a spurious Condvar wakeup (e.g. Windows SleepConditionVariableSRW)
            slot_for_spurious.cvar.notify_all();
            std::thread::sleep(Duration::from_millis(30));
            tx_bg.send_latest(EncodedFrame {
                width: 1024,
                height: 768,
                bytes_per_row: 1024 * 4,
                annex_b: vec![0, 0, 0, 1, 0x65],
                is_keyframe: true,
            });
        });
        let got = rx
            .recv_timeout(Duration::from_secs(1))
            .expect("spurious cvar wakeup must not cause premature Timeout");
        assert_eq!((got.width, got.height), (1024, 768));
        producer.join().unwrap();

        // Explicit FrameWaker::wake() must still interrupt recv_timeout immediately with Timeout.
        let waker = rx.waker();
        let wake_t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            waker.wake();
        });
        let t0 = std::time::Instant::now();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap_err(),
            RecvFrameError::Timeout
        );
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "FrameWaker::wake() must wake receiver promptly"
        );
        wake_t.join().unwrap();
        drop(tx);
    }

    #[test]
    fn integer_scaled_logical_snaps_to_exact_1to1() {
        // iPad Air 2048x1536 @ 2x -> 1024x768 (1024*2 == 2048, 768*2 == 1536)
        assert_eq!(
            compute_integer_scaled_logical(2048, 1536, None, 2, IPAD_MAX_PIXEL_EDGE),
            (1024, 768)
        );
        // iPad Air 2048x1536 @ 1x -> 2048x1536
        assert_eq!(
            compute_integer_scaled_logical(2048, 1536, None, 1, IPAD_MAX_PIXEL_EDGE),
            (2048, 1536)
        );
        // Portrait iPad 1536x2048 @ 2x -> 768x1024
        assert_eq!(
            compute_integer_scaled_logical(1536, 2048, None, 2, IPAD_MAX_PIXEL_EDGE),
            (768, 1024)
        );
        // Oversized custom 1920x1440 @ 2x (=3840x2880 > 2048) snaps cleanly to 1024x768 @ 2x
        assert_eq!(
            compute_integer_scaled_logical(2048, 1536, Some((1920, 1440)), 2, IPAD_MAX_PIXEL_EDGE),
            (1024, 768)
        );
        // Custom 1600x1200 @ 1x (<= 2048) stays exact 1600x1200
        assert_eq!(
            compute_integer_scaled_logical(2048, 1536, Some((1600, 1200)), 1, IPAD_MAX_PIXEL_EDGE),
            (1600, 1200)
        );
        // Standalone Web 1920x1080 @ 2x (=3840x2160 <= 3840) stays exact 1920x1080
        assert_eq!(
            compute_integer_scaled_logical(1920, 1080, Some((1920, 1080)), 2, WEB_MAX_PIXEL_EDGE),
            (1920, 1080)
        );
    }

    #[test]
    fn windows_firewall_evaluator_detects_stale_mise_path_protocols_lport_and_block_override() {
        let current_exe = r"C:\Users\alice\AppData\Local\mise\installs\idis\0.7.2\idis.exe";
        let stale_mise_rules = [
            r"v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|Profile=Public|App=C:\users\alice\appdata\local\mise\installs\idis\0.3.11\idis.exe|Name=idis.exe|",
            r"v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Private|Profile=Public|App=C:\users\alice\appdata\local\mise\installs\idis\0.3.11\idis.exe|Name=idis.exe|",
        ];
        // Real Windows 11 mise upgrade scenario: rules still point to old 0.3.11 path while running 0.7.2.
        assert_eq!(
            evaluate_windows_firewall_rules_for_exe(true, &stale_mise_rules, current_exe),
            WindowsFirewallInboundStatus::MissingAllowRule
        );
        assert!(WindowsFirewallInboundStatus::MissingAllowRule.is_blocking());

        // Matching TCP (Protocol=6) rule with case-insensitive path & `\\?\` extended prefix -> Allowed!
        let matching_tcp = [
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|Profile=Public|App=c:\users\ALICE\appdata\local\mise\installs\idis\0.7.2\idis.exe|Name=idis (Inbound)|",
        ];
        assert_eq!(
            evaluate_windows_firewall_rules_for_exe(
                true,
                &matching_tcp,
                r"\\?\C:\Users\alice\AppData\Local\mise\installs\idis\0.7.2\idis.exe"
            ),
            WindowsFirewallInboundStatus::Allowed
        );
        // Forward-slash and \\?\UNC\ normalization also match cleanly.
        let unc_rule = [
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|App=\\demo-host\share\idis.exe|Name=idis|",
        ];
        assert_eq!(
            evaluate_windows_firewall_rules_for_exe(
                true,
                &unc_rule,
                r"\\?\UNC\DEMO-HOST/share/idis.exe"
            ),
            WindowsFirewallInboundStatus::Allowed
        );
        assert!(!WindowsFirewallInboundStatus::Allowed.is_blocking());
        assert!(!WindowsFirewallInboundStatus::NotApplicable.is_blocking());

        // UDP-only (Protocol=17) rule does NOT allow TCP connections -> MissingAllowRule.
        let udp_only = [
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=17|App=C:\Users\alice\AppData\Local\mise\installs\idis\0.7.2\idis.exe|Name=idis UDP|",
        ];
        assert_eq!(
            evaluate_windows_firewall_rules_for_exe(true, &udp_only, current_exe),
            WindowsFirewallInboundStatus::MissingAllowRule
        );

        // Single-port (LPort=8787) rule does NOT allow ephemeral Wi-Fi telemetry/data ports -> MissingAllowRule.
        let single_port = [
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8787|App=C:\Users\alice\AppData\Local\mise\installs\idis\0.7.2\idis.exe|Name=idis Web|",
        ];
        assert_eq!(
            evaluate_windows_firewall_rules_for_exe(true, &single_port, current_exe),
            WindowsFirewallInboundStatus::MissingAllowRule
        );

        // Inactive or outbound rules must not count as an inbound allow rule.
        let inactive_and_outbound = [
            r"v2.31|Action=Allow|Active=FALSE|Dir=In|Protocol=6|App=C:\Users\alice\AppData\Local\mise\installs\idis\0.7.2\idis.exe|Name=idis disabled|",
            r"v2.31|Action=Allow|Active=TRUE|Dir=Out|Protocol=6|App=C:\Users\alice\AppData\Local\mise\installs\idis\0.7.2\idis.exe|Name=idis out|",
        ];
        assert_eq!(
            evaluate_windows_firewall_rules_for_exe(true, &inactive_and_outbound, current_exe),
            WindowsFirewallInboundStatus::MissingAllowRule
        );

        // Explicit Action=Block overrides Action=Allow -> ExplicitlyBlocked.
        let allow_and_block = [
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=C:\Users\alice\AppData\Local\mise\installs\idis\0.7.2\idis.exe|Name=idis allow|",
            r"v2.31|Action=Block|Active=TRUE|Dir=In|Protocol=any|App=C:\Users\alice\AppData\Local\mise\installs\idis\0.7.2\idis.exe|Name=idis block|",
        ];
        assert_eq!(
            evaluate_windows_firewall_rules_for_exe(true, &allow_and_block, current_exe),
            WindowsFirewallInboundStatus::ExplicitlyBlocked
        );
        assert!(WindowsFirewallInboundStatus::ExplicitlyBlocked.is_blocking());

        // Firewall disabled across active profiles -> Allowed even with no matching allow rule.
        assert_eq!(
            evaluate_windows_firewall_rules_for_exe(false, &stale_mise_rules, current_exe),
            WindowsFirewallInboundStatus::Allowed
        );
    }

    #[test]
    fn linux_firewall_evaluator_handles_ufw_rules_permissions_and_firewalld() {
        let ufw_on = Some("# comment\nENABLED=yes\nLOGLEVEL=low\n");
        let ufw_off = Some("ENABLED=no\n");
        let default_drop = Some("DEFAULT_INPUT_POLICY=\"DROP\"\n");
        let default_accept = Some("DEFAULT_INPUT_POLICY=\"ACCEPT\"\n");

        // UFW disabled & no firewalld -> Allowed.
        assert_eq!(
            evaluate_linux_firewall_state(ufw_off, default_drop, None, false, 53434, 59898),
            LinuxFirewallInboundStatus::Allowed
        );
        // UFW enabled + DROP + unreadable user.rules -> UfwUnverifiedDefaultDrop.
        assert_eq!(
            evaluate_linux_firewall_state(ufw_on, default_drop, None, false, 53434, 59898),
            LinuxFirewallInboundStatus::UfwUnverifiedDefaultDrop
        );
        assert!(LinuxFirewallInboundStatus::UfwUnverifiedDefaultDrop.is_unverified_blocking());
        assert!(!LinuxFirewallInboundStatus::UfwUnverifiedDefaultDrop.is_confirmed_blocking());

        // Readable user.rules missing port range -> UfwConfirmedBlocked.
        let rules_missing = "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n\
                             -A ufw-user-input -p udp --dport 53434:59898 -j ACCEPT\n\
                             -A ufw-user-input -p tcp --dport 53434:54000 -j ACCEPT\n";
        assert_eq!(
            evaluate_linux_firewall_state(
                ufw_on,
                default_drop,
                Some(rules_missing),
                false,
                53434,
                59898
            ),
            LinuxFirewallInboundStatus::UfwConfirmedBlocked
        );
        assert!(LinuxFirewallInboundStatus::UfwConfirmedBlocked.is_confirmed_blocking());

        // Readable user.rules covering the full dynamic TCP port range -> Allowed.
        let rules_covered = "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n\
                             -A ufw-user-input -p tcp -m multiport --dports 50000:60000 -j ACCEPT\n";
        assert_eq!(
            evaluate_linux_firewall_state(
                ufw_on,
                default_drop,
                Some(rules_covered),
                false,
                53434,
                59898
            ),
            LinuxFirewallInboundStatus::Allowed
        );

        // UFW enabled + default ACCEPT -> Allowed.
        assert_eq!(
            evaluate_linux_firewall_state(ufw_on, default_accept, None, false, 53434, 59898),
            LinuxFirewallInboundStatus::Allowed
        );

        // UFW off + firewalld running -> FirewalldActive.
        assert_eq!(
            evaluate_linux_firewall_state(ufw_off, None, None, true, 53434, 59898),
            LinuxFirewallInboundStatus::FirewalldActive
        );
    }

    #[test]
    fn linux_capture_env_evaluator_detects_missing_ffmpeg_display_and_wayland() {
        let ok = evaluate_linux_capture_env(true, Some(":0"), Some("x11"), None);
        assert!(ok.checked);
        assert!(ok.ffmpeg_available);
        assert!(!ok.display_missing);
        assert!(!ok.is_wayland);

        let missing = evaluate_linux_capture_env(false, Some("  "), None, None);
        assert!(!missing.ffmpeg_available);
        assert!(missing.display_missing);
        assert!(!missing.is_wayland);

        let wl1 = evaluate_linux_capture_env(true, Some(":0"), Some("wayland"), None);
        assert!(wl1.is_wayland);
        let wl2 = evaluate_linux_capture_env(true, Some(":0"), Some("x11"), Some("wayland-0"));
        assert!(wl2.is_wayland);
    }
}
