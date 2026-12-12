//! Lock-free, zero-dependency Prometheus metrics exposition (`text/plain; version=0.0.4`).
//!
//! Design invariants:
//! - **Constant memory (~1 KB)**: fixed-size `static` `AtomicHistogram` buckets (`AtomicU64`),
//!   zero heap allocation and zero locks on video/network hot paths (~10 ns/frame).
//! - **Zero background overhead**: OS process stats (RSS / open FDs / threads) are read lazily
//!   only when `GET /metrics` is scraped, preserving zero-wakeup idle standby.
//! - **Zero PII & bounded cardinality**: labels are strictly static enums (`kind`, `channel`,
//!   `transport`, `reason`) — never device names, IPs, tokens, fingerprints, or paths.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// Fixed-bucket lock-free Prometheus histogram backed by `AtomicU64` counters.
pub struct AtomicHistogram<const N: usize> {
    bounds: [f64; N],
    scale: f64,
    buckets: [AtomicU64; N],
    overflow: AtomicU64,
    count: AtomicU64,
    sum_scaled: AtomicU64,
}

impl<const N: usize> AtomicHistogram<N> {
    pub const fn new(bounds: [f64; N], scale: f64) -> Self {
        #[allow(clippy::declare_interior_mutable_const)]
        const ZERO: AtomicU64 = AtomicU64::new(0);
        Self {
            bounds,
            scale,
            buckets: [ZERO; N],
            overflow: AtomicU64::new(0),
            count: AtomicU64::new(0),
            sum_scaled: AtomicU64::new(0),
        }
    }

    /// Observe a non-negative sample in lock-free O(N) (~10 ns for N <= 10).
    #[inline]
    pub fn observe(&self, value: f64) {
        if !value.is_finite() || value < 0.0 {
            return;
        }
        let mut placed = false;
        for (i, &upper) in self.bounds.iter().enumerate() {
            if value <= upper {
                self.buckets[i].fetch_add(1, Ordering::Relaxed);
                placed = true;
                break;
            }
        }
        if !placed {
            self.overflow.fetch_add(1, Ordering::Relaxed);
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        let scaled = (value * self.scale).round().clamp(0.0, u64::MAX as f64) as u64;
        self.sum_scaled.fetch_add(scaled, Ordering::Relaxed);
    }

    /// Snapshot cumulative bucket counts `(upper_bound, cumulative_count)`, total count, and sum.
    pub fn snapshot(&self) -> (Vec<(f64, u64)>, u64, f64) {
        let mut cumulative = 0u64;
        let mut out = Vec::with_capacity(N);
        for (i, &upper) in self.bounds.iter().enumerate() {
            cumulative = cumulative.saturating_add(self.buckets[i].load(Ordering::Relaxed));
            out.push((upper, cumulative));
        }
        let total_from_buckets =
            cumulative.saturating_add(self.overflow.load(Ordering::Relaxed));
        let count = self.count.load(Ordering::Relaxed).max(total_from_buckets);
        let sum = self.sum_scaled.load(Ordering::Relaxed) as f64 / self.scale;
        (out, count, sum)
    }

    fn write_series(&self, out: &mut String, metric: &str, extra_labels: Option<&str>) {
        let (buckets, total_count, sum) = self.snapshot();
        for (upper, cum) in buckets {
            if let Some(lbl) = extra_labels {
                let _ = writeln!(out, "{metric}_bucket{{{lbl},le=\"{upper}\"}} {cum}");
            } else {
                let _ = writeln!(out, "{metric}_bucket{{le=\"{upper}\"}} {cum}");
            }
        }
        if let Some(lbl) = extra_labels {
            let _ = writeln!(out, "{metric}_bucket{{{lbl},le=\"+Inf\"}} {total_count}");
            let _ = writeln!(out, "{metric}_sum{{{lbl}}} {sum:.3}");
            let _ = writeln!(out, "{metric}_count{{{lbl}}} {total_count}");
        } else {
            let _ = writeln!(out, "{metric}_bucket{{le=\"+Inf\"}} {total_count}");
            let _ = writeln!(out, "{metric}_sum {sum:.3}");
            let _ = writeln!(out, "{metric}_count {total_count}");
        }
    }
}

// ==================== Global Static Lock-Free Histograms (~800 Bytes Total) ====================

static HIST_ACK_RTT_MS: AtomicHistogram<10> = AtomicHistogram::new(
    [5.0, 10.0, 20.0, 40.0, 80.0, 120.0, 200.0, 350.0, 600.0, 1000.0],
    1000.0,
);

static HIST_FRAME_INTERVAL_IPAD_MS: AtomicHistogram<9> = AtomicHistogram::new(
    [10.0, 18.0, 25.0, 36.0, 55.0, 100.0, 200.0, 500.0, 1000.0],
    1000.0,
);

static HIST_FRAME_INTERVAL_WEB_MS: AtomicHistogram<9> = AtomicHistogram::new(
    [10.0, 18.0, 25.0, 36.0, 55.0, 100.0, 200.0, 500.0, 1000.0],
    1000.0,
);

static HIST_FRAME_BYTES_IDR: AtomicHistogram<8> = AtomicHistogram::new(
    [
        4096.0, 16384.0, 32768.0, 65536.0, 131072.0, 262144.0, 524288.0, 1048576.0,
    ],
    1.0,
);

static HIST_FRAME_BYTES_DELTA: AtomicHistogram<8> = AtomicHistogram::new(
    [
        4096.0, 16384.0, 32768.0, 65536.0, 131072.0, 262144.0, 524288.0, 1048576.0,
    ],
    1.0,
);

static HIST_WRITE_DUR_IPAD_MS: AtomicHistogram<9> = AtomicHistogram::new(
    [0.5, 1.0, 2.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0],
    1000.0,
);

static HIST_WRITE_DUR_WEB_MS: AtomicHistogram<9> = AtomicHistogram::new(
    [0.5, 1.0, 2.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0],
    1000.0,
);

static HIST_MAIN_RUNLOOP_TICK_MS: AtomicHistogram<8> = AtomicHistogram::new(
    [1.0, 5.0, 15.0, 50.0, 150.0, 500.0, 1000.0, 2000.0],
    1000.0,
);

static FRAMES_SENT_IPAD_TOTAL: AtomicU64 = AtomicU64::new(0);
static FRAMES_SENT_WEB_TOTAL: AtomicU64 = AtomicU64::new(0);
static FRAMES_DROPPED_IPAD_TOTAL: AtomicU64 = AtomicU64::new(0);
static MUX_CACHE_HITS_TOTAL: AtomicU64 = AtomicU64::new(0);
static MUX_CACHE_MISSES_TOTAL: AtomicU64 = AtomicU64::new(0);

const BROWSER_FAULT_KINDS: [&str; 8] = [
    "mse_error",
    "mse_stall",
    "quota_exceeded",
    "tab_crash",
    "pip_black_frame",
    "ws_drop",
    "js_error",
    "other",
];
#[allow(clippy::declare_interior_mutable_const)]
const ZERO_U64: AtomicU64 = AtomicU64::new(0);
static BROWSER_FAULTS_TOTAL: [AtomicU64; 8] = [ZERO_U64; 8];

const DIAG_OVERALL_STATUSES: [&str; 4] = ["ok", "info", "warn", "error"];
static DIAG_RUNS_TOTAL: [AtomicU64; 4] = [ZERO_U64; 4];

const DIAG_NODE_IDS: [&str; 14] = [
    "permissions",
    "config_lifecycle",
    "auth_lock",
    "virtual_display",
    "window_share",
    "capture_macos",
    "capture_ffmpeg",
    "usb_transport",
    "wifi_transport",
    "web_stream",
    "p2p_relay",
    "browser_player",
    "input_gestures",
    "opendisplay_transport",
];
static DIAG_ROOT_CAUSES_TOTAL: [AtomicU64; 14] = [ZERO_U64; 14];

const DIAG_TUNING_CATEGORIES: [&str; 6] = [
    "resolution_mismatch",
    "client_decode_slow",
    "network_congestion",
    "browser_decode_pressure",
    "wifi_send_timeout",
    "other",
];
static DIAG_TUNING_TOTAL: [AtomicU64; 6] = [ZERO_U64; 6];
static DIAG_TUNING_APPLIED_TOTAL: [AtomicU64; 6] = [ZERO_U64; 6];
static DIAG_TUNING_UNDONE_TOTAL: [AtomicU64; 6] = [ZERO_U64; 6];

// ==================== Lock-Free USB / usbmuxd Metrics ====================
static USB_USBMUXD_UP: AtomicBool = AtomicBool::new(false);
static USB_ATTACHED_DEVICES: AtomicU64 = AtomicU64::new(0);
static USB_USBMUXD_RECONNECTS_TOTAL: AtomicU64 = AtomicU64::new(0);

const USB_DEVICE_EVENTS: [&str; 2] = ["attached", "detached"];
static USB_DEVICE_EVENTS_TOTAL: [AtomicU64; 2] = [ZERO_U64; 2];

const USB_CONNECT_OUTCOMES: [&str; 3] = ["ok", "refused", "io_error"];
static USB_CONNECT_ATTEMPTS_TOTAL: [AtomicU64; 3] = [ZERO_U64; 3];

const USB_DISCONNECT_REASONS: [&str; 5] = [
    "eof",
    "read_error",
    "write_error",
    "preauth_timeout",
    "detached",
];
static USB_DISCONNECTS_TOTAL: [AtomicU64; 5] = [ZERO_U64; 5];

/// Lock-free snapshot of USB / usbmuxd health and lifecycle counters (used by `/metrics` & self-check).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UsbMetricsSnapshot {
    pub usbmuxd_up: bool,
    pub attached_devices: u64,
    pub usbmuxd_reconnects_total: u64,
    pub attached_events_total: u64,
    pub detached_events_total: u64,
    pub connect_ok_total: u64,
    pub connect_refused_total: u64,
    pub connect_io_error_total: u64,
    pub disconnect_eof_total: u64,
    pub disconnect_read_error_total: u64,
    pub disconnect_write_error_total: u64,
    pub disconnect_preauth_timeout_total: u64,
    pub disconnect_detached_total: u64,
}

#[inline]
pub fn set_usb_usbmuxd_up(up: bool) {
    USB_USBMUXD_UP.store(up, Ordering::Relaxed);
}

#[inline]
pub fn set_usb_attached_devices(count: usize) {
    USB_ATTACHED_DEVICES.store(count as u64, Ordering::Relaxed);
}

#[inline]
pub fn inc_usb_usbmuxd_reconnect() {
    USB_USBMUXD_RECONNECTS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn inc_usb_device_event(event: &str) {
    if let Some(idx) = USB_DEVICE_EVENTS.iter().position(|&e| e == event) {
        USB_DEVICE_EVENTS_TOTAL[idx].fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub fn inc_usb_connect_attempt(outcome: &str) {
    if let Some(idx) = USB_CONNECT_OUTCOMES.iter().position(|&o| o == outcome) {
        USB_CONNECT_ATTEMPTS_TOTAL[idx].fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub fn inc_usb_disconnect(reason: &str) {
    if let Some(idx) = USB_DISCONNECT_REASONS.iter().position(|&r| r == reason) {
        USB_DISCONNECTS_TOTAL[idx].fetch_add(1, Ordering::Relaxed);
    }
}

pub fn usb_metrics_snapshot() -> UsbMetricsSnapshot {
    UsbMetricsSnapshot {
        usbmuxd_up: USB_USBMUXD_UP.load(Ordering::Relaxed),
        attached_devices: USB_ATTACHED_DEVICES.load(Ordering::Relaxed),
        usbmuxd_reconnects_total: USB_USBMUXD_RECONNECTS_TOTAL.load(Ordering::Relaxed),
        attached_events_total: USB_DEVICE_EVENTS_TOTAL[0].load(Ordering::Relaxed),
        detached_events_total: USB_DEVICE_EVENTS_TOTAL[1].load(Ordering::Relaxed),
        connect_ok_total: USB_CONNECT_ATTEMPTS_TOTAL[0].load(Ordering::Relaxed),
        connect_refused_total: USB_CONNECT_ATTEMPTS_TOTAL[1].load(Ordering::Relaxed),
        connect_io_error_total: USB_CONNECT_ATTEMPTS_TOTAL[2].load(Ordering::Relaxed),
        disconnect_eof_total: USB_DISCONNECTS_TOTAL[0].load(Ordering::Relaxed),
        disconnect_read_error_total: USB_DISCONNECTS_TOTAL[1].load(Ordering::Relaxed),
        disconnect_write_error_total: USB_DISCONNECTS_TOTAL[2].load(Ordering::Relaxed),
        disconnect_preauth_timeout_total: USB_DISCONNECTS_TOTAL[3].load(Ordering::Relaxed),
        disconnect_detached_total: USB_DISCONNECTS_TOTAL[4].load(Ordering::Relaxed),
    }
}

// ==================== Lock-Free OpenDisplay (pv 3) Metrics ====================
static OD_DISCOVERED_DEVICES: AtomicU64 = AtomicU64::new(0);
const OD_DIAL_OUTCOMES: [&str; 4] = ["ok", "refused", "timeout", "io_error"];
static OD_DIAL_ATTEMPTS_TOTAL: [AtomicU64; 4] = [ZERO_U64; 4];

const OD_DISCONNECT_REASONS: [&str; 6] = [
    "closing",
    "sleeping",
    "silence_timeout",
    "protocol_error",
    "io_error",
    "user",
];
static OD_DISCONNECTS_TOTAL: [AtomicU64; 6] = [ZERO_U64; 6];

const OD_CODECS: [&str; 2] = ["h264", "hevc"];
static OD_FRAMES_SENT_TOTAL: [AtomicU64; 2] = [ZERO_U64; 2];
static OD_KEYFRAMES_SENT_TOTAL: AtomicU64 = AtomicU64::new(0);
static OD_HEVC_FALLBACKS_TOTAL: AtomicU64 = AtomicU64::new(0);

const OD_UDP_CURSOR_STATES: [&str; 2] = ["probing", "confirmed"];
static OD_UDP_CURSOR_PACKETS_TOTAL: [AtomicU64; 2] = [ZERO_U64; 2];
static OD_UDP_CURSOR_FALLBACKS_TOTAL: AtomicU64 = AtomicU64::new(0);
static OD_PENCIL_EVENTS_TOTAL: AtomicU64 = AtomicU64::new(0);
static HIST_OD_PING_RTT_MS: AtomicHistogram<9> = AtomicHistogram::new(
    [2.0, 5.0, 10.0, 20.0, 40.0, 80.0, 150.0, 300.0, 1000.0],
    1000.0,
);

/// Lock-free snapshot of OpenDisplay transport, codec, and UDP cursor counters.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OpenDisplayMetricsSnapshot {
    pub discovered_devices: u64,
    pub dial_ok_total: u64,
    pub dial_refused_total: u64,
    pub dial_timeout_total: u64,
    pub dial_io_error_total: u64,
    pub disconnect_closing_total: u64,
    pub disconnect_sleeping_total: u64,
    pub disconnect_silence_timeout_total: u64,
    pub disconnect_protocol_error_total: u64,
    pub disconnect_io_error_total: u64,
    pub disconnect_user_total: u64,
    pub frames_sent_h264_total: u64,
    pub frames_sent_hevc_total: u64,
    pub keyframes_sent_total: u64,
    pub hevc_fallbacks_total: u64,
    pub udp_cursor_packets_probing_total: u64,
    pub udp_cursor_packets_confirmed_total: u64,
    pub udp_cursor_fallbacks_total: u64,
    pub pencil_events_total: u64,
}

#[inline]
pub fn set_opendisplay_discovered_devices(count: usize) {
    OD_DISCOVERED_DEVICES.store(count as u64, Ordering::Relaxed);
}

#[inline]
pub fn inc_opendisplay_dial_attempt(outcome: &str) {
    if let Some(idx) = OD_DIAL_OUTCOMES.iter().position(|&o| o == outcome) {
        OD_DIAL_ATTEMPTS_TOTAL[idx].fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub fn inc_opendisplay_disconnect(reason: &str) {
    if let Some(idx) = OD_DISCONNECT_REASONS.iter().position(|&r| r == reason) {
        OD_DISCONNECTS_TOTAL[idx].fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub fn inc_opendisplay_frame_sent(codec: crate::protocol::VideoCodec, is_keyframe: bool) {
    let idx = match codec {
        crate::protocol::VideoCodec::H264 => 0,
        crate::protocol::VideoCodec::Hevc => 1,
    };
    OD_FRAMES_SENT_TOTAL[idx].fetch_add(1, Ordering::Relaxed);
    if is_keyframe {
        OD_KEYFRAMES_SENT_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub fn inc_opendisplay_hevc_fallback() {
    OD_HEVC_FALLBACKS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn inc_opendisplay_udp_cursor_packet(confirmed: bool) {
    let idx = if confirmed { 1 } else { 0 };
    OD_UDP_CURSOR_PACKETS_TOTAL[idx].fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn inc_opendisplay_udp_cursor_fallback() {
    OD_UDP_CURSOR_FALLBACKS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn inc_opendisplay_pencil_event() {
    OD_PENCIL_EVENTS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn observe_opendisplay_ping_rtt_ms(rtt_ms: f64) {
    HIST_OD_PING_RTT_MS.observe(rtt_ms);
}

pub fn opendisplay_metrics_snapshot() -> OpenDisplayMetricsSnapshot {
    OpenDisplayMetricsSnapshot {
        discovered_devices: OD_DISCOVERED_DEVICES.load(Ordering::Relaxed),
        dial_ok_total: OD_DIAL_ATTEMPTS_TOTAL[0].load(Ordering::Relaxed),
        dial_refused_total: OD_DIAL_ATTEMPTS_TOTAL[1].load(Ordering::Relaxed),
        dial_timeout_total: OD_DIAL_ATTEMPTS_TOTAL[2].load(Ordering::Relaxed),
        dial_io_error_total: OD_DIAL_ATTEMPTS_TOTAL[3].load(Ordering::Relaxed),
        disconnect_closing_total: OD_DISCONNECTS_TOTAL[0].load(Ordering::Relaxed),
        disconnect_sleeping_total: OD_DISCONNECTS_TOTAL[1].load(Ordering::Relaxed),
        disconnect_silence_timeout_total: OD_DISCONNECTS_TOTAL[2].load(Ordering::Relaxed),
        disconnect_protocol_error_total: OD_DISCONNECTS_TOTAL[3].load(Ordering::Relaxed),
        disconnect_io_error_total: OD_DISCONNECTS_TOTAL[4].load(Ordering::Relaxed),
        disconnect_user_total: OD_DISCONNECTS_TOTAL[5].load(Ordering::Relaxed),
        frames_sent_h264_total: OD_FRAMES_SENT_TOTAL[0].load(Ordering::Relaxed),
        frames_sent_hevc_total: OD_FRAMES_SENT_TOTAL[1].load(Ordering::Relaxed),
        keyframes_sent_total: OD_KEYFRAMES_SENT_TOTAL.load(Ordering::Relaxed),
        hevc_fallbacks_total: OD_HEVC_FALLBACKS_TOTAL.load(Ordering::Relaxed),
        udp_cursor_packets_probing_total: OD_UDP_CURSOR_PACKETS_TOTAL[0].load(Ordering::Relaxed),
        udp_cursor_packets_confirmed_total: OD_UDP_CURSOR_PACKETS_TOTAL[1].load(Ordering::Relaxed),
        udp_cursor_fallbacks_total: OD_UDP_CURSOR_FALLBACKS_TOTAL.load(Ordering::Relaxed),
        pencil_events_total: OD_PENCIL_EVENTS_TOTAL.load(Ordering::Relaxed),
    }
}

/// Hard upper bound on distinct local `listen_ip` label values tracked in auth metrics so
/// Prometheus cardinality remains strictly bounded even on hosts with many virtual NICs.
const MAX_AUTH_LISTEN_IPS: usize = 16;

#[derive(Default)]
struct AuthMetricsStore {
    known_listen_ips: BTreeSet<String>,
    attempts: BTreeMap<(String, &'static str, &'static str, &'static str), u64>,
    invalid_cookies: BTreeMap<(String, &'static str), u64>,
}

static AUTH_METRICS: OnceLock<Mutex<AuthMetricsStore>> = OnceLock::new();

fn auth_metrics_store() -> &'static Mutex<AuthMetricsStore> {
    AUTH_METRICS.get_or_init(|| Mutex::new(AuthMetricsStore::default()))
}

/// Normalize local listening IP for Prometheus label formatting (unwraps IPv4-mapped IPv6
/// such as `::ffff:127.0.0.1` -> `127.0.0.1`).
pub fn canonical_listen_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
        IpAddr::V4(v4) => v4.to_string(),
    }
}

fn bound_listen_ip(store: &mut AuthMetricsStore, ip: IpAddr) -> String {
    let label = canonical_listen_ip(ip);
    if store.known_listen_ips.contains(&label) {
        return label;
    }
    if store.known_listen_ips.len() < MAX_AUTH_LISTEN_IPS {
        store.known_listen_ips.insert(label.clone());
        label
    } else {
        "other".to_string()
    }
}

/// Increment process-lifetime monotonic authentication attempt counter segmented by host
/// `listen_ip`, `scope` (`"admin" | "viewer"`), `entry` (`"login" | "query_token" | "ws_token"`),
/// and `outcome` (`"success" | "invalid_token" | "rate_limited"`).
pub fn inc_auth_attempt(listen_ip: IpAddr, scope: &str, entry: &str, outcome: &str) {
    let norm_scope: &'static str = match scope {
        "admin" => "admin",
        "viewer" => "viewer",
        _ => return,
    };
    let norm_entry: &'static str = match entry {
        "login" => "login",
        "query_token" => "query_token",
        "ws_token" => "ws_token",
        _ => return,
    };
    let norm_outcome: &'static str = match outcome {
        "success" => "success",
        "invalid_token" => "invalid_token",
        "rate_limited" => "rate_limited",
        _ => return,
    };
    if let Ok(mut store) = auth_metrics_store().lock() {
        let ip_lbl = bound_listen_ip(&mut store, listen_ip);
        *store
            .attempts
            .entry((ip_lbl, norm_scope, norm_entry, norm_outcome))
            .or_insert(0) += 1;
    }
}

/// Increment process-lifetime monotonic counter for rejected (tampered / expired / revoked)
/// session cookies segmented by host `listen_ip` and `scope` (`"admin" | "viewer"`).
pub fn inc_auth_invalid_cookie(listen_ip: IpAddr, scope: &str) {
    let norm_scope: &'static str = match scope {
        "admin" => "admin",
        "viewer" => "viewer",
        _ => return,
    };
    if let Ok(mut store) = auth_metrics_store().lock() {
        let ip_lbl = bound_listen_ip(&mut store, listen_ip);
        *store.invalid_cookies.entry((ip_lbl, norm_scope)).or_insert(0) += 1;
    }
}

/// Increment process-lifetime monotonic sent-frame counter (`channel`: `"ipad"` or `"web"`).
#[inline]
pub fn inc_frames_sent(channel: &str) {
    if channel == "web" {
        FRAMES_SENT_WEB_TOTAL.fetch_add(1, Ordering::Relaxed);
    } else {
        FRAMES_SENT_IPAD_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
}

/// Increment process-lifetime monotonic dropped-frame counter (`channel`: `"ipad"`).
#[inline]
pub fn inc_frames_dropped(channel: &str, count: u64) {
    if count == 0 {
        return;
    }
    if channel != "web" {
        FRAMES_DROPPED_IPAD_TOTAL.fetch_add(count, Ordering::Relaxed);
    }
}

/// Increment process-lifetime monotonic shared-fMP4 mux cache hit counter.
#[inline]
pub fn inc_mux_cache_hit() {
    MUX_CACHE_HITS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

/// Increment process-lifetime monotonic shared-fMP4 mux cache miss counter.
#[inline]
pub fn inc_mux_cache_miss() {
    MUX_CACHE_MISSES_TOTAL.fetch_add(1, Ordering::Relaxed);
}

/// Increment process-lifetime monotonic browser fault counter using bounded static labels.
pub fn inc_browser_fault(raw_event: &str) {
    let idx = match raw_event {
        "mse_error" | "sb_error" | "sourcebuffer_error" | "video_error" => 0,
        "mse_stall" => 1,
        "quota_exceeded" => 2,
        "tab_crash" => 3,
        "pip_black_frame" => 4,
        "ws_drop" | "ws_error" | "ws_close_unexpected" => 5,
        "js_error" | "unhandledrejection" => 6,
        _ => 7,
    };
    BROWSER_FAULTS_TOTAL[idx].fetch_add(1, Ordering::Relaxed);
}

/// Record self-check outcome, root-cause subsystem modules, and quantitative tuning categories.
pub fn record_diagnostics_report(report: &crate::diagnostics::DiagnosticReport) {
    let overall_idx = match report.overall_status {
        crate::diagnostics::Severity::Ok => 0,
        crate::diagnostics::Severity::Info => 1,
        crate::diagnostics::Severity::Warn => 2,
        crate::diagnostics::Severity::Error => 3,
    };
    DIAG_RUNS_TOTAL[overall_idx].fetch_add(1, Ordering::Relaxed);

    for rc in &report.root_cause_ids {
        if let Some(pos) = DIAG_NODE_IDS.iter().position(|&id| id == rc.as_str()) {
            DIAG_ROOT_CAUSES_TOTAL[pos].fetch_add(1, Ordering::Relaxed);
        }
    }
    for rec in &report.recommended_tuning {
        let pos = DIAG_TUNING_CATEGORIES
            .iter()
            .position(|&cat| cat == rec.category.as_str())
            .unwrap_or(DIAG_TUNING_CATEGORIES.len() - 1);
        DIAG_TUNING_TOTAL[pos].fetch_add(1, Ordering::Relaxed);
    }
}

/// Record whether the user applied or reverted (undid) a self-check tuning recommendation.
pub fn inc_diagnostics_tuning_action(category: &str, action: &str) {
    let pos = DIAG_TUNING_CATEGORIES
        .iter()
        .position(|&cat| cat == category)
        .unwrap_or(DIAG_TUNING_CATEGORIES.len() - 1);
    match action {
        "apply" => {
            DIAG_TUNING_APPLIED_TOTAL[pos].fetch_add(1, Ordering::Relaxed);
        }
        "undo" => {
            DIAG_TUNING_UNDONE_TOTAL[pos].fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
}

/// Observe a single iPad frame-to-ACK RTT sample (milliseconds).
#[inline]
pub fn observe_ack_rtt_ms(rtt_ms: f64) {
    HIST_ACK_RTT_MS.observe(rtt_ms);
}

/// Observe inter-frame delivery interval for iPad/Web streams (milliseconds).
/// Ignores gaps > 2000ms (idle/static screen pauses) so jank distribution reflects active motion.
#[inline]
pub fn observe_frame_interval(channel: &str, interval: Duration) {
    let ms = interval.as_secs_f64() * 1000.0;
    if ms > 2000.0 {
        return;
    }
    if channel == "web" {
        HIST_FRAME_INTERVAL_WEB_MS.observe(ms);
    } else {
        HIST_FRAME_INTERVAL_IPAD_MS.observe(ms);
    }
}

/// Observe encoded H.264 frame payload size (bytes), split by IDR keyframe vs delta P-frame.
#[inline]
pub fn observe_frame_bytes(is_keyframe: bool, bytes: usize) {
    if is_keyframe {
        HIST_FRAME_BYTES_IDR.observe(bytes as f64);
    } else {
        HIST_FRAME_BYTES_DELTA.observe(bytes as f64);
    }
}

/// Observe socket / WebSocket frame write latency (milliseconds).
#[inline]
pub fn observe_frame_write_duration(channel: &str, elapsed: Duration) {
    let ms = elapsed.as_secs_f64() * 1000.0;
    if channel == "web" {
        HIST_WRITE_DUR_WEB_MS.observe(ms);
    } else {
        HIST_WRITE_DUR_IPAD_MS.observe(ms);
    }
}

/// Observe main-thread RunLoop pump duration (milliseconds).
#[inline]
pub fn observe_main_runloop_tick(elapsed: Duration) {
    HIST_MAIN_RUNLOOP_TICK_MS.observe(elapsed.as_secs_f64() * 1000.0);
}

// ==================== Lazy On-Scrape OS Process Metrics (Zero Background Threads) ====================

#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessResourceSnapshot {
    pub rss_bytes: Option<u64>,
    pub open_fds: Option<u64>,
    pub threads: Option<u64>,
}

pub fn sample_process_resources() -> ProcessResourceSnapshot {
    #[cfg(target_os = "linux")]
    {
        let mut snap = ProcessResourceSnapshot::default();
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                    {
                        snap.rss_bytes = Some(kb.saturating_mul(1024));
                    }
                } else if let Some(rest) = line.strip_prefix("Threads:") {
                    if let Some(th) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                    {
                        snap.threads = Some(th);
                    }
                }
            }
        }
        if let Ok(rd) = std::fs::read_dir("/proc/self/fd") {
            snap.open_fds = Some(rd.count() as u64);
        }
        snap
    }
    #[cfg(target_os = "macos")]
    {
        let mut snap = ProcessResourceSnapshot::default();
        let (rss, threads) = crate::platform::macos::sample_process_resources();
        snap.rss_bytes = rss;
        snap.threads = threads;
        if let Ok(rd) = std::fs::read_dir("/dev/fd") {
            snap.open_fds = Some(rd.count() as u64);
        }
        snap
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        ProcessResourceSnapshot::default()
    }
}

// ==================== Point-in-Time Snapshot Input & Prometheus Text Renderer ====================

#[derive(Debug, Default, Clone)]
pub struct MetricsRuntimeSnapshot {
    pub uptime_secs: u64,
    pub usb_enabled: bool,
    pub opendisplay_enabled: bool,
    pub opendisplay_sessions_wifi: usize,
    pub opendisplay_sessions_usb: usize,
    pub ipad_sessions_usb: usize,
    pub ipad_sessions_wifi: usize,
    pub web_viewers: usize,
    pub virtual_displays: usize,
    pub host_locked: bool,
    pub low_power: bool,
    pub capture_error_active: bool,
    pub has_crash_record: bool,
    pub min_actual_fps: Option<f32>,
    pub max_rtt_ms: Option<u32>,
    pub max_in_flight: u32,
    pub max_abr_tier: u32,
    pub p2p_fallback_viewers: usize,
    pub input_dropped_no_permission: u64,
    pub input_dropped_view_only: u64,
    pub input_decode_errors: u64,
    pub browser_fault_events: usize,
    /// Current number of peer IPs actively blocked by 429 login rate limiting, grouped by `(listen_ip, scope)`.
    pub auth_rate_limited_ips: Vec<(String, &'static str, usize)>,
    pub process: ProcessResourceSnapshot,
}

/// Render all gauges, counters, and lock-free histograms in Prometheus `0.0.4` text format.
pub fn render_prometheus(snap: &MetricsRuntimeSnapshot) -> String {
    let mut out = String::with_capacity(4096);

    // 1. Build / uptime & OS process gauges
    let _ = writeln!(out, "# HELP idis_uptime_seconds Process uptime in seconds.");
    let _ = writeln!(out, "# TYPE idis_uptime_seconds gauge");
    let _ = writeln!(out, "idis_uptime_seconds {}", snap.uptime_secs);

    if let Some(rss) = snap.process.rss_bytes {
        let _ = writeln!(
            out,
            "# HELP idis_process_resident_memory_bytes Resident memory size in bytes."
        );
        let _ = writeln!(out, "# TYPE idis_process_resident_memory_bytes gauge");
        let _ = writeln!(out, "idis_process_resident_memory_bytes {rss}");
    }
    if let Some(fds) = snap.process.open_fds {
        let _ = writeln!(
            out,
            "# HELP idis_process_open_fds Number of open file descriptors."
        );
        let _ = writeln!(out, "# TYPE idis_process_open_fds gauge");
        let _ = writeln!(out, "idis_process_open_fds {fds}");
    }
    if let Some(th) = snap.process.threads {
        let _ = writeln!(out, "# HELP idis_process_threads Number of OS threads.");
        let _ = writeln!(out, "# TYPE idis_process_threads gauge");
        let _ = writeln!(out, "idis_process_threads {th}");
    }

    // 2. Active sessions, viewers, virtual displays & host state
    let _ = writeln!(
        out,
        "# HELP idis_ipad_sessions Active authorized iPad sessions by transport."
    );
    let _ = writeln!(out, "# TYPE idis_ipad_sessions gauge");
    let _ = writeln!(
        out,
        "idis_ipad_sessions{{transport=\"usb\"}} {}",
        snap.ipad_sessions_usb
    );
    let _ = writeln!(
        out,
        "idis_ipad_sessions{{transport=\"wifi\"}} {}",
        snap.ipad_sessions_wifi
    );

    let _ = writeln!(out, "# HELP idis_web_viewers Active Web secondary-screen viewers.");
    let _ = writeln!(out, "# TYPE idis_web_viewers gauge");
    let _ = writeln!(out, "idis_web_viewers {}", snap.web_viewers);

    let _ = writeln!(out, "# HELP idis_virtual_displays Active virtual displays.");
    let _ = writeln!(out, "# TYPE idis_virtual_displays gauge");
    let _ = writeln!(out, "idis_virtual_displays {}", snap.virtual_displays);

    let _ = writeln!(out, "# HELP idis_host_locked Whether host screen is locked (1=locked).");
    let _ = writeln!(out, "# TYPE idis_host_locked gauge");
    let _ = writeln!(out, "idis_host_locked {}", u8::from(snap.host_locked));

    let _ = writeln!(out, "# HELP idis_low_power_enabled Whether low-power mode is active.");
    let _ = writeln!(out, "# TYPE idis_low_power_enabled gauge");
    let _ = writeln!(out, "idis_low_power_enabled {}", u8::from(snap.low_power));

    let _ = writeln!(
        out,
        "# HELP idis_capture_error_active Whether host capture currently reports an error."
    );
    let _ = writeln!(out, "# TYPE idis_capture_error_active gauge");
    let _ = writeln!(
        out,
        "idis_capture_error_active {}",
        u8::from(snap.capture_error_active)
    );

    let _ = writeln!(
        out,
        "# HELP idis_has_crash_record Whether an undismissed crash report is present."
    );
    let _ = writeln!(out, "# TYPE idis_has_crash_record gauge");
    let _ = writeln!(
        out,
        "idis_has_crash_record {}",
        u8::from(snap.has_crash_record)
    );

    // 3. Stream quality counters (strictly process-lifetime monotonic) & gauges
    let _ = writeln!(
        out,
        "# HELP idis_frames_sent_total Process-lifetime monotonic total frames sent by channel."
    );
    let _ = writeln!(out, "# TYPE idis_frames_sent_total counter");
    let _ = writeln!(
        out,
        "idis_frames_sent_total{{channel=\"ipad\"}} {}",
        FRAMES_SENT_IPAD_TOTAL.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "idis_frames_sent_total{{channel=\"web\"}} {}",
        FRAMES_SENT_WEB_TOTAL.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP idis_frames_dropped_total Process-lifetime monotonic total frames dropped by channel."
    );
    let _ = writeln!(out, "# TYPE idis_frames_dropped_total counter");
    let _ = writeln!(
        out,
        "idis_frames_dropped_total{{channel=\"ipad\"}} {}",
        FRAMES_DROPPED_IPAD_TOTAL.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP idis_session_min_actual_fps Minimum observed FPS across active iPad sessions."
    );
    let _ = writeln!(out, "# TYPE idis_session_min_actual_fps gauge");
    let _ = writeln!(
        out,
        "idis_session_min_actual_fps {:.2}",
        snap.min_actual_fps.unwrap_or(0.0)
    );

    let _ = writeln!(
        out,
        "# HELP idis_session_max_rtt_ms Maximum EWMA RTT across active iPad sessions."
    );
    let _ = writeln!(out, "# TYPE idis_session_max_rtt_ms gauge");
    let _ = writeln!(out, "idis_session_max_rtt_ms {}", snap.max_rtt_ms.unwrap_or(0));

    let _ = writeln!(
        out,
        "# HELP idis_session_max_in_flight Maximum in-flight frames across active sessions."
    );
    let _ = writeln!(out, "# TYPE idis_session_max_in_flight gauge");
    let _ = writeln!(out, "idis_session_max_in_flight {}", snap.max_in_flight);

    let _ = writeln!(
        out,
        "# HELP idis_session_max_abr_tier Highest active ABR downgrade tier (0=native, 4=max downgrade)."
    );
    let _ = writeln!(out, "# TYPE idis_session_max_abr_tier gauge");
    let _ = writeln!(out, "idis_session_max_abr_tier {}", snap.max_abr_tier);

    // 4. P2P, mux cache, input & browser fault counters
    let _ = writeln!(
        out,
        "# HELP idis_p2p_fallback_viewers Viewers that fell back from WebRTC P2P to direct WS."
    );
    let _ = writeln!(out, "# TYPE idis_p2p_fallback_viewers gauge");
    let _ = writeln!(out, "idis_p2p_fallback_viewers {}", snap.p2p_fallback_viewers);

    let _ = writeln!(
        out,
        "# HELP idis_mux_cache_hits_total Process-lifetime monotonic shared fMP4 mux cache hits."
    );
    let _ = writeln!(out, "# TYPE idis_mux_cache_hits_total counter");
    let _ = writeln!(
        out,
        "idis_mux_cache_hits_total {}",
        MUX_CACHE_HITS_TOTAL.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP idis_mux_cache_misses_total Process-lifetime monotonic shared fMP4 mux cache misses."
    );
    let _ = writeln!(out, "# TYPE idis_mux_cache_misses_total counter");
    let _ = writeln!(
        out,
        "idis_mux_cache_misses_total {}",
        MUX_CACHE_MISSES_TOTAL.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP idis_input_dropped_total Dropped remote input events by reason."
    );
    let _ = writeln!(out, "# TYPE idis_input_dropped_total counter");
    let _ = writeln!(
        out,
        "idis_input_dropped_total{{reason=\"no_permission\"}} {}",
        snap.input_dropped_no_permission
    );
    let _ = writeln!(
        out,
        "idis_input_dropped_total{{reason=\"view_only\"}} {}",
        snap.input_dropped_view_only
    );

    let _ = writeln!(
        out,
        "# HELP idis_input_decode_errors_total Remote input decode failures."
    );
    let _ = writeln!(out, "# TYPE idis_input_decode_errors_total counter");
    let _ = writeln!(
        out,
        "idis_input_decode_errors_total {}",
        snap.input_decode_errors
    );

    let _ = writeln!(
        out,
        "# HELP idis_browser_fault_events_recent Critical browser faults currently in recent ring."
    );
    let _ = writeln!(out, "# TYPE idis_browser_fault_events_recent gauge");
    let _ = writeln!(
        out,
        "idis_browser_fault_events_recent {}",
        snap.browser_fault_events
    );

    let _ = writeln!(
        out,
        "# HELP idis_browser_faults_total Process-lifetime monotonic browser faults by kind."
    );
    let _ = writeln!(out, "# TYPE idis_browser_faults_total counter");
    for (idx, kind) in BROWSER_FAULT_KINDS.iter().enumerate() {
        let _ = writeln!(
            out,
            "idis_browser_faults_total{{kind=\"{kind}\"}} {}",
            BROWSER_FAULTS_TOTAL[idx].load(Ordering::Relaxed)
        );
    }

    let _ = writeln!(
        out,
        "# HELP idis_diagnostics_runs_total Process-lifetime self-check runs by overall status."
    );
    let _ = writeln!(out, "# TYPE idis_diagnostics_runs_total counter");
    for (idx, overall) in DIAG_OVERALL_STATUSES.iter().enumerate() {
        let _ = writeln!(
            out,
            "idis_diagnostics_runs_total{{overall=\"{overall}\"}} {}",
            DIAG_RUNS_TOTAL[idx].load(Ordering::Relaxed)
        );
    }

    let _ = writeln!(
        out,
        "# HELP idis_diagnostics_root_causes_total Process-lifetime self-check root-cause hits by subsystem node."
    );
    let _ = writeln!(out, "# TYPE idis_diagnostics_root_causes_total counter");
    for (idx, node) in DIAG_NODE_IDS.iter().enumerate() {
        let _ = writeln!(
            out,
            "idis_diagnostics_root_causes_total{{node=\"{node}\"}} {}",
            DIAG_ROOT_CAUSES_TOTAL[idx].load(Ordering::Relaxed)
        );
    }

    let _ = writeln!(
        out,
        "# HELP idis_diagnostics_tuning_recommendations_total Process-lifetime quantitative tuning recommendations by category."
    );
    let _ = writeln!(
        out,
        "# TYPE idis_diagnostics_tuning_recommendations_total counter"
    );
    for (idx, cat) in DIAG_TUNING_CATEGORIES.iter().enumerate() {
        let _ = writeln!(
            out,
            "idis_diagnostics_tuning_recommendations_total{{category=\"{cat}\"}} {}",
            DIAG_TUNING_TOTAL[idx].load(Ordering::Relaxed)
        );
    }

    let _ = writeln!(
        out,
        "# HELP idis_diagnostics_tuning_actions_total Process-lifetime user apply/undo actions on self-check tuning recommendations."
    );
    let _ = writeln!(out, "# TYPE idis_diagnostics_tuning_actions_total counter");
    for (idx, cat) in DIAG_TUNING_CATEGORIES.iter().enumerate() {
        let _ = writeln!(
            out,
            "idis_diagnostics_tuning_actions_total{{category=\"{cat}\",action=\"apply\"}} {}",
            DIAG_TUNING_APPLIED_TOTAL[idx].load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "idis_diagnostics_tuning_actions_total{{category=\"{cat}\",action=\"undo\"}} {}",
            DIAG_TUNING_UNDONE_TOTAL[idx].load(Ordering::Relaxed)
        );
    }

    // 4b. Authentication & brute-force defense counters / gauges (segmented by local host listen_ip; zero remote peer PII)
    let _ = writeln!(
        out,
        "# HELP idis_auth_attempts_total Process-lifetime authentication attempts by host listen_ip, scope, entry, and outcome."
    );
    let _ = writeln!(out, "# TYPE idis_auth_attempts_total counter");
    let auth_snapshot = auth_metrics_store()
        .lock()
        .ok()
        .map(|s| (s.attempts.clone(), s.invalid_cookies.clone()));
    if let Some((ref attempts, _)) = auth_snapshot {
        for ((listen_ip, scope, entry, outcome), count) in attempts {
            let _ = writeln!(
                out,
                "idis_auth_attempts_total{{listen_ip=\"{listen_ip}\",scope=\"{scope}\",entry=\"{entry}\",outcome=\"{outcome}\"}} {count}"
            );
        }
    }
    let _ = writeln!(
        out,
        "# HELP idis_auth_invalid_cookie_total Process-lifetime rejected (tampered/expired/revoked) session cookies by host listen_ip and scope."
    );
    let _ = writeln!(out, "# TYPE idis_auth_invalid_cookie_total counter");
    if let Some((_, ref invalid_cookies)) = auth_snapshot {
        for ((listen_ip, scope), count) in invalid_cookies {
            let _ = writeln!(
                out,
                "idis_auth_invalid_cookie_total{{listen_ip=\"{listen_ip}\",scope=\"{scope}\"}} {count}"
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP idis_auth_rate_limited_ips Number of source IPs currently blocked by 429 login rate limiting, by host listen_ip and scope."
    );
    let _ = writeln!(out, "# TYPE idis_auth_rate_limited_ips gauge");
    for (listen_ip, scope, count) in &snap.auth_rate_limited_ips {
        let _ = writeln!(
            out,
            "idis_auth_rate_limited_ips{{listen_ip=\"{listen_ip}\",scope=\"{scope}\"}} {count}"
        );
    }

    // 4c. USB / usbmuxd transport health & lifecycle metrics (zero PII, strictly bounded static labels)
    let usb = usb_metrics_snapshot();
    let _ = writeln!(
        out,
        "# HELP idis_usb_enabled Whether the USB wired iPad watcher is enabled (1=enabled, 0=--no-usb)."
    );
    let _ = writeln!(out, "# TYPE idis_usb_enabled gauge");
    let _ = writeln!(out, "idis_usb_enabled {}", u8::from(snap.usb_enabled));

    let _ = writeln!(
        out,
        "# HELP idis_usb_usbmuxd_up Whether the local usbmuxd listen stream is connected (1=up, 0=down)."
    );
    let _ = writeln!(out, "# TYPE idis_usb_usbmuxd_up gauge");
    let _ = writeln!(
        out,
        "idis_usb_usbmuxd_up {}",
        u8::from(snap.usb_enabled && usb.usbmuxd_up)
    );

    let _ = writeln!(
        out,
        "# HELP idis_usb_attached_devices Number of Apple USB devices currently attached via usbmuxd."
    );
    let _ = writeln!(out, "# TYPE idis_usb_attached_devices gauge");
    let _ = writeln!(
        out,
        "idis_usb_attached_devices {}",
        if snap.usb_enabled {
            usb.attached_devices
        } else {
            0
        }
    );

    let _ = writeln!(
        out,
        "# HELP idis_usb_usbmuxd_reconnects_total Process-lifetime usbmuxd listen-loop reconnect retries."
    );
    let _ = writeln!(out, "# TYPE idis_usb_usbmuxd_reconnects_total counter");
    let _ = writeln!(
        out,
        "idis_usb_usbmuxd_reconnects_total {}",
        usb.usbmuxd_reconnects_total
    );

    let _ = writeln!(
        out,
        "# HELP idis_usb_device_events_total Process-lifetime USB device attach/detach events."
    );
    let _ = writeln!(out, "# TYPE idis_usb_device_events_total counter");
    for (idx, event) in USB_DEVICE_EVENTS.iter().enumerate() {
        let _ = writeln!(
            out,
            "idis_usb_device_events_total{{event=\"{event}\"}} {}",
            USB_DEVICE_EVENTS_TOTAL[idx].load(Ordering::Relaxed)
        );
    }

    let _ = writeln!(
        out,
        "# HELP idis_usb_connect_attempts_total Process-lifetime USB PeerTalk port 2345 connection attempts by outcome."
    );
    let _ = writeln!(out, "# TYPE idis_usb_connect_attempts_total counter");
    for (idx, outcome) in USB_CONNECT_OUTCOMES.iter().enumerate() {
        let _ = writeln!(
            out,
            "idis_usb_connect_attempts_total{{outcome=\"{outcome}\"}} {}",
            USB_CONNECT_ATTEMPTS_TOTAL[idx].load(Ordering::Relaxed)
        );
    }

    let _ = writeln!(
        out,
        "# HELP idis_usb_disconnects_total Process-lifetime USB PeerTalk session disconnects by reason."
    );
    let _ = writeln!(out, "# TYPE idis_usb_disconnects_total counter");
    for (idx, reason) in USB_DISCONNECT_REASONS.iter().enumerate() {
        let _ = writeln!(
            out,
            "idis_usb_disconnects_total{{reason=\"{reason}\"}} {}",
            USB_DISCONNECTS_TOTAL[idx].load(Ordering::Relaxed)
        );
    }

    // 4d. OpenDisplay (pv 3) transport, codec & UDP cursor metrics (zero PII, bounded labels)
    let od = opendisplay_metrics_snapshot();
    let _ = writeln!(
        out,
        "# HELP idis_opendisplay_enabled Whether OpenDisplay receiver compatibility mode is enabled (1=enabled, 0=disabled)."
    );
    let _ = writeln!(out, "# TYPE idis_opendisplay_enabled gauge");
    let _ = writeln!(
        out,
        "idis_opendisplay_enabled {}",
        u8::from(snap.opendisplay_enabled)
    );

    let _ = writeln!(
        out,
        "# HELP idis_opendisplay_discovered_devices Currently discovered OpenDisplay LAN receivers via _opensidecar._tcp."
    );
    let _ = writeln!(out, "# TYPE idis_opendisplay_discovered_devices gauge");
    let _ = writeln!(
        out,
        "idis_opendisplay_discovered_devices {}",
        if snap.opendisplay_enabled {
            od.discovered_devices
        } else {
            0
        }
    );

    let _ = writeln!(
        out,
        "# HELP idis_opendisplay_active_sessions Active OpenDisplay receiver sessions by transport."
    );
    let _ = writeln!(out, "# TYPE idis_opendisplay_active_sessions gauge");
    let _ = writeln!(
        out,
        "idis_opendisplay_active_sessions{{transport=\"wifi\"}} {}",
        snap.opendisplay_sessions_wifi
    );
    let _ = writeln!(
        out,
        "idis_opendisplay_active_sessions{{transport=\"usb\"}} {}",
        snap.opendisplay_sessions_usb
    );

    let _ = writeln!(
        out,
        "# HELP idis_opendisplay_dial_attempts_total Process-lifetime OpenDisplay dial attempts by outcome."
    );
    let _ = writeln!(out, "# TYPE idis_opendisplay_dial_attempts_total counter");
    for (idx, outcome) in OD_DIAL_OUTCOMES.iter().enumerate() {
        let _ = writeln!(
            out,
            "idis_opendisplay_dial_attempts_total{{outcome=\"{outcome}\"}} {}",
            OD_DIAL_ATTEMPTS_TOTAL[idx].load(Ordering::Relaxed)
        );
    }

    let _ = writeln!(
        out,
        "# HELP idis_opendisplay_disconnects_total Process-lifetime OpenDisplay session disconnects by reason."
    );
    let _ = writeln!(out, "# TYPE idis_opendisplay_disconnects_total counter");
    for (idx, reason) in OD_DISCONNECT_REASONS.iter().enumerate() {
        let _ = writeln!(
            out,
            "idis_opendisplay_disconnects_total{{reason=\"{reason}\"}} {}",
            OD_DISCONNECTS_TOTAL[idx].load(Ordering::Relaxed)
        );
    }

    let _ = writeln!(
        out,
        "# HELP idis_opendisplay_frames_sent_total Process-lifetime OpenDisplay video frames sent by codec."
    );
    let _ = writeln!(out, "# TYPE idis_opendisplay_frames_sent_total counter");
    for (idx, codec) in OD_CODECS.iter().enumerate() {
        let _ = writeln!(
            out,
            "idis_opendisplay_frames_sent_total{{codec=\"{codec}\"}} {}",
            OD_FRAMES_SENT_TOTAL[idx].load(Ordering::Relaxed)
        );
    }

    let _ = writeln!(
        out,
        "# HELP idis_opendisplay_keyframes_sent_total Process-lifetime OpenDisplay IDR keyframes sent."
    );
    let _ = writeln!(out, "# TYPE idis_opendisplay_keyframes_sent_total counter");
    let _ = writeln!(
        out,
        "idis_opendisplay_keyframes_sent_total {}",
        od.keyframes_sent_total
    );

    let _ = writeln!(
        out,
        "# HELP idis_opendisplay_hevc_fallbacks_total Process-lifetime HEVC-to-H.264 runtime encoder fallbacks."
    );
    let _ = writeln!(out, "# TYPE idis_opendisplay_hevc_fallbacks_total counter");
    let _ = writeln!(
        out,
        "idis_opendisplay_hevc_fallbacks_total {}",
        od.hevc_fallbacks_total
    );

    let _ = writeln!(
        out,
        "# HELP idis_opendisplay_udp_cursor_packets_total Process-lifetime OpenDisplay UDP cursor datagrams sent by channel state."
    );
    let _ = writeln!(
        out,
        "# TYPE idis_opendisplay_udp_cursor_packets_total counter"
    );
    for (idx, st) in OD_UDP_CURSOR_STATES.iter().enumerate() {
        let _ = writeln!(
            out,
            "idis_opendisplay_udp_cursor_packets_total{{state=\"{st}\"}} {}",
            OD_UDP_CURSOR_PACKETS_TOTAL[idx].load(Ordering::Relaxed)
        );
    }

    let _ = writeln!(
        out,
        "# HELP idis_opendisplay_udp_cursor_fallbacks_total Process-lifetime OpenDisplay UDP cursor fallbacks to TCP."
    );
    let _ = writeln!(
        out,
        "# TYPE idis_opendisplay_udp_cursor_fallbacks_total counter"
    );
    let _ = writeln!(
        out,
        "idis_opendisplay_udp_cursor_fallbacks_total {}",
        od.udp_cursor_fallbacks_total
    );

    let _ = writeln!(
        out,
        "# HELP idis_opendisplay_pencil_events_total Process-lifetime OpenDisplay Apple Pencil / stylus input events received."
    );
    let _ = writeln!(out, "# TYPE idis_opendisplay_pencil_events_total counter");
    let _ = writeln!(
        out,
        "idis_opendisplay_pencil_events_total {}",
        od.pencil_events_total
    );

    let _ = writeln!(
        out,
        "# HELP idis_opendisplay_ping_rtt_ms Distribution of OpenDisplay ping round-trip latency in milliseconds."
    );
    let _ = writeln!(out, "# TYPE idis_opendisplay_ping_rtt_ms histogram");
    HIST_OD_PING_RTT_MS.write_series(&mut out, "idis_opendisplay_ping_rtt_ms", None);

    // 5. Lock-free Histograms (tail latency, frame interval jank, frame size & RunLoop responsiveness)
    let _ = writeln!(
        out,
        "# HELP idis_frame_ack_rtt_ms Distribution of iPad frame-to-ACK round-trip latency in milliseconds."
    );
    let _ = writeln!(out, "# TYPE idis_frame_ack_rtt_ms histogram");
    HIST_ACK_RTT_MS.write_series(&mut out, "idis_frame_ack_rtt_ms", None);

    let _ = writeln!(
        out,
        "# HELP idis_frame_interval_ms Distribution of inter-frame delivery intervals during active motion (ms)."
    );
    let _ = writeln!(out, "# TYPE idis_frame_interval_ms histogram");
    HIST_FRAME_INTERVAL_IPAD_MS.write_series(
        &mut out,
        "idis_frame_interval_ms",
        Some("channel=\"ipad\""),
    );
    HIST_FRAME_INTERVAL_WEB_MS.write_series(
        &mut out,
        "idis_frame_interval_ms",
        Some("channel=\"web\""),
    );

    let _ = writeln!(
        out,
        "# HELP idis_frame_bytes Distribution of encoded H.264 frame payload size in bytes."
    );
    let _ = writeln!(out, "# TYPE idis_frame_bytes histogram");
    HIST_FRAME_BYTES_IDR.write_series(&mut out, "idis_frame_bytes", Some("kind=\"idr\""));
    HIST_FRAME_BYTES_DELTA.write_series(&mut out, "idis_frame_bytes", Some("kind=\"delta\""));

    let _ = writeln!(
        out,
        "# HELP idis_frame_write_duration_ms Distribution of socket/WebSocket frame write latency in milliseconds."
    );
    let _ = writeln!(out, "# TYPE idis_frame_write_duration_ms histogram");
    HIST_WRITE_DUR_IPAD_MS.write_series(
        &mut out,
        "idis_frame_write_duration_ms",
        Some("channel=\"ipad\""),
    );
    HIST_WRITE_DUR_WEB_MS.write_series(
        &mut out,
        "idis_frame_write_duration_ms",
        Some("channel=\"web\""),
    );

    let _ = writeln!(
        out,
        "# HELP idis_main_runloop_tick_ms Distribution of main-thread RunLoop pump duration in milliseconds."
    );
    let _ = writeln!(out, "# TYPE idis_main_runloop_tick_ms histogram");
    HIST_MAIN_RUNLOOP_TICK_MS.write_series(&mut out, "idis_main_runloop_tick_ms", None);

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_histogram_accumulates_cumulatively_and_rejects_invalid_samples() {
        let h = AtomicHistogram::new([10.0, 50.0, 100.0], 1000.0);
        h.observe(5.0);
        h.observe(10.0);
        h.observe(25.5);
        h.observe(250.0); // overflow -> +Inf
        h.observe(-1.0); // ignored
        h.observe(f64::NAN); // ignored
        h.observe(f64::INFINITY); // ignored

        let (buckets, count, sum) = h.snapshot();
        assert_eq!(buckets, vec![(10.0, 2), (50.0, 3), (100.0, 3)]);
        assert_eq!(count, 4);
        assert!((sum - 290.5).abs() < 0.01, "expected 290.5, got {sum}");
    }

    #[test]
    fn prometheus_exposition_renders_valid_help_type_and_cumulative_buckets() {
        inc_frames_sent("ipad");
        inc_frames_sent("web");
        inc_frames_dropped("ipad", 2);
        inc_mux_cache_hit();
        inc_mux_cache_miss();
        inc_browser_fault("tab_crash");
        inc_browser_fault("unknown_noise_from_untrusted_client");
        inc_diagnostics_tuning_action("network_congestion", "apply");
        inc_diagnostics_tuning_action("network_congestion", "undo");
        inc_diagnostics_tuning_action("untrusted_cat", "invalid_act");
        observe_ack_rtt_ms(14.0);
        observe_frame_interval("ipad", Duration::from_millis(16));
        observe_frame_interval("ipad", Duration::from_secs(5)); // idle gap skipped
        observe_frame_bytes(true, 48_000);
        observe_frame_write_duration("web", Duration::from_micros(800));
        observe_main_runloop_tick(Duration::from_millis(2));

        let snap = MetricsRuntimeSnapshot {
            uptime_secs: 42,
            ipad_sessions_usb: 1,
            web_viewers: 2,
            virtual_displays: 1,
            min_actual_fps: Some(59.5),
            max_rtt_ms: Some(14),
            process: sample_process_resources(),
            ..Default::default()
        };
        let body = render_prometheus(&snap);
        assert!(body.contains("# TYPE idis_uptime_seconds gauge\nidis_uptime_seconds 42\n"));
        assert!(body.contains("idis_frames_sent_total{channel=\"ipad\"} "));
        assert!(body.contains("idis_frames_sent_total{channel=\"web\"} "));
        assert!(body.contains("idis_frames_dropped_total{channel=\"ipad\"} "));
        assert!(body.contains("idis_browser_faults_total{kind=\"tab_crash\"} "));
        assert!(body.contains("idis_browser_faults_total{kind=\"other\"} "));
        assert!(!body.contains("unknown_noise_from_untrusted_client"));
        assert!(body.contains("# TYPE idis_diagnostics_runs_total counter\n"));
        assert!(body.contains("# TYPE idis_diagnostics_root_causes_total counter\n"));
        assert!(body.contains("# TYPE idis_diagnostics_tuning_recommendations_total counter\n"));
        assert!(body.contains("# TYPE idis_diagnostics_tuning_actions_total counter\n"));
        assert!(body.contains("idis_diagnostics_tuning_actions_total{category=\"network_congestion\",action=\"apply\"} "));
        assert!(body.contains("idis_diagnostics_tuning_actions_total{category=\"network_congestion\",action=\"undo\"} "));
        assert!(!body.contains("untrusted_cat") && !body.contains("invalid_act"));
        // Guard parity between DIAG_NODE_IDS and diagnostics::GRAPH_NODES
        assert_eq!(DIAG_NODE_IDS.len(), crate::diagnostics::GRAPH_NODES.len());
        for spec in crate::diagnostics::GRAPH_NODES {
            assert!(
                DIAG_NODE_IDS.contains(&spec.id),
                "metrics DIAG_NODE_IDS missing graph node {}",
                spec.id
            );
        }
        assert!(body.contains("# TYPE idis_frame_ack_rtt_ms histogram\n"));
        assert!(body.contains("idis_frame_ack_rtt_ms_bucket{le=\"+Inf\"} "));
        assert!(body.contains("idis_frame_interval_ms_bucket{channel=\"ipad\",le=\"18\"} "));
        assert!(body.contains("idis_frame_bytes_bucket{kind=\"idr\",le=\"65536\"} "));
        assert!(body.contains("idis_frame_write_duration_ms_bucket{channel=\"web\",le=\"1\"} "));
        assert!(body.contains("idis_main_runloop_tick_ms_bucket{le=\"5\"} "));
        // Verify zero PII/forbidden tokens ever appear in rendered metrics
        for line in body.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            assert!(
                !line.contains("/Users/") && !line.contains("/home/"),
                "metrics output must never contain local paths: {line}"
            );
        }
    }

    #[test]
    fn auth_bruteforce_metrics_segment_by_canonical_listen_ip_and_cap_cardinality() {
        let v4: IpAddr = "192.0.2.11".parse().unwrap();
        let mapped_v6: IpAddr = "::ffff:192.0.2.11".parse().unwrap();
        assert_eq!(canonical_listen_ip(mapped_v6), "192.0.2.11");

        inc_auth_attempt(v4, "admin", "login", "invalid_token");
        inc_auth_attempt(mapped_v6, "admin", "login", "rate_limited");
        inc_auth_attempt(v4, "viewer", "query_token", "success");
        inc_auth_attempt(v4, "untrusted_scope", "login", "invalid_token");
        inc_auth_invalid_cookie(mapped_v6, "admin");
        inc_auth_invalid_cookie(v4, "untrusted_scope");

        // Exercise cardinality cap (> MAX_AUTH_LISTEN_IPS distinct listen IPs overflow to "other").
        for octet in 1..=25u8 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, octet));
            inc_auth_attempt(ip, "viewer", "ws_token", "invalid_token");
        }

        let snap = MetricsRuntimeSnapshot {
            auth_rate_limited_ips: vec![("192.0.2.11".to_string(), "admin", 2)],
            ..Default::default()
        };
        let body = render_prometheus(&snap);
        assert!(body.contains(
            "idis_auth_attempts_total{listen_ip=\"192.0.2.11\",scope=\"admin\",entry=\"login\",outcome=\"invalid_token\"} "
        ));
        assert!(body.contains(
            "idis_auth_attempts_total{listen_ip=\"192.0.2.11\",scope=\"admin\",entry=\"login\",outcome=\"rate_limited\"} "
        ));
        assert!(body.contains(
            "idis_auth_attempts_total{listen_ip=\"192.0.2.11\",scope=\"viewer\",entry=\"query_token\",outcome=\"success\"} "
        ));
        assert!(body.contains(
            "idis_auth_attempts_total{listen_ip=\"other\",scope=\"viewer\",entry=\"ws_token\",outcome=\"invalid_token\"} "
        ));
        assert!(body.contains(
            "idis_auth_invalid_cookie_total{listen_ip=\"192.0.2.11\",scope=\"admin\"} "
        ));
        assert!(body.contains("idis_auth_rate_limited_ips{listen_ip=\"192.0.2.11\",scope=\"admin\"} 2\n"));
        assert!(!body.contains("untrusted_scope"));

        // Prometheus OpenMetrics grouping invariant: `# HELP idis_auth_invalid_cookie_total`
        // MUST appear AFTER all `idis_auth_attempts_total` samples (never interleaved before them).
        let last_attempt_pos = body
            .rfind("idis_auth_attempts_total{")
            .expect("expected idis_auth_attempts_total samples");
        let invalid_cookie_help_pos = body
            .find("# HELP idis_auth_invalid_cookie_total")
            .expect("expected idis_auth_invalid_cookie_total HELP");
        assert!(
            invalid_cookie_help_pos > last_attempt_pos,
            "Prometheus HELP/TYPE for idis_auth_invalid_cookie_total must not precede idis_auth_attempts_total samples"
        );

        // `sourcebuffer_error` MUST map into the `mse_error` bucket (not `other`).
        let before_mse = BROWSER_FAULTS_TOTAL[0].load(Ordering::Relaxed);
        inc_browser_fault("sourcebuffer_error");
        assert_eq!(BROWSER_FAULTS_TOTAL[0].load(Ordering::Relaxed), before_mse + 1);
    }

    #[test]
    fn usb_metrics_track_gauges_counters_and_reject_untrusted_labels() {
        set_usb_usbmuxd_up(true);
        set_usb_attached_devices(2);
        inc_usb_usbmuxd_reconnect();
        inc_usb_device_event("attached");
        inc_usb_device_event("detached");
        inc_usb_device_event("untrusted_usb_event");
        inc_usb_connect_attempt("ok");
        inc_usb_connect_attempt("refused");
        inc_usb_connect_attempt("io_error");
        inc_usb_connect_attempt("untrusted_outcome");
        inc_usb_disconnect("eof");
        inc_usb_disconnect("read_error");
        inc_usb_disconnect("write_error");
        inc_usb_disconnect("preauth_timeout");
        inc_usb_disconnect("detached");
        inc_usb_disconnect("untrusted_reason");

        let snap = MetricsRuntimeSnapshot {
            usb_enabled: true,
            ..Default::default()
        };
        let body = render_prometheus(&snap);
        assert!(body.contains("idis_usb_enabled 1\n"));
        assert!(body.contains("idis_usb_usbmuxd_up 1\n"));
        assert!(body.contains("idis_usb_attached_devices 2\n"));
        assert!(body.contains("# TYPE idis_usb_usbmuxd_reconnects_total counter\n"));
        assert!(body.contains("idis_usb_device_events_total{event=\"attached\"} "));
        assert!(body.contains("idis_usb_device_events_total{event=\"detached\"} "));
        assert!(body.contains("idis_usb_connect_attempts_total{outcome=\"ok\"} "));
        assert!(body.contains("idis_usb_connect_attempts_total{outcome=\"refused\"} "));
        assert!(body.contains("idis_usb_connect_attempts_total{outcome=\"io_error\"} "));
        assert!(body.contains("idis_usb_disconnects_total{reason=\"read_error\"} "));
        assert!(body.contains("idis_usb_disconnects_total{reason=\"write_error\"} "));
        assert!(body.contains("idis_usb_disconnects_total{reason=\"preauth_timeout\"} "));
        assert!(!body.contains("untrusted_usb_event"));
        assert!(!body.contains("untrusted_outcome"));
        assert!(!body.contains("untrusted_reason"));

        // When USB is disabled (--no-usb), live gauges report 0 cleanly
        let disabled_body = render_prometheus(&MetricsRuntimeSnapshot {
            usb_enabled: false,
            ..Default::default()
        });
        assert!(disabled_body.contains("idis_usb_enabled 0\n"));
        assert!(disabled_body.contains("idis_usb_usbmuxd_up 0\n"));
        assert!(disabled_body.contains("idis_usb_attached_devices 0\n"));

        // Reset gauges so parallel unit tests don't see stale test state
        set_usb_usbmuxd_up(false);
        set_usb_attached_devices(0);
    }
}
