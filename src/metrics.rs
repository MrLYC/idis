//! Lock-free, zero-dependency Prometheus metrics exposition (`text/plain; version=0.0.4`).
//!
//! Design invariants:
//! - **Constant memory (~1 KB)**: fixed-size `static` `AtomicHistogram` buckets (`AtomicU64`),
//!   zero heap allocation and zero locks on video/network hot paths (~10 ns/frame).
//! - **Zero background overhead**: OS process stats (RSS / open FDs / threads) are read lazily
//!   only when `GET /metrics` is scraped, preserving zero-wakeup idle standby.
//! - **Zero PII & bounded cardinality**: labels are strictly static enums (`kind`, `channel`,
//!   `transport`, `reason`) — never device names, IPs, tokens, fingerprints, or paths.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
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
        let pid = std::process::id().to_string();
        if let Ok(out) = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(kb) = text
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    snap.rss_bytes = Some(kb.saturating_mul(1024));
                }
            }
        }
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
    pub ipad_sessions_usb: usize,
    pub ipad_sessions_wifi: usize,
    pub web_viewers: usize,
    pub virtual_displays: usize,
    pub host_locked: bool,
    pub low_power: bool,
    pub capture_error_active: bool,
    pub has_crash_record: bool,
    pub frames_sent_total: u64,
    pub frames_dropped_total: u64,
    pub min_actual_fps: Option<f32>,
    pub max_rtt_ms: Option<u32>,
    pub max_in_flight: u32,
    pub max_abr_tier: u32,
    pub p2p_fallback_viewers: usize,
    pub mux_cache_hits: u64,
    pub mux_cache_misses: u64,
    pub input_dropped_no_permission: u64,
    pub input_dropped_view_only: u64,
    pub input_decode_errors: u64,
    pub browser_fault_events: usize,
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

    // 3. Stream quality counters & gauges
    let _ = writeln!(
        out,
        "# HELP idis_frames_sent_total Total frames sent across active iPad sessions."
    );
    let _ = writeln!(out, "# TYPE idis_frames_sent_total counter");
    let _ = writeln!(out, "idis_frames_sent_total {}", snap.frames_sent_total);

    let _ = writeln!(
        out,
        "# HELP idis_frames_dropped_total Total frames dropped across active iPad sessions."
    );
    let _ = writeln!(out, "# TYPE idis_frames_dropped_total counter");
    let _ = writeln!(
        out,
        "idis_frames_dropped_total {}",
        snap.frames_dropped_total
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
        "# HELP idis_mux_cache_hits_total Shared fMP4 mux cache hits."
    );
    let _ = writeln!(out, "# TYPE idis_mux_cache_hits_total counter");
    let _ = writeln!(out, "idis_mux_cache_hits_total {}", snap.mux_cache_hits);

    let _ = writeln!(
        out,
        "# HELP idis_mux_cache_misses_total Shared fMP4 mux cache misses."
    );
    let _ = writeln!(out, "# TYPE idis_mux_cache_misses_total counter");
    let _ = writeln!(out, "idis_mux_cache_misses_total {}", snap.mux_cache_misses);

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
            frames_sent_total: 100,
            frames_dropped_total: 2,
            min_actual_fps: Some(59.5),
            max_rtt_ms: Some(14),
            process: sample_process_resources(),
            ..Default::default()
        };
        let body = render_prometheus(&snap);
        assert!(body.contains("# TYPE idis_uptime_seconds gauge\nidis_uptime_seconds 42\n"));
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
}
