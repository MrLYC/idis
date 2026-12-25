use crate::config::AbrSensitivity;
use serde::Serialize;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Ladder of zero-flash network-adaptive quality tiers (0 = full user settings, 4 = weak-network survival).
///
/// All tiers keep `scale_pct = 100` (constant H.264 coded pixel dimensions) and adapt bitrate, QP,
/// and FPS in-place without rebuilding `VTCompressionSession` or mutating H.264 SPS dimensions,
/// preventing legacy iDisplay iOS from tearing down its decoder/OpenGL surface and flashing black.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AbrTierSpec {
    pub tier: u8,
    pub label: &'static str,
    pub scale_pct: u8,
    pub bitrate_pct: u8,
    pub fps_pct: u8,
}

pub const ABR_LADDER: [AbrTierSpec; 5] = [
    AbrTierSpec {
        tier: 0,
        label: "原画",
        scale_pct: 100,
        bitrate_pct: 100,
        fps_pct: 100,
    },
    AbrTierSpec {
        tier: 1,
        label: "轻度降码率",
        scale_pct: 100,
        bitrate_pct: 65,
        fps_pct: 100,
    },
    AbrTierSpec {
        tier: 2,
        label: "中度降码率",
        scale_pct: 100,
        bitrate_pct: 40,
        fps_pct: 75,
    },
    AbrTierSpec {
        tier: 3,
        label: "低码率保流畅",
        scale_pct: 100,
        bitrate_pct: 25,
        fps_pct: 60,
    },
    AbrTierSpec {
        tier: 4,
        label: "极低码率保流畅",
        scale_pct: 100,
        bitrate_pct: 15,
        fps_pct: 50,
    },
];

pub fn tier_spec(tier: u8) -> AbrTierSpec {
    ABR_LADDER[(tier as usize).min(ABR_LADDER.len() - 1)]
}

/// `round(v * pct / 100)` computed in u64 so hostile/garbled base values cannot overflow u32.
fn scale_pct_u32(v: u32, pct: u8) -> u32 {
    ((u64::from(v) * u64::from(pct) + 50) / 100) as u32
}

/// Concrete streaming parameters derived from base user settings and an ABR tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AbrTargets {
    pub tier: u8,
    pub scale_pct: u8,
    pub fps: u32,
    pub bitrate_mbps: u32,
    pub max_pixel_edge: u32,
}

impl AbrTargets {
    pub fn compute(
        tier: u8,
        base_fps: u32,
        base_bitrate_mbps: u32,
        base_max_pixel_edge: u32,
    ) -> Self {
        let spec = tier_spec(tier);
        let floor = base_fps.clamp(5, 10);
        let fps = scale_pct_u32(base_fps.max(5), spec.fps_pct).clamp(floor, 120);
        let bitrate_mbps =
            scale_pct_u32(base_bitrate_mbps.max(2), spec.bitrate_pct).clamp(2, 60);
        let base_edge = (base_max_pixel_edge.max(640)) & !1;
        let max_pixel_edge = if spec.scale_pct >= 100 {
            base_edge
        } else {
            let scaled = scale_pct_u32(base_edge, spec.scale_pct);
            (scaled & !1).clamp(640, base_edge)
        };
        Self {
            tier: spec.tier,
            scale_pct: spec.scale_pct,
            fps,
            bitrate_mbps,
            max_pixel_edge,
        }
    }
}

/// Telemetry sample collected over a 1-second streaming window.
#[derive(Debug, Clone, Copy, Default)]
pub struct AbrWindowSample {
    pub sent_frames: u64,
    pub dropped_frames: u64,
    pub avg_send_ms: f64,
    pub max_send_ms: u64,
    pub avg_ack_rtt_ms: Option<f64>,
    pub in_flight_saturated: bool,
}

/// Live ABR state exposed to `SessionSnapshot` / Web Admin Console.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct AbrStatusSnapshot {
    pub enabled: bool,
    pub tier: u8,
    pub scale_pct: u8,
    pub target_fps: u32,
    pub target_bitrate_mbps: u32,
    pub rtt_ms: Option<u32>,
    pub unfocused_fps_halved: bool,
}

impl Default for AbrStatusSnapshot {
    fn default() -> Self {
        Self {
            enabled: true,
            tier: 0,
            scale_pct: 100,
            target_fps: 30,
            target_bitrate_mbps: 16,
            rtt_ms: None,
            unfocused_fps_halved: false,
        }
    }
}

/// Tunable thresholds derived from [`AbrSensitivity`].
#[derive(Debug, Clone, Copy)]
struct AbrPolicy {
    down_streak_required: u32,
    up_streak_required: u32,
    down_cooldown: Duration,
    up_cooldown: Duration,
    min_drop_total: u64,
    drop_ratio_threshold: f64,
    avg_send_ms_threshold: f64,
    max_send_ms_threshold: u64,
    rtt_with_pressure_ms: f64,
    healthy_max_rtt_ms: f64,
}

impl AbrPolicy {
    fn for_sensitivity(s: AbrSensitivity) -> Self {
        match s {
            AbrSensitivity::Conservative => Self {
                down_streak_required: 4,
                up_streak_required: 6,
                down_cooldown: Duration::from_secs(8),
                up_cooldown: Duration::from_secs(6),
                min_drop_total: 8,
                drop_ratio_threshold: 0.45,
                avg_send_ms_threshold: 55.0,
                max_send_ms_threshold: 220,
                rtt_with_pressure_ms: 240.0,
                healthy_max_rtt_ms: 110.0,
            },
            AbrSensitivity::Balanced => Self {
                down_streak_required: 3,
                up_streak_required: 10,
                down_cooldown: Duration::from_secs(6),
                up_cooldown: Duration::from_secs(8),
                min_drop_total: 6,
                drop_ratio_threshold: 0.35,
                avg_send_ms_threshold: 40.0,
                max_send_ms_threshold: 160,
                rtt_with_pressure_ms: 180.0,
                healthy_max_rtt_ms: 90.0,
            },
            AbrSensitivity::Aggressive => Self {
                down_streak_required: 2,
                up_streak_required: 12,
                down_cooldown: Duration::from_secs(4),
                up_cooldown: Duration::from_secs(10),
                min_drop_total: 6,
                drop_ratio_threshold: 0.25,
                avg_send_ms_threshold: 30.0,
                max_send_ms_threshold: 120,
                rtt_with_pressure_ms: 150.0,
                healthy_max_rtt_ms: 80.0,
            },
        }
    }
}

const POST_CONGESTION_BASE_SECS: u64 = 120;
const POST_CONGESTION_MAX_SECS: u64 = 300;
const POST_CONGESTION_CLEAN_RESET_SECS: u64 = 60;

/// Escalating step-up holdoff after transport TX congestion: 120s base, doubling on repeated
/// congestion inside the active holdoff up to 300s, resetting after 60s of clean streaming once
/// the holdoff has elapsed.
#[derive(Debug, Default)]
struct PostCongestionHoldoff {
    level: u8,
    holdoff_until: Option<Instant>,
    clean_since: Option<Instant>,
}

impl PostCongestionHoldoff {
    fn duration_for_level(level: u8) -> Duration {
        let secs = match level {
            0 => 0,
            1 => POST_CONGESTION_BASE_SECS,
            2 => POST_CONGESTION_BASE_SECS * 2,
            _ => POST_CONGESTION_MAX_SECS,
        };
        Duration::from_secs(secs)
    }

    fn blocks_step_up(&self, now: Instant) -> bool {
        self.holdoff_until.is_some_and(|until| now < until)
    }

    fn note_congestion(&mut self, now: Instant) {
        self.level = if self.level > 0 && self.blocks_step_up(now) {
            self.level.saturating_add(1).min(3)
        } else {
            1
        };
        self.holdoff_until = Some(now + Self::duration_for_level(self.level));
        self.clean_since = None;
    }

    fn note_healthy(&mut self, now: Instant) {
        if self.level == 0 || self.blocks_step_up(now) {
            return;
        }
        let since = self.clean_since.get_or_insert(now);
        if now.saturating_duration_since(*since) >= Duration::from_secs(POST_CONGESTION_CLEAN_RESET_SECS)
        {
            self.level = 0;
            self.clean_since = None;
        }
    }

    fn note_borderline(&mut self) {
        self.clean_since = None;
    }
}

/// Hysteresis-guarded Adaptive Bitrate & FPS state machine (zero-flash constant pixel resolution).
///
/// - Uses configurable [`AbrSensitivity`] (`Conservative`, `Balanced`, `Aggressive`).
/// - Never treats pure Wi-Fi PSM high RTT (`drops == 0`, low socket write latency, non-saturated
///   in-flight window) as congestion, eliminating false downgrades during unfocused low-FPS viewing.
/// - Ignores completely idle/static desktop windows so stationary screens never trigger false shifts.
pub struct AbrController {
    tier: u8,
    sensitivity: AbrSensitivity,
    congested_streak: u32,
    healthy_streak: u32,
    last_change: Instant,
    /// Timestamp of the most recent step-up probe (`tier -> tier - 1`).
    last_up_at: Option<Instant>,
    /// Consecutive step-up probes that quickly regressed back down (exponential probe backoff
    /// prevents sawtooth thrashing on steady mid-tier bandwidth bottlenecks).
    failed_up_probes: u32,
    post_congestion: PostCongestionHoldoff,
}

impl AbrController {
    pub fn new(now: Instant) -> Self {
        Self::with_sensitivity(now, AbrSensitivity::Balanced)
    }

    pub fn with_sensitivity(now: Instant, sensitivity: AbrSensitivity) -> Self {
        let past = now
            .checked_sub(Duration::from_secs(60))
            .unwrap_or(now);
        Self {
            tier: 0,
            sensitivity,
            congested_streak: 0,
            healthy_streak: 0,
            last_change: past,
            last_up_at: None,
            failed_up_probes: 0,
            post_congestion: PostCongestionHoldoff::default(),
        }
    }

    pub fn tier(&self) -> u8 {
        self.tier
    }

    pub fn sensitivity(&self) -> AbrSensitivity {
        self.sensitivity
    }

    pub fn set_sensitivity(&mut self, sensitivity: AbrSensitivity) {
        if self.sensitivity != sensitivity {
            self.sensitivity = sensitivity;
            self.congested_streak = 0;
            self.healthy_streak = 0;
            self.failed_up_probes = 0;
            self.post_congestion = PostCongestionHoldoff::default();
        }
    }

    /// Reset back to Tier 0 (full user quality), e.g. when user updates video settings or disables ABR.
    pub fn reset(&mut self, now: Instant) -> bool {
        let changed = self.tier != 0;
        self.tier = 0;
        self.congested_streak = 0;
        self.healthy_streak = 0;
        self.last_change = now;
        self.last_up_at = None;
        self.failed_up_probes = 0;
        self.post_congestion = PostCongestionHoldoff::default();
        changed
    }

    /// Immediately step down ABR by up to `steps` tiers (capped at max tier) upon severe
    /// transport congestion (e.g. Wi-Fi TX queue stall). Returns `Some((old_tier, new_tier))`
    /// if the tier increased.
    pub fn emergency_step_down(&mut self, steps: u8, now: Instant) -> Option<(u8, u8)> {
        let max_tier = (ABR_LADDER.len() - 1) as u8;
        let old_tier = self.tier;
        let new_tier = old_tier.saturating_add(steps).min(max_tier);
        self.healthy_streak = 0;
        self.congested_streak = 0;
        self.post_congestion.note_congestion(now);
        if new_tier == old_tier {
            return None;
        }
        self.last_up_at = None;
        self.tier = new_tier;
        self.last_change = now;
        Some((old_tier, new_tier))
    }

    #[cfg(test)]
    pub(crate) fn post_congestion_holdoff_secs(&self) -> u64 {
        PostCongestionHoldoff::duration_for_level(self.post_congestion.level).as_secs()
    }

    /// Evaluate a 1-second network/streaming window. Returns `Some(new_tier)` if the tier changed.
    pub fn evaluate(&mut self, sample: &AbrWindowSample, now: Instant) -> Option<u8> {
        let total = sample.sent_frames + sample.dropped_frames;
        // Static desktop with zero traffic: neither congested nor proven healthy enough to step up.
        if total == 0 {
            self.congested_streak = 0;
            return None;
        }

        let policy = AbrPolicy::for_sensitivity(self.sensitivity);
        let drop_ratio = sample.dropped_frames as f64 / total as f64;
        // Pure high RTT with zero drops and fast socket writes is typical of Wi-Fi 802.11 PSM wake
        // latency or healthy pipelining (`in_flight == limit` at steady 45-65ms decode+Wi-Fi RTT).
        // Require real frame drops or socket send pressure before counting RTT as congestion.
        let has_delivery_pressure = sample.dropped_frames > 0 || sample.avg_send_ms >= 15.0;
        let congested = sample.max_send_ms >= policy.max_send_ms_threshold
            || sample.avg_send_ms >= policy.avg_send_ms_threshold
            || (total >= policy.min_drop_total && drop_ratio >= policy.drop_ratio_threshold)
            || (has_delivery_pressure
                && sample
                    .avg_ack_rtt_ms
                    .is_some_and(|rtt| rtt >= policy.rtt_with_pressure_ms));

        if congested {
            self.healthy_streak = 0;
            self.congested_streak = self.congested_streak.saturating_add(1);
            let max_tier = (ABR_LADDER.len() - 1) as u8;
            if self.tier < max_tier
                && self.congested_streak >= policy.down_streak_required
                && now.saturating_duration_since(self.last_change) >= policy.down_cooldown
            {
                // If we just stepped UP within the last 20s and immediately congested again,
                // back off future step-up probes exponentially (1x -> 2x -> 4x) to eliminate sawtooth thrashing.
                if self
                    .last_up_at
                    .is_some_and(|up_ts| now.saturating_duration_since(up_ts) <= Duration::from_secs(20))
                {
                    self.failed_up_probes = (self.failed_up_probes + 1).min(2);
                } else {
                    self.failed_up_probes = 0;
                }
                self.last_up_at = None;
                self.tier += 1;
                self.congested_streak = 0;
                self.last_change = now;
                return Some(self.tier);
            }
            return None;
        }

        self.congested_streak = 0;
        self.evaluate_healthy(sample, total, drop_ratio, &policy, now)
    }

    fn evaluate_healthy(
        &mut self,
        sample: &AbrWindowSample,
        total: u64,
        drop_ratio: f64,
        policy: &AbrPolicy,
        now: Instant,
    ) -> Option<u8> {
        // Clear failed-probe backoff ONLY once a step-up actually held stably for > 20s without stepping down.
        if self.last_up_at == Some(self.last_change)
            && self
                .last_up_at
                .is_some_and(|up_ts| now.saturating_duration_since(up_ts) > Duration::from_secs(20))
        {
            self.failed_up_probes = 0;
        }
        // Mostly-idle desktop (e.g. 1 Hz blinking cursor, 0 drops, unsaturated): neither congested
        // nor enough traffic to prove capacity, so hold recovery streak steady instead of decaying it.
        if sample.sent_frames < 2 && sample.dropped_frames == 0 && !sample.in_flight_saturated {
            self.post_congestion.note_borderline();
            return None;
        }
        let healthy = sample.sent_frames >= 2
            && !sample.in_flight_saturated
            && (sample.dropped_frames == 0 || (total >= 12 && drop_ratio < 0.10))
            && sample.avg_send_ms < 20.0
            && sample.max_send_ms < 60
            && sample
                .avg_ack_rtt_ms
                .is_none_or(|rtt| rtt < policy.healthy_max_rtt_ms);

        if !healthy {
            // Borderline window (not congested, not cleanly healthy): decay recovery streak slowly.
            self.post_congestion.note_borderline();
            self.healthy_streak = self.healthy_streak.saturating_sub(2);
            return None;
        }

        self.post_congestion.note_healthy(now);
        self.healthy_streak = self.healthy_streak.saturating_add(1);
        let backoff_mult = 1u32 << self.failed_up_probes;
        let eff_up_streak = policy.up_streak_required.saturating_mul(backoff_mult);
        let eff_up_cooldown = policy.up_cooldown.saturating_mul(backoff_mult);
        if self.tier > 0
            && !self.post_congestion.blocks_step_up(now)
            && self.healthy_streak >= eff_up_streak
            && now.saturating_duration_since(self.last_change) >= eff_up_cooldown
        {
            self.tier -= 1;
            self.healthy_streak = 0;
            self.last_change = now;
            self.last_up_at = Some(now);
            return Some(self.tier);
        }
        None
    }
}

/// Adaptive in-flight video frame window controller (lightweight BDP + queuing-delay guard).
///
/// Separates inherent propagation/decode latency (`min_rtt_ms`) from queuing congestion
/// (`queue_ms = ewma_rtt_ms - min_rtt_ms`):
/// - When the link is clean (low queuing delay & fast socket writes) and baseline RTT requires
///   deeper pipelining to sustain target FPS (e.g. 60fps over Wi-Fi), smoothly expands `max_in_flight`
///   up to `8` (USB capped at `2`) so frames are not artificially starved or misread by ABR.
/// - When queuing delay or send blocking rises (Bufferbloat / Wi-Fi congestion), rapidly shrinks
///   `max_in_flight` down to `1..=2` to drain stale buffered frames and protect low latency.
pub struct InFlightController {
    is_usb: bool,
    limit: u32,
    /// Sliding window of recent active 1s RTT samples (BBR-style windowed `RTprop`) so a single
    /// transient low-RTT outlier expires cleanly within 25s instead of poisoning `min_rtt` for 10+ min.
    rtt_history: VecDeque<f64>,
    congested_streak: u32,
    expand_streak: u32,
    trim_streak: u32,
    last_change: Instant,
    last_expand_at: Option<Instant>,
    failed_expand_backoff: u32,
}

impl InFlightController {
    pub const USB_MAX_WINDOW: u32 = 2;
    pub const WIFI_MAX_WINDOW: u32 = 8;
    const MIN_RTT_WINDOW: usize = 25;
    const SHRINK_STREAK_REQUIRED: u32 = 2;
    const EXPAND_STREAK_REQUIRED: u32 = 3;
    const TRIM_STREAK_REQUIRED: u32 = 8;
    const SHRINK_COOLDOWN: Duration = Duration::from_secs(3);
    const EXPAND_COOLDOWN: Duration = Duration::from_secs(4);
    const TRIM_COOLDOWN: Duration = Duration::from_secs(6);

    pub const fn max_window_for_transport(is_usb: bool) -> u32 {
        if is_usb {
            Self::USB_MAX_WINDOW
        } else {
            Self::WIFI_MAX_WINDOW
        }
    }

    pub fn new(is_usb: bool, now: Instant) -> Self {
        let past = now
            .checked_sub(Duration::from_secs(60))
            .unwrap_or(now);
        Self {
            is_usb,
            limit: 2,
            rtt_history: VecDeque::with_capacity(Self::MIN_RTT_WINDOW),
            congested_streak: 0,
            expand_streak: 0,
            trim_streak: 0,
            last_change: past,
            last_expand_at: None,
            failed_expand_backoff: 0,
        }
    }

    fn windowed_min_rtt(&self) -> Option<f64> {
        if self.rtt_history.is_empty() {
            return None;
        }
        // Use the 2nd-smallest RTT once >=5 samples are collected so a single lucky outlier ACK
        // does not depress baseline RTT by 15-20ms and cause false `2 <-> 3` oscillation on Wi-Fi.
        let mut sorted: Vec<f64> = self.rtt_history.iter().copied().collect();
        sorted.sort_by(|a, b| a.total_cmp(b));
        if sorted.len() >= 5 {
            Some(sorted[1])
        } else {
            sorted.first().copied()
        }
    }

    /// Robust natural RTT jitter spread (`P83 - P17`, capped at `0..=60ms`) from recent
    /// non-congested samples so normal Wi-Fi airtime variance (e.g. 45–80ms) is distinguished
    /// from genuine router bufferbloat.
    pub fn rtt_jitter_ms(&self) -> f64 {
        if self.rtt_history.len() < 4 {
            return 0.0;
        }
        let mut sorted: Vec<f64> = self.rtt_history.iter().copied().collect();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let lo = sorted[sorted.len() / 6];
        let hi = sorted[(sorted.len() * 5 / 6).min(sorted.len() - 1)];
        (hi - lo).clamp(0.0, 60.0)
    }

    /// Suggested IPPP `pending_queue` capacity & max frame age based on current transport jitter:
    /// stays tight (`4 frames / 180ms`) on USB and clean Wi-Fi, and elastically expands up to
    /// `8 frames / 300ms` under fluctuating Wi-Fi RTT to absorb brief spikes without breaking the
    /// P-frame chain and triggering heavy IDR snowballs.
    pub fn suggested_pending_budget(&self) -> (usize, Duration) {
        if self.is_usb {
            return (4, Duration::from_millis(180));
        }
        let jitter = self.rtt_jitter_ms();
        let base_rtt = self.windowed_min_rtt().unwrap_or(0.0);
        if jitter >= 30.0 || base_rtt >= 75.0 {
            (8, Duration::from_millis(300))
        } else if jitter >= 15.0 || base_rtt >= 45.0 {
            (6, Duration::from_millis(240))
        } else {
            (4, Duration::from_millis(180))
        }
    }

    pub fn limit(&self) -> u32 {
        self.limit
    }

    /// Immediately shrink `max_in_flight` down to `floor` (e.g. `1`) on Wi-Fi TX queue saturation
    /// so post-stall recovery starts conservatively without immediately refilling the AP queue.
    pub fn emergency_shrink(&mut self, floor: u32, now: Instant) -> Option<(u32, u32)> {
        let target = floor.max(1).min(Self::max_window_for_transport(self.is_usb));
        let old = self.limit;
        self.expand_streak = 0;
        self.trim_streak = 0;
        self.congested_streak = 0;
        if old <= target {
            return None;
        }
        self.limit = target;
        self.last_change = now;
        Some((old, target))
    }

    /// Keep internal state aligned while manual fixed mode is active.
    pub fn sync_manual(&mut self, manual_limit: u32, now: Instant) {
        let max_bound = if self.is_usb {
            Self::USB_MAX_WINDOW
        } else {
            Self::WIFI_MAX_WINDOW
        };
        // Match `SessionRegistry::reset_live_sessions_auto_in_flight()` so returning from manual
        // disabled (`0`) or oversized (`> max_bound`) mode to auto starts both `flow` and
        // `InFlightController` cleanly aligned at `2` (Iter-9 P2-C1).
        self.limit = if manual_limit == 0 || manual_limit > max_bound {
            2
        } else {
            manual_limit
        };
        self.congested_streak = 0;
        self.expand_streak = 0;
        self.trim_streak = 0;
        self.last_change = now;
    }

    fn is_severe_congestion(
        sample: &AbrWindowSample,
        queue_ms: f64,
        real_drop_pressure: bool,
    ) -> bool {
        // Only collapse `max_in_flight` all the way to 1 when TCP socket writes themselves are
        // blocking or sustained drop pressure coincides with extreme RTT — normal Wi-Fi airtime
        // jitter at `avg_send_ms < 15ms` keeps >=2 frames in flight!
        (queue_ms >= 55.0 && sample.avg_send_ms >= 50.0)
            || sample.avg_send_ms >= 80.0
            || sample.max_send_ms >= 180
            || (real_drop_pressure && sample.avg_ack_rtt_ms.is_some_and(|r| r >= 200.0))
    }

    fn classify_congestion(
        &self,
        sample: &AbrWindowSample,
        total: u64,
        jitter_ms: f64,
        queue_ms: f64,
    ) -> (bool, bool) {
        // Require genuine delivery pressure (real frame drops or blocking socket writes) before
        // treating high RTT as congestion. Hitting `in_flight == limit` with 0 drops and 0ms socket
        // writes is normal pipelining (not congestion) and must never collapse `max_in_flight` to 1
        // on a Wi-Fi 802.11 PSM wake spike.
        let drop_ratio = sample.dropped_frames as f64 / total as f64;
        let real_drop_pressure = sample.dropped_frames >= 3
            || (sample.dropped_frames > 0 && total >= 4 && drop_ratio >= 0.15);
        let has_delivery_pressure = real_drop_pressure || sample.avg_send_ms >= 15.0;
        // Guard against positive-feedback bufferbloat when already expanded above baseline (`limit > 2`):
        // scale threshold with observed natural Wi-Fi RTT jitter so normal airtime spread does not
        // cause false `3 -> 2` oscillation, while real bloat spikes still trim back toward floor=2.
        let bloat_queue_thresh = (55.0 + jitter_ms).min(95.0);
        let expanded_queue_bloat =
            self.limit > 2 && sample.in_flight_saturated && queue_ms >= bloat_queue_thresh;
        let severe_congestion = Self::is_severe_congestion(sample, queue_ms, real_drop_pressure);
        let congested = severe_congestion
            || expanded_queue_bloat
            || (has_delivery_pressure && queue_ms >= (35.0 + jitter_ms * 0.5).min(65.0))
            || sample.avg_send_ms >= 45.0
            || sample.max_send_ms >= 120
            || (has_delivery_pressure && sample.avg_ack_rtt_ms.is_some_and(|r| r >= 140.0));
        (congested, severe_congestion)
    }

    fn record_clean_rtt(&mut self, rtt: f64) {
        if self.rtt_history.len() >= Self::MIN_RTT_WINDOW {
            self.rtt_history.pop_front();
        }
        self.rtt_history.push_back(rtt);
    }

    fn handle_congested(
        &mut self,
        severe_congestion: bool,
        max_bound: u32,
        now: Instant,
    ) -> Option<u32> {
        self.expand_streak = 0;
        self.trim_streak = 0;
        self.congested_streak = self.congested_streak.saturating_add(1);
        let floor = if severe_congestion { 1 } else { 2.min(max_bound) };
        if self.limit > floor
            && self.congested_streak >= Self::SHRINK_STREAK_REQUIRED
            && now.saturating_duration_since(self.last_change) >= Self::SHRINK_COOLDOWN
        {
            self.limit -= 1;
            self.congested_streak = 0;
            if self
                .last_expand_at
                .is_some_and(|t| now.saturating_duration_since(t) <= Duration::from_secs(30))
            {
                self.failed_expand_backoff = (self.failed_expand_backoff + 1).min(2);
            }
            self.last_change = now;
            return Some(self.limit);
        }
        None
    }

    fn is_clean_link(&self, sample: &AbrWindowSample, jitter_ms: f64, queue_ms: f64) -> bool {
        // Adapt clean queue tolerance to observed Wi-Fi RTT jitter (20..=45ms) while keeping
        // a tight 12ms bound on USB.
        let clean_queue_cap = if self.is_usb {
            12.0
        } else {
            (20.0 + jitter_ms).min(45.0)
        };
        queue_ms < clean_queue_cap
            && sample.avg_send_ms < 18.0
            && sample.max_send_ms < 50
            && sample.sent_frames >= 3
    }

    fn compute_ideal_window(&self, fps: f64, jitter_ms: f64, max_bound: u32) -> u32 {
        let base_rtt_ms = self
            .windowed_min_rtt()
            .unwrap_or(if self.is_usb { 10.0 } else { 20.0 });
        let eff_rtt_ms = base_rtt_ms + if self.is_usb { 0.0 } else { jitter_ms * 0.75 };
        // Little's law pipeline depth from clean baseline RTT + natural jitter allowance so
        // fluctuating Wi-Fi RTT holds enough in-flight headroom instead of starving or oscillating.
        let min_healthy = 2.min(max_bound);
        let headroom = if !self.is_usb && fps >= 45.0 { 2 } else { 1 };
        (((fps * (eff_rtt_ms / 1000.0)).ceil() as u32) + headroom).clamp(min_healthy, max_bound)
    }

    fn try_expand_window(
        &mut self,
        sample: &AbrWindowSample,
        fps: f64,
        ideal: u32,
        now: Instant,
    ) -> Option<u32> {
        self.trim_streak = 0;
        // Expand when pipeline is visibly needed (saturated / drops / actively streaming >=45fps)
        // or below healthy baseline floor (2), avoiding blind expansion on idle 60fps desktops.
        let high_fps_active = fps >= 45.0 && sample.sent_frames >= 35;
        let needs_depth = self.limit < 2
            || sample.in_flight_saturated
            || sample.dropped_frames > 0
            || high_fps_active;
        if needs_depth {
            self.expand_streak = self.expand_streak.saturating_add(1);
            let req_streak =
                Self::EXPAND_STREAK_REQUIRED.saturating_add(self.failed_expand_backoff);
            let req_cooldown =
                Self::EXPAND_COOLDOWN.saturating_mul(1u32 << self.failed_expand_backoff);
            if self.expand_streak >= req_streak
                && now.saturating_duration_since(self.last_change) >= req_cooldown
            {
                self.limit = (self.limit + 1).min(ideal);
                self.expand_streak = 0;
                self.last_change = now;
                self.last_expand_at = Some(now);
                return Some(self.limit);
            }
        }
        None
    }

    fn try_trim_window(&mut self, ideal: u32, now: Instant) -> Option<u32> {
        self.expand_streak = 0;
        self.trim_streak = self.trim_streak.saturating_add(1);
        // Apply extra hysteresis for a 1-slot trim so brief RTT/FPS wobble does not churn `limit`.
        let (req_streak, req_cooldown) = if self.limit == ideal.saturating_add(1) {
            (
                Self::TRIM_STREAK_REQUIRED.saturating_mul(2),
                Self::TRIM_COOLDOWN.saturating_mul(2),
            )
        } else {
            (Self::TRIM_STREAK_REQUIRED, Self::TRIM_COOLDOWN)
        };
        if self.trim_streak >= req_streak
            && now.saturating_duration_since(self.last_change) >= req_cooldown
        {
            self.limit = (self.limit - 1).max(ideal);
            self.trim_streak = 0;
            self.last_change = now;
            return Some(self.limit);
        }
        None
    }

    /// Evaluate a 1-second window and return `Some(new_limit)` when `max_in_flight` should change.
    pub fn evaluate(
        &mut self,
        sample: &AbrWindowSample,
        target_fps: u32,
        now: Instant,
    ) -> Option<u32> {
        let total = sample.sent_frames + sample.dropped_frames;
        if total == 0 {
            self.congested_streak = 0;
            self.expand_streak = 0;
            return None;
        }
        let max_bound = if self.is_usb {
            Self::USB_MAX_WINDOW
        } else {
            Self::WIFI_MAX_WINDOW
        };

        let jitter_ms = if self.is_usb { 0.0 } else { self.rtt_jitter_ms() };
        let queue_ms = if let Some(rtt) = sample.avg_ack_rtt_ms {
            let base = self.windowed_min_rtt().unwrap_or(rtt);
            (rtt - base).max(0.0)
        } else {
            0.0
        };

        let (congested, severe_congestion) =
            self.classify_congestion(sample, total, jitter_ms, queue_ms);

        // Only feed non-congested RTT samples into `rtt_history` so sustained queuing bloat never
        // ratchets `windowed_min_rtt()` upward and triggers runaway expansion!
        if !congested {
            if let Some(rtt) = sample.avg_ack_rtt_ms {
                self.record_clean_rtt(rtt);
            }
        }

        if congested {
            return self.handle_congested(severe_congestion, max_bound, now);
        }

        if self.failed_expand_backoff > 0
            && now.saturating_duration_since(self.last_change) >= Duration::from_secs(30)
        {
            self.failed_expand_backoff = 0;
        }

        self.congested_streak = 0;
        if !self.is_clean_link(sample, jitter_ms, queue_ms) {
            self.expand_streak = 0;
            self.trim_streak = self.trim_streak.saturating_sub(1);
            return None;
        }

        let fps = target_fps.clamp(10, 120) as f64;
        let ideal = self.compute_ideal_window(fps, jitter_ms, max_bound);

        if self.limit < ideal {
            return self.try_expand_window(sample, fps, ideal, now);
        }
        if self.limit > ideal {
            return self.try_trim_window(ideal, now);
        }
        self.expand_streak = 0;
        self.trim_streak = 0;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abr_degrades_on_sustained_congestion_and_recovers_with_hysteresis() {
        let t0 = Instant::now();
        let mut abr = AbrController::new(t0); // Balanced default
        let congested = AbrWindowSample {
            sent_frames: 10,
            dropped_frames: 6,
            avg_send_ms: 75.0,
            max_send_ms: 180,
            avg_ack_rtt_ms: Some(210.0),
            in_flight_saturated: true,
        };
        let healthy = AbrWindowSample {
            sent_frames: 20,
            dropped_frames: 0,
            avg_send_ms: 4.0,
            max_send_ms: 12,
            avg_ack_rtt_ms: Some(18.0),
            in_flight_saturated: false,
        };

        // Single transient spike must NOT degrade immediately
        assert_eq!(abr.evaluate(&congested, t0 + Duration::from_secs(1)), None);
        assert_eq!(abr.evaluate(&healthy, t0 + Duration::from_secs(2)), None);
        assert_eq!(abr.tier(), 0);

        // Balanced requires 3 consecutive congested windows to step down to Tier 1
        assert_eq!(abr.evaluate(&congested, t0 + Duration::from_secs(3)), None);
        assert_eq!(abr.evaluate(&congested, t0 + Duration::from_secs(4)), None);
        assert_eq!(
            abr.evaluate(&congested, t0 + Duration::from_secs(5)),
            Some(1)
        );

        // 6s cooldown prevents instant multi-tier collapse
        assert_eq!(abr.evaluate(&congested, t0 + Duration::from_secs(6)), None);
        assert_eq!(abr.evaluate(&congested, t0 + Duration::from_secs(7)), None);
        assert_eq!(abr.evaluate(&congested, t0 + Duration::from_secs(10)), None);
        assert_eq!(
            abr.evaluate(&congested, t0 + Duration::from_secs(11)),
            Some(2)
        );

        // Sustained congestion walks down through Tier 3 -> Tier 4 while keeping 100% pixel scale
        for s in 12..=35 {
            let _ = abr.evaluate(&congested, t0 + Duration::from_secs(s));
        }
        assert_eq!(abr.tier(), 4);
        assert_eq!(tier_spec(abr.tier()).scale_pct, 100);

        // Static desktop (0 frames) must NOT flap tier up or down
        let idle = AbrWindowSample::default();
        for s in 36..55 {
            assert_eq!(abr.evaluate(&idle, t0 + Duration::from_secs(s)), None);
        }
        assert_eq!(abr.tier(), 4);

        // 10 consecutive healthy active windows step up 4 -> 3 in Balanced mode
        let mut t = 55u64;
        for _ in 0..9 {
            assert_eq!(abr.evaluate(&healthy, t0 + Duration::from_secs(t)), None);
            t += 1;
        }
        assert_eq!(
            abr.evaluate(&healthy, t0 + Duration::from_secs(t)),
            Some(3)
        );
    }

    fn clean_active_sample() -> AbrWindowSample {
        AbrWindowSample {
            sent_frames: 30,
            dropped_frames: 0,
            avg_send_ms: 1.0,
            max_send_ms: 4,
            avg_ack_rtt_ms: Some(15.0),
            in_flight_saturated: false,
        }
    }

    #[test]
    fn abr_emergency_step_down_enforces_post_congestion_step_up_holdoff() {
        let t0 = Instant::now();
        let mut abr = AbrController::new(t0);
        let healthy = clean_active_sample();

        assert_eq!(abr.emergency_step_down(2, t0), Some((0, 2)));
        assert_eq!(abr.post_congestion_holdoff_secs(), 120);

        // Despite 10+ healthy active windows and elapsed 8s Balanced cooldown, the 120s
        // post-congestion holdoff must prevent stepping back to Tier 0/1 prematurely.
        for s in 1..=119 {
            assert_eq!(
                abr.evaluate(&healthy, t0 + Duration::from_secs(s)),
                None,
                "step-up must be blocked during post-congestion holdoff at {s}s"
            );
        }
        assert_eq!(abr.tier(), 2);
        assert_eq!(
            abr.evaluate(&healthy, t0 + Duration::from_secs(120)),
            Some(1)
        );

        // Once the holdoff expires and the step-up holds, normal 8s cooldown + 10s streak
        // recovers 1 -> 0 cleanly.
        for s in 121..=128 {
            assert_eq!(abr.evaluate(&healthy, t0 + Duration::from_secs(s)), None);
        }
        assert_eq!(abr.evaluate(&healthy, t0 + Duration::from_secs(129)), None);
        assert_eq!(abr.evaluate(&healthy, t0 + Duration::from_secs(130)), Some(0));
    }

    #[test]
    fn abr_repeated_congestion_doubles_holdoff_up_to_cap_and_resets_after_clean_window() {
        let t0 = Instant::now();
        let mut abr = AbrController::new(t0);
        let healthy = clean_active_sample();

        assert_eq!(abr.emergency_step_down(1, t0), Some((0, 1)));
        assert_eq!(abr.post_congestion_holdoff_secs(), 120);

        // Repeat congestion inside the 120s cooldown window doubles holdoff to 240s.
        for s in 1..=9 {
            assert_eq!(abr.evaluate(&healthy, t0 + Duration::from_secs(s)), None);
        }
        assert_eq!(abr.emergency_step_down(1, t0 + Duration::from_secs(10)), Some((1, 2)));
        assert_eq!(abr.post_congestion_holdoff_secs(), 240);

        for s in [60, 130, 200] {
            assert_eq!(
                abr.evaluate(&healthy, t0 + Duration::from_secs(s)),
                None,
                "240s escalated holdoff must still block step-up at {s}s"
            );
        }

        // Third and fourth congestion events (inside the 250s holdoff) escalate to 300s cap.
        let _ = abr.emergency_step_down(1, t0 + Duration::from_secs(240));
        assert_eq!(abr.post_congestion_holdoff_secs(), 300);
        let _ = abr.emergency_step_down(0, t0 + Duration::from_secs(250));
        assert_eq!(abr.post_congestion_holdoff_secs(), 300);

        // Sustained clean active streaming (>=60s) after the 300s holdoff expires resets
        // escalation; the next isolated stall starts fresh at the 120s base holdoff.
        for s in 551..=612 {
            let _ = abr.evaluate(&healthy, t0 + Duration::from_secs(s));
        }
        assert_eq!(abr.post_congestion_holdoff_secs(), 0);
        let _ = abr.emergency_step_down(1, t0 + Duration::from_secs(620));
        assert_eq!(abr.post_congestion_holdoff_secs(), 120);
    }

    #[test]
    fn abr_repeated_emergency_stall_at_max_tier_still_escalates_holdoff() {
        let t0 = Instant::now();
        let mut abr = AbrController::new(t0);
        let healthy = clean_active_sample();

        assert_eq!(abr.emergency_step_down(4, t0), Some((0, 4)));
        assert_eq!(abr.post_congestion_holdoff_secs(), 120);
        // Even when already at Tier 4 (no further tier drop), another TX stall must extend
        // and escalate the step-up holdoff rather than allowing a premature jump to Tier 0.
        assert_eq!(abr.emergency_step_down(2, t0 + Duration::from_secs(30)), None);
        assert_eq!(abr.post_congestion_holdoff_secs(), 240);
        for s in 31..=150 {
            assert_eq!(abr.evaluate(&healthy, t0 + Duration::from_secs(s)), None);
        }
        assert_eq!(abr.tier(), 4);
    }

    #[test]
    fn abr_targets_preserve_constant_resolution_and_minimums() {
        let t0 = AbrTargets::compute(0, 30, 16, 2048);
        assert_eq!((t0.fps, t0.bitrate_mbps, t0.max_pixel_edge), (30, 16, 2048));

        let t1 = AbrTargets::compute(1, 30, 16, 2048);
        assert_eq!((t1.fps, t1.bitrate_mbps, t1.max_pixel_edge), (30, 10, 2048));

        // Zero-flash Option A: ALL tiers preserve 100% pixel resolution (no VT rebuild / iPad flash)
        for tier in 0..=4 {
            let t = AbrTargets::compute(tier, 30, 16, 2048);
            assert_eq!(t.scale_pct, 100, "tier {tier} must keep 100% pixel resolution");
            assert_eq!(t.max_pixel_edge, 2048, "tier {tier} must keep constant max_pixel_edge");
            assert!(t.bitrate_mbps >= 2 && t.fps >= 10);
        }

        let t4 = AbrTargets::compute(4, 15, 4, 1024);
        assert_eq!(t4.max_pixel_edge, 1024);
        assert!(t4.bitrate_mbps >= 2 && t4.fps >= 10);
    }

    #[test]
    fn in_flight_controller_adapts_wifi_pipeline_and_shrinks_on_bufferbloat() {
        let t0 = Instant::now();
        let mut wifi = InFlightController::new(false, t0);
        assert_eq!(wifi.limit(), 2);

        // Clean 60fps Wi-Fi with 40ms baseline RTT: ideal = ceil(60*0.04) + 2 = 5 -> expands 2 -> 3 -> 4
        let clean_60 = AbrWindowSample {
            sent_frames: 40,
            dropped_frames: 2,
            avg_send_ms: 4.0,
            max_send_ms: 12,
            avg_ack_rtt_ms: Some(40.0),
            in_flight_saturated: true,
        };
        assert_eq!(wifi.evaluate(&clean_60, 60, t0 + Duration::from_secs(1)), None);
        assert_eq!(wifi.evaluate(&clean_60, 60, t0 + Duration::from_secs(2)), None);
        assert_eq!(wifi.evaluate(&clean_60, 60, t0 + Duration::from_secs(3)), Some(3));
        assert_eq!(wifi.evaluate(&clean_60, 60, t0 + Duration::from_secs(5)), None);
        assert_eq!(wifi.evaluate(&clean_60, 60, t0 + Duration::from_secs(6)), None);
        assert_eq!(wifi.evaluate(&clean_60, 60, t0 + Duration::from_secs(7)), Some(4));

        // Bufferbloat: RTT jumps from 40ms baseline to 100ms (+60ms queuing delay) -> shrinks down to 1
        let bloated = AbrWindowSample {
            sent_frames: 20,
            dropped_frames: 5,
            avg_send_ms: 65.0,
            max_send_ms: 150,
            avg_ack_rtt_ms: Some(100.0),
            in_flight_saturated: true,
        };
        assert_eq!(wifi.evaluate(&bloated, 60, t0 + Duration::from_secs(9)), None);
        assert_eq!(wifi.evaluate(&bloated, 60, t0 + Duration::from_secs(10)), Some(3));
        assert_eq!(wifi.evaluate(&bloated, 60, t0 + Duration::from_secs(12)), None);
        assert_eq!(wifi.evaluate(&bloated, 60, t0 + Duration::from_secs(13)), Some(2));
        assert_eq!(wifi.evaluate(&bloated, 60, t0 + Duration::from_secs(15)), None);
        assert_eq!(wifi.evaluate(&bloated, 60, t0 + Duration::from_secs(16)), Some(1));

        // USB stays capped at 2 even at 60fps
        let mut usb = InFlightController::new(true, t0);
        for s in 1..20 {
            assert_eq!(usb.evaluate(&clean_60, 60, t0 + Duration::from_secs(s)), None);
        }
        assert_eq!(usb.limit(), 2);
    }

    #[test]
    fn abr_ignores_wifi_psm_high_rtt_without_drops_and_respects_sensitivity() {
        let t0 = Instant::now();
        // Unfocused low-FPS Wi-Fi PSM wakeup latency: 0 drops, 0ms socket send, not saturated,
        // high RTT (220ms). Must NEVER trigger ABR downgrade under ANY sensitivity mode!
        let wifi_psm = AbrWindowSample {
            sent_frames: 11,
            dropped_frames: 0,
            avg_send_ms: 0.0,
            max_send_ms: 0,
            avg_ack_rtt_ms: Some(220.0),
            in_flight_saturated: false,
        };
        for sens in [
            AbrSensitivity::Conservative,
            AbrSensitivity::Balanced,
            AbrSensitivity::Aggressive,
        ] {
            let mut abr = AbrController::with_sensitivity(t0, sens);
            for s in 1..=20 {
                assert_eq!(
                    abr.evaluate(&wifi_psm, t0 + Duration::from_secs(s)),
                    None,
                    "zero-drop Wi-Fi PSM high RTT must never trigger downgrade for {sens:?}"
                );
            }
            assert_eq!(abr.tier(), 0);
        }

        // Moderate congestion (32% drops, 35ms avg send): Aggressive reacts in 2s, Conservative holds!
        let moderate = AbrWindowSample {
            sent_frames: 11,
            dropped_frames: 5,
            avg_send_ms: 35.0,
            max_send_ms: 130,
            avg_ack_rtt_ms: Some(155.0),
            in_flight_saturated: true,
        };
        let mut aggr = AbrController::with_sensitivity(t0, AbrSensitivity::Aggressive);
        let mut cons = AbrController::with_sensitivity(t0, AbrSensitivity::Conservative);
        assert_eq!(aggr.evaluate(&moderate, t0 + Duration::from_secs(1)), None);
        assert_eq!(aggr.evaluate(&moderate, t0 + Duration::from_secs(2)), Some(1));
        for s in 1..=10 {
            assert_eq!(
                cons.evaluate(&moderate, t0 + Duration::from_secs(s)),
                None,
                "Conservative ABR must ignore moderate transient jitter"
            );
        }
        assert_eq!(cons.tier(), 0);
    }

    #[test]
    fn in_flight_controller_recovers_from_transient_low_rtt_outlier() {
        let t0 = Instant::now();
        let mut wifi = InFlightController::new(false, t0);
        // Single bogus 7.4ms RTT sample followed by steady clean 65ms Wi-Fi RTT must expire
        // within the 25s sliding window and expand back up to 4 instead of pinning at 2 for 10min.
        let outlier = AbrWindowSample {
            sent_frames: 45,
            dropped_frames: 0,
            avg_send_ms: 1.0,
            max_send_ms: 4,
            avg_ack_rtt_ms: Some(7.4),
            in_flight_saturated: false,
        };
        let _ = wifi.evaluate(&outlier, 60, t0 + Duration::from_secs(1));

        let steady_65 = AbrWindowSample {
            sent_frames: 45,
            dropped_frames: 0,
            avg_send_ms: 1.5,
            max_send_ms: 8,
            avg_ack_rtt_ms: Some(65.0),
            in_flight_saturated: true,
        };
        for s in 2..=55 {
            let _ = wifi.evaluate(&steady_65, 60, t0 + Duration::from_secs(s));
        }
        assert!(
            wifi.limit() >= 5 && wifi.limit() <= InFlightController::WIFI_MAX_WINDOW,
            "transient 7.4ms RTT outlier must expire within 25s and expand 60fps@65ms RTT window >=5 (got {})",
            wifi.limit()
        );
    }

    #[test]
    fn in_flight_controller_ignores_saturated_wifi_psm_spike_and_expands_60fps_wifi_to_6() {
        let t0 = Instant::now();
        let mut wifi = InFlightController::new(false, t0);
        let mut abr = AbrController::with_sensitivity(t0, AbrSensitivity::Balanced);

        // Live-device scenario: 60fps over Wi-Fi with 48-60ms natural VSync+decode RTT jitter
        // (12ms spread) and fast socket writes must expand above 4 (to >=5, up to 8).
        for s in 1..=30u64 {
            let rtt = if s % 2 == 0 { 48.0 } else { 60.0 };
            let sample = AbrWindowSample {
                sent_frames: 58,
                dropped_frames: 0,
                avg_send_ms: 0.5,
                max_send_ms: 4,
                avg_ack_rtt_ms: Some(rtt),
                in_flight_saturated: true,
            };
            let _ = wifi.evaluate(&sample, 60, t0 + Duration::from_secs(s));
            assert_eq!(
                abr.evaluate(&sample, t0 + Duration::from_secs(s)),
                None,
                "healthy 60fps pipelining must never trigger ABR downgrade"
            );
        }
        assert!(
            wifi.limit() >= 5,
            "60fps Wi-Fi at 48-60ms RTT must expand beyond old cap 4 (got {})",
            wifi.limit()
        );

        // Wi-Fi PSM wakeup spike: avg_send=0.0ms, drops=0, rtt=235ms, EVEN with in_flight_saturated=true
        // must NEVER collapse max_in_flight to 1 or trigger ABR downgrade (expanded_queue_bloat may
        // gently trim toward floor=2, never below 2)!
        for s in 31..=45u64 {
            let psm = AbrWindowSample {
                sent_frames: 25,
                dropped_frames: 0,
                avg_send_ms: 0.0,
                max_send_ms: 1,
                avg_ack_rtt_ms: Some(235.0),
                in_flight_saturated: true,
            };
            let _ = wifi.evaluate(&psm, 30, t0 + Duration::from_secs(s));
            assert_eq!(abr.evaluate(&psm, t0 + Duration::from_secs(s)), None);
            assert!(
                wifi.limit() >= 2,
                "zero-drop zero-send-stall Wi-Fi PSM spike must never collapse max_in_flight below 2 (got {})",
                wifi.limit()
            );
        }
    }

    #[test]
    fn abr_targets_preserve_low_user_configured_fps_floor() {
        // P1-B4: user explicitly configuring 5..=9 fps must NOT be silently boosted to 10 fps.
        for base_fps in 5..=9 {
            let t0 = AbrTargets::compute(0, base_fps, 8, 1920);
            assert_eq!(t0.fps, base_fps, "Tier 0 must preserve user base_fps={base_fps}");
            let t4 = AbrTargets::compute(4, base_fps, 8, 1920);
            assert_eq!(
                t4.fps, base_fps,
                "Tier 4 must not exceed user base_fps={base_fps} or drop below 5"
            );
        }
        // Standard 30fps still respects the 10fps ABR safety floor at Tier 4 (50% -> 15fps)
        assert_eq!(AbrTargets::compute(4, 30, 16, 1920).fps, 15);
        assert_eq!(AbrTargets::compute(4, 15, 16, 1920).fps, 10);

        // Iter-9 P2-C1: sync_manual with oversized manual limit (12 on Wi-Fi / 4 on USB) resets to 2
        // matching SessionRegistry's auto baseline!
        let now = Instant::now();
        let mut wifi_ctrl = InFlightController::new(false, now);
        wifi_ctrl.sync_manual(12, now);
        assert_eq!(wifi_ctrl.limit(), 2);
        let mut usb_ctrl = InFlightController::new(true, now);
        usb_ctrl.sync_manual(4, now);
        assert_eq!(usb_ctrl.limit(), 2);
    }

    #[test]
    fn in_flight_controller_absorbs_wifi_rtt_jitter_and_expands_pending_budget() {
        let t0 = Instant::now();
        let mut wifi = InFlightController::new(false, t0);
        // Simulate fluctuating 30fps Wi-Fi (45..80ms natural RTT jitter, fast socket writes, 0 drops):
        // jitter-aware controller should recognize the spread (~35ms), expand max_in_flight to >=3,
        // and expand IPPP pending_queue budget above the 4-frame/180ms baseline.
        let rtts = [46.0, 74.0, 50.0, 79.0, 48.0, 76.0, 52.0, 78.0];
        for s in 1..=28u64 {
            let rtt = rtts[(s as usize) % rtts.len()];
            let sample = AbrWindowSample {
                sent_frames: 28,
                dropped_frames: 0,
                avg_send_ms: 0.3,
                max_send_ms: 3,
                avg_ack_rtt_ms: Some(rtt),
                in_flight_saturated: true,
            };
            let _ = wifi.evaluate(&sample, 30, t0 + Duration::from_secs(s));
        }
        assert!(
            wifi.rtt_jitter_ms() >= 20.0,
            "expected natural Wi-Fi RTT jitter >=20ms, got {:.1}",
            wifi.rtt_jitter_ms()
        );
        assert!(
            wifi.limit() >= 3,
            "30fps Wi-Fi with 46-79ms jitter must expand max_in_flight to >=3 (got {})",
            wifi.limit()
        );
        let (cap, age) = wifi.suggested_pending_budget();
        assert!(cap >= 6 && age >= Duration::from_millis(240));

        // USB stays tight at (4, 180ms) regardless.
        let usb = InFlightController::new(true, t0);
        assert_eq!(usb.suggested_pending_budget(), (4, Duration::from_millis(180)));
    }

    #[test]
    fn in_flight_controller_avoids_single_slot_oscillation_on_steady_wifi_jitter() {
        let t0 = Instant::now();
        let mut wifi = InFlightController::new(false, t0);
        let rtts = [40.0, 44.0, 52.0, 42.0, 54.0, 41.0, 49.0, 43.0];
        let mut changes = Vec::new();
        for s in 1..=90u64 {
            let rtt = rtts[(s as usize) % rtts.len()];
            let sample = AbrWindowSample {
                sent_frames: 28,
                dropped_frames: 0,
                avg_send_ms: 0.2,
                max_send_ms: 2,
                avg_ack_rtt_ms: Some(rtt),
                in_flight_saturated: s <= 25,
            };
            if let Some(lim) = wifi.evaluate(&sample, 30, t0 + Duration::from_secs(s)) {
                changes.push((s, lim));
            }
        }
        let trims = changes
            .windows(2)
            .filter(|w| w[1].1 < w[0].1)
            .count();
        assert!(
            trims <= 1,
            "steady 30fps Wi-Fi jitter (40-54ms) must not oscillate max_in_flight: {changes:?}"
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// For ALL u32 inputs, `AbrTargets::compute` neither overflows nor leaves its documented bounds.
    #[kani::proof]
    fn abr_targets_total_and_bounded() {
        let tier: u8 = kani::any();
        let t = AbrTargets::compute(tier, kani::any(), kani::any(), kani::any());
        assert!((5..=120).contains(&t.fps));
        assert!((2..=60).contains(&t.bitrate_mbps));
        assert!(t.max_pixel_edge >= 640 && t.max_pixel_edge % 2 == 0);
    }
}
