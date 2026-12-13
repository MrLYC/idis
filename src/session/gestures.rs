//! Edge-swipe gesture state machine and action router for iPad touch input.
//!
//! Recognizes 4 screen-edge horizontal short swipes plus 8 90°-bend ("边缘折滑") gestures
//! relative to the active capture stream size:
//! - Left edge upper half -> swipe right (`left_top_swipe_right`), plus 90° up/down bends
//! - Left edge lower half -> swipe right (`left_bottom_swipe_right`), plus 90° up/down bends
//! - Right edge upper half -> swipe left (`right_top_swipe_left`), plus 90° up/down bends
//! - Right edge lower half -> swipe left (`right_bottom_swipe_left`), plus 90° up/down bends
//!
//! Design invariants:
//! - Touches outside configured active edge zones pass through with zero buffering / zero latency.
//! - Straight swipes with no bend actions configured trigger with zero extra latency on horizontal completion.
//! - When an up/down bend action is configured on that corner, horizontal completion enters `BentWait`
//!   (up to 320ms) to detect a 90° vertical turn, falling back to the straight action on lift or timeout.
//! - Edge taps or vertical/slow drags inside an edge zone gracefully replay the buffered `MouseDown`
//!   so sidebar buttons, window close controls, and scrollbars near screen edges continue to work.
//! - Once a swipe triggers, remaining `MouseDragged` / `MouseUp` events until finger lift are swallowed
//!   so no stray click or drag ever leaks to the host desktop.

use crate::protocol::messages::InputEvent;
use crate::user_config::{EdgeGestureSlot, EdgeGesturesConfig, GestureAction};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Maximum duration for a short edge swipe before falling back to an ordinary drag.
pub const EDGE_SWIPE_MAX_DURATION: Duration = Duration::from_millis(650);

/// Maximum wait duration after the horizontal inward leg before a 90° bend
/// falls back to the straight edge gesture (if configured).
pub const EDGE_BEND_WAIT_TIMEOUT: Duration = Duration::from_millis(320);

/// Local wall-clock date/time components used for screenshot directory (`idis-YYYY-MM-DD`) and filename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalDateTimeParts {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub millis: u32,
}

fn utc_parts_from_unix_secs(secs: i64, millis: u32) -> LocalDateTimeParts {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    LocalDateTimeParts {
        year: y as i32,
        month: m,
        day: d,
        hour: rem / 3600,
        minute: (rem % 3600) / 60,
        second: rem % 60,
        millis,
    }
}

/// Obtain current local system date/time with zero external crate dependencies.
pub fn local_date_time_now() -> LocalDateTimeParts {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let millis = dur.subsec_millis();

    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::SYSTEMTIME;
        use windows_sys::Win32::System::SystemInformation::GetLocalTime;
        let mut st = SYSTEMTIME {
            wYear: 0,
            wMonth: 0,
            wDayOfWeek: 0,
            wDay: 0,
            wHour: 0,
            wMinute: 0,
            wSecond: 0,
            wMilliseconds: 0,
        };
        unsafe { GetLocalTime(&mut st) };
        if st.wYear >= 1970 && (1..=12).contains(&st.wMonth) && (1..=31).contains(&st.wDay) {
            return LocalDateTimeParts {
                year: st.wYear as i32,
                month: st.wMonth as u32,
                day: st.wDay as u32,
                hour: st.wHour as u32,
                minute: st.wMinute as u32,
                second: st.wSecond as u32,
                millis: st.wMilliseconds as u32,
            };
        }
    }

    #[cfg(unix)]
    {
        // Standard POSIX `struct tm` prefix (first 6 `c_int`s) padded to 120 bytes so OS-specific
        // trailing fields (`tm_gmtoff`, `tm_zone`) always fit safely inside the buffer.
        #[repr(C)]
        struct PosixTmBuf {
            tm_sec: std::ffi::c_int,
            tm_min: std::ffi::c_int,
            tm_hour: std::ffi::c_int,
            tm_mday: std::ffi::c_int,
            tm_mon: std::ffi::c_int,
            tm_year: std::ffi::c_int,
            _pad: [u64; 12],
        }
        extern "C" {
            fn localtime_r(timep: *const std::ffi::c_long, result: *mut PosixTmBuf) -> *mut PosixTmBuf;
        }
        let secs = dur.as_secs() as std::ffi::c_long;
        let mut out = PosixTmBuf {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            _pad: [0u64; 12],
        };
        let ptr = unsafe { localtime_r(&secs, &mut out) };
        if !ptr.is_null() {
            return LocalDateTimeParts {
                year: out.tm_year + 1900,
                month: (out.tm_mon + 1).clamp(1, 12) as u32,
                day: out.tm_mday.clamp(1, 31) as u32,
                hour: out.tm_hour.clamp(0, 23) as u32,
                minute: out.tm_min.clamp(0, 59) as u32,
                second: out.tm_sec.clamp(0, 59) as u32,
                millis,
            };
        }
    }

    utc_parts_from_unix_secs(dur.as_secs() as i64, millis)
}

/// Build the dated screenshot directory (`<base_dir>/idis-YYYY-MM-DD`).
pub fn dated_screenshot_dir(base_dir: &Path, parts: LocalDateTimeParts) -> PathBuf {
    base_dir.join(format!(
        "idis-{:04}-{:02}-{:02}",
        parts.year, parts.month, parts.day
    ))
}

/// Create `<dated_dir>` if needed (rejecting symlinks and applying `0o700` permissions on Unix).
pub fn ensure_dated_screenshot_dir(dated_dir: &Path) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(dated_dir) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "拒绝向符号链接目录写入截屏",
            ));
        }
        if !meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "截屏目录路径已存在且不是文件夹",
            ));
        }
    } else {
        std::fs::create_dir_all(dated_dir)?;
    }
    let meta = std::fs::symlink_metadata(dated_dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "截屏保存目录无效或为符号链接",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dated_dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Pick the first non-existent `<stem>.png` (or `<stem>-<n>.png`) path inside `dated_dir`
/// (uses `symlink_metadata` so dangling symlinks are never silently chosen).
pub fn next_unique_png_path(dated_dir: &Path, stem: &str) -> PathBuf {
    let mut seq = 0u64;
    loop {
        let candidate = if seq == 0 {
            dated_dir.join(format!("{stem}.png"))
        } else {
            dated_dir.join(format!("{stem}-{seq}.png"))
        };
        if std::fs::symlink_metadata(&candidate).is_err() || seq >= 1000 {
            return candidate;
        }
        seq += 1;
    }
}

/// Format a readable, lexicographically sortable, cross-platform-safe local timestamp:
/// `YYYY-MM-DD_HH-MM-SS-mmm` (e.g. `2026-12-06_22-35-17-042`).
pub fn format_screenshot_timestamp(parts: LocalDateTimeParts) -> String {
    format!(
        "{:04}-{:02}-{:02}_{:02}-{:02}-{:02}-{:03}",
        parts.year, parts.month, parts.day, parts.hour, parts.minute, parts.second, parts.millis
    )
}

/// Build the dated screenshot directory (`<base_dir>/idis-YYYY-MM-DD`) and PNG file path.
#[cfg(test)]
pub fn build_screenshot_target_path(
    base_dir: &Path,
    parts: LocalDateTimeParts,
    seq: u64,
) -> (PathBuf, PathBuf) {
    let dated_dir = dated_screenshot_dir(base_dir, parts);
    let stem = format!("idis-{}", format_screenshot_timestamp(parts));
    let filename = if seq == 0 {
        format!("{stem}.png")
    } else {
        format!("{stem}-{seq}.png")
    };
    let file_path = dated_dir.join(filename);
    (dated_dir, file_path)
}

/// Live diagnostic snapshot of the most recently recognized edge gesture.
#[derive(Debug, Clone, Serialize)]
pub struct LastGestureSnapshot {
    pub slot: EdgeGestureSlot,
    pub slot_label: String,
    pub action: String,
    pub peer: String,
    pub triggered_at_unix_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
}

impl LastGestureSnapshot {
    pub fn now(
        slot: EdgeGestureSlot,
        action: &GestureAction,
        peer: &str,
        detail: Option<String>,
        blocked_reason: Option<String>,
    ) -> Self {
        let triggered_at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Self {
            slot,
            slot_label: slot.label_zh().to_string(),
            action: action.describe(),
            peer: peer.to_string(),
            triggered_at_unix_ms,
            detail,
            blocked_reason,
        }
    }
}

/// Output of feeding one decoded [`InputEvent`] into [`EdgeGestureTracker`].
#[derive(Debug, Clone, PartialEq)]
pub enum GestureDecision {
    /// Not part of an edge gesture — inject directly as ordinary input.
    Passthrough,
    /// Buffered or consumed as part of an edge gesture — do not inject.
    Swallow,
    /// Buffered edge touch turned out to be a normal tap/drag — replay buffered events in order.
    Replay(Vec<InputEvent>),
    /// An edge swipe completed — execute `action` and swallow remaining tail until finger lift.
    Trigger {
        slot: EdgeGestureSlot,
        action: GestureAction,
        start_x: f64,
        start_y: f64,
    },
}

#[derive(Debug, Clone, Copy)]
struct PendingData {
    slot: EdgeGestureSlot,
    start_x: f64,
    start_y: f64,
    started_at: Instant,
    stream_w: f64,
}

#[derive(Debug, Clone, Copy)]
struct BentWaitData {
    base_slot: EdgeGestureSlot,
    start_x: f64,
    start_y: f64,
    bend_origin_x: f64,
    bend_origin_y: f64,
    entered_at: Instant,
    stream_w: f64,
}

#[derive(Debug, Clone)]
enum TrackerState {
    Idle,
    Pending(PendingData),
    BentWait(BentWaitData),
    Consumed,
}

/// Per-session state machine tracking a single in-progress edge touch.
#[derive(Debug, Clone)]
pub struct EdgeGestureTracker {
    state: TrackerState,
}

impl Default for EdgeGestureTracker {
    fn default() -> Self {
        Self {
            state: TrackerState::Idle,
        }
    }
}

impl EdgeGestureTracker {
    pub fn reset(&mut self) {
        self.state = TrackerState::Idle;
    }

    /// Classify a starting point `(x, y)` inside `(stream_w, stream_h)` into one of the 4 edge slots.
    pub fn classify_edge_slot(
        x: f64,
        y: f64,
        stream_w: f64,
        stream_h: f64,
        edge_zone_pct: u8,
    ) -> Option<EdgeGestureSlot> {
        if stream_w <= 1.0 || stream_h <= 1.0 || !x.is_finite() || !y.is_finite() {
            return None;
        }
        let edge_px = (stream_w * (edge_zone_pct.clamp(3, 25) as f64 / 100.0)).max(16.0);
        let is_top = y < stream_h * 0.5;
        if x <= edge_px {
            Some(if is_top {
                EdgeGestureSlot::LeftTopSwipeRight
            } else {
                EdgeGestureSlot::LeftBottomSwipeRight
            })
        } else if x >= stream_w - edge_px {
            Some(if is_top {
                EdgeGestureSlot::RightTopSwipeLeft
            } else {
                EdgeGestureSlot::RightBottomSwipeLeft
            })
        } else {
            None
        }
    }

    fn bend_threshold_px(stream_w: f64) -> f64 {
        (stream_w * 0.035).clamp(24.0, 56.0)
    }

    fn detect_bend_slot(
        base_slot: EdgeGestureSlot,
        dx: f64,
        dy: f64,
        bend_px: f64,
    ) -> Option<EdgeGestureSlot> {
        if dy.abs() >= bend_px && dy.abs() >= dx.abs() * 1.15 {
            let (up_slot, down_slot) = base_slot.bend_slots()?;
            Some(if dy < 0.0 { up_slot } else { down_slot })
        } else {
            None
        }
    }

    fn trigger_or_swallow(
        slot: EdgeGestureSlot,
        action: GestureAction,
        start_x: f64,
        start_y: f64,
    ) -> GestureDecision {
        if action.is_none() {
            GestureDecision::Swallow
        } else {
            GestureDecision::Trigger {
                slot,
                action,
                start_x,
                start_y,
            }
        }
    }

    /// Process an incoming decoded touch/input event with explicit timestamp `now` (deterministic for tests).
    pub fn on_event(
        &mut self,
        event: &InputEvent,
        stream_size: (u32, u32),
        cfg: &EdgeGesturesConfig,
        now: Instant,
    ) -> GestureDecision {
        if !cfg.enabled {
            self.state = TrackerState::Idle;
            return GestureDecision::Passthrough;
        }

        let stream_w = stream_size.0 as f64;
        let stream_h = stream_size.1 as f64;

        match *event {
            InputEvent::MouseDown {
                x,
                y,
                right_click,
                tap_count,
            } => self.on_mouse_down(
                (x, y),
                right_click,
                tap_count,
                (stream_w, stream_h),
                cfg,
                now,
            ),
            InputEvent::MouseDragged { x, y } => self.on_mouse_dragged(x, y, cfg, now),
            InputEvent::MouseMoved { x, y }
                if matches!(self.state, TrackerState::BentWait(_)) =>
            {
                self.on_mouse_dragged(x, y, cfg, now)
            }
            InputEvent::MouseUp {
                x,
                y,
                double_click,
            } => self.on_mouse_up(x, y, double_click, cfg, now),
            _ if matches!(self.state, TrackerState::BentWait(_)) => GestureDecision::Swallow,
            // Keyboard / scroll events are never buffered by the single-finger edge-swipe tracker.
            _ => GestureDecision::Passthrough,
        }
    }

    fn on_mouse_down(
        &mut self,
        pos: (f64, f64),
        right_click: bool,
        tap_count: u8,
        stream_dims: (f64, f64),
        cfg: &EdgeGesturesConfig,
        now: Instant,
    ) -> GestureDecision {
        let (x, y) = pos;
        let (stream_w, stream_h) = stream_dims;
        // Always reset stale state if a prior MouseUp was dropped over the network.
        self.state = TrackerState::Idle;
        if right_click || tap_count >= 2 {
            return GestureDecision::Passthrough;
        }
        let Some(slot) = Self::classify_edge_slot(x, y, stream_w, stream_h, cfg.edge_zone_pct)
        else {
            return GestureDecision::Passthrough;
        };
        if !cfg.corner_has_any_action(slot) {
            return GestureDecision::Passthrough;
        }
        self.state = TrackerState::Pending(PendingData {
            slot,
            start_x: x,
            start_y: y,
            started_at: now,
            stream_w,
        });
        GestureDecision::Swallow
    }

    fn on_mouse_dragged(
        &mut self,
        x: f64,
        y: f64,
        cfg: &EdgeGesturesConfig,
        now: Instant,
    ) -> GestureDecision {
        match self.state {
            TrackerState::Idle => GestureDecision::Passthrough,
            TrackerState::Consumed => GestureDecision::Swallow,
            TrackerState::Pending(p) => self.on_pending_drag(p, x, y, cfg, now),
            TrackerState::BentWait(b) => self.on_bent_wait_drag(b, x, y, cfg, now),
        }
    }

    fn on_pending_drag(
        &mut self,
        p: PendingData,
        x: f64,
        y: f64,
        cfg: &EdgeGesturesConfig,
        now: Instant,
    ) -> GestureDecision {
        let dx = x - p.start_x;
        let dy = y - p.start_y;
        let inward_dx = if p.slot.is_left_edge() { dx } else { -dx };
        let min_swipe_px =
            (p.stream_w * (cfg.min_swipe_pct.clamp(3, 30) as f64 / 100.0)).max(24.0);
        let elapsed = now.saturating_duration_since(p.started_at);

        if elapsed <= EDGE_SWIPE_MAX_DURATION
            && inward_dx >= min_swipe_px
            && dy.abs() <= inward_dx * 0.85
        {
            if cfg.has_bend_actions(p.slot) {
                self.state = TrackerState::BentWait(BentWaitData {
                    base_slot: p.slot,
                    start_x: p.start_x,
                    start_y: p.start_y,
                    bend_origin_x: x,
                    bend_origin_y: y,
                    entered_at: now,
                    stream_w: p.stream_w,
                });
                return GestureDecision::Swallow;
            }
            let action = cfg.action_for(p.slot).clone();
            self.state = TrackerState::Consumed;
            return Self::trigger_or_swallow(p.slot, action, p.start_x, p.start_y);
        }

        // Fall back to a normal drag if the user moves mostly vertically (scrollbar),
        // moves outward toward the bezel, or holds beyond the short-swipe window.
        if elapsed > EDGE_SWIPE_MAX_DURATION || dy.abs() > min_swipe_px * 1.25 || inward_dx < -16.0
        {
            self.state = TrackerState::Idle;
            return GestureDecision::Replay(vec![
                InputEvent::MouseDown {
                    x: p.start_x,
                    y: p.start_y,
                    right_click: false,
                    tap_count: 1,
                },
                InputEvent::MouseDragged { x, y },
            ]);
        }

        GestureDecision::Swallow
    }

    fn on_bent_wait_drag(
        &mut self,
        b: BentWaitData,
        x: f64,
        y: f64,
        cfg: &EdgeGesturesConfig,
        now: Instant,
    ) -> GestureDecision {
        let dx = x - b.bend_origin_x;
        let dy = y - b.bend_origin_y;
        let bend_px = Self::bend_threshold_px(b.stream_w);

        if let Some(bent_slot) = Self::detect_bend_slot(b.base_slot, dx, dy, bend_px) {
            let bent_action = cfg.action_for(bent_slot).clone();
            if !bent_action.is_none() {
                self.state = TrackerState::Consumed;
                return GestureDecision::Trigger {
                    slot: bent_slot,
                    action: bent_action,
                    start_x: b.start_x,
                    start_y: b.start_y,
                };
            }
            if cfg.action_for(b.base_slot).is_none() {
                self.state = TrackerState::Consumed;
                return GestureDecision::Swallow;
            }
        }

        if now.saturating_duration_since(b.entered_at) >= EDGE_BEND_WAIT_TIMEOUT {
            let action = cfg.action_for(b.base_slot).clone();
            self.state = TrackerState::Consumed;
            return Self::trigger_or_swallow(b.base_slot, action, b.start_x, b.start_y);
        }

        // Keep tracking the 90° corner forward while the finger slides horizontally inward.
        let inward_dx = if b.base_slot.is_left_edge() { dx } else { -dx };
        if inward_dx > 0.0 && dy.abs() < bend_px * 0.5 {
            if let TrackerState::BentWait(ref mut cur) = self.state {
                cur.bend_origin_x = x;
            }
        }

        GestureDecision::Swallow
    }

    fn on_mouse_up(
        &mut self,
        x: f64,
        y: f64,
        double_click: bool,
        cfg: &EdgeGesturesConfig,
        now: Instant,
    ) -> GestureDecision {
        match self.state {
            TrackerState::Idle => GestureDecision::Passthrough,
            TrackerState::Consumed => {
                self.state = TrackerState::Idle;
                GestureDecision::Swallow
            }
            TrackerState::Pending(p) => self.on_pending_up(p, x, y, double_click, cfg, now),
            TrackerState::BentWait(b) => self.on_bent_wait_up(b, x, y, cfg),
        }
    }

    fn on_pending_up(
        &mut self,
        p: PendingData,
        x: f64,
        y: f64,
        double_click: bool,
        cfg: &EdgeGesturesConfig,
        now: Instant,
    ) -> GestureDecision {
        self.state = TrackerState::Idle;
        let dx = x - p.start_x;
        let dy = y - p.start_y;
        let inward_dx = if p.slot.is_left_edge() { dx } else { -dx };
        let min_swipe_px =
            (p.stream_w * (cfg.min_swipe_pct.clamp(3, 30) as f64 / 100.0)).max(24.0);
        let elapsed = now.saturating_duration_since(p.started_at);

        // Support ultra-fast flicks that jump directly from Began to Ended without
        // an intermediate Moved packet.
        if elapsed <= EDGE_SWIPE_MAX_DURATION
            && inward_dx >= min_swipe_px
            && dy.abs() <= inward_dx * 0.85
        {
            let action = cfg.action_for(p.slot).clone();
            return Self::trigger_or_swallow(p.slot, action, p.start_x, p.start_y);
        }

        // Otherwise it was an ordinary tap near the edge -> replay down + up cleanly!
        GestureDecision::Replay(vec![
            InputEvent::MouseDown {
                x: p.start_x,
                y: p.start_y,
                right_click: false,
                tap_count: 1,
            },
            InputEvent::MouseUp {
                x,
                y,
                double_click,
            },
        ])
    }

    fn on_bent_wait_up(
        &mut self,
        b: BentWaitData,
        x: f64,
        y: f64,
        cfg: &EdgeGesturesConfig,
    ) -> GestureDecision {
        self.state = TrackerState::Idle;
        let dx = x - b.bend_origin_x;
        let dy = y - b.bend_origin_y;
        let bend_px = Self::bend_threshold_px(b.stream_w);
        if let Some(bent_slot) = Self::detect_bend_slot(b.base_slot, dx, dy, bend_px) {
            let bent_action = cfg.action_for(bent_slot).clone();
            if !bent_action.is_none() {
                return GestureDecision::Trigger {
                    slot: bent_slot,
                    action: bent_action,
                    start_x: b.start_x,
                    start_y: b.start_y,
                };
            }
        }
        let action = cfg.action_for(b.base_slot).clone();
        Self::trigger_or_swallow(b.base_slot, action, b.start_x, b.start_y)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled_cfg() -> EdgeGesturesConfig {
        EdgeGesturesConfig {
            enabled: true,
            edge_zone_pct: 8,
            min_swipe_pct: 6,
            screenshot_dir: String::new(),
            move_cursor_on_hotkey: false,
            left_top_swipe_right: GestureAction::Hotkey {
                keys: "ctrl+left".into(),
                move_cursor_to_ipad: None,
            },
            left_bottom_swipe_right: GestureAction::Hotkey {
                keys: "cmd+tab".into(),
                move_cursor_to_ipad: None,
            },
            right_top_swipe_left: GestureAction::TogglePause,
            right_bottom_swipe_left: GestureAction::ToggleInput,
            ..Default::default()
        }
    }

    #[test]
    fn recognizes_all_four_edge_swipes_and_swallows_tail() {
        let cfg = enabled_cfg();
        let size = (2048, 1536);
        let t0 = Instant::now();

        let cases = [
            (
                EdgeGestureSlot::LeftTopSwipeRight,
                (30.0, 200.0),
                (200.0, 215.0),
                cfg.left_top_swipe_right.clone(),
            ),
            (
                EdgeGestureSlot::LeftBottomSwipeRight,
                (30.0, 1200.0),
                (210.0, 1180.0),
                cfg.left_bottom_swipe_right.clone(),
            ),
            (
                EdgeGestureSlot::RightTopSwipeLeft,
                (2020.0, 300.0),
                (1840.0, 310.0),
                cfg.right_top_swipe_left.clone(),
            ),
            (
                EdgeGestureSlot::RightBottomSwipeLeft,
                (2015.0, 1300.0),
                (1820.0, 1285.0),
                cfg.right_bottom_swipe_left.clone(),
            ),
        ];

        for (expected_slot, (sx, sy), (ex, ey), expected_action) in cases {
            let mut tr = EdgeGestureTracker::default();
            let d1 = tr.on_event(
                &InputEvent::MouseDown {
                    x: sx,
                    y: sy,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            );
            assert_eq!(d1, GestureDecision::Swallow);

            let d2 = tr.on_event(
                &InputEvent::MouseDragged { x: ex, y: ey },
                size,
                &cfg,
                t0 + Duration::from_millis(80),
            );
            assert_eq!(
                d2,
                GestureDecision::Trigger {
                    slot: expected_slot,
                    action: expected_action,
                    start_x: sx,
                    start_y: sy,
                }
            );

            // Subsequent drag and release must be swallowed without leaking clicks.
            assert_eq!(
                tr.on_event(
                    &InputEvent::MouseDragged {
                        x: ex + 5.0,
                        y: ey
                    },
                    size,
                    &cfg,
                    t0 + Duration::from_millis(120),
                ),
                GestureDecision::Swallow
            );
            assert_eq!(
                tr.on_event(
                    &InputEvent::MouseUp {
                        x: ex + 5.0,
                        y: ey,
                        double_click: false,
                    },
                    size,
                    &cfg,
                    t0 + Duration::from_millis(150),
                ),
                GestureDecision::Swallow
            );
        }
    }

    #[test]
    fn edge_tap_and_vertical_drag_replay_normal_mouse_events() {
        let cfg = enabled_cfg();
        let size = (2048, 1536);
        let t0 = Instant::now();
        let mut tr = EdgeGestureTracker::default();

        // 1) Tap near left-top edge (e.g. clicking macOS red close button) -> replays down + up.
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 24.0,
                    y: 40.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        let up = tr.on_event(
            &InputEvent::MouseUp {
                x: 28.0,
                y: 42.0,
                double_click: false,
            },
            size,
            &cfg,
            t0 + Duration::from_millis(60),
        );
        assert_eq!(
            up,
            GestureDecision::Replay(vec![
                InputEvent::MouseDown {
                    x: 24.0,
                    y: 40.0,
                    right_click: false,
                    tap_count: 1,
                },
                InputEvent::MouseUp {
                    x: 28.0,
                    y: 42.0,
                    double_click: false,
                },
            ])
        );

        // 2) Vertical scrollbar drag near right edge -> replays down + drag cleanly.
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 2030.0,
                    y: 300.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        let vdrag = tr.on_event(
            &InputEvent::MouseDragged {
                x: 2025.0,
                y: 520.0,
            },
            size,
            &cfg,
            t0 + Duration::from_millis(90),
        );
        assert_eq!(
            vdrag,
            GestureDecision::Replay(vec![
                InputEvent::MouseDown {
                    x: 2030.0,
                    y: 300.0,
                    right_click: false,
                    tap_count: 1,
                },
                InputEvent::MouseDragged {
                    x: 2025.0,
                    y: 520.0,
                },
            ])
        );
    }

    #[test]
    fn center_touch_and_unbound_edge_slot_passthrough_zero_delay() {
        let mut cfg = enabled_cfg();
        cfg.left_top_swipe_right = GestureAction::None;
        let size = (2048, 1536);
        let t0 = Instant::now();
        let mut tr = EdgeGestureTracker::default();

        // Center touch -> immediate Passthrough
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 1024.0,
                    y: 768.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Passthrough
        );

        // Unbound left-top edge -> immediate Passthrough (no tap buffering)
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 20.0,
                    y: 200.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Passthrough
        );
    }

    #[test]
    fn fast_flick_without_drag_packet_still_triggers_on_mouse_up() {
        let cfg = enabled_cfg();
        let size = (2048, 1536);
        let t0 = Instant::now();
        let mut tr = EdgeGestureTracker::default();

        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 2020.0,
                    y: 200.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseUp {
                    x: 1850.0,
                    y: 210.0,
                    double_click: false,
                },
                size,
                &cfg,
                t0 + Duration::from_millis(50),
            ),
            GestureDecision::Trigger {
                slot: EdgeGestureSlot::RightTopSwipeLeft,
                action: GestureAction::TogglePause,
                start_x: 2020.0,
                start_y: 200.0,
            }
        );
    }

    #[test]
    fn screenshot_target_path_uses_idis_date_folder_format() {
        let parts = LocalDateTimeParts {
            year: 2026,
            month: 11,
            day: 28,
            hour: 0,
            minute: 35,
            second: 9,
            millis: 42,
        };
        let (dir, file) = build_screenshot_target_path(Path::new("/tmp/shots"), parts, 0);
        assert_eq!(dir, PathBuf::from("/tmp/shots/idis-2026-11-28"));
        assert_eq!(
            file,
            PathBuf::from("/tmp/shots/idis-2026-11-28/idis-2026-11-28_00-35-09-042.png")
        );

        let (_dir2, file2) = build_screenshot_target_path(Path::new("/tmp/shots"), parts, 2);
        assert_eq!(
            file2,
            PathBuf::from("/tmp/shots/idis-2026-11-28/idis-2026-11-28_00-35-09-042-2.png")
        );

        // Verify local_date_time_now returns valid ranges.
        let now = local_date_time_now();
        assert!(now.year >= 2020);
        assert!((1..=12).contains(&now.month));
        assert!((1..=31).contains(&now.day));
    }

    #[test]
    fn zero_latency_straight_swipe_triggers_immediately_without_bend_actions() {
        let cfg = enabled_cfg();
        let size = (2048, 1536);
        let t0 = Instant::now();
        let mut tr = EdgeGestureTracker::default();

        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 20.0,
                    y: 200.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        // Triggers on the very first horizontal drag crossing min_swipe_px (no 320ms wait).
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 200.0, y: 205.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(30),
            ),
            GestureDecision::Trigger {
                slot: EdgeGestureSlot::LeftTopSwipeRight,
                action: cfg.left_top_swipe_right.clone(),
                start_x: 20.0,
                start_y: 200.0,
            }
        );
    }

    #[test]
    fn bend_90_left_top_up_and_down_track_corner_forward() {
        let mut cfg = enabled_cfg();
        cfg.left_top_swipe_right_up = GestureAction::ToggleAnnotation;
        cfg.left_top_swipe_right_down = GestureAction::ClearAnnotations;
        let size = (2048, 1536);
        let t0 = Instant::now();

        // 1) Left-top: swipe right, keep sliding right, then bend 90° UP.
        let mut tr = EdgeGestureTracker::default();
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 25.0,
                    y: 300.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        // Crosses min_swipe_px -> enters BentWait (Swallow).
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 180.0, y: 302.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(50),
            ),
            GestureDecision::Swallow
        );
        // Continues sliding horizontally -> advances bend_origin_x naturally.
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 300.0, y: 305.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(90),
            ),
            GestureDecision::Swallow
        );
        // Unrelated event during BentWait is swallowed without breaking the bend.
        assert_eq!(
            tr.on_event(
                &InputEvent::Scroll { dx: 0.0, dy: -5.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(100),
            ),
            GestureDecision::Swallow
        );
        // Sharp 90° turn UP from x=300 -> triggers LeftTopSwipeRightUp!
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 306.0, y: 230.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(130),
            ),
            GestureDecision::Trigger {
                slot: EdgeGestureSlot::LeftTopSwipeRightUp,
                action: GestureAction::ToggleAnnotation,
                start_x: 25.0,
                start_y: 300.0,
            }
        );
        // Tail lift is swallowed.
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseUp {
                    x: 306.0,
                    y: 225.0,
                    double_click: false,
                },
                size,
                &cfg,
                t0 + Duration::from_millis(160),
            ),
            GestureDecision::Swallow
        );

        // 2) Left-top: swipe right then bend 90° DOWN -> triggers LeftTopSwipeRightDown!
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 25.0,
                    y: 300.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 190.0, y: 305.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(50),
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 196.0, y: 380.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(110),
            ),
            GestureDecision::Trigger {
                slot: EdgeGestureSlot::LeftTopSwipeRightDown,
                action: GestureAction::ClearAnnotations,
                start_x: 25.0,
                start_y: 300.0,
            }
        );
    }

    #[test]
    fn bend_90_right_top_up_and_right_bottom_down() {
        let mut cfg = enabled_cfg();
        cfg.right_top_swipe_left_up = GestureAction::Screenshot;
        cfg.right_bottom_swipe_left_down = GestureAction::ToggleLowPower;
        let size = (2048, 1536);
        let t0 = Instant::now();
        let mut tr = EdgeGestureTracker::default();

        // 1) Right-top: swipe left, continue sliding left, then bend 90° UP.
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 2020.0,
                    y: 350.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged {
                    x: 1850.0,
                    y: 352.0
                },
                size,
                &cfg,
                t0 + Duration::from_millis(50),
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged {
                    x: 1740.0,
                    y: 355.0
                },
                size,
                &cfg,
                t0 + Duration::from_millis(90),
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged {
                    x: 1734.0,
                    y: 280.0
                },
                size,
                &cfg,
                t0 + Duration::from_millis(130),
            ),
            GestureDecision::Trigger {
                slot: EdgeGestureSlot::RightTopSwipeLeftUp,
                action: GestureAction::Screenshot,
                start_x: 2020.0,
                start_y: 350.0,
            }
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseUp {
                    x: 1734.0,
                    y: 275.0,
                    double_click: false,
                },
                size,
                &cfg,
                t0 + Duration::from_millis(160),
            ),
            GestureDecision::Swallow
        );

        // 2) Right-bottom: swipe left then bend 90° DOWN.
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 2020.0,
                    y: 1200.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged {
                    x: 1840.0,
                    y: 1205.0
                },
                size,
                &cfg,
                t0 + Duration::from_millis(50),
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged {
                    x: 1835.0,
                    y: 1280.0
                },
                size,
                &cfg,
                t0 + Duration::from_millis(110),
            ),
            GestureDecision::Trigger {
                slot: EdgeGestureSlot::RightBottomSwipeLeftDown,
                action: GestureAction::ToggleLowPower,
                start_x: 2020.0,
                start_y: 1200.0,
            }
        );
    }

    #[test]
    fn bent_wait_falls_back_to_straight_on_lift_and_on_timeout() {
        let mut cfg = enabled_cfg();
        cfg.left_top_swipe_right_up = GestureAction::ToggleAnnotation;
        let size = (2048, 1536);
        let t0 = Instant::now();
        let mut tr = EdgeGestureTracker::default();

        // 1) Fallback on finger lift (MouseUp) without bending.
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 24.0,
                    y: 250.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 200.0, y: 255.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(60),
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseUp {
                    x: 215.0,
                    y: 258.0,
                    double_click: false,
                },
                size,
                &cfg,
                t0 + Duration::from_millis(120),
            ),
            GestureDecision::Trigger {
                slot: EdgeGestureSlot::LeftTopSwipeRight,
                action: cfg.left_top_swipe_right.clone(),
                start_x: 24.0,
                start_y: 250.0,
            }
        );

        // 2) Fallback on 320ms timeout without bending.
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 24.0,
                    y: 250.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 200.0, y: 252.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(50),
            ),
            GestureDecision::Swallow
        );
        // Before 320ms elapsed since BentWait entry -> still waiting.
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 220.0, y: 255.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(300),
            ),
            GestureDecision::Swallow
        );
        // At >= 320ms since BentWait entry (50 + 320 = 370ms) -> triggers straight!
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 230.0, y: 255.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(370),
            ),
            GestureDecision::Trigger {
                slot: EdgeGestureSlot::LeftTopSwipeRight,
                action: cfg.left_top_swipe_right.clone(),
                start_x: 24.0,
                start_y: 250.0,
            }
        );
        // Subsequent MouseUp is swallowed because state is Consumed.
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseUp {
                    x: 230.0,
                    y: 255.0,
                    double_click: false,
                },
                size,
                &cfg,
                t0 + Duration::from_millis(420),
            ),
            GestureDecision::Swallow
        );
    }

    #[test]
    fn bend_only_corner_does_not_falsely_trigger_straight_on_lift_or_timeout() {
        let mut cfg = enabled_cfg();
        cfg.left_top_swipe_right = GestureAction::None;
        cfg.left_top_swipe_right_up = GestureAction::ToggleAnnotation;
        let size = (2048, 1536);
        let t0 = Instant::now();
        let mut tr = EdgeGestureTracker::default();

        // 1) Straight swipe + lift -> must Swallow (NOT trigger straight!).
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 20.0,
                    y: 250.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 200.0, y: 252.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(50),
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseUp {
                    x: 210.0,
                    y: 252.0,
                    double_click: false,
                },
                size,
                &cfg,
                t0 + Duration::from_millis(100),
            ),
            GestureDecision::Swallow
        );

        // 2) Straight swipe + timeout -> must Swallow cleanly.
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 20.0,
                    y: 250.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 200.0, y: 252.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(50),
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 210.0, y: 252.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(400),
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseUp {
                    x: 210.0,
                    y: 252.0,
                    double_click: false,
                },
                size,
                &cfg,
                t0 + Duration::from_millis(450),
            ),
            GestureDecision::Swallow
        );

        // 3) Bending in the configured UP direction still triggers!
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 20.0,
                    y: 250.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 200.0, y: 252.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(50),
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 205.0, y: 180.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(100),
            ),
            GestureDecision::Trigger {
                slot: EdgeGestureSlot::LeftTopSwipeRightUp,
                action: GestureAction::ToggleAnnotation,
                start_x: 20.0,
                start_y: 250.0,
            }
        );

        // 4) Bending in the unconfigured DOWN direction cancels cleanly without leaking.
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDown {
                    x: 20.0,
                    y: 250.0,
                    right_click: false,
                    tap_count: 1,
                },
                size,
                &cfg,
                t0,
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 200.0, y: 252.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(50),
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseDragged { x: 205.0, y: 330.0 },
                size,
                &cfg,
                t0 + Duration::from_millis(100),
            ),
            GestureDecision::Swallow
        );
        assert_eq!(
            tr.on_event(
                &InputEvent::MouseUp {
                    x: 205.0,
                    y: 330.0,
                    double_click: false,
                },
                size,
                &cfg,
                t0 + Duration::from_millis(140),
            ),
            GestureDecision::Swallow
        );
    }
}
