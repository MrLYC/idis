//! Unified YAML configuration file (`~/.config/idis.yaml`) storing trusted devices
//! (deterministic handshake fingerprint auth), per-device connection preferences, and global host settings.

use crate::config::{AbrSensitivity, IpadScreenMode, LockAction, WebScreenMode};
use crate::protocol::messages::{
    InputEvent, KEY_MOD_ALT, KEY_MOD_CTRL, KEY_MOD_META, KEY_MOD_SHIFT,
};
use crate::trust::{normalize_fingerprint, TrustedDevice};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

fn default_true() -> bool {
    true
}

fn default_max_extended_screens() -> usize {
    2
}

fn default_max_in_flight() -> u32 {
    2
}

fn default_lock_delay_secs() -> u64 {
    10
}

fn default_port_idle_close_secs() -> u64 {
    300
}

pub const DEFAULT_TRUST_TTL_HOURS: u64 = 72;
pub const DEFAULT_TRUST_CLEANUP_MINS: u64 = 120;
pub const DEFAULT_ADMIN_COOKIE_TTL_HOURS: u64 = 720;
pub const MIN_ADMIN_COOKIE_TTL_HOURS: u64 = 1;
pub const MAX_ADMIN_COOKIE_TTL_HOURS: u64 = 8_760;

pub const DEFAULT_AUTH_FAIL_COOLDOWN_SECS: u64 = 60;
pub const MIN_AUTH_FAIL_COOLDOWN_SECS: u64 = 1;
pub const MAX_AUTH_FAIL_COOLDOWN_SECS: u64 = 3_600;
pub const DEFAULT_AUTH_FAIL_MAX_ATTEMPTS: u64 = 8;
pub const MIN_AUTH_FAIL_MAX_ATTEMPTS: u64 = 1;
pub const MAX_AUTH_FAIL_MAX_ATTEMPTS: u64 = 100;
pub const MAX_AUTH_BAN_SECS: u64 = 86_400;

pub fn validate_auth_fail_policy(cooldown_secs: u64, max_attempts: u64) -> Result<()> {
    if !(MIN_AUTH_FAIL_COOLDOWN_SECS..=MAX_AUTH_FAIL_COOLDOWN_SECS).contains(&cooldown_secs) {
        return Err(anyhow!(
            "口令错误冷却时间需在 {MIN_AUTH_FAIL_COOLDOWN_SECS} ~ {MAX_AUTH_FAIL_COOLDOWN_SECS} 秒之间"
        ));
    }
    if !(MIN_AUTH_FAIL_MAX_ATTEMPTS..=MAX_AUTH_FAIL_MAX_ATTEMPTS).contains(&max_attempts) {
        return Err(anyhow!(
            "口令错误上限需在 {MIN_AUTH_FAIL_MAX_ATTEMPTS} ~ {MAX_AUTH_FAIL_MAX_ATTEMPTS} 次之间"
        ));
    }
    Ok(())
}

/// Exponential-backoff ban duration in seconds for consecutive passcode-failure strikes.
/// Strike 1 = `cooldown_secs * max_attempts`; strike k = `cooldown_secs * max_attempts * 2^(k-1)`,
/// saturating and capped at `MAX_AUTH_BAN_SECS` (24h).
pub fn auth_fail_backoff_secs(cooldown_secs: u64, max_attempts: u64, strike: u32) -> u64 {
    let base = cooldown_secs.max(1).saturating_mul(max_attempts.max(1));
    if strike <= 1 || base >= MAX_AUTH_BAN_SECS {
        return base.min(MAX_AUTH_BAN_SECS);
    }
    let shift = strike - 1;
    if shift >= 17 {
        return MAX_AUTH_BAN_SECS;
    }
    base.saturating_mul(1u64 << shift).min(MAX_AUTH_BAN_SECS)
}

fn default_auth_fail_cooldown_secs() -> u64 {
    DEFAULT_AUTH_FAIL_COOLDOWN_SECS
}

fn default_auth_fail_max_attempts() -> u64 {
    DEFAULT_AUTH_FAIL_MAX_ATTEMPTS
}

fn is_default_auth_fail_cooldown_secs(v: &u64) -> bool {
    *v == DEFAULT_AUTH_FAIL_COOLDOWN_SECS
}

fn is_default_auth_fail_max_attempts(v: &u64) -> bool {
    *v == DEFAULT_AUTH_FAIL_MAX_ATTEMPTS
}

pub const DEFAULT_WIFI_SEND_TIMEOUT_SECS: u64 = 8;
pub const MIN_WIFI_SEND_TIMEOUT_SECS: u64 = 3;
pub const MAX_WIFI_SEND_TIMEOUT_SECS: u64 = 30;

pub const DEFAULT_DYNAMIC_PORT_MIN: u16 = 53434;
pub const DEFAULT_DYNAMIC_PORT_MAX: u16 = 59898;
pub const MIN_DYNAMIC_PORT: u16 = 1024;
pub const MIN_DYNAMIC_PORT_SPAN: u16 = 3;

pub fn default_dynamic_port_min() -> u16 {
    DEFAULT_DYNAMIC_PORT_MIN
}

pub fn default_dynamic_port_max() -> u16 {
    DEFAULT_DYNAMIC_PORT_MAX
}

fn is_default_dynamic_port_min(v: &u16) -> bool {
    *v == DEFAULT_DYNAMIC_PORT_MIN
}

fn is_default_dynamic_port_max(v: &u16) -> bool {
    *v == DEFAULT_DYNAMIC_PORT_MAX
}

/// Validate a dynamic random TCP port range `(min, max)` shared by iPad Wi-Fi and Web Viewer listeners.
/// Requires non-privileged ports (`>= 1024`) and at least 3 ports (`max - min + 1 >= 3`) so telemetry,
/// data, and Web Viewer listeners can all bind simultaneously.
/// Pure validity rule behind [`normalize_dynamic_port_range`] (kept message-free so it can be model-checked).
pub fn dynamic_port_range_is_valid(min: u16, max: u16) -> bool {
    min >= MIN_DYNAMIC_PORT
        && max >= min
        && u32::from(max) - u32::from(min) + 1 >= u32::from(MIN_DYNAMIC_PORT_SPAN)
}

pub fn normalize_dynamic_port_range(min: u16, max: u16) -> Result<(u16, u16)> {
    if min < MIN_DYNAMIC_PORT {
        return Err(anyhow!(
            "随机端口起始值不能小于 {MIN_DYNAMIC_PORT}（避免占用系统特权端口），当前: {min}"
        ));
    }
    if max < min {
        return Err(anyhow!(
            "随机端口结束值（{max}）不能小于起始值（{min}）"
        ));
    }
    if u32::from(max) - u32::from(min) + 1 < u32::from(MIN_DYNAMIC_PORT_SPAN) {
        return Err(anyhow!(
            "随机端口范围至少需要包含 {MIN_DYNAMIC_PORT_SPAN} 个端口（供 iPad 控制/数据与网页副屏同时监听），当前: {min}-{max}"
        ));
    }
    debug_assert!(dynamic_port_range_is_valid(min, max));
    Ok((min, max))
}

/// Parse `"MIN-MAX"` (e.g. `"53434-59898"`) into a validated `(min, max)` port range.
pub fn parse_dynamic_port_range(raw: &str) -> Result<(u16, u16)> {
    let trimmed = raw.trim();
    let Some((lhs, rhs)) = trimmed.split_once('-') else {
        return Err(anyhow!(
            "随机端口范围格式无效: {trimmed:?}（应为 起始端口-结束端口，如 53434-59898）"
        ));
    };
    let min: u16 = lhs
        .trim()
        .parse()
        .with_context(|| format!("随机端口起始值无效: {:?}", lhs.trim()))?;
    let max: u16 = rhs
        .trim()
        .parse()
        .with_context(|| format!("随机端口结束值无效: {:?}", rhs.trim()))?;
    normalize_dynamic_port_range(min, max)
}

fn default_wifi_send_timeout_secs() -> u64 {
    DEFAULT_WIFI_SEND_TIMEOUT_SECS
}

fn default_trust_ttl_hours() -> u64 {
    DEFAULT_TRUST_TTL_HOURS
}

fn default_trust_cleanup_mins() -> u64 {
    DEFAULT_TRUST_CLEANUP_MINS
}

fn default_admin_cookie_ttl_hours() -> u64 {
    DEFAULT_ADMIN_COOKIE_TTL_HOURS
}

fn default_fps() -> u32 {
    30
}

fn default_bitrate_mbps() -> u32 {
    16
}

fn default_hidpi() -> u32 {
    1
}

fn default_web_width() -> u32 {
    1280
}

fn default_web_height() -> u32 {
    720
}

fn default_main_loop_ms() -> u64 {
    250
}

fn default_cursor_poll_ms() -> u64 {
    8
}

fn default_usb_retry_ms() -> u64 {
    1000
}

fn default_admin_poll_ms() -> u64 {
    2000
}

/// Active-state polling intervals persisted in `~/.config/idis.yaml` (all in milliseconds).
/// Note: idle standby (0 active connections) is event-driven with zero periodic wakeups regardless
/// of these values; these intervals govern active sessions, USB retries, and Web Admin polling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollingConfigSection {
    #[serde(default = "default_main_loop_ms")]
    pub main_loop_ms: u64,
    #[serde(default = "default_cursor_poll_ms")]
    pub cursor_poll_ms: u64,
    #[serde(default = "default_usb_retry_ms")]
    pub usb_retry_ms: u64,
    #[serde(default = "default_admin_poll_ms")]
    pub admin_poll_ms: u64,
}

impl Default for PollingConfigSection {
    fn default() -> Self {
        Self {
            main_loop_ms: default_main_loop_ms(),
            cursor_poll_ms: default_cursor_poll_ms(),
            usb_retry_ms: default_usb_retry_ms(),
            admin_poll_ms: default_admin_poll_ms(),
        }
    }
}

impl PollingConfigSection {
    pub fn low_power_defaults() -> Self {
        Self {
            main_loop_ms: 500,
            cursor_poll_ms: 50,
            usb_retry_ms: 3000,
            admin_poll_ms: 5000,
        }
    }

    pub fn normalize(&mut self) {
        self.main_loop_ms = self.main_loop_ms.clamp(100, 5000);
        self.cursor_poll_ms = self.cursor_poll_ms.clamp(8, 200);
        self.usb_retry_ms = self.usb_retry_ms.clamp(250, 30_000);
        self.admin_poll_ms = self.admin_poll_ms.clamp(500, 30_000);
    }
}

pub const MAX_CUSTOM_PRESETS: usize = 32;
pub const MAX_VIRTUAL_DISPLAY_PROFILES: usize = 4;

/// Persisted standalone virtual display profile stored in `~/.config/idis.yaml`.
/// Keeping `serial_num`, `width`, and `height` deterministic across deactivate/activate
/// and process restarts lets macOS WindowServer recognize the same external monitor and
/// automatically preserve display arrangement & window positions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualDisplayConfig {
    pub id: u64,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub serial_num: u32,
    #[serde(default)]
    pub active: bool,
}

fn default_gesture_edge_zone_pct() -> u8 {
    8
}

fn default_gesture_min_swipe_pct() -> u8 {
    6
}

fn default_left_top_action() -> GestureAction {
    GestureAction::Hotkey {
        keys: "ctrl+left".to_string(),
        move_cursor_to_ipad: None,
    }
}

fn default_left_bottom_action() -> GestureAction {
    GestureAction::Hotkey {
        keys: "cmd+tab".to_string(),
        move_cursor_to_ipad: None,
    }
}

fn default_right_top_action() -> GestureAction {
    GestureAction::TogglePause
}

fn default_right_bottom_action() -> GestureAction {
    GestureAction::ToggleInput
}

/// The 12 supported iPad screen edge-swipe & 90°-bend ("边缘折滑") gesture slots
/// (4 straight swipes + 8 up/down bent swipes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeGestureSlot {
    LeftTopSwipeRight,
    LeftTopSwipeRightUp,
    LeftTopSwipeRightDown,
    LeftBottomSwipeRight,
    LeftBottomSwipeRightUp,
    LeftBottomSwipeRightDown,
    RightTopSwipeLeft,
    RightTopSwipeLeftUp,
    RightTopSwipeLeftDown,
    RightBottomSwipeLeft,
    RightBottomSwipeLeftUp,
    RightBottomSwipeLeftDown,
}

impl EdgeGestureSlot {
    pub const ALL: [Self; 12] = [
        Self::LeftTopSwipeRight,
        Self::LeftTopSwipeRightUp,
        Self::LeftTopSwipeRightDown,
        Self::LeftBottomSwipeRight,
        Self::LeftBottomSwipeRightUp,
        Self::LeftBottomSwipeRightDown,
        Self::RightTopSwipeLeft,
        Self::RightTopSwipeLeftUp,
        Self::RightTopSwipeLeftDown,
        Self::RightBottomSwipeLeft,
        Self::RightBottomSwipeLeftUp,
        Self::RightBottomSwipeLeftDown,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::LeftTopSwipeRight => "left_top_swipe_right",
            Self::LeftTopSwipeRightUp => "left_top_swipe_right_up",
            Self::LeftTopSwipeRightDown => "left_top_swipe_right_down",
            Self::LeftBottomSwipeRight => "left_bottom_swipe_right",
            Self::LeftBottomSwipeRightUp => "left_bottom_swipe_right_up",
            Self::LeftBottomSwipeRightDown => "left_bottom_swipe_right_down",
            Self::RightTopSwipeLeft => "right_top_swipe_left",
            Self::RightTopSwipeLeftUp => "right_top_swipe_left_up",
            Self::RightTopSwipeLeftDown => "right_top_swipe_left_down",
            Self::RightBottomSwipeLeft => "right_bottom_swipe_left",
            Self::RightBottomSwipeLeftUp => "right_bottom_swipe_left_up",
            Self::RightBottomSwipeLeftDown => "right_bottom_swipe_left_down",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::LeftTopSwipeRight => "左上右滑",
            Self::LeftTopSwipeRightUp => "左上右滑上折",
            Self::LeftTopSwipeRightDown => "左上右滑下折",
            Self::LeftBottomSwipeRight => "左下右滑",
            Self::LeftBottomSwipeRightUp => "左下右滑上折",
            Self::LeftBottomSwipeRightDown => "左下右滑下折",
            Self::RightTopSwipeLeft => "右上左滑",
            Self::RightTopSwipeLeftUp => "右上左滑上折",
            Self::RightTopSwipeLeftDown => "右上左滑下折",
            Self::RightBottomSwipeLeft => "右下左滑",
            Self::RightBottomSwipeLeftUp => "右下左滑上折",
            Self::RightBottomSwipeLeftDown => "右下左滑下折",
        }
    }

    pub fn is_left_edge(self) -> bool {
        matches!(
            self,
            Self::LeftTopSwipeRight
                | Self::LeftTopSwipeRightUp
                | Self::LeftTopSwipeRightDown
                | Self::LeftBottomSwipeRight
                | Self::LeftBottomSwipeRightUp
                | Self::LeftBottomSwipeRightDown
        )
    }

    /// Return `(up_bend_slot, down_bend_slot)` corresponding to one of the 4 straight base slots.
    pub fn bend_slots(self) -> Option<(Self, Self)> {
        match self {
            Self::LeftTopSwipeRight => {
                Some((Self::LeftTopSwipeRightUp, Self::LeftTopSwipeRightDown))
            }
            Self::LeftBottomSwipeRight => Some((
                Self::LeftBottomSwipeRightUp,
                Self::LeftBottomSwipeRightDown,
            )),
            Self::RightTopSwipeLeft => {
                Some((Self::RightTopSwipeLeftUp, Self::RightTopSwipeLeftDown))
            }
            Self::RightBottomSwipeLeft => Some((
                Self::RightBottomSwipeLeftUp,
                Self::RightBottomSwipeLeftDown,
            )),
            _ => None,
        }
    }
}

/// Parsed cross-platform keyboard shortcut ready for `CaptureHandle::inject_input`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHotkey {
    pub canonical: String,
    pub key_code: Option<u16>,
    pub ch: Option<u16>,
    pub modifiers: u8,
}

impl ParsedHotkey {
    pub fn to_input_event(&self) -> InputEvent {
        if self.modifiers != 0 {
            InputEvent::KeyModified {
                key_code: self.key_code,
                ch: self.ch,
                modifiers: self.modifiers,
            }
        } else if let Some(key_code) = self.key_code {
            InputEvent::KeySpecial { key_code }
        } else {
            InputEvent::KeyUnicode {
                ch: self.ch.unwrap_or(b' ' as u16),
            }
        }
    }

    /// Resolve this parsed shortcut to its macOS HIToolbox virtual keycode (`kVK_*`)
    /// for Carbon `RegisterEventHotKey`.
    pub fn macos_virtual_keycode(&self) -> Option<u32> {
        if let Some(kc) = self.key_code {
            return Some(kc as u32);
        }
        let b = u8::try_from(self.ch?).ok()?.to_ascii_lowercase();
        ANSI_VK_TABLE
            .iter()
            .find_map(|&(key, vk)| (key == b).then_some(vk))
    }
}

const ANSI_VK_TABLE: &[(u8, u32)] = &[
    (b'a', 0x00),
    (b's', 0x01),
    (b'd', 0x02),
    (b'f', 0x03),
    (b'h', 0x04),
    (b'g', 0x05),
    (b'z', 0x06),
    (b'x', 0x07),
    (b'c', 0x08),
    (b'v', 0x09),
    (b'b', 0x0B),
    (b'q', 0x0C),
    (b'w', 0x0D),
    (b'e', 0x0E),
    (b'r', 0x0F),
    (b'y', 0x10),
    (b't', 0x11),
    (b'1', 0x12),
    (b'2', 0x13),
    (b'3', 0x14),
    (b'4', 0x15),
    (b'6', 0x16),
    (b'5', 0x17),
    (b'=', 0x18),
    (b'9', 0x19),
    (b'7', 0x1A),
    (b'-', 0x1B),
    (b'8', 0x1C),
    (b'0', 0x1D),
    (b']', 0x1E),
    (b'o', 0x1F),
    (b'u', 0x20),
    (b'[', 0x21),
    (b'i', 0x22),
    (b'p', 0x23),
    (b'l', 0x25),
    (b'j', 0x26),
    (b'\'', 0x27),
    (b'k', 0x28),
    (b';', 0x29),
    (b'\\', 0x2A),
    (b',', 0x2B),
    (b'/', 0x2C),
    (b'n', 0x2D),
    (b'm', 0x2E),
    (b'.', 0x2F),
    (b' ', 0x31),
    (b'`', 0x32),
];

const HOTKEY_MODIFIER_ALIASES: &[(&str, u8)] = &[
    ("ctrl", KEY_MOD_CTRL),
    ("control", KEY_MOD_CTRL),
    ("alt", KEY_MOD_ALT),
    ("opt", KEY_MOD_ALT),
    ("option", KEY_MOD_ALT),
    ("shift", KEY_MOD_SHIFT),
    ("cmd", KEY_MOD_META),
    ("command", KEY_MOD_META),
    ("meta", KEY_MOD_META),
    ("super", KEY_MOD_META),
    ("win", KEY_MOD_META),
];

const HOTKEY_SPECIAL_KEYS: &[(&str, Option<u16>, Option<u16>, &str)] = &[
    ("backspace", Some(0x33), None, "backspace"),
    ("bs", Some(0x33), None, "backspace"),
    ("return", Some(0x24), None, "return"),
    ("enter", Some(0x24), None, "return"),
    ("tab", Some(0x30), None, "tab"),
    ("esc", Some(0x35), None, "esc"),
    ("escape", Some(0x35), None, "esc"),
    ("delete", Some(0x75), None, "delete"),
    ("del", Some(0x75), None, "delete"),
    ("forwarddelete", Some(0x75), None, "delete"),
    ("up", Some(0x7E), None, "up"),
    ("arrowup", Some(0x7E), None, "up"),
    ("down", Some(0x7D), None, "down"),
    ("arrowdown", Some(0x7D), None, "down"),
    ("left", Some(0x7B), None, "left"),
    ("arrowleft", Some(0x7B), None, "left"),
    ("right", Some(0x7C), None, "right"),
    ("arrowright", Some(0x7C), None, "right"),
    ("home", Some(0x73), None, "home"),
    ("end", Some(0x77), None, "end"),
    ("pageup", Some(0x74), None, "pageup"),
    ("pgup", Some(0x74), None, "pageup"),
    ("pagedown", Some(0x79), None, "pagedown"),
    ("pgdn", Some(0x79), None, "pagedown"),
    ("space", None, Some(b' ' as u16), "space"),
    ("f1", Some(0x7A), None, "f1"),
    ("f2", Some(0x78), None, "f2"),
    ("f3", Some(0x63), None, "f3"),
    ("f4", Some(0x76), None, "f4"),
    ("f5", Some(0x60), None, "f5"),
    ("f6", Some(0x61), None, "f6"),
    ("f7", Some(0x62), None, "f7"),
    ("f8", Some(0x64), None, "f8"),
    ("f9", Some(0x65), None, "f9"),
    ("f10", Some(0x6D), None, "f10"),
    ("f11", Some(0x67), None, "f11"),
    ("f12", Some(0x6F), None, "f12"),
];

const HOTKEY_SINGLE_CHAR_PUNCTUATION: &[u8] = b"-=[];',./\\`";

fn is_fn_hotkey_canonical(canonical: &str) -> bool {
    canonical
        .rsplit('+')
        .next()
        .is_some_and(|k| k.starts_with('f') && k[1..].parse::<u8>().is_ok_and(|n| (1..=12).contains(&n)))
}

fn parse_hotkey_primary_key(other: &str) -> Result<(Option<u16>, Option<u16>, String)> {
    if let Some(&(_, kc, ch_val, name)) = HOTKEY_SPECIAL_KEYS.iter().find(|e| e.0 == other) {
        return Ok((kc, ch_val, name.to_string()));
    }
    if other.len() == 1 {
        let b = other.as_bytes()[0];
        let supported = b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || HOTKEY_SINGLE_CHAR_PUNCTUATION.contains(&b);
        if !supported {
            return Err(anyhow!("不支持的快捷键字符: {other:?}"));
        }
        return Ok((None, Some(b as u16), (b as char).to_string()));
    }
    Err(anyhow!(
        "不支持的按键名称: {other:?}（支持字母、数字、F1–F12、方向键 left/right/up/down、tab、space、esc、return、backspace、delete、home、end、pageup、pagedown）"
    ))
}

/// Parse and canonicalize a hotkey string such as `"ctrl+left"`, `"cmd+shift+4"`, `"cmd+tab"`, or `"space"`.
pub fn parse_hotkey_spec(raw: &str) -> Result<ParsedHotkey> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned.is_empty() {
        return Err(anyhow!("快捷键不能为空（例如 ctrl+left、cmd+tab、space）"));
    }
    if cleaned.len() > 64 {
        return Err(anyhow!("快捷键长度不能超过 64 个字符"));
    }

    let mut modifiers = 0u8;
    let mut key_code: Option<u16> = None;
    let mut ch: Option<u16> = None;
    let mut canonical_key: Option<String> = None;

    for raw_part in cleaned.split('+') {
        let part = raw_part.trim().to_ascii_lowercase();
        if part.is_empty() {
            return Err(anyhow!("快捷键格式无效: {cleaned:?}（存在多余的 + 号）"));
        }
        if let Some(&(_, flag)) = HOTKEY_MODIFIER_ALIASES.iter().find(|e| e.0 == part) {
            modifiers |= flag;
            continue;
        }
        if canonical_key.is_some() {
            return Err(anyhow!(
                "快捷键只能包含一个主键，发现多个非修饰键: {cleaned:?}"
            ));
        }
        let (kc, ch_val, name) = parse_hotkey_primary_key(&part)?;
        key_code = kc;
        ch = ch_val;
        canonical_key = Some(name);
    }

    let Some(key_name) = canonical_key else {
        return Err(anyhow!("快捷键缺少主键（不能只有修饰键）: {cleaned:?}"));
    };

    let mut parts: Vec<&str> = Vec::with_capacity(5);
    for &(mask, label) in &[
        (KEY_MOD_CTRL, "ctrl"),
        (KEY_MOD_ALT, "alt"),
        (KEY_MOD_SHIFT, "shift"),
        (KEY_MOD_META, "cmd"),
    ] {
        if (modifiers & mask) != 0 {
            parts.push(label);
        }
    }
    parts.push(&key_name);

    Ok(ParsedHotkey {
        canonical: parts.join("+"),
        key_code,
        ch,
        modifiers,
    })
}

/// Action triggered by an iPad edge-swipe gesture.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GestureAction {
    /// Disabled; touches pass through directly as normal mouse input.
    #[default]
    None,
    /// Soft-toggle streaming pause/resume while keeping the session and virtual display alive.
    TogglePause,
    /// Completely disconnect the current iPad session and release its virtual display.
    Disconnect,
    /// Toggle remote touch/keyboard input (`allow_input`, acting as a touch-lock switch).
    ToggleInput,
    /// Toggle global low-power mode.
    ToggleLowPower,
    /// Cycle through available presets (built-in and custom).
    CyclePreset,
    /// Apply a specific named preset.
    ApplyPreset { preset: String },
    /// Request an immediate IDR keyframe refresh.
    RequestKeyframe,
    /// Capture a PNG screenshot of the iPad screen into `<screenshot_dir>/idis-YYYY-MM-DD/`.
    Screenshot,
    /// Start or stop continuous screenshot capture.
    /// When `use_ipad_screen` is `true` (default), targets the triggering iPad's screen;
    /// when `false`, uses the target screen configured in the "持续截屏" card.
    ToggleAutoScreenshot {
        #[serde(default = "default_true")]
        use_ipad_screen: bool,
    },
    /// Immediately lock the host computer screen (no Accessibility permission required).
    LockHost,
    /// Disable Web extended-screen sharing (clears viewer passcode, kicks viewers, closes viewer port).
    CloseWebSharing,
    /// Toggle direct cursor-free annotation drawing mode on this iPad's extended display.
    ToggleAnnotation,
    /// Clear all annotation strokes on this iPad's extended display.
    ClearAnnotations,
    /// Inject a custom keyboard shortcut (e.g. `ctrl+left`, `cmd+tab`, `ctrl+up`).
    /// Optional `move_cursor_to_ipad` overrides global `EdgeGesturesConfig::move_cursor_on_hotkey`
    /// for this slot when set (`Some(true)` moves host cursor onto iPad before injecting the key).
    Hotkey {
        keys: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        move_cursor_to_ipad: Option<bool>,
    },
    /// Inject a mouse right-click at the swipe start location.
    RightClick,
    /// Inject a vertical mouse wheel scroll (`delta` clamped to `-1000..=1000`, non-zero).
    Scroll { delta: i32 },
}

impl GestureAction {
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Whether executing this action injects OS-level keyboard/mouse input (requires `allow_input`
    /// and OS Accessibility permission). Session-control actions (`TogglePause`, `Disconnect`,
    /// `ToggleInput`, `ToggleLowPower`, `CyclePreset`, `ApplyPreset`, `RequestKeyframe`) do not
    /// inject OS input and can operate even when touch-locked (`allow_input == false`).
    pub fn requires_host_input(&self) -> bool {
        matches!(
            self,
            Self::Hotkey { .. } | Self::RightClick | Self::Scroll { .. }
        )
    }

    pub fn validate_and_normalize(&mut self) -> Result<()> {
        match self {
            Self::ApplyPreset { preset } => {
                *preset = ConfigPreset::sanitize_name(preset)?;
            }
            Self::Hotkey { keys, .. } => {
                let parsed = parse_hotkey_spec(keys)?;
                *keys = parsed.canonical;
            }
            Self::Scroll { delta } => {
                *delta = (*delta).clamp(-1000, 1000);
                if *delta == 0 {
                    *delta = -120;
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn describe(&self) -> String {
        match self {
            Self::None => "无动作".to_string(),
            Self::TogglePause => "暂停/恢复投屏".to_string(),
            Self::Disconnect => "断开投屏".to_string(),
            Self::ToggleInput => "开关远程触控".to_string(),
            Self::ToggleLowPower => "开关省电模式".to_string(),
            Self::CyclePreset => "循环切换预设".to_string(),
            Self::ApplyPreset { preset } => format!("应用预设: {preset}"),
            Self::RequestKeyframe => "刷新关键帧".to_string(),
            Self::Screenshot => "截屏并保存".to_string(),
            Self::ToggleAutoScreenshot { use_ipad_screen } => {
                if *use_ipad_screen {
                    "开关持续截屏 (iPad 屏幕)".to_string()
                } else {
                    "开关持续截屏 (按持续截屏配置)".to_string()
                }
            }
            Self::LockHost => "锁定电脑屏幕".to_string(),
            Self::CloseWebSharing => "关闭网页分享".to_string(),
            Self::ToggleAnnotation => "切换本屏涂鸦".to_string(),
            Self::ClearAnnotations => "清空本屏涂鸦".to_string(),
            Self::Hotkey {
                keys,
                move_cursor_to_ipad,
            } => {
                if *move_cursor_to_ipad == Some(true) {
                    format!("快捷键: {keys} (移鼠标到 iPad)")
                } else {
                    format!("快捷键: {keys}")
                }
            }
            Self::RightClick => "模拟鼠标右键".to_string(),
            Self::Scroll { delta } => {
                if *delta > 0 {
                    format!("向上滚动 ({delta})")
                } else {
                    format!("向下滚动 ({delta})")
                }
            }
        }
    }
}

/// Trigger mode for continuous scheduled screenshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoScreenshotMode {
    /// Capture strictly every `interval_secs` regardless of whether content changed.
    Interval,
    /// Capture at most every `interval_secs` while the screen is changing; pause saving while static
    /// until screen content or a keyframe refreshes.
    #[default]
    OnChange,
}

fn default_auto_screenshot_screen() -> String {
    "main".to_string()
}

fn default_auto_screenshot_interval_secs() -> u64 {
    5
}

/// Persistent default parameters for continuous / scheduled screenshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoScreenshotConfig {
    /// Target screen ID (`"main"`, `"vd:<id>"`, `"display:<id>"`, `"ipad:<fp>"`, `"independent"`).
    #[serde(default = "default_auto_screenshot_screen")]
    pub screen_id: String,
    #[serde(default)]
    pub mode: AutoScreenshotMode,
    /// Capture interval in seconds (`1..=3600`, default `5`).
    #[serde(default = "default_auto_screenshot_interval_secs")]
    pub interval_secs: u64,
    /// Minimum visual change percentage (`0..=100`, default `0`) required to save a new frame in
    /// `OnChange` mode. `0` saves on any pixel/byte change (exact SHA-256 dedup); `1..=100`
    /// computes visual diff against the last saved screenshot and skips minor jitter below the threshold.
    #[serde(default)]
    pub min_change_percent: u8,
    /// Automatic stop delay in seconds (`0` = unlimited, up to `86400`).
    #[serde(default)]
    pub duration_secs: u64,
    /// Maximum number of saved screenshots before auto-stopping (`0` = unlimited, up to `10000`).
    #[serde(default)]
    pub max_count: u32,
    /// Stop automatically when the host computer locks its screen (default `true`).
    #[serde(default = "default_true")]
    pub stop_on_lock: bool,
    /// Stop automatically when the target screen disappears / is destroyed (default `true`).
    #[serde(default = "default_true")]
    pub stop_on_screen_gone: bool,
}

impl Default for AutoScreenshotConfig {
    fn default() -> Self {
        Self {
            screen_id: default_auto_screenshot_screen(),
            mode: AutoScreenshotMode::OnChange,
            interval_secs: default_auto_screenshot_interval_secs(),
            min_change_percent: 0,
            duration_secs: 0,
            max_count: 0,
            stop_on_lock: true,
            stop_on_screen_gone: true,
        }
    }
}

/// Strip control characters, trim surrounding whitespace, and cap length in Unicode scalar values.
pub fn sanitize_single_line(raw: &str, max_chars: usize) -> String {
    let capped: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(max_chars)
        .collect();
    capped.trim().to_string()
}

impl AutoScreenshotConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn validate_and_normalize(&mut self) {
        let cleaned = sanitize_single_line(&self.screen_id, 96);
        self.screen_id = if cleaned.is_empty() {
            default_auto_screenshot_screen()
        } else if cleaned.eq_ignore_ascii_case("web:independent")
            || cleaned.eq_ignore_ascii_case("independent")
        {
            "independent".to_string()
        } else {
            cleaned
        };
        self.interval_secs = self.interval_secs.clamp(1, 3600);
        self.min_change_percent = self.min_change_percent.min(100);
        self.duration_secs = self.duration_secs.min(86_400);
        self.max_count = self.max_count.min(10_000);
    }
}

/// Normalize and validate a user-configured screenshot base directory path.
/// Rejects NUL bytes, leading `-` (CLI flag injection), `..` traversal components,
/// and arbitrary relative paths (only empty, `~`, `~/...`, `~\...`, or absolute paths are allowed).
pub fn normalize_screenshot_dir(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(anyhow!("截屏保存路径不能包含空字符"));
    }
    let cleaned = sanitize_single_line(raw, 512);
    if cleaned.is_empty() {
        return Ok(cleaned);
    }
    if cleaned.starts_with('-') {
        return Err(anyhow!("截屏保存路径不能以 '-' 开头"));
    }
    let bytes = cleaned.as_bytes();
    if bytes.len() >= 2
        && matches!(bytes[0], b'/' | b'\\')
        && matches!(bytes[1], b'/' | b'\\')
    {
        return Err(anyhow!("截屏保存路径不支持网络共享（UNC）或设备路径"));
    }
    let is_tilde = cleaned == "~"
        || cleaned.starts_with("~/")
        || cleaned.starts_with("~\\");
    let check_path = if let Some(rest) = cleaned
        .strip_prefix("~/")
        .or_else(|| cleaned.strip_prefix("~\\"))
    {
        if rest.starts_with('/')
            || rest.starts_with('\\')
            || rest.as_bytes().get(1) == Some(&b':')
        {
            return Err(anyhow!("截屏保存路径中 ~/ 后面不能包含根路径或盘符前缀"));
        }
        Path::new(rest)
    } else {
        Path::new(&cleaned)
    };
    if !is_tilde && !check_path.is_absolute() {
        return Err(anyhow!(
            "截屏保存路径必须为绝对路径或以 ~/ 开头（例如 ~/Pictures）"
        ));
    }
    for comp in check_path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(anyhow!("截屏保存路径不能包含上级目录跳转（..）"));
        }
        if let std::path::Component::Prefix(p) = comp {
            if is_tilde || !matches!(p.kind(), std::path::Prefix::Disk(_)) {
                return Err(anyhow!("截屏保存路径不支持 UNC、设备或非标准盘符前缀"));
            }
        }
        if is_tilde && matches!(comp, std::path::Component::RootDir) {
            return Err(anyhow!("截屏保存路径中 ~/ 后面不能包含绝对路径前缀"));
        }
    }
    Ok(cleaned)
}

/// Persistent iPad edge-swipe gesture mapping configuration saved in `~/.config/idis.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeGesturesConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Edge trigger zone width as a percentage of display width (`3..=25`, default `8`).
    #[serde(default = "default_gesture_edge_zone_pct")]
    pub edge_zone_pct: u8,
    /// Minimum inward horizontal swipe distance as a percentage of display width (`3..=30`, default `6`).
    #[serde(default = "default_gesture_min_swipe_pct")]
    pub min_swipe_pct: u8,
    /// Base directory where screenshot gestures save `idis-YYYY-MM-DD/` folders (empty = `~/Pictures`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub screenshot_dir: String,
    /// Whether triggering a hotkey gesture first moves the host mouse cursor onto this iPad display
    /// (so macOS `Ctrl+Left/Right` switches this iPad display's desktop space instead of whichever
    /// display currently holds the pointer).
    #[serde(default)]
    pub move_cursor_on_hotkey: bool,
    /// Left edge upper half -> swipe right.
    #[serde(default = "default_left_top_action")]
    pub left_top_swipe_right: GestureAction,
    /// Left edge upper half -> swipe right then bend up 90°.
    #[serde(default, skip_serializing_if = "GestureAction::is_none")]
    pub left_top_swipe_right_up: GestureAction,
    /// Left edge upper half -> swipe right then bend down 90°.
    #[serde(default, skip_serializing_if = "GestureAction::is_none")]
    pub left_top_swipe_right_down: GestureAction,
    /// Left edge lower half -> swipe right.
    #[serde(default = "default_left_bottom_action")]
    pub left_bottom_swipe_right: GestureAction,
    /// Left edge lower half -> swipe right then bend up 90°.
    #[serde(default, skip_serializing_if = "GestureAction::is_none")]
    pub left_bottom_swipe_right_up: GestureAction,
    /// Left edge lower half -> swipe right then bend down 90°.
    #[serde(default, skip_serializing_if = "GestureAction::is_none")]
    pub left_bottom_swipe_right_down: GestureAction,
    /// Right edge upper half -> swipe left.
    #[serde(default = "default_right_top_action")]
    pub right_top_swipe_left: GestureAction,
    /// Right edge upper half -> swipe left then bend up 90°.
    #[serde(default, skip_serializing_if = "GestureAction::is_none")]
    pub right_top_swipe_left_up: GestureAction,
    /// Right edge upper half -> swipe left then bend down 90°.
    #[serde(default, skip_serializing_if = "GestureAction::is_none")]
    pub right_top_swipe_left_down: GestureAction,
    /// Right edge lower half -> swipe left.
    #[serde(default = "default_right_bottom_action")]
    pub right_bottom_swipe_left: GestureAction,
    /// Right edge lower half -> swipe left then bend up 90°.
    #[serde(default, skip_serializing_if = "GestureAction::is_none")]
    pub right_bottom_swipe_left_up: GestureAction,
    /// Right edge lower half -> swipe left then bend down 90°.
    #[serde(default, skip_serializing_if = "GestureAction::is_none")]
    pub right_bottom_swipe_left_down: GestureAction,
}

impl Default for EdgeGesturesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            edge_zone_pct: default_gesture_edge_zone_pct(),
            min_swipe_pct: default_gesture_min_swipe_pct(),
            screenshot_dir: String::new(),
            move_cursor_on_hotkey: false,
            left_top_swipe_right: default_left_top_action(),
            left_top_swipe_right_up: GestureAction::None,
            left_top_swipe_right_down: GestureAction::None,
            left_bottom_swipe_right: default_left_bottom_action(),
            left_bottom_swipe_right_up: GestureAction::None,
            left_bottom_swipe_right_down: GestureAction::None,
            right_top_swipe_left: default_right_top_action(),
            right_top_swipe_left_up: GestureAction::None,
            right_top_swipe_left_down: GestureAction::None,
            right_bottom_swipe_left: default_right_bottom_action(),
            right_bottom_swipe_left_up: GestureAction::None,
            right_bottom_swipe_left_down: GestureAction::None,
        }
    }
}

impl EdgeGesturesConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn action_for(&self, slot: EdgeGestureSlot) -> &GestureAction {
        match slot {
            EdgeGestureSlot::LeftTopSwipeRight => &self.left_top_swipe_right,
            EdgeGestureSlot::LeftTopSwipeRightUp => &self.left_top_swipe_right_up,
            EdgeGestureSlot::LeftTopSwipeRightDown => &self.left_top_swipe_right_down,
            EdgeGestureSlot::LeftBottomSwipeRight => &self.left_bottom_swipe_right,
            EdgeGestureSlot::LeftBottomSwipeRightUp => &self.left_bottom_swipe_right_up,
            EdgeGestureSlot::LeftBottomSwipeRightDown => &self.left_bottom_swipe_right_down,
            EdgeGestureSlot::RightTopSwipeLeft => &self.right_top_swipe_left,
            EdgeGestureSlot::RightTopSwipeLeftUp => &self.right_top_swipe_left_up,
            EdgeGestureSlot::RightTopSwipeLeftDown => &self.right_top_swipe_left_down,
            EdgeGestureSlot::RightBottomSwipeLeft => &self.right_bottom_swipe_left,
            EdgeGestureSlot::RightBottomSwipeLeftUp => &self.right_bottom_swipe_left_up,
            EdgeGestureSlot::RightBottomSwipeLeftDown => &self.right_bottom_swipe_left_down,
        }
    }

    pub fn action_for_mut(&mut self, slot: EdgeGestureSlot) -> &mut GestureAction {
        match slot {
            EdgeGestureSlot::LeftTopSwipeRight => &mut self.left_top_swipe_right,
            EdgeGestureSlot::LeftTopSwipeRightUp => &mut self.left_top_swipe_right_up,
            EdgeGestureSlot::LeftTopSwipeRightDown => &mut self.left_top_swipe_right_down,
            EdgeGestureSlot::LeftBottomSwipeRight => &mut self.left_bottom_swipe_right,
            EdgeGestureSlot::LeftBottomSwipeRightUp => &mut self.left_bottom_swipe_right_up,
            EdgeGestureSlot::LeftBottomSwipeRightDown => &mut self.left_bottom_swipe_right_down,
            EdgeGestureSlot::RightTopSwipeLeft => &mut self.right_top_swipe_left,
            EdgeGestureSlot::RightTopSwipeLeftUp => &mut self.right_top_swipe_left_up,
            EdgeGestureSlot::RightTopSwipeLeftDown => &mut self.right_top_swipe_left_down,
            EdgeGestureSlot::RightBottomSwipeLeft => &mut self.right_bottom_swipe_left,
            EdgeGestureSlot::RightBottomSwipeLeftUp => &mut self.right_bottom_swipe_left_up,
            EdgeGestureSlot::RightBottomSwipeLeftDown => &mut self.right_bottom_swipe_left_down,
        }
    }

    pub fn has_bend_actions(&self, base_slot: EdgeGestureSlot) -> bool {
        base_slot.bend_slots().is_some_and(|(up, down)| {
            !self.action_for(up).is_none() || !self.action_for(down).is_none()
        })
    }

    pub fn corner_has_any_action(&self, base_slot: EdgeGestureSlot) -> bool {
        !self.action_for(base_slot).is_none() || self.has_bend_actions(base_slot)
    }

    pub fn has_any_active_action(&self) -> bool {
        self.enabled
            && EdgeGestureSlot::ALL
                .iter()
                .any(|&slot| !self.action_for(slot).is_none())
    }

    pub fn has_any_session_control_action(&self) -> bool {
        self.enabled
            && EdgeGestureSlot::ALL.iter().any(|&slot| {
                let a = self.action_for(slot);
                !a.is_none() && !a.requires_host_input()
            })
    }

    pub fn validate_and_normalize(&mut self) -> Result<()> {
        self.edge_zone_pct = self.edge_zone_pct.clamp(3, 25);
        self.min_swipe_pct = self.min_swipe_pct.clamp(3, 30);
        self.screenshot_dir = normalize_screenshot_dir(&self.screenshot_dir)?;
        for slot in EdgeGestureSlot::ALL {
            self.action_for_mut(slot)
                .validate_and_normalize()
                .with_context(|| format!("gestures.{} 配置无效", slot.as_str()))?;
        }
        Ok(())
    }
}

fn is_windows_service_profile_home(path: &Path) -> bool {
    let norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let trimmed = norm.trim_end_matches('/');
    let leaf = trimmed.rsplit('/').next().unwrap_or("");
    matches!(leaf, "systemprofile" | "localservice" | "networkservice")
        || trimmed.ends_with("/system32/config/systemprofile")
        || trimmed.ends_with("/syswow64/config/systemprofile")
}

/// Infer the owning user's home directory from a config file path ending in `.config/<file>`
/// (supporting both Windows `\` and Unix `/` separators), ignoring Windows service profiles.
pub fn infer_home_from_config_path(config_path: &Path) -> Option<PathBuf> {
    let raw = config_path.to_string_lossy();
    let norm = raw.replace('\\', "/");
    let trimmed = norm.trim_end_matches('/');
    let (parent_norm, _file) = trimmed.rsplit_once('/')?;
    let parent_trimmed = parent_norm.trim_end_matches('/');
    let (grandparent_norm, parent_name) = parent_trimmed.rsplit_once('/')?;
    if !parent_name.eq_ignore_ascii_case(".config") {
        return None;
    }
    let gp_raw = raw[..grandparent_norm.len()].trim_end_matches(['/', '\\']);
    if gp_raw.is_empty() || (gp_raw.len() == 2 && gp_raw.ends_with(':')) {
        return None;
    }
    let gp = PathBuf::from(gp_raw);
    if is_windows_service_profile_home(&gp) {
        return None;
    }
    Some(gp)
}

fn resolve_effective_home_for_config(
    env_home: Option<PathBuf>,
    config_path: Option<&Path>,
) -> Option<PathBuf> {
    let env_home = env_home.filter(|p| !p.as_os_str().is_empty());
    match env_home {
        Some(h) if !is_windows_service_profile_home(&h) => Some(h),
        fallback_service_home => config_path
            .and_then(infer_home_from_config_path)
            .or(fallback_service_home),
    }
}

/// Resolve the default base directory for saved screenshots (`~/Pictures`, or owner home inferred
/// from `config_path` when running under a Windows service account such as `systemprofile`).
pub fn default_screenshot_base_dir_for_config(config_path: Option<&Path>) -> PathBuf {
    let env_home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    if let Some(home_path) = resolve_effective_home_for_config(env_home, config_path) {
        return home_path.join("Pictures");
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Resolve the default base directory for saved screenshots (`~/Pictures`, or home/current dir fallback).
pub fn default_screenshot_base_dir() -> PathBuf {
    default_screenshot_base_dir_for_config(None)
}

/// Resolve a user-configured screenshot base directory (empty -> default, leading `~` expanded),
/// deriving the owning user's home directory from `config_path` when running as a Windows service.
pub fn resolve_screenshot_base_dir_for_config(
    configured: &str,
    config_path: Option<&Path>,
) -> PathBuf {
    let trimmed = configured.trim();
    if trimmed.is_empty() {
        return default_screenshot_base_dir_for_config(config_path);
    }
    let env_home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    if trimmed == "~" {
        if let Some(home) = resolve_effective_home_for_config(env_home, config_path) {
            return home;
        }
    } else if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(home) = resolve_effective_home_for_config(env_home, config_path) {
            return home.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

/// Resolve a user-configured screenshot base directory (empty -> default, leading `~` expanded).
pub fn resolve_screenshot_base_dir(configured: &str) -> PathBuf {
    resolve_screenshot_base_dir_for_config(configured, None)
}

/// A named reusable configuration preset stored inside `~/.config/idis.yaml`.
/// Intentionally excludes `trusted_devices` so switching presets never modifies device trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigPreset {
    pub name: String,
    #[serde(default)]
    pub low_power: bool,
    #[serde(default)]
    pub allow_input: bool,
    #[serde(default)]
    pub client_cursor: bool,
    #[serde(default = "default_true")]
    pub sidecar_touch: bool,
    #[serde(default = "default_max_extended_screens")]
    pub max_extended_screens: usize,
    #[serde(default)]
    pub max_web_viewers: usize,
    #[serde(default = "default_true")]
    pub auto_max_in_flight: bool,
    #[serde(default = "default_max_in_flight")]
    pub max_in_flight: u32,
    #[serde(default)]
    pub lock_action_ipad: LockAction,
    #[serde(default)]
    pub lock_action_web: LockAction,
    #[serde(default = "default_lock_delay_secs")]
    pub lock_delay_secs: u64,
    #[serde(default)]
    pub auto_lock_on_disconnect_secs: u64,
    #[serde(default)]
    pub web_independent_screen: bool,
    #[serde(default)]
    pub web_screen_mode: WebScreenMode,
    #[serde(default)]
    pub web_require_approval: bool,
    #[serde(default = "default_true")]
    pub p2p_relay_enabled: bool,
    #[serde(default)]
    pub ipad: IpadConfigSection,
    #[serde(default)]
    pub web: WebConfigSection,
    #[serde(default)]
    pub polling: PollingConfigSection,
}

impl ConfigPreset {
    pub fn sanitize_name(raw: &str) -> Result<String> {
        let cleaned: String = raw
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .to_string();
        if cleaned.is_empty() {
            return Err(anyhow!("预设名称不能为空"));
        }
        if cleaned.chars().count() > 64 {
            return Err(anyhow!("预设名称不能超过 64 个字符"));
        }
        Ok(cleaned)
    }

    pub fn from_user_config(name: String, cfg: &UserConfigFile) -> Self {
        Self {
            name,
            low_power: cfg.low_power,
            allow_input: cfg.allow_input,
            client_cursor: cfg.client_cursor,
            sidecar_touch: cfg.sidecar_touch,
            max_extended_screens: cfg.max_extended_screens,
            max_web_viewers: cfg.max_web_viewers,
            auto_max_in_flight: cfg.auto_max_in_flight,
            max_in_flight: cfg.max_in_flight,
            lock_action_ipad: cfg.lock_action_ipad,
            lock_action_web: cfg.lock_action_web,
            lock_delay_secs: cfg.lock_delay_secs,
            auto_lock_on_disconnect_secs: cfg.auto_lock_on_disconnect_secs,
            web_independent_screen: cfg.web_screen_mode == WebScreenMode::Independent,
            web_screen_mode: cfg.web_screen_mode,
            web_require_approval: cfg.web_require_approval,
            p2p_relay_enabled: cfg.p2p_relay_enabled,
            ipad: cfg.ipad.clone(),
            web: cfg.web.clone(),
            polling: cfg.polling.clone(),
        }
    }

    pub fn apply_into_config(&self, target: &mut UserConfigFile) {
        target.low_power = self.low_power;
        target.allow_input = self.allow_input;
        target.client_cursor = self.client_cursor;
        target.sidecar_touch = self.sidecar_touch;
        target.max_extended_screens = self.max_extended_screens;
        target.max_web_viewers = self.max_web_viewers;
        target.auto_max_in_flight = self.auto_max_in_flight;
        target.max_in_flight = self.max_in_flight;
        target.lock_action_ipad = self.lock_action_ipad;
        target.lock_action_web = self.lock_action_web;
        target.lock_delay_secs = self.lock_delay_secs;
        target.auto_lock_on_disconnect_secs = self.auto_lock_on_disconnect_secs;
        target.web_screen_mode = self.web_screen_mode;
        target.web_independent_screen = self.web_screen_mode == WebScreenMode::Independent;
        target.web_require_approval = self.web_require_approval;
        target.p2p_relay_enabled = self.p2p_relay_enabled;
        target.ipad = self.ipad.clone();
        target.web = self.web.clone();
        target.polling = self.polling.clone();
        target.active_preset = Some(self.name.clone());
    }

    pub fn validate_and_normalize(&mut self) -> Result<()> {
        self.name = Self::sanitize_name(&self.name)?;
        self.max_extended_screens = self.max_extended_screens.min(32);
        self.max_web_viewers = self.max_web_viewers.min(128);
        self.max_in_flight = self.max_in_flight.min(12);
        self.lock_delay_secs = self.lock_delay_secs.min(3600);
        self.auto_lock_on_disconnect_secs = self.auto_lock_on_disconnect_secs.min(3600);
        self.ipad.fps = self.ipad.fps.clamp(5, 120);
        self.ipad.bitrate_mbps = self.ipad.bitrate_mbps.clamp(2, 60);
        self.ipad.hidpi = if self.ipad.hidpi >= 2 { 2 } else { 1 };
        if self.ipad.width >= 320 && self.ipad.height >= 240 {
            self.ipad.width = self.ipad.width.clamp(320, 3840) & !1;
            self.ipad.height = self.ipad.height.clamp(240, 2160) & !1;
        } else {
            self.ipad.width = 0;
            self.ipad.height = 0;
        }
        self.ipad.max_pixel_edge = if self.ipad.max_pixel_edge >= 640 {
            self.ipad.max_pixel_edge.clamp(640, 3840) & !1
        } else {
            0
        };
        if self.web.width >= 320 && self.web.height >= 240 {
            self.web.width = self.web.width.clamp(320, 3840) & !1;
            self.web.height = self.web.height.clamp(240, 2160) & !1;
        } else {
            self.web.width = 0;
            self.web.height = 0;
        }
        self.web.fps = self.web.fps.clamp(5, 120);
        self.web.bitrate_mbps = self.web.bitrate_mbps.clamp(2, 60);
        self.web.hidpi = if self.web.hidpi >= 2 { 2 } else { 1 };
        self.web.max_pixel_edge = if self.web.max_pixel_edge >= 640 {
            self.web.max_pixel_edge.clamp(640, 3840) & !1
        } else {
            0
        };
        self.polling.normalize();
        if self.web_screen_mode == WebScreenMode::FollowIpad && self.web_independent_screen {
            self.web_screen_mode = WebScreenMode::Independent;
        }
        self.web_independent_screen = self.web_screen_mode == WebScreenMode::Independent;
        if self.low_power {
            self.p2p_relay_enabled = false;
            self.max_web_viewers = 0;
            self.ipad.fps = 15;
            self.ipad.bitrate_mbps = 4;
            self.ipad.hidpi = 1;
        }
        Ok(())
    }

    /// Built-in starter presets always available for one-click switching (can be overridden by
    /// saving a custom preset with the same name in `~/.config/idis.yaml`).
    pub fn builtin_presets() -> Vec<Self> {
        let mut balanced = Self::from_user_config("日常均衡".to_string(), &UserConfigFile::default());
        balanced.ipad.fps = 30;
        balanced.ipad.bitrate_mbps = 16;

        let mut hd = Self::from_user_config("高清副屏".to_string(), &UserConfigFile::default());
        hd.ipad.fps = 60;
        hd.ipad.bitrate_mbps = 24;
        hd.ipad.hidpi = 2;
        hd.ipad.integer_scale = true;

        let mut eco = Self::from_user_config("极简省电".to_string(), &UserConfigFile::default());
        eco.low_power = true;
        eco.p2p_relay_enabled = false;
        eco.max_web_viewers = 0;
        eco.ipad.fps = 15;
        eco.ipad.bitrate_mbps = 4;
        eco.ipad.hidpi = 1;
        eco.polling = PollingConfigSection::low_power_defaults();

        let mut web_share = Self::from_user_config("网页共享".to_string(), &UserConfigFile::default());
        web_share.max_web_viewers = 4;
        web_share.p2p_relay_enabled = true;
        web_share.web.width = 1920;
        web_share.web.height = 1080;
        web_share.web.fps = 30;
        web_share.web.bitrate_mbps = 16;

        vec![balanced, hd, eco, web_share]
    }
}

fn default_mirror_screen() -> String {
    "main".to_string()
}

/// Normalize a global default mirror target (`"main"`, `"display:<id>"`, `"vd:<id>"`, `"independent"`, or `"ipad:<fp>"`).
/// Rejects `"window:..."` or invalid strings by falling back to `"main"`.
pub fn normalize_mirror_screen_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("main")
        || trimmed.eq_ignore_ascii_case("default")
    {
        return "main".to_string();
    }
    if trimmed.eq_ignore_ascii_case("independent")
        || trimmed.eq_ignore_ascii_case("web:independent")
    {
        return "independent".to_string();
    }
    if let Some(rest) = trimmed.strip_prefix("vd:").or_else(|| trimmed.strip_prefix("VD:")) {
        if let Ok(id) = rest.trim().parse::<u64>() {
            if id > 0 {
                return format!("vd:{id}");
            }
        }
    }
    if let Some(rest) = trimmed
        .strip_prefix("display:")
        .or_else(|| trimmed.strip_prefix("DISPLAY:"))
    {
        if let Ok(did) = rest.trim().parse::<u32>() {
            if did > 0 {
                return format!("display:{did}");
            }
        }
    }
    if let Some(rest) = trimmed
        .strip_prefix("ipad:")
        .or_else(|| trimmed.strip_prefix("IPAD:"))
    {
        let clean: String = rest
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        if !clean.is_empty() {
            return format!("ipad:{}", clean.to_ascii_lowercase());
        }
    }
    "main".to_string()
}

/// Global iPad display & streaming preferences persisted in `~/.config/idis.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpadConfigSection {
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    #[serde(default = "default_fps")]
    pub fps: u32,
    #[serde(default = "default_bitrate_mbps")]
    pub bitrate_mbps: u32,
    #[serde(default = "default_hidpi")]
    pub hidpi: u32,
    #[serde(default)]
    pub integer_scale: bool,
    #[serde(default)]
    pub max_pixel_edge: u32,
    #[serde(default = "default_true")]
    pub adaptive_quality: bool,
    #[serde(default)]
    pub abr_sensitivity: AbrSensitivity,
    #[serde(default)]
    pub half_fps_when_unfocused: bool,
    #[serde(default = "default_mirror_screen")]
    pub mirror_screen: String,
}

impl Default for IpadConfigSection {
    fn default() -> Self {
        Self {
            width: 0,
            height: 0,
            fps: default_fps(),
            bitrate_mbps: default_bitrate_mbps(),
            hidpi: default_hidpi(),
            integer_scale: false,
            max_pixel_edge: 0,
            adaptive_quality: true,
            abr_sensitivity: AbrSensitivity::Balanced,
            half_fps_when_unfocused: false,
            mirror_screen: default_mirror_screen(),
        }
    }
}

/// Global Web extended-screen preferences persisted in `~/.config/idis.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebConfigSection {
    #[serde(default = "default_web_width")]
    pub width: u32,
    #[serde(default = "default_web_height")]
    pub height: u32,
    #[serde(default = "default_fps")]
    pub fps: u32,
    #[serde(default = "default_bitrate_mbps")]
    pub bitrate_mbps: u32,
    #[serde(default = "default_hidpi")]
    pub hidpi: u32,
    #[serde(default)]
    pub max_pixel_edge: u32,
    #[serde(default = "default_true")]
    pub client_cursor: bool,
    #[serde(default = "default_mirror_screen")]
    pub mirror_screen: String,
}

impl Default for WebConfigSection {
    fn default() -> Self {
        Self {
            width: default_web_width(),
            height: default_web_height(),
            fps: default_fps(),
            bitrate_mbps: default_bitrate_mbps(),
            hidpi: default_hidpi(),
            max_pixel_edge: 0,
            client_cursor: true,
            mirror_screen: default_mirror_screen(),
        }
    }
}

fn normalize_stream_geometry(
    width: &mut u32,
    height: &mut u32,
    fps: &mut u32,
    bitrate_mbps: &mut u32,
    hidpi: &mut u32,
    max_pixel_edge: &mut u32,
    mirror_screen: &mut String,
) {
    *fps = (*fps).clamp(5, 120);
    *bitrate_mbps = (*bitrate_mbps).clamp(2, 60);
    *hidpi = if *hidpi >= 2 { 2 } else { 1 };
    if *width >= 320 && *height >= 240 {
        *width = (*width).clamp(320, 3840) & !1;
        *height = (*height).clamp(240, 2160) & !1;
    } else {
        *width = 0;
        *height = 0;
    }
    *max_pixel_edge = if *max_pixel_edge >= 640 {
        (*max_pixel_edge).clamp(640, 3840) & !1
    } else {
        0
    };
    *mirror_screen = normalize_mirror_screen_id(mirror_screen);
}

fn is_default_ffmpeg_path(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t == "ffmpeg"
}

/// Sanitize and validate a configured FFmpeg executable path.
/// Returns `""` for default (`""` or `"ffmpeg"`), or a safe bare command / local absolute path.
/// Rejects UNC network shares (`\\...`), path traversal (`..`), leading `-`, and arbitrary non-ffmpeg executables.
pub fn normalize_ffmpeg_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.len() > 1024 {
        return Err(anyhow!("FFmpeg 路径过长（上限 1024 字符）"));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(anyhow!("FFmpeg 路径不能包含控制字符或换行符"));
    }
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("ffmpeg") || trimmed.eq_ignore_ascii_case("ffmpeg.exe") {
        return Ok(String::new());
    }
    if trimmed.starts_with('-') {
        return Err(anyhow!("FFmpeg 路径不能以 `-` 开头"));
    }
    if trimmed.starts_with("\\\\") || trimmed.starts_with("//") {
        return Err(anyhow!("安全限制：FFmpeg 路径不允许使用网络共享 (UNC) 路径"));
    }
    let path = std::path::Path::new(trimmed);
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(anyhow!("FFmpeg 路径不能包含上级目录跳转 (`..`)"));
        }
    }
    if !path.is_absolute() && (trimmed.contains('/') || trimmed.contains('\\')) {
        return Err(anyhow!("自定义 FFmpeg 路径必须为绝对路径或直接留空使用系统 PATH 中的 ffmpeg"));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !file_name.starts_with("ffmpeg") {
        return Err(anyhow!("安全限制：自定义 FFmpeg 路径文件名必须以 `ffmpeg` 开头"));
    }
    Ok(trimmed.to_string())
}

/// Automatic port toggling when host power source switches between AC power (charging/plugged)
/// and battery power (unplugged).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PowerPolicyConfig {
    /// Master switch enabling automatic AC <-> Battery power actions.
    pub enabled: bool,
    /// When unplugged (Battery), close the iPad Wi-Fi sharing port;
    /// when plugged in / charging (AC), reopen the iPad Wi-Fi sharing port.
    pub toggle_ipad_wifi: bool,
    /// When unplugged (Battery), close the Web sharing viewer port;
    /// when plugged in / charging (AC), reopen the Web sharing viewer port.
    pub toggle_web_sharing: bool,
    /// When unplugged (Battery), automatically enable low-power mode (runtime-only);
    /// when plugged in / charging (AC), restore normal mode if auto-enabled by power policy.
    #[serde(default)]
    pub auto_low_power: bool,
}

impl PowerPolicyConfig {
    pub fn is_default(&self) -> bool {
        !self.enabled && !self.toggle_ipad_wifi && !self.toggle_web_sharing && !self.auto_low_power
    }

    pub fn has_any_action(&self) -> bool {
        self.toggle_ipad_wifi || self.toggle_web_sharing || self.auto_low_power
    }
}

/// Customizable Low-Power Mode policy stored in `~/.config/idis.yaml` (`low_power_policy`).
/// Allows users to pick exactly which features pause/enable and which streaming/polling
/// override values apply whenever Low-Power Mode is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LowPowerConfig {
    /// Pause external Web sharing & local preview windows during low-power mode.
    pub pause_web_sharing: bool,
    /// Disable WebRTC P2P relay during low-power mode.
    pub disable_p2p: bool,
    /// Pause active continuous screenshot & block starting new ones during low-power mode.
    pub pause_auto_screenshot: bool,
    /// Restrict new connections to already-trusted devices (cancel/reject pending approvals).
    pub trusted_devices_only: bool,
    /// Allow host display sleep by releasing macOS PreventUserIdleDisplaySleep assertion.
    pub allow_display_sleep: bool,
    /// Hint macOS VideoToolbox to prefer power-efficient hardware encoding.
    pub hardware_power_efficiency: bool,
    /// Back off stationary cursor polling to 5Hz (200ms) after 2s of stillness.
    pub idle_cursor_backoff: bool,
    /// Override active polling intervals with `polling` below while low-power is active.
    pub apply_low_power_polling: bool,
    /// Override iPad streaming specs (`fps`, `bitrate_mbps`, `hidpi`, `max_pixel_edge`) during low-power mode.
    pub override_video: bool,
    /// Target iPad FPS when `override_video` is enabled (5..=60, default 15).
    pub fps: u32,
    /// Target iPad bitrate Mbps when `override_video` is enabled (2..=30, default 4).
    pub bitrate_mbps: u32,
    /// Target iPad HiDPI scale when `override_video` is enabled (1 or 2, default 1).
    pub hidpi: u32,
    /// Max pixel long-edge ceiling when `override_video` is enabled (0 = keep original, or 640..=3840, default 1920).
    pub max_pixel_edge: u32,
    /// Low-power polling intervals used when `apply_low_power_polling` is enabled.
    pub polling: PollingConfigSection,
}

impl Default for LowPowerConfig {
    fn default() -> Self {
        Self {
            pause_web_sharing: true,
            disable_p2p: true,
            pause_auto_screenshot: true,
            trusted_devices_only: true,
            allow_display_sleep: true,
            hardware_power_efficiency: true,
            idle_cursor_backoff: true,
            apply_low_power_polling: true,
            override_video: true,
            fps: 15,
            bitrate_mbps: 4,
            hidpi: 1,
            max_pixel_edge: 1920,
            polling: PollingConfigSection::low_power_defaults(),
        }
    }
}

impl LowPowerConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn normalize(&mut self) {
        self.fps = self.fps.clamp(5, 60);
        self.bitrate_mbps = self.bitrate_mbps.clamp(2, 30);
        self.hidpi = if self.hidpi >= 2 { 2 } else { 1 };
        self.max_pixel_edge = if self.max_pixel_edge >= 640 {
            self.max_pixel_edge.clamp(640, 3840) & !1
        } else {
            0
        };
        self.polling.normalize();
    }

    /// Compute the effective clamped `max_pixel_edge` given the user's pre-low-power baseline edge.
    pub fn clamp_pixel_edge(&self, baseline_edge: u32) -> u32 {
        if self.max_pixel_edge == 0 {
            baseline_edge
        } else if baseline_edge == 0 || baseline_edge > self.max_pixel_edge {
            self.max_pixel_edge
        } else {
            baseline_edge
        }
    }
}

fn default_annot_hk_toggle_draw() -> String {
    "ctrl+alt+a".to_string()
}

fn default_annot_hk_toggle_enabled() -> String {
    "ctrl+alt+p".to_string()
}

fn default_annot_hk_clear() -> String {
    "ctrl+alt+x".to_string()
}

/// Configurable host-side global shortcuts for screen annotations (empty string disables a slot).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AnnotationHotkeysConfig {
    /// Start or pause local Host mouse/trackpad drawing on the display currently under the cursor.
    #[serde(default = "default_annot_hk_toggle_draw")]
    pub toggle_draw: String,
    /// Globally enable or pause screen annotations (`allow_annotations`).
    #[serde(default = "default_annot_hk_toggle_enabled")]
    pub toggle_enabled: String,
    /// Clear all annotation strokes across all screens.
    #[serde(default = "default_annot_hk_clear")]
    pub clear: String,
}

impl Default for AnnotationHotkeysConfig {
    fn default() -> Self {
        Self {
            toggle_draw: default_annot_hk_toggle_draw(),
            toggle_enabled: default_annot_hk_toggle_enabled(),
            clear: default_annot_hk_clear(),
        }
    }
}

impl AnnotationHotkeysConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn has_any_enabled(&self) -> bool {
        !self.toggle_draw.trim().is_empty()
            || !self.toggle_enabled.trim().is_empty()
            || !self.clear.trim().is_empty()
    }

    fn validate_slot(label: &str, raw: &str) -> Result<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(String::new());
        }
        let parsed = parse_hotkey_spec(trimmed)
            .with_context(|| format!("{label}快捷键无效"))?;
        if parsed.modifiers == 0 {
            return Err(anyhow!(
                "{label}全局快捷键必须包含修饰键（如 ctrl+alt+a、cmd+shift+d）"
            ));
        }
        if parsed.macos_virtual_keycode().is_none() {
            return Err(anyhow!("{label}快捷键暂不支持此主键: {trimmed:?}"));
        }
        Ok(parsed.canonical)
    }

    pub fn validate_and_normalize(&mut self) -> Result<()> {
        self.toggle_draw = Self::validate_slot("启用/暂停本机涂鸦", &self.toggle_draw)?;
        self.toggle_enabled = Self::validate_slot("全局启用/暂停涂鸦", &self.toggle_enabled)?;
        self.clear = Self::validate_slot("清理涂鸦标记", &self.clear)?;
        let slots = [
            ("启用/暂停本机涂鸦", &self.toggle_draw),
            ("全局启用/暂停涂鸦", &self.toggle_enabled),
            ("清理涂鸦标记", &self.clear),
        ];
        for i in 0..slots.len() {
            if slots[i].1.is_empty() {
                continue;
            }
            for j in (i + 1)..slots.len() {
                if slots[i].1 == slots[j].1 {
                    return Err(anyhow!(
                        "涂鸦快捷键冲突：「{}」与「{}」不能使用相同的快捷键 ({})",
                        slots[i].0,
                        slots[j].0,
                        slots[i].1
                    ));
                }
            }
        }
        Ok(())
    }

    /// Resolve each non-empty slot to `(macos_virtual_keycode, modifiers_mask)`.
    pub fn resolved_bindings(&self) -> [Option<(u32, u8)>; 3] {
        let resolve = |s: &str| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            let parsed = parse_hotkey_spec(trimmed).ok()?;
            if parsed.modifiers == 0 {
                return None;
            }
            Some((parsed.macos_virtual_keycode()?, parsed.modifiers))
        };
        [
            resolve(&self.toggle_draw),
            resolve(&self.toggle_enabled),
            resolve(&self.clear),
        ]
    }
}

pub const MAX_GLOBAL_HOTKEYS: usize = 32;

/// Unified action triggered by a host-side global keyboard shortcut.
/// Covers all screen-annotation host controls PLUS every iPad edge-gesture action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GlobalHotkeyAction {
    /// Start or pause local Host mouse/trackpad drawing on the display currently under the cursor.
    ToggleHostDraw,
    /// Globally enable or pause screen annotations (`allow_annotations`).
    ToggleAnnotationsEnabled,
    /// Clear all annotation strokes across all screens.
    ClearAllAnnotations,
    /// Soft-toggle streaming pause/resume on the active iPad session.
    TogglePause,
    /// Disconnect the active iPad session and release its virtual display.
    Disconnect,
    /// Toggle remote touch/keyboard input (`allow_input`).
    ToggleInput,
    /// Toggle global low-power mode.
    ToggleLowPower,
    /// Cycle through available presets (built-in and custom).
    CyclePreset,
    /// Apply a specific named preset.
    ApplyPreset { preset: String },
    /// Request an immediate IDR keyframe refresh across active sessions/viewers.
    RequestKeyframe,
    /// Capture a PNG screenshot into `<screenshot_dir>/idis-YYYY-MM-DD/`.
    Screenshot,
    /// Start or stop continuous screenshot capture.
    ToggleAutoScreenshot {
        #[serde(default = "default_true")]
        use_ipad_screen: bool,
    },
    /// Immediately lock the host computer screen.
    LockHost,
    /// Pause/close Web extended-screen sharing.
    CloseWebSharing,
    /// Toggle cursor-free iPad direct annotation mode (falls back to Host draw if no iPad is online).
    ToggleAnnotation,
    /// Clear all annotations on the screen currently under the cursor (or active iPad screen).
    ClearAnnotations,
    /// Toggle single-window frosted privacy blur overlay on/off.
    TogglePrivacyBlur,
    /// Flash big display-number identification cards across all connected physical/virtual displays.
    IdentifyDisplays,
    /// Show current connected display & sharing status overlay on the host HUD.
    #[serde(rename = "show_screen_status")]
    ShowScreenStatus,
    /// Quick-start Web sharing (preferring LAN IP) and toggle a scannable QR card on the main display.
    #[serde(rename = "show_web_qr")]
    ShowWebQr,
    /// Resolve the head pending approval (untrusted iPad / Web viewer connect) as allow-once.
    ApprovePendingOnce,
    /// Deny the head pending approval (untrusted iPad / Web viewer connect).
    DenyPendingRequest,
    /// Undo the last annotation stroke on the screen under the cursor (or active screen).
    UndoLastAnnotation,
    /// Pause/resume Web viewer intake (slots -> 0 / restore) while keeping the listener port & passcode.
    TogglePauseWebViewers,
    /// Demote the active Web controller back to view-only without disconnecting viewers.
    RevokeActiveWebController,
    /// Toggle the iPad Wi-Fi listener (telemetry + data + Bonjour) on/off.
    ToggleWifiPort,
    /// Claim a shared external monitor back to this host via local DDC/CI and peer yield RPCs.
    ClaimDisplay {
        #[serde(default)]
        input_code: u8,
    },
    /// Switch a shared external monitor to another paired cluster peer.
    SwitchDisplayToPeer {
        #[serde(default)]
        peer_id: String,
        #[serde(default)]
        input_code: u8,
    },
    /// Cycle a shared external monitor through this host and paired cluster peers.
    CycleDisplayHost,
    /// Inject a custom keyboard shortcut (e.g. `ctrl+left`, `cmd+tab`, `space`).
    Hotkey {
        keys: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        move_cursor_to_ipad: Option<bool>,
    },
    /// Inject a mouse right-click on the active iPad display.
    RightClick,
    /// Inject a vertical mouse wheel scroll on the active iPad display.
    Scroll { delta: i32 },
}

impl GlobalHotkeyAction {
    pub fn requires_host_input(&self) -> bool {
        matches!(
            self,
            Self::Hotkey { .. } | Self::RightClick | Self::Scroll { .. }
        )
    }

    pub fn validate_and_normalize(&mut self) -> Result<()> {
        match self {
            Self::ApplyPreset { preset } => {
                *preset = ConfigPreset::sanitize_name(preset)?;
            }
            Self::Hotkey { keys, .. } => {
                let parsed = parse_hotkey_spec(keys)?;
                *keys = parsed.canonical;
            }
            Self::Scroll { delta } => {
                *delta = (*delta).clamp(-1000, 1000);
                if *delta == 0 {
                    *delta = -120;
                }
            }
            Self::SwitchDisplayToPeer { peer_id, .. } => {
                *peer_id = peer_id.trim().to_string();
            }
            _ => {}
        }
        Ok(())
    }

    fn describe_overlay_or_session_label(&self) -> Option<&'static str> {
        Some(match self {
            Self::ToggleHostDraw => "启用/暂停本机屏幕涂鸦",
            Self::ToggleAnnotationsEnabled => "全局启用/暂停涂鸦功能",
            Self::ClearAllAnnotations => "清理全部屏幕涂鸦",
            Self::TogglePause => "暂停/恢复 iPad 投屏",
            Self::Disconnect => "断开 iPad 投屏",
            Self::ToggleInput => "开关远程控屏",
            Self::ToggleLowPower => "开关省电模式",
            Self::CyclePreset => "循环切换预设",
            Self::RequestKeyframe => "刷新关键帧",
            Self::Screenshot => "截屏并保存",
            Self::LockHost => "锁定电脑屏幕",
            Self::CloseWebSharing => "暂停网页观看",
            Self::ToggleAnnotation => "切换 iPad 涂鸦模式",
            Self::ClearAnnotations => "清空当前屏涂鸦",
            Self::TogglePrivacyBlur => "开关窗口遮罩",
            Self::IdentifyDisplays => "识别所有屏幕",
            Self::ShowScreenStatus => "查看全局屏幕状态",
            Self::ShowWebQr => "主屏显示网页连接二维码",
            Self::RightClick => "模拟鼠标右键",
            _ => return self.describe_tier1_web_admin_label(),
        })
    }

    /// Labels for the Tier-1 Web-admin global hotkey actions (split out to keep complexity in budget).
    fn describe_tier1_web_admin_label(&self) -> Option<&'static str> {
        Some(match self {
            Self::ApprovePendingOnce => "允许队首待审批（一次）",
            Self::DenyPendingRequest => "拒绝队首待审批",
            Self::UndoLastAnnotation => "撤销当前屏上一笔涂鸦",
            Self::TogglePauseWebViewers => "暂停 / 恢复网页观众接入",
            Self::RevokeActiveWebController => "收回当前网页主控权",
            Self::ToggleWifiPort => "开关 iPad 无线端口",
            Self::CycleDisplayHost => "循环切换显示器主机",
            _ => return None,
        })
    }

    pub fn describe(&self) -> String {
        if let Some(label) = self.describe_overlay_or_session_label() {
            return label.to_string();
        }
        match self {
            Self::ApplyPreset { preset } => format!("应用预设: {preset}"),
            Self::ToggleAutoScreenshot { use_ipad_screen } => {
                if *use_ipad_screen {
                    "开关持续截屏 (iPad 屏幕)".to_string()
                } else {
                    "开关持续截屏 (按持续截屏配置)".to_string()
                }
            }
            Self::Hotkey {
                keys,
                move_cursor_to_ipad,
            } => {
                if *move_cursor_to_ipad == Some(true) {
                    format!("转发快捷键: {keys} (移鼠标到 iPad)")
                } else {
                    format!("转发快捷键: {keys}")
                }
            }
            Self::Scroll { delta } => {
                if *delta > 0 {
                    format!("向上滚动 ({delta})")
                } else {
                    format!("向下滚动 ({delta})")
                }
            }
            Self::ClaimDisplay { input_code } => {
                if *input_code > 0 {
                    format!(
                        "抢回外接显示器 ({})",
                        crate::platform::format_vcp_input_label(*input_code)
                    )
                } else {
                    "抢回外接显示器".to_string()
                }
            }
            Self::SwitchDisplayToPeer {
                peer_id,
                input_code,
            } => {
                if !peer_id.is_empty() && *input_code > 0 {
                    format!(
                        "切屏到节点 {peer_id} ({})",
                        crate::platform::format_vcp_input_label(*input_code)
                    )
                } else if !peer_id.is_empty() {
                    format!("切屏到节点 {peer_id}")
                } else {
                    "切屏到集群节点".to_string()
                }
            }
            _ => String::new(),
        }
    }

    /// Convert edge-gesture-compatible variants to `GestureAction` (returns `None` for Host-only annotation actions).
    pub fn to_gesture_action(&self) -> Option<GestureAction> {
        Some(match self {
            Self::ToggleHostDraw
            | Self::ToggleAnnotationsEnabled
            | Self::ClearAllAnnotations
            | Self::TogglePrivacyBlur
            | Self::IdentifyDisplays
            | Self::ShowScreenStatus
            | Self::ShowWebQr
            | Self::ApprovePendingOnce
            | Self::DenyPendingRequest
            | Self::UndoLastAnnotation
            | Self::TogglePauseWebViewers
            | Self::RevokeActiveWebController
            | Self::ToggleWifiPort
            | Self::ClaimDisplay { .. }
            | Self::SwitchDisplayToPeer { .. }
            | Self::CycleDisplayHost => return None,
            Self::TogglePause => GestureAction::TogglePause,
            Self::Disconnect => GestureAction::Disconnect,
            Self::ToggleInput => GestureAction::ToggleInput,
            Self::ToggleLowPower => GestureAction::ToggleLowPower,
            Self::CyclePreset => GestureAction::CyclePreset,
            Self::ApplyPreset { preset } => GestureAction::ApplyPreset {
                preset: preset.clone(),
            },
            Self::RequestKeyframe => GestureAction::RequestKeyframe,
            Self::Screenshot => GestureAction::Screenshot,
            Self::ToggleAutoScreenshot { use_ipad_screen } => GestureAction::ToggleAutoScreenshot {
                use_ipad_screen: *use_ipad_screen,
            },
            Self::LockHost => GestureAction::LockHost,
            Self::CloseWebSharing => GestureAction::CloseWebSharing,
            Self::ToggleAnnotation => GestureAction::ToggleAnnotation,
            Self::ClearAnnotations => GestureAction::ClearAnnotations,
            Self::Hotkey {
                keys,
                move_cursor_to_ipad,
            } => GestureAction::Hotkey {
                keys: keys.clone(),
                move_cursor_to_ipad: *move_cursor_to_ipad,
            },
            Self::RightClick => GestureAction::RightClick,
            Self::Scroll { delta } => GestureAction::Scroll { delta: *delta },
        })
    }
}

/// One configurable entry in the unified Host Global Hotkey Manager (`global_hotkeys`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalHotkeyEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub keys: String,
    pub action: GlobalHotkeyAction,
}

impl GlobalHotkeyEntry {
    pub fn resolved_binding(&self) -> Option<(u32, u8)> {
        if !self.enabled {
            return None;
        }
        let trimmed = self.keys.trim();
        if trimmed.is_empty() {
            return None;
        }
        let parsed = parse_hotkey_spec(trimmed).ok()?;
        if parsed.modifiers == 0 && !is_fn_hotkey_canonical(&parsed.canonical) {
            return None;
        }
        Some((parsed.macos_virtual_keycode()?, parsed.modifiers))
    }
}

pub fn default_global_hotkeys() -> Vec<GlobalHotkeyEntry> {
    vec![
        GlobalHotkeyEntry {
            id: "annot-draw".to_string(),
            enabled: true,
            keys: default_annot_hk_toggle_draw(),
            action: GlobalHotkeyAction::ToggleHostDraw,
        },
        GlobalHotkeyEntry {
            id: "annot-toggle".to_string(),
            enabled: true,
            keys: default_annot_hk_toggle_enabled(),
            action: GlobalHotkeyAction::ToggleAnnotationsEnabled,
        },
        GlobalHotkeyEntry {
            id: "annot-clear".to_string(),
            enabled: true,
            keys: default_annot_hk_clear(),
            action: GlobalHotkeyAction::ClearAllAnnotations,
        },
    ]
}

pub fn is_default_global_hotkeys(entries: &[GlobalHotkeyEntry]) -> bool {
    entries == default_global_hotkeys().as_slice()
}

pub fn validate_global_hotkeys(entries: &mut [GlobalHotkeyEntry]) -> Result<()> {
    if entries.len() > MAX_GLOBAL_HOTKEYS {
        return Err(anyhow!("全局快捷键数量不能超过 {MAX_GLOBAL_HOTKEYS} 条"));
    }
    let mut seen_ids = std::collections::HashSet::new();
    let mut seen_keys: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut next_id = 1usize;
    for (idx, entry) in entries.iter_mut().enumerate() {
        let mut clean_id: String = entry
            .id
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(40)
            .collect();
        if clean_id.is_empty() || !seen_ids.insert(clean_id.clone()) {
            loop {
                let candidate = format!("hk-{next_id}");
                next_id += 1;
                if seen_ids.insert(candidate.clone()) {
                    clean_id = candidate;
                    break;
                }
            }
        }
        entry.id = clean_id;
        entry
            .action
            .validate_and_normalize()
            .with_context(|| format!("第 {} 条快捷键动作配置无效", idx + 1))?;
        let trimmed_keys = entry.keys.trim();
        if trimmed_keys.is_empty() {
            if entry.enabled {
                return Err(anyhow!(
                    "第 {} 条快捷键「{}」已启用但未填写按键组合",
                    idx + 1,
                    entry.action.describe()
                ));
            }
            entry.keys.clear();
            continue;
        }
        let parsed = parse_hotkey_spec(trimmed_keys)
            .with_context(|| format!("第 {} 条快捷键「{}」无效", idx + 1, entry.action.describe()))?;
        if parsed.modifiers == 0 && !is_fn_hotkey_canonical(&parsed.canonical) {
            return Err(anyhow!(
                "第 {} 条快捷键「{}」必须包含修饰键（如 ctrl+alt+a、cmd+shift+d）或使用 F1–F12",
                idx + 1,
                entry.action.describe()
            ));
        }
        if parsed.macos_virtual_keycode().is_none() {
            return Err(anyhow!(
                "第 {} 条快捷键「{}」暂不支持此主键: {:?}",
                idx + 1,
                entry.action.describe(),
                trimmed_keys
            ));
        }
        entry.keys = parsed.canonical;
        if entry.enabled {
            if let Some(prev_desc) = seen_keys.insert(entry.keys.clone(), entry.action.describe()) {
                return Err(anyhow!(
                    "全局快捷键冲突：「{}」与「{}」不能使用相同的快捷键 ({})",
                    prev_desc,
                    entry.action.describe(),
                    entry.keys
                ));
            }
        }
    }
    Ok(())
}

/// Resolve all enabled global hotkeys into `(entry_index, macos_vk, modifiers_mask)`.
pub fn resolve_global_hotkey_bindings(entries: &[GlobalHotkeyEntry]) -> Vec<(usize, u32, u8)> {
    entries
        .iter()
        .enumerate()
        .filter_map(|(idx, e)| e.resolved_binding().map(|(vk, m)| (idx, vk, m)))
        .collect()
}

pub const DEFAULT_WEB_CONTROL_TOGGLE_HOTKEY: &str = "ctrl+esc";
pub const DEFAULT_EXIT_ANNOTATION_HOTKEY: &str = "esc";

pub fn default_web_control_toggle_hotkey() -> String {
    DEFAULT_WEB_CONTROL_TOGGLE_HOTKEY.to_string()
}

fn is_default_web_control_toggle_hotkey(v: &str) -> bool {
    v.eq_ignore_ascii_case(DEFAULT_WEB_CONTROL_TOGGLE_HOTKEY)
}

pub fn default_exit_annotation_hotkey() -> String {
    DEFAULT_EXIT_ANNOTATION_HOTKEY.to_string()
}

fn is_default_exit_annotation_hotkey(v: &str) -> bool {
    v.eq_ignore_ascii_case(DEFAULT_EXIT_ANNOTATION_HOTKEY)
}

/// Validate and canonicalize the viewer control-mode toggle/exit shortcut.
/// Empty string disables the shortcut; non-empty requires a modifier or F1-F12 key.
pub fn normalize_web_control_toggle_hotkey(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let parsed = parse_hotkey_spec(trimmed).context("退出网页键鼠模式快捷键无效")?;
    if parsed.modifiers == 0 && !is_fn_hotkey_canonical(&parsed.canonical) {
        return Err(anyhow!(
            "退出网页键鼠模式快捷键必须包含修饰键（如 ctrl+esc）或使用 F1–F12"
        ));
    }
    Ok(parsed.canonical)
}

/// Validate and canonicalize the local host screen-annotation exit shortcut.
/// Empty falls back to `"esc"`. Single keys (e.g. `esc`) and modifier combos are both supported.
pub fn normalize_exit_annotation_hotkey(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default_exit_annotation_hotkey());
    }
    let parsed = parse_hotkey_spec(trimmed).context("退出本机屏幕涂鸦快捷键无效")?;
    if parsed.macos_virtual_keycode().is_none() {
        return Err(anyhow!(
            "退出本机屏幕涂鸦快捷键暂不支持此主键: {:?}",
            trimmed
        ));
    }
    Ok(parsed.canonical)
}

/// Persistent Host-only HUD & collaboration feedback preferences (`host_hud` in `idis.yaml`).
/// Host HUD items (OSD, share badge, identify displays, host-draw pill) render in an
/// `NSWindowSharingNone` window visible ONLY on the host Mac (never captured in viewer streams
/// or continuous screenshots). Click ripples render in the collaboration layer and auto-disable
/// in `low_power` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostHudConfig {
    /// Show transient host-only OSD toast for global hotkeys, edge/bent gestures & viewer requests.
    #[serde(default = "default_true")]
    pub show_osd: bool,
    /// Retained for YAML backward compatibility; persistent watching badges are no longer drawn
    /// so ordinary web viewing leaves `IDHostHudPanel` completely destroyed.
    #[serde(default = "default_true")]
    pub show_share_badge: bool,
    /// Show expanding click ripples in collaboration layer when remote keyboard/mouse mode clicks.
    #[serde(default = "default_true")]
    pub show_click_ripples: bool,
}

impl Default for HostHudConfig {
    fn default() -> Self {
        Self {
            show_osd: true,
            show_share_badge: true,
            show_click_ripples: true,
        }
    }
}

impl HostHudConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

pub const MAX_WINDOW_MASK_GROUPS: usize = 16;
pub const MAX_WINDOW_MASK_TARGETS_PER_GROUP: usize = 32;
pub const MAX_WINDOW_MASK_LABEL_CHARS: usize = 32;
pub const DEFAULT_WINDOW_MASK_LABEL: &str = "🔒";
pub const DEFAULT_WINDOW_MASK_STYLE: &str = "frosted";
pub const VALID_WINDOW_MASK_STYLES: &[&str] = &["frosted", "frosted_light", "frosted_heavy", "solid"];
pub const DEFAULT_WINDOW_MASK_COLOR: &str = "#141C2E";
pub const DEFAULT_HOTKEY_RECORD_CANCEL_KEY: &str = "esc";

pub fn default_window_mask_label() -> String {
    DEFAULT_WINDOW_MASK_LABEL.to_string()
}

fn is_default_window_mask_label(v: &str) -> bool {
    v == DEFAULT_WINDOW_MASK_LABEL
}

pub fn default_window_mask_style() -> String {
    DEFAULT_WINDOW_MASK_STYLE.to_string()
}

fn is_default_window_mask_style(v: &str) -> bool {
    v.eq_ignore_ascii_case(DEFAULT_WINDOW_MASK_STYLE)
}

/// Normalize the window mask visual style (`frosted`, `frosted_light`, `frosted_heavy`, `solid`).
/// Invalid or empty values fall back to `"frosted"`.
pub fn normalize_window_mask_style(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if VALID_WINDOW_MASK_STYLES.contains(&lower.as_str()) {
        lower
    } else {
        default_window_mask_style()
    }
}

pub fn default_window_mask_color() -> String {
    DEFAULT_WINDOW_MASK_COLOR.to_string()
}

fn is_default_window_mask_color(v: &str) -> bool {
    v.eq_ignore_ascii_case(DEFAULT_WINDOW_MASK_COLOR)
}

/// Normalize a window mask tint/solid hex color (`#RRGGBB` uppercase); falls back to `#141C2E`.
pub fn normalize_window_mask_color(raw: &str) -> String {
    let s = raw.trim();
    let bytes = s.as_bytes();
    if bytes.len() == 7
        && bytes[0] == b'#'
        && bytes[1..].iter().all(|b| b.is_ascii_hexdigit())
    {
        s.to_ascii_uppercase()
    } else {
        default_window_mask_color()
    }
}

pub fn default_hotkey_record_cancel_key() -> String {
    DEFAULT_HOTKEY_RECORD_CANCEL_KEY.to_string()
}

fn is_default_hotkey_record_cancel_key(v: &str) -> bool {
    v.eq_ignore_ascii_case(DEFAULT_HOTKEY_RECORD_CANCEL_KEY)
}

/// Target application (and optional window-title substring) matched by a window mask group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowMaskTarget {
    pub app: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// Configurable group of window-masking rules protecting sensitive applications/windows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowMaskGroup {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub targets: Vec<WindowMaskTarget>,
}

/// Sanitize the default overlay label shown on masked windows (clamped to <= 32 chars).
pub fn normalize_window_mask_label(raw: &str) -> String {
    let cleaned = sanitize_single_line(raw, MAX_WINDOW_MASK_LABEL_CHARS);
    if cleaned.is_empty() {
        default_window_mask_label()
    } else {
        cleaned
    }
}

fn sanitize_window_mask_group_id(
    raw: &str,
    seen_ids: &mut std::collections::HashSet<String>,
    next_id: &mut usize,
) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(40)
        .collect();
    if !clean.is_empty() && seen_ids.insert(clean.clone()) {
        return clean;
    }
    loop {
        let candidate = format!("mask-{}", *next_id);
        *next_id += 1;
        if seen_ids.insert(candidate.clone()) {
            return candidate;
        }
    }
}

fn normalize_window_mask_targets(
    targets: Vec<WindowMaskTarget>,
    group_idx: usize,
) -> Result<Vec<WindowMaskTarget>> {
    if targets.len() > MAX_WINDOW_MASK_TARGETS_PER_GROUP {
        return Err(anyhow!(
            "第 {} 个窗口遮罩规则组的目标数量不能超过 {MAX_WINDOW_MASK_TARGETS_PER_GROUP} 个",
            group_idx + 1
        ));
    }
    let mut normalized = Vec::with_capacity(targets.len());
    for target in targets {
        let app = sanitize_single_line(&target.app, 128);
        if app.is_empty() {
            continue;
        }
        let title = target
            .title
            .as_deref()
            .map(|t| sanitize_single_line(t, 160))
            .filter(|t| !t.is_empty());
        normalized.push(WindowMaskTarget { app, title });
    }
    Ok(normalized)
}

/// Validate and sanitize configured window mask groups (max 16 groups, max 32 targets/group,
/// trimmed app/title/name, label clamped to <= 32 chars).
pub fn validate_and_normalize_window_mask_groups(groups: &mut [WindowMaskGroup]) -> Result<()> {
    if groups.len() > MAX_WINDOW_MASK_GROUPS {
        return Err(anyhow!(
            "窗口遮罩规则组数量不能超过 {MAX_WINDOW_MASK_GROUPS} 个"
        ));
    }
    let mut seen_ids = std::collections::HashSet::new();
    let mut next_id = 1usize;
    for (idx, group) in groups.iter_mut().enumerate() {
        group.id = sanitize_window_mask_group_id(&group.id, &mut seen_ids, &mut next_id);
        let name = sanitize_single_line(&group.name, 64);
        group.name = if name.is_empty() {
            format!("遮罩组 {}", idx + 1)
        } else {
            name
        };
        group.label = group
            .label
            .as_deref()
            .map(|l| sanitize_single_line(l, MAX_WINDOW_MASK_LABEL_CHARS))
            .filter(|l| !l.is_empty());
        let raw_targets = std::mem::take(&mut group.targets);
        group.targets = normalize_window_mask_targets(raw_targets, idx)?;
    }
    Ok(())
}

/// Validate and canonicalize the shortcut-recorder cancel key.
/// Empty string disables the cancel key; non-empty allows a valid single key or modifier combo (lowercase).
pub fn normalize_hotkey_record_cancel_key(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let parsed = parse_hotkey_spec(trimmed).context("录制快捷键取消键无效")?;
    Ok(parsed.canonical)
}

/// Unified YAML configuration model saved at `~/.config/idis.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserConfigFile {
    #[serde(default)]
    pub low_power: bool,
    #[serde(default, skip_serializing_if = "LowPowerConfig::is_default")]
    pub low_power_policy: LowPowerConfig,
    #[serde(default, skip_serializing_if = "HostHudConfig::is_default")]
    pub host_hud: HostHudConfig,
    #[serde(default)]
    pub allow_input: bool,
    #[serde(default = "default_true")]
    pub allow_annotations: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub annotation_require_approval: bool,
    #[serde(
        default = "default_web_control_toggle_hotkey",
        skip_serializing_if = "is_default_web_control_toggle_hotkey"
    )]
    pub web_control_toggle_hotkey: String,
    #[serde(
        default = "default_exit_annotation_hotkey",
        skip_serializing_if = "is_default_exit_annotation_hotkey"
    )]
    pub exit_annotation_hotkey: String,
    #[serde(
        default = "default_hotkey_record_cancel_key",
        skip_serializing_if = "is_default_hotkey_record_cancel_key"
    )]
    pub hotkey_record_cancel_key: String,
    #[serde(default = "default_true", alias = "privacy_blur_enabled")]
    pub window_mask_enabled: bool,
    #[serde(
        default = "default_window_mask_label",
        skip_serializing_if = "is_default_window_mask_label"
    )]
    pub window_mask_label: String,
    #[serde(
        default = "default_window_mask_style",
        skip_serializing_if = "is_default_window_mask_style"
    )]
    pub window_mask_style: String,
    #[serde(
        default = "default_window_mask_color",
        skip_serializing_if = "is_default_window_mask_color"
    )]
    pub window_mask_color: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub window_mask_groups: Vec<WindowMaskGroup>,
    #[serde(default = "default_global_hotkeys", skip_serializing_if = "is_default_global_hotkeys")]
    pub global_hotkeys: Vec<GlobalHotkeyEntry>,
    /// Legacy alias migrated into `global_hotkeys` during load (never re-serialized).
    #[serde(default, skip_serializing)]
    pub annotation_hotkeys: Option<AnnotationHotkeysConfig>,
    #[serde(default)]
    pub client_cursor: bool,
    #[serde(default = "default_true")]
    pub sidecar_touch: bool,
    #[serde(default = "default_max_extended_screens")]
    pub max_extended_screens: usize,
    #[serde(default)]
    pub max_web_viewers: usize,
    #[serde(default = "default_true")]
    pub auto_max_in_flight: bool,
    #[serde(default = "default_max_in_flight")]
    pub max_in_flight: u32,
    #[serde(default)]
    pub lock_action_ipad: LockAction,
    #[serde(default)]
    pub lock_action_web: LockAction,
    #[serde(default = "default_lock_delay_secs")]
    pub lock_delay_secs: u64,
    #[serde(default)]
    pub auto_lock_on_disconnect_secs: u64,
    #[serde(default = "default_port_idle_close_secs")]
    pub port_idle_close_secs: u64,
    /// Dynamic random TCP port range lower bound for iPad Wi-Fi & Web Viewer (default: 53434).
    #[serde(
        default = "default_dynamic_port_min",
        skip_serializing_if = "is_default_dynamic_port_min"
    )]
    pub dynamic_port_min: u16,
    /// Dynamic random TCP port range upper bound for iPad Wi-Fi & Web Viewer (default: 59898).
    #[serde(
        default = "default_dynamic_port_max",
        skip_serializing_if = "is_default_dynamic_port_max"
    )]
    pub dynamic_port_max: u16,
    /// Per-frame Wi-Fi TCP write timeout (`SO_SNDTIMEO`) in seconds before disconnecting a stalled
    /// data channel to avoid half-frame desync (default: 8s; range: 3..=30s).
    #[serde(default = "default_wifi_send_timeout_secs")]
    pub wifi_send_timeout_secs: u64,
    /// Automatic AC / Battery power-source port toggling policy.
    #[serde(default, skip_serializing_if = "PowerPolicyConfig::is_default")]
    pub power_policy: PowerPolicyConfig,
    #[serde(default)]
    pub web_independent_screen: bool,
    #[serde(default)]
    pub ipad_screen_mode: IpadScreenMode,
    #[serde(default)]
    pub web_screen_mode: WebScreenMode,
    #[serde(default)]
    pub web_require_approval: bool,
    /// Global sliding expiration TTL (in hours) for all trusted devices (default: 72h = 3 days; 0 = never expire).
    #[serde(default = "default_trust_ttl_hours", alias = "web_trust_ttl_hours")]
    pub trust_ttl_hours: u64,
    /// Periodic check interval (in minutes) to renew active clients and prune expired trusted devices (default: 120m = 2 hours; 0 = disable periodic timer).
    #[serde(default = "default_trust_cleanup_mins", alias = "web_trust_cleanup_mins")]
    pub trust_cleanup_mins: u64,
    /// Persistent signed Web Admin login cookie validity in hours (default: 720h = 30 days; range: 1..=8760).
    #[serde(default = "default_admin_cookie_ttl_hours")]
    pub admin_cookie_ttl_hours: u64,
    /// Sliding cooldown window in seconds for counting passcode failures before a per-IP ban (`1..=3600`, default `60`).
    #[serde(
        default = "default_auth_fail_cooldown_secs",
        skip_serializing_if = "is_default_auth_fail_cooldown_secs"
    )]
    pub auth_fail_cooldown_secs: u64,
    /// Maximum passcode failures within the cooldown window before banning the peer IP (`1..=100`, default `8`).
    #[serde(
        default = "default_auth_fail_max_attempts",
        skip_serializing_if = "is_default_auth_fail_max_attempts"
    )]
    pub auth_fail_max_attempts: u64,
    #[serde(default = "default_true")]
    pub p2p_relay_enabled: bool,
    #[serde(default)]
    pub ipad: IpadConfigSection,
    #[serde(default)]
    pub web: WebConfigSection,
    #[serde(default)]
    pub polling: PollingConfigSection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_preset: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub presets: Vec<ConfigPreset>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub virtual_displays: Vec<VirtualDisplayConfig>,
    #[serde(default, skip_serializing_if = "EdgeGesturesConfig::is_default")]
    pub gestures: EdgeGesturesConfig,
    /// Global base directory for gesture and continuous screenshots (empty = `~/Pictures`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub screenshot_dir: String,
    /// Default parameters for continuous scheduled / change-triggered screenshots.
    #[serde(default, skip_serializing_if = "AutoScreenshotConfig::is_default")]
    pub auto_screenshot: AutoScreenshotConfig,
    /// Optional custom FFmpeg executable path for Linux/Windows capture & encoding (empty = `"ffmpeg"` from `PATH`).
    #[serde(default, skip_serializing_if = "is_default_ffmpeg_path")]
    pub ffmpeg_path: String,
    /// Optional PEM certificate path for HTTPS/WSS Web serving.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_cert: String,
    /// Optional PEM private key path for HTTPS/WSS Web serving.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_key: String,
    /// Auto-provision & renew HTTPS certificate via `tailscale cert`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls_tailscale: bool,
    /// Allow plain HTTP fallback on the TLS-enabled Web Admin port when accessed via IP or custom hostname (default: false).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls_allow_http: bool,
    #[serde(default, skip_serializing_if = "ClusterConfig::is_default")]
    pub cluster: ClusterConfig,
    #[serde(default)]
    pub trusted_devices: Vec<TrustedDevice>,
}

/// Persistent trust record for a paired `idis` peer node (shared display switching & messaging).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PairedPeerConfig {
    pub node_id: String,
    pub name: String,
    pub os: String,
    pub endpoints: Vec<String>,
    /// 256-bit HMAC-SHA256 shared secret (hex); persisted in `0600` YAML and NEVER exposed via Web state.
    pub peer_key: String,
    /// VCP `0x60` input code that switches the shared monitor TO this peer (e.g. `0x0F` DP1, `0x11` HDMI1).
    pub input_code: u8,
    pub paired_at_unix: u64,
}

pub(crate) fn sanitize_peer_endpoint(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return None;
    }
    if trimmed.len() > 256 || trimmed.bytes().any(|b| b <= b' ' || b == b'\\') {
        return None;
    }
    let after_scheme = trimmed.split_once("://")?.1;
    let host_part = after_scheme.split('/').next().unwrap_or("");
    if host_part.is_empty() || host_part.contains('@') || host_part.contains('?') {
        return None;
    }
    Some(trimmed.to_string())
}

impl PairedPeerConfig {
    pub fn normalize(&mut self) -> bool {
        self.node_id = self.node_id.trim().to_string();
        self.name = self.name.trim().chars().take(64).collect();
        self.os = self.os.trim().to_ascii_lowercase();
        self.peer_key = self.peer_key.trim().to_ascii_lowercase();
        let mut clean_eps = Vec::new();
        for ep in &self.endpoints {
            if let Some(s) = sanitize_peer_endpoint(ep) {
                if !clean_eps.contains(&s) && clean_eps.len() < 8 {
                    clean_eps.push(s);
                }
            }
        }
        self.endpoints = clean_eps;
        !self.node_id.is_empty() && self.peer_key.len() >= 32
    }
}

/// Decentralized peer-cluster configuration for LAN discovery, display switching, and HUD messaging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClusterConfig {
    pub enabled: bool,
    pub node_id: String,
    pub discovery_enabled: bool,
    pub allow_insecure_peer_tls: bool,
    /// VCP `0x60` input code that switches the shared monitor TO this host (e.g. `0x11` HDMI1).
    pub local_input_code: u8,
    /// Optional substring matching monitor name or ID (empty = first DDC-capable monitor).
    pub monitor_match: String,
    pub auto_claim_on_wake: bool,
    pub auto_claim_on_unlock: bool,
    /// Optional specific peer `node_id` asked to yield during auto-claim (empty = all paired peers).
    pub auto_claim_peer_id: String,
    pub peers: Vec<PairedPeerConfig>,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_id: String::new(),
            discovery_enabled: true,
            allow_insecure_peer_tls: true,
            local_input_code: 0,
            monitor_match: String::new(),
            auto_claim_on_wake: false,
            auto_claim_on_unlock: false,
            auto_claim_peer_id: String::new(),
            peers: Vec::new(),
        }
    }
}

impl ClusterConfig {
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    pub fn normalize(&mut self) {
        self.node_id = self.node_id.trim().to_string();
        if self.enabled && self.node_id.is_empty() {
            self.node_id = crate::util::generate_random_hex(16);
        }
        self.monitor_match = self.monitor_match.trim().chars().take(128).collect();
        self.auto_claim_peer_id = self.auto_claim_peer_id.trim().to_string();
        let mut seen = std::collections::HashSet::new();
        let mut valid_peers = Vec::new();
        for mut peer in std::mem::take(&mut self.peers) {
            if !peer.normalize() || peer.node_id == self.node_id {
                continue;
            }
            if seen.insert(peer.node_id.clone()) && valid_peers.len() < 32 {
                valid_peers.push(peer);
            }
        }
        self.peers = valid_peers;
    }
}

impl Default for UserConfigFile {
    fn default() -> Self {
        Self {
            low_power: false,
            low_power_policy: LowPowerConfig::default(),
            host_hud: HostHudConfig::default(),
            allow_input: false,
            allow_annotations: true,
            annotation_require_approval: false,
            web_control_toggle_hotkey: default_web_control_toggle_hotkey(),
            exit_annotation_hotkey: default_exit_annotation_hotkey(),
            hotkey_record_cancel_key: default_hotkey_record_cancel_key(),
            window_mask_enabled: true,
            window_mask_label: default_window_mask_label(),
            window_mask_style: default_window_mask_style(),
            window_mask_color: default_window_mask_color(),
            window_mask_groups: Vec::new(),
            global_hotkeys: default_global_hotkeys(),
            annotation_hotkeys: None,
            client_cursor: false,
            sidecar_touch: true,
            max_extended_screens: default_max_extended_screens(),
            max_web_viewers: 0,
            auto_max_in_flight: true,
            max_in_flight: default_max_in_flight(),
            lock_action_ipad: LockAction::Pause,
            lock_action_web: LockAction::Pause,
            lock_delay_secs: default_lock_delay_secs(),
            auto_lock_on_disconnect_secs: 0,
            port_idle_close_secs: default_port_idle_close_secs(),
            dynamic_port_min: default_dynamic_port_min(),
            dynamic_port_max: default_dynamic_port_max(),
            wifi_send_timeout_secs: default_wifi_send_timeout_secs(),
            power_policy: PowerPolicyConfig::default(),
            web_independent_screen: false,
            ipad_screen_mode: IpadScreenMode::Extend,
            web_screen_mode: WebScreenMode::FollowIpad,
            web_require_approval: false,
            trust_ttl_hours: default_trust_ttl_hours(),
            trust_cleanup_mins: default_trust_cleanup_mins(),
            admin_cookie_ttl_hours: default_admin_cookie_ttl_hours(),
            auth_fail_cooldown_secs: default_auth_fail_cooldown_secs(),
            auth_fail_max_attempts: default_auth_fail_max_attempts(),
            p2p_relay_enabled: true,
            ipad: IpadConfigSection::default(),
            web: WebConfigSection::default(),
            polling: PollingConfigSection::default(),
            active_preset: None,
            presets: Vec::new(),
            virtual_displays: Vec::new(),
            gestures: EdgeGesturesConfig::default(),
            screenshot_dir: String::new(),
            auto_screenshot: AutoScreenshotConfig::default(),
            ffmpeg_path: String::new(),
            tls_cert: String::new(),
            tls_key: String::new(),
            tls_tailscale: false,
            tls_allow_http: false,
            trusted_devices: Vec::new(),
            cluster: ClusterConfig::default(),
        }
    }
}

pub const MAX_TRUSTED_DEVICES: usize = 256;
pub const MAX_YAML_CONFIG_BYTES: usize = 256 * 1024;

/// Reject YAML anchors (`&name`) and aliases (`*name`) outside quoted strings before passing
/// untrusted YAML to `serde_yaml_ng::from_str`, preventing exponential "Billion Laughs" OOM bombs.
fn contains_yaml_anchor_or_alias(raw: &str) -> bool {
    for line in raw.lines() {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut in_single = false;
        let mut in_double = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_double {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_double = false;
                }
                i += 1;
                continue;
            }
            if in_single {
                if b == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    in_single = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'#' => break, // rest of line is YAML comment
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'&' | b'*' => {
                    let prev_delim = i == 0
                        || matches!(
                            bytes[i - 1],
                            b' ' | b'\t' | b':' | b'-' | b'[' | b'{' | b','
                        );
                    let next_ident = bytes
                        .get(i + 1)
                        .is_some_and(|&n| n.is_ascii_alphanumeric() || n == b'_' || n == b'-');
                    if prev_delim && next_ident {
                        return true;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    false
}

impl UserConfigFile {
    /// Parse YAML, validate every trusted device fingerprint, deduplicate,
    /// reject YAML anchor/alias bombs and oversized files, and clamp numeric ranges to safe bounds.
    pub fn from_yaml_str(raw: &str) -> Result<Self> {
        if raw.len() > MAX_YAML_CONFIG_BYTES {
            return Err(anyhow!(
                "YAML 配置文件过大（{} 字节，上限 {} 字节）",
                raw.len(),
                MAX_YAML_CONFIG_BYTES
            ));
        }
        if contains_yaml_anchor_or_alias(raw) {
            return Err(anyhow!("YAML 配置禁止使用锚点（&）或别名（*）引用"));
        }
        let trimmed = raw.trim();
        let mut cfg: Self = if trimmed.is_empty() {
            Self::default()
        } else {
            serde_yaml_ng::from_str(trimmed).context("YAML 语法或字段格式错误")?
        };
        cfg.validate_and_normalize()?;
        Ok(cfg)
    }

    pub fn validate_and_normalize(&mut self) -> Result<()> {
        self.max_extended_screens = self.max_extended_screens.min(32);
        self.max_web_viewers = self.max_web_viewers.min(128);
        self.max_in_flight = self.max_in_flight.min(12);
        self.lock_delay_secs = self.lock_delay_secs.min(3600);
        self.auto_lock_on_disconnect_secs = self.auto_lock_on_disconnect_secs.min(3600);
        self.port_idle_close_secs = self.port_idle_close_secs.min(86_400);
        let (dp_min, dp_max) =
            normalize_dynamic_port_range(self.dynamic_port_min, self.dynamic_port_max)?;
        self.dynamic_port_min = dp_min;
        self.dynamic_port_max = dp_max;
        self.wifi_send_timeout_secs = self
            .wifi_send_timeout_secs
            .clamp(MIN_WIFI_SEND_TIMEOUT_SECS, MAX_WIFI_SEND_TIMEOUT_SECS);
        self.trust_ttl_hours = self.trust_ttl_hours.min(8_760);
        self.trust_cleanup_mins = self.trust_cleanup_mins.min(10_080);
        self.admin_cookie_ttl_hours = self
            .admin_cookie_ttl_hours
            .clamp(MIN_ADMIN_COOKIE_TTL_HOURS, MAX_ADMIN_COOKIE_TTL_HOURS);
        self.auth_fail_cooldown_secs = self
            .auth_fail_cooldown_secs
            .clamp(MIN_AUTH_FAIL_COOLDOWN_SECS, MAX_AUTH_FAIL_COOLDOWN_SECS);
        self.auth_fail_max_attempts = self
            .auth_fail_max_attempts
            .clamp(MIN_AUTH_FAIL_MAX_ATTEMPTS, MAX_AUTH_FAIL_MAX_ATTEMPTS);
        if self.web_screen_mode == WebScreenMode::FollowIpad && self.web_independent_screen {
            self.web_screen_mode = WebScreenMode::Independent;
        }
        self.web_independent_screen = self.web_screen_mode == WebScreenMode::Independent;

        normalize_stream_geometry(
            &mut self.ipad.width,
            &mut self.ipad.height,
            &mut self.ipad.fps,
            &mut self.ipad.bitrate_mbps,
            &mut self.ipad.hidpi,
            &mut self.ipad.max_pixel_edge,
            &mut self.ipad.mirror_screen,
        );
        normalize_stream_geometry(
            &mut self.web.width,
            &mut self.web.height,
            &mut self.web.fps,
            &mut self.web.bitrate_mbps,
            &mut self.web.hidpi,
            &mut self.web.max_pixel_edge,
            &mut self.web.mirror_screen,
        );
        self.polling.normalize();
        self.low_power_policy.normalize();
        self.migrate_legacy_annotation_hotkeys()?;
        self.web_control_toggle_hotkey =
            normalize_web_control_toggle_hotkey(&self.web_control_toggle_hotkey)?;
        self.exit_annotation_hotkey =
            normalize_exit_annotation_hotkey(&self.exit_annotation_hotkey)?;
        self.hotkey_record_cancel_key =
            normalize_hotkey_record_cancel_key(&self.hotkey_record_cancel_key)?;
        self.window_mask_label = normalize_window_mask_label(&self.window_mask_label);
        self.window_mask_style = normalize_window_mask_style(&self.window_mask_style);
        self.window_mask_color = normalize_window_mask_color(&self.window_mask_color);
        validate_and_normalize_window_mask_groups(&mut self.window_mask_groups)?;
        validate_global_hotkeys(&mut self.global_hotkeys)?;
        self.active_preset = self
            .active_preset
            .as_deref()
            .and_then(|s| ConfigPreset::sanitize_name(s).ok());
        self.normalize_presets()?;
        self.normalize_virtual_displays();
        self.gestures.validate_and_normalize()?;
        self.screenshot_dir = normalize_screenshot_dir(&self.screenshot_dir)?;
        if self.screenshot_dir.is_empty() && !self.gestures.screenshot_dir.is_empty() {
            self.screenshot_dir = self.gestures.screenshot_dir.clone();
        }
        // Single source of truth: top-level `screenshot_dir` owns the path after legacy migration.
        self.gestures.screenshot_dir.clear();
        self.auto_screenshot.validate_and_normalize();
        self.ffmpeg_path = normalize_ffmpeg_path(&self.ffmpeg_path)?;
        self.cluster.normalize();
        self.normalize_trusted_devices()?;
        Ok(())
    }

    fn migrate_legacy_annotation_hotkeys(&mut self) -> Result<()> {
        if let Some(mut legacy) = self.annotation_hotkeys.take() {
            legacy.validate_and_normalize()?;
            if is_default_global_hotkeys(&self.global_hotkeys) {
                self.global_hotkeys = vec![
                    GlobalHotkeyEntry {
                        id: "annot-draw".to_string(),
                        enabled: !legacy.toggle_draw.is_empty(),
                        keys: legacy.toggle_draw,
                        action: GlobalHotkeyAction::ToggleHostDraw,
                    },
                    GlobalHotkeyEntry {
                        id: "annot-toggle".to_string(),
                        enabled: !legacy.toggle_enabled.is_empty(),
                        keys: legacy.toggle_enabled,
                        action: GlobalHotkeyAction::ToggleAnnotationsEnabled,
                    },
                    GlobalHotkeyEntry {
                        id: "annot-clear".to_string(),
                        enabled: !legacy.clear.is_empty(),
                        keys: legacy.clear,
                        action: GlobalHotkeyAction::ClearAllAnnotations,
                    },
                ];
            }
        }
        Ok(())
    }

    fn normalize_presets(&mut self) -> Result<()> {
        let mut normalized_presets: Vec<ConfigPreset> =
            Vec::with_capacity(self.presets.len().min(MAX_CUSTOM_PRESETS));
        for (idx, mut p) in std::mem::take(&mut self.presets).into_iter().enumerate() {
            p.validate_and_normalize()
                .with_context(|| format!("presets[{idx}] 配置无效"))?;
            normalized_presets.retain(|existing| existing.name != p.name);
            if normalized_presets.len() >= MAX_CUSTOM_PRESETS {
                return Err(anyhow!("自定义预设数量不能超过 {MAX_CUSTOM_PRESETS} 个"));
            }
            normalized_presets.push(p);
        }
        self.presets = normalized_presets;
        Ok(())
    }

    fn normalize_virtual_displays(&mut self) {
        let mut normalized_vds: Vec<VirtualDisplayConfig> =
            Vec::with_capacity(self.virtual_displays.len().min(MAX_VIRTUAL_DISPLAY_PROFILES));
        let mut seen_vd_ids = std::collections::HashSet::new();
        let mut seen_vd_serials = std::collections::HashSet::new();
        let mut next_auto_id = 1u64;
        for mut vd in std::mem::take(&mut self.virtual_displays) {
            if normalized_vds.len() >= MAX_VIRTUAL_DISPLAY_PROFILES {
                break;
            }
            if vd.id == 0 || !seen_vd_ids.insert(vd.id) {
                while !seen_vd_ids.insert(next_auto_id) {
                    next_auto_id = next_auto_id.saturating_add(1);
                }
                vd.id = next_auto_id;
            }
            next_auto_id = next_auto_id.max(vd.id.saturating_add(1));
            let cleaned_name = sanitize_single_line(&vd.name, 48);
            vd.name = if cleaned_name.is_empty() {
                format!("虚拟屏 {}", vd.id)
            } else {
                cleaned_name
            };
            vd.width = if vd.width >= 320 {
                vd.width.clamp(320, 3840) & !1
            } else {
                1280
            };
            vd.height = if vd.height >= 240 {
                vd.height.clamp(240, 2160) & !1
            } else {
                720
            };
            if vd.serial_num == 0 || !seen_vd_serials.insert(vd.serial_num) {
                let mut candidate = 0x4944_8000u32.wrapping_add((vd.id as u32) & 0x7FFF);
                while candidate == 0 || !seen_vd_serials.insert(candidate) {
                    candidate = 0x4944_8000u32
                        .wrapping_add((candidate.wrapping_sub(0x4944_8000u32).wrapping_add(1)) & 0x7FFF);
                }
                vd.serial_num = candidate;
            }
            normalized_vds.push(vd);
        }
        self.virtual_displays = normalized_vds;
    }

    fn normalize_trusted_devices(&mut self) -> Result<()> {
        let raw_devices = std::mem::take(&mut self.trusted_devices);
        let mut normalized: Vec<TrustedDevice> =
            Vec::with_capacity(raw_devices.len().min(MAX_TRUSTED_DEVICES));
        let clean_field = |s: &str| -> String {
            s.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect::<String>()
                .trim()
                .chars()
                .take(128)
                .collect()
        };
        for (idx, mut dev) in raw_devices.into_iter().enumerate() {
            let Some(fp) = normalize_fingerprint(&dev.fingerprint) else {
                if dev.fingerprint.trim().is_empty() && !dev.mac.trim().is_empty() {
                    tracing::warn!(
                        "Dropped legacy MAC-based trusted_devices[{}] entry (name={:?}); please re-approve device to bind its handshake fingerprint",
                        idx,
                        dev.name
                    );
                    continue;
                }
                return Err(anyhow!(
                    "trusted_devices[{}] 的设备指纹无效: {:?}（示例 fp:a1b2c3d4e5f60718293a4b5c）",
                    idx,
                    dev.fingerprint
                ));
            };
            dev.fingerprint = fp;
            dev.mac.clear();
            dev.name = clean_field(&dev.name);
            dev.model = clean_field(&dev.model);
            dev.uid = clean_field(&dev.uid);
            if !dev.is_web_browser() {
                dev.auto_web_control = false;
            }
            if dev.trusted_at == 0 && dev.last_seen_at.is_none() {
                dev.trusted_at = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
            }
            dev.prefs.normalize();
            normalized.retain(|d| d.fingerprint != dev.fingerprint);
            if normalized.len() >= MAX_TRUSTED_DEVICES {
                return Err(anyhow!("受信设备数量不能超过 {MAX_TRUSTED_DEVICES} 台"));
            }
            normalized.push(dev);
        }
        self.trusted_devices = normalized;
        Ok(())
    }

    pub fn to_yaml_string(&self) -> Result<String> {
        let body = serde_yaml_ng::to_string(self).context("failed to serialize idis.yaml")?;
        Ok(format!(
            "# idis 配置文件 (~/.config/idis.yaml)\n\
             # 包含全局连接偏好、画质配置与受信设备列表（基于握手属性 SHA-256 指纹认证，每台设备可独立记录偏好）\n\n\
             {body}"
        ))
    }
}

/// Default unified config path: `~/.config/idis.yaml`.
pub fn default_config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(home) = std::env::var_os("USERPROFILE") {
            if !home.is_empty() {
                return Some(PathBuf::from(home).join(".config").join("idis.yaml"));
            }
        }
        std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("idis").join("idis.yaml"))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|h| PathBuf::from(h).join(".config").join("idis.yaml"))
    }
}

pub fn load_yaml_file(path: &Path) -> Result<UserConfigFile> {
    let meta = fs::metadata(path)
        .with_context(|| format!("failed to stat config file {}", path.display()))?;
    if meta.len() > MAX_YAML_CONFIG_BYTES as u64 {
        return Err(anyhow!(
            "config file {} is too large ({} bytes, max {})",
            path.display(),
            meta.len(),
            MAX_YAML_CONFIG_BYTES
        ));
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read config file {}", path.display()))?;
    if raw.trim().is_empty() {
        return Err(anyhow!(
            "config file {} is empty (0 bytes or whitespace only); refusing to overwrite with defaults",
            path.display()
        ));
    }
    UserConfigFile::from_yaml_str(&raw)
}

/// Best-effort startup cleanup of stale `{file_name}.{pid}.{seq}.tmp` files left behind by a
/// prior crashed/SIGKILLed process (never removes `.tmp` files owned by the current PID).
pub fn sweep_stale_tmp_files(target_path: &Path) {
    let Some(parent) = target_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return;
    };
    let Some(base) = target_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let prefix = format!("{base}.");
    let my_pid = std::process::id().to_string();
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(rest) = name_str
            .strip_prefix(&prefix)
            .and_then(|r| r.strip_suffix(".tmp"))
        {
            if let Some((pid_part, seq_part)) = rest.split_once('.') {
                if pid_part != my_pid
                    && !pid_part.is_empty()
                    && pid_part.bytes().all(|b| b.is_ascii_digit())
                    && !seq_part.is_empty()
                    && seq_part.bytes().all(|b| b.is_ascii_digit())
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

pub fn save_yaml_file(path: &Path, cfg: &UserConfigFile) -> Result<()> {
    let content = cfg.to_yaml_string()?;
    crate::util::write_file_atomic_private(path, content.as_bytes())
        .with_context(|| format!("failed to replace config {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::DevicePreferences;

    #[test]
    fn yaml_config_roundtrip_and_mac_validation() {
        let mut cfg = UserConfigFile {
            low_power: true,
            max_web_viewers: 4,
            ..Default::default()
        };
        cfg.ipad.fps = 15;
        cfg.ipad.bitrate_mbps = 4;
        cfg.polling = PollingConfigSection {
            main_loop_ms: 400,
            cursor_poll_ms: 20,
            usb_retry_ms: 2500,
            admin_poll_ms: 4000,
        };
        cfg.trusted_devices.push(TrustedDevice {
            fingerprint: "FP:A1B2C3D4E5F60718293A4B5C".to_string(),
            mac: String::new(),
            uid: "uid-1".to_string(),
            name: "测试设备".to_string(),
            model: "iPad".to_string(),
            trusted_at: 1700000000,
            last_seen_at: None,
            auto_web_control: false,
            prefs: DevicePreferences {
                width: Some(1024),
                height: Some(768),
                fps: Some(15),
                bitrate_mbps: Some(4),
                hidpi: Some(2),
                max_pixel_edge: None,
                adaptive_quality: Some(true),
            },
        });
        cfg.validate_and_normalize().unwrap();
        let yaml = cfg.to_yaml_string().unwrap();
        let parsed = UserConfigFile::from_yaml_str(&yaml).unwrap();
        assert!(parsed.low_power);
        assert_eq!(parsed.max_web_viewers, 4);
        assert_eq!(parsed.trusted_devices.len(), 1);
        assert_eq!(
            parsed.trusted_devices[0].fingerprint,
            "fp:a1b2c3d4e5f60718293a4b5c"
        );
        assert_eq!(parsed.trusted_devices[0].prefs.hidpi, Some(2));
        assert_eq!(parsed.trusted_devices[0].prefs.fps, Some(15));
        assert_eq!(parsed.polling.main_loop_ms, 400);
        assert_eq!(parsed.polling.cursor_poll_ms, 20);
        assert_eq!(parsed.polling.usb_retry_ms, 2500);
        assert_eq!(parsed.polling.admin_poll_ms, 4000);

        // Out-of-range polling values are safely clamped on parse
        let clamped = UserConfigFile::from_yaml_str(
            "polling:\n  main_loop_ms: 1\n  cursor_poll_ms: 9999\n  usb_retry_ms: 10\n  admin_poll_ms: 999999\n",
        )
        .unwrap();
        assert_eq!(clamped.polling.main_loop_ms, 100);
        assert_eq!(clamped.polling.cursor_poll_ms, 200);
        assert_eq!(clamped.polling.usb_retry_ms, 250);
        assert_eq!(clamped.polling.admin_poll_ms, 30_000);

        // Named preset roundtrip, deduplication, and low_power normalization
        let mut preset_cfg = UserConfigFile::default();
        let mut p1 = ConfigPreset::from_user_config("会议模式".to_string(), &preset_cfg);
        p1.max_web_viewers = 6;
        p1.web.width = 1920;
        p1.web.height = 1080;
        p1.polling.admin_poll_ms = 3000;
        preset_cfg.presets.push(p1);
        preset_cfg.active_preset = Some("会议模式".to_string());
        let preset_yaml = preset_cfg.to_yaml_string().unwrap();
        let parsed_preset_cfg = UserConfigFile::from_yaml_str(&preset_yaml).unwrap();
        assert_eq!(parsed_preset_cfg.active_preset.as_deref(), Some("会议模式"));
        assert_eq!(parsed_preset_cfg.presets.len(), 1);
        assert_eq!(parsed_preset_cfg.presets[0].max_web_viewers, 6);
        assert_eq!(parsed_preset_cfg.presets[0].web.width, 1920);
        assert_eq!(parsed_preset_cfg.presets[0].polling.admin_poll_ms, 3000);

        let bad_yaml = "trusted_devices:\n  - fingerprint: \"-\"\n    name: bad\n";
        assert!(UserConfigFile::from_yaml_str(bad_yaml).is_err());

        // Legacy MAC-only entries in existing `~/.config/idis.yaml` must migrate cleanly
        // without marking the config file corrupt.
        let legacy_mac_yaml = "\
trusted_devices:
  - mac: \"02:00:00:00:00:01\"
    name: LegacyMacPad
  - fingerprint: \"FP:A1B2C3D4E5F60718293A4B5C\"
    name: FingerprintPad
";
        let migrated = UserConfigFile::from_yaml_str(legacy_mac_yaml).unwrap();
        assert_eq!(migrated.trusted_devices.len(), 1);
        assert_eq!(
            migrated.trusted_devices[0].fingerprint,
            "fp:a1b2c3d4e5f60718293a4b5c"
        );
    }

    #[test]
    fn edge_gestures_yaml_and_hotkey_validation_roundtrip() {
        let hk = parse_hotkey_spec("  Cmd + Shift + ArrowLeft ").unwrap();
        assert_eq!(hk.canonical, "shift+cmd+left");
        assert_eq!(hk.key_code, Some(0x7B));
        assert_eq!(hk.modifiers, KEY_MOD_SHIFT | KEY_MOD_META);

        assert!(parse_hotkey_spec("").is_err());
        assert!(parse_hotkey_spec("cmd+ctrl").is_err());
        assert!(parse_hotkey_spec("cmd+unknownkey").is_err());
        assert!(parse_hotkey_spec("cmd+a+b").is_err());

        // Default config omits `gestures:` to stay clean and backward-compatible.
        let default_yaml = UserConfigFile::default().to_yaml_string().unwrap();
        assert!(!default_yaml.contains("gestures:"));

        // Custom 4-slot config roundtrips and clamps percentages.
        let yaml = "\
gestures:
  enabled: true
  edge_zone_pct: 99
  min_swipe_pct: 1
  screenshot_dir: ~/Pictures/MyShots
  left_top_swipe_right:
    kind: hotkey
    keys: Command+Tab
  left_bottom_swipe_right:
    kind: screenshot
  right_top_swipe_left:
    kind: toggle_pause
  right_bottom_swipe_left:
    kind: disconnect
";
        let parsed = UserConfigFile::from_yaml_str(yaml).unwrap();
        assert!(parsed.gestures.enabled);
        assert_eq!(parsed.gestures.edge_zone_pct, 25);
        assert_eq!(parsed.gestures.min_swipe_pct, 3);
        assert_eq!(parsed.screenshot_dir, "~/Pictures/MyShots");
        assert!(parsed.gestures.screenshot_dir.is_empty());
        assert_eq!(
            parsed.gestures.left_top_swipe_right,
            GestureAction::Hotkey {
                keys: "cmd+tab".to_string(),
                move_cursor_to_ipad: None,
            }
        );
        assert_eq!(
            parsed.gestures.left_bottom_swipe_right,
            GestureAction::Screenshot
        );
        assert!(resolve_screenshot_base_dir("/tmp/custom-shots").ends_with("custom-shots"));
        assert!(resolve_screenshot_base_dir("~/Pictures/MyShots").ends_with("Pictures/MyShots"));
        assert_eq!(
            parsed.gestures.right_top_swipe_left,
            GestureAction::TogglePause
        );
        assert_eq!(
            parsed.gestures.right_bottom_swipe_left,
            GestureAction::Disconnect
        );

        let re_yaml = parsed.to_yaml_string().unwrap();
        assert!(re_yaml.contains("gestures:"));
        let re_parsed = UserConfigFile::from_yaml_str(&re_yaml).unwrap();
        assert_eq!(re_parsed.gestures, parsed.gestures);

        let lock_and_close_yaml = "\
gestures:
  enabled: true
  left_top_swipe_right:
    kind: lock_host
  right_top_swipe_left:
    kind: close_web_sharing
";
        let lc_parsed = UserConfigFile::from_yaml_str(lock_and_close_yaml).unwrap();
        assert_eq!(lc_parsed.gestures.left_top_swipe_right, GestureAction::LockHost);
        assert_eq!(
            lc_parsed.gestures.right_top_swipe_left,
            GestureAction::CloseWebSharing
        );
        assert!(!lc_parsed.gestures.left_top_swipe_right.requires_host_input());
        assert!(!lc_parsed.gestures.right_top_swipe_left.requires_host_input());

        let bad_hotkey_yaml = "\
gestures:
  enabled: true
  left_top_swipe_right:
    kind: hotkey
    keys: ctrl+notakey
";
        assert!(UserConfigFile::from_yaml_str(bad_hotkey_yaml).is_err());
    }

    #[test]
    fn infer_home_from_config_path_and_windows_service_screenshot_dir_derivation() {
        assert_eq!(
            infer_home_from_config_path(Path::new(r"C:\Users\example\.config\idis.yaml")),
            Some(PathBuf::from(r"C:\Users\example"))
        );
        assert_eq!(
            infer_home_from_config_path(Path::new("/home/alice/.config/idis.yaml")),
            Some(PathBuf::from("/home/alice"))
        );
        assert_eq!(
            infer_home_from_config_path(Path::new(
                r"C:\Windows\System32\config\systemprofile\.config\idis.yaml"
            )),
            None
        );
        assert_eq!(
            infer_home_from_config_path(Path::new("/etc/idis/idis.yaml")),
            None
        );

        let sys_profile = PathBuf::from(r"C:\Windows\System32\config\systemprofile");
        let cfg = Path::new(r"C:\Users\example\.config\idis.yaml");
        let resolved = resolve_effective_home_for_config(Some(sys_profile.clone()), Some(cfg));
        assert_eq!(resolved, Some(PathBuf::from(r"C:\Users\example")));
        assert_eq!(
            resolved.unwrap().join("Pictures"),
            PathBuf::from(r"C:\Users\example").join("Pictures")
        );

        // Without a user config path, service profile remains the fallback instead of empty.
        assert_eq!(
            resolve_effective_home_for_config(Some(sys_profile.clone()), None),
            Some(sys_profile)
        );
        // Normal user HOME/USERPROFILE takes precedence over config path.
        assert_eq!(
            resolve_effective_home_for_config(Some(PathBuf::from("/Users/alice")), Some(cfg)),
            Some(PathBuf::from("/Users/alice"))
        );
    }

    #[test]
    fn sidecar_touch_yaml_and_preset_roundtrip() {
        let def = UserConfigFile::default();
        assert!(def.sidecar_touch, "sidecar_touch must default to true");

        let mut cfg = UserConfigFile {
            sidecar_touch: false,
            ..UserConfigFile::default()
        };
        let preset = ConfigPreset::from_user_config("SidecarOffWork".to_string(), &cfg);
        assert!(!preset.sidecar_touch);
        cfg.presets.push(preset);

        let yaml = cfg.to_yaml_string().unwrap();
        assert!(yaml.contains("sidecar_touch: false"));
        let parsed = UserConfigFile::from_yaml_str(&yaml).unwrap();
        assert!(!parsed.sidecar_touch);
        assert_eq!(parsed.presets.len(), 1);
        assert!(!parsed.presets[0].sidecar_touch);

        let mut target = UserConfigFile::default();
        assert!(target.sidecar_touch);
        parsed.presets[0].apply_into_config(&mut target);
        assert!(!target.sidecar_touch);
    }

    #[test]
    fn auth_fail_policy_yaml_roundtrip_and_bounds() {
        let def = UserConfigFile::from_yaml_str("").unwrap();
        assert_eq!(def.auth_fail_cooldown_secs, 60);
        assert_eq!(def.auth_fail_max_attempts, 8);
        let def_yaml = def.to_yaml_string().unwrap();
        assert!(!def_yaml.contains("auth_fail_cooldown_secs"));
        assert!(!def_yaml.contains("auth_fail_max_attempts"));

        assert!(validate_auth_fail_policy(1, 1).is_ok());
        assert!(validate_auth_fail_policy(3600, 100).is_ok());
        assert!(validate_auth_fail_policy(0, 8).is_err());
        assert!(validate_auth_fail_policy(3601, 8).is_err());
        assert!(validate_auth_fail_policy(60, 0).is_err());
        assert!(validate_auth_fail_policy(60, 101).is_err());

        let clamped = UserConfigFile::from_yaml_str(
            "auth_fail_cooldown_secs: 0\nauth_fail_max_attempts: 999\n",
        )
        .unwrap();
        assert_eq!(clamped.auth_fail_cooldown_secs, 1);
        assert_eq!(clamped.auth_fail_max_attempts, 100);
        let clamped_hi = UserConfigFile::from_yaml_str(
            "auth_fail_cooldown_secs: 99999\nauth_fail_max_attempts: 0\n",
        )
        .unwrap();
        assert_eq!(clamped_hi.auth_fail_cooldown_secs, 3600);
        assert_eq!(clamped_hi.auth_fail_max_attempts, 1);

        let custom = UserConfigFile {
            auth_fail_cooldown_secs: 120,
            auth_fail_max_attempts: 5,
            ..UserConfigFile::default()
        };
        let yaml = custom.to_yaml_string().unwrap();
        assert!(yaml.contains("auth_fail_cooldown_secs: 120"));
        assert!(yaml.contains("auth_fail_max_attempts: 5"));
        let back = UserConfigFile::from_yaml_str(&yaml).unwrap();
        assert_eq!(back.auth_fail_cooldown_secs, 120);
        assert_eq!(back.auth_fail_max_attempts, 5);
    }

    #[test]
    fn tls_allow_http_yaml_roundtrip() {
        let def = UserConfigFile::default();
        assert!(!def.tls_allow_http, "tls_allow_http must default to false");
        let def_yaml = def.to_yaml_string().unwrap();
        assert!(
            !def_yaml.contains("tls_allow_http"),
            "default false tls_allow_http should be omitted from YAML"
        );

        let cfg = UserConfigFile {
            tls_allow_http: true,
            ..UserConfigFile::default()
        };
        let yaml = cfg.to_yaml_string().unwrap();
        assert!(yaml.contains("tls_allow_http: true"));
        let parsed = UserConfigFile::from_yaml_str(&yaml).unwrap();
        assert!(parsed.tls_allow_http);
    }

    #[test]
    fn power_policy_yaml_roundtrip() {
        let def = UserConfigFile::default();
        assert!(!def.power_policy.enabled);
        assert!(!def.power_policy.toggle_ipad_wifi);
        assert!(!def.power_policy.toggle_web_sharing);
        let def_yaml = def.to_yaml_string().unwrap();
        assert!(
            !def_yaml.contains("power_policy"),
            "default disabled power_policy should be omitted from YAML"
        );

        let cfg = UserConfigFile {
            power_policy: PowerPolicyConfig {
                enabled: true,
                toggle_ipad_wifi: true,
                toggle_web_sharing: false,
                auto_low_power: true,
            },
            ..UserConfigFile::default()
        };
        let yaml = cfg.to_yaml_string().unwrap();
        assert!(yaml.contains("power_policy:"));
        assert!(yaml.contains("toggle_ipad_wifi: true"));
        assert!(yaml.contains("auto_low_power: true"));
        let parsed = UserConfigFile::from_yaml_str(&yaml).unwrap();
        assert_eq!(parsed.power_policy, cfg.power_policy);

        // LowPowerConfig default omitted from YAML; custom overrides round-trip & normalize cleanly
        assert!(!def_yaml.contains("low_power_policy"));
        let mut custom_lp = LowPowerConfig {
            pause_web_sharing: false,
            disable_p2p: false,
            pause_auto_screenshot: false,
            allow_display_sleep: false,
            fps: 24,
            bitrate_mbps: 9,
            hidpi: 2,
            max_pixel_edge: 1601, // odd -> normalized to 1600
            ..LowPowerConfig::default()
        };
        custom_lp.polling.main_loop_ms = 400;
        let cfg_lp = UserConfigFile {
            low_power_policy: custom_lp,
            ..UserConfigFile::default()
        };
        let lp_yaml = cfg_lp.to_yaml_string().unwrap();
        assert!(lp_yaml.contains("low_power_policy:"));
        assert!(lp_yaml.contains("pause_web_sharing: false"));
        let parsed_lp = UserConfigFile::from_yaml_str(&lp_yaml).unwrap();
        assert!(!parsed_lp.low_power_policy.pause_web_sharing);
        assert!(!parsed_lp.low_power_policy.allow_display_sleep);
        assert_eq!(parsed_lp.low_power_policy.fps, 24);
        assert_eq!(parsed_lp.low_power_policy.bitrate_mbps, 9);
        assert_eq!(parsed_lp.low_power_policy.hidpi, 2);
        assert_eq!(parsed_lp.low_power_policy.max_pixel_edge, 1600);
        assert_eq!(parsed_lp.low_power_policy.polling.main_loop_ms, 400);
        assert_eq!(parsed_lp.low_power_policy.clamp_pixel_edge(2560), 1600);
        assert_eq!(parsed_lp.low_power_policy.clamp_pixel_edge(1280), 1280);
    }

    #[test]
    fn normalize_ffmpeg_path_enforces_binary_name_and_blocks_unc_and_traversal() {
        assert_eq!(normalize_ffmpeg_path("").unwrap(), "");
        assert_eq!(normalize_ffmpeg_path("ffmpeg").unwrap(), "");
        assert_eq!(normalize_ffmpeg_path("ffmpeg.exe").unwrap(), "");
        let abs_ffmpeg = std::env::temp_dir().join("ffmpeg");
        let abs_str = abs_ffmpeg.to_string_lossy().into_owned();
        assert_eq!(normalize_ffmpeg_path(&abs_str).unwrap(), abs_str);
        assert!(normalize_ffmpeg_path(r"\\attacker\share\ffmpeg.exe").is_err());
        assert!(normalize_ffmpeg_path("//attacker/share/ffmpeg").is_err());
        assert!(normalize_ffmpeg_path("/usr/bin/../bin/ffmpeg").is_err());
        assert!(normalize_ffmpeg_path("-malicious").is_err());
        assert!(normalize_ffmpeg_path("./ffmpeg").is_err());
        assert!(normalize_ffmpeg_path("/bin/sh").is_err());
        assert!(normalize_ffmpeg_path("python3").is_err());
    }

    #[test]
    fn global_hotkeys_and_ipad_annotation_gestures_validate_and_roundtrip() {
        let mut defaults = default_global_hotkeys();
        validate_global_hotkeys(&mut defaults).unwrap();
        let bindings = resolve_global_hotkey_bindings(&defaults);
        assert_eq!(bindings.len(), 3);
        assert_eq!(bindings[0], (0, 0x00, KEY_MOD_CTRL | KEY_MOD_ALT)); // a
        assert_eq!(bindings[1], (1, 0x23, KEY_MOD_CTRL | KEY_MOD_ALT)); // p
        assert_eq!(bindings[2], (2, 0x07, KEY_MOD_CTRL | KEY_MOD_ALT)); // x

        // Custom list combining annotation actions + edge-gesture actions
        let mut custom = vec![
            GlobalHotkeyEntry {
                id: "annot-draw".to_string(),
                enabled: true,
                keys: "CMD + SHIFT + D".to_string(),
                action: GlobalHotkeyAction::ToggleHostDraw,
            },
            GlobalHotkeyEntry {
                id: "hk-input".to_string(),
                enabled: true,
                keys: "ctrl+opt+i".to_string(),
                action: GlobalHotkeyAction::ToggleInput,
            },
            GlobalHotkeyEntry {
                id: "hk-disabled".to_string(),
                enabled: false,
                keys: "".to_string(),
                action: GlobalHotkeyAction::LockHost,
            },
            GlobalHotkeyEntry {
                id: "hk-scroll".to_string(),
                enabled: true,
                keys: "ctrl+alt+down".to_string(),
                action: GlobalHotkeyAction::Scroll { delta: 0 }, // normalized to -120
            },
        ];
        validate_global_hotkeys(&mut custom).unwrap();
        assert_eq!(custom[0].keys, "shift+cmd+d");
        assert_eq!(custom[1].keys, "ctrl+alt+i");
        assert_eq!(custom[3].action, GlobalHotkeyAction::Scroll { delta: -120 });
        assert_eq!(resolve_global_hotkey_bindings(&custom).len(), 3);

        // Plain key without modifier must be rejected
        let mut bad_plain = vec![GlobalHotkeyEntry {
            id: "bad1".to_string(),
            enabled: true,
            keys: "a".to_string(),
            action: GlobalHotkeyAction::ToggleInput,
        }];
        assert!(validate_global_hotkeys(&mut bad_plain).is_err());

        // Duplicate binding across two enabled slots must be rejected
        let mut bad_dup = vec![
            GlobalHotkeyEntry {
                id: "d1".to_string(),
                enabled: true,
                keys: "ctrl+alt+a".to_string(),
                action: GlobalHotkeyAction::ToggleHostDraw,
            },
            GlobalHotkeyEntry {
                id: "d2".to_string(),
                enabled: true,
                keys: "ctrl+alt+a".to_string(),
                action: GlobalHotkeyAction::ToggleLowPower,
            },
        ];
        assert!(validate_global_hotkeys(&mut bad_dup).is_err());

        // Legacy `annotation_hotkeys` YAML migrates smoothly into `global_hotkeys`
        let legacy_yaml = "annotation_hotkeys:\n  toggle_draw: cmd+shift+a\n  toggle_enabled: ''\n  clear: ctrl+alt+k\n";
        let migrated = UserConfigFile::from_yaml_str(legacy_yaml).unwrap();
        assert_eq!(migrated.global_hotkeys.len(), 3);
        assert_eq!(migrated.global_hotkeys[0].keys, "shift+cmd+a");
        assert!(!migrated.global_hotkeys[1].enabled);
        assert_eq!(migrated.global_hotkeys[2].keys, "ctrl+alt+k");

        // YAML roundtrip + iPad annotation edge gestures
        let mut cfg = UserConfigFile {
            global_hotkeys: custom.clone(),
            ..UserConfigFile::default()
        };
        cfg.gestures.left_top_swipe_right = GestureAction::ToggleAnnotation;
        cfg.gestures.right_bottom_swipe_left = GestureAction::ClearAnnotations;
        assert!(!GestureAction::ToggleAnnotation.requires_host_input());
        assert!(!GestureAction::ClearAnnotations.requires_host_input());
        let yaml = cfg.to_yaml_string().unwrap();
        assert!(yaml.contains("global_hotkeys:"));
        let parsed = UserConfigFile::from_yaml_str(&yaml).unwrap();
        assert_eq!(parsed.global_hotkeys, custom);
        assert_eq!(parsed.gestures.left_top_swipe_right, GestureAction::ToggleAnnotation);
        assert_eq!(parsed.gestures.right_bottom_swipe_left, GestureAction::ClearAnnotations);
    }

    #[test]
    fn window_mask_config_and_hotkey_polish_validate_and_roundtrip() {
        // Defaults load cleanly from empty YAML
        let def = UserConfigFile::from_yaml_str("").unwrap();
        assert!(def.window_mask_enabled);
        assert_eq!(def.window_mask_label, "🔒");
        assert_eq!(def.window_mask_style, DEFAULT_WINDOW_MASK_STYLE);
        assert_eq!(def.window_mask_color, DEFAULT_WINDOW_MASK_COLOR);
        assert!(def.window_mask_groups.is_empty());
        assert_eq!(def.hotkey_record_cancel_key, "esc");
        assert_eq!(def.dynamic_port_min, 53434);
        assert_eq!(def.dynamic_port_max, 59898);

        // Dynamic random TCP port range validation & YAML round-trip
        assert_eq!(parse_dynamic_port_range("53434-59898").unwrap(), (53434, 59898));
        assert_eq!(parse_dynamic_port_range(" 54000 - 54002 ").unwrap(), (54000, 54002));
        assert!(normalize_dynamic_port_range(80, 59898).is_err());
        assert!(normalize_dynamic_port_range(55000, 54999).is_err());
        assert!(normalize_dynamic_port_range(55000, 55001).is_err());
        assert!(parse_dynamic_port_range("55000").is_err());
        let custom_pr = UserConfigFile {
            dynamic_port_min: 54000,
            dynamic_port_max: 54500,
            ..Default::default()
        };
        let pr_yaml = custom_pr.to_yaml_string().unwrap();
        assert!(pr_yaml.contains("dynamic_port_min: 54000"));
        assert!(pr_yaml.contains("dynamic_port_max: 54500"));
        let pr_back = UserConfigFile::from_yaml_str(&pr_yaml).unwrap();
        assert_eq!((pr_back.dynamic_port_min, pr_back.dynamic_port_max), (54000, 54500));

        // Window mask style & color normalization
        for style in VALID_WINDOW_MASK_STYLES {
            assert_eq!(normalize_window_mask_style(&format!("  {}  ", style.to_uppercase())), *style);
        }
        assert_eq!(normalize_window_mask_style(""), DEFAULT_WINDOW_MASK_STYLE);
        assert_eq!(normalize_window_mask_style("blurry_invalid"), DEFAULT_WINDOW_MASK_STYLE);
        assert_eq!(normalize_window_mask_color("  #1b3a4b "), "#1B3A4B");
        assert_eq!(normalize_window_mask_color("#ffffff"), "#FFFFFF");
        assert_eq!(normalize_window_mask_color(""), DEFAULT_WINDOW_MASK_COLOR);
        assert_eq!(normalize_window_mask_color("#123"), DEFAULT_WINDOW_MASK_COLOR);
        assert_eq!(normalize_window_mask_color("141C2E"), DEFAULT_WINDOW_MASK_COLOR);
        assert_eq!(normalize_window_mask_color("#GGGGGG"), DEFAULT_WINDOW_MASK_COLOR);

        // Invalid YAML style/color gracefully fall back to defaults
        let invalid_sc = UserConfigFile::from_yaml_str(
            "window_mask_style: invalid_style\nwindow_mask_color: '#ZZZ'\n",
        )
        .unwrap();
        assert_eq!(invalid_sc.window_mask_style, DEFAULT_WINDOW_MASK_STYLE);
        assert_eq!(invalid_sc.window_mask_color, DEFAULT_WINDOW_MASK_COLOR);

        // Legacy alias `privacy_blur_enabled` maps into `window_mask_enabled`
        let alias_cfg = UserConfigFile::from_yaml_str("privacy_blur_enabled: false\n").unwrap();
        assert!(!alias_cfg.window_mask_enabled);

        // Hotkey actions: ShowScreenStatus + updated TogglePrivacyBlur label
        assert_eq!(
            GlobalHotkeyAction::ShowScreenStatus.describe(),
            "查看全局屏幕状态"
        );
        assert!(GlobalHotkeyAction::ShowScreenStatus.to_gesture_action().is_none());
        let ss_json = serde_json::to_string(&GlobalHotkeyAction::ShowScreenStatus).unwrap();
        assert_eq!(ss_json, r#"{"kind":"show_screen_status"}"#);
        let ss_back: GlobalHotkeyAction = serde_json::from_str(&ss_json).unwrap();
        assert_eq!(ss_back, GlobalHotkeyAction::ShowScreenStatus);

        assert_eq!(
            GlobalHotkeyAction::TogglePrivacyBlur.describe(),
            "开关窗口遮罩"
        );
        let blur_json = serde_json::to_string(&GlobalHotkeyAction::TogglePrivacyBlur).unwrap();
        assert_eq!(blur_json, r#"{"kind":"toggle_privacy_blur"}"#);

        // Tier-1 Web/approval global hotkey actions: snake_case serde round-trip + labels + Host-only
        let tier1_cases: [(GlobalHotkeyAction, &str, &str); 6] = [
            (
                GlobalHotkeyAction::ApprovePendingOnce,
                "approve_pending_once",
                "允许队首待审批（一次）",
            ),
            (
                GlobalHotkeyAction::DenyPendingRequest,
                "deny_pending_request",
                "拒绝队首待审批",
            ),
            (
                GlobalHotkeyAction::UndoLastAnnotation,
                "undo_last_annotation",
                "撤销当前屏上一笔涂鸦",
            ),
            (
                GlobalHotkeyAction::TogglePauseWebViewers,
                "toggle_pause_web_viewers",
                "暂停 / 恢复网页观众接入",
            ),
            (
                GlobalHotkeyAction::RevokeActiveWebController,
                "revoke_active_web_controller",
                "收回当前网页主控权",
            ),
            (
                GlobalHotkeyAction::CycleDisplayHost,
                "cycle_display_host",
                "循环切换显示器主机",
            ),
        ];
        for (mut action, snake, label) in tier1_cases {
            assert_eq!(action.describe(), label);
            assert!(action.to_gesture_action().is_none());
            assert!(!action.requires_host_input());
            action.validate_and_normalize().unwrap();
            let json = serde_json::to_string(&action).unwrap();
            assert_eq!(json, format!(r#"{{"kind":"{snake}"}}"#));
            let back: GlobalHotkeyAction = serde_json::from_str(&json).unwrap();
            assert_eq!(back, action);
        }

        // hotkey_record_cancel_key: empty allowed, single & combo canonicalized lowercase, invalid rejected
        assert_eq!(normalize_hotkey_record_cancel_key("").unwrap(), "");
        assert_eq!(normalize_hotkey_record_cancel_key("  ESC ").unwrap(), "esc");
        assert_eq!(normalize_hotkey_record_cancel_key("F1").unwrap(), "f1");
        assert_eq!(normalize_hotkey_record_cancel_key(" f12 ").unwrap(), "f12");
        assert_eq!(
            normalize_hotkey_record_cancel_key("Ctrl + Shift + Esc").unwrap(),
            "ctrl+shift+esc"
        );
        assert!(normalize_hotkey_record_cancel_key("not_a_real_key").is_err());

        // Cluster config defaults omitted from YAML, normalizes & round-trips cleanly.
        assert!(UserConfigFile::default().cluster.is_default());
        assert!(!UserConfigFile::default()
            .to_yaml_string()
            .unwrap()
            .contains("cluster:"));
        let mut cfg_c = UserConfigFile::default();
        cfg_c.cluster.enabled = true;
        cfg_c.cluster.local_input_code = 0x11;
        cfg_c.cluster.auto_claim_on_wake = true;
        cfg_c.cluster.peers.push(PairedPeerConfig {
            node_id: "peer-win".into(),
            name: "Studio".into(),
            os: "Windows".into(),
            endpoints: vec!["https://10.0.0.5:8787/".into(), "ftp://bad".into()],
            peer_key: "ab".repeat(32),
            input_code: 0x0F,
            paired_at_unix: 100,
        });
        cfg_c.validate_and_normalize().unwrap();
        assert!(!cfg_c.cluster.node_id.is_empty());
        assert_eq!(cfg_c.cluster.peers[0].endpoints, vec!["https://10.0.0.5:8787"]);
        assert_eq!(cfg_c.cluster.peers[0].os, "windows");
        let parsed_c = UserConfigFile::from_yaml_str(&cfg_c.to_yaml_string().unwrap()).unwrap();
        assert_eq!(parsed_c.cluster, cfg_c.cluster);
        assert_eq!(
            GlobalHotkeyAction::ClaimDisplay { input_code: 0x11 }.describe(),
            "抢回外接显示器 (HDMI1)"
        );
        let mut sw = GlobalHotkeyAction::SwitchDisplayToPeer {
            peer_id: " peer-win ".into(),
            input_code: 0x0F,
        };
        sw.validate_and_normalize().unwrap();
        assert_eq!(sw.describe(), "切屏到节点 peer-win (DP1)");

        // F1-F12 supported across parse_hotkey_spec, builtin hotkeys, and standalone/modified global hotkeys
        let expected_fn_vks: &[(&str, u32)] = &[
            ("f1", 0x7A),
            ("f2", 0x78),
            ("f3", 0x63),
            ("f4", 0x76),
            ("f5", 0x60),
            ("f6", 0x61),
            ("f7", 0x62),
            ("f8", 0x64),
            ("f9", 0x65),
            ("f10", 0x6D),
            ("f11", 0x67),
            ("f12", 0x6F),
        ];
        for &(name, vk) in expected_fn_vks {
            let parsed = parse_hotkey_spec(&name.to_uppercase()).unwrap();
            assert_eq!(parsed.canonical, name);
            assert_eq!(parsed.macos_virtual_keycode(), Some(vk));
            assert_eq!(normalize_web_control_toggle_hotkey(name).unwrap(), name);
            assert_eq!(normalize_exit_annotation_hotkey(name).unwrap(), name);
        }
        let ctrl_f1 = parse_hotkey_spec("Ctrl + F1").unwrap();
        assert_eq!(ctrl_f1.canonical, "ctrl+f1");
        assert_eq!(ctrl_f1.macos_virtual_keycode(), Some(0x7A));
        assert_eq!(ctrl_f1.modifiers, KEY_MOD_CTRL);

        let mut fn_globals = vec![
            GlobalHotkeyEntry {
                id: "hk-f1".to_string(),
                enabled: true,
                keys: "F1".to_string(),
                action: GlobalHotkeyAction::ToggleHostDraw,
            },
            GlobalHotkeyEntry {
                id: "hk-ctrl-f12".to_string(),
                enabled: true,
                keys: "Ctrl+F12".to_string(),
                action: GlobalHotkeyAction::ShowScreenStatus,
            },
        ];
        validate_global_hotkeys(&mut fn_globals).unwrap();
        assert_eq!(fn_globals[0].keys, "f1");
        assert_eq!(fn_globals[0].resolved_binding(), Some((0x7A, 0)));
        assert_eq!(fn_globals[1].keys, "ctrl+f12");
        assert_eq!(fn_globals[1].resolved_binding(), Some((0x6F, KEY_MOD_CTRL)));

        // Non-Fn bare key still rejected for global hotkeys
        let mut bad_bare = vec![GlobalHotkeyEntry {
            id: "hk-bad".to_string(),
            enabled: true,
            keys: "a".to_string(),
            action: GlobalHotkeyAction::ToggleHostDraw,
        }];
        assert!(validate_global_hotkeys(&mut bad_bare).is_err());

        // WindowMaskGroup sanitization: trims app/title/name, clamps label <= 32 chars, drops empty apps, dedupes ids
        let long_label = "隐私保护标签".repeat(10);
        let mut groups = vec![
            WindowMaskGroup {
                id: "  work-1  ".to_string(),
                name: "  工作敏感窗口 \n ".to_string(),
                enabled: true,
                label: Some(format!("  {long_label}  ")),
                targets: vec![
                    WindowMaskTarget {
                        app: "  WeChat  ".to_string(),
                        title: Some("  机密群聊  ".to_string()),
                    },
                    WindowMaskTarget {
                        app: "   ".to_string(),
                        title: Some("ignored".to_string()),
                    },
                    WindowMaskTarget {
                        app: "Slack".to_string(),
                        title: Some("   ".to_string()),
                    },
                ],
            },
            WindowMaskGroup {
                id: "work-1".to_string(), // duplicate id -> auto-assigned
                name: "   ".to_string(),
                enabled: false,
                label: Some("   ".to_string()),
                targets: vec![],
            },
        ];
        validate_and_normalize_window_mask_groups(&mut groups).unwrap();
        assert_eq!(groups[0].id, "work-1");
        assert_eq!(groups[0].name, "工作敏感窗口");
        assert_eq!(groups[0].label.as_ref().unwrap().chars().count(), 32);
        assert_eq!(groups[0].targets.len(), 2);
        assert_eq!(groups[0].targets[0].app, "WeChat");
        assert_eq!(groups[0].targets[0].title.as_deref(), Some("机密群聊"));
        assert_eq!(groups[0].targets[1].app, "Slack");
        assert_eq!(groups[0].targets[1].title, None);
        assert_eq!(groups[1].id, "mask-1");
        assert_eq!(groups[1].name, "遮罩组 2");
        assert_eq!(groups[1].label, None);

        // Bounds enforcement: > 16 groups or > 32 targets/group rejected
        let mut too_many_groups: Vec<WindowMaskGroup> = (0..17)
            .map(|i| WindowMaskGroup {
                id: format!("g{i}"),
                name: format!("Group {i}"),
                enabled: true,
                label: None,
                targets: vec![],
            })
            .collect();
        assert!(validate_and_normalize_window_mask_groups(&mut too_many_groups).is_err());

        let mut too_many_targets = vec![WindowMaskGroup {
            id: "g0".to_string(),
            name: "Huge".to_string(),
            enabled: true,
            label: None,
            targets: (0..33)
                .map(|i| WindowMaskTarget {
                    app: format!("App{i}"),
                    title: None,
                })
                .collect(),
        }];
        assert!(validate_and_normalize_window_mask_groups(&mut too_many_targets).is_err());

        // YAML roundtrip
        let cfg = UserConfigFile {
            window_mask_enabled: true,
            window_mask_label: "机密".to_string(),
            window_mask_style: "solid".to_string(),
            window_mask_color: "#1B3A4B".to_string(),
            window_mask_groups: groups.clone(),
            hotkey_record_cancel_key: "ctrl+esc".to_string(),
            ..UserConfigFile::default()
        };
        let yaml = cfg.to_yaml_string().unwrap();
        let parsed = UserConfigFile::from_yaml_str(&yaml).unwrap();
        assert_eq!(parsed.window_mask_label, "机密");
        assert_eq!(parsed.window_mask_style, "solid");
        assert_eq!(parsed.window_mask_color, "#1B3A4B");
        assert_eq!(parsed.window_mask_groups, groups);
        assert_eq!(parsed.hotkey_record_cancel_key, "ctrl+esc");
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// For ALL (min, max): valid iff non-privileged, ordered, and span >= MIN_DYNAMIC_PORT_SPAN,
    /// and a valid range always has at least 3 distinct ports inside u16.
    #[kani::proof]
    fn port_range_validation_exact() {
        let (min, max): (u16, u16) = (kani::any(), kani::any());
        if dynamic_port_range_is_valid(min, max) {
            assert!(min >= 1024 && max >= min && max - min >= 2);
        }
    }
}
