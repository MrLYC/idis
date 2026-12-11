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
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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

pub const DEFAULT_WIFI_SEND_TIMEOUT_SECS: u64 = 8;
pub const MIN_WIFI_SEND_TIMEOUT_SECS: u64 = 3;
pub const MAX_WIFI_SEND_TIMEOUT_SECS: u64 = 30;

fn default_wifi_send_timeout_secs() -> u64 {
    DEFAULT_WIFI_SEND_TIMEOUT_SECS
}

pub const DEFAULT_BT_POLL_INTERVAL_SECS: u64 = 5;
pub const MIN_BT_POLL_INTERVAL_SECS: u64 = 2;
pub const MAX_BT_POLL_INTERVAL_SECS: u64 = 60;
pub const DEFAULT_BT_BASELINE_RSSI_DBM: i32 = -50;
pub const MIN_BT_BASELINE_RSSI_DBM: i32 = -95;
pub const MAX_BT_BASELINE_RSSI_DBM: i32 = -20;
pub const DEFAULT_BT_AWAY_DROP_PCT: u8 = 35;
pub const DEFAULT_BT_RETURN_DROP_PCT: u8 = 20;
pub const DEFAULT_BT_AWAY_CONFIRM: u8 = 3;
pub const DEFAULT_BT_RETURN_CONFIRM: u8 = 2;
pub const MAX_BT_PROXIMITY_BINDINGS: usize = 16;

fn default_bt_poll_interval_secs() -> u64 {
    DEFAULT_BT_POLL_INTERVAL_SECS
}
fn default_bt_baseline_rssi_dbm() -> i32 {
    DEFAULT_BT_BASELINE_RSSI_DBM
}
fn default_bt_away_drop_pct() -> u8 {
    DEFAULT_BT_AWAY_DROP_PCT
}
fn default_bt_return_drop_pct() -> u8 {
    DEFAULT_BT_RETURN_DROP_PCT
}
fn default_bt_away_confirm() -> u8 {
    DEFAULT_BT_AWAY_CONFIRM
}
fn default_bt_return_confirm() -> u8 {
    DEFAULT_BT_RETURN_CONFIRM
}

/// Normalize a Classic Bluetooth MAC address (`AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF`).
pub fn normalize_bluetooth_mac(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let sep = if trimmed.contains(':') {
        ':'
    } else if trimmed.contains('-') {
        '-'
    } else {
        return Err(anyhow!(
            "经典蓝牙 MAC 格式无效（应为 AA:BB:CC:DD:EE:FF）: {trimmed:?}"
        ));
    };
    let parts: Vec<&str> = trimmed.split(sep).collect();
    if parts.len() != 6
        || parts
            .iter()
            .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(anyhow!(
            "经典蓝牙 MAC 格式无效（应为 AA:BB:CC:DD:EE:FF）: {trimmed:?}"
        ));
    }
    Ok(parts
        .iter()
        .map(|p| p.to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join(":"))
}

/// Normalize a BLE peripheral identifier (CoreBluetooth UUID / OS handle).
pub fn normalize_ble_identifier(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return Err(anyhow!("BLE 设备标识长度无效（1..=96 字符）"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'_' | b'.'))
    {
        return Err(anyhow!("BLE 设备标识包含非法字符"));
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BluetoothProbeMode {
    /// Default: passive BLE monitoring; triggers short Classic BT ACL range probe only when BLE
    /// weakens near the threshold, goes stale, or requires distance confirmation.
    #[default]
    Hybrid,
    /// Passive BLE RSSI monitoring only.
    Ble,
    /// Classic BT fixed MAC (`AA:BB:CC:DD:EE:FF`) periodic ACL RSSI probing only.
    Classic,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BluetoothProximityBinding {
    #[serde(default)]
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional target iPad fingerprint (`fp:...`). When `None`, matches any active Wi-Fi iPad.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_fingerprint: Option<String>,
    /// Friendly display label (e.g. iPad name or custom note).
    #[serde(default)]
    pub label: String,
    /// CoreBluetooth peripheral UUID (macOS) for low-power passive BLE monitoring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ble_id: Option<String>,
    /// Classic Bluetooth fixed MAC (`AA:BB:CC:DD:EE:FF`) for on-demand range verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classic_mac: Option<String>,
    #[serde(default)]
    pub mode: BluetoothProbeMode,
    /// Detection interval in seconds (default: 5s; range: 2..=60s).
    #[serde(default = "default_bt_poll_interval_secs")]
    pub poll_interval_secs: u64,
    /// Reference RSSI baseline in dBm when iPad is at normal desk distance (default: -50 dBm; range: -95..=-20).
    #[serde(default = "default_bt_baseline_rssi_dbm")]
    pub baseline_rssi_dbm: i32,
    /// Signal strength drop percentage relative to baseline to classify as Away (default: 35%; range: 10..=90).
    #[serde(default = "default_bt_away_drop_pct")]
    pub away_drop_pct: u8,
    /// Hysteresis recovery drop percentage relative to baseline to classify as Nearby again (default: 20%; always < away_drop_pct).
    #[serde(default = "default_bt_return_drop_pct")]
    pub return_drop_pct: u8,
    /// Consecutive weak/missing checks required before disconnecting (default: 3; range: 1..=10).
    #[serde(default = "default_bt_away_confirm")]
    pub away_confirm_count: u8,
    /// Consecutive recovered checks required before transitioning Away -> Nearby (default: 2; range: 1..=10).
    #[serde(default = "default_bt_return_confirm")]
    pub return_confirm_count: u8,
    /// Re-open the iPad Wi-Fi listener if it was closed when returning nearby (default: true).
    #[serde(default = "default_true")]
    pub reopen_wifi_on_return: bool,
}

impl Default for BluetoothProximityBinding {
    fn default() -> Self {
        Self {
            id: "bt-1".to_string(),
            enabled: true,
            device_fingerprint: None,
            label: String::new(),
            ble_id: None,
            classic_mac: None,
            mode: BluetoothProbeMode::Hybrid,
            poll_interval_secs: DEFAULT_BT_POLL_INTERVAL_SECS,
            baseline_rssi_dbm: DEFAULT_BT_BASELINE_RSSI_DBM,
            away_drop_pct: DEFAULT_BT_AWAY_DROP_PCT,
            return_drop_pct: DEFAULT_BT_RETURN_DROP_PCT,
            away_confirm_count: DEFAULT_BT_AWAY_CONFIRM,
            return_confirm_count: DEFAULT_BT_RETURN_CONFIRM,
            reopen_wifi_on_return: true,
        }
    }
}

impl BluetoothProximityBinding {
    pub fn validate_and_normalize(&mut self, fallback_idx: usize) -> Result<()> {
        let trimmed_id = self.id.trim().to_string();
        if trimmed_id.is_empty() {
            self.id = format!("bt-{}", fallback_idx + 1);
        } else {
            self.id = trimmed_id.chars().take(48).collect();
        }
        self.label = self.label.trim().chars().take(64).collect();
        self.device_fingerprint = self
            .device_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        self.ble_id = match self
            .ble_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => Some(normalize_ble_identifier(v)?),
            None => None,
        };
        self.classic_mac = match self
            .classic_mac
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => Some(normalize_bluetooth_mac(v)?),
            None => None,
        };
        self.poll_interval_secs = self
            .poll_interval_secs
            .clamp(MIN_BT_POLL_INTERVAL_SECS, MAX_BT_POLL_INTERVAL_SECS);
        self.baseline_rssi_dbm = self
            .baseline_rssi_dbm
            .clamp(MIN_BT_BASELINE_RSSI_DBM, MAX_BT_BASELINE_RSSI_DBM);
        self.away_drop_pct = self.away_drop_pct.clamp(10, 90);
        let max_return = self.away_drop_pct.saturating_sub(5);
        self.return_drop_pct = self.return_drop_pct.min(max_return);
        self.away_confirm_count = self.away_confirm_count.clamp(1, 10);
        self.return_confirm_count = self.return_confirm_count.clamp(1, 10);
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BluetoothProximityConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<BluetoothProximityBinding>,
}

impl BluetoothProximityConfig {
    pub fn is_default(&self) -> bool {
        !self.enabled && self.bindings.is_empty()
    }

    pub fn validate_and_normalize(&mut self) -> Result<()> {
        let mut out = Vec::with_capacity(self.bindings.len().min(MAX_BT_PROXIMITY_BINDINGS));
        let mut seen_ids = std::collections::HashSet::new();
        for (idx, mut b) in std::mem::take(&mut self.bindings).into_iter().enumerate() {
            if out.len() >= MAX_BT_PROXIMITY_BINDINGS {
                return Err(anyhow!(
                    "蓝牙接近绑定数量不能超过 {MAX_BT_PROXIMITY_BINDINGS} 个"
                ));
            }
            b.validate_and_normalize(idx)?;
            if !seen_ids.insert(b.id.clone()) {
                b.id = format!("bt-{}", idx + 1);
                seen_ids.insert(b.id.clone());
            }
            out.push(b);
        }
        self.bindings = out;
        Ok(())
    }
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

/// The 4 supported iPad screen edge-swipe gesture slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeGestureSlot {
    LeftTopSwipeRight,
    LeftBottomSwipeRight,
    RightTopSwipeLeft,
    RightBottomSwipeLeft,
}

impl EdgeGestureSlot {
    pub const ALL: [Self; 4] = [
        Self::LeftTopSwipeRight,
        Self::LeftBottomSwipeRight,
        Self::RightTopSwipeLeft,
        Self::RightBottomSwipeLeft,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::LeftTopSwipeRight => "left_top_swipe_right",
            Self::LeftBottomSwipeRight => "left_bottom_swipe_right",
            Self::RightTopSwipeLeft => "right_top_swipe_left",
            Self::RightBottomSwipeLeft => "right_bottom_swipe_left",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::LeftTopSwipeRight => "左边缘上半向右短滑",
            Self::LeftBottomSwipeRight => "左边缘下半向右短滑",
            Self::RightTopSwipeLeft => "右边缘上半向左短滑",
            Self::RightBottomSwipeLeft => "右边缘下半向左短滑",
        }
    }

    pub fn is_left_edge(self) -> bool {
        matches!(self, Self::LeftTopSwipeRight | Self::LeftBottomSwipeRight)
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
        match part.as_str() {
            "ctrl" | "control" => modifiers |= KEY_MOD_CTRL,
            "alt" | "opt" | "option" => modifiers |= KEY_MOD_ALT,
            "shift" => modifiers |= KEY_MOD_SHIFT,
            "cmd" | "command" | "meta" | "super" | "win" => modifiers |= KEY_MOD_META,
            other => {
                if canonical_key.is_some() {
                    return Err(anyhow!(
                        "快捷键只能包含一个主键，发现多个非修饰键: {cleaned:?}"
                    ));
                }
                let (kc, ch_val, name): (Option<u16>, Option<u16>, String) = match other {
                    "backspace" | "bs" => (Some(0x33), None, "backspace".to_string()),
                    "return" | "enter" => (Some(0x24), None, "return".to_string()),
                    "tab" => (Some(0x30), None, "tab".to_string()),
                    "esc" | "escape" => (Some(0x35), None, "esc".to_string()),
                    "delete" | "del" | "forwarddelete" => (Some(0x75), None, "delete".to_string()),
                    "up" | "arrowup" => (Some(0x7E), None, "up".to_string()),
                    "down" | "arrowdown" => (Some(0x7D), None, "down".to_string()),
                    "left" | "arrowleft" => (Some(0x7B), None, "left".to_string()),
                    "right" | "arrowright" => (Some(0x7C), None, "right".to_string()),
                    "home" => (Some(0x73), None, "home".to_string()),
                    "end" => (Some(0x77), None, "end".to_string()),
                    "pageup" | "pgup" => (Some(0x74), None, "pageup".to_string()),
                    "pagedown" | "pgdn" => (Some(0x79), None, "pagedown".to_string()),
                    "space" => (None, Some(b' ' as u16), "space".to_string()),
                    s if s.len() == 1 => {
                        let b = s.as_bytes()[0];
                        let supported = b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(
                                b,
                                b'-' | b'='
                                    | b'['
                                    | b']'
                                    | b';'
                                    | b'\''
                                    | b','
                                    | b'.'
                                    | b'/'
                                    | b'\\'
                                    | b'`'
                            );
                        if !supported {
                            return Err(anyhow!("不支持的快捷键字符: {other:?}"));
                        }
                        (None, Some(b as u16), (b as char).to_string())
                    }
                    _ => {
                        return Err(anyhow!(
                            "不支持的按键名称: {other:?}（支持字母、数字、方向键 left/right/up/down、tab、space、esc、return、backspace、delete、home、end、pageup、pagedown）"
                        ));
                    }
                };
                key_code = kc;
                ch = ch_val;
                canonical_key = Some(name);
            }
        }
    }

    let Some(key_name) = canonical_key else {
        return Err(anyhow!("快捷键缺少主键（不能只有修饰键）: {cleaned:?}"));
    };

    let mut parts: Vec<&str> = Vec::with_capacity(5);
    if (modifiers & KEY_MOD_CTRL) != 0 {
        parts.push("ctrl");
    }
    if (modifiers & KEY_MOD_ALT) != 0 {
        parts.push("alt");
    }
    if (modifiers & KEY_MOD_SHIFT) != 0 {
        parts.push("shift");
    }
    if (modifiers & KEY_MOD_META) != 0 {
        parts.push("cmd");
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
    /// Left edge lower half -> swipe right.
    #[serde(default = "default_left_bottom_action")]
    pub left_bottom_swipe_right: GestureAction,
    /// Right edge upper half -> swipe left.
    #[serde(default = "default_right_top_action")]
    pub right_top_swipe_left: GestureAction,
    /// Right edge lower half -> swipe left.
    #[serde(default = "default_right_bottom_action")]
    pub right_bottom_swipe_left: GestureAction,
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
            left_bottom_swipe_right: default_left_bottom_action(),
            right_top_swipe_left: default_right_top_action(),
            right_bottom_swipe_left: default_right_bottom_action(),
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
            EdgeGestureSlot::LeftBottomSwipeRight => &self.left_bottom_swipe_right,
            EdgeGestureSlot::RightTopSwipeLeft => &self.right_top_swipe_left,
            EdgeGestureSlot::RightBottomSwipeLeft => &self.right_bottom_swipe_left,
        }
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
        self.left_top_swipe_right
            .validate_and_normalize()
            .context("gestures.left_top_swipe_right 配置无效")?;
        self.left_bottom_swipe_right
            .validate_and_normalize()
            .context("gestures.left_bottom_swipe_right 配置无效")?;
        self.right_top_swipe_left
            .validate_and_normalize()
            .context("gestures.right_top_swipe_left 配置无效")?;
        self.right_bottom_swipe_left
            .validate_and_normalize()
            .context("gestures.right_bottom_swipe_left 配置无效")?;
        Ok(())
    }
}

/// Resolve the default base directory for saved screenshots (`~/Pictures`, or home/current dir fallback).
pub fn default_screenshot_base_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let home_path = PathBuf::from(home);
        if !home_path.as_os_str().is_empty() {
            return home_path.join("Pictures");
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Resolve a user-configured screenshot base directory (empty -> default, leading `~` expanded).
pub fn resolve_screenshot_base_dir(configured: &str) -> PathBuf {
    let trimmed = configured.trim();
    if trimmed.is_empty() {
        return default_screenshot_base_dir();
    }
    if trimmed == "~" {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            if !home.is_empty() {
                return PathBuf::from(home);
            }
        }
    } else if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            if !home.is_empty() {
                return PathBuf::from(home).join(rest);
            }
        }
    }
    PathBuf::from(trimmed)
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
    #[serde(default)]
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
            client_cursor: false,
            mirror_screen: default_mirror_screen(),
        }
    }
}

fn is_default_ffmpeg_path(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t == "ffmpeg"
}

/// Sanitize and validate a configured FFmpeg executable path.
/// Returns `""` for default (`""` or `"ffmpeg"`), or the trimmed custom path.
pub fn normalize_ffmpeg_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.len() > 1024 {
        return Err(anyhow!("FFmpeg 路径过长（上限 1024 字符）"));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(anyhow!("FFmpeg 路径不能包含控制字符或换行符"));
    }
    if trimmed.is_empty() || trimmed == "ffmpeg" {
        Ok(String::new())
    } else {
        Ok(trimmed.to_string())
    }
}

/// Unified YAML configuration model saved at `~/.config/idis.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserConfigFile {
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
    #[serde(default = "default_port_idle_close_secs")]
    pub port_idle_close_secs: u64,
    /// Per-frame Wi-Fi TCP write timeout (`SO_SNDTIMEO`) in seconds before disconnecting a stalled
    /// data channel to avoid half-frame desync (default: 8s; range: 3..=30s).
    #[serde(default = "default_wifi_send_timeout_secs")]
    pub wifi_send_timeout_secs: u64,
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
    /// Bluetooth proximity auto-disconnect & wake-reconnect rules (Hybrid BLE + Classic BT).
    #[serde(default, skip_serializing_if = "BluetoothProximityConfig::is_default")]
    pub bluetooth_proximity: BluetoothProximityConfig,
    #[serde(default)]
    pub trusted_devices: Vec<TrustedDevice>,
}

impl Default for UserConfigFile {
    fn default() -> Self {
        Self {
            low_power: false,
            allow_input: false,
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
            wifi_send_timeout_secs: default_wifi_send_timeout_secs(),
            web_independent_screen: false,
            ipad_screen_mode: IpadScreenMode::Extend,
            web_screen_mode: WebScreenMode::FollowIpad,
            web_require_approval: false,
            trust_ttl_hours: default_trust_ttl_hours(),
            trust_cleanup_mins: default_trust_cleanup_mins(),
            admin_cookie_ttl_hours: default_admin_cookie_ttl_hours(),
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
            bluetooth_proximity: BluetoothProximityConfig::default(),
            trusted_devices: Vec::new(),
        }
    }
}

pub const MAX_TRUSTED_DEVICES: usize = 256;
pub const MAX_YAML_CONFIG_BYTES: usize = 256 * 1024;

/// Reject YAML anchors (`&name`) and aliases (`*name`) outside quoted strings before passing
/// untrusted YAML to `serde_yaml::from_str`, preventing exponential "Billion Laughs" OOM bombs.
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
            serde_yaml::from_str(trimmed).context("YAML 语法或字段格式错误")?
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
        self.wifi_send_timeout_secs = self
            .wifi_send_timeout_secs
            .clamp(MIN_WIFI_SEND_TIMEOUT_SECS, MAX_WIFI_SEND_TIMEOUT_SECS);
        self.trust_ttl_hours = self.trust_ttl_hours.min(8_760);
        self.trust_cleanup_mins = self.trust_cleanup_mins.min(10_080);
        self.admin_cookie_ttl_hours = self
            .admin_cookie_ttl_hours
            .clamp(MIN_ADMIN_COOKIE_TTL_HOURS, MAX_ADMIN_COOKIE_TTL_HOURS);
        if self.web_screen_mode == WebScreenMode::FollowIpad && self.web_independent_screen {
            self.web_screen_mode = WebScreenMode::Independent;
        }
        self.web_independent_screen = self.web_screen_mode == WebScreenMode::Independent;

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
        self.ipad.mirror_screen = normalize_mirror_screen_id(&self.ipad.mirror_screen);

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
        self.web.mirror_screen = normalize_mirror_screen_id(&self.web.mirror_screen);
        self.polling.normalize();
        self.bluetooth_proximity.validate_and_normalize()?;
        self.active_preset = self
            .active_preset
            .as_deref()
            .and_then(|s| ConfigPreset::sanitize_name(s).ok());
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
        self.gestures.validate_and_normalize()?;
        self.screenshot_dir = normalize_screenshot_dir(&self.screenshot_dir)?;
        if self.screenshot_dir.is_empty() && !self.gestures.screenshot_dir.is_empty() {
            self.screenshot_dir = self.gestures.screenshot_dir.clone();
        }
        // Single source of truth: top-level `screenshot_dir` owns the path after legacy migration.
        self.gestures.screenshot_dir.clear();
        self.auto_screenshot.validate_and_normalize();
        self.ffmpeg_path = normalize_ffmpeg_path(&self.ffmpeg_path)?;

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
        let body = serde_yaml::to_string(self).context("failed to serialize idis.yaml")?;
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

static YAML_SAVE_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn save_yaml_file(path: &Path, cfg: &UserConfigFile) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create config directory {}", parent.display()))?;
        }
    }
    let content = cfg.to_yaml_string()?;
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("idis.yaml");
    let pid = std::process::id();
    let (tmp_path, mut f) = loop {
        let seq = YAML_SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = path.with_file_name(format!("{base_name}.{pid}.{seq}.tmp"));
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed to open temp config {}", candidate.display()));
            }
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(e)
            .with_context(|| format!("failed to write/sync temp config {}", tmp_path.display()));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| format!("failed to replace config {}", path.display()));
    }
    Ok(())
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
}
