pub mod annotation;
mod auto_screenshot;
mod config_store;
mod data_channel;
mod flow_control;
mod gestures;
mod handshake;
mod lock_policy;
mod web_screen;
mod window_routing;
#[cfg(test)]
mod tests;

pub use auto_screenshot::AutoScreenshotStatus;
pub use flow_control::{FlowControl, WebStreamSubscription};
pub use gestures::LastGestureSnapshot;
pub use web_screen::{is_window_target_screen, normalize_target_screen_id, ScreenTarget};
pub use window_routing::{
    ScreenTargetInfo, StandaloneVirtualDisplayInfo, MAX_STANDALONE_VIRTUAL_DISPLAYS,
};

use crate::abr::AbrStatusSnapshot;
use crate::config::{AbrSensitivity, AppConfig, LockAction, MaxInFlight, QualityPreset, WebScreenMode};
use crate::platform::{
    DisplayBackend, EncodedFrame, HostSystemInfo, PlatformCapabilities, WEB_MAX_PIXEL_EDGE,
};
use crate::protocol::messages::ClientHandshake;
use crate::transport::SharedFrameWriter;
use crate::trust::{default_trusted_devices_path, TrustStore};
use crate::user_config::{
    default_config_path, load_yaml_file, ConfigPreset, EdgeGesturesConfig, PollingConfigSection,
    UserConfigFile,
};
use config_store::{has_cli_flag, load_persisted_settings, PersistedSettings};
use flow_control::{ActiveCapture, LowPowerSnapshot, WebAbrAccum, WebSubscriberEntry};
use gestures::EdgeGestureTracker;
use serde::Serialize;
use std::collections::HashMap;
use window_routing::StandaloneVirtualDisplayEntry;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;
use tracing::{info, warn};


/// Live diagnostic counters for incoming remote touch/mouse/keyboard events.
#[derive(Debug, Default)]
pub(super) struct InputCounters {
    pub(super) received: AtomicU64,
    pub(super) injected: AtomicU64,
    pub(super) dropped_view_only: AtomicU64,
    pub(super) dropped_locked: AtomicU64,
    pub(super) dropped_no_permission: AtomicU64,
    pub(super) decode_errors: AtomicU64,
    pub(super) gestures_triggered: AtomicU64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct InputStatsSnapshot {
    pub received: u64,
    pub injected: u64,
    pub dropped_view_only: u64,
    pub dropped_locked: u64,
    pub dropped_no_permission: u64,
    pub decode_errors: u64,
    pub gestures_triggered: u64,
}

/// Decision returned when prompting the user about an untrusted incoming client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmDecision {
    /// Allow this connection and persist the device's SHA-256 handshake fingerprint to the trusted devices store.
    AllowAndTrust,
    /// Allow this session only without persisting to disk.
    AllowOnce,
    /// Reject the connection (`AccessConfirmed(isAccess=false, reason=4)`).
    Deny,
}

/// Metadata presented to the confirmation prompt/callback for an untrusted client.
#[derive(Debug, Clone)]
pub struct PendingDevice {
    pub session_id: u64,
    pub addr: String,
    pub fingerprint: String,
    pub uid: String,
    pub name: String,
    pub model: String,
    pub is_usb: bool,
    pub is_web: bool,
}

pub type ConfirmHandler = Arc<dyn Fn(&PendingDevice) -> ConfirmDecision + Send + Sync>;
pub type CancelPendingHandler = Arc<dyn Fn(Option<u64>, Option<&str>) + Send + Sync>;
pub type WebViewerLimitHandler = Arc<dyn Fn(usize) + Send + Sync>;
pub type CloseWebSharingHandler = Arc<dyn Fn() -> bool + Send + Sync>;

/// Serializable snapshot of an active iDisplay (Wi-Fi or USB) client session.
#[derive(Debug, Clone, Serialize)]
pub struct SessionSnapshot {
    pub id: u64,
    pub key: String,
    pub transport: String,
    pub fingerprint: Option<String>,
    pub uid: Option<String>,
    pub name: Option<String>,
    pub model: Option<String>,
    pub authorized: bool,
    pub awaiting_confirm: bool,
    pub streaming: bool,
    pub stream_paused: bool,
    pub width: u32,
    pub height: u32,
    pub native_width: u32,
    pub native_height: u32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub hidpi: u32,
    pub integer_scale: bool,
    pub is_pixel_exact: bool,
    pub connected_secs: u64,
    pub connected_at_unix: u64,
    pub idle_secs: u64,
    pub in_flight: u32,
    pub max_in_flight: u32,
    pub auto_max_in_flight: bool,
    pub dropped_frames: u64,
    pub frames_sent: u64,
    pub actual_fps: f32,
    pub actual_bitrate_kbps: u32,
    pub capture_backend: Option<String>,
    pub udp_cursor: bool,
    pub abr: Option<AbrStatusSnapshot>,
    pub target_screen: Option<String>,
    pub screen_label: String,
    pub annotation_color: String,
    pub annotation_draw_mode: bool,
}

/// Serializable snapshot of an active browser WebSocket viewer.
#[derive(Debug, Clone, Serialize)]
pub struct WebViewerSnapshot {
    pub id: u64,
    pub peer: String,
    pub fingerprint: Option<String>,
    pub label: Option<String>,
    pub annotation_color: String,
    pub connected_secs: u64,
    pub connected_at_unix: u64,
    pub target_screen: Option<String>,
    pub screen_label: String,
    pub can_control: bool,
    pub is_preview_only: bool,
    /// Admin console's own one-click Video PiP stream (never a push target).
    pub is_admin_pip: bool,
}

/// Serializable snapshot of the Web extended-screen mode and active stream source.
#[derive(Debug, Clone, Serialize)]
pub struct WebScreenSnapshot {
    pub mode: WebScreenMode,
    pub independent: bool,
    pub supported: bool,
    pub active: bool,
    /// `"main"` (host primary display), `"standalone"` (independent virtual display), `"ipad"` (reusing iPad screen), or `"idle"`.
    pub source: String,
    pub width: u32,
    pub height: u32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub hidpi: u32,
}

struct ClientSession {
    id: u64,
    data_generation: u64,
    /// Monotonic generation bumped on every capture/screen replacement (including live mirror
    /// switching that preserves the underlying TCP/USB `data_generation`).
    capture_generation: u64,
    is_usb: bool,
    fingerprint: Option<String>,
    data_port: u16,
    telemetry_writer: SharedFrameWriter,
    pending_usb_data_writer: Option<SharedFrameWriter>,
    data_writer: Option<SharedFrameWriter>,
    handshake: Option<ClientHandshake>,
    authorized: bool,
    authorized_at: Option<Instant>,
    data_detached_at: Option<Instant>,
    awaiting_confirm: bool,
    connected_at: Instant,
    connected_at_unix: u64,
    last_activity: Instant,
    flow: Arc<FlowControl>,
    udp_cursor_enabled: Arc<AtomicBool>,
    stream_paused: Arc<AtomicBool>,
    /// Tracks an in-progress left mouse drag `(x, y)` so abrupt disconnect / lock / view-only
    /// always synthesizes a safety `MouseUp` and never leaves the host mouse button stuck down.
    mouse_left_down: Option<(f64, f64)>,
    /// Suppresses trailing micro-drags and `MouseUp` after a right-click tap across all OSes.
    suppress_right_click_tail: bool,
    edge_gesture: EdgeGestureTracker,
    /// Collision-free traditional Chinese signature color assigned to this iPad session.
    annotation_color: String,
    /// When `true`, touches on this iPad App draw directly onto its screen annotation overlay
    /// without injecting host mouse events or stealing the host cursor.
    annotation_draw_mode: Arc<AtomicBool>,
    /// Optional per-session target screen override (`None` = follow global `ipad_screen_mode`;
    /// `"extend"` = independent virtual screen; `"main"` / `"vd:<id>"` / `"display:<id>"` /
    /// `"independent"` = mirror that specific display).
    target_screen: Option<String>,
    capture: Option<ActiveCapture>,
}

impl ClientSession {
    /// Build canonical lowercased `ipad:<alias>` identifiers (key, fingerprint, device name)
    /// used to reset other iPad sessions mirroring this device when its capture stops or resets.
    pub(super) fn build_ipad_aliases(
        key: &str,
        fingerprint: Option<&str>,
        name: Option<&str>,
    ) -> Vec<String> {
        let mut aliases = Vec::with_capacity(3);
        let mut push_alias = |raw: &str| {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let canonical = ScreenTarget::Ipad(trimmed.to_ascii_lowercase()).to_string();
                if !aliases.contains(&canonical) {
                    aliases.push(canonical);
                }
            }
        };
        push_alias(key);
        if let Some(fp) = fingerprint {
            push_alias(fp);
        }
        if let Some(n) = name {
            push_alias(n);
        }
        aliases
    }

    pub(super) fn ipad_aliases(&self, key: &str) -> Vec<String> {
        Self::build_ipad_aliases(
            key,
            self.fingerprint.as_deref(),
            self.handshake.as_ref().map(|h| h.name.as_str()),
        )
    }
}

/// Runtime video quality & resolution configuration (hot-updatable via Web Admin Console).
/// iPad and standalone Web extended-screen settings are stored independently so adjusting one
/// never disrupts or flickers the other.
#[derive(Debug, Clone, Serialize)]
pub struct VideoSettings {
    /// Output width override for iPad (`0` = auto: iPad resolution).
    pub width: u32,
    /// Output height override for iPad (`0` = auto: iPad resolution).
    pub height: u32,
    pub fps: u32,
    pub bitrate_mbps: u32,
    pub hidpi: u32,
    /// When enabled, snap logical resolution to an exact integer divisor of physical stream pixels (1:1).
    pub integer_scale: bool,
    /// Maximum H.264 streaming long-edge pixels for iPad (`0` = auto per screen).
    pub max_pixel_edge: u32,
    /// Enable automatic network-adaptive bitrate & FPS scaling (ABR; constant pixel resolution, zero flash).
    pub adaptive_quality: bool,
    /// ABR sensitivity level (`conservative`, `balanced`, or `aggressive`).
    pub abr_sensitivity: AbrSensitivity,
    /// Halve iPad streaming FPS automatically when the host mouse cursor is not on the iPad display.
    pub half_fps_when_unfocused: bool,
    pub quality: QualityPreset,
    /// Dedicated standalone Web extended-screen logical width (default 1280; independent of iPad).
    pub web_width: u32,
    /// Dedicated standalone Web extended-screen logical height (default 720; independent of iPad).
    pub web_height: u32,
    /// Dedicated standalone Web extended-screen target FPS (default 30).
    pub web_fps: u32,
    /// Dedicated standalone Web extended-screen H.264 bitrate in Mbps (default 16).
    pub web_bitrate_mbps: u32,
    /// Dedicated standalone Web extended-screen HiDPI scale (1 or 2; default 1).
    pub web_hidpi: u32,
    /// Dedicated standalone Web extended-screen max streaming long edge (`0` = auto up to 3840).
    pub web_max_pixel_edge: u32,
    pub web_quality: QualityPreset,
}

/// Partial update applied to [`VideoSettings`].
#[derive(Debug, Default, Clone)]
pub struct VideoSettingsPatch {
    pub quality: Option<QualityPreset>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub fps: Option<u32>,
    pub bitrate_mbps: Option<u32>,
    pub hidpi: Option<u32>,
    pub integer_scale: Option<bool>,
    pub max_pixel_edge: Option<u32>,
    pub adaptive_quality: Option<bool>,
    pub abr_sensitivity: Option<AbrSensitivity>,
    pub half_fps_when_unfocused: Option<bool>,
    pub web_quality: Option<QualityPreset>,
    pub web_width: Option<u32>,
    pub web_height: Option<u32>,
    pub web_fps: Option<u32>,
    pub web_bitrate_mbps: Option<u32>,
    pub web_hidpi: Option<u32>,
    pub web_max_pixel_edge: Option<u32>,
}

/// Partial update patch for active-state polling intervals (all in milliseconds).
#[derive(Debug, Default, Clone)]
pub struct PollingPatch {
    pub main_loop_ms: Option<u64>,
    pub cursor_poll_ms: Option<u64>,
    pub usb_retry_ms: Option<u64>,
    pub admin_poll_ms: Option<u64>,
}

fn default_true() -> bool {
    true
}

fn default_max_in_flight() -> u32 {
    2
}

fn default_lock_delay_secs() -> u64 {
    10
}

fn default_max_extended_screens() -> usize {
    2
}

fn default_web_fps() -> u32 {
    30
}

fn default_web_bitrate_mbps() -> u32 {
    16
}

pub(super) fn default_web_hidpi() -> u32 {
    1
}

/// Structured record of the most recent screen-capture failure surfaced to Web Admin so users
/// receive guided OS permission approval instructions instead of silent or opaque failures.
#[derive(Debug, Clone, Serialize)]
pub struct CaptureErrorNotice {
    pub code: String,
    pub source: String,
    pub message: String,
    pub ts_unix: u64,
}

pub type PowerPortToggleHandler = Arc<dyn Fn(bool) -> bool + Send + Sync>;

/// Live host power status & most recent power-policy transition summary for Web Admin display.
#[derive(Debug, Clone, Serialize)]
pub struct PowerPolicyRuntimeSnapshot {
    pub supported: bool,
    pub has_battery: bool,
    pub source: crate::platform::PowerSourceKind,
    pub is_charging: bool,
    pub battery_percent: Option<u8>,
    pub last_action: Option<String>,
    pub last_transition_unix: Option<u64>,
}

/// Central session coordinator shared by Wi-Fi, USB, and Web transports.
pub(super) type CachedWebFrameSlot = Arc<Mutex<Option<(u64, Arc<EncodedFrame>)>>>;
pub(super) type CustomWebLastFramesMap =
    Arc<Mutex<HashMap<String, (u64, u32, Arc<EncodedFrame>)>>>;
pub(super) type WebControllerMouseSlot =
    Arc<Mutex<Option<(u64, flow_control::SharedCaptureHandle, f64, f64)>>>;

pub struct SessionRegistry {
    config: AppConfig,
    backend: Arc<dyn DisplayBackend>,
    trust_store: Arc<TrustStore>,
    config_path: Option<PathBuf>,
    config_read_only_corrupt: AtomicBool,
    config_parse_error: Mutex<Option<String>>,
    persisted_baseline: Mutex<UserConfigFile>,
    config_save_batch_depth: AtomicUsize,
    config_save_batch_dirty: AtomicBool,
    config_tx_lock: Mutex<()>,
    settings_save_lock: Mutex<()>,
    confirm_handler: Mutex<Option<ConfirmHandler>>,
    cancel_pending_handler: Mutex<Option<CancelPendingHandler>>,
    web_viewer_limit_handler: Mutex<Option<WebViewerLimitHandler>>,
    close_web_sharing_handler: Mutex<Option<CloseWebSharingHandler>>,
    power_wifi_toggle_handler: Mutex<Option<PowerPortToggleHandler>>,
    power_web_toggle_handler: Mutex<Option<PowerPortToggleHandler>>,
    allow_input: AtomicBool,
    allow_annotations: Arc<AtomicBool>,
    annotations: Arc<Mutex<annotation::AnnotationStore>>,
    annotation_version: Arc<AtomicU64>,
    global_hotkeys: Mutex<Vec<crate::user_config::GlobalHotkeyEntry>>,
    last_hotkey: Mutex<Option<annotation::LastHotkeySnapshot>>,
    client_cursor: Arc<AtomicBool>,
    sidecar_touch: Arc<AtomicBool>,
    web_client_cursor: Arc<AtomicBool>,
    web_require_approval: AtomicBool,
    input_counters: InputCounters,
    low_power: Arc<AtomicBool>,
    low_power_policy: Arc<Mutex<crate::user_config::LowPowerConfig>>,
    low_power_snapshot: Mutex<Option<LowPowerSnapshot>>,
    power_policy_activated_low_power: AtomicBool,
    power_events_active: AtomicBool,
    p2p_relay_enabled: AtomicBool,
    max_extended_screens: AtomicUsize,
    max_web_viewers: AtomicUsize,
    auto_max_in_flight: Arc<AtomicBool>,
    max_in_flight: AtomicU32,
    video: Arc<Mutex<VideoSettings>>,
    polling: Arc<Mutex<PollingConfigSection>>,
    active_preset: Mutex<Option<String>>,
    presets: Mutex<Vec<ConfigPreset>>,
    gestures: Mutex<EdgeGesturesConfig>,
    screenshot_dir: Arc<Mutex<String>>,
    auto_screenshot: Arc<auto_screenshot::AutoScreenshotManager>,
    ffmpeg_path: Arc<Mutex<String>>,
    last_gesture: Mutex<Option<LastGestureSnapshot>>,
    last_capture_error: Arc<Mutex<Option<CaptureErrorNotice>>>,
    next_virtual_display_id: AtomicU64,
    virtual_display_shutdown_epoch: AtomicU64,
    virtual_display_op_lock: Mutex<()>,
    screen_label_epoch: AtomicU64,
    standalone_virtual_displays: Arc<Mutex<Vec<StandaloneVirtualDisplayEntry>>>,
    ipad_video_settings_gen: Arc<AtomicU64>,
    web_video_settings_gen: Arc<AtomicU64>,
    next_session_id: AtomicU64,
    next_capture_id: AtomicU64,
    sessions: Arc<Mutex<HashMap<String, ClientSession>>>,
    web_subscribers: Arc<Mutex<Vec<WebSubscriberEntry>>>,
    last_ipad_web_frame: CachedWebFrameSlot,
    last_standalone_web_frame: CachedWebFrameSlot,
    standalone_web_capture: Arc<Mutex<Option<ActiveCapture>>>,
    custom_web_captures: Arc<Mutex<HashMap<String, ActiveCapture>>>,
    custom_web_last_frames: CustomWebLastFramesMap,
    standalone_web_resume_after: Mutex<Option<Instant>>,
    web_abr_accum: Arc<WebAbrAccum>,
    client_cursor_wake: Arc<(Mutex<()>, Condvar)>,
    ipad_screen_mode: Arc<AtomicU8>,
    ipad_mirror_screen: Mutex<String>,
    web_screen_mode: Arc<AtomicU8>,
    web_mirror_screen: Mutex<String>,
    /// Session ID of the single primary iPad streaming to `FollowIpad` Web viewers (prevents
    /// multi-iPad IPPP stream interleaving into one SharedWebMuxer).
    web_follow_ipad_session_id: Arc<AtomicU64>,
    /// Exclusive Web viewer ID currently granted temporary remote mouse/keyboard control (`0` = none).
    web_controller_id: Arc<AtomicU64>,
    /// Tracks an in-progress left mouse drag from the active Web controller so disconnect, revoke,
    /// screen switch, or host lock always synthesizes a safety `MouseUp`.
    web_controller_mouse_down: WebControllerMouseSlot,
    last_sas_sent: Mutex<Option<Instant>>,
    /// Monotonic epoch bumped on every Web screen mode change, standalone capture lifecycle change,
    /// FollowIpad owner handover, or Web lock pause so stale in-flight frames are never mislabeled
    /// or muxed onto a different source's H.264 DPB (P1-B1).
    web_source_epoch: Arc<AtomicU64>,
    lock_action_ipad: Mutex<LockAction>,
    lock_action_web: Mutex<LockAction>,
    lock_delay_secs: AtomicU64,
    auto_lock_on_disconnect_secs: Arc<AtomicU64>,
    auto_lock_deadline: Arc<Mutex<Option<Instant>>>,
    port_idle_close_secs: AtomicU64,
    wifi_send_timeout_secs: Arc<AtomicU64>,
    power_policy: Mutex<crate::user_config::PowerPolicyConfig>,
    last_observed_power_source: Mutex<Option<crate::platform::PowerSourceKind>>,
    last_power_status: Mutex<crate::platform::HostPowerStatus>,
    power_policy_last_action: Mutex<Option<String>>,
    power_policy_last_transition_unix: AtomicU64,
    trust_ttl_hours: AtomicU64,
    trust_cleanup_mins: AtomicU64,
    admin_cookie_ttl_hours: AtomicU64,
    tls_allow_http: AtomicBool,
    host_lock_mutex: Mutex<()>,
    lock_apply_mutex: Mutex<()>,
    lock_state_epoch: AtomicU64,
    host_screen_locked: Arc<AtomicBool>,
    host_locked_since: Mutex<Option<Instant>>,
    host_lock_enforced: AtomicBool,
    host_lock_paused_ipad: Arc<AtomicBool>,
    host_lock_paused_web: Arc<AtomicBool>,
    web_lock_disconnecting: Arc<AtomicBool>,
    web_mode_lock: Mutex<()>,
    last_global_activity: Arc<Mutex<Instant>>,
    /// Wall-clock timestamps (`SystemTime`) for Wi-Fi / Web port idle auto-close so host sleep
    /// (which freezes macOS monotonic `Instant`) still counts toward port idle expiration.
    last_wifi_activity: Arc<Mutex<std::time::SystemTime>>,
    last_web_activity: Arc<Mutex<std::time::SystemTime>>,
    activity_signal: Arc<(Mutex<u64>, Condvar)>,
    wake_grace_until: Mutex<Option<Instant>>,
    confirm_lock: Mutex<()>,
    tty_prompt_tx: Arc<Mutex<Option<std::sync::mpsc::Sender<String>>>>,
    tty_reader_started: AtomicBool,
    cached_shareable_windows: Mutex<Option<(Instant, Vec<crate::platform::ShareableWindowInfo>)>>,
}

impl SessionRegistry {
    pub fn new(config: AppConfig, backend: Arc<dyn DisplayBackend>) -> Self {
        let config_path = match config.config_file.as_deref().map(str::trim) {
            Some(p) if p.is_empty() || p.eq_ignore_ascii_case("none") => None,
            Some(p) => Some(PathBuf::from(p)),
            None => default_config_path(),
        };

        // Load unified YAML config (`~/.config/idis.yaml`), migrating legacy `trusted_devices.txt`
        // + `settings.json` automatically on first run if the YAML file does not exist yet.
        let (loaded_yaml, migrated_or_new, config_corrupt, config_parse_error) =
            if let Some(ref cp) = config_path {
                crate::user_config::sweep_stale_tmp_files(cp);
                if cp.exists() {
                    let within_cap = std::fs::metadata(cp)
                        .ok()
                        .is_some_and(|m| m.len() <= crate::user_config::MAX_YAML_CONFIG_BYTES as u64);
                    let had_legacy_mac_entries = within_cap
                        && std::fs::read_to_string(cp).ok().is_some_and(|raw| {
                            raw.lines().any(|line| {
                                line.trim_start().starts_with("- mac:")
                                    || line.trim_start().starts_with("mac:")
                            })
                        });
                    match load_yaml_file(cp) {
                        Ok(y) => {
                            info!(
                                "Loaded config from {} ({} trusted device(s))",
                                cp.display(),
                                y.trusted_devices.len()
                            );
                            (Some(y), had_legacy_mac_entries, false, None)
                        }
                        Err(e) => {
                            let err_msg = format!("{e:#}");
                            let path_str = cp.display().to_string();
                            crate::log_events::emit(
                                crate::log_events::LogEvent::ConfigReadOnlyFallback {
                                    path: crate::log_events::Sensitive(&path_str),
                                    err: crate::log_events::Scrubbed(&err_msg),
                                },
                            );
                            (None, false, true, Some(err_msg))
                        }
                    }
                } else {
                let mut migrated = UserConfigFile::default();
                let mut had_legacy = false;
                let legacy_trust_path = cp
                    .parent()
                    .map(|d| d.join("trusted_devices.txt"))
                    .filter(|p| p.exists())
                    .or_else(default_trusted_devices_path);
                if let Some(ref ltp) = legacy_trust_path {
                    if ltp.exists() {
                        let legacy_store = TrustStore::load(Some(ltp.clone()));
                        migrated.trusted_devices = legacy_store.list();
                        had_legacy = true;
                    }
                    if let Some(legacy_settings_path) = ltp.parent().map(|d| d.join("settings.json"))
                    {
                        if let Some(s) = load_persisted_settings(&legacy_settings_path) {
                            migrated.ipad.width = s.width;
                            migrated.ipad.height = s.height;
                            migrated.ipad.fps = s.fps;
                            migrated.ipad.bitrate_mbps = s.bitrate_mbps;
                            migrated.ipad.hidpi = s.hidpi;
                            migrated.ipad.integer_scale = s.integer_scale;
                            migrated.ipad.max_pixel_edge = s.max_pixel_edge;
                            migrated.ipad.adaptive_quality = s.adaptive_quality;
                            migrated.web.width = if s.web_width >= 320 { s.web_width } else { 1280 };
                            migrated.web.height = if s.web_height >= 240 { s.web_height } else { 720 };
                            migrated.web.fps = s.web_fps;
                            migrated.web.bitrate_mbps = s.web_bitrate_mbps;
                            migrated.web.hidpi = s.web_hidpi;
                            migrated.web.max_pixel_edge = s.web_max_pixel_edge;
                            migrated.web_independent_screen = s.web_independent_screen;
                            migrated.lock_action_ipad = s.lock_action_ipad;
                            migrated.lock_action_web = s.lock_action_web;
                            migrated.lock_delay_secs = s.lock_delay_secs;
                            migrated.auto_max_in_flight = s.auto_max_in_flight;
                            migrated.max_in_flight = s.max_in_flight;
                            migrated.max_extended_screens = s.max_extended_screens;
                            migrated.max_web_viewers = s.max_web_viewers;
                            migrated.low_power = s.low_power;
                            had_legacy = true;
                        }
                    }
                }
                let _ = migrated.validate_and_normalize();
                if had_legacy {
                    info!(
                        "Migrated legacy settings & {} trusted device(s) into {}",
                        migrated.trusted_devices.len(),
                        cp.display()
                    );
                }
                (Some(migrated), true, false, None)
            }
        } else {
            (None, false, false, None)
        };

        let saved: Option<PersistedSettings> = loaded_yaml.as_ref().map(|y| PersistedSettings {
            width: y.ipad.width,
            height: y.ipad.height,
            web_width: y.web.width,
            web_height: y.web.height,
            web_fps: y.web.fps,
            web_bitrate_mbps: y.web.bitrate_mbps,
            web_hidpi: y.web.hidpi,
            web_max_pixel_edge: y.web.max_pixel_edge,
            fps: y.ipad.fps,
            bitrate_mbps: y.ipad.bitrate_mbps,
            hidpi: y.ipad.hidpi,
            integer_scale: y.ipad.integer_scale,
            max_pixel_edge: y.ipad.max_pixel_edge,
            adaptive_quality: y.ipad.adaptive_quality,
            web_independent_screen: y.web_independent_screen,
            lock_action_ipad: y.lock_action_ipad,
            lock_action_web: y.lock_action_web,
            lock_delay_secs: y.lock_delay_secs,
            auto_max_in_flight: y.auto_max_in_flight,
            max_in_flight: y.max_in_flight,
            max_extended_screens: y.max_extended_screens,
            max_web_viewers: y.max_web_viewers,
            low_power: y.low_power,
        });

        let trust_store = if let Some(ref y) = loaded_yaml {
            Arc::new(TrustStore::from_devices(
                config_path.clone(),
                y.trusted_devices.clone(),
            ))
        } else {
            Arc::new(TrustStore::from_devices(None, Vec::new()))
        };

        let eff_low_power = if config.no_low_power || has_cli_flag("--no-low-power") {
            false
        } else if has_cli_flag("--low-power") || config.low_power {
            config.low_power
        } else {
            saved.as_ref().map(|s| s.low_power).unwrap_or(false)
        };
        let low_power = Arc::new(AtomicBool::new(eff_low_power));
        let eff_allow_input = if config.no_allow_input || has_cli_flag("--no-allow-input") {
            false
        } else if has_cli_flag("--allow-input") || config.allow_input {
            config.allow_input
        } else {
            loaded_yaml.as_ref().map(|y| y.allow_input).unwrap_or(false)
        };
        let allow_input = AtomicBool::new(eff_allow_input);
        let eff_client_cursor = if config.no_client_cursor || has_cli_flag("--no-client-cursor") {
            false
        } else if has_cli_flag("--client-cursor") || config.client_cursor {
            config.client_cursor
        } else {
            loaded_yaml
                .as_ref()
                .map(|y| y.client_cursor)
                .unwrap_or(false)
        };
        let client_cursor = Arc::new(AtomicBool::new(eff_client_cursor));
        let eff_sidecar_touch = if config.no_sidecar_touch || has_cli_flag("--no-sidecar-touch") {
            false
        } else if has_cli_flag("--sidecar-touch") || config.sidecar_touch {
            true
        } else {
            loaded_yaml
                .as_ref()
                .map(|y| y.sidecar_touch)
                .unwrap_or(true)
        };
        let sidecar_touch = Arc::new(AtomicBool::new(eff_sidecar_touch));
        backend.set_sidecar_touch_enabled(eff_sidecar_touch);
        let eff_web_client_cursor =
            if config.no_web_client_cursor || has_cli_flag("--no-web-client-cursor") {
                false
            } else if has_cli_flag("--web-client-cursor") || config.web_client_cursor {
                config.web_client_cursor
            } else {
                loaded_yaml
                    .as_ref()
                    .map(|y| y.web.client_cursor)
                    .unwrap_or(false)
            };
        let web_client_cursor = Arc::new(AtomicBool::new(eff_web_client_cursor));
        let eff_web_require_approval =
            if config.no_web_require_approval || has_cli_flag("--no-web-require-approval") {
                false
            } else if has_cli_flag("--web-require-approval") || config.web_require_approval {
                config.web_require_approval
            } else {
                loaded_yaml
                    .as_ref()
                    .map(|y| y.web_require_approval)
                    .unwrap_or(false)
            };
        let web_require_approval = AtomicBool::new(eff_web_require_approval);
        let eff_tls_allow_http = if config.no_tls_allow_http || has_cli_flag("--no-tls-allow-http") {
            false
        } else if has_cli_flag("--tls-allow-http") || config.tls_allow_http {
            true
        } else {
            loaded_yaml
                .as_ref()
                .map(|y| y.tls_allow_http)
                .unwrap_or(false)
        };
        let tls_allow_http = AtomicBool::new(eff_tls_allow_http);
        let mut eff_low_power_policy = loaded_yaml
            .as_ref()
            .map(|y| y.low_power_policy.clone())
            .unwrap_or_default();
        eff_low_power_policy.normalize();
        let eff_p2p = if eff_low_power && eff_low_power_policy.disable_p2p {
            false
        } else {
            loaded_yaml
                .as_ref()
                .map(|y| y.p2p_relay_enabled)
                .unwrap_or(true)
        };
        let p2p_relay_enabled = AtomicBool::new(eff_p2p);
        let eff_max_ext = if has_cli_flag("--max-extended-screens")
            || config.max_extended_screens != 2
        {
            config.max_extended_screens
        } else {
            saved
                .as_ref()
                .map(|s| s.max_extended_screens)
                .unwrap_or(config.max_extended_screens)
        };
        let eff_max_web_viewers = if eff_low_power && eff_low_power_policy.pause_web_sharing {
            0
        } else if has_cli_flag("--max-web-viewers") || config.max_web_viewers != 0 {
            config.max_web_viewers
        } else {
            saved
                .as_ref()
                .map(|s| s.max_web_viewers)
                .unwrap_or(config.max_web_viewers)
        };
        let max_extended_screens = AtomicUsize::new(eff_max_ext);
        let max_web_viewers = AtomicUsize::new(eff_max_web_viewers);
        let (eff_auto_mif, eff_fixed_mif) =
            if has_cli_flag("--max-in-flight") || config.max_in_flight != MaxInFlight::Auto {
                match config.max_in_flight {
                    MaxInFlight::Auto => (true, 2),
                    MaxInFlight::Fixed(n) => (false, n.min(12)),
                }
            } else if let Some(ref s) = saved {
                (s.auto_max_in_flight, s.max_in_flight.min(12))
            } else {
                (true, 2)
            };
        let auto_max_in_flight = Arc::new(AtomicBool::new(eff_auto_mif));
        let max_in_flight = AtomicU32::new(eff_fixed_mif);
        let can_web_independent =
            backend.supports_virtual_display() && config.mode == crate::config::CaptureMode::Extend;
        let requested_web_mode = if let Some(m) = config.web_screen_mode {
            m
        } else if let Some(ref y) = loaded_yaml {
            if y.web_screen_mode == WebScreenMode::FollowIpad && y.web_independent_screen {
                WebScreenMode::Independent
            } else {
                y.web_screen_mode
            }
        } else if saved.as_ref().is_some_and(|s| s.web_independent_screen) {
            WebScreenMode::Independent
        } else {
            WebScreenMode::FollowIpad
        };
        let eff_web_mode = if requested_web_mode == WebScreenMode::Independent && !can_web_independent {
            warn!(
                "--web-screen-mode independent ignored: independent virtual display is only supported in macOS Extend mode"
            );
            WebScreenMode::FollowIpad
        } else {
            requested_web_mode
        };
        let eff_ipad_mode = if has_cli_flag("--mode") || config.mode != crate::config::CaptureMode::Extend {
            if config.mode == crate::config::CaptureMode::Main {
                crate::config::IpadScreenMode::Main
            } else {
                crate::config::IpadScreenMode::Extend
            }
        } else {
            loaded_yaml
                .as_ref()
                .map(|y| y.ipad_screen_mode)
                .unwrap_or(crate::config::IpadScreenMode::Extend)
        };
        let eff_ipad_mirror_screen = loaded_yaml
            .as_ref()
            .map(|y| crate::user_config::normalize_mirror_screen_id(&y.ipad.mirror_screen))
            .unwrap_or_else(|| "main".to_string());
        let eff_web_mirror_screen = loaded_yaml
            .as_ref()
            .map(|y| crate::user_config::normalize_mirror_screen_id(&y.web.mirror_screen))
            .unwrap_or_else(|| "main".to_string());
        let ipad_screen_mode = Arc::new(AtomicU8::new(eff_ipad_mode.as_u8()));
        let web_screen_mode = Arc::new(AtomicU8::new(eff_web_mode.as_u8()));
        let (init_fps, init_bitrate, init_quality) = match config.quality {
            Some(q) => {
                let (f, b) = q.defaults();
                (f, b, q)
            }
            None => {
                let explicit_fps = has_cli_flag("--fps") || config.fps != 30;
                let explicit_br = has_cli_flag("--bitrate-mbps") || config.bitrate_mbps != 16;
                let eff_fps = if explicit_fps {
                    config.fps
                } else if eff_low_power && eff_low_power_policy.override_video {
                    eff_low_power_policy.fps
                } else {
                    saved.as_ref().map(|s| s.fps).unwrap_or(config.fps)
                };
                let eff_br = if explicit_br {
                    config.bitrate_mbps
                } else if eff_low_power && eff_low_power_policy.override_video {
                    eff_low_power_policy.bitrate_mbps
                } else {
                    saved
                        .as_ref()
                        .map(|s| s.bitrate_mbps)
                        .unwrap_or(config.bitrate_mbps)
                };
                (
                    eff_fps.clamp(5, 120),
                    eff_br.clamp(2, 60),
                    QualityPreset::from_fps_bitrate(eff_fps, eff_br),
                )
            }
        };
        let raw_w = if has_cli_flag("--width") || config.width != 0 {
            config.width
        } else {
            saved.as_ref().map(|s| s.width).unwrap_or(0)
        };
        let raw_h = if has_cli_flag("--height") || config.height != 0 {
            config.height
        } else {
            saved.as_ref().map(|s| s.height).unwrap_or(0)
        };
        let (eff_w, eff_h) = if raw_w >= 320 && raw_h >= 240 {
            (raw_w.clamp(320, 3840) & !1, raw_h.clamp(240, 2160) & !1)
        } else {
            (0, 0)
        };
        let raw_hidpi = if eff_low_power && eff_low_power_policy.override_video {
            eff_low_power_policy.hidpi
        } else if has_cli_flag("--hidpi") || config.hidpi != 1 {
            config.hidpi
        } else {
            saved.as_ref().map(|s| s.hidpi).unwrap_or(config.hidpi)
        };
        let eff_int_scale = if has_cli_flag("--integer-scale") || config.integer_scale {
            config.integer_scale
        } else {
            saved.as_ref().map(|s| s.integer_scale).unwrap_or(false)
        };
        let raw_edge = if has_cli_flag("--max-pixel-edge") || config.max_pixel_edge != 0 {
            config.max_pixel_edge
        } else {
            saved.as_ref().map(|s| s.max_pixel_edge).unwrap_or(0)
        };
        let eff_adaptive = if has_cli_flag("--no-adaptive-quality") || config.no_adaptive_quality {
            !config.no_adaptive_quality
        } else {
            saved.as_ref().map(|s| s.adaptive_quality).unwrap_or(true)
        };
        let eff_abr_sensitivity = config.abr_sensitivity.unwrap_or_else(|| {
            loaded_yaml
                .as_ref()
                .map(|y| y.ipad.abr_sensitivity)
                .unwrap_or(AbrSensitivity::Balanced)
        });
        let eff_half_fps_unfocused =
            if config.no_half_fps_unfocused || has_cli_flag("--no-half-fps-unfocused") {
                false
            } else if has_cli_flag("--half-fps-unfocused") || config.half_fps_unfocused {
                config.half_fps_unfocused
            } else {
                loaded_yaml
                    .as_ref()
                    .map(|y| y.ipad.half_fps_when_unfocused)
                    .unwrap_or(false)
            };
        let eff_lock_ipad = if let Some(la) = config.on_lock_ipad {
            la
        } else if has_cli_flag("--on-lock") || config.on_lock != LockAction::Pause {
            config.on_lock
        } else {
            saved
                .as_ref()
                .map(|s| s.lock_action_ipad)
                .unwrap_or(config.on_lock)
        };
        let eff_lock_web = if let Some(la) = config.on_lock_web {
            la
        } else if has_cli_flag("--on-lock") || config.on_lock != LockAction::Pause {
            config.on_lock
        } else {
            saved
                .as_ref()
                .map(|s| s.lock_action_web)
                .unwrap_or(config.on_lock)
        };
        let eff_lock_delay = if has_cli_flag("--on-lock-delay-secs") || config.on_lock_delay_secs != 10 {
            config.on_lock_delay_secs
        } else {
            saved
                .as_ref()
                .map(|s| s.lock_delay_secs)
                .unwrap_or(config.on_lock_delay_secs)
        }
        .min(3600);
        let eff_auto_lock_disconnect = if has_cli_flag("--auto-lock-on-disconnect-secs")
            || config.auto_lock_on_disconnect_secs != 0
        {
            config.auto_lock_on_disconnect_secs
        } else {
            loaded_yaml
                .as_ref()
                .map(|y| y.auto_lock_on_disconnect_secs)
                .unwrap_or(config.auto_lock_on_disconnect_secs)
        }
        .min(3600);
        let eff_port_idle_close =
            if has_cli_flag("--port-idle-close-secs") || config.port_idle_close_secs != 300 {
                config.port_idle_close_secs
            } else {
                loaded_yaml
                    .as_ref()
                    .map(|y| y.port_idle_close_secs)
                    .unwrap_or(config.port_idle_close_secs)
            }
            .min(86_400);
        let eff_wifi_send_timeout = if has_cli_flag("--wifi-send-timeout-secs")
            || config.wifi_send_timeout_secs != crate::user_config::DEFAULT_WIFI_SEND_TIMEOUT_SECS
        {
            config.wifi_send_timeout_secs
        } else {
            loaded_yaml
                .as_ref()
                .map(|y| y.wifi_send_timeout_secs)
                .unwrap_or(config.wifi_send_timeout_secs)
        }
        .clamp(
            crate::user_config::MIN_WIFI_SEND_TIMEOUT_SECS,
            crate::user_config::MAX_WIFI_SEND_TIMEOUT_SECS,
        );
        let eff_power_policy = loaded_yaml
            .as_ref()
            .map(|y| y.power_policy.clone())
            .unwrap_or_default();
        let init_power_status = backend.power_status();
        let init_power_source = match init_power_status.source {
            crate::platform::PowerSourceKind::Unknown => None,
            s => Some(s),
        };
        let eff_trust_ttl_hours = if has_cli_flag("--trust-ttl-hours")
            || config.trust_ttl_hours != crate::user_config::DEFAULT_TRUST_TTL_HOURS
        {
            config.trust_ttl_hours
        } else {
            loaded_yaml
                .as_ref()
                .map(|y| y.trust_ttl_hours)
                .unwrap_or(config.trust_ttl_hours)
        }
        .min(8_760);
        let eff_trust_cleanup_mins = if has_cli_flag("--trust-cleanup-mins")
            || config.trust_cleanup_mins != crate::user_config::DEFAULT_TRUST_CLEANUP_MINS
        {
            config.trust_cleanup_mins
        } else {
            loaded_yaml
                .as_ref()
                .map(|y| y.trust_cleanup_mins)
                .unwrap_or(config.trust_cleanup_mins)
        }
        .min(10_080);
        let eff_admin_cookie_ttl_hours = if has_cli_flag("--admin-cookie-ttl-hours")
            || config.admin_cookie_ttl_hours != crate::user_config::DEFAULT_ADMIN_COOKIE_TTL_HOURS
        {
            config.admin_cookie_ttl_hours
        } else {
            loaded_yaml
                .as_ref()
                .map(|y| y.admin_cookie_ttl_hours)
                .unwrap_or(config.admin_cookie_ttl_hours)
        }
        .clamp(
            crate::user_config::MIN_ADMIN_COOKIE_TTL_HOURS,
            crate::user_config::MAX_ADMIN_COOKIE_TTL_HOURS,
        );
        let raw_web_w = if has_cli_flag("--web-width") || config.web_width != 1280 {
            config.web_width
        } else {
            saved
                .as_ref()
                .map(|s| s.web_width)
                .filter(|&w| w == 0 || w >= 320)
                .unwrap_or(config.web_width)
        };
        let raw_web_h = if has_cli_flag("--web-height") || config.web_height != 720 {
            config.web_height
        } else {
            saved
                .as_ref()
                .map(|s| s.web_height)
                .filter(|&h| h == 0 || h >= 240)
                .unwrap_or(config.web_height)
        };
        let (eff_web_w, eff_web_h) = if raw_web_w >= 320 && raw_web_h >= 240 {
            (raw_web_w.clamp(320, 3840) & !1, raw_web_h.clamp(240, 2160) & !1)
        } else {
            (0, 0)
        };
        let eff_web_fps = if has_cli_flag("--web-fps") || config.web_fps != 30 {
            config.web_fps
        } else {
            saved
                .as_ref()
                .map(|s| s.web_fps)
                .filter(|&f| f >= 5)
                .unwrap_or(config.web_fps)
        }
        .clamp(5, 120);
        let eff_web_br = if has_cli_flag("--web-bitrate-mbps") || config.web_bitrate_mbps != 16 {
            config.web_bitrate_mbps
        } else {
            saved
                .as_ref()
                .map(|s| s.web_bitrate_mbps)
                .filter(|&b| b >= 2)
                .unwrap_or(config.web_bitrate_mbps)
        }
        .clamp(2, 60);
        let eff_web_hidpi = if has_cli_flag("--web-hidpi") || config.web_hidpi != 1 {
            config.web_hidpi
        } else {
            saved.as_ref().map(|s| s.web_hidpi).unwrap_or(config.web_hidpi)
        };
        let eff_web_edge = if has_cli_flag("--web-max-pixel-edge") || config.web_max_pixel_edge != 0 {
            config.web_max_pixel_edge
        } else {
            saved.as_ref().map(|s| s.web_max_pixel_edge).unwrap_or(0)
        };
        let init_video = VideoSettings {
            width: eff_w,
            height: eff_h,
            fps: init_fps,
            bitrate_mbps: init_bitrate,
            hidpi: if raw_hidpi >= 2 { 2 } else { 1 },
            integer_scale: eff_int_scale,
            max_pixel_edge: {
                let norm = if raw_edge >= 640 {
                    raw_edge.clamp(640, WEB_MAX_PIXEL_EDGE) & !1
                } else {
                    0
                };
                if eff_low_power && eff_low_power_policy.override_video {
                    eff_low_power_policy.clamp_pixel_edge(norm)
                } else {
                    norm
                }
            },
            adaptive_quality: eff_adaptive,
            abr_sensitivity: eff_abr_sensitivity,
            half_fps_when_unfocused: eff_half_fps_unfocused,
            quality: init_quality,
            web_width: eff_web_w,
            web_height: eff_web_h,
            web_fps: eff_web_fps,
            web_bitrate_mbps: eff_web_br,
            web_hidpi: if eff_web_hidpi >= 2 { 2 } else { 1 },
            web_max_pixel_edge: if eff_web_edge >= 640 {
                eff_web_edge.clamp(640, WEB_MAX_PIXEL_EDGE) & !1
            } else {
                0
            },
            web_quality: QualityPreset::from_fps_bitrate(eff_web_fps, eff_web_br),
        };
        let mut init_polling = loaded_yaml
            .as_ref()
            .map(|y| y.polling.clone())
            .unwrap_or_default();
        if eff_low_power && eff_low_power_policy.apply_low_power_polling {
            init_polling = eff_low_power_policy.polling.clone();
        }
        init_polling.normalize();
        let init_baseline = loaded_yaml.clone().unwrap_or_default();
        let init_active_preset = loaded_yaml.as_ref().and_then(|y| y.active_preset.clone());
        let init_presets = loaded_yaml
            .as_ref()
            .map(|y| y.presets.clone())
            .unwrap_or_default();
        let init_gestures = loaded_yaml
            .as_ref()
            .map(|y| y.gestures.clone())
            .unwrap_or_default();
        let init_ffmpeg_path = if has_cli_flag("--ffmpeg-path")
            || (!config.ffmpeg_path.trim().is_empty() && config.ffmpeg_path.trim() != "ffmpeg")
        {
            config.ffmpeg_path.trim().to_string()
        } else {
            loaded_yaml
                .as_ref()
                .map(|y| y.ffmpeg_path.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("ffmpeg")
                .to_string()
        };
        let init_screenshot_dir = if let Some(ref cli_dir) = config.screenshot_dir {
            match crate::user_config::normalize_screenshot_dir(cli_dir) {
                Ok(dir) => dir,
                Err(e) => {
                    warn!("Ignoring invalid --screenshot-dir {:?}: {e}", cli_dir);
                    String::new()
                }
            }
        } else {
            loaded_yaml
                .as_ref()
                .map(|y| {
                    if !y.screenshot_dir.is_empty() {
                        y.screenshot_dir.clone()
                    } else {
                        y.gestures.screenshot_dir.clone()
                    }
                })
                .unwrap_or_default()
        };
        let init_auto_screenshot = loaded_yaml
            .as_ref()
            .map(|y| y.auto_screenshot.clone())
            .unwrap_or_default();
        let init_virtual_displays = loaded_yaml
            .as_ref()
            .map(|y| y.virtual_displays.clone())
            .unwrap_or_default();
        let next_vd_id = init_virtual_displays
            .iter()
            .map(|v| v.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let allow_annotations = Arc::new(AtomicBool::new(
            loaded_yaml
                .as_ref()
                .map(|y| y.allow_annotations)
                .unwrap_or(true),
        ));
        let init_global_hotkeys = loaded_yaml
            .as_ref()
            .map(|y| y.global_hotkeys.clone())
            .unwrap_or_else(crate::user_config::default_global_hotkeys);
        let annotations = Arc::new(Mutex::new(annotation::AnnotationStore::default()));
        let annotation_version = Arc::new(AtomicU64::new(1));
        let sessions: Arc<Mutex<HashMap<String, ClientSession>>> = Arc::new(Mutex::new(HashMap::new()));
        let standalone_virtual_displays: Arc<Mutex<Vec<StandaloneVirtualDisplayEntry>>> =
            Arc::new(Mutex::new(Vec::new()));
        let standalone_web_capture: Arc<Mutex<Option<ActiveCapture>>> = Arc::new(Mutex::new(None));
        let custom_web_captures: Arc<Mutex<HashMap<String, ActiveCapture>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let web_subscribers: Arc<Mutex<Vec<WebSubscriberEntry>>> = Arc::new(Mutex::new(Vec::new()));
        let activity_signal = Arc::new((Mutex::new(0u64), Condvar::new()));
        let sig_for_power = activity_signal.clone();
        let power_events_active = backend.install_power_source_callback(Arc::new(move || {
            let (ref lk, ref cv) = *sig_for_power;
            if let Ok(mut g) = lk.lock() {
                *g = g.wrapping_add(1);
            }
            cv.notify_all();
        }));
        {
            let annot_cb = annotations.clone();
            let annot_ver_cb = annotation_version.clone();
            let backend_cb = backend.clone();
            let sig_cb = activity_signal.clone();
            let web_subs_cb = web_subscribers.clone();
            backend.install_host_annotation_callback(Arc::new(move |display_id, kind, x, y| {
                let now_ms = annotation::now_unix_ms();
                let payload_opt: Option<(u32, String)> = {
                    let Ok(mut store) = annot_cb.lock() else {
                        return;
                    };
                    let Some(hd) = store.host_draw.clone() else {
                        return;
                    };
                    if hd.display_id != display_id {
                        return;
                    }
                    let mut changed = false;
                    match kind {
                        0 => {
                            if let Some(sid) = store.start_stroke(
                                &hd.screen_id,
                                0,
                                "本机",
                                &hd.color,
                                hd.width,
                                hd.laser,
                                x,
                                y,
                                now_ms,
                            ) {
                                if let Some(ref mut cur_hd) = store.host_draw {
                                    cur_hd.active_stroke_id = Some(sid);
                                }
                                changed = true;
                            }
                        }
                        1 => {
                            changed = store.append_points(&hd.screen_id, 0, &[[x, y]], now_ms);
                        }
                        2 => {
                            changed = store.finish_stroke(&hd.screen_id, 0, now_ms);
                            if let Some(ref mut cur_hd) = store.host_draw {
                                cur_hd.active_stroke_id = None;
                            }
                        }
                        3 => {
                            let _ = store.finish_stroke(&hd.screen_id, 0, now_ms);
                            store.host_draw = None;
                            store.touch();
                            changed = true;
                        }
                        _ => {}
                    }
                    if changed {
                        annot_ver_cb.store(store.version(), Ordering::Release);
                        let draw_now = store
                            .host_draw
                            .as_ref()
                            .filter(|h| h.screen_id == hd.screen_id);
                        let strokes = store.strokes_for_screen(&hd.screen_id, now_ms);
                        let json = serde_json::json!({
                            "draw_mode": draw_now.is_some(),
                            "draw_color": draw_now.map(|h| h.color.as_str()).unwrap_or(annotation::HOST_ANNOTATION_COLOR),
                            "draw_laser": draw_now.is_some_and(|h| h.laser),
                            "strokes": strokes,
                        })
                        .to_string();
                        Some((display_id, json))
                    } else {
                        None
                    }
                };
                if let Some((did, json)) = payload_opt {
                    backend_cb.update_screen_annotations(did, &json);
                    let wakers: Vec<_> = web_subs_cb
                        .lock()
                        .ok()
                        .map(|subs| {
                            subs.iter()
                                .filter(|s| !s.is_preview_only)
                                .map(|s| s.tx.waker())
                                .collect()
                        })
                        .unwrap_or_default();
                    for w in wakers {
                        w.wake();
                    }
                    let (ref lk, ref cv) = *sig_cb;
                    if let Ok(mut g) = lk.lock() {
                        *g = g.wrapping_add(1);
                    }
                    cv.notify_all();
                }
            }));
        }
        if backend.supports_global_hotkeys() {
            let bindings = crate::user_config::resolve_global_hotkey_bindings(&init_global_hotkeys);
            backend.set_global_hotkeys(&bindings);
        }
        let reg = Self {
            config,
            backend,
            trust_store,
            config_path,
            config_read_only_corrupt: AtomicBool::new(config_corrupt),
            config_parse_error: Mutex::new(config_parse_error),
            persisted_baseline: Mutex::new(init_baseline),
            config_save_batch_depth: AtomicUsize::new(0),
            config_save_batch_dirty: AtomicBool::new(false),
            config_tx_lock: Mutex::new(()),
            settings_save_lock: Mutex::new(()),
            confirm_handler: Mutex::new(None),
            cancel_pending_handler: Mutex::new(None),
            web_viewer_limit_handler: Mutex::new(None),
            close_web_sharing_handler: Mutex::new(None),
            power_wifi_toggle_handler: Mutex::new(None),
            power_web_toggle_handler: Mutex::new(None),
            allow_input,
            allow_annotations,
            annotations,
            annotation_version,
            global_hotkeys: Mutex::new(init_global_hotkeys),
            last_hotkey: Mutex::new(None),
            client_cursor,
            sidecar_touch,
            web_client_cursor,
            web_require_approval,
            input_counters: InputCounters::default(),
            low_power,
            low_power_policy: Arc::new(Mutex::new(eff_low_power_policy)),
            low_power_snapshot: Mutex::new(None),
            power_policy_activated_low_power: AtomicBool::new(false),
            power_events_active: AtomicBool::new(power_events_active),
            p2p_relay_enabled,
            max_extended_screens,
            max_web_viewers,
            auto_max_in_flight,
            max_in_flight,
            video: Arc::new(Mutex::new(init_video)),
            polling: Arc::new(Mutex::new(init_polling)),
            active_preset: Mutex::new(init_active_preset),
            presets: Mutex::new(init_presets),
            gestures: Mutex::new(init_gestures),
            screenshot_dir: Arc::new(Mutex::new(init_screenshot_dir)),
            auto_screenshot: Arc::new(auto_screenshot::AutoScreenshotManager::new(
                init_auto_screenshot,
            )),
            ffmpeg_path: Arc::new(Mutex::new(init_ffmpeg_path)),
            last_gesture: Mutex::new(None),
            last_capture_error: Arc::new(Mutex::new(None)),
            next_virtual_display_id: AtomicU64::new(next_vd_id),
            virtual_display_shutdown_epoch: AtomicU64::new(1),
            virtual_display_op_lock: Mutex::new(()),
            screen_label_epoch: AtomicU64::new(1),
            standalone_virtual_displays,
            ipad_video_settings_gen: Arc::new(AtomicU64::new(1)),
            web_video_settings_gen: Arc::new(AtomicU64::new(1)),
            next_session_id: AtomicU64::new(1),
            next_capture_id: AtomicU64::new(1),
            sessions,
            web_subscribers,
            last_ipad_web_frame: Arc::new(Mutex::new(None)),
            last_standalone_web_frame: Arc::new(Mutex::new(None)),
            standalone_web_capture,
            custom_web_captures,
            custom_web_last_frames: Arc::new(Mutex::new(HashMap::new())),
            standalone_web_resume_after: Mutex::new(None),
            web_abr_accum: Arc::new(WebAbrAccum::default()),
            client_cursor_wake: Arc::new((Mutex::new(()), Condvar::new())),
            ipad_screen_mode,
            ipad_mirror_screen: Mutex::new(eff_ipad_mirror_screen),
            web_screen_mode,
            web_mirror_screen: Mutex::new(eff_web_mirror_screen),
            web_follow_ipad_session_id: Arc::new(AtomicU64::new(0)),
            web_controller_id: Arc::new(AtomicU64::new(0)),
            web_controller_mouse_down: Arc::new(Mutex::new(None)),
            last_sas_sent: Mutex::new(None),
            web_source_epoch: Arc::new(AtomicU64::new(1)),
            lock_action_ipad: Mutex::new(eff_lock_ipad),
            lock_action_web: Mutex::new(eff_lock_web),
            lock_delay_secs: AtomicU64::new(eff_lock_delay),
            auto_lock_on_disconnect_secs: Arc::new(AtomicU64::new(eff_auto_lock_disconnect)),
            auto_lock_deadline: Arc::new(Mutex::new(None)),
            port_idle_close_secs: AtomicU64::new(eff_port_idle_close),
            wifi_send_timeout_secs: Arc::new(AtomicU64::new(eff_wifi_send_timeout)),
            power_policy: Mutex::new(eff_power_policy),
            last_observed_power_source: Mutex::new(init_power_source),
            last_power_status: Mutex::new(init_power_status),
            power_policy_last_action: Mutex::new(None),
            power_policy_last_transition_unix: AtomicU64::new(0),
            trust_ttl_hours: AtomicU64::new(eff_trust_ttl_hours),
            trust_cleanup_mins: AtomicU64::new(eff_trust_cleanup_mins),
            admin_cookie_ttl_hours: AtomicU64::new(eff_admin_cookie_ttl_hours),
            tls_allow_http,
            host_lock_mutex: Mutex::new(()),
            lock_apply_mutex: Mutex::new(()),
            lock_state_epoch: AtomicU64::new(1),
            host_screen_locked: Arc::new(AtomicBool::new(false)),
            host_locked_since: Mutex::new(None),
            host_lock_enforced: AtomicBool::new(false),
            host_lock_paused_ipad: Arc::new(AtomicBool::new(false)),
            host_lock_paused_web: Arc::new(AtomicBool::new(false)),
            web_lock_disconnecting: Arc::new(AtomicBool::new(false)),
            web_mode_lock: Mutex::new(()),
            last_global_activity: Arc::new(Mutex::new(Instant::now())),
            last_wifi_activity: Arc::new(Mutex::new(std::time::SystemTime::now())),
            last_web_activity: Arc::new(Mutex::new(std::time::SystemTime::now())),
            activity_signal,
            wake_grace_until: Mutex::new(None),
            confirm_lock: Mutex::new(()),
            tty_prompt_tx: Arc::new(Mutex::new(None)),
            tty_reader_started: AtomicBool::new(false),
            cached_shareable_windows: Mutex::new(None),
        };
        if !init_virtual_displays.is_empty() {
            reg.restore_virtual_displays_from_config(&init_virtual_displays);
        }
        if migrated_or_new {
            reg.persist_current_settings();
        }
        if !reg.is_config_corrupt() {
            let _ = reg.refresh_trusted_devices(None);
        }
        reg
    }

    pub fn config_path(&self) -> Option<&std::path::Path> {
        self.config_path.as_deref()
    }

    pub fn input_stats(&self) -> InputStatsSnapshot {
        InputStatsSnapshot {
            received: self.input_counters.received.load(Ordering::Relaxed),
            injected: self.input_counters.injected.load(Ordering::Relaxed),
            dropped_view_only: self
                .input_counters
                .dropped_view_only
                .load(Ordering::Relaxed),
            dropped_locked: self.input_counters.dropped_locked.load(Ordering::Relaxed),
            dropped_no_permission: self
                .input_counters
                .dropped_no_permission
                .load(Ordering::Relaxed),
            decode_errors: self.input_counters.decode_errors.load(Ordering::Relaxed),
            gestures_triggered: self
                .input_counters
                .gestures_triggered
                .load(Ordering::Relaxed),
        }
    }

    pub fn last_gesture(&self) -> Option<LastGestureSnapshot> {
        self.last_gesture.lock().unwrap().clone()
    }

    pub fn last_capture_error(&self) -> Option<CaptureErrorNotice> {
        self.last_capture_error.lock().unwrap().clone()
    }

    pub fn clear_capture_error(&self) {
        *self.last_capture_error.lock().unwrap() = None;
    }

    pub(super) fn record_capture_error(&self, source: &str, err: &anyhow::Error) {
        let msg = format!("{err:#}");
        let caps = self.backend.capabilities();
        let is_perm_denied = (caps.screen_recording_permission_required
            && !caps.screen_recording_granted)
            || msg.contains("屏幕录制权限")
            || msg.contains("Screen Recording permission");
        Self::record_capture_error_raw(&self.last_capture_error, source, msg, is_perm_denied);
    }

    pub(super) fn record_capture_error_raw(
        slot: &Arc<Mutex<Option<CaptureErrorNotice>>>,
        source: &str,
        msg: String,
        is_perm_denied: bool,
    ) {
        let code = if is_perm_denied {
            "screen_recording_denied"
        } else {
            "capture_failed"
        };
        let ts_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut g) = slot.lock() {
            *g = Some(CaptureErrorNotice {
                code: code.to_string(),
                source: source.to_string(),
                message: msg,
                ts_unix,
            });
        }
    }

    pub fn request_os_permission(&self, kind: &str) -> anyhow::Result<String> {
        match kind {
            "recheck" => {
                self.backend.recheck_permissions();
                let caps = self.backend.capabilities();
                if caps.screen_recording_granted {
                    let mut g = self.last_capture_error.lock().unwrap();
                    if g.as_ref().is_some_and(|e| e.code == "screen_recording_denied") {
                        *g = None;
                    }
                }
                if caps.screen_recording_permission_required && !caps.screen_recording_granted {
                    Ok("检测到屏幕录制权限仍未生效：若刚刚勾选，请先重启 idis 进程再试。".to_string())
                } else if caps.accessibility_permission_required
                    && !caps.accessibility_granted
                    && self.is_input_allowed()
                {
                    Ok("屏幕录制权限正常；辅助功能权限尚未生效。".to_string())
                } else {
                    Ok("系统权限检测通过。".to_string())
                }
            }
            "dismiss_capture_error" => {
                self.clear_capture_error();
                Ok("已关闭错误提示。".to_string())
            }
            other => {
                let msg = self.backend.request_permission(other)?;
                let caps = self.backend.capabilities();
                if caps.screen_recording_granted {
                    let mut g = self.last_capture_error.lock().unwrap();
                    if g.as_ref().is_some_and(|e| e.code == "screen_recording_denied") {
                        *g = None;
                    }
                }
                Ok(msg)
            }
        }
    }

    pub fn is_config_corrupt(&self) -> bool {
        self.config_read_only_corrupt.load(Ordering::Acquire)
    }

    pub fn config_parse_error(&self) -> Option<String> {
        self.config_parse_error.lock().unwrap().clone()
    }

    /// Read the verbatim disk config file contents (used to help the user repair corrupt YAML
    /// in Web Admin without overwriting their original file with an empty fallback template).
    pub fn read_raw_config_file(&self) -> Option<String> {
        let path = self.config_path.as_deref()?;
        std::fs::read_to_string(path).ok()
    }

    /// Structured platform capability matrix for Web Admin feature disclosure & diagnostic bundles.
    pub fn capabilities(&self) -> PlatformCapabilities {
        self.backend.capabilities()
    }

    /// Current monotonic Web video source epoch (bumped on every mode switch, owner failover,
    /// standalone capture start/stop, or lock pause).
    pub fn web_source_epoch(&self) -> u64 {
        self.web_source_epoch.load(Ordering::Acquire)
    }

    pub(super) fn bump_web_source_epoch(&self) -> u64 {
        self.web_source_epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Return the latest cached IDR frame for the currently active Web stream source ONLY if its
    /// recorded `source_epoch` still matches `web_source_epoch()` (prevents dead-iPad or pre-lock
    /// cached frames from being re-stamped into `SharedWebMuxer` under a newer epoch; Iter-7 P1-B1).
    pub fn cached_web_idr_frame(&self) -> Option<(&'static str, u64, u32, Arc<EncodedFrame>)> {
        if self.is_host_lock_paused_web() || self.is_web_lock_disconnect_blocking() {
            return None;
        }
        let source = self.current_web_stream_source();
        let cur_epoch = self.web_source_epoch();
        let vs = self.video_settings();
        if matches!(source, "standalone" | "main") {
            let (ep, f) = self
                .last_standalone_web_frame
                .lock()
                .ok()
                .and_then(|g| g.clone())?;
            if ep != cur_epoch {
                return None;
            }
            Some((source, ep, vs.web_fps.max(1), f))
        } else if source == "ipad" {
            let (ep, f) = self.last_ipad_web_frame.lock().ok().and_then(|g| g.clone())?;
            if ep != cur_epoch {
                return None;
            }
            Some(("ipad", ep, vs.fps.max(1), f))
        } else {
            None
        }
    }

    pub fn is_auto_accept(&self) -> bool {
        self.config.auto_accept
    }

    pub fn is_p2p_relay_enabled(&self) -> bool {
        self.p2p_relay_enabled.load(Ordering::Acquire)
    }

    pub fn set_p2p_relay_enabled(&self, enabled: bool) {
        let lp_p2p_disabled = self.is_low_power_p2p_disabled();
        let eff = if lp_p2p_disabled { false } else { enabled };
        let prev = self.p2p_relay_enabled.swap(eff, Ordering::AcqRel);
        if lp_p2p_disabled {
            // Keep runtime P2P disabled while low_power disables P2P, but update persisted baseline
            // and low_power_snapshot so explicit user edits/resets survive exiting low_power (Iter-7 P2-C2).
            if let Ok(mut snap) = self.low_power_snapshot.lock() {
                if let Some(ref mut s) = *snap {
                    s.p2p_relay_enabled = enabled;
                }
            }
            self.persist_config_patch(|c| c.p2p_relay_enabled = enabled);
        } else if prev != eff {
            self.persist_config_patch(|c| c.p2p_relay_enabled = eff);
        }
    }

    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    pub fn backend(&self) -> Arc<dyn DisplayBackend> {
        self.backend.clone()
    }

    pub fn port_idle_close_secs(&self) -> u64 {
        self.port_idle_close_secs.load(Ordering::Acquire)
    }

    pub fn set_port_idle_close_secs(&self, secs: u64) {
        let clamped = secs.min(86_400);
        let prev = self.port_idle_close_secs.swap(clamped, Ordering::AcqRel);
        if prev != clamped {
            info!("External port idle auto-close updated: {prev}s -> {clamped}s");
            self.persist_config_patch(|c| c.port_idle_close_secs = clamped);
        }
        self.notify_lifecycle_wakeup();
    }

    pub fn wifi_send_timeout_secs(&self) -> u64 {
        self.wifi_send_timeout_secs.load(Ordering::Acquire).clamp(
            crate::user_config::MIN_WIFI_SEND_TIMEOUT_SECS,
            crate::user_config::MAX_WIFI_SEND_TIMEOUT_SECS,
        )
    }

    pub fn wifi_send_timeout_atomic(&self) -> Arc<AtomicU64> {
        self.wifi_send_timeout_secs.clone()
    }

    pub fn set_wifi_send_timeout_secs(&self, secs: u64) {
        let clamped = secs.clamp(
            crate::user_config::MIN_WIFI_SEND_TIMEOUT_SECS,
            crate::user_config::MAX_WIFI_SEND_TIMEOUT_SECS,
        );
        let prev = self.wifi_send_timeout_secs.swap(clamped, Ordering::AcqRel);
        if prev != clamped {
            info!("Wi-Fi video send timeout updated: {prev}s -> {clamped}s");
            self.persist_config_patch(|c| c.wifi_send_timeout_secs = clamped);
        }
    }

    pub fn power_policy(&self) -> crate::user_config::PowerPolicyConfig {
        self.power_policy.lock().unwrap().clone()
    }

    pub fn set_power_policy(&self, policy: crate::user_config::PowerPolicyConfig) {
        let changed = {
            let mut guard = self.power_policy.lock().unwrap();
            if *guard != policy {
                *guard = policy.clone();
                true
            } else {
                false
            }
        };
        if changed {
            info!(
                "Power policy updated: enabled={}, toggle_ipad_wifi={}, toggle_web_sharing={}",
                policy.enabled, policy.toggle_ipad_wifi, policy.toggle_web_sharing
            );
            // Seed current observed power source when enabling so we only act on real future
            // plug/unplug transitions rather than firing retroactively on stale state.
            let cur = self.backend.power_status();
            *self.last_power_status.lock().unwrap() = cur;
            if cur.source != crate::platform::PowerSourceKind::Unknown {
                *self.last_observed_power_source.lock().unwrap() = Some(cur.source);
            }
            self.persist_config_patch(|c| c.power_policy = policy);
            self.notify_lifecycle_wakeup();
        }
    }

    pub fn set_power_wifi_toggle_handler(&self, handler: PowerPortToggleHandler) {
        *self.power_wifi_toggle_handler.lock().unwrap() = Some(handler);
    }

    pub fn set_power_web_toggle_handler(&self, handler: PowerPortToggleHandler) {
        *self.power_web_toggle_handler.lock().unwrap() = Some(handler);
    }

    /// Refresh and return live host power status plus the latest power-policy transition summary.
    pub fn power_policy_snapshot(&self) -> PowerPolicyRuntimeSnapshot {
        let cur = self.backend.power_status();
        *self.last_power_status.lock().unwrap() = cur;
        let ts = self
            .power_policy_last_transition_unix
            .load(Ordering::Acquire);
        PowerPolicyRuntimeSnapshot {
            supported: cur.supported,
            has_battery: cur.has_battery,
            source: cur.source,
            is_charging: cur.is_charging,
            battery_percent: cur.battery_percent,
            last_action: self.power_policy_last_action.lock().unwrap().clone(),
            last_transition_unix: (ts > 0).then_some(ts),
        }
    }

    pub fn is_power_events_active(&self) -> bool {
        self.power_events_active.load(Ordering::Acquire)
    }

    /// Poll host AC/battery power source and apply edge-triggered actions on transitions:
    /// - `AcPower -> Battery` (unplugged): close enabled iPad Wi-Fi / Web sharing ports and/or enable runtime low-power mode.
    /// - `Battery -> AcPower` (charging / plugged in): open enabled iPad Wi-Fi / Web sharing ports and/or exit auto-enabled low-power mode.
    ///
    /// Never overrides manual user port or low-power toggles while the power source stays unchanged.
    pub fn tick_power_policy(&self) -> Option<String> {
        use crate::platform::PowerSourceKind;

        let cur = self.backend.power_status();
        *self.last_power_status.lock().unwrap() = cur;
        if cur.source == PowerSourceKind::Unknown {
            return None;
        }
        let transition = {
            let mut obs = self.last_observed_power_source.lock().unwrap();
            match *obs {
                None => {
                    *obs = Some(cur.source);
                    None
                }
                Some(prev) if prev == cur.source => None,
                Some(prev) => {
                    *obs = Some(cur.source);
                    Some((prev, cur.source))
                }
            }
        };
        let (prev, next) = transition?;
        let policy = self.power_policy();
        if !policy.enabled || !policy.has_any_action() {
            return None;
        }

        let invoke_wifi = |open: bool| -> bool {
            let cb = self
                .power_wifi_toggle_handler
                .lock()
                .ok()
                .and_then(|g| g.clone());
            cb.is_some_and(|f| f(open))
        };
        let invoke_web = |open: bool| -> bool {
            let cb = self
                .power_web_toggle_handler
                .lock()
                .ok()
                .and_then(|g| g.clone());
            cb.is_some_and(|f| f(open))
        };

        let summary = match (prev, next) {
            (PowerSourceKind::AcPower, PowerSourceKind::Battery) => {
                let ipad_closed = if policy.toggle_ipad_wifi {
                    invoke_wifi(false)
                } else {
                    false
                };
                let web_closed = if policy.toggle_web_sharing {
                    invoke_web(false)
                } else {
                    false
                };
                let lp_enabled = if policy.auto_low_power && !self.is_low_power() {
                    self.power_policy_activated_low_power
                        .store(true, Ordering::Release);
                    self.set_low_power_runtime(true);
                    true
                } else {
                    false
                };
                if !ipad_closed && !web_closed && !lp_enabled {
                    return None;
                }
                if ipad_closed || web_closed {
                    crate::log_events::emit(
                        crate::log_events::LogEvent::PowerPolicyUnpluggedPortsClosed {
                            ipad_wifi: crate::log_events::Public(ipad_closed),
                            web_sharing: crate::log_events::Public(web_closed),
                        },
                    );
                }
                let mut actions = Vec::new();
                let mut ports = Vec::new();
                if ipad_closed {
                    ports.push("iPad Wi-Fi");
                }
                if web_closed {
                    ports.push("网页分享");
                }
                if !ports.is_empty() {
                    actions.push(format!("关闭 {} 端口", ports.join("、")));
                }
                if lp_enabled {
                    actions.push("开启省电模式".to_string());
                }
                format!("拔掉电源：已自动{}", actions.join("并"))
            }
            (PowerSourceKind::Battery, PowerSourceKind::AcPower) => {
                let lp_restored = if policy.auto_low_power
                    && self
                        .power_policy_activated_low_power
                        .swap(false, Ordering::AcqRel)
                    && self.is_low_power()
                {
                    self.set_low_power_runtime(false);
                    true
                } else {
                    false
                };
                let ipad_opened = if policy.toggle_ipad_wifi {
                    invoke_wifi(true)
                } else {
                    false
                };
                let web_opened = if policy.toggle_web_sharing {
                    invoke_web(true)
                } else {
                    false
                };
                if !ipad_opened && !web_opened && !lp_restored {
                    return None;
                }
                if ipad_opened || web_opened {
                    crate::log_events::emit(
                        crate::log_events::LogEvent::PowerPolicyChargingPortsOpened {
                            ipad_wifi: crate::log_events::Public(ipad_opened),
                            web_sharing: crate::log_events::Public(web_opened),
                        },
                    );
                }
                let mut actions = Vec::new();
                let mut ports = Vec::new();
                if ipad_opened {
                    ports.push("iPad Wi-Fi");
                }
                if web_opened {
                    ports.push("网页分享");
                }
                if !ports.is_empty() {
                    actions.push(format!("打开 {} 端口", ports.join("、")));
                }
                if lp_restored {
                    actions.push("恢复标准模式".to_string());
                }
                format!("开始充电：已自动{}", actions.join("并"))
            }
            _ => return None,
        };

        *self.power_policy_last_action.lock().unwrap() = Some(summary.clone());
        self.power_policy_last_transition_unix
            .store(unix_now_secs(), Ordering::Release);
        self.notify_lifecycle_wakeup();
        Some(summary)
    }

    pub fn trust_ttl_hours(&self) -> u64 {
        self.trust_ttl_hours.load(Ordering::Acquire)
    }

    pub fn trust_ttl_secs(&self) -> u64 {
        self.trust_ttl_hours().saturating_mul(3600)
    }

    pub fn set_trust_ttl_hours(&self, hours: u64) {
        let clamped = hours.min(8_760);
        let prev = self.trust_ttl_hours.swap(clamped, Ordering::AcqRel);
        if prev != clamped {
            info!("Global trusted-device TTL updated: {prev}h -> {clamped}h");
            self.persist_config_patch(|c| c.trust_ttl_hours = clamped);
            if clamped > 0 {
                let _ = self.refresh_trusted_devices(None);
            }
        }
        self.notify_lifecycle_wakeup();
    }

    pub fn trust_cleanup_mins(&self) -> u64 {
        self.trust_cleanup_mins.load(Ordering::Acquire)
    }

    pub fn set_trust_cleanup_mins(&self, mins: u64) {
        let clamped = mins.min(10_080);
        let prev = self.trust_cleanup_mins.swap(clamped, Ordering::AcqRel);
        if prev != clamped {
            info!("Trusted-device periodic check interval updated: {prev}m -> {clamped}m");
            self.persist_config_patch(|c| c.trust_cleanup_mins = clamped);
        }
        self.notify_lifecycle_wakeup();
    }

    pub fn admin_cookie_ttl_hours(&self) -> u64 {
        self.admin_cookie_ttl_hours.load(Ordering::Acquire)
    }

    pub fn admin_cookie_ttl_secs(&self) -> u64 {
        self.admin_cookie_ttl_hours().saturating_mul(3600)
    }

    pub fn set_admin_cookie_ttl_hours(&self, hours: u64) {
        let clamped = hours.clamp(
            crate::user_config::MIN_ADMIN_COOKIE_TTL_HOURS,
            crate::user_config::MAX_ADMIN_COOKIE_TTL_HOURS,
        );
        let prev = self.admin_cookie_ttl_hours.swap(clamped, Ordering::AcqRel);
        if prev != clamped {
            info!("Admin login cookie TTL updated: {prev}h -> {clamped}h");
            self.persist_config_patch(|c| c.admin_cookie_ttl_hours = clamped);
        }
    }

    pub fn is_tls_allow_http(&self) -> bool {
        self.tls_allow_http.load(Ordering::Acquire)
    }

    pub fn set_tls_allow_http(&self, allow: bool) {
        let prev = self.tls_allow_http.swap(allow, Ordering::AcqRel);
        if prev != allow {
            info!("TLS Admin plain-HTTP fallback updated: {prev} -> {allow}");
            self.persist_config_patch(|c| c.tls_allow_http = allow);
        }
    }

    fn connected_client_fingerprints(&self) -> Vec<String> {
        let mut fps = Vec::new();
        if let Ok(map) = self.sessions.lock() {
            for s in map.values() {
                if s.authorized {
                    if let Some(ref fp) = s.fingerprint {
                        fps.push(fp.clone());
                    }
                }
            }
        }
        if let Ok(subs) = self.web_subscribers.lock() {
            for s in subs.iter() {
                if let Some(ref fp) = s.fingerprint {
                    fps.push(fp.clone());
                }
            }
        }
        fps
    }

    /// Unified trusted-device lifecycle update (triggered on startup, new connection, or periodic check):
    /// renews currently connected clients & valid connecting client back to global `trust_ttl_hours`,
    /// and prunes any offline expired devices. Returns `(connecting_is_trusted, pruned_count)`.
    pub fn refresh_trusted_devices(&self, connecting_fp: Option<&str>) -> (bool, usize) {
        if self.is_config_corrupt() {
            return (self.trust_store.is_trusted(connecting_fp), 0);
        }
        let connected = self.connected_client_fingerprints();
        self.trust_store
            .refresh_trusted_devices(&connected, connecting_fp, self.trust_ttl_secs())
    }

    pub fn record_wifi_activity(&self) {
        if let Ok(mut ts) = self.last_wifi_activity.lock() {
            *ts = std::time::SystemTime::now();
        }
    }

    pub fn last_wifi_activity(&self) -> std::time::SystemTime {
        *self.last_wifi_activity.lock().unwrap()
    }

    pub fn record_web_activity(&self) {
        if let Ok(mut ts) = self.last_web_activity.lock() {
            *ts = std::time::SystemTime::now();
        }
    }

    pub fn last_web_activity(&self) -> std::time::SystemTime {
        *self.last_web_activity.lock().unwrap()
    }

    #[cfg(test)]
    pub(crate) fn set_port_activity_for_test(
        &self,
        wifi_ts: std::time::SystemTime,
        web_ts: std::time::SystemTime,
    ) {
        *self.last_wifi_activity.lock().unwrap() = wifi_ts;
        *self.last_web_activity.lock().unwrap() = web_ts;
    }

    pub fn host_info(&self) -> HostSystemInfo {
        self.backend.host_system_info(&self.config.host_name)
    }

    pub fn trust_store(&self) -> Arc<TrustStore> {
        self.trust_store.clone()
    }

    /// Install a custom confirmation callback (primarily for tests or Web/GUI wrappers).
    pub fn set_confirm_handler(&self, handler: ConfirmHandler) {
        *self.confirm_handler.lock().unwrap() = Some(handler);
    }

    /// Install a hook invoked whenever a session is torn down/replaced so pending UI approvals
    /// for dead sessions are cancelled immediately instead of lingering for 60s.
    pub fn set_cancel_pending_handler(&self, handler: CancelPendingHandler) {
        *self.cancel_pending_handler.lock().unwrap() = Some(handler);
    }

    /// Install a hook invoked whenever the effective `max_web_viewers` limit changes
    /// (including low-power clamping, presets, YAML reload, and admin settings updates)
    /// so the dedicated external Web Viewer listener can open/close dynamically.
    pub fn set_web_viewer_limit_handler(&self, handler: WebViewerLimitHandler) {
        *self.web_viewer_limit_handler.lock().unwrap() = Some(handler);
    }

    /// Install a hook invoked by the iPad `close_web_sharing` edge gesture to disable the Web
    /// viewer passcode, disconnect active Web viewers, and immediately close the viewer port.
    pub fn set_close_web_sharing_handler(&self, handler: CloseWebSharingHandler) {
        *self.close_web_sharing_handler.lock().unwrap() = Some(handler);
    }

    fn notify_cancel_pending(&self, session_id: Option<u64>, addr: Option<&str>) {
        let cb = self.cancel_pending_handler.lock().ok().and_then(|g| g.clone());
        if let Some(f) = cb {
            f(session_id, addr);
        }
    }

    pub(crate) fn notify_web_viewer_limit_changed(&self, max_viewers: usize) {
        let cb = self.web_viewer_limit_handler.lock().ok().and_then(|g| g.clone());
        if let Some(f) = cb {
            f(max_viewers);
        }
    }

    pub(super) fn trigger_close_web_sharing(&self) -> bool {
        let cb = self
            .close_web_sharing_handler
            .lock()
            .ok()
            .and_then(|g| g.clone());
        if let Some(f) = cb {
            f()
        } else {
            false
        }
    }

    pub fn screen_label_epoch(&self) -> u64 {
        self.screen_label_epoch.load(Ordering::Acquire)
    }

    pub(super) fn bump_screen_label_epoch(&self) {
        self.screen_label_epoch.fetch_add(1, Ordering::AcqRel);
    }
}

pub(super) fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Drop for SessionRegistry {
    fn drop(&mut self) {
        let _ = self.stop_auto_screenshot("shutdown");
        self.admin_clear_annotations(None);
        self.backend.set_global_hotkeys(&[]);
        self.backend.clear_all_screen_annotations();
        self.shutdown_all_virtual_displays();
    }
}
