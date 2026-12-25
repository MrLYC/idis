pub mod annotation;
mod auto_screenshot;
mod cluster_ops;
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
pub use web_screen::{
    is_window_target_screen, normalize_target_screen_id, window_matches_mask_group, ScreenTarget,
    WindowMaskUpdate, WindowMaskUpdateResult,
};
pub(crate) use web_screen::mask_peer_addr_for_hud;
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
use std::collections::{HashMap, HashSet};
use window_routing::StandaloneVirtualDisplayEntry;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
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
pub type WifiPortToggleHandler =
    Arc<dyn Fn() -> std::result::Result<Option<u16>, String> + Send + Sync>;

/// Kind of the head pending approval surfaced to the host HUD and global-hotkey dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingApprovalKind {
    /// Untrusted iPad connecting over USB.
    IpadUsb,
    /// Untrusted iPad connecting over Wi-Fi.
    IpadWifi,
    /// Untrusted Web viewer requesting watch access.
    WebViewer,
}

impl PendingApprovalKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::IpadUsb => "iPad 连接申请（USB）",
            Self::IpadWifi => "iPad 连接申请（Wi-Fi）",
            Self::WebViewer => "网页观众接入申请",
        }
    }
}

/// Masked, HUD-safe snapshot of the head pending approval. Raw peer addresses/fingerprints
/// are never included: the provider must pre-mask (`a.b.*.*` / `<redacted>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApprovalHeadView {
    pub kind: PendingApprovalKind,
    pub name: String,
    pub masked_addr: String,
}

/// Provider installed by the Web layer (weak hook) returning the current head pending approval.
pub type PendingApprovalHeadProvider =
    Arc<dyn Fn() -> Option<PendingApprovalHeadView> + Send + Sync>;
/// Resolver installed by the Web layer (weak hook) that resolves the head pending approval
/// with the given decision; returns `true` when a slot was actually resolved.
pub type PendingApprovalHeadResolver = Arc<dyn Fn(ConfirmDecision) -> bool + Send + Sync>;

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
    pub annotation_strokes: usize,
}

/// Serializable snapshot of an active browser WebSocket viewer.
#[derive(Debug, Clone, Serialize)]
pub struct WebViewerSnapshot {
    pub id: u64,
    pub peer: String,
    pub fingerprint: Option<String>,
    pub label: Option<String>,
    pub annotation_color: String,
    pub annotation_strokes: usize,
    pub connected_secs: u64,
    pub connected_at_unix: u64,
    pub target_screen: Option<String>,
    pub screen_label: String,
    pub can_control: bool,
    pub can_annotate: bool,
    pub annotation_requested: bool,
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

/// Result of quick-opening Web sharing for the host main-screen QR HUD hotkey.
#[derive(Debug, Clone)]
pub struct QuickWebQrInfo {
    pub qr_url: String,
    pub display_url: String,
    pub token: String,
    pub opened_now: bool,
    pub exited_low_power: bool,
}

pub type QuickOpenWebQrHandler =
    Arc<dyn Fn() -> std::result::Result<QuickWebQrInfo, String> + Send + Sync>;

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

#[derive(Debug, Clone, Serialize)]
pub struct ClickRipple {
    pub x: f32,
    pub y: f32,
    pub color: String,
    pub ts_ms: u64,
}

#[derive(Debug, Clone)]
pub(super) struct HostHudOsdState {
    pub display_id: u32,
    pub text: String,
    pub kind: String,
    pub expires_ms: u64,
}

#[derive(Debug, Clone)]
pub(super) struct HostHudIdentifyState {
    pub expires_ms: u64,
    pub items: Vec<(u32, usize, String, String)>,
}

#[derive(Debug, Clone)]
pub(super) struct HostHudStatusCardState {
    pub display_id: u32,
    pub title: String,
    pub lines: Vec<String>,
    pub ts_ms: u64,
    pub duration_ms: u64,
}

/// Compact main-display card shown while untrusted connections await admin approval.
/// Unlike other transient cards it is re-stamped on every queue change and cleared
/// explicitly as soon as the pending queue drains, so `IDHostHudPanel` closes/destroys
/// completely when idle instead of lingering.
#[derive(Debug, Clone)]
pub(super) struct HostHudPendingApprovalCardState {
    pub title: String,
    pub lines: Vec<String>,
    pub ts_ms: u64,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub(super) struct HostHudSecurityAlertState {
    pub title: String,
    pub lines: Vec<String>,
    pub attempt_count: u64,
    pub ban_secs: u64,
    pub banned_ip_count: usize,
    pub ts_ms: u64,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub(super) struct HostHudQrCardState {
    pub display_id: u32,
    pub title: String,
    pub subtitle: String,
    pub url: String,
    pub token: String,
    pub size: usize,
    pub modules: String,
    pub ts_ms: u64,
    pub duration_ms: u64,
}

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
    pending_approval_head_provider: Mutex<Option<PendingApprovalHeadProvider>>,
    pending_approval_head_resolver: Mutex<Option<PendingApprovalHeadResolver>>,
    host_hud_pending_approval: Mutex<Option<HostHudPendingApprovalCardState>>,
    web_viewer_limit_handler: Mutex<Option<WebViewerLimitHandler>>,
    close_web_sharing_handler: Mutex<Option<CloseWebSharingHandler>>,
    power_wifi_toggle_handler: Mutex<Option<PowerPortToggleHandler>>,
    power_web_toggle_handler: Mutex<Option<PowerPortToggleHandler>>,
    wifi_port_toggle_handler: Mutex<Option<WifiPortToggleHandler>>,
    quick_open_web_qr_handler: Mutex<Option<QuickOpenWebQrHandler>>,
    allow_input: AtomicBool,
    allow_annotations: Arc<AtomicBool>,
    annotation_require_approval: AtomicBool,
    web_control_toggle_hotkey: Mutex<String>,
    exit_annotation_hotkey: Arc<Mutex<String>>,
    hotkey_record_cancel_key: Mutex<String>,
    viewer_annotation_grants: Mutex<HashSet<u64>>,
    viewer_annotation_requests: Mutex<HashSet<u64>>,
    annotations: Arc<Mutex<annotation::AnnotationStore>>,
    annotation_version: Arc<AtomicU64>,
    host_draw_lock_epoch: Arc<AtomicU64>,
    host_annot_weak_reg: Arc<Mutex<Option<Weak<SessionRegistry>>>>,
    global_hotkeys: Mutex<Vec<crate::user_config::GlobalHotkeyEntry>>,
    global_hotkey_failures: Mutex<Vec<String>>,
    last_hotkey: Mutex<Option<annotation::LastHotkeySnapshot>>,
    host_hud: Arc<Mutex<crate::user_config::HostHudConfig>>,
    privacy_blur_enabled: Arc<AtomicBool>,
    privacy_blurred_windows: Arc<Mutex<HashSet<u32>>>,
    window_mask_label: Arc<Mutex<String>>,
    window_mask_style: Arc<Mutex<String>>,
    window_mask_color: Arc<Mutex<String>>,
    window_mask_groups: Arc<Mutex<Vec<crate::user_config::WindowMaskGroup>>>,
    window_mask_overlay_warned: AtomicBool,
    click_ripples: Arc<Mutex<HashMap<String, Vec<ClickRipple>>>>,
    host_hud_osd: Arc<Mutex<Option<HostHudOsdState>>>,
    host_hud_identify: Mutex<Option<HostHudIdentifyState>>,
    host_hud_status_card: Mutex<Option<HostHudStatusCardState>>,
    host_hud_security_alert: Mutex<Option<HostHudSecurityAlertState>>,
    host_hud_qr_card: Mutex<Option<HostHudQrCardState>>,
    banned_ip_count_provider: Mutex<Option<Arc<dyn Fn() -> usize + Send + Sync>>>,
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
    /// Test-only override for the macOS codesign/TCC-stability probe consumed by the
    /// self-check diagnostics (Linux CI cannot run `security dump-trust-settings`).
    codesign_status_override: Mutex<Option<crate::macos_codesign::MacosCodesignStatus>>,
    sessions: Arc<Mutex<HashMap<String, ClientSession>>>,
    web_subscribers: Arc<Mutex<Vec<WebSubscriberEntry>>>,
    sidecar_tap_sync_lock: Arc<Mutex<bool>>,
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
    dynamic_port_range: Mutex<(u16, u16)>,
    wifi_send_timeout_secs: Arc<AtomicU64>,
    power_policy: Mutex<crate::user_config::PowerPolicyConfig>,
    last_observed_power_source: Mutex<Option<crate::platform::PowerSourceKind>>,
    last_power_status: Mutex<crate::platform::HostPowerStatus>,
    power_policy_last_action: Mutex<Option<String>>,
    power_policy_last_transition_unix: AtomicU64,
    trust_ttl_hours: AtomicU64,
    trust_cleanup_mins: AtomicU64,
    admin_cookie_ttl_hours: AtomicU64,
    auth_fail_cooldown_secs: AtomicU64,
    auth_fail_max_attempts: AtomicU64,
    tls_allow_http: AtomicBool,
    host_lock_mutex: Mutex<()>,
    lock_apply_mutex: Mutex<()>,
    lock_state_epoch: Arc<AtomicU64>,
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
    last_system_wake_at: Mutex<Option<Instant>>,
    confirm_lock: Mutex<()>,
    tty_prompt_tx: Arc<Mutex<Option<std::sync::mpsc::Sender<String>>>>,
    tty_reader_started: AtomicBool,
    cached_shareable_windows: Mutex<Option<(Instant, Vec<crate::platform::ShareableWindowInfo>)>>,
    cluster: Arc<crate::cluster::ClusterManager>,
}

struct LoadedUserConfig {
    yaml: Option<UserConfigFile>,
    migrated_or_new: bool,
    corrupt: bool,
    parse_error: Option<String>,
}

struct ResolvedControlAndLimits {
    low_power: bool,
    allow_input: bool,
    client_cursor: bool,
    sidecar_touch: bool,
    web_client_cursor: bool,
    web_require_approval: bool,
    tls_allow_http: bool,
    low_power_policy: crate::user_config::LowPowerConfig,
    p2p_relay_enabled: bool,
    max_extended_screens: usize,
    max_web_viewers: usize,
    auto_max_in_flight: bool,
    max_in_flight: u32,
}

struct ResolvedScreenModes {
    ipad_mode: crate::config::IpadScreenMode,
    web_mode: WebScreenMode,
    ipad_mirror_screen: String,
    web_mirror_screen: String,
}

struct ResolvedPolicySettings {
    lock_action_ipad: LockAction,
    lock_action_web: LockAction,
    lock_delay_secs: u64,
    auto_lock_on_disconnect_secs: u64,
    port_idle_close_secs: u64,
    dynamic_port_range: (u16, u16),
    wifi_send_timeout_secs: u64,
    power_policy: crate::user_config::PowerPolicyConfig,
    trust_ttl_hours: u64,
    trust_cleanup_mins: u64,
    admin_cookie_ttl_hours: u64,
    auth_fail_cooldown_secs: u64,
    auth_fail_max_attempts: u64,
}

struct ResolvedPathsAndPresets {
    polling: PollingConfigSection,
    active_preset: Option<String>,
    presets: Vec<ConfigPreset>,
    gestures: EdgeGesturesConfig,
    ffmpeg_path: String,
    screenshot_dir: String,
    auto_screenshot: crate::user_config::AutoScreenshotConfig,
    virtual_displays: Vec<crate::user_config::VirtualDisplayConfig>,
    next_vd_id: u64,
    allow_annotations: bool,
    annotation_require_approval: bool,
    web_control_toggle_hotkey: String,
    exit_annotation_hotkey: String,
    hotkey_record_cancel_key: String,
    window_mask_enabled: bool,
    window_mask_label: String,
    window_mask_style: String,
    window_mask_color: String,
    window_mask_groups: Vec<crate::user_config::WindowMaskGroup>,
    global_hotkeys: Vec<crate::user_config::GlobalHotkeyEntry>,
}

fn resolve_config_path(config: &AppConfig) -> Option<PathBuf> {
    match config.config_file.as_deref().map(str::trim) {
        Some(p) if p.is_empty() || p.eq_ignore_ascii_case("none") => None,
        Some(p) => Some(PathBuf::from(p)),
        None => default_config_path(),
    }
}

fn load_existing_yaml_config(cp: &std::path::Path) -> LoadedUserConfig {
    let within_cap = std::fs::metadata(cp)
        .ok()
        .is_some_and(|m| m.len() <= crate::user_config::MAX_YAML_CONFIG_BYTES as u64);
    let had_legacy_mac_entries = within_cap
        && std::fs::read_to_string(cp).ok().is_some_and(|raw| {
            raw.lines().any(|line| {
                line.trim_start().starts_with("- mac:") || line.trim_start().starts_with("mac:")
            })
        });
    match load_yaml_file(cp) {
        Ok(y) => {
            info!(
                "Loaded config from {} ({} trusted device(s))",
                cp.display(),
                y.trusted_devices.len()
            );
            LoadedUserConfig {
                yaml: Some(y),
                migrated_or_new: had_legacy_mac_entries,
                corrupt: false,
                parse_error: None,
            }
        }
        Err(e) => {
            let err_msg = format!("{e:#}");
            let path_str = cp.display().to_string();
            crate::log_events::emit(crate::log_events::LogEvent::ConfigReadOnlyFallback {
                path: crate::log_events::Sensitive(&path_str),
                err: crate::log_events::Scrubbed(&err_msg),
            });
            LoadedUserConfig {
                yaml: None,
                migrated_or_new: false,
                corrupt: true,
                parse_error: Some(err_msg),
            }
        }
    }
}

fn apply_legacy_persisted_settings(migrated: &mut UserConfigFile, s: PersistedSettings) {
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
}

fn migrate_legacy_user_config(cp: &std::path::Path) -> LoadedUserConfig {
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
        if let Some(legacy_settings_path) = ltp.parent().map(|d| d.join("settings.json")) {
            if let Some(s) = load_persisted_settings(&legacy_settings_path) {
                apply_legacy_persisted_settings(&mut migrated, s);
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
    LoadedUserConfig {
        yaml: Some(migrated),
        migrated_or_new: true,
        corrupt: false,
        parse_error: None,
    }
}

fn load_or_migrate_user_config(config_path: Option<&PathBuf>) -> LoadedUserConfig {
    // Load unified YAML config (`~/.config/idis.yaml`), migrating legacy `trusted_devices.txt`
    // + `settings.json` automatically on first run if the YAML file does not exist yet.
    let Some(cp) = config_path else {
        return LoadedUserConfig {
            yaml: None,
            migrated_or_new: false,
            corrupt: false,
            parse_error: None,
        };
    };
    crate::user_config::sweep_stale_tmp_files(cp);
    if cp.exists() {
        load_existing_yaml_config(cp)
    } else {
        migrate_legacy_user_config(cp)
    }
}

fn yaml_to_persisted_settings(y: &UserConfigFile) -> PersistedSettings {
    PersistedSettings {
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
    }
}

fn resolve_cli_bool(
    no_val: bool,
    no_flag: &str,
    yes_val: bool,
    yes_flag: &str,
    yes_result: bool,
    fallback: bool,
) -> bool {
    if no_val || has_cli_flag(no_flag) {
        false
    } else if has_cli_flag(yes_flag) || yes_val {
        yes_result
    } else {
        fallback
    }
}

fn resolve_cli_or_saved<T: PartialEq + Copy>(
    flag: &str,
    cli_val: T,
    cli_default: T,
    saved_val: Option<T>,
    fallback: T,
) -> T {
    if has_cli_flag(flag) || cli_val != cli_default {
        cli_val
    } else {
        saved_val.unwrap_or(fallback)
    }
}

fn resolve_control_and_limits(
    config: &AppConfig,
    loaded_yaml: Option<&UserConfigFile>,
    saved: Option<&PersistedSettings>,
) -> ResolvedControlAndLimits {
    let low_power = resolve_cli_bool(
        config.no_low_power,
        "--no-low-power",
        config.low_power,
        "--low-power",
        config.low_power,
        saved.map(|s| s.low_power).unwrap_or(false),
    );
    let allow_input = resolve_cli_bool(
        config.no_allow_input,
        "--no-allow-input",
        config.allow_input,
        "--allow-input",
        config.allow_input,
        loaded_yaml.map(|y| y.allow_input).unwrap_or(false),
    );
    let client_cursor = resolve_cli_bool(
        config.no_client_cursor,
        "--no-client-cursor",
        config.client_cursor,
        "--client-cursor",
        config.client_cursor,
        loaded_yaml.map(|y| y.client_cursor).unwrap_or(false),
    );
    let sidecar_touch = resolve_cli_bool(
        config.no_sidecar_touch,
        "--no-sidecar-touch",
        config.sidecar_touch,
        "--sidecar-touch",
        true,
        loaded_yaml.map(|y| y.sidecar_touch).unwrap_or(true),
    );
    let web_client_cursor = resolve_cli_bool(
        config.no_web_client_cursor,
        "--no-web-client-cursor",
        config.web_client_cursor,
        "--web-client-cursor",
        true,
        loaded_yaml.map(|y| y.web.client_cursor).unwrap_or(true),
    );
    let web_require_approval = resolve_cli_bool(
        config.no_web_require_approval,
        "--no-web-require-approval",
        config.web_require_approval,
        "--web-require-approval",
        config.web_require_approval,
        loaded_yaml.map(|y| y.web_require_approval).unwrap_or(false),
    );
    let tls_allow_http = resolve_cli_bool(
        config.no_tls_allow_http,
        "--no-tls-allow-http",
        config.tls_allow_http,
        "--tls-allow-http",
        true,
        loaded_yaml.map(|y| y.tls_allow_http).unwrap_or(false),
    );
    let mut low_power_policy = loaded_yaml
        .map(|y| y.low_power_policy.clone())
        .unwrap_or_default();
    low_power_policy.normalize();
    let p2p_relay_enabled = if low_power && low_power_policy.disable_p2p {
        false
    } else {
        loaded_yaml.map(|y| y.p2p_relay_enabled).unwrap_or(true)
    };
    let max_extended_screens = resolve_cli_or_saved(
        "--max-extended-screens",
        config.max_extended_screens,
        2,
        saved.map(|s| s.max_extended_screens),
        config.max_extended_screens,
    );
    let max_web_viewers = if low_power && low_power_policy.pause_web_sharing {
        0
    } else {
        resolve_cli_or_saved(
            "--max-web-viewers",
            config.max_web_viewers,
            0,
            saved.map(|s| s.max_web_viewers),
            config.max_web_viewers,
        )
    };
    let (auto_max_in_flight, max_in_flight) =
        if has_cli_flag("--max-in-flight") || config.max_in_flight != MaxInFlight::Auto {
            match config.max_in_flight {
                MaxInFlight::Auto => (true, 2),
                MaxInFlight::Fixed(n) => (false, n.min(12)),
            }
        } else if let Some(s) = saved {
            (s.auto_max_in_flight, s.max_in_flight.min(12))
        } else {
            (true, 2)
        };
    ResolvedControlAndLimits {
        low_power,
        allow_input,
        client_cursor,
        sidecar_touch,
        web_client_cursor,
        web_require_approval,
        tls_allow_http,
        low_power_policy,
        p2p_relay_enabled,
        max_extended_screens,
        max_web_viewers,
        auto_max_in_flight,
        max_in_flight,
    }
}

fn resolve_screen_modes(
    config: &AppConfig,
    loaded_yaml: Option<&UserConfigFile>,
    saved: Option<&PersistedSettings>,
    backend: &dyn DisplayBackend,
) -> ResolvedScreenModes {
    let can_web_independent =
        backend.supports_virtual_display() && config.mode == crate::config::CaptureMode::Extend;
    let requested_web_mode = if let Some(m) = config.web_screen_mode {
        m
    } else if let Some(y) = loaded_yaml {
        if y.web_screen_mode == WebScreenMode::FollowIpad && y.web_independent_screen {
            WebScreenMode::Independent
        } else {
            y.web_screen_mode
        }
    } else if saved.is_some_and(|s| s.web_independent_screen) {
        WebScreenMode::Independent
    } else {
        WebScreenMode::FollowIpad
    };
    let web_mode = if requested_web_mode == WebScreenMode::Independent && !can_web_independent {
        warn!(
            "--web-screen-mode independent ignored: independent virtual display is only supported in macOS Extend mode"
        );
        WebScreenMode::FollowIpad
    } else {
        requested_web_mode
    };
    let ipad_mode = if has_cli_flag("--mode") || config.mode != crate::config::CaptureMode::Extend {
        if config.mode == crate::config::CaptureMode::Main {
            crate::config::IpadScreenMode::Main
        } else {
            crate::config::IpadScreenMode::Extend
        }
    } else {
        loaded_yaml
            .map(|y| y.ipad_screen_mode)
            .unwrap_or(crate::config::IpadScreenMode::Extend)
    };
    let ipad_mirror_screen = loaded_yaml
        .map(|y| crate::user_config::normalize_mirror_screen_id(&y.ipad.mirror_screen))
        .unwrap_or_else(|| "main".to_string());
    let web_mirror_screen = loaded_yaml
        .map(|y| crate::user_config::normalize_mirror_screen_id(&y.web.mirror_screen))
        .unwrap_or_else(|| "main".to_string());
    ResolvedScreenModes {
        ipad_mode,
        web_mode,
        ipad_mirror_screen,
        web_mirror_screen,
    }
}

fn normalize_opt_dims(raw_w: u32, raw_h: u32) -> (u32, u32) {
    if raw_w >= 320 && raw_h >= 240 {
        (raw_w.clamp(320, 3840) & !1, raw_h.clamp(240, 2160) & !1)
    } else {
        (0, 0)
    }
}

fn normalize_opt_edge(raw_edge: u32) -> u32 {
    if raw_edge >= 640 {
        raw_edge.clamp(640, WEB_MAX_PIXEL_EDGE) & !1
    } else {
        0
    }
}

fn normalize_opt_hidpi(raw: u32) -> u32 {
    if raw >= 2 { 2 } else { 1 }
}

fn resolve_ipad_initial_fps_bitrate(
    config: &AppConfig,
    saved: Option<&PersistedSettings>,
    eff_low_power: bool,
    eff_low_power_policy: &crate::user_config::LowPowerConfig,
) -> (u32, u32, QualityPreset) {
    match config.quality {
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
                saved.map(|s| s.fps).unwrap_or(config.fps)
            };
            let eff_br = if explicit_br {
                config.bitrate_mbps
            } else if eff_low_power && eff_low_power_policy.override_video {
                eff_low_power_policy.bitrate_mbps
            } else {
                saved.map(|s| s.bitrate_mbps).unwrap_or(config.bitrate_mbps)
            };
            (
                eff_fps.clamp(5, 120),
                eff_br.clamp(2, 60),
                QualityPreset::from_fps_bitrate(eff_fps, eff_br),
            )
        }
    }
}

fn resolve_initial_video_settings(
    config: &AppConfig,
    loaded_yaml: Option<&UserConfigFile>,
    saved: Option<&PersistedSettings>,
    eff_low_power: bool,
    eff_low_power_policy: &crate::user_config::LowPowerConfig,
) -> VideoSettings {
    let (init_fps, init_bitrate, init_quality) =
        resolve_ipad_initial_fps_bitrate(config, saved, eff_low_power, eff_low_power_policy);
    let raw_w = resolve_cli_or_saved("--width", config.width, 0, saved.map(|s| s.width), 0);
    let raw_h = resolve_cli_or_saved("--height", config.height, 0, saved.map(|s| s.height), 0);
    let (eff_w, eff_h) = normalize_opt_dims(raw_w, raw_h);
    let raw_hidpi = if eff_low_power && eff_low_power_policy.override_video {
        eff_low_power_policy.hidpi
    } else {
        resolve_cli_or_saved(
            "--hidpi",
            config.hidpi,
            1,
            saved.map(|s| s.hidpi),
            config.hidpi,
        )
    };
    let eff_int_scale = resolve_cli_or_saved(
        "--integer-scale",
        config.integer_scale,
        false,
        saved.map(|s| s.integer_scale),
        false,
    );
    let raw_edge = resolve_cli_or_saved(
        "--max-pixel-edge",
        config.max_pixel_edge,
        0,
        saved.map(|s| s.max_pixel_edge),
        0,
    );
    let eff_adaptive = if has_cli_flag("--no-adaptive-quality") || config.no_adaptive_quality {
        !config.no_adaptive_quality
    } else {
        saved.map(|s| s.adaptive_quality).unwrap_or(true)
    };
    let eff_abr_sensitivity = config.abr_sensitivity.unwrap_or_else(|| {
        loaded_yaml
            .map(|y| y.ipad.abr_sensitivity)
            .unwrap_or(AbrSensitivity::Balanced)
    });
    let eff_half_fps_unfocused = resolve_cli_bool(
        config.no_half_fps_unfocused,
        "--no-half-fps-unfocused",
        config.half_fps_unfocused,
        "--half-fps-unfocused",
        config.half_fps_unfocused,
        loaded_yaml
            .map(|y| y.ipad.half_fps_when_unfocused)
            .unwrap_or(false),
    );
    let raw_web_w = resolve_cli_or_saved(
        "--web-width",
        config.web_width,
        1280,
        saved.map(|s| s.web_width).filter(|&w| w == 0 || w >= 320),
        config.web_width,
    );
    let raw_web_h = resolve_cli_or_saved(
        "--web-height",
        config.web_height,
        720,
        saved.map(|s| s.web_height).filter(|&h| h == 0 || h >= 240),
        config.web_height,
    );
    let (eff_web_w, eff_web_h) = normalize_opt_dims(raw_web_w, raw_web_h);
    let eff_web_fps = resolve_cli_or_saved(
        "--web-fps",
        config.web_fps,
        30,
        saved.map(|s| s.web_fps).filter(|&f| f >= 5),
        config.web_fps,
    )
    .clamp(5, 120);
    let eff_web_br = resolve_cli_or_saved(
        "--web-bitrate-mbps",
        config.web_bitrate_mbps,
        16,
        saved.map(|s| s.web_bitrate_mbps).filter(|&b| b >= 2),
        config.web_bitrate_mbps,
    )
    .clamp(2, 60);
    let eff_web_hidpi = resolve_cli_or_saved(
        "--web-hidpi",
        config.web_hidpi,
        1,
        saved.map(|s| s.web_hidpi),
        config.web_hidpi,
    );
    let eff_web_edge = resolve_cli_or_saved(
        "--web-max-pixel-edge",
        config.web_max_pixel_edge,
        0,
        saved.map(|s| s.web_max_pixel_edge),
        0,
    );
    let norm_edge = normalize_opt_edge(raw_edge);
    let eff_max_pixel_edge = if eff_low_power && eff_low_power_policy.override_video {
        eff_low_power_policy.clamp_pixel_edge(norm_edge)
    } else {
        norm_edge
    };
    VideoSettings {
        width: eff_w,
        height: eff_h,
        fps: init_fps,
        bitrate_mbps: init_bitrate,
        hidpi: normalize_opt_hidpi(raw_hidpi),
        integer_scale: eff_int_scale,
        max_pixel_edge: eff_max_pixel_edge,
        adaptive_quality: eff_adaptive,
        abr_sensitivity: eff_abr_sensitivity,
        half_fps_when_unfocused: eff_half_fps_unfocused,
        quality: init_quality,
        web_width: eff_web_w,
        web_height: eff_web_h,
        web_fps: eff_web_fps,
        web_bitrate_mbps: eff_web_br,
        web_hidpi: normalize_opt_hidpi(eff_web_hidpi),
        web_max_pixel_edge: normalize_opt_edge(eff_web_edge),
        web_quality: QualityPreset::from_fps_bitrate(eff_web_fps, eff_web_br),
    }
}

fn resolve_lock_action(
    specific: Option<LockAction>,
    global_cli: LockAction,
    saved_action: Option<LockAction>,
) -> LockAction {
    if let Some(la) = specific {
        la
    } else if has_cli_flag("--on-lock") || global_cli != LockAction::Pause {
        global_cli
    } else {
        saved_action.unwrap_or(global_cli)
    }
}

fn resolve_policy_settings(
    config: &AppConfig,
    loaded_yaml: Option<&UserConfigFile>,
    saved: Option<&PersistedSettings>,
) -> ResolvedPolicySettings {
    let lock_action_ipad = resolve_lock_action(
        config.on_lock_ipad,
        config.on_lock,
        saved.map(|s| s.lock_action_ipad),
    );
    let lock_action_web = resolve_lock_action(
        config.on_lock_web,
        config.on_lock,
        saved.map(|s| s.lock_action_web),
    );
    let lock_delay_secs = resolve_cli_or_saved(
        "--on-lock-delay-secs",
        config.on_lock_delay_secs,
        10,
        saved.map(|s| s.lock_delay_secs),
        config.on_lock_delay_secs,
    )
    .min(3600);
    let auto_lock_on_disconnect_secs = resolve_cli_or_saved(
        "--auto-lock-on-disconnect-secs",
        config.auto_lock_on_disconnect_secs,
        0,
        loaded_yaml.map(|y| y.auto_lock_on_disconnect_secs),
        config.auto_lock_on_disconnect_secs,
    )
    .min(3600);
    let port_idle_close_secs = resolve_cli_or_saved(
        "--port-idle-close-secs",
        config.port_idle_close_secs,
        300,
        loaded_yaml.map(|y| y.port_idle_close_secs),
        config.port_idle_close_secs,
    )
    .min(86_400);
    let cli_dynamic_ports = config.dynamic_port_bounds();
    let default_dynamic_ports = (
        crate::user_config::DEFAULT_DYNAMIC_PORT_MIN,
        crate::user_config::DEFAULT_DYNAMIC_PORT_MAX,
    );
    let dynamic_port_range = resolve_cli_or_saved(
        "--dynamic-port-range",
        cli_dynamic_ports,
        default_dynamic_ports,
        loaded_yaml.map(|y| (y.dynamic_port_min, y.dynamic_port_max)),
        cli_dynamic_ports,
    );
    let dynamic_port_range =
        crate::user_config::normalize_dynamic_port_range(dynamic_port_range.0, dynamic_port_range.1)
            .unwrap_or(default_dynamic_ports);
    let wifi_send_timeout_secs = resolve_cli_or_saved(
        "--wifi-send-timeout-secs",
        config.wifi_send_timeout_secs,
        crate::user_config::DEFAULT_WIFI_SEND_TIMEOUT_SECS,
        loaded_yaml.map(|y| y.wifi_send_timeout_secs),
        config.wifi_send_timeout_secs,
    )
    .clamp(
        crate::user_config::MIN_WIFI_SEND_TIMEOUT_SECS,
        crate::user_config::MAX_WIFI_SEND_TIMEOUT_SECS,
    );
    let power_policy = loaded_yaml
        .map(|y| y.power_policy.clone())
        .unwrap_or_default();
    let trust_ttl_hours = resolve_cli_or_saved(
        "--trust-ttl-hours",
        config.trust_ttl_hours,
        crate::user_config::DEFAULT_TRUST_TTL_HOURS,
        loaded_yaml.map(|y| y.trust_ttl_hours),
        config.trust_ttl_hours,
    )
    .min(8_760);
    let trust_cleanup_mins = resolve_cli_or_saved(
        "--trust-cleanup-mins",
        config.trust_cleanup_mins,
        crate::user_config::DEFAULT_TRUST_CLEANUP_MINS,
        loaded_yaml.map(|y| y.trust_cleanup_mins),
        config.trust_cleanup_mins,
    )
    .min(10_080);
    let admin_cookie_ttl_hours = resolve_cli_or_saved(
        "--admin-cookie-ttl-hours",
        config.admin_cookie_ttl_hours,
        crate::user_config::DEFAULT_ADMIN_COOKIE_TTL_HOURS,
        loaded_yaml.map(|y| y.admin_cookie_ttl_hours),
        config.admin_cookie_ttl_hours,
    )
    .clamp(
        crate::user_config::MIN_ADMIN_COOKIE_TTL_HOURS,
        crate::user_config::MAX_ADMIN_COOKIE_TTL_HOURS,
    );
    let auth_fail_cooldown_secs = loaded_yaml
        .map(|y| y.auth_fail_cooldown_secs)
        .unwrap_or(crate::user_config::DEFAULT_AUTH_FAIL_COOLDOWN_SECS)
        .clamp(
            crate::user_config::MIN_AUTH_FAIL_COOLDOWN_SECS,
            crate::user_config::MAX_AUTH_FAIL_COOLDOWN_SECS,
        );
    let auth_fail_max_attempts = loaded_yaml
        .map(|y| y.auth_fail_max_attempts)
        .unwrap_or(crate::user_config::DEFAULT_AUTH_FAIL_MAX_ATTEMPTS)
        .clamp(
            crate::user_config::MIN_AUTH_FAIL_MAX_ATTEMPTS,
            crate::user_config::MAX_AUTH_FAIL_MAX_ATTEMPTS,
        );
    ResolvedPolicySettings {
        lock_action_ipad,
        lock_action_web,
        lock_delay_secs,
        auto_lock_on_disconnect_secs,
        port_idle_close_secs,
        dynamic_port_range,
        wifi_send_timeout_secs,
        power_policy,
        trust_ttl_hours,
        trust_cleanup_mins,
        admin_cookie_ttl_hours,
        auth_fail_cooldown_secs,
        auth_fail_max_attempts,
    }
}

fn resolve_paths_and_presets(
    config: &AppConfig,
    loaded_yaml: Option<&UserConfigFile>,
    eff_low_power: bool,
    eff_low_power_policy: &crate::user_config::LowPowerConfig,
) -> ResolvedPathsAndPresets {
    let mut polling = loaded_yaml.map(|y| y.polling.clone()).unwrap_or_default();
    if eff_low_power && eff_low_power_policy.apply_low_power_polling {
        polling = eff_low_power_policy.polling.clone();
    }
    polling.normalize();
    let active_preset = loaded_yaml.and_then(|y| y.active_preset.clone());
    let presets = loaded_yaml.map(|y| y.presets.clone()).unwrap_or_default();
    let gestures = loaded_yaml.map(|y| y.gestures.clone()).unwrap_or_default();
    let ffmpeg_path = if has_cli_flag("--ffmpeg-path")
        || (!config.ffmpeg_path.trim().is_empty() && config.ffmpeg_path.trim() != "ffmpeg")
    {
        config.ffmpeg_path.trim().to_string()
    } else {
        loaded_yaml
            .map(|y| y.ffmpeg_path.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("ffmpeg")
            .to_string()
    };
    let screenshot_dir = if let Some(ref cli_dir) = config.screenshot_dir {
        match crate::user_config::normalize_screenshot_dir(cli_dir) {
            Ok(dir) => dir,
            Err(e) => {
                warn!("Ignoring invalid --screenshot-dir {:?}: {e}", cli_dir);
                String::new()
            }
        }
    } else {
        loaded_yaml
            .map(|y| {
                if !y.screenshot_dir.is_empty() {
                    y.screenshot_dir.clone()
                } else {
                    y.gestures.screenshot_dir.clone()
                }
            })
            .unwrap_or_default()
    };
    let auto_screenshot = loaded_yaml
        .map(|y| y.auto_screenshot.clone())
        .unwrap_or_default();
    let virtual_displays = loaded_yaml
        .map(|y| y.virtual_displays.clone())
        .unwrap_or_default();
    let next_vd_id = virtual_displays
        .iter()
        .map(|v| v.id)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let allow_annotations = loaded_yaml.map(|y| y.allow_annotations).unwrap_or(true);
    let annotation_require_approval = loaded_yaml
        .map(|y| y.annotation_require_approval)
        .unwrap_or(false);
    let web_control_toggle_hotkey = loaded_yaml
        .map(|y| y.web_control_toggle_hotkey.clone())
        .unwrap_or_else(crate::user_config::default_web_control_toggle_hotkey);
    let exit_annotation_hotkey = loaded_yaml
        .map(|y| y.exit_annotation_hotkey.clone())
        .unwrap_or_else(crate::user_config::default_exit_annotation_hotkey);
    let hotkey_record_cancel_key = loaded_yaml
        .map(|y| y.hotkey_record_cancel_key.clone())
        .unwrap_or_else(crate::user_config::default_hotkey_record_cancel_key);
    let window_mask_enabled = loaded_yaml.map(|y| y.window_mask_enabled).unwrap_or(true);
    let window_mask_label = loaded_yaml
        .map(|y| y.window_mask_label.clone())
        .unwrap_or_else(crate::user_config::default_window_mask_label);
    let window_mask_style = loaded_yaml
        .map(|y| y.window_mask_style.clone())
        .unwrap_or_else(crate::user_config::default_window_mask_style);
    let window_mask_color = loaded_yaml
        .map(|y| y.window_mask_color.clone())
        .unwrap_or_else(crate::user_config::default_window_mask_color);
    let window_mask_groups = loaded_yaml
        .map(|y| y.window_mask_groups.clone())
        .unwrap_or_default();
    let global_hotkeys = loaded_yaml
        .map(|y| y.global_hotkeys.clone())
        .unwrap_or_else(crate::user_config::default_global_hotkeys);
    ResolvedPathsAndPresets {
        polling,
        active_preset,
        presets,
        gestures,
        ffmpeg_path,
        screenshot_dir,
        auto_screenshot,
        virtual_displays,
        next_vd_id,
        allow_annotations,
        annotation_require_approval,
        web_control_toggle_hotkey,
        exit_annotation_hotkey,
        hotkey_record_cancel_key,
        window_mask_enabled,
        window_mask_label,
        window_mask_style,
        window_mask_color,
        window_mask_groups,
        global_hotkeys,
    }
}

fn install_power_source_wakeup_callback(
    backend: &dyn DisplayBackend,
    activity_signal: Arc<(Mutex<u64>, Condvar)>,
) -> bool {
    backend.install_power_source_callback(Arc::new(move || {
        let (ref lk, ref cv) = *activity_signal;
        if let Ok(mut g) = lk.lock() {
            *g = g.wrapping_add(1);
        }
        cv.notify_all();
    }))
}

fn apply_host_annotation_kind(
    store: &mut annotation::AnnotationStore,
    hd: &annotation::HostDrawState,
    kind: i32,
    x: f32,
    y: f32,
    now_ms: u64,
) -> bool {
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
                crate::metrics::inc_annotations_strokes();
                true
            } else {
                false
            }
        }
        1 => store.append_points(&hd.screen_id, 0, &[[x, y]], now_ms),
        2 => {
            let changed = store.finish_stroke(&hd.screen_id, 0, now_ms);
            if let Some(ref mut cur_hd) = store.host_draw {
                cur_hd.active_stroke_id = None;
            }
            changed
        }
        3 => {
            let _ = store.finish_stroke(&hd.screen_id, 0, now_ms);
            store.host_draw = None;
            store.touch();
            true
        }
        4 => {
            let _ = store.finish_stroke(&hd.screen_id, 0, now_ms);
            store.undo_last(&hd.screen_id, Some(0), now_ms)
        }
        5 => {
            let _ = store.finish_stroke(&hd.screen_id, 0, now_ms);
            !store.clear(Some(&hd.screen_id), Some(0)).is_empty()
        }
        6 => {
            let _ = store.finish_stroke(&hd.screen_id, 0, now_ms);
            store.host_draw = None;
            let _ = store.clear(None, None);
            store.touch();
            true
        }
        _ => false,
    }
}

struct HostAnnotCbCtx {
    backend: Arc<dyn DisplayBackend>,
    annotations: Arc<Mutex<annotation::AnnotationStore>>,
    annotation_version: Arc<AtomicU64>,
    exit_annotation_hotkey: Arc<Mutex<String>>,
    host_screen_locked: Arc<AtomicBool>,
    lock_state_epoch: Arc<AtomicU64>,
    host_draw_lock_epoch: Arc<AtomicU64>,
    low_power: Arc<AtomicBool>,
    privacy_blur_enabled: Arc<AtomicBool>,
    privacy_blurred_windows: Arc<Mutex<HashSet<u32>>>,
    window_mask_label: Arc<Mutex<String>>,
    window_mask_style: Arc<Mutex<String>>,
    window_mask_color: Arc<Mutex<String>>,
    window_mask_groups: Arc<Mutex<Vec<crate::user_config::WindowMaskGroup>>>,
    click_ripples: Arc<Mutex<HashMap<String, Vec<ClickRipple>>>>,
    activity_signal: Arc<(Mutex<u64>, Condvar)>,
    web_subscribers: Arc<Mutex<Vec<WebSubscriberEntry>>>,
    sessions: Arc<Mutex<HashMap<String, ClientSession>>>,
    host_hud: Arc<Mutex<crate::user_config::HostHudConfig>>,
    host_hud_osd: Arc<Mutex<Option<HostHudOsdState>>>,
    weak_reg: Arc<Mutex<Option<Weak<SessionRegistry>>>>,
}

fn emit_host_annot_osd(ctx: &HostAnnotCbCtx, display_id: u32, text: &str, now_ms: u64) {
    if let Some(reg) = ctx
        .weak_reg
        .lock()
        .ok()
        .and_then(|g| g.as_ref().and_then(Weak::upgrade))
    {
        reg.emit_host_hud_osd_with_duration(display_id, text, "annotation", 1_600);
        return;
    }
    let expires_ms = now_ms.saturating_add(1_600);
    if let Ok(mut guard) = ctx.host_hud_osd.lock() {
        *guard = Some(HostHudOsdState {
            display_id,
            text: text.to_string(),
            kind: "annotation".to_string(),
            expires_ms,
        });
    }
    let show_osd = ctx.host_hud.lock().map(|c| c.show_osd).unwrap_or(true);
    if !show_osd || display_id == 0 {
        return;
    }
    let payload = serde_json::json!({
        "osd": {
            "text": text,
            "kind": "annotation",
            "expires_ms": expires_ms,
        }
    })
    .to_string();
    ctx.backend.update_host_hud(display_id, &payload);
}

fn try_handle_host_annot_exit_and_clear(ctx: &HostAnnotCbCtx, display_id: u32) -> bool {
    let matches_hd = ctx
        .annotations
        .lock()
        .ok()
        .is_some_and(|s| s.host_draw.as_ref().is_some_and(|h| h.display_id == display_id));
    if !matches_hd {
        return true;
    }
    let Some(reg) = ctx
        .weak_reg
        .lock()
        .ok()
        .and_then(|g| g.as_ref().and_then(Weak::upgrade))
    else {
        return false;
    };
    reg.admin_clear_annotations(None);
    reg.emit_host_hud_osd_with_duration(display_id, "已退出涂鸦并清屏", "annotation", 1_600);
    true
}

fn wake_host_annot_subscribers(ctx: &HostAnnotCbCtx) {
    let wakers: Vec<_> = ctx
        .web_subscribers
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
    let (ref lk, ref cv) = *ctx.activity_signal;
    if let Ok(mut g) = lk.lock() {
        *g = g.wrapping_add(1);
    }
    cv.notify_all();
}

fn snapshot_sorted_privacy_windows(set: &Mutex<HashSet<u32>>) -> Vec<u32> {
    let mut ids: Vec<u32> = set
        .lock()
        .map(|g| g.iter().copied().collect())
        .unwrap_or_default();
    ids.sort_unstable();
    ids
}

fn snapshot_active_ripples(
    map: &Mutex<HashMap<String, Vec<ClickRipple>>>,
    screen_id: &str,
    now_ms: u64,
    low_power: bool,
) -> Vec<ClickRipple> {
    if low_power {
        return Vec::new();
    }
    let Ok(mut guard) = map.lock() else {
        return Vec::new();
    };
    let Some(list) = guard.get_mut(screen_id) else {
        return Vec::new();
    };
    list.retain(|r| now_ms.saturating_sub(r.ts_ms) <= 600);
    let out = list.clone();
    if list.is_empty() {
        guard.remove(screen_id);
    }
    out
}

fn finish_host_annot_update(
    ctx: &HostAnnotCbCtx,
    did: u32,
    json: &str,
    locked: bool,
    kind: i32,
    privacy_blur_enabled: bool,
    now_ms: u64,
) {
    if !locked && kind == 6 {
        if let Ok(map) = ctx.sessions.lock() {
            for s in map.values() {
                s.annotation_draw_mode.store(false, Ordering::Release);
            }
        }
    }
    ctx.backend.update_screen_annotations(did, json);
    if !locked && kind == 6 && !privacy_blur_enabled {
        ctx.backend.clear_all_screen_annotations();
    }
    if !locked && kind == 3 {
        emit_host_annot_osd(ctx, did, "已暂停涂鸦（笔迹已保留）", now_ms);
    } else if !locked && kind == 6 {
        emit_host_annot_osd(ctx, did, "已退出涂鸦并清屏", now_ms);
    }
    wake_host_annot_subscribers(ctx);
}

fn install_host_annotation_callback(ctx: HostAnnotCbCtx) {
    let backend = ctx.backend.clone();
    backend.install_host_annotation_callback(Arc::new(move |display_id, kind, x, y| {
        let now_ms = annotation::now_unix_ms();
        let exit_hk = ctx
            .exit_annotation_hotkey
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| crate::user_config::default_exit_annotation_hotkey());
        let (exit_vk, exit_mods, exit_label) =
            web_screen::resolve_exit_hotkey_overlay_fields(&exit_hk);
        let locked = ctx.host_screen_locked.load(Ordering::Acquire)
            || ctx.lock_state_epoch.load(Ordering::Acquire)
                != ctx.host_draw_lock_epoch.load(Ordering::Acquire);
        if !locked && kind == 6 && try_handle_host_annot_exit_and_clear(&ctx, display_id) {
            return;
        }
        let low_power = ctx.low_power.load(Ordering::Acquire);
        let privacy_blur_enabled = ctx.privacy_blur_enabled.load(Ordering::Acquire);
        let privacy_window_ids = snapshot_sorted_privacy_windows(&ctx.privacy_blurred_windows);
        let privacy_mask_label = ctx
            .window_mask_label
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| crate::user_config::default_window_mask_label());
        let privacy_mask_style = ctx
            .window_mask_style
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| crate::user_config::default_window_mask_style());
        let privacy_mask_color = ctx
            .window_mask_color
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| crate::user_config::default_window_mask_color());
        let privacy_window_rules = ctx
            .window_mask_groups
            .lock()
            .map(|g| web_screen::build_privacy_window_rules_json(&g))
            .unwrap_or_default();
        let payload_opt: Option<(u32, String)> = {
            let Ok(mut store) = ctx.annotations.lock() else {
                return;
            };
            let Some(hd) = store.host_draw.clone() else {
                return;
            };
            if hd.display_id != display_id {
                return;
            }
            let changed = if locked {
                store.host_draw = None;
                store.touch();
                true
            } else {
                apply_host_annotation_kind(&mut store, &hd, kind, x, y, now_ms)
            };
            if changed {
                ctx.annotation_version.store(store.version(), Ordering::Release);
                if kind != 1 {
                    let (_, total_strokes) = store.screen_summaries(now_ms);
                    crate::metrics::set_annotations_active_strokes(total_strokes);
                }
                let draw_now = store
                    .host_draw
                    .as_ref()
                    .filter(|h| h.screen_id == hd.screen_id);
                let strokes = store.strokes_for_screen(&hd.screen_id, now_ms);
                let ripples = snapshot_active_ripples(
                    &ctx.click_ripples,
                    &hd.screen_id,
                    now_ms,
                    low_power,
                );
                let json = serde_json::json!({
                    "draw_mode": draw_now.is_some(),
                    "draw_color": draw_now.map(|h| h.color.as_str()).unwrap_or(annotation::HOST_ANNOTATION_COLOR),
                    "draw_laser": draw_now.is_some_and(|h| h.laser),
                    "exit_hotkey_vk": exit_vk,
                    "exit_hotkey_mods": exit_mods,
                    "exit_hotkey_label": exit_label,
                    "strokes": strokes,
                    "ripples": ripples,
                    "privacy_blur_enabled": privacy_blur_enabled,
                    "privacy_window_ids": privacy_window_ids,
                    "privacy_mask_label": privacy_mask_label,
                    "privacy_mask_style": privacy_mask_style,
                    "privacy_mask_color": privacy_mask_color,
                    "privacy_window_rules": privacy_window_rules,
                    "low_power": low_power,
                })
                .to_string();
                Some((display_id, json))
            } else {
                None
            }
        };
        if let Some((did, json)) = payload_opt {
            finish_host_annot_update(&ctx, did, &json, locked, kind, privacy_blur_enabled, now_ms);
        }
    }));
}

impl SessionRegistry {
    pub fn new(config: AppConfig, backend: Arc<dyn DisplayBackend>) -> Self {
        let config_path = resolve_config_path(&config);
        let loaded = load_or_migrate_user_config(config_path.as_ref());
        let saved = loaded.yaml.as_ref().map(yaml_to_persisted_settings);

        let trust_store = if let Some(ref y) = loaded.yaml {
            Arc::new(TrustStore::from_devices(
                config_path.clone(),
                y.trusted_devices.clone(),
            ))
        } else {
            Arc::new(TrustStore::from_devices(None, Vec::new()))
        };

        let ctrl = resolve_control_and_limits(&config, loaded.yaml.as_ref(), saved.as_ref());
        backend.set_sidecar_touch_enabled(ctrl.sidecar_touch);

        let modes = resolve_screen_modes(
            &config,
            loaded.yaml.as_ref(),
            saved.as_ref(),
            backend.as_ref(),
        );
        let init_video = resolve_initial_video_settings(
            &config,
            loaded.yaml.as_ref(),
            saved.as_ref(),
            ctrl.low_power,
            &ctrl.low_power_policy,
        );
        let policies = resolve_policy_settings(&config, loaded.yaml.as_ref(), saved.as_ref());
        let init_power_status = backend.power_status();
        let init_power_source = match init_power_status.source {
            crate::platform::PowerSourceKind::Unknown => None,
            s => Some(s),
        };
        let extra = resolve_paths_and_presets(
            &config,
            loaded.yaml.as_ref(),
            ctrl.low_power,
            &ctrl.low_power_policy,
        );
        let init_baseline = loaded.yaml.unwrap_or_default();
        let init_host_hud = init_baseline.host_hud;

        let annotations = Arc::new(Mutex::new(annotation::AnnotationStore::default()));
        let annotation_version = Arc::new(AtomicU64::new(1));
        let exit_annotation_hotkey = Arc::new(Mutex::new(extra.exit_annotation_hotkey));
        let host_screen_locked = Arc::new(AtomicBool::new(false));
        let lock_state_epoch = Arc::new(AtomicU64::new(1));
        let host_draw_lock_epoch = Arc::new(AtomicU64::new(1));
        let low_power = Arc::new(AtomicBool::new(ctrl.low_power));
        let privacy_blur_enabled = Arc::new(AtomicBool::new(extra.window_mask_enabled));
        let privacy_blurred_windows = Arc::new(Mutex::new(HashSet::new()));
        let window_mask_label = Arc::new(Mutex::new(extra.window_mask_label));
        let window_mask_style = Arc::new(Mutex::new(extra.window_mask_style));
        let window_mask_color = Arc::new(Mutex::new(extra.window_mask_color));
        let window_mask_groups = Arc::new(Mutex::new(extra.window_mask_groups));
        let click_ripples: Arc<Mutex<HashMap<String, Vec<ClickRipple>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let sessions: Arc<Mutex<HashMap<String, ClientSession>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let standalone_virtual_displays: Arc<Mutex<Vec<StandaloneVirtualDisplayEntry>>> =
            Arc::new(Mutex::new(Vec::new()));
        let standalone_web_capture: Arc<Mutex<Option<ActiveCapture>>> = Arc::new(Mutex::new(None));
        let custom_web_captures: Arc<Mutex<HashMap<String, ActiveCapture>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let web_subscribers: Arc<Mutex<Vec<WebSubscriberEntry>>> =
            Arc::new(Mutex::new(Vec::new()));
        let cluster = Arc::new(crate::cluster::ClusterManager::new(
            init_baseline.cluster.clone(),
        ));
        let host_hud = Arc::new(Mutex::new(init_host_hud));
        let host_hud_osd: Arc<Mutex<Option<HostHudOsdState>>> = Arc::new(Mutex::new(None));
        let host_annot_weak_reg: Arc<Mutex<Option<Weak<SessionRegistry>>>> =
            Arc::new(Mutex::new(None));
        let activity_signal = Arc::new((Mutex::new(0u64), Condvar::new()));
        let power_events_active =
            install_power_source_wakeup_callback(backend.as_ref(), activity_signal.clone());
        install_host_annotation_callback(HostAnnotCbCtx {
            backend: backend.clone(),
            annotations: annotations.clone(),
            annotation_version: annotation_version.clone(),
            exit_annotation_hotkey: exit_annotation_hotkey.clone(),
            host_screen_locked: host_screen_locked.clone(),
            lock_state_epoch: lock_state_epoch.clone(),
            host_draw_lock_epoch: host_draw_lock_epoch.clone(),
            low_power: low_power.clone(),
            privacy_blur_enabled: privacy_blur_enabled.clone(),
            privacy_blurred_windows: privacy_blurred_windows.clone(),
            window_mask_label: window_mask_label.clone(),
            window_mask_style: window_mask_style.clone(),
            window_mask_color: window_mask_color.clone(),
            window_mask_groups: window_mask_groups.clone(),
            click_ripples: click_ripples.clone(),
            activity_signal: activity_signal.clone(),
            web_subscribers: web_subscribers.clone(),
            sessions: sessions.clone(),
            host_hud: host_hud.clone(),
            host_hud_osd: host_hud_osd.clone(),
            weak_reg: host_annot_weak_reg.clone(),
        });
        let reg = Self {
            config,
            backend,
            trust_store,
            config_path,
            config_read_only_corrupt: AtomicBool::new(loaded.corrupt),
            config_parse_error: Mutex::new(loaded.parse_error),
            persisted_baseline: Mutex::new(init_baseline),
            config_save_batch_depth: AtomicUsize::new(0),
            config_save_batch_dirty: AtomicBool::new(false),
            config_tx_lock: Mutex::new(()),
            settings_save_lock: Mutex::new(()),
            confirm_handler: Mutex::new(None),
            cancel_pending_handler: Mutex::new(None),
            pending_approval_head_provider: Mutex::new(None),
            pending_approval_head_resolver: Mutex::new(None),
            host_hud_pending_approval: Mutex::new(None),
            web_viewer_limit_handler: Mutex::new(None),
            close_web_sharing_handler: Mutex::new(None),
            power_wifi_toggle_handler: Mutex::new(None),
            power_web_toggle_handler: Mutex::new(None),
            wifi_port_toggle_handler: Mutex::new(None),
            quick_open_web_qr_handler: Mutex::new(None),
            allow_input: AtomicBool::new(ctrl.allow_input),
            allow_annotations: Arc::new(AtomicBool::new(extra.allow_annotations)),
            annotation_require_approval: AtomicBool::new(extra.annotation_require_approval),
            web_control_toggle_hotkey: Mutex::new(extra.web_control_toggle_hotkey),
            exit_annotation_hotkey,
            hotkey_record_cancel_key: Mutex::new(extra.hotkey_record_cancel_key),
            viewer_annotation_grants: Mutex::new(HashSet::new()),
            viewer_annotation_requests: Mutex::new(HashSet::new()),
            annotations,
            annotation_version,
            host_draw_lock_epoch,
            host_annot_weak_reg,
            global_hotkeys: Mutex::new(extra.global_hotkeys),
            global_hotkey_failures: Mutex::new(Vec::new()),
            last_hotkey: Mutex::new(None),
            host_hud,
            privacy_blur_enabled,
            privacy_blurred_windows,
            window_mask_label,
            window_mask_style,
            window_mask_color,
            window_mask_groups,
            window_mask_overlay_warned: AtomicBool::new(false),
            click_ripples,
            host_hud_osd,
            host_hud_identify: Mutex::new(None),
            host_hud_status_card: Mutex::new(None),
            host_hud_security_alert: Mutex::new(None),
            host_hud_qr_card: Mutex::new(None),
            banned_ip_count_provider: Mutex::new(None),
            client_cursor: Arc::new(AtomicBool::new(ctrl.client_cursor)),
            sidecar_touch: Arc::new(AtomicBool::new(ctrl.sidecar_touch)),
            web_client_cursor: Arc::new(AtomicBool::new(ctrl.web_client_cursor)),
            web_require_approval: AtomicBool::new(ctrl.web_require_approval),
            input_counters: InputCounters::default(),
            low_power,
            low_power_policy: Arc::new(Mutex::new(ctrl.low_power_policy)),
            low_power_snapshot: Mutex::new(None),
            power_policy_activated_low_power: AtomicBool::new(false),
            power_events_active: AtomicBool::new(power_events_active),
            p2p_relay_enabled: AtomicBool::new(ctrl.p2p_relay_enabled),
            max_extended_screens: AtomicUsize::new(ctrl.max_extended_screens),
            max_web_viewers: AtomicUsize::new(ctrl.max_web_viewers),
            auto_max_in_flight: Arc::new(AtomicBool::new(ctrl.auto_max_in_flight)),
            max_in_flight: AtomicU32::new(ctrl.max_in_flight),
            video: Arc::new(Mutex::new(init_video)),
            polling: Arc::new(Mutex::new(extra.polling)),
            active_preset: Mutex::new(extra.active_preset),
            presets: Mutex::new(extra.presets),
            gestures: Mutex::new(extra.gestures),
            screenshot_dir: Arc::new(Mutex::new(extra.screenshot_dir)),
            auto_screenshot: Arc::new(auto_screenshot::AutoScreenshotManager::new(
                extra.auto_screenshot,
            )),
            ffmpeg_path: Arc::new(Mutex::new(extra.ffmpeg_path)),
            last_gesture: Mutex::new(None),
            last_capture_error: Arc::new(Mutex::new(None)),
            next_virtual_display_id: AtomicU64::new(extra.next_vd_id),
            virtual_display_shutdown_epoch: AtomicU64::new(1),
            virtual_display_op_lock: Mutex::new(()),
            screen_label_epoch: AtomicU64::new(1),
            standalone_virtual_displays,
            ipad_video_settings_gen: Arc::new(AtomicU64::new(1)),
            web_video_settings_gen: Arc::new(AtomicU64::new(1)),
            next_session_id: AtomicU64::new(1),
            next_capture_id: AtomicU64::new(1),
            codesign_status_override: Mutex::new(None),
            sessions,
            web_subscribers,
            sidecar_tap_sync_lock: Arc::new(Mutex::new(false)),
            last_ipad_web_frame: Arc::new(Mutex::new(None)),
            last_standalone_web_frame: Arc::new(Mutex::new(None)),
            standalone_web_capture,
            custom_web_captures,
            custom_web_last_frames: Arc::new(Mutex::new(HashMap::new())),
            standalone_web_resume_after: Mutex::new(None),
            web_abr_accum: Arc::new(WebAbrAccum::default()),
            client_cursor_wake: Arc::new((Mutex::new(()), Condvar::new())),
            ipad_screen_mode: Arc::new(AtomicU8::new(modes.ipad_mode.as_u8())),
            ipad_mirror_screen: Mutex::new(modes.ipad_mirror_screen),
            web_screen_mode: Arc::new(AtomicU8::new(modes.web_mode.as_u8())),
            web_mirror_screen: Mutex::new(modes.web_mirror_screen),
            web_follow_ipad_session_id: Arc::new(AtomicU64::new(0)),
            web_controller_id: Arc::new(AtomicU64::new(0)),
            web_controller_mouse_down: Arc::new(Mutex::new(None)),
            last_sas_sent: Mutex::new(None),
            web_source_epoch: Arc::new(AtomicU64::new(1)),
            lock_action_ipad: Mutex::new(policies.lock_action_ipad),
            lock_action_web: Mutex::new(policies.lock_action_web),
            lock_delay_secs: AtomicU64::new(policies.lock_delay_secs),
            auto_lock_on_disconnect_secs: Arc::new(AtomicU64::new(
                policies.auto_lock_on_disconnect_secs,
            )),
            auto_lock_deadline: Arc::new(Mutex::new(None)),
            port_idle_close_secs: AtomicU64::new(policies.port_idle_close_secs),
            dynamic_port_range: Mutex::new(policies.dynamic_port_range),
            wifi_send_timeout_secs: Arc::new(AtomicU64::new(policies.wifi_send_timeout_secs)),
            power_policy: Mutex::new(policies.power_policy),
            last_observed_power_source: Mutex::new(init_power_source),
            last_power_status: Mutex::new(init_power_status),
            power_policy_last_action: Mutex::new(None),
            power_policy_last_transition_unix: AtomicU64::new(0),
            trust_ttl_hours: AtomicU64::new(policies.trust_ttl_hours),
            trust_cleanup_mins: AtomicU64::new(policies.trust_cleanup_mins),
            admin_cookie_ttl_hours: AtomicU64::new(policies.admin_cookie_ttl_hours),
            auth_fail_cooldown_secs: AtomicU64::new(policies.auth_fail_cooldown_secs),
            auth_fail_max_attempts: AtomicU64::new(policies.auth_fail_max_attempts),
            tls_allow_http: AtomicBool::new(ctrl.tls_allow_http),
            host_lock_mutex: Mutex::new(()),
            lock_apply_mutex: Mutex::new(()),
            lock_state_epoch,
            host_screen_locked,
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
            last_system_wake_at: Mutex::new(None),
            confirm_lock: Mutex::new(()),
            tty_prompt_tx: Arc::new(Mutex::new(None)),
            tty_reader_started: AtomicBool::new(false),
            cached_shareable_windows: Mutex::new(None),
            cluster,
        };
        reg.sync_global_hotkeys_to_backend(&reg.global_hotkeys());
        reg.sync_window_mask_metrics();
        reg.maybe_warn_window_mask_overlay_unavailable();
        if !extra.virtual_displays.is_empty() {
            reg.restore_virtual_displays_from_config(&extra.virtual_displays);
        }
        if loaded.migrated_or_new {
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

    /// Live Windows Defender Firewall inbound rule status for the active executable path.
    pub fn windows_firewall_inbound_status(&self) -> crate::platform::WindowsFirewallInboundStatus {
        self.backend.windows_firewall_inbound_status()
    }

    /// Live Linux UFW / firewalld inbound assessment for the configured dynamic TCP port range.
    pub fn linux_firewall_inbound_status(&self) -> crate::platform::LinuxFirewallInboundStatus {
        let (min_p, max_p) = self.dynamic_port_range();
        self.backend.linux_firewall_inbound_status(min_p, max_p)
    }

    /// Proactive Linux capture environment status (`ffmpeg`, `DISPLAY`, Wayland).
    pub fn linux_capture_env_status(&self) -> crate::platform::LinuxCaptureEnvStatus {
        self.backend
            .linux_capture_env_status(&self.config.ffmpeg_path)
    }

    /// Whether host capture is currently running in a degraded fallback mode (e.g. Windows `gdigrab`).
    pub fn is_capture_degraded(&self) -> bool {
        self.backend.is_capture_degraded()
    }

    /// Whether Windows DXGI capture currently detects no active display output.
    pub fn is_win_no_active_display(&self) -> bool {
        self.backend.is_win_no_active_display()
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

    pub fn dynamic_port_range(&self) -> (u16, u16) {
        *self.dynamic_port_range.lock().unwrap()
    }

    pub fn set_dynamic_port_range(&self, min: u16, max: u16) -> anyhow::Result<(u16, u16)> {
        let normalized = crate::user_config::normalize_dynamic_port_range(min, max)?;
        let changed = {
            let mut guard = self.dynamic_port_range.lock().unwrap();
            if *guard != normalized {
                *guard = normalized;
                true
            } else {
                false
            }
        };
        if changed {
            info!(
                "Dynamic random TCP port range updated: {}-{}",
                normalized.0, normalized.1
            );
            self.persist_config_patch(|c| {
                c.dynamic_port_min = normalized.0;
                c.dynamic_port_max = normalized.1;
            });
        }
        Ok(normalized)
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

    pub fn set_wifi_port_toggle_handler(&self, handler: WifiPortToggleHandler) {
        *self.wifi_port_toggle_handler.lock().unwrap() = Some(handler);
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

    fn invoke_power_wifi_toggle(&self, open: bool) -> bool {
        let cb = self
            .power_wifi_toggle_handler
            .lock()
            .ok()
            .and_then(|g| g.clone());
        cb.is_some_and(|f| f(open))
    }

    fn invoke_power_web_toggle(&self, open: bool) -> bool {
        let cb = self
            .power_web_toggle_handler
            .lock()
            .ok()
            .and_then(|g| g.clone());
        cb.is_some_and(|f| f(open))
    }

    fn format_power_policy_summary(
        prefix: &str,
        port_verb: &str,
        ipad_changed: bool,
        web_changed: bool,
        mode_action: Option<&str>,
    ) -> String {
        let mut actions = Vec::new();
        let mut ports = Vec::new();
        if ipad_changed {
            ports.push("iPad Wi-Fi");
        }
        if web_changed {
            ports.push("网页分享");
        }
        if !ports.is_empty() {
            actions.push(format!("{port_verb} {} 端口", ports.join("、")));
        }
        if let Some(action) = mode_action {
            actions.push(action.to_string());
        }
        format!("{prefix}：已自动{}", actions.join("并"))
    }

    fn apply_power_unplugged_policy(
        &self,
        policy: &crate::user_config::PowerPolicyConfig,
    ) -> Option<String> {
        let ipad_closed = if policy.toggle_ipad_wifi {
            self.invoke_power_wifi_toggle(false)
        } else {
            false
        };
        let web_closed = if policy.toggle_web_sharing {
            self.invoke_power_web_toggle(false)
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
        Some(Self::format_power_policy_summary(
            "拔掉电源",
            "关闭",
            ipad_closed,
            web_closed,
            lp_enabled.then_some("开启省电模式"),
        ))
    }

    fn apply_power_charging_policy(
        &self,
        policy: &crate::user_config::PowerPolicyConfig,
    ) -> Option<String> {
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
            self.invoke_power_wifi_toggle(true)
        } else {
            false
        };
        let web_opened = if policy.toggle_web_sharing {
            self.invoke_power_web_toggle(true)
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
        Some(Self::format_power_policy_summary(
            "开始充电",
            "打开",
            ipad_opened,
            web_opened,
            lp_restored.then_some("恢复标准模式"),
        ))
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

        let summary = match (prev, next) {
            (PowerSourceKind::AcPower, PowerSourceKind::Battery) => {
                self.apply_power_unplugged_policy(&policy)?
            }
            (PowerSourceKind::Battery, PowerSourceKind::AcPower) => {
                self.apply_power_charging_policy(&policy)?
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

    pub fn auth_fail_cooldown_secs(&self) -> u64 {
        self.auth_fail_cooldown_secs.load(Ordering::Acquire).clamp(
            crate::user_config::MIN_AUTH_FAIL_COOLDOWN_SECS,
            crate::user_config::MAX_AUTH_FAIL_COOLDOWN_SECS,
        )
    }

    pub fn set_auth_fail_cooldown_secs(&self, secs: u64) {
        let clamped = secs.clamp(
            crate::user_config::MIN_AUTH_FAIL_COOLDOWN_SECS,
            crate::user_config::MAX_AUTH_FAIL_COOLDOWN_SECS,
        );
        let prev = self.auth_fail_cooldown_secs.swap(clamped, Ordering::AcqRel);
        if prev != clamped {
            info!("Passcode failure cooldown window updated: {prev}s -> {clamped}s");
            self.persist_config_patch(|c| c.auth_fail_cooldown_secs = clamped);
        }
    }

    pub fn auth_fail_max_attempts(&self) -> u64 {
        self.auth_fail_max_attempts.load(Ordering::Acquire).clamp(
            crate::user_config::MIN_AUTH_FAIL_MAX_ATTEMPTS,
            crate::user_config::MAX_AUTH_FAIL_MAX_ATTEMPTS,
        )
    }

    pub fn set_auth_fail_max_attempts(&self, max_attempts: u64) {
        let clamped = max_attempts.clamp(
            crate::user_config::MIN_AUTH_FAIL_MAX_ATTEMPTS,
            crate::user_config::MAX_AUTH_FAIL_MAX_ATTEMPTS,
        );
        let prev = self.auth_fail_max_attempts.swap(clamped, Ordering::AcqRel);
        if prev != clamped {
            info!("Passcode failure max attempts updated: {prev} -> {clamped}");
            self.persist_config_patch(|c| c.auth_fail_max_attempts = clamped);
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

    /// Install a hook invoked by the `show_web_qr` global hotkey to quickly start Web sharing
    /// (preferring LAN IPv4) and return the scannable URL + passcode for the main-display HUD.
    pub fn set_quick_open_web_qr_handler(&self, handler: QuickOpenWebQrHandler) {
        *self.quick_open_web_qr_handler.lock().unwrap() = Some(handler);
    }

    /// Install the Web layer's weak hook returning the head pending approval (masked, HUD-safe).
    pub fn set_pending_approval_head_provider(
        &self,
        provider: Option<PendingApprovalHeadProvider>,
    ) {
        if let Ok(mut guard) = self.pending_approval_head_provider.lock() {
            *guard = provider;
        }
    }

    /// Install the Web layer's weak hook resolving the head pending approval with a decision.
    pub fn set_pending_approval_head_resolver(
        &self,
        resolver: Option<PendingApprovalHeadResolver>,
    ) {
        if let Ok(mut guard) = self.pending_approval_head_resolver.lock() {
            *guard = resolver;
        }
    }

    /// Masked snapshot of the head pending approval, or `None` when the queue is empty
    /// (or no Web provider is installed).
    pub fn pending_approval_head(&self) -> Option<PendingApprovalHeadView> {
        self.pending_approval_head_provider
            .lock()
            .ok()
            .and_then(|g| g.as_ref().and_then(|p| p()))
    }

    /// Resolve the head pending approval with `decision` via the Web layer's weak hook.
    /// Returns the resolved head view on success so callers can name the device in OSD/audit
    /// logs without a second lookup; emits a structured audit event (device name redacted
    /// in shared views). Returns `None` when the queue is empty or the slot raced away.
    pub fn resolve_pending_approval_head(
        &self,
        decision: ConfirmDecision,
    ) -> Option<PendingApprovalHeadView> {
        let head = self.pending_approval_head()?;
        let resolver = self
            .pending_approval_head_resolver
            .lock()
            .ok()
            .and_then(|g| g.clone())?;
        if !resolver(decision) {
            return None;
        }
        let decision_label = match decision {
            ConfirmDecision::AllowAndTrust => "allow_and_trust",
            ConfirmDecision::AllowOnce => "allow_once",
            ConfirmDecision::Deny => "deny",
        };
        crate::log_events::emit(crate::log_events::LogEvent::PendingApprovalResolvedByHotkey {
            kind: crate::log_events::Public(head.kind.label()),
            name: crate::log_events::Sensitive(head.name.as_str()),
            decision: crate::log_events::Public(decision_label),
        });
        Some(head)
    }

    /// Re-render (or clear) the main-display pending-approval HUD card from the current
    /// head of the Web approval queue. Called by the Web layer on every queue mutation so
    /// the card appears as soon as a request is queued and disappears immediately when the
    /// queue drains (approved / denied / timed out / superseded).
    pub fn refresh_pending_approval_hud(&self) {
        let head = self.pending_approval_head();
        let now_ms = crate::session::annotation::now_unix_ms();
        let changed = {
            let Ok(mut guard) = self.host_hud_pending_approval.lock() else {
                return;
            };
            match head {
                Some(h) => {
                    let lines = vec![
                        format!("{}：{}", h.kind.label(), h.name),
                        format!("来源 {} · 等待管理员审批（快捷键可一键处理）", h.masked_addr),
                    ];
                    let same = guard
                        .as_ref()
                        .is_some_and(|c| c.title == "待审批连接" && c.lines == lines);
                    if !same {
                        *guard = Some(HostHudPendingApprovalCardState {
                            title: "待审批连接".to_string(),
                            lines,
                            ts_ms: now_ms,
                            duration_ms: 65_000,
                        });
                    }
                    !same
                }
                None => {
                    let had = guard.is_some();
                    *guard = None;
                    had
                }
            }
        };
        if changed {
            self.refresh_all_host_huds();
        }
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

    pub fn host_hud_config(&self) -> crate::user_config::HostHudConfig {
        *self.host_hud.lock().unwrap()
    }

    pub fn set_host_hud_config(&self, cfg: crate::user_config::HostHudConfig) {
        let changed = {
            let mut guard = self.host_hud.lock().unwrap();
            if *guard != cfg {
                *guard = cfg;
                true
            } else {
                false
            }
        };
        if changed {
            info!(
                "Host HUD config updated: show_osd={}, show_share_badge={}, show_click_ripples={}",
                cfg.show_osd, cfg.show_share_badge, cfg.show_click_ripples
            );
            self.persist_config_patch(|c| c.host_hud = cfg);
            self.push_all_collaboration_overlays();
            self.refresh_all_host_huds();
            self.notify_lifecycle_wakeup();
        }
    }

    pub fn is_privacy_blur_enabled(&self) -> bool {
        self.privacy_blur_enabled.load(Ordering::Acquire)
    }

    pub fn privacy_blurred_windows(&self) -> Vec<u32> {
        snapshot_sorted_privacy_windows(&self.privacy_blurred_windows)
    }

    pub fn window_mask_label(&self) -> String {
        self.window_mask_label.lock().unwrap().clone()
    }

    pub fn window_mask_style(&self) -> String {
        self.window_mask_style.lock().unwrap().clone()
    }

    pub fn window_mask_color(&self) -> String {
        self.window_mask_color.lock().unwrap().clone()
    }

    pub fn window_mask_groups(&self) -> Vec<crate::user_config::WindowMaskGroup> {
        self.window_mask_groups.lock().unwrap().clone()
    }

    pub fn hotkey_record_cancel_key(&self) -> String {
        self.hotkey_record_cancel_key.lock().unwrap().clone()
    }

    pub fn global_hotkey_failures(&self) -> Vec<String> {
        self.global_hotkey_failures.lock().unwrap().clone()
    }

    pub fn annotation_pending_requests_count(&self) -> usize {
        self.viewer_annotation_requests
            .lock()
            .map(|r| r.len())
            .unwrap_or(0)
    }

    pub fn is_window_privacy_protected(&self, window_id: u32) -> bool {
        if window_id == 0 || !self.is_privacy_blur_enabled() {
            return false;
        }
        if self
            .privacy_blurred_windows
            .lock()
            .ok()
            .is_some_and(|s| s.contains(&window_id))
        {
            return true;
        }
        let groups = self.window_mask_groups();
        let has_enabled_targets = groups
            .iter()
            .any(|g| g.enabled && !g.targets.is_empty());
        if !has_enabled_targets {
            return false;
        }
        self.list_shareable_windows()
            .iter()
            .find(|w| w.id == window_id)
            .is_some_and(|w| web_screen::window_matches_mask_group(w, &groups))
    }

    /// Release cached frame buffers and shrink empty collections when no sessions or Web viewers
    /// are active, then ask the platform allocator to return idle dirty pages to the OS.
    pub fn reclaim_idle_buffers(&self) {
        self.sync_sidecar_tap_active();
        if self.has_any_sessions_or_viewers() {
            return;
        }
        if let Ok(mut f) = self.last_ipad_web_frame.lock() {
            *f = None;
        }
        if let Ok(mut f) = self.last_standalone_web_frame.lock() {
            *f = None;
        }
        if let Ok(mut lf) = self.custom_web_last_frames.lock() {
            lf.clear();
            lf.shrink_to_fit();
        }
        if let Ok(mut caps) = self.custom_web_captures.lock() {
            if caps.is_empty() {
                caps.shrink_to_fit();
            }
        }
        if let Ok(mut subs) = self.web_subscribers.lock() {
            if subs.is_empty() {
                subs.shrink_to_fit();
            }
        }
        if let Ok(mut map) = self.sessions.lock() {
            if map.is_empty() {
                map.shrink_to_fit();
            }
        }
        crate::platform::reclaim_idle_memory();
    }

    /// Synchronize macOS Sidecar `CGEventTap` active state with live iPad/Web viewer demand
    /// so no global `MouseMoved` / `ScrollWheel` tap stays attached while idle.
    pub fn sync_sidecar_tap_active(&self) {
        sync_sidecar_tap_active_inner(
            &self.backend,
            &self.sessions,
            &self.web_subscribers,
            &self.sidecar_tap_sync_lock,
        );
    }
}

fn sync_sidecar_tap_active_inner(
    backend: &Arc<dyn DisplayBackend>,
    sessions: &Mutex<HashMap<String, ClientSession>>,
    web_subscribers: &Mutex<Vec<WebSubscriberEntry>>,
    sync_lock: &Mutex<bool>,
) {
    let mut last_sent = sync_lock.lock().unwrap_or_else(|e| e.into_inner());
    let want = {
        let has_sess = sessions.lock().map(|m| !m.is_empty()).unwrap_or(false);
        let has_web = web_subscribers
            .lock()
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        has_sess || has_web
    };
    if *last_sent != want {
        *last_sent = want;
        backend.set_sidecar_tap_active(want);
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
        self.backend.set_sidecar_tap_active(false);
        self.backend.clear_all_screen_annotations();
        self.backend.clear_all_host_huds();
        self.shutdown_all_virtual_displays();
    }
}
