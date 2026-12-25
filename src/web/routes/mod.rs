use crate::web::http::{
    csp_connect_src_for_host, csp_frame_src_for_host, ct_eq, generate_random_hex,
    is_json_content_type, is_loopback_peer, is_safe_loopback_host, origin_matches_host,
    parse_cookies, parse_query_param, percent_encode_query_val, read_http_request_web,
    send_admin_html_response, send_json, send_response, send_svg_response,
    send_viewer_html_response, HttpRequest,
};
use crate::web::tls::WebStream;
use crate::web::ws_stream::{handle_ws_stream, WsAuth};
use crate::web::{ListenerScope, WebState, SESSION_TTL};
use crate::config::{AbrSensitivity, LockAction, QualityPreset, WebScreenMode};
use crate::session::{ConfirmDecision, PendingDevice};
use crate::trust::{compute_web_viewer_fingerprint, parse_web_client_label};
use crate::user_config::EdgeGesturesConfig;
use anyhow::Result;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use tracing::{info, warn};

mod admin_state;
mod cluster;
mod config_presets;
mod diagnostics_metrics;
mod screens_viewers;
mod system_lifecycle;

use admin_state::{handle_admin_events, handle_admin_settings, handle_admin_state};
use config_presets::{
    handle_admin_config_get, handle_admin_config_reload, handle_admin_config_reset,
    handle_admin_config_save, handle_admin_preset_apply, handle_admin_preset_delete,
    handle_admin_preset_rename, handle_admin_preset_save,
};
use diagnostics_metrics::{
    handle_admin_debug_bundle, handle_admin_diagnostics_analyze, handle_admin_metrics,
};
use screens_viewers::{
    handle_admin_auto_screenshot_start, handle_admin_auto_screenshot_stop,
    handle_admin_permissions_request, handle_admin_screens, handle_admin_screens_browse,
    handle_admin_session_set_screen, handle_admin_trusted_rename, handle_admin_viewer_set_control,
    handle_admin_viewer_set_screen, handle_admin_virtual_display_create,
    handle_admin_virtual_display_remove, handle_admin_virtual_display_rename,
    handle_admin_virtual_display_toggle,
};
use system_lifecycle::{
    handle_admin_daemon_restart, handle_admin_system_check_update, handle_admin_system_update,
};

const ADMIN_HTML_GZ: &[u8] = include_bytes!("../admin.html.gz");
const VIEWER_HTML_GZ: &[u8] = include_bytes!("../viewer.html.gz");

fn gunzip_embedded(gz: &[u8]) -> Vec<u8> {
    // Parse RFC 1952 gzip header (minimum 10 bytes + 8-byte trailer) and inflate payload via `miniz_oxide`.
    if gz.len() < 18 || gz[0] != 0x1f || gz[1] != 0x8b || gz[2] != 8 {
        return gz.to_vec();
    }
    let flg = gz[3];
    let mut pos = 10usize;
    if (flg & 0x04) != 0 && pos + 2 <= gz.len() {
        let xlen = u16::from_le_bytes([gz[pos], gz[pos + 1]]) as usize;
        pos = pos.saturating_add(2 + xlen);
    }
    if (flg & 0x08) != 0 {
        while pos < gz.len() && gz[pos] != 0 {
            pos += 1;
        }
        pos = pos.saturating_add(1);
    }
    if (flg & 0x10) != 0 {
        while pos < gz.len() && gz[pos] != 0 {
            pos += 1;
        }
        pos = pos.saturating_add(1);
    }
    if (flg & 0x02) != 0 {
        pos = pos.saturating_add(2);
    }
    let end = gz.len().saturating_sub(8);
    if pos >= end {
        return Vec::new();
    }
    miniz_oxide::inflate::decompress_to_vec(&gz[pos..end]).unwrap_or_default()
}

fn admin_html_plain() -> &'static [u8] {
    static CACHE: OnceLock<Vec<u8>> = OnceLock::new();
    CACHE.get_or_init(|| gunzip_embedded(ADMIN_HTML_GZ))
}

fn viewer_html_plain() -> &'static [u8] {
    static CACHE: OnceLock<Vec<u8>> = OnceLock::new();
    CACHE.get_or_init(|| gunzip_embedded(VIEWER_HTML_GZ))
}

fn client_accepts_gzip(headers: &std::collections::HashMap<String, String>) -> bool {
    headers
        .get("accept-encoding")
        .is_some_and(|v| {
            v.split(',').any(|part| {
                let enc = part.split(';').next().unwrap_or("").trim();
                enc.eq_ignore_ascii_case("gzip")
            })
        })
}

#[derive(Deserialize)]
struct LoginReq {
    token: String,
}

#[derive(Deserialize)]
struct AdminLoginReq {
    nonce: Option<String>,
    proof: Option<String>,
}

#[derive(Deserialize)]
struct DisconnectReq {
    key: String,
}

#[derive(Deserialize)]
struct KickViewerReq {
    id: Option<u64>,
}

#[derive(Deserialize)]
pub(super) struct SetViewerControlReq {
    id: u64,
    grant: bool,
}

#[derive(Deserialize)]
struct SetViewerAnnotateReq {
    id: u64,
    action: String,
}

#[derive(Deserialize)]
struct DecidePendingReq {
    id: u64,
    decision: String,
}

#[derive(Deserialize)]
struct TrustedAddReq {
    #[serde(alias = "mac")]
    fingerprint: Option<String>,
    name: Option<String>,
    model: Option<String>,
}

#[derive(Deserialize)]
struct TrustedRevokeReq {
    #[serde(alias = "mac")]
    fingerprint: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct SaveConfigYamlReq {
    yaml: String,
}

#[derive(Deserialize)]
pub(super) struct ResetConfigReq {
    #[serde(default = "default_true_opt")]
    keep_trusted: bool,
}

#[derive(Deserialize)]
pub(super) struct PresetNameReq {
    name: String,
    #[serde(default)]
    overwrite: Option<bool>,
}

#[derive(Deserialize)]
pub(super) struct RenamePresetReq {
    old_name: String,
    new_name: String,
}

#[derive(Deserialize)]
pub(super) struct CreateVirtualDisplayReq {
    #[serde(default)]
    name: String,
    #[serde(default = "default_vd_width")]
    width: u32,
    #[serde(default = "default_vd_height")]
    height: u32,
    #[serde(default = "default_vd_active")]
    active: bool,
}

fn default_vd_width() -> u32 {
    1280
}

fn default_vd_height() -> u32 {
    720
}

fn default_vd_active() -> bool {
    true
}

#[derive(Deserialize)]
pub(super) struct ToggleVirtualDisplayReq {
    id: u64,
    active: bool,
}

#[derive(Deserialize)]
pub(super) struct RemoveVirtualDisplayReq {
    id: u64,
}

#[derive(Deserialize)]
pub(super) struct RenameVirtualDisplayReq {
    id: u64,
    name: String,
}

#[derive(Deserialize)]
pub(super) struct SetViewerScreenReq {
    id: u64,
    #[serde(default)]
    screen_id: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct BrowseScreenReq {
    #[serde(default)]
    screen_id: Option<String>,
}

pub(super) fn default_true_opt() -> bool {
    true
}

#[derive(Deserialize)]
pub(super) struct UpdateSettingsReq {
    allow_input: Option<bool>,
    allow_annotations: Option<bool>,
    annotation_require_approval: Option<bool>,
    web_control_toggle_hotkey: Option<String>,
    exit_annotation_hotkey: Option<String>,
    hotkey_record_cancel_key: Option<String>,
    #[serde(default, alias = "privacy_blur_enabled")]
    window_mask_enabled: Option<bool>,
    #[serde(default)]
    window_mask_label: Option<String>,
    #[serde(default)]
    window_mask_style: Option<String>,
    #[serde(default)]
    window_mask_color: Option<String>,
    #[serde(default)]
    window_mask_groups: Option<Vec<crate::user_config::WindowMaskGroup>>,
    #[serde(default)]
    global_hotkeys: Option<Vec<crate::user_config::GlobalHotkeyEntry>>,
    client_cursor: Option<bool>,
    sidecar_touch: Option<bool>,
    web_client_cursor: Option<bool>,
    #[serde(alias = "max_screen_connections", alias = "max_connections")]
    max_extended_screens: Option<usize>,
    max_web_viewers: Option<usize>,
    auto_open_web_viewers: Option<bool>,
    pause_web_viewers: Option<bool>,
    view_token: Option<String>,
    disable_view_token: Option<bool>,
    rotate_view_token: Option<bool>,
    quality: Option<QualityPreset>,
    width: Option<u32>,
    height: Option<u32>,
    fps: Option<u32>,
    bitrate_mbps: Option<u32>,
    hidpi: Option<u32>,
    integer_scale: Option<bool>,
    max_pixel_edge: Option<u32>,
    adaptive_quality: Option<bool>,
    abr_sensitivity: Option<AbrSensitivity>,
    half_fps_when_unfocused: Option<bool>,
    auto_max_in_flight: Option<bool>,
    max_in_flight: Option<u32>,
    reset_video: Option<bool>,
    web_quality: Option<QualityPreset>,
    web_width: Option<u32>,
    web_height: Option<u32>,
    web_fps: Option<u32>,
    web_bitrate_mbps: Option<u32>,
    web_hidpi: Option<u32>,
    web_max_pixel_edge: Option<u32>,
    reset_web_video: Option<bool>,
    ipad_screen_mode: Option<crate::config::IpadScreenMode>,
    ipad_mirror_screen: Option<String>,
    web_independent_screen: Option<bool>,
    web_screen_mode: Option<WebScreenMode>,
    web_mirror_screen: Option<String>,
    web_require_approval: Option<bool>,
    lock_action: Option<LockAction>,
    lock_action_ipad: Option<LockAction>,
    lock_action_web: Option<LockAction>,
    lock_delay_secs: Option<u64>,
    auto_lock_on_disconnect_secs: Option<u64>,
    auth_fail_cooldown_secs: Option<u64>,
    auth_fail_max_attempts: Option<u64>,
    port_idle_close_secs: Option<u64>,
    dynamic_port_min: Option<u16>,
    dynamic_port_max: Option<u16>,
    wifi_send_timeout_secs: Option<u64>,
    power_policy: Option<crate::user_config::PowerPolicyConfig>,
    low_power_policy: Option<crate::user_config::LowPowerConfig>,
    #[serde(default)]
    host_hud: Option<crate::user_config::HostHudConfig>,
    trust_ttl_hours: Option<u64>,
    trust_cleanup_mins: Option<u64>,
    admin_cookie_ttl_hours: Option<u64>,
    tls_allow_http: Option<bool>,
    revoke_all_admin_sessions: Option<bool>,
    wifi_enabled: Option<bool>,
    p2p_relay_enabled: Option<bool>,
    low_power: Option<bool>,
    main_loop_ms: Option<u64>,
    cursor_poll_ms: Option<u64>,
    usb_retry_ms: Option<u64>,
    admin_poll_ms: Option<u64>,
    reset_polling: Option<bool>,
    gestures: Option<EdgeGesturesConfig>,
    screenshot_dir: Option<String>,
    ffmpeg_path: Option<String>,
    #[serde(default)]
    tuning_action: Option<String>,
    #[serde(default)]
    tuning_category: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteScope {
    Both,
    AdminOnly,
    ViewerOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RoutePolicy {
    scope: RouteScope,
    require_admin: bool,
}

impl RoutePolicy {
    const fn allows_scope(self, scope: ListenerScope) -> bool {
        matches!(
            (self.scope, scope),
            (RouteScope::Both, _)
                | (RouteScope::AdminOnly, ListenerScope::Admin)
                | (RouteScope::ViewerOnly, ListenerScope::Viewer)
        )
    }
}

/// Declarative allowlist of every HTTP route, its listener scope, and whether Admin auth is required.
/// Unknown routes or scope mismatches return 404; Admin-only routes without valid admin auth return 401.
fn route_policy(method: &str, path: &str) -> Option<RoutePolicy> {
    const ADMIN_AUTH: RoutePolicy = RoutePolicy {
        scope: RouteScope::AdminOnly,
        require_admin: true,
    };
    const ADMIN_PUBLIC: RoutePolicy = RoutePolicy {
        scope: RouteScope::AdminOnly,
        require_admin: false,
    };
    const VIEWER_PUBLIC: RoutePolicy = RoutePolicy {
        scope: RouteScope::ViewerOnly,
        require_admin: false,
    };
    const BOTH_PUBLIC: RoutePolicy = RoutePolicy {
        scope: RouteScope::Both,
        require_admin: false,
    };
    match (method, path) {
        ("GET", "/")
        | ("GET", "/view")
        | ("GET", "/api/auth/status")
        | ("POST", "/api/debug/event") => Some(BOTH_PUBLIC),
        ("GET", "/admin")
        | ("POST", "/api/admin/login")
        | ("POST", "/api/admin/login/challenge")
        | ("POST", "/api/admin/logout")
        | ("POST", "/api/peer/pair/request")
        | ("POST", "/api/peer/pair/poll")
        | ("POST", "/api/peer/rpc") => Some(ADMIN_PUBLIC),
        ("GET", "/ws/stream")
        | ("POST", "/api/view/login")
        | ("POST", "/api/view/request-approval")
        | ("POST", "/api/view/logout") => Some(VIEWER_PUBLIC),
        ("GET", "/api/admin/qr")
        | ("POST", "/api/admin/qr")
        | ("GET", "/api/admin/state")
        | ("GET", "/api/admin/events")
        | ("GET", "/metrics")
        | ("POST", "/api/admin/sessions/disconnect")
        | ("POST", "/api/admin/viewers/disconnect")
        | ("POST", "/api/admin/viewers/screen")
        | ("POST", "/api/admin/viewers/control")
        | ("POST", "/api/admin/viewers/annotate")
        | ("POST", "/api/admin/pending/decide")
        | ("POST", "/api/admin/trusted/add")
        | ("POST", "/api/admin/trusted/revoke")
        | ("POST", "/api/admin/trusted/auto-control")
        | ("POST", "/api/admin/trusted/rename")
        | ("POST", "/api/admin/trusted/clear-prefs")
        | ("POST", "/api/admin/settings")
        | ("GET", "/api/admin/config")
        | ("POST", "/api/admin/debug")
        | ("GET", "/api/admin/debug/bundle")
        | ("GET", "/api/admin/diagnostics/analyze")
        | ("POST", "/api/admin/diagnostics/analyze")
        | ("POST", "/api/admin/diagnostics/clear-crash")
        | ("POST", "/api/admin/config")
        | ("POST", "/api/admin/config/reload")
        | ("POST", "/api/admin/config/reset")
        | ("POST", "/api/admin/presets/apply")
        | ("POST", "/api/admin/presets/save")
        | ("POST", "/api/admin/presets/delete")
        | ("POST", "/api/admin/presets/rename")
        | ("GET", "/api/admin/screens")
        | ("POST", "/api/admin/virtual-displays")
        | ("POST", "/api/admin/virtual-displays/toggle")
        | ("POST", "/api/admin/virtual-displays/rename")
        | ("POST", "/api/admin/virtual-displays/remove")
        | ("POST", "/api/admin/sessions/screen")
        | ("POST", "/api/admin/auto-screenshot/start")
        | ("POST", "/api/admin/auto-screenshot/stop")
        | ("GET", "/api/admin/windows")
        | ("POST", "/api/admin/windows/activate")
        | ("POST", "/api/admin/windows/privacy-blur")
        | ("POST", "/api/admin/displays/identify")
        | ("POST", "/api/admin/annotations/host-draw")
        | ("POST", "/api/admin/annotations/ipad-draw")
        | ("POST", "/api/admin/annotations/undo")
        | ("POST", "/api/admin/annotations/clear")
        | ("POST", "/api/admin/hotkeys/trigger")
        | ("POST", "/api/admin/screens/browse")
        | ("GET", "/api/admin/screens/ws")
        | ("POST", "/api/admin/permissions/request")
        | ("GET", "/api/admin/system/status")
        | ("POST", "/api/admin/system/check-update")
        | ("POST", "/api/admin/system/update")
        | ("POST", "/api/admin/daemon/restart")
        | ("POST", "/api/admin/cluster/config")
        | ("POST", "/api/admin/cluster/pair/start")
        | ("POST", "/api/admin/cluster/pair/decide")
        | ("POST", "/api/admin/cluster/peers/remove")
        | ("POST", "/api/admin/cluster/peers/update")
        | ("POST", "/api/admin/cluster/peers/refresh")
        | ("POST", "/api/admin/cluster/display/claim")
        | ("POST", "/api/admin/cluster/display/switch")
        | ("POST", "/api/admin/cluster/notify") => Some(ADMIN_AUTH),
        _ => None,
    }
}

fn sanitize_http_host(raw: &str) -> Option<&str> {
    let h = raw.trim();
    if h.is_empty()
        || h.len() > 255
        || h.bytes().any(|b| {
            b <= b' ' || b == b'/' || b == b'@' || b == b'?' || b == b'#' || b == b'\\'
        })
    {
        return None;
    }
    Some(h)
}

fn host_header_hostname(safe_host: &str) -> &str {
    if let Some(rest) = safe_host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(safe_host)
    } else {
        safe_host.split(':').next().unwrap_or(safe_host)
    }
}

fn host_header_has_port(safe_host: &str) -> bool {
    if safe_host.starts_with('[') {
        safe_host.contains("]:")
    } else {
        safe_host.contains(':')
    }
}

struct RouteCtx {
    stream: WebStream,
    req: HttpRequest,
    peer: SocketAddr,
    state: Arc<WebState>,
    stop_a: Arc<AtomicBool>,
    stop_g: Arc<AtomicBool>,
    scope: ListenerScope,
    listen_ip: IpAddr,
    secure_attr: &'static str,
    admin_cookie: Option<String>,
    viewer_cookie: Option<String>,
    preview_cookie: Option<String>,
    vid_set_cookie: Option<String>,
    viewer_label: String,
    viewer_fp: String,
    loopback_auto_admin: bool,
    admin_cookie_valid: bool,
    is_admin: bool,
    is_preview: bool,
    preview_screen: Option<String>,
    is_viewer_cookie: bool,
    is_viewer: bool,
}

fn format_tls_dns_host(dns: &str, local_port: u16) -> String {
    if local_port == 443 {
        dns.to_string()
    } else {
        format!("{dns}:{local_port}")
    }
}

fn resolve_tls_redirect_host(
    stream: &WebStream,
    safe_host: Option<&str>,
    tls_dns: Option<&str>,
    host_matches_dns: bool,
    local_port: u16,
) -> Option<String> {
    if host_matches_dns {
        if let Some(h) = safe_host.filter(|h| host_header_has_port(h)) {
            return Some(h.to_string());
        }
        if let Some(dns) = tls_dns {
            return Some(format_tls_dns_host(dns, local_port));
        }
        return safe_host.map(str::to_string);
    }
    if let Some(dns) = tls_dns {
        return Some(format_tls_dns_host(dns, local_port));
    }
    // Guard against Host-header open redirect when no explicit `tls_dns` is known:
    // only reflect `Host` when its hostname is a local IP/localhost; otherwise use the
    // socket's own local IP address so an attacker cannot steer clients to external domains.
    let host_is_safe_local = safe_host.is_some_and(|h| {
        let hn = host_header_hostname(h).trim_end_matches('.');
        hn.eq_ignore_ascii_case("localhost") || hn.parse::<IpAddr>().is_ok()
    });
    if host_is_safe_local {
        return safe_host.map(str::to_string);
    }
    let local_ip = stream
        .raw_tcp()
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    Some(match local_ip {
        IpAddr::V6(v6) => format!("[{v6}]:{local_port}"),
        IpAddr::V4(v4) => format!("{v4}:{local_port}"),
    })
}

fn handle_tls_or_http_redirect(
    stream: &mut WebStream,
    req: &HttpRequest,
    state: &WebState,
    scope: ListenerScope,
) -> Result<bool> {
    if !state.tls_enabled() || stream.is_tls() {
        return Ok(false);
    }
    let fallback_port = if scope == ListenerScope::Admin {
        state.web_addr.port()
    } else {
        state
            .viewer_addr()
            .map(|a| a.port())
            .unwrap_or(state.web_addr.port())
    };
    let local_port = stream
        .raw_tcp()
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(fallback_port);
    let tls_status = state.tls_status();
    let tls_dns = tls_status
        .dns_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let safe_host = req.headers.get("host").and_then(|s| sanitize_http_host(s));
    let host_matches_dns = tls_dns.zip(safe_host).is_some_and(|(dns, h)| {
        host_header_hostname(h)
            .trim_end_matches('.')
            .eq_ignore_ascii_case(dns.trim_end_matches('.'))
    });
    let allow_plain_http = !host_matches_dns
        && (state.registry.is_tls_allow_http()
            || (scope == ListenerScope::Viewer && tls_dns.is_some()));
    if allow_plain_http {
        return Ok(false);
    }
    let req_target = if req.path.starts_with('/') {
        if let Some(q) = req.query.as_deref().filter(|q| !q.is_empty()) {
            format!("{}?{q}", req.path)
        } else {
            req.path.clone()
        }
    } else {
        "/".to_string()
    };
    let redirect_host =
        resolve_tls_redirect_host(stream, safe_host, tls_dns, host_matches_dns, local_port);
    if let Some(host_val) = redirect_host {
        let status = if host_matches_dns {
            "301 Moved Permanently"
        } else {
            "302 Found"
        };
        let loc = format!("Location: https://{host_val}{req_target}");
        let _ = send_response(stream, status, "text/plain; charset=utf-8", &[loc], b"");
    }
    stream.shutdown_both();
    Ok(true)
}

fn should_mint_viewer_id(scope: ListenerScope, req: &HttpRequest) -> bool {
    scope == ListenerScope::Viewer
        || (scope == ListenerScope::Admin && req.method == "GET" && req.path == "/view")
}

fn resolve_viewer_identity(
    cookies: &HashMap<String, String>,
    headers: &HashMap<String, String>,
    mint_vid: bool,
    secure_attr: &str,
) -> (Option<String>, String, String) {
    let existing_vid = cookies
        .get("idis_vid")
        .map(String::as_str)
        .filter(|s| s.len() >= 16 && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    let (viewer_id, vid_set_cookie) = if let Some(v) = existing_vid {
        (v.to_string(), None)
    } else if mint_vid {
        let v = generate_random_hex(16);
        // Use `SameSite=Lax` (not `Strict`) for the non-auth device identity cookie `idis_vid`
        // so top-level navigations from external apps / cross-host share links keep sending
        // the existing device identity instead of minting a new fingerprint on every visit.
        // Auth cookies (`idis_view`, `idis_admin`, `idis_preview`) remain `SameSite=Strict`.
        let hdr = format!(
            "Set-Cookie: idis_vid={v}; HttpOnly; SameSite=Lax; Path=/; Max-Age=31536000{secure_attr}"
        );
        (v, Some(hdr))
    } else {
        (String::new(), None)
    };
    let viewer_label =
        parse_web_client_label(headers.get("user-agent").map(String::as_str).unwrap_or(""));
    let viewer_fp = compute_web_viewer_fingerprint(&viewer_id, &viewer_label);
    (vid_set_cookie, viewer_label, viewer_fp)
}

fn resolve_admin_auth(
    scope: ListenerScope,
    peer: SocketAddr,
    req: &HttpRequest,
    state: &WebState,
    is_tls: bool,
    listen_ip: IpAddr,
    admin_cookie: Option<&str>,
    secure_attr: &str,
) -> (bool, bool, bool, Option<String>) {
    // Strictly isolate Admin vs Viewer privileges by listener port:
    // - Admin port (`ListenerScope::Admin`) serves Admin Console & `/api/admin/*` only.
    // - Viewer port (`ListenerScope::Viewer`, dynamic `0.0.0.0:<random_port>`) serves `/view`,
    //   `/api/view/*`, and `/ws/stream` only and NEVER grants Admin privileges (even on loopback).
    // Localhost convenience contract:
    // - On `0.0.0.0` Admin bind, direct `127.0.0.1` access with safe loopback `Host` stays passwordless
    //   while LAN / proxied / non-loopback `Host` requests require the Admin token.
    // - On `127.0.0.1` Admin bind, passing explicit `--web-admin-token` enforces password login even locally.
    if scope != ListenerScope::Admin {
        return (false, false, false, None);
    }
    let loopback_auto_admin = (!state.admin_token_explicit || !state.web_addr.ip().is_loopback())
        && is_loopback_peer(peer.ip())
        && is_safe_loopback_host(&req.headers, state.web_addr.port(), is_tls);
    if loopback_auto_admin {
        return (true, false, true, None);
    }
    let skip_rotate = req.path == "/api/admin/events"
        || req.path == "/api/admin/screens/ws"
        || req.path.starts_with("/ws/")
        || req.path == "/api/admin/logout";
    let (admin_cookie_valid, rotated) = if skip_rotate {
        (state.verify_admin_cookie(admin_cookie), None)
    } else {
        state.verify_admin_cookie_rotating(admin_cookie)
    };
    if !admin_cookie_valid && admin_cookie.is_some_and(|c| !c.is_empty()) {
        crate::metrics::inc_auth_invalid_cookie(listen_ip, "admin");
    }
    let rotated_cookie = rotated.map(|rot| {
        crate::metrics::inc_admin_session_rotations();
        tracing::debug!("admin session id rotated");
        let hdr = format!(
            "Set-Cookie: idis_admin={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure_attr}",
            rot.cookie, rot.max_age_secs
        );
        super::http::set_pending_admin_set_cookie(Some(hdr));
        rot.cookie
    });
    (false, admin_cookie_valid, admin_cookie_valid, rotated_cookie)
}

fn resolve_viewer_auth(
    scope: ListenerScope,
    state: &WebState,
    listen_ip: IpAddr,
    viewer_cookie: Option<&str>,
    preview_cookie: Option<&str>,
) -> (bool, Option<String>, bool, bool) {
    if scope != ListenerScope::Viewer {
        return (false, None, false, false);
    }
    let preview_session = state.verify_preview_cookie(preview_cookie);
    let is_preview = preview_session.is_some();
    let preview_screen = preview_session.flatten();
    let is_viewer_cookie = state.verify_viewer_cookie(viewer_cookie);
    if !is_viewer_cookie && viewer_cookie.is_some_and(|c| !c.is_empty()) {
        crate::metrics::inc_auth_invalid_cookie(listen_ip, "viewer");
    }
    (is_preview, preview_screen, is_viewer_cookie, is_viewer_cookie || is_preview)
}

fn build_route_ctx(
    stream: WebStream,
    req: HttpRequest,
    peer: SocketAddr,
    state: Arc<WebState>,
    stop_a: Arc<AtomicBool>,
    stop_g: Arc<AtomicBool>,
    scope: ListenerScope,
) -> RouteCtx {
    let is_tls = stream.is_tls();
    let secure_attr = if is_tls { "; Secure" } else { "" };
    let fallback_ip = if scope == ListenerScope::Admin {
        state.web_addr.ip()
    } else {
        state
            .viewer_addr()
            .map(|a| a.ip())
            .unwrap_or(state.web_addr.ip())
    };
    let listen_ip = stream
        .raw_tcp()
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(fallback_ip);
    super::http::set_pending_admin_set_cookie(None);
    let mut cookies = parse_cookies(&req.headers);
    let (vid_set_cookie, viewer_label, viewer_fp) = resolve_viewer_identity(
        &cookies,
        &req.headers,
        should_mint_viewer_id(scope, &req),
        secure_attr,
    );
    let admin_cookie = cookies.remove("idis_admin");
    let viewer_cookie = cookies.remove("idis_view");
    let preview_cookie = cookies.remove("idis_preview");
    let (loopback_auto_admin, admin_cookie_valid, is_admin, rotated_admin_cookie) =
        resolve_admin_auth(
            scope,
            peer,
            &req,
            &state,
            is_tls,
            listen_ip,
            admin_cookie.as_deref(),
            secure_attr,
        );
    let admin_cookie = rotated_admin_cookie.or(admin_cookie);
    let (is_preview, preview_screen, is_viewer_cookie, is_viewer) = resolve_viewer_auth(
        scope,
        &state,
        listen_ip,
        viewer_cookie.as_deref(),
        preview_cookie.as_deref(),
    );
    // Gate idle activity refresh on authenticated requests so unauthenticated LAN scanners
    // cannot perpetually defeat `--idle-exit-secs` or `--port-idle-close-secs`.
    if is_admin || is_viewer {
        state.registry.record_external_activity();
        if scope == ListenerScope::Viewer {
            state.registry.record_web_activity();
        }
    }
    RouteCtx {
        stream,
        req,
        peer,
        state,
        stop_a,
        stop_g,
        scope,
        listen_ip,
        secure_attr,
        admin_cookie,
        viewer_cookie,
        preview_cookie,
        vid_set_cookie,
        viewer_label,
        viewer_fp,
        loopback_auto_admin,
        admin_cookie_valid,
        is_admin,
        is_preview,
        preview_screen,
        is_viewer_cookie,
        is_viewer,
    }
}

fn send_not_found(stream: &mut WebStream) -> Result<()> {
    send_json(
        stream,
        "404 Not Found",
        &[],
        &serde_json::json!({ "error": "not found" }),
    )
}

fn send_invalid_json(stream: &mut WebStream) -> Result<()> {
    send_json(
        stream,
        "400 Bad Request",
        &[],
        &serde_json::json!({ "error": "invalid json" }),
    )
}

fn enforce_request_guards(ctx: &mut RouteCtx) -> Result<bool> {
    let is_peer_api = ctx.req.path.starts_with("/api/peer/");
    if ctx.req.method == "POST"
        && ((!is_peer_api && !origin_matches_host(&ctx.req.headers, ctx.stream.is_tls()))
            || !is_json_content_type(&ctx.req.headers))
    {
        send_json(
            &mut ctx.stream,
            "403 Forbidden",
            &[],
            &serde_json::json!({ "error": "origin or content-type rejected" }),
        )?;
        return Ok(false);
    }
    let Some(policy) = route_policy(ctx.req.method.as_str(), ctx.req.path.as_str()) else {
        send_not_found(&mut ctx.stream)?;
        return Ok(false);
    };
    if !policy.allows_scope(ctx.scope) {
        send_not_found(&mut ctx.stream)?;
        return Ok(false);
    }
    if policy.require_admin
        && ctx
            .req
            .headers
            .get("sec-fetch-site")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site"))
    {
        send_json(
            &mut ctx.stream,
            "403 Forbidden",
            &[],
            &serde_json::json!({ "error": "cross-site admin request rejected" }),
        )?;
        return Ok(false);
    }
    if policy.require_admin && !ctx.is_admin {
        send_json(
            &mut ctx.stream,
            "401 Unauthorized",
            &[],
            &serde_json::json!({ "error": "unauthorized" }),
        )?;
        return Ok(false);
    }
    Ok(true)
}

fn viewer_nav_fetch_flags(headers: &HashMap<String, String>) -> (bool, bool, bool) {
    let sfm_ok = headers
        .get("sec-fetch-mode")
        .map(|v| v.trim().eq_ignore_ascii_case("navigate"))
        .unwrap_or(true);
    let sfd_doc_ok = headers
        .get("sec-fetch-dest")
        .map(|v| v.trim().eq_ignore_ascii_case("document"))
        .unwrap_or(true);
    let sfd_same_site_iframe_ok = headers
        .get("sec-fetch-dest")
        .map(|v| v.trim().eq_ignore_ascii_case("iframe"))
        .unwrap_or(false)
        && headers
            .get("sec-fetch-site")
            .map(|v| {
                let s = v.trim();
                s.eq_ignore_ascii_case("same-site") || s.eq_ignore_ascii_case("same-origin")
            })
            .unwrap_or(false);
    (sfm_ok, sfd_doc_ok, sfd_same_site_iframe_ok)
}

fn try_viewer_preview_ticket(ctx: &mut RouteCtx) -> Result<bool> {
    let Some(raw_ticket) = parse_query_param(ctx.req.query.as_deref(), "ticket") else {
        return Ok(false);
    };
    let candidate = raw_ticket.trim();
    if candidate.is_empty() {
        return Ok(false);
    }
    let Some((sid, bound_screen)) = ctx.state.consume_preview_ticket(candidate) else {
        return Ok(false);
    };
    ctx.state.registry.record_external_activity();
    ctx.state.registry.record_web_activity();
    info!(
        "[web {}] Admin popup preview authenticated for screen {:?}",
        ctx.peer, bound_screen
    );
    let is_popup = parse_query_param(ctx.req.query.as_deref(), "popup").as_deref() == Some("1");
    let is_doc_pip =
        parse_query_param(ctx.req.query.as_deref(), "doc_pip").as_deref() == Some("1");
    let mut qparts: Vec<String> = Vec::new();
    if is_popup {
        qparts.push("popup=1".to_string());
    }
    if is_doc_pip {
        qparts.push("doc_pip=1".to_string());
    }
    if let Some(scr) = bound_screen.as_deref() {
        qparts.push(format!("screen={}", percent_encode_query_val(scr)));
    }
    let redirect_loc = if qparts.is_empty() {
        "Location: /view".to_string()
    } else {
        format!("Location: /view?{}", qparts.join("&"))
    };
    let secure_attr = ctx.secure_attr;
    let hdrs = vec![
        // Session cookie (no Max-Age): the preview dies with the browser
        // session and is additionally bound to the parent admin session.
        format!("Set-Cookie: idis_preview={sid}; HttpOnly; SameSite=Strict; Path=/{secure_attr}"),
        redirect_loc,
    ];
    // Never mint/overwrite `idis_vid` on a cross-site 302 redirect; let the
    // subsequent same-site `GET /view` observe any existing `idis_vid` first.
    send_response(
        &mut ctx.stream,
        "302 Found",
        "text/plain; charset=utf-8",
        &hdrs,
        b"Redirecting to preview",
    )?;
    Ok(true)
}

fn try_viewer_query_token(ctx: &mut RouteCtx) -> Result<bool> {
    let Some(raw_tok) = parse_query_param(ctx.req.query.as_deref(), "token") else {
        return Ok(false);
    };
    let candidate = raw_tok.trim();
    if candidate.is_empty() {
        return Ok(false);
    }
    if !ctx.state.check_rate_limit(ctx.peer.ip(), false) {
        crate::metrics::inc_auth_attempt(ctx.listen_ip, "viewer", "query_token", "rate_limited");
        if ctx
            .state
            .should_emit_rate_limit_log(ctx.peer.ip(), false, ctx.listen_ip)
        {
            crate::log_events::emit(crate::log_events::LogEvent::AuthRateLimited {
                peer: crate::log_events::Sensitive(&ctx.peer),
                listen_ip: crate::log_events::Sensitive(&ctx.listen_ip),
                scope: crate::log_events::Public("viewer"),
                entry: crate::log_events::Public("query_token"),
            });
        }
        send_response(
            &mut ctx.stream,
            "429 Too Many Requests",
            "text/plain; charset=utf-8",
            &[],
            "尝试次数过多，请 1 分钟后再试".as_bytes(),
        )?;
        return Ok(true);
    }
    if let Some(sid) = ctx
        .state
        .login_viewer_with_token(candidate, ctx.viewer_cookie.as_deref())
    {
        ctx.state.clear_login_failures(ctx.peer.ip(), false);
        crate::metrics::inc_auth_attempt(ctx.listen_ip, "viewer", "query_token", "success");
        ctx.state.registry.record_external_activity();
        ctx.state.registry.record_web_activity();
        info!(
            "[web {}] Extended-screen viewer authenticated via URL ?token=",
            ctx.peer
        );
        let secure_attr = ctx.secure_attr;
        let hdrs = vec![
            format!(
                "Set-Cookie: idis_view={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure_attr}",
                SESSION_TTL.as_secs()
            ),
            "Location: /view".to_string(),
        ];
        // Never mint/overwrite `idis_vid` on a `GET /view?token=` 302 redirect:
        // if the link was opened cross-site and a strict client omitted cookies,
        // setting a new `idis_vid` here would clobber the user's trusted identity.
        // The redirected same-site `GET /view` will preserve existing `idis_vid`
        // or mint one only if truly absent.
        send_response(
            &mut ctx.stream,
            "302 Found",
            "text/plain; charset=utf-8",
            &hdrs,
            b"Redirecting to /view",
        )?;
        return Ok(true);
    }
    if ctx
        .state
        .record_login_failure(ctx.peer.ip(), false, ctx.listen_ip)
    {
        emit_auth_ban_triggered(ctx, "viewer", "query_token");
    }
    crate::metrics::inc_auth_attempt(ctx.listen_ip, "viewer", "query_token", "invalid_token");
    crate::log_events::emit(crate::log_events::LogEvent::ViewerPasscodeFailed {
        peer: crate::log_events::Sensitive(&ctx.peer),
    });
    Ok(false)
}

/// Emit the `rate_limited` auth metric, host main-display security alert, and throttled
/// `[IDIS-1205]` event when a failure triggers a new exponential-backoff ban.
fn emit_auth_ban_triggered(ctx: &RouteCtx, scope: &'static str, entry: &'static str) {
    crate::metrics::inc_auth_attempt(ctx.listen_ip, scope, entry, "rate_limited");
    let ban_secs = ctx.state.ban_remaining_secs(ctx.peer.ip());
    ctx.state
        .registry
        .notify_brute_force_ban(ctx.peer.ip(), ban_secs);
    let is_admin = scope == "admin";
    if ctx
        .state
        .should_emit_rate_limit_log(ctx.peer.ip(), is_admin, ctx.listen_ip)
    {
        crate::log_events::emit(crate::log_events::LogEvent::AuthRateLimited {
            peer: crate::log_events::Sensitive(&ctx.peer),
            listen_ip: crate::log_events::Sensitive(&ctx.listen_ip),
            scope: crate::log_events::Public(scope),
            entry: crate::log_events::Public(entry),
        });
    }
}

fn build_popup_frame_ancestors(headers: &HashMap<String, String>, admin_port: u16) -> String {
    let mut origins = vec![
        "'self'".to_string(),
        format!("http://localhost:{admin_port}"),
        format!("http://127.0.0.1:{admin_port}"),
        format!("https://localhost:{admin_port}"),
        format!("https://127.0.0.1:{admin_port}"),
    ];
    if let Some(raw_host) = headers.get("host") {
        let trimmed = raw_host.trim();
        let host_only = if trimmed.starts_with('[') {
            // Chromium rejects bracketed IPv6 literals in CSP `frame-ancestors`.
            ""
        } else {
            trimmed.split(':').next().unwrap_or("").trim()
        };
        let valid_host = !host_only.is_empty()
            && host_only.len() <= 128
            && host_only
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if valid_host {
            let http_origin = format!("http://{host_only}:{admin_port}");
            let https_origin = format!("https://{host_only}:{admin_port}");
            if !origins.contains(&http_origin) {
                origins.push(http_origin);
            }
            if !origins.contains(&https_origin) {
                origins.push(https_origin);
            }
        }
    }
    origins.join(" ")
}

fn handle_viewer_page(ctx: &mut RouteCtx) -> Result<()> {
    // Standalone viewer authentication via URL parameter `/view?token=xxx`:
    // Strictly validates against `view_token` only (never accepts `admin_token`),
    // enforces per-IP rate limiting, sets an HttpOnly session cookie, and redirects
    // to `/view` so the secret token is stripped from the browser URL bar.
    // Only process `?token=` on top-level document navigations (`Sec-Fetch-Mode: navigate`
    // and `Sec-Fetch-Dest: document`, when sent by modern browsers) so `<img>`/`<iframe>`/
    // `fetch` subresource tags cannot trigger login-CSRF or rate-limit lockouts, while
    // shared direct links from chat/email/QR scanners (`Sec-Fetch-Site: cross-site`) still work.
    let (sfm_ok, sfd_doc_ok, sfd_same_site_iframe_ok) = viewer_nav_fetch_flags(&ctx.req.headers);
    if sfm_ok && (sfd_doc_ok || sfd_same_site_iframe_ok) && try_viewer_preview_ticket(ctx)? {
        return Ok(());
    }
    if sfm_ok && sfd_doc_ok && try_viewer_query_token(ctx)? {
        return Ok(());
    }
    let mut extra: Vec<String> = if ctx.is_viewer || ctx.is_admin {
        ctx.vid_set_cookie.take().into_iter().collect()
    } else {
        Vec::new()
    };
    let is_popup_preview =
        ctx.is_preview && parse_query_param(ctx.req.query.as_deref(), "popup").as_deref() == Some("1");
    let popup_frame_ancestors = if is_popup_preview {
        Some(build_popup_frame_ancestors(
            &ctx.req.headers,
            ctx.state.web_addr.port(),
        ))
    } else {
        None
    };
    let connect_src = csp_connect_src_for_host(&ctx.req.headers);
    extra.push("Vary: Accept-Encoding".to_string());
    let body: &[u8] = if client_accepts_gzip(&ctx.req.headers) {
        extra.push("Content-Encoding: gzip".to_string());
        VIEWER_HTML_GZ
    } else {
        viewer_html_plain()
    };
    send_viewer_html_response(
        &mut ctx.stream,
        &extra,
        body,
        popup_frame_ancestors.as_deref(),
        &connect_src,
    )
}

const SCREEN_LOW_POWER_PAUSED_HTML: &str = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>网页副屏已暂停</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f5f7fa;color:#1f2937;padding:24px;box-sizing:border-box}
.card{max-width:420px;width:100%;background:#fff;border:1px solid #e5e7eb;border-radius:14px;padding:28px 24px;box-shadow:0 8px 24px rgba(15,23,42,.08);text-align:center}
h1{margin:0 0 10px;font-size:18px;font-weight:600}
p{margin:0 0 20px;font-size:14px;line-height:1.6;color:#4b5563}
a{display:inline-block;padding:10px 18px;border-radius:8px;background:#2563eb;color:#fff;text-decoration:none;font-size:14px;font-weight:500}
</style>
</head>
<body>
<main class="card">
<h1>网页副屏观看已暂停</h1>
<p>当前主机处于极简省电模式，已自动暂停网页副屏分享。请在管理端关闭省电暂停策略后再试。</p>
<a href="/">返回管理端</a>
</main>
</body>
</html>"#;

fn format_url_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

fn is_valid_dns_or_ipv4_host(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn parse_safe_screen_host(raw: &str) -> Option<String> {
    let safe = sanitize_http_host(raw)?;
    if let Some(rest) = safe.strip_prefix('[') {
        let (v6, after) = rest.split_once(']')?;
        if v6.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if !after.is_empty()
            && after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .is_none()
        {
            return None;
        }
        return Some(format!("[{v6}]"));
    }
    let host = match safe.split_once(':') {
        Some((h, port)) => {
            port.parse::<u16>().ok()?;
            h
        }
        None => safe,
    };
    is_valid_dns_or_ipv4_host(host).then(|| host.to_string())
}

fn resolve_screen_target_host(headers: &HashMap<String, String>, listen_ip: IpAddr) -> String {
    headers
        .get("host")
        .and_then(|raw| parse_safe_screen_host(raw))
        .unwrap_or_else(|| format_url_host(listen_ip))
}

fn sanitize_screen_id(raw: String) -> Option<String> {
    let s = raw.trim().to_string();
    (!s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-')))
    .then_some(s)
}

fn parse_screen_query_id(query: Option<&str>) -> Option<String> {
    parse_query_param(query, "id")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| parse_query_param(query, "screen"))
        .and_then(sanitize_screen_id)
}

fn build_screen_next_path(screen_id: Option<&str>) -> String {
    match screen_id {
        Some(scr) => format!("/view?id={scr}"),
        None => "/view".to_string(),
    }
}

fn build_screen_viewer_location(
    scheme: &str,
    target_host: &str,
    viewer_port: u16,
    screen_id: Option<&str>,
    view_token: &str,
) -> String {
    let mut loc = format!("{scheme}://{target_host}:{viewer_port}/view");
    if let Some(scr) = screen_id {
        loc.push_str("?screen=");
        loc.push_str(scr);
    }
    loc.push_str("#token=");
    loc.push_str(&percent_encode_query_val(view_token));
    loc
}

fn promote_admin_screen_browser_controller(ctx: &RouteCtx) {
    ctx.state.approve_web_viewer_once(&ctx.viewer_fp);
    if !ctx
        .state
        .registry
        .trust_store()
        .is_trusted(Some(&ctx.viewer_fp))
    {
        let _ = ctx.state.registry.trust_device_and_save(
            &ctx.viewer_fp,
            "",
            &ctx.viewer_label,
            "Web Browser",
        );
    }
    let _ = ctx
        .state
        .registry
        .set_trusted_auto_web_control(&ctx.viewer_fp, true);
    ctx.state.grant_web_viewer_once_control(&ctx.viewer_fp);
}

fn extract_origin_from_url(raw: &str) -> Option<&str> {
    let s = raw.trim();
    let scheme_end = s.find("://")?;
    let after_scheme = &s[scheme_end + 3..];
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let origin = &s[..scheme_end + 3 + auth_end];
    (!origin.is_empty()).then_some(origin)
}

fn is_safe_admin_view_navigation(headers: &HashMap<String, String>, is_tls: bool) -> bool {
    if headers
        .get("sec-fetch-mode")
        .is_some_and(|v| !v.trim().eq_ignore_ascii_case("navigate"))
    {
        return false;
    }
    if headers
        .get("sec-fetch-dest")
        .is_some_and(|v| !v.trim().eq_ignore_ascii_case("document"))
    {
        return false;
    }
    if headers.get("sec-fetch-site").is_some_and(|v| {
        let s = v.trim();
        !s.eq_ignore_ascii_case("same-origin") && !s.eq_ignore_ascii_case("none")
    }) {
        return false;
    }
    if headers.contains_key("origin") && !origin_matches_host(headers, is_tls) {
        return false;
    }
    if !headers.contains_key("sec-fetch-site") {
        if let Some(referer) = headers.get("referer") {
            let Some(ref_origin) = extract_origin_from_url(referer) else {
                return false;
            };
            let mut synthetic = headers.clone();
            synthetic.insert("origin".to_string(), ref_origin.to_string());
            if !origin_matches_host(&synthetic, is_tls) {
                return false;
            }
        }
    }
    true
}

fn handle_admin_screen_redirect(ctx: &mut RouteCtx) -> Result<()> {
    if !is_safe_admin_view_navigation(&ctx.req.headers, ctx.stream.is_tls()) {
        return send_response(
            &mut ctx.stream,
            "403 Forbidden",
            "text/plain; charset=utf-8",
            &[],
            b"forbidden",
        );
    }
    let screen_id = parse_screen_query_id(ctx.req.query.as_deref());
    if !ctx.is_admin {
        let next = build_screen_next_path(screen_id.as_deref());
        let loc = format!("Location: /?next={}", percent_encode_query_val(&next));
        return send_response(
            &mut ctx.stream,
            "302 Found",
            "text/plain; charset=utf-8",
            &[loc],
            b"Redirecting to Admin login",
        );
    }
    if ctx.state.registry.is_low_power_web_paused() {
        return send_response(
            &mut ctx.stream,
            "503 Service Unavailable",
            "text/html; charset=utf-8",
            &[],
            SCREEN_LOW_POWER_PAUSED_HTML.as_bytes(),
        );
    }
    if ctx.state.registry.max_web_viewers() == 0 {
        ctx.state.registry.auto_open_web_viewers_runtime();
    }
    let view_token = ctx.state.ensure_view_token();
    ctx.state.sync_viewer_listener();
    ctx.state.registry.record_external_activity();
    ctx.state.registry.record_web_activity();
    promote_admin_screen_browser_controller(ctx);

    let viewer_port = ctx
        .state
        .viewer_addr()
        .map(|a| a.port())
        .unwrap_or_else(|| ctx.state.web_addr.port());
    let target_host = resolve_screen_target_host(&ctx.req.headers, ctx.listen_ip);
    let scheme = if !ctx.secure_attr.is_empty() {
        "https"
    } else {
        "http"
    };
    let resolved_screen = match screen_id {
        Some(explicit) => explicit,
        None => ctx.state.registry.resolve_default_admin_view_screen(),
    };
    let loc = build_screen_viewer_location(
        scheme,
        &target_host,
        viewer_port,
        Some(resolved_screen.as_str()),
        &view_token,
    );
    let mut extra = vec![format!("Location: {loc}")];
    if let Some(vc) = ctx.vid_set_cookie.take() {
        extra.push(vc);
    }
    send_response(
        &mut ctx.stream,
        "302 Found",
        "text/plain; charset=utf-8",
        &extra,
        b"Redirecting to Web Viewer",
    )
}

fn handle_admin_page(ctx: &mut RouteCtx) -> Result<()> {
    let connect_src = csp_connect_src_for_host(&ctx.req.headers);
    let frame_src = csp_frame_src_for_host(&ctx.req.headers);
    let mut extra = vec!["Vary: Accept-Encoding".to_string()];
    let body: &[u8] = if client_accepts_gzip(&ctx.req.headers) {
        extra.push("Content-Encoding: gzip".to_string());
        ADMIN_HTML_GZ
    } else {
        admin_html_plain()
    };
    send_admin_html_response(&mut ctx.stream, &extra, body, &connect_src, &frame_src)
}

fn handle_root_page(ctx: &mut RouteCtx) -> Result<()> {
    if ctx.scope == ListenerScope::Viewer {
        let loc = match ctx.req.query.as_deref().filter(|q| !q.is_empty()) {
            Some(q) => format!("Location: /view?{q}"),
            None => "Location: /view".to_string(),
        };
        return send_response(
            &mut ctx.stream,
            "302 Found",
            "text/plain; charset=utf-8",
            &[loc],
            b"Redirecting to /view",
        );
    }
    handle_admin_page(ctx)
}

fn handle_auth_status(ctx: &mut RouteCtx) -> Result<()> {
    let viewer_enabled = ctx.state.view_token.lock().unwrap().is_some() || ctx.is_preview;
    let authed = ctx.is_viewer || ctx.is_admin;
    let mut body = serde_json::json!({
        "admin_logged_in": ctx.is_admin,
        "admin_auth_required": ctx.scope == ListenerScope::Admin && !ctx.loopback_auto_admin && ctx.state.admin_token.is_some(),
        "viewer_logged_in": if ctx.scope == ListenerScope::Viewer { ctx.is_viewer } else { ctx.is_admin },
        "viewer_enabled": viewer_enabled,
        "viewer_is_preview": ctx.is_preview,
        "can_switch_screen": ctx.is_admin || ctx.is_preview,
        "viewer_target_screen": ctx.preview_screen,
    });
    if authed {
        // Refresh OS lock state on demand (without cutting active sessions' grace windows)
        // so a viewer recovering after zero-wakeup idle standby sees the live unlock state
        // instead of a stale `host_lock_disconnect_blocked: true` lockout (Iter-6 P1-C1).
        // On the Admin port, dispatch transitions asynchronously so FFmpeg restarts never
        // stall admin HTTP requests.
        if ctx.scope == ListenerScope::Viewer {
            ctx.state.registry.refresh_host_lock_state_now(false);
        } else {
            ctx.state.trigger_async_lock_refresh();
        }
        body["total_screen_connections"] =
            serde_json::json!(ctx.state.registry.total_screen_connections());
        body["max_extended_screens"] =
            serde_json::json!(ctx.state.registry.max_extended_screens());
        body["max_web_viewers"] = serde_json::json!(ctx.state.registry.max_web_viewers());
        body["active_web_viewers"] = serde_json::json!(ctx.state.registry.active_web_viewers());
        body["max_screen_connections"] =
            serde_json::json!(ctx.state.registry.max_extended_screens());
        body["web_independent_screen"] =
            serde_json::json!(ctx.state.registry.is_web_independent_screen());
        body["web_screen_mode"] = serde_json::json!(ctx.state.registry.web_screen_mode());
        body["web_require_approval"] =
            serde_json::json!(ctx.state.registry.is_web_require_approval());
        body["viewer_approved"] = serde_json::json!(
            ctx.is_preview || ctx.state.is_web_viewer_approved(ctx.is_admin, Some(&ctx.viewer_fp))
        );
        body["viewer_fingerprint"] = serde_json::json!(ctx.viewer_fp);
        body["viewer_label"] = serde_json::json!(ctx.viewer_label);
        if ctx.is_preview {
            body["viewer_screen_label"] = serde_json::json!(ctx
                .state
                .registry
                .describe_target_screen(ctx.preview_screen.as_deref()));
        }
        body["supports_independent_web_screen"] =
            serde_json::json!(ctx.state.registry.supports_independent_web_screen());
        body["host_lock_disconnect_blocked"] =
            serde_json::json!(ctx.state.registry.is_web_lock_disconnect_admit_blocked());
        body["debug_enabled"] = serde_json::json!(crate::debug_trace::is_enabled());
        body["debug_trace_active"] = serde_json::json!(crate::debug_trace::is_enabled());
        body["debug_logging_enabled"] =
            serde_json::json!(crate::debug_trace::is_debug_logging_enabled());
    }
    let extra: Vec<String> = ctx.vid_set_cookie.take().into_iter().collect();
    send_json(&mut ctx.stream, "200 OK", &extra, &body)
}

fn handle_debug_event(ctx: &mut RouteCtx) -> Result<()> {
    if !ctx.is_admin && !ctx.is_viewer {
        return send_json(
            &mut ctx.stream,
            "401 Unauthorized",
            &[],
            &serde_json::json!({ "error": "unauthorized" }),
        );
    }
    if !ctx.state.check_debug_event_rate(ctx.peer.ip()) {
        return send_json(
            &mut ctx.stream,
            "429 Too Many Requests",
            &[],
            &serde_json::json!({ "error": "debug event rate limit exceeded" }),
        );
    }
    let max_debug_body = if ctx.is_admin { 4096 } else { 512 };
    if ctx.req.body.len() > max_debug_body {
        return send_json(
            &mut ctx.stream,
            "413 Payload Too Large",
            &[],
            &serde_json::json!({ "error": "debug event too large" }),
        );
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&ctx.req.body) {
        let raw_name = val
            .get("event")
            .and_then(|v| v.as_str())
            .unwrap_or("ui_event");
        let ev_name: String = raw_name
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        let is_critical_fault = crate::diagnostics::is_critical_browser_fault(&ev_name);
        if !crate::debug_trace::is_enabled() && !is_critical_fault {
            return send_json(
                &mut ctx.stream,
                "200 OK",
                &[],
                &serde_json::json!({ "ok": false }),
            );
        }
        let data = val
            .get("data")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        let clean_payload = crate::debug_trace::sanitize_json_value(serde_json::json!({
            "peer": crate::debug_trace::redact_bundle_network_text(&ctx.peer.ip().to_string()),
            "role": if ctx.is_admin { "admin" } else { "viewer" },
            "detail": data,
        }));
        let ev_non_empty = (!ev_name.is_empty()).then_some(ev_name.as_str());
        // Critical browser player faults (MSE/PiP/JS/WS errors) always enter the bounded
        // sanitized in-memory trace ring (`browser_fault`) so self-check catches them even
        // without `--debug`. Routine viewer telemetry still uses `"log"` category only.
        if is_critical_fault {
            crate::metrics::inc_browser_fault(&ev_name);
            crate::debug_trace::record("browser_fault", &ev_name, clean_payload);
        } else if ctx.is_admin {
            crate::debug_trace::record(
                "web_ui",
                ev_non_empty.unwrap_or("ui_event"),
                clean_payload,
            );
        } else {
            crate::debug_trace::record(
                "log",
                ev_non_empty.unwrap_or("viewer_ui_event"),
                clean_payload,
            );
        }
    }
    send_json(
        &mut ctx.stream,
        "200 OK",
        &[],
        &serde_json::json!({ "ok": true }),
    )
}

fn handle_admin_login(ctx: &mut RouteCtx) -> Result<()> {
    if ctx.loopback_auto_admin {
        return send_json(
            &mut ctx.stream,
            "200 OK",
            &[],
            &serde_json::json!({ "ok": true }),
        );
    }
    let Some(expected) = ctx.state.admin_token.as_deref() else {
        return send_json(
            &mut ctx.stream,
            "403 Forbidden",
            &[],
            &serde_json::json!({ "error": "forbidden" }),
        );
    };
    if !ctx.state.check_rate_limit(ctx.peer.ip(), true) {
        return send_login_rate_limited(ctx, true);
    }
    let Ok(payload) = serde_json::from_slice::<AdminLoginReq>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    let (Some(nonce), Some(proof)) = (payload.nonce, payload.proof) else {
        return send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "登录协议已升级，请刷新页面或升级客户端" }),
        );
    };
    let fresh = ctx
        .state
        .login_challenges
        .lock()
        .unwrap()
        .consume(nonce.trim(), ctx.peer.ip(), Instant::now());
    if !fresh {
        return send_admin_login_failure(ctx, "bad_nonce");
    }
    let salt = ctx.state.auth_store.lock().unwrap().login_salt();
    let key = ctx
        .state
        .login_key_cache
        .lock()
        .unwrap()
        .key_for(expected, salt);
    let want = super::login_challenge::expected_proof(&key, nonce.trim());
    if !ct_eq(&proof.trim().to_ascii_lowercase(), &want) {
        return send_admin_login_failure(ctx, "invalid_token");
    }
    ctx.state.clear_login_failures(ctx.peer.ip(), true);
    crate::metrics::inc_auth_attempt(ctx.listen_ip, "admin", "login", "success");
    ctx.state.registry.record_external_activity();
    ctx.state.revoke_admin_cookie(ctx.admin_cookie.as_deref());
    let (sid, ttl_secs) = ctx.state.create_admin_session_with_ttl();
    info!(
        "[web {}] Admin logged in (cookie_ttl={}h)",
        ctx.peer,
        ctx.state.registry.admin_cookie_ttl_hours()
    );
    let secure_attr = ctx.secure_attr;
    let cookie = format!(
        "Set-Cookie: idis_admin={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ttl_secs}{secure_attr}"
    );
    send_json(
        &mut ctx.stream,
        "200 OK",
        &[cookie],
        &serde_json::json!({
            "ok": true,
            "admin_cookie_ttl_hours": ctx.state.registry.admin_cookie_ttl_hours(),
        }),
    )
}

fn send_login_rate_limited(ctx: &mut RouteCtx, emit_log: bool) -> Result<()> {
    crate::metrics::inc_auth_attempt(ctx.listen_ip, "admin", "login", "rate_limited");
    if emit_log
        && ctx
            .state
            .should_emit_rate_limit_log(ctx.peer.ip(), true, ctx.listen_ip)
    {
        crate::log_events::emit(crate::log_events::LogEvent::AuthRateLimited {
            peer: crate::log_events::Sensitive(&ctx.peer),
            listen_ip: crate::log_events::Sensitive(&ctx.listen_ip),
            scope: crate::log_events::Public("admin"),
            entry: crate::log_events::Public("login"),
        });
    }
    send_json(
        &mut ctx.stream,
        "429 Too Many Requests",
        &[],
        &serde_json::json!({ "error": "登录失败次数过多，请 1 分钟后再试" }),
    )
}

fn send_admin_login_failure(ctx: &mut RouteCtx, label: &str) -> Result<()> {
    if ctx
        .state
        .record_login_failure(ctx.peer.ip(), true, ctx.listen_ip)
    {
        emit_auth_ban_triggered(ctx, "admin", "login");
    }
    crate::metrics::inc_auth_attempt(ctx.listen_ip, "admin", "login", label);
    crate::log_events::emit(crate::log_events::LogEvent::AdminLoginFailed {
        peer: crate::log_events::Sensitive(&ctx.peer),
    });
    send_json(
        &mut ctx.stream,
        "401 Unauthorized",
        &[],
        &serde_json::json!({ "error": "管理员口令错误" }),
    )
}

/// `POST /api/admin/login/challenge`: mint a single-use nonce plus the PBKDF2 parameters.
fn handle_admin_login_challenge(ctx: &mut RouteCtx) -> Result<()> {
    if ctx.state.admin_token.is_none() {
        return send_json(
            &mut ctx.stream,
            "403 Forbidden",
            &[],
            &serde_json::json!({ "error": "forbidden" }),
        );
    }
    if !ctx.state.check_rate_limit(ctx.peer.ip(), true) {
        return send_login_rate_limited(ctx, false);
    }
    let nonce = ctx
        .state
        .login_challenges
        .lock()
        .unwrap()
        .issue(ctx.peer.ip(), Instant::now());
    let salt = ctx.state.auth_store.lock().unwrap().login_salt();
    send_json(
        &mut ctx.stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "nonce": nonce,
            "salt": crate::util::hex_lower(&salt),
            "iterations": super::login_challenge::ADMIN_LOGIN_PBKDF2_ITERATIONS,
        }),
    )
}

fn handle_admin_logout(ctx: &mut RouteCtx) -> Result<()> {
    if ctx.admin_cookie_valid {
        if let Some(tok) = ctx.admin_cookie.as_deref() {
            ctx.state.registry.kick_web_viewers_by_tag(tok);
            // End every popup / Document PiP preview minted by this admin session as well.
            for preview_sid in ctx.state.revoke_preview_sessions_for_admin(tok) {
                ctx.state.registry.kick_web_viewers_by_tag(&preview_sid);
            }
        }
        ctx.state.revoke_admin_cookie(ctx.admin_cookie.as_deref());
        ctx.state.registry.notify_lifecycle_wakeup();
        ctx.state.sync_viewer_listener();
    }
    let secure_attr = ctx.secure_attr;
    let clear = format!(
        "Set-Cookie: idis_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_attr}"
    );
    send_json(
        &mut ctx.stream,
        "200 OK",
        &[clear],
        &serde_json::json!({ "ok": true }),
    )
}

fn handle_admin_auth_routes(ctx: &mut RouteCtx) -> Result<()> {
    match ctx.req.path.as_str() {
        "/api/admin/login" => handle_admin_login(ctx),
        "/api/admin/login/challenge" => handle_admin_login_challenge(ctx),
        "/api/admin/logout" => handle_admin_logout(ctx),
        _ => send_not_found(&mut ctx.stream),
    }
}

fn handle_viewer_login(ctx: &mut RouteCtx) -> Result<()> {
    if ctx.state.view_token.lock().unwrap().is_none() {
        return send_json(
            &mut ctx.stream,
            "403 Forbidden",
            &[],
            &serde_json::json!({ "error": "管理员尚未开启网页副屏观看口令" }),
        );
    }
    if !ctx.state.check_rate_limit(ctx.peer.ip(), false) {
        crate::metrics::inc_auth_attempt(ctx.listen_ip, "viewer", "login", "rate_limited");
        if ctx
            .state
            .should_emit_rate_limit_log(ctx.peer.ip(), false, ctx.listen_ip)
        {
            crate::log_events::emit(crate::log_events::LogEvent::AuthRateLimited {
                peer: crate::log_events::Sensitive(&ctx.peer),
                listen_ip: crate::log_events::Sensitive(&ctx.listen_ip),
                scope: crate::log_events::Public("viewer"),
                entry: crate::log_events::Public("login"),
            });
        }
        return send_json(
            &mut ctx.stream,
            "429 Too Many Requests",
            &[],
            &serde_json::json!({ "error": "尝试次数过多，请 1 分钟后再试" }),
        );
    }
    let Ok(payload) = serde_json::from_slice::<LoginReq>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    if let Some(sid) = ctx
        .state
        .login_viewer_with_token(payload.token.trim(), ctx.viewer_cookie.as_deref())
    {
        ctx.state.clear_login_failures(ctx.peer.ip(), false);
        crate::metrics::inc_auth_attempt(ctx.listen_ip, "viewer", "login", "success");
        ctx.state.registry.record_external_activity();
        ctx.state.registry.record_web_activity();
        info!("[web {}] Extended-screen viewer authenticated", ctx.peer);
        let secure_attr = ctx.secure_attr;
        let mut hdrs = vec![format!(
            "Set-Cookie: idis_view={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure_attr}",
            SESSION_TTL.as_secs()
        )];
        if let Some(vc) = ctx.vid_set_cookie.take() {
            hdrs.push(vc);
        }
        send_json(
            &mut ctx.stream,
            "200 OK",
            &hdrs,
            &serde_json::json!({ "ok": true }),
        )
    } else {
        if ctx
            .state
            .record_login_failure(ctx.peer.ip(), false, ctx.listen_ip)
        {
            emit_auth_ban_triggered(ctx, "viewer", "login");
        }
        crate::metrics::inc_auth_attempt(ctx.listen_ip, "viewer", "login", "invalid_token");
        crate::log_events::emit(crate::log_events::LogEvent::ViewerPasscodeFailed {
            peer: crate::log_events::Sensitive(&ctx.peer),
        });
        send_json(
            &mut ctx.stream,
            "401 Unauthorized",
            &[],
            &serde_json::json!({ "error": "观看口令错误" }),
        )
    }
}

fn send_viewer_session_expired(
    stream: &mut WebStream,
    extra: &[String],
    peer_closed: bool,
) -> Result<()> {
    if peer_closed {
        return Ok(());
    }
    send_json(
        stream,
        "401 Unauthorized",
        extra,
        &serde_json::json!({
            "ok": false,
            "approved": false,
            "error": "会话已失效，请重新登录",
        }),
    )
}

fn finish_viewer_approval_decision(
    ctx: &mut RouteCtx,
    decision: ConfirmDecision,
    extra: &[String],
) -> Result<()> {
    // Final guard against ghost approval/trust if the browser tab closed (FIN/RST),
    // logged out, or the admin rotated/disabled `view_token` while waiting (P1-C1).
    let peer_closed = crate::transport::is_tcp_peer_closed(ctx.stream.raw_tcp());
    let still_authed =
        ctx.is_admin || ctx.state.verify_viewer_cookie(ctx.viewer_cookie.as_deref());
    match decision {
        ConfirmDecision::AllowAndTrust => {
            if peer_closed || !still_authed {
                info!(
                    "[web {}] Web viewer disconnected or session invalidated before AllowAndTrust completed; skipping trust persistence",
                    ctx.peer
                );
                return send_viewer_session_expired(&mut ctx.stream, extra, peer_closed);
            }
            if let Err(e) = ctx.state.registry.trust_device_and_save(
                &ctx.viewer_fp,
                "",
                &ctx.viewer_label,
                "Web Browser",
            ) {
                warn!(
                    "[web {}] Failed to persist trusted web viewer: {e:#}",
                    ctx.peer
                );
                ctx.state.approve_web_viewer_once(&ctx.viewer_fp);
            }
            send_json(
                &mut ctx.stream,
                "200 OK",
                extra,
                &serde_json::json!({
                    "ok": true,
                    "approved": true,
                    "decision": "allow_and_trust",
                    "fingerprint": ctx.viewer_fp,
                }),
            )
        }
        ConfirmDecision::AllowOnce => {
            if peer_closed || !still_authed {
                info!(
                    "[web {}] Web viewer disconnected or session invalidated before AllowOnce completed; skipping one-time approval",
                    ctx.peer
                );
                return send_viewer_session_expired(&mut ctx.stream, extra, peer_closed);
            }
            ctx.state.approve_web_viewer_once(&ctx.viewer_fp);
            send_json(
                &mut ctx.stream,
                "200 OK",
                extra,
                &serde_json::json!({
                    "ok": true,
                    "approved": true,
                    "decision": "allow_once",
                    "fingerprint": ctx.viewer_fp,
                }),
            )
        }
        ConfirmDecision::Deny => {
            if !still_authed && !peer_closed {
                return send_viewer_session_expired(&mut ctx.stream, extra, false);
            }
            send_json(
                &mut ctx.stream,
                "403 Forbidden",
                extra,
                &serde_json::json!({
                    "ok": false,
                    "approved": false,
                    "decision": "deny",
                    "error": "管理员拒绝了本次观看请求或审批超时",
                }),
            )
        }
    }
}

fn handle_viewer_request_approval(ctx: &mut RouteCtx) -> Result<()> {
    if !ctx.is_viewer && !ctx.is_admin {
        return send_json(
            &mut ctx.stream,
            "401 Unauthorized",
            &[],
            &serde_json::json!({ "error": "viewer authentication required" }),
        );
    }
    let extra: Vec<String> = ctx.vid_set_cookie.take().into_iter().collect();
    if ctx
        .state
        .is_web_viewer_approved(ctx.is_admin, Some(&ctx.viewer_fp))
    {
        return send_json(
            &mut ctx.stream,
            "200 OK",
            &extra,
            &serde_json::json!({
                "ok": true,
                "approved": true,
                "decision": "trusted",
                "fingerprint": ctx.viewer_fp,
            }),
        );
    }
    if ctx.state.registry.is_low_power_trusted_only() || ctx.state.registry.config().no_confirm {
        return send_json(
            &mut ctx.stream,
            "403 Forbidden",
            &extra,
            &serde_json::json!({
                "ok": false,
                "approved": false,
                "decision": "deny",
                "error": "当前处于严格/低电量模式，仅允许已受信设备观看",
            }),
        );
    }
    let pending = PendingDevice {
        session_id: 0,
        addr: ctx.peer.ip().to_string(),
        fingerprint: ctx.viewer_fp.clone(),
        uid: String::new(),
        name: ctx.viewer_label.clone(),
        model: "Web Browser".to_string(),
        is_usb: false,
        is_web: true,
    };
    let decision = ctx
        .state
        .enqueue_pending_approval_with_liveness(&pending, || {
            crate::transport::is_tcp_peer_closed(ctx.stream.raw_tcp())
        });
    finish_viewer_approval_decision(ctx, decision, &extra)
}

fn handle_viewer_logout(ctx: &mut RouteCtx) -> Result<()> {
    // Only mutate viewer state when the caller actually owns a valid viewer/preview session
    // or open approval for this fingerprint; always clear browser cookies cleanly.
    if ctx.is_viewer_cookie || ctx.is_preview {
        // Revoke the viewer session cookie FIRST so any concurrent waking `request-approval`
        // handler sees `still_authed == false` and skips ghost trust / AllowOnce (Iter-6 P1-C3).
        if ctx.is_viewer_cookie {
            ctx.state.revoke_viewer_cookie(ctx.viewer_cookie.as_deref());
            if let Some(tok) = ctx.viewer_cookie.as_deref() {
                ctx.state.registry.kick_web_viewers_by_tag(tok);
            }
        }
        if ctx.is_preview {
            ctx.state
                .revoke_preview_cookie(ctx.preview_cookie.as_deref());
            if let Some(tok) = ctx.preview_cookie.as_deref() {
                ctx.state.registry.kick_web_viewers_by_tag(tok);
            }
        }
        ctx.state.cancel_pending_web_approvals(Some(&ctx.viewer_fp));
        ctx.state.revoke_web_viewer_once(&ctx.viewer_fp);
        ctx.state
            .registry
            .kick_web_viewers_by_fingerprint(&ctx.viewer_fp);
        ctx.state.sync_viewer_listener();
    } else {
        ctx.state.cancel_pending_web_approvals(Some(&ctx.viewer_fp));
    }
    let secure_attr = ctx.secure_attr;
    let clear = format!(
        "Set-Cookie: idis_view=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_attr}"
    );
    let clear_preview = format!(
        "Set-Cookie: idis_preview=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_attr}"
    );
    send_json(
        &mut ctx.stream,
        "200 OK",
        &[clear, clear_preview],
        &serde_json::json!({ "ok": true }),
    )
}

fn handle_viewer_auth_routes(ctx: &mut RouteCtx) -> Result<()> {
    match ctx.req.path.as_str() {
        "/api/view/login" => handle_viewer_login(ctx),
        "/api/view/request-approval" => handle_viewer_request_approval(ctx),
        "/api/view/logout" => handle_viewer_logout(ctx),
        _ => send_not_found(&mut ctx.stream),
    }
}

enum WsQueryAuthResult {
    Authed(Option<u64>),
    Unauthed,
    Responded,
}

fn try_ws_query_token_auth(ctx: &mut RouteCtx) -> Result<WsQueryAuthResult> {
    if ctx.is_viewer || ctx.is_admin {
        return Ok(WsQueryAuthResult::Authed(None));
    }
    let Some(raw_tok) = parse_query_param(ctx.req.query.as_deref(), "token") else {
        return Ok(WsQueryAuthResult::Unauthed);
    };
    let candidate = raw_tok.trim();
    if candidate.is_empty() {
        return Ok(WsQueryAuthResult::Unauthed);
    }
    if !ctx.state.check_rate_limit(ctx.peer.ip(), false) {
        crate::metrics::inc_auth_attempt(ctx.listen_ip, "viewer", "ws_token", "rate_limited");
        if ctx
            .state
            .should_emit_rate_limit_log(ctx.peer.ip(), false, ctx.listen_ip)
        {
            crate::log_events::emit(crate::log_events::LogEvent::AuthRateLimited {
                peer: crate::log_events::Sensitive(&ctx.peer),
                listen_ip: crate::log_events::Sensitive(&ctx.listen_ip),
                scope: crate::log_events::Public("viewer"),
                entry: crate::log_events::Public("ws_token"),
            });
        }
        send_response(
            &mut ctx.stream,
            "429 Too Many Requests",
            "text/plain",
            &[],
            b"too many authentication attempts",
        )?;
        return Ok(WsQueryAuthResult::Responded);
    }
    if let Some(tok_gen) = ctx.state.verify_view_token_with_gen(candidate) {
        ctx.state.clear_login_failures(ctx.peer.ip(), false);
        crate::metrics::inc_auth_attempt(ctx.listen_ip, "viewer", "ws_token", "success");
        ctx.state.registry.record_external_activity();
        ctx.state.registry.record_web_activity();
        info!(
            "[web {}] WebSocket viewer authenticated via URL ?token=",
            ctx.peer
        );
        return Ok(WsQueryAuthResult::Authed(Some(tok_gen)));
    }
    if ctx
        .state
        .record_login_failure(ctx.peer.ip(), false, ctx.listen_ip)
    {
        emit_auth_ban_triggered(ctx, "viewer", "ws_token");
    }
    crate::metrics::inc_auth_attempt(ctx.listen_ip, "viewer", "ws_token", "invalid_token");
    crate::log_events::emit(crate::log_events::LogEvent::ViewerPasscodeFailed {
        peer: crate::log_events::Sensitive(&ctx.peer),
    });
    Ok(WsQueryAuthResult::Unauthed)
}

fn check_viewer_ws_admission(ctx: &mut RouteCtx) -> Result<bool> {
    ctx.state.registry.refresh_host_lock_state_now(true);
    if ctx.state.registry.is_web_lock_disconnect_admit_blocked() {
        send_json(
            &mut ctx.stream,
            "423 Locked",
            &[],
            &serde_json::json!({ "error": "主机已锁屏（当前网页端锁屏策略为自动断开），请先解锁主机" }),
        )?;
        return Ok(false);
    }
    if ctx.state.registry.is_low_power_web_paused() {
        send_json(
            &mut ctx.stream,
            "403 Forbidden",
            &[],
            &serde_json::json!({ "error": "当前处于极简省电模式，已暂停网页副屏观看" }),
        )?;
        return Ok(false);
    }
    if !ctx.is_preview && ctx.state.registry.max_web_viewers() == 0 {
        send_json(
            &mut ctx.stream,
            "403 Forbidden",
            &[],
            &serde_json::json!({ "error": "网页观看已关闭（当前网页观看上限为 0，请在管理后台调大观看上限）" }),
        )?;
        return Ok(false);
    }
    if !ctx.is_preview
        && !ctx
            .state
            .is_web_viewer_approved(ctx.is_admin, Some(&ctx.viewer_fp))
    {
        send_json(
            &mut ctx.stream,
            "403 Forbidden",
            &[],
            &serde_json::json!({
                "error": "需要管理员审批通过后才能观看",
                "approval_required": true,
                "fingerprint": ctx.viewer_fp,
            }),
        )?;
        return Ok(false);
    }
    // Trigger unified trusted-device refresh on every Web viewer stream connection.
    if !ctx.is_preview && !ctx.viewer_fp.is_empty() {
        let _ = ctx
            .state
            .registry
            .refresh_trusted_devices(Some(&ctx.viewer_fp));
    }
    Ok(true)
}

fn resolve_viewer_ws_auth(ctx: &RouteCtx, matched_query_token_gen: Option<u64>) -> Option<WsAuth> {
    if ctx.is_admin {
        if ctx.loopback_auto_admin {
            return Some(WsAuth::LoopbackAdmin);
        }
        return ctx
            .admin_cookie
            .as_deref()
            .filter(|t| ctx.state.verify_admin_cookie(Some(t)))
            .map(|tok| WsAuth::AdminCookie(tok.to_string()));
    }
    if ctx.is_preview {
        return Some(WsAuth::PreviewCookie(
            ctx.preview_cookie.clone().unwrap_or_default(),
        ));
    }
    if ctx.is_viewer_cookie {
        if let Some(tok) = ctx.viewer_cookie.as_deref() {
            return Some(WsAuth::ViewerCookie(tok.to_string()));
        }
    }
    Some(WsAuth::QueryViewToken(matched_query_token_gen.unwrap_or(0)))
}

fn handle_viewer_ws_stream(mut ctx: RouteCtx) -> Result<()> {
    if !origin_matches_host(&ctx.req.headers, ctx.stream.is_tls()) {
        return send_response(
            &mut ctx.stream,
            "403 Forbidden",
            "text/plain",
            &[],
            b"forbidden",
        );
    }
    let matched_query_token_gen = match try_ws_query_token_auth(&mut ctx)? {
        WsQueryAuthResult::Authed(tok_gen) => tok_gen,
        WsQueryAuthResult::Responded => return Ok(()),
        WsQueryAuthResult::Unauthed => {
            return send_response(
                &mut ctx.stream,
                "401 Unauthorized",
                "text/plain",
                &[],
                b"viewer authentication required",
            );
        }
    };
    if !check_viewer_ws_admission(&mut ctx)? {
        return Ok(());
    }
    let Some(ws_auth) = resolve_viewer_ws_auth(&ctx, matched_query_token_gen) else {
        return send_response(
            &mut ctx.stream,
            "401 Unauthorized",
            "text/plain",
            &[],
            b"admin authentication required",
        );
    };
    // Only admin-issued preview popups can bind their initial target screen via URL/cookie;
    // normal external passcode viewers start on default and are assigned screens by Admin.
    let initial_target_screen = if ctx.is_preview {
        ctx.preview_screen
    } else if ctx.is_admin {
        parse_query_param(ctx.req.query.as_deref(), "screen")
    } else {
        None
    };
    handle_ws_stream(
        ctx.stream,
        ctx.peer,
        &ctx.req.headers,
        ws_auth,
        Some(ctx.viewer_fp),
        Some(ctx.viewer_label),
        initial_target_screen,
        ctx.is_preview,
        false,
        ctx.state,
        ctx.stop_a,
        ctx.stop_g,
    )
}

fn handle_admin_qr_get(ctx: &mut RouteCtx) -> Result<()> {
    let raw_text = parse_query_param(ctx.req.query.as_deref(), "text").unwrap_or_default();
    let text = raw_text.trim();
    if text.is_empty() || text.len() > 512 {
        return send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "二维码内容为空或超过 512 字节限制" }),
        );
    }
    let want_svg = parse_query_param(ctx.req.query.as_deref(), "format")
        .map(|v| v.trim().eq_ignore_ascii_case("svg"))
        .unwrap_or(false);
    match ctx.state.cached_qr_svg(text) {
        Some(svg) if want_svg => send_svg_response(&mut ctx.stream, svg.as_bytes()),
        Some(svg) => send_json(
            &mut ctx.stream,
            "200 OK",
            &[],
            &serde_json::json!({ "ok": true, "svg": svg }),
        ),
        None => send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "二维码生成失败" }),
        ),
    }
}

fn handle_admin_qr_post(ctx: &mut RouteCtx) -> Result<()> {
    #[derive(Deserialize)]
    struct QrReq {
        text: String,
    }
    let Ok(payload) = serde_json::from_slice::<QrReq>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    let text = payload.text.trim();
    if text.is_empty() || text.len() > 512 {
        return send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "二维码内容为空或超过 512 字节限制" }),
        );
    }
    match ctx.state.cached_qr_svg(text) {
        Some(svg) => send_json(
            &mut ctx.stream,
            "200 OK",
            &[],
            &serde_json::json!({ "ok": true, "svg": svg }),
        ),
        None => send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "二维码生成失败" }),
        ),
    }
}

fn handle_admin_sessions_disconnect(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<DisconnectReq>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    if payload.key == "*" {
        info!("[web {}] Admin disconnected ALL sessions", ctx.peer);
        ctx.state.registry.close_all();
    } else {
        info!(
            "[web {}] Admin disconnected session {:?}",
            ctx.peer, payload.key
        );
        ctx.state.registry.close_session(&payload.key);
    }
    send_json(
        &mut ctx.stream,
        "200 OK",
        &[],
        &serde_json::json!({ "ok": true }),
    )
}

fn handle_admin_viewers_disconnect(ctx: &mut RouteCtx) -> Result<()> {
    let payload = if ctx.req.body.is_empty() {
        KickViewerReq { id: None }
    } else {
        match serde_json::from_slice::<KickViewerReq>(&ctx.req.body) {
            Ok(p) => p,
            Err(_) => return send_invalid_json(&mut ctx.stream),
        }
    };
    if let Some(id) = payload.id {
        let preview_tag = ctx.state.registry.web_viewer_preview_session_tag(id);
        if let Some(Some(fp)) = ctx.state.registry.kick_web_viewer(id) {
            ctx.state.revoke_web_viewer_once(&fp);
        }
        if preview_tag.is_some() {
            ctx.state.revoke_preview_cookie(preview_tag.as_deref());
            ctx.state.sync_viewer_listener();
        }
    } else {
        for fp in ctx
            .state
            .registry
            .kick_external_web_viewers_with_fingerprints()
        {
            ctx.state.revoke_web_viewer_once(&fp);
        }
        ctx.state.clear_web_once_approvals();
        ctx.state.clear_preview_access();
        ctx.state.sync_viewer_listener();
    }
    send_json(
        &mut ctx.stream,
        "200 OK",
        &[],
        &serde_json::json!({ "ok": true }),
    )
}

fn handle_admin_pending_decide(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<DecidePendingReq>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    let decision = match payload.decision.as_str() {
        "allow_and_trust" => ConfirmDecision::AllowAndTrust,
        "allow_once" => ConfirmDecision::AllowOnce,
        "deny" => ConfirmDecision::Deny,
        _ => {
            return send_json(
                &mut ctx.stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": "invalid decision" }),
            );
        }
    };
    match ctx
        .state
        .resolve_pending_approval(payload.id, decision, true)
    {
        Ok(resolved) => {
            info!(
                "[web {}] Admin pending approval #{} => {:?} (resolved={resolved})",
                ctx.peer, payload.id, decision
            );
            send_json(
                &mut ctx.stream,
                "200 OK",
                &[],
                &serde_json::json!({ "ok": resolved }),
            )
        }
        Err(err_msg) => send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": err_msg }),
        ),
    }
}

fn handle_admin_trusted_add(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<TrustedAddReq>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    let Some(fp_clean) = payload
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "请填写设备指纹（格式 fp:<24位十六进制>）" }),
        );
    };
    if crate::trust::normalize_fingerprint(fp_clean).is_none() {
        return send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "设备指纹格式无效（示例 fp:a1b2c3d4e5f60718293a4b5c）" }),
        );
    }
    let name = payload.name.as_deref().unwrap_or("Manual Device");
    let model = payload.model.as_deref().unwrap_or("iPad");
    match ctx
        .state
        .registry
        .trust_device_and_save(fp_clean, "", name, model)
    {
        Ok(rec) => send_json(
            &mut ctx.stream,
            "200 OK",
            &[],
            &serde_json::json!({ "ok": true, "device": rec }),
        ),
        Err(e) => send_json(
            &mut ctx.stream,
            "500 Internal Server Error",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_trusted_revoke(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<TrustedRevokeReq>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    let Some(fp_clean) = payload
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "缺少设备指纹" }),
        );
    };
    match ctx
        .state
        .registry
        .revoke_trusted_device_and_save(fp_clean)
    {
        Ok(removed) => {
            ctx.state.revoke_web_viewer_once(fp_clean);
            ctx.state.registry.kick_web_viewers_by_fingerprint(fp_clean);
            send_json(
                &mut ctx.stream,
                "200 OK",
                &[],
                &serde_json::json!({ "ok": removed }),
            )
        }
        Err(e) => send_json(
            &mut ctx.stream,
            "500 Internal Server Error",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_trusted_auto_control(ctx: &mut RouteCtx) -> Result<()> {
    #[derive(Deserialize)]
    struct AutoControlReq {
        fingerprint: Option<String>,
        enabled: bool,
    }
    let Ok(payload) = serde_json::from_slice::<AutoControlReq>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    let Some(fp_clean) = payload
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "缺少设备指纹" }),
        );
    };
    match ctx
        .state
        .registry
        .set_trusted_auto_web_control(fp_clean, payload.enabled)
    {
        Ok(true) => send_json(
            &mut ctx.stream,
            "200 OK",
            &[],
            &serde_json::json!({
                "ok": true,
                "fingerprint": fp_clean,
                "auto_web_control": payload.enabled,
            }),
        ),
        Ok(false) => send_json(
            &mut ctx.stream,
            "404 Not Found",
            &[],
            &serde_json::json!({ "error": "未找到对应的受信设备" }),
        ),
        Err(e) => send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_trusted_clear_prefs(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<TrustedRevokeReq>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    let Some(fp_clean) = payload
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "缺少设备指纹" }),
        );
    };
    match ctx
        .state
        .registry
        .clear_trusted_device_prefs_and_save(fp_clean)
    {
        Ok(cleared) => send_json(
            &mut ctx.stream,
            "200 OK",
            &[],
            &serde_json::json!({ "ok": cleared }),
        ),
        Err(e) => send_json(
            &mut ctx.stream,
            "500 Internal Server Error",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_debug_toggle(ctx: &mut RouteCtx) -> Result<()> {
    #[derive(Deserialize)]
    struct DebugToggleReq {
        enabled: bool,
    }
    let Ok(payload) = serde_json::from_slice::<DebugToggleReq>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    crate::debug_trace::set_runtime_debug_enabled(payload.enabled);
    info!(
        "[web {}] Admin set runtime debug logging={}",
        ctx.peer, payload.enabled
    );
    send_json(
        &mut ctx.stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "ok": true,
            "debug_enabled": crate::debug_trace::is_debug_logging_enabled(),
            "debug_logging_enabled": crate::debug_trace::is_debug_logging_enabled(),
            "debug_trace_active": crate::debug_trace::is_enabled(),
        }),
    )
}

fn handle_admin_diagnostics_clear_crash(ctx: &mut RouteCtx) -> Result<()> {
    if let Some(cp) = crate::diagnostics::crash_log_path_for(ctx.state.registry.config_path()) {
        crate::diagnostics::clear_last_crash_record(&cp);
    }
    send_json(
        &mut ctx.stream,
        "200 OK",
        &[],
        &serde_json::json!({ "ok": true }),
    )
}

pub(super) fn enrich_shareable_windows_with_privacy_blur(
    windows: &[crate::platform::ShareableWindowInfo],
    blurred_windows: &[u32],
    mask_groups: &[crate::user_config::WindowMaskGroup],
) -> Vec<serde_json::Value> {
    windows
        .iter()
        .map(|w| {
            let mut v = serde_json::to_value(w).unwrap_or_default();
            let is_adhoc = blurred_windows.binary_search(&w.id).is_ok();
            let is_rule = crate::session::window_matches_mask_group(w, mask_groups);
            if let Some(obj) = v.as_object_mut() {
                obj.insert(
                    "privacy_blurred".to_string(),
                    serde_json::json!(is_adhoc || is_rule),
                );
                obj.insert("masked_by_rule".to_string(), serde_json::json!(is_rule));
            }
            v
        })
        .collect()
}

fn handle_admin_windows_list(ctx: &mut RouteCtx) -> Result<()> {
    let windows = ctx.state.registry.list_shareable_windows();
    let blurred = ctx.state.registry.privacy_blurred_windows();
    let mask_enabled = ctx.state.registry.is_privacy_blur_enabled();
    let mask_label = ctx.state.registry.window_mask_label();
    let mask_style = ctx.state.registry.window_mask_style();
    let mask_color = ctx.state.registry.window_mask_color();
    let mask_groups = ctx.state.registry.window_mask_groups();
    let windows_json = enrich_shareable_windows_with_privacy_blur(&windows, &blurred, &mask_groups);
    send_json(
        &mut ctx.stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "supported": ctx.state.registry.supports_window_capture(),
            "privacy_blur_enabled": mask_enabled,
            "window_mask_enabled": mask_enabled,
            "privacy_blurred_windows": blurred,
            "window_mask_label": mask_label,
            "window_mask_style": mask_style,
            "window_mask_color": mask_color,
            "window_mask_groups": mask_groups,
            "windows": windows_json,
        }),
    )
}

fn handle_admin_annotations_host_draw(ctx: &mut RouteCtx) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Req {
        #[serde(default)]
        screen_id: Option<String>,
        #[serde(default)]
        enabled: Option<bool>,
        #[serde(default)]
        color: Option<String>,
        #[serde(default)]
        width: Option<f32>,
        #[serde(default)]
        laser: Option<bool>,
    }
    match serde_json::from_slice::<Req>(&ctx.req.body) {
        Ok(p) => {
            let res = match p.enabled {
                Some(enabled) => {
                    let sid = p.screen_id.as_deref().unwrap_or("main");
                    ctx.state.registry.admin_set_host_draw(
                        sid,
                        enabled,
                        p.color.as_deref(),
                        p.width,
                        p.laser,
                    )
                }
                None => Ok(ctx.state.registry.admin_update_host_brush(
                    p.color.as_deref(),
                    p.width,
                    p.laser,
                )),
            };
            match res {
                Ok(snap) => send_json(
                    &mut ctx.stream,
                    "200 OK",
                    &[],
                    &serde_json::json!({ "ok": true, "annotations": snap }),
                ),
                Err(e) => send_json(
                    &mut ctx.stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": format!("{e:#}") }),
                ),
            }
        }
        Err(_) => send_invalid_json(&mut ctx.stream),
    }
}

fn handle_admin_annotations_ipad_draw(ctx: &mut RouteCtx) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Req {
        key: String,
        enabled: bool,
    }
    match serde_json::from_slice::<Req>(&ctx.req.body) {
        Ok(p) => match ctx
            .state
            .registry
            .set_ipad_annotation_draw(&p.key, p.enabled)
        {
            Ok(active) => send_json(
                &mut ctx.stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "enabled": active,
                    "annotations": ctx.state.registry.annotation_admin_snapshot(),
                }),
            ),
            Err(e) => send_json(
                &mut ctx.stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            ),
        },
        Err(_) => send_invalid_json(&mut ctx.stream),
    }
}

fn handle_admin_annotations_undo(ctx: &mut RouteCtx) -> Result<()> {
    #[derive(serde::Deserialize, Default)]
    struct Req {
        #[serde(default)]
        screen_id: Option<String>,
    }
    let p: Req = if ctx.req.body.is_empty() {
        Req::default()
    } else {
        serde_json::from_slice(&ctx.req.body).unwrap_or_default()
    };
    let sid = p.screen_id.as_deref().unwrap_or("main");
    let undone = ctx.state.registry.admin_undo_annotation(sid);
    send_json(
        &mut ctx.stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "ok": true,
            "undone": undone,
            "annotations": ctx.state.registry.annotation_admin_snapshot(),
        }),
    )
}

fn handle_admin_annotations_clear(ctx: &mut RouteCtx) -> Result<()> {
    #[derive(serde::Deserialize, Default)]
    struct Req {
        #[serde(default)]
        screen_id: Option<String>,
        #[serde(default)]
        session_key: Option<String>,
        #[serde(default)]
        viewer_id: Option<u64>,
    }
    let p: Req = if ctx.req.body.is_empty() {
        Req::default()
    } else {
        serde_json::from_slice(&ctx.req.body).unwrap_or_default()
    };
    if let Some(key) = p
        .session_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return match ctx.state.registry.admin_clear_annotations_by_session(key) {
            Ok((removed, annotations)) => send_json(
                &mut ctx.stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "removed": removed,
                    "annotations": annotations,
                }),
            ),
            Err(e) => send_json(
                &mut ctx.stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            ),
        };
    }
    if let Some(vid) = p.viewer_id {
        let (removed, annotations) = ctx.state.registry.admin_clear_annotations_by_viewer(vid);
        return send_json(
            &mut ctx.stream,
            "200 OK",
            &[],
            &serde_json::json!({
                "ok": true,
                "removed": removed,
                "annotations": annotations,
            }),
        );
    }
    ctx.state
        .registry
        .admin_clear_annotations(p.screen_id.as_deref());
    send_json(
        &mut ctx.stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "ok": true,
            "annotations": ctx.state.registry.annotation_admin_snapshot(),
        }),
    )
}

fn handle_admin_hotkeys_trigger(ctx: &mut RouteCtx) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Req {
        id: String,
    }
    match serde_json::from_slice::<Req>(&ctx.req.body) {
        Ok(p) => match ctx.state.registry.trigger_global_hotkey_by_id(&p.id, 0) {
            Ok(snap) => send_json(
                &mut ctx.stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": snap.ok,
                    "last_hotkey": snap,
                    "annotations": ctx.state.registry.annotation_admin_snapshot(),
                }),
            ),
            Err(e) => send_json(
                &mut ctx.stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            ),
        },
        Err(_) => send_invalid_json(&mut ctx.stream),
    }
}

fn handle_admin_windows_activate(ctx: &mut RouteCtx) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Req {
        window_id: u32,
        #[serde(default)]
        target_screen: Option<String>,
    }
    let parsed: Req = match serde_json::from_slice(&ctx.req.body) {
        Ok(v) => v,
        Err(_) => {
            return send_json(
                &mut ctx.stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": "invalid window_id" }),
            );
        }
    };
    match ctx.state.registry.activate_shareable_window_on_screen(
        parsed.window_id,
        parsed.target_screen.as_deref(),
    ) {
        Ok(windows) => {
            let blurred = ctx.state.registry.privacy_blurred_windows();
            let mask_groups = ctx.state.registry.window_mask_groups();
            let windows_json =
                enrich_shareable_windows_with_privacy_blur(&windows, &blurred, &mask_groups);
            send_json(
                &mut ctx.stream,
                "200 OK",
                &[],
                &serde_json::json!({ "ok": true, "windows": windows_json }),
            )
        }
        Err(e) => send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_windows_privacy_blur(ctx: &mut RouteCtx) -> Result<()> {
    #[derive(serde::Deserialize, Default)]
    struct Req {
        #[serde(default)]
        window_id: Option<u32>,
        #[serde(default)]
        blurred: Option<bool>,
        #[serde(default)]
        enabled: Option<bool>,
        #[serde(default)]
        clear_all: bool,
        #[serde(default, alias = "label")]
        window_mask_label: Option<String>,
        #[serde(default, alias = "style")]
        window_mask_style: Option<String>,
        #[serde(default, alias = "color")]
        window_mask_color: Option<String>,
        #[serde(default, alias = "groups")]
        window_mask_groups: Option<Vec<crate::user_config::WindowMaskGroup>>,
        #[serde(default)]
        toggle_group_id: Option<String>,
        #[serde(default)]
        group_enabled: Option<bool>,
    }
    let parsed: Req = if ctx.req.body.is_empty() {
        Req::default()
    } else {
        match serde_json::from_slice(&ctx.req.body) {
            Ok(v) => v,
            Err(_) => return send_invalid_json(&mut ctx.stream),
        }
    };
    match ctx
        .state
        .registry
        .update_window_mask(crate::session::WindowMaskUpdate {
            window_id: parsed.window_id,
            blurred: parsed.blurred,
            enabled: parsed.enabled,
            clear_all: parsed.clear_all,
            window_mask_label: parsed.window_mask_label,
            window_mask_style: parsed.window_mask_style,
            window_mask_color: parsed.window_mask_color,
            window_mask_groups: parsed.window_mask_groups,
            toggle_group_id: parsed.toggle_group_id,
            group_enabled: parsed.group_enabled,
        }) {
        Ok(res) => send_json(
            &mut ctx.stream,
            "200 OK",
            &[],
            &serde_json::json!({
                "ok": true,
                "privacy_blur_enabled": res.enabled,
                "window_mask_enabled": res.enabled,
                "privacy_blurred_windows": res.blurred_windows,
                "window_mask_label": res.window_mask_label,
                "window_mask_style": res.window_mask_style,
                "window_mask_color": res.window_mask_color,
                "window_mask_groups": res.window_mask_groups,
                "evicted_viewers": res.evicted_viewers,
            }),
        ),
        Err(e) => send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_displays_identify(ctx: &mut RouteCtx) -> Result<()> {
    let displays = ctx.state.registry.trigger_identify_displays();
    send_json(
        &mut ctx.stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "ok": true,
            "count": displays.len(),
            "displays": displays,
        }),
    )
}

fn handle_admin_screens_browse_route(ctx: &mut RouteCtx) -> Result<()> {
    let admin_tag = ctx
        .admin_cookie
        .as_deref()
        .filter(|t| ctx.state.verify_admin_cookie(Some(t)))
        .map(str::to_string);
    handle_admin_screens_browse(
        &mut ctx.stream,
        ctx.peer,
        &ctx.state,
        &ctx.req.body,
        admin_tag,
    )
}

fn handle_admin_screens_ws(mut ctx: RouteCtx) -> Result<()> {
    if !origin_matches_host(&ctx.req.headers, ctx.stream.is_tls()) {
        return send_response(
            &mut ctx.stream,
            "403 Forbidden",
            "text/plain",
            &[],
            b"forbidden",
        );
    }
    ctx.state.registry.refresh_host_lock_state_now(true);
    if ctx.state.registry.is_web_lock_disconnect_admit_blocked() {
        return send_json(
            &mut ctx.stream,
            "423 Locked",
            &[],
            &serde_json::json!({ "error": "主机已锁屏（当前网页端锁屏策略为自动断开），请先解锁主机" }),
        );
    }
    if ctx.state.registry.is_low_power_web_paused() {
        return send_json(
            &mut ctx.stream,
            "403 Forbidden",
            &[],
            &serde_json::json!({ "error": "当前处于极简省电模式，已暂停画中画预览" }),
        );
    }
    let raw_screen = parse_query_param(ctx.req.query.as_deref(), "screen")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let screen_id_opt = if raw_screen.is_empty() || raw_screen.eq_ignore_ascii_case("default") {
        None
    } else {
        if let Err(e) = ctx
            .state
            .registry
            .ensure_screen_target_not_privacy_blocked(&raw_screen)
        {
            return send_json(
                &mut ctx.stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
        match ctx.state.registry.resolve_browse_screen(&raw_screen) {
            Ok((sid, _, _, _)) => Some(sid),
            Err(e) => {
                return send_json(
                    &mut ctx.stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": format!("{e:#}") }),
                );
            }
        }
    };
    let ws_auth = if ctx.loopback_auto_admin {
        WsAuth::LoopbackAdmin
    } else if let Some(tok) = ctx
        .admin_cookie
        .as_deref()
        .filter(|t| ctx.state.verify_admin_cookie(Some(t)))
    {
        WsAuth::AdminCookie(tok.to_string())
    } else {
        // Never fall back to an unrevocable LoopbackAdmin stream for non-loopback callers.
        return send_response(
            &mut ctx.stream,
            "401 Unauthorized",
            "text/plain",
            &[],
            b"admin authentication required",
        );
    };
    let label = format!("控制端画中画 · {}", ctx.viewer_label);
    handle_ws_stream(
        ctx.stream,
        ctx.peer,
        &ctx.req.headers,
        ws_auth,
        Some(ctx.viewer_fp),
        Some(label),
        screen_id_opt,
        true,
        true,
        ctx.state,
        ctx.stop_a,
        ctx.stop_g,
    )
}

fn dispatch_admin_get_route(mut ctx: RouteCtx) -> Result<()> {
    match ctx.req.path.as_str() {
        "/api/admin/qr" => handle_admin_qr_get(&mut ctx),
        "/api/admin/state" => handle_admin_state(&mut ctx.stream, &ctx.state),
        "/api/admin/events" => {
            let sse_cookie = (!ctx.loopback_auto_admin)
                .then_some(ctx.admin_cookie.as_deref())
                .flatten();
            handle_admin_events(
                &mut ctx.stream,
                &ctx.state,
                &ctx.stop_a,
                &ctx.stop_g,
                sse_cookie,
            )
        }
        "/metrics" => handle_admin_metrics(&mut ctx.stream, &ctx.state),
        "/api/admin/config" => handle_admin_config_get(&mut ctx.stream, &ctx.state),
        "/api/admin/debug/bundle" => handle_admin_debug_bundle(&mut ctx.stream, &ctx.state),
        "/api/admin/diagnostics/analyze" => {
            handle_admin_diagnostics_analyze(&mut ctx.stream, &ctx.state, b"{}")
        }
        "/api/admin/screens" => handle_admin_screens(&mut ctx.stream, &ctx.state),
        "/api/admin/windows" => handle_admin_windows_list(&mut ctx),
        "/api/admin/screens/ws" => handle_admin_screens_ws(ctx),
        "/api/admin/system/status" => {
            let snap = ctx.state.system_status_snapshot();
            send_json(&mut ctx.stream, "200 OK", &[], &serde_json::json!(snap))
        }
        _ => send_not_found(&mut ctx.stream),
    }
}

fn handle_admin_viewer_annotate(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<SetViewerAnnotateReq>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    match ctx
        .state
        .registry
        .admin_set_viewer_annotation(payload.id, &payload.action)
    {
        Ok(can_annotate) => {
            info!(
                "[web {}] Admin set viewer #{} annotation ({}) -> {}",
                ctx.peer, payload.id, payload.action, can_annotate
            );
            let filtered_viewers: Vec<_> = ctx
                .state
                .registry
                .list_web_viewers()
                .into_iter()
                .filter(|v| !v.is_admin_pip)
                .collect();
            send_json(
                &mut ctx.stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "can_annotate": can_annotate,
                    "web_viewers": filtered_viewers,
                    "annotations": ctx.state.registry.annotation_admin_snapshot(),
                }),
            )
        }
        Err(e) => send_json(
            &mut ctx.stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn dispatch_admin_post_session_route(ctx: &mut RouteCtx) -> Result<()> {
    match ctx.req.path.as_str() {
        "/api/admin/sessions/disconnect" => handle_admin_sessions_disconnect(ctx),
        "/api/admin/sessions/screen" => {
            handle_admin_session_set_screen(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/viewers/disconnect" => handle_admin_viewers_disconnect(ctx),
        "/api/admin/viewers/screen" => {
            handle_admin_viewer_set_screen(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/viewers/control" => {
            handle_admin_viewer_set_control(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/viewers/annotate" => handle_admin_viewer_annotate(ctx),
        "/api/admin/pending/decide" => handle_admin_pending_decide(ctx),
        "/api/admin/trusted/add" => handle_admin_trusted_add(ctx),
        "/api/admin/trusted/revoke" => handle_admin_trusted_revoke(ctx),
        "/api/admin/trusted/auto-control" => handle_admin_trusted_auto_control(ctx),
        "/api/admin/trusted/rename" => {
            handle_admin_trusted_rename(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/trusted/clear-prefs" => handle_admin_trusted_clear_prefs(ctx),
        _ => send_not_found(&mut ctx.stream),
    }
}

fn dispatch_admin_post_annotation_route(ctx: &mut RouteCtx) -> Result<()> {
    match ctx.req.path.as_str() {
        "/api/admin/annotations/host-draw" => handle_admin_annotations_host_draw(ctx),
        "/api/admin/annotations/ipad-draw" => handle_admin_annotations_ipad_draw(ctx),
        "/api/admin/annotations/undo" => handle_admin_annotations_undo(ctx),
        "/api/admin/annotations/clear" => handle_admin_annotations_clear(ctx),
        "/api/admin/hotkeys/trigger" => handle_admin_hotkeys_trigger(ctx),
        "/api/admin/windows/activate" => handle_admin_windows_activate(ctx),
        "/api/admin/windows/privacy-blur" => handle_admin_windows_privacy_blur(ctx),
        "/api/admin/displays/identify" => handle_admin_displays_identify(ctx),
        _ => send_not_found(&mut ctx.stream),
    }
}

fn dispatch_admin_post_device_route(ctx: &mut RouteCtx) -> Result<()> {
    match ctx.req.path.as_str() {
        "/api/admin/virtual-displays" => {
            handle_admin_virtual_display_create(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/virtual-displays/toggle" => {
            handle_admin_virtual_display_toggle(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/virtual-displays/rename" => {
            handle_admin_virtual_display_rename(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/virtual-displays/remove" => {
            handle_admin_virtual_display_remove(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/screens/browse" => handle_admin_screens_browse_route(ctx),
        "/api/admin/auto-screenshot/start" => {
            handle_admin_auto_screenshot_start(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/auto-screenshot/stop" => {
            handle_admin_auto_screenshot_stop(&mut ctx.stream, ctx.peer, &ctx.state)
        }
        "/api/admin/permissions/request" => {
            handle_admin_permissions_request(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/system/check-update" => {
            handle_admin_system_check_update(&mut ctx.stream, ctx.peer, &ctx.state)
        }
        "/api/admin/system/update" => {
            handle_admin_system_update(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/daemon/restart" => {
            handle_admin_daemon_restart(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        _ => send_not_found(&mut ctx.stream),
    }
}

fn dispatch_admin_post_config_route(ctx: &mut RouteCtx) -> Result<()> {
    match ctx.req.path.as_str() {
        "/api/admin/qr" => handle_admin_qr_post(ctx),
        "/api/admin/settings" => handle_admin_settings(
            &mut ctx.stream,
            ctx.peer,
            &ctx.state,
            &ctx.req.body,
            ctx.admin_cookie.as_deref(),
            ctx.secure_attr,
        ),
        "/api/admin/debug" => handle_admin_debug_toggle(ctx),
        "/api/admin/diagnostics/analyze" => {
            handle_admin_diagnostics_analyze(&mut ctx.stream, &ctx.state, &ctx.req.body)
        }
        "/api/admin/diagnostics/clear-crash" => handle_admin_diagnostics_clear_crash(ctx),
        "/api/admin/config" => {
            handle_admin_config_save(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/config/reload" => {
            handle_admin_config_reload(&mut ctx.stream, ctx.peer, &ctx.state)
        }
        "/api/admin/config/reset" => {
            handle_admin_config_reset(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/presets/apply" => {
            handle_admin_preset_apply(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/presets/save" => {
            handle_admin_preset_save(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/presets/delete" => {
            handle_admin_preset_delete(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        "/api/admin/presets/rename" => {
            handle_admin_preset_rename(&mut ctx.stream, ctx.peer, &ctx.state, &ctx.req.body)
        }
        _ => send_not_found(&mut ctx.stream),
    }
}

fn dispatch_admin_post_route(ctx: &mut RouteCtx) -> Result<()> {
    let path = ctx.req.path.as_str();
    if path.starts_with("/api/admin/sessions/")
        || path.starts_with("/api/admin/viewers/")
        || path.starts_with("/api/admin/pending/")
        || path.starts_with("/api/admin/trusted/")
    {
        return dispatch_admin_post_session_route(ctx);
    }
    if path.starts_with("/api/admin/annotations/")
        || path.starts_with("/api/admin/hotkeys/")
        || path.starts_with("/api/admin/windows/")
        || path.starts_with("/api/admin/displays/")
    {
        return dispatch_admin_post_annotation_route(ctx);
    }
    if path.starts_with("/api/admin/virtual-displays")
        || path.starts_with("/api/admin/screens/")
        || path.starts_with("/api/admin/auto-screenshot/")
        || path.starts_with("/api/admin/permissions/")
        || path.starts_with("/api/admin/system/")
        || path.starts_with("/api/admin/daemon/")
    {
        return dispatch_admin_post_device_route(ctx);
    }
    if path.starts_with("/api/admin/cluster/") {
        return cluster::dispatch_admin_cluster_route(ctx);
    }
    dispatch_admin_post_config_route(ctx)
}

fn dispatch_route(mut ctx: RouteCtx) -> Result<()> {
    match (ctx.req.method.as_str(), ctx.req.path.as_str()) {
        ("GET", "/view") => {
            if ctx.scope == ListenerScope::Admin {
                handle_admin_screen_redirect(&mut ctx)
            } else {
                handle_viewer_page(&mut ctx)
            }
        }
        ("GET", "/") => handle_root_page(&mut ctx),
        ("GET", "/admin") => handle_admin_page(&mut ctx),
        ("GET", "/api/auth/status") => handle_auth_status(&mut ctx),
        ("POST", "/api/debug/event") => handle_debug_event(&mut ctx),
        ("GET", "/ws/stream") => handle_viewer_ws_stream(ctx),
        ("POST", "/api/admin/login")
        | ("POST", "/api/admin/login/challenge")
        | ("POST", "/api/admin/logout") => handle_admin_auth_routes(&mut ctx),
        ("POST", "/api/view/login")
        | ("POST", "/api/view/request-approval")
        | ("POST", "/api/view/logout") => handle_viewer_auth_routes(&mut ctx),
        ("POST", "/api/peer/pair/request")
        | ("POST", "/api/peer/pair/poll")
        | ("POST", "/api/peer/rpc") => cluster::dispatch_peer_route(&mut ctx),
        ("GET", _) => dispatch_admin_get_route(ctx),
        ("POST", _) => dispatch_admin_post_route(&mut ctx),
        _ => send_not_found(&mut ctx.stream),
    }
}

pub(super) fn handle_connection(
    mut stream: WebStream,
    peer: SocketAddr,
    state: Arc<WebState>,
    stop_a: Arc<AtomicBool>,
    stop_g: Arc<AtomicBool>,
    scope: ListenerScope,
) -> Result<()> {
    if stop_a.load(Ordering::Acquire)
        || stop_g.load(Ordering::Acquire)
        || state.stopping.load(Ordering::Acquire)
    {
        stream.shutdown_both();
        return Ok(());
    }
    let Some(req) = read_http_request_web(&mut stream)? else {
        return Ok(());
    };
    if state.is_ip_banned(peer.ip()) {
        let _ = send_response(
            &mut stream,
            "302 Found",
            "text/plain; charset=utf-8",
            &[format!("Location: {}", super::AUTH_BAN_REDIRECT_URL)],
            b"",
        );
        stream.shutdown_both();
        return Ok(());
    }
    if handle_tls_or_http_redirect(&mut stream, &req, &state, scope)? {
        return Ok(());
    }
    let mut ctx = build_route_ctx(stream, req, peer, state, stop_a, stop_g, scope);
    if !enforce_request_guards(&mut ctx)? {
        return Ok(());
    }
    dispatch_route(ctx)
}


#[cfg(test)]
mod route_policy_tests {
    use super::*;

    #[test]
    fn route_policy_enforces_explicit_allowlist_scope_and_admin_auth() {
        let p_state = route_policy("GET", "/api/admin/state").unwrap();
        assert!(p_state.allows_scope(ListenerScope::Admin));
        assert!(!p_state.allows_scope(ListenerScope::Viewer));
        assert!(p_state.require_admin);

        let p_events = route_policy("GET", "/api/admin/events").unwrap();
        assert!(p_events.allows_scope(ListenerScope::Admin));
        assert!(!p_events.allows_scope(ListenerScope::Viewer));
        assert!(p_events.require_admin);

        let p_admin_ws = route_policy("GET", "/api/admin/screens/ws").unwrap();
        assert!(p_admin_ws.allows_scope(ListenerScope::Admin));
        assert!(!p_admin_ws.allows_scope(ListenerScope::Viewer));
        assert!(p_admin_ws.require_admin);

        let p_login = route_policy("POST", "/api/admin/login").unwrap();
        assert!(p_login.allows_scope(ListenerScope::Admin));
        assert!(!p_login.allows_scope(ListenerScope::Viewer));
        assert!(!p_login.require_admin);

        assert!(route_policy("GET", "/screen").is_none());
        assert!(route_policy("POST", "/screen").is_none());
        assert!(route_policy("GET", "/watch").is_none());
        assert!(route_policy("POST", "/watch").is_none());

        let p_view = route_policy("GET", "/view").unwrap();
        assert!(p_view.allows_scope(ListenerScope::Admin));
        assert!(p_view.allows_scope(ListenerScope::Viewer));
        assert!(!p_view.require_admin);
        assert!(route_policy("POST", "/view").is_none());

        for (m, path) in [
            ("GET", "/ws/stream"),
            ("POST", "/api/view/login"),
            ("POST", "/api/view/request-approval"),
            ("POST", "/api/view/logout"),
        ] {
            let pol = route_policy(m, path).expect("viewer route must be in allowlist");
            assert!(!pol.allows_scope(ListenerScope::Admin));
            assert!(pol.allows_scope(ListenerScope::Viewer));
            assert!(!pol.require_admin);
        }

        let p_auth = route_policy("GET", "/api/auth/status").unwrap();
        assert!(p_auth.allows_scope(ListenerScope::Admin));
        assert!(p_auth.allows_scope(ListenerScope::Viewer));
        assert!(!p_auth.require_admin);

        let p_diag = route_policy("POST", "/api/admin/diagnostics/analyze").unwrap();
        assert!(p_diag.allows_scope(ListenerScope::Admin));
        assert!(!p_diag.allows_scope(ListenerScope::Viewer));
        assert!(p_diag.require_admin);

        for (m, path) in [
            ("GET", "/metrics"),
            ("GET", "/api/admin/system/status"),
            ("POST", "/api/admin/system/check-update"),
            ("POST", "/api/admin/system/update"),
            ("POST", "/api/admin/daemon/restart"),
            ("POST", "/api/admin/windows/privacy-blur"),
            ("POST", "/api/admin/displays/identify"),
            ("POST", "/api/admin/cluster/config"),
            ("POST", "/api/admin/cluster/pair/start"),
            ("POST", "/api/admin/cluster/pair/decide"),
            ("POST", "/api/admin/cluster/peers/remove"),
            ("POST", "/api/admin/cluster/peers/update"),
            ("POST", "/api/admin/cluster/peers/refresh"),
            ("POST", "/api/admin/cluster/display/claim"),
            ("POST", "/api/admin/cluster/display/switch"),
            ("POST", "/api/admin/cluster/notify"),
        ] {
            let pol = route_policy(m, path).expect("system/daemon route must be in allowlist");
            assert!(pol.allows_scope(ListenerScope::Admin));
            assert!(!pol.allows_scope(ListenerScope::Viewer));
            assert!(pol.require_admin);
        }

        for path in [
            "/api/peer/pair/request",
            "/api/peer/pair/poll",
            "/api/peer/rpc",
        ] {
            let pol = route_policy("POST", path).expect("peer route must be in allowlist");
            assert!(pol.allows_scope(ListenerScope::Admin));
            assert!(!pol.allows_scope(ListenerScope::Viewer));
            assert!(!pol.require_admin);
        }

        assert!(route_policy("POST", "/api/admin/window-rules/upsert").is_none());
        assert!(route_policy("DELETE", "/api/admin/state").is_none());
    }

    #[test]
    fn embedded_gzip_html_inflates_cleanly_and_accept_encoding_parses() {
        let admin = std::str::from_utf8(admin_html_plain()).expect("admin utf8");
        assert!(admin.contains("<div id=\"app\">"));
        let viewer = std::str::from_utf8(viewer_html_plain()).expect("viewer utf8");
        assert!(viewer.contains("id=\"screenVideo\""));

        let mut h = std::collections::HashMap::new();
        assert!(!client_accepts_gzip(&h));
        h.insert("accept-encoding".into(), "br, gzip;q=0.8".into());
        assert!(client_accepts_gzip(&h));
        h.insert("accept-encoding".into(), "identity".into());
        assert!(!client_accepts_gzip(&h));
    }
}
