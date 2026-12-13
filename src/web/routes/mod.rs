use crate::web::http::{
    csp_connect_src_for_host, csp_frame_src_for_host, ct_eq, generate_random_hex,
    is_json_content_type, is_loopback_peer, is_safe_loopback_host, origin_matches_host,
    parse_cookies, parse_query_param, percent_encode_query_val, read_http_request_web,
    send_admin_html_response, send_json, send_response, send_svg_response,
    send_viewer_html_response,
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
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use tracing::{info, warn};

mod admin_state;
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
    port_idle_close_secs: Option<u64>,
    wifi_send_timeout_secs: Option<u64>,
    power_policy: Option<crate::user_config::PowerPolicyConfig>,
    low_power_policy: Option<crate::user_config::LowPowerConfig>,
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
        ("GET", "/") | ("GET", "/api/auth/status") | ("POST", "/api/debug/event") => {
            Some(BOTH_PUBLIC)
        }
        ("GET", "/admin") | ("POST", "/api/admin/login") | ("POST", "/api/admin/logout") => {
            Some(ADMIN_PUBLIC)
        }
        ("GET", "/view")
        | ("GET", "/ws/stream")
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
        | ("POST", "/api/admin/daemon/restart") => Some(ADMIN_AUTH),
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
    if state.tls_enabled() && !stream.is_tls() {
        let local_port = stream
            .raw_tcp()
            .local_addr()
            .map(|a| a.port())
            .unwrap_or_else(|_| match scope {
                ListenerScope::Admin => state.web_addr.port(),
                ListenerScope::Viewer => state
                    .viewer_addr()
                    .map(|a| a.port())
                    .unwrap_or(state.web_addr.port()),
            });
        let tls_status = state.tls_status();
        let tls_dns = tls_status
            .dns_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let safe_host = req.headers.get("host").and_then(|s| sanitize_http_host(s));
        let host_matches_dns = match (tls_dns, safe_host) {
            (Some(dns), Some(h)) => host_header_hostname(h)
                .trim_end_matches('.')
                .eq_ignore_ascii_case(dns.trim_end_matches('.')),
            _ => false,
        };
        let allow_plain_http = if host_matches_dns {
            false
        } else {
            match scope {
                ListenerScope::Viewer => tls_dns.is_some() || state.registry.is_tls_allow_http(),
                ListenerScope::Admin => state.registry.is_tls_allow_http(),
            }
        };
        if !allow_plain_http {
            let req_target = if !req.path.is_empty() && req.path.starts_with('/') {
                match req.query.as_deref() {
                    Some(q) if !q.is_empty() => format!("{}?{q}", req.path),
                    _ => req.path.clone(),
                }
            } else {
                "/".to_string()
            };
            let redirect_host = if host_matches_dns {
                match (safe_host, tls_dns) {
                    (Some(h), _) if host_header_has_port(h) => Some(h.to_string()),
                    (_, Some(dns)) => Some(if local_port == 443 {
                        dns.to_string()
                    } else {
                        format!("{dns}:{local_port}")
                    }),
                    _ => safe_host.map(str::to_string),
                }
            } else if let Some(dns) = tls_dns {
                Some(if local_port == 443 {
                    dns.to_string()
                } else {
                    format!("{dns}:{local_port}")
                })
            } else {
                // Guard against Host-header open redirect when no explicit `tls_dns` is known:
                // only reflect `Host` when its hostname is a local IP/localhost; otherwise use the
                // socket's own local IP address so an attacker cannot steer clients to external domains.
                let host_is_safe_local = safe_host.is_some_and(|h| {
                    let hn = host_header_hostname(h).trim_end_matches('.');
                    hn.eq_ignore_ascii_case("localhost") || hn.parse::<std::net::IpAddr>().is_ok()
                });
                if host_is_safe_local {
                    safe_host.map(str::to_string)
                } else {
                    let local_ip = stream
                        .raw_tcp()
                        .local_addr()
                        .map(|a| a.ip())
                        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
                    Some(match local_ip {
                        std::net::IpAddr::V6(v6) => format!("[{v6}]:{local_port}"),
                        std::net::IpAddr::V4(v4) => format!("{v4}:{local_port}"),
                    })
                }
            };
            if let Some(host_val) = redirect_host {
                let status = if host_matches_dns {
                    "301 Moved Permanently"
                } else {
                    "302 Found"
                };
                let loc = format!("Location: https://{host_val}{req_target}");
                let _ = send_response(
                    &mut stream,
                    status,
                    "text/plain; charset=utf-8",
                    &[loc],
                    b"",
                );
            }
            stream.shutdown_both();
            return Ok(());
        }
    }
    let secure_attr = if stream.is_tls() { "; Secure" } else { "" };
    let listen_ip = stream
        .raw_tcp()
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or_else(|_| match scope {
            ListenerScope::Admin => state.web_addr.ip(),
            ListenerScope::Viewer => state
                .viewer_addr()
                .map(|a| a.ip())
                .unwrap_or(state.web_addr.ip()),
        });
    let cookies = parse_cookies(&req.headers);
    let admin_cookie = cookies.get("idis_admin").map(String::as_str);
    let viewer_cookie = cookies.get("idis_view").map(String::as_str);
    let preview_cookie = cookies.get("idis_preview").map(String::as_str);
    let existing_vid = cookies
        .get("idis_vid")
        .map(String::as_str)
        .filter(|s| s.len() >= 16 && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    let (viewer_id, vid_set_cookie) = match existing_vid {
        Some(v) => (v.to_string(), None),
        None if scope == ListenerScope::Viewer => {
            let v = generate_random_hex(16);
            // Use `SameSite=Lax` (not `Strict`) for the non-auth device identity cookie `idis_vid`
            // so top-level navigations from external apps / cross-host share links keep sending
            // the existing device identity instead of minting a new fingerprint on every visit.
            // Auth cookies (`idis_view`, `idis_admin`, `idis_preview`) remain `SameSite=Strict`.
            let hdr = format!(
                "Set-Cookie: idis_vid={v}; HttpOnly; SameSite=Lax; Path=/; Max-Age=31536000{secure_attr}"
            );
            (v, Some(hdr))
        }
        None => (String::new(), None),
    };
    let viewer_label = parse_web_client_label(
        req.headers
            .get("user-agent")
            .map(String::as_str)
            .unwrap_or(""),
    );
    let viewer_fp = compute_web_viewer_fingerprint(&viewer_id, &viewer_label);
    // Strictly isolate Admin vs Viewer privileges by listener port:
    // - Admin port (`ListenerScope::Admin`) serves Admin Console & `/api/admin/*` only.
    // - Viewer port (`ListenerScope::Viewer`, dynamic `0.0.0.0:<random_port>`) serves `/view`,
    //   `/api/view/*`, and `/ws/stream` only and NEVER grants Admin privileges (even on loopback).
    // Localhost convenience contract:
    // - On `0.0.0.0` Admin bind, direct `127.0.0.1` access with safe loopback `Host` stays passwordless
    //   while LAN / proxied / non-loopback `Host` requests require the Admin token.
    // - On `127.0.0.1` Admin bind, passing explicit `--web-admin-token` enforces password login even locally.
    let loopback_auto_admin = scope == ListenerScope::Admin
        && (!state.admin_token_explicit || !state.web_addr.ip().is_loopback())
        && is_loopback_peer(peer.ip())
        && is_safe_loopback_host(&req.headers, state.web_addr.port(), stream.is_tls());
    let admin_cookie_valid = scope == ListenerScope::Admin
        && !loopback_auto_admin
        && state.verify_admin_cookie(admin_cookie);
    if scope == ListenerScope::Admin
        && !loopback_auto_admin
        && admin_cookie.is_some_and(|c| !c.is_empty())
        && !admin_cookie_valid
    {
        crate::metrics::inc_auth_invalid_cookie(listen_ip, "admin");
    }
    let is_admin = scope == ListenerScope::Admin && (loopback_auto_admin || admin_cookie_valid);
    let preview_session = if scope == ListenerScope::Viewer {
        state.verify_preview_cookie(preview_cookie)
    } else {
        None
    };
    let is_preview = preview_session.is_some();
    let preview_screen = preview_session.flatten();
    let is_viewer_cookie =
        scope == ListenerScope::Viewer && state.verify_viewer_cookie(viewer_cookie);
    if scope == ListenerScope::Viewer
        && viewer_cookie.is_some_and(|c| !c.is_empty())
        && !is_viewer_cookie
    {
        crate::metrics::inc_auth_invalid_cookie(listen_ip, "viewer");
    }
    let is_viewer = is_viewer_cookie || is_preview;

    // Gate idle activity refresh on authenticated requests so unauthenticated LAN scanners
    // cannot perpetually defeat `--idle-exit-secs` or `--port-idle-close-secs`.
    if is_admin || is_viewer {
        state.registry.record_external_activity();
        if scope == ListenerScope::Viewer {
            state.registry.record_web_activity();
        }
    }

    if req.method == "POST"
        && (!origin_matches_host(&req.headers, stream.is_tls())
            || !is_json_content_type(&req.headers))
    {
        return send_json(
            &mut stream,
            "403 Forbidden",
            &[],
            &serde_json::json!({ "error": "origin or content-type rejected" }),
        );
    }

    let path = req.path.as_str();
    let Some(policy) = route_policy(req.method.as_str(), path) else {
        return send_json(
            &mut stream,
            "404 Not Found",
            &[],
            &serde_json::json!({ "error": "not found" }),
        );
    };
    if !policy.allows_scope(scope) {
        return send_json(
            &mut stream,
            "404 Not Found",
            &[],
            &serde_json::json!({ "error": "not found" }),
        );
    }
    if policy.require_admin && !is_admin {
        return send_json(
            &mut stream,
            "401 Unauthorized",
            &[],
            &serde_json::json!({ "error": "unauthorized" }),
        );
    }

    match (req.method.as_str(), path) {
        ("GET", "/view") => {
            // Standalone viewer authentication via URL parameter `/view?token=xxx`:
            // Strictly validates against `view_token` only (never accepts `admin_token`),
            // enforces per-IP rate limiting, sets an HttpOnly session cookie, and redirects
            // to `/view` so the secret token is stripped from the browser URL bar.
            // Only process `?token=` on top-level document navigations (`Sec-Fetch-Mode: navigate`
            // and `Sec-Fetch-Dest: document`, when sent by modern browsers) so `<img>`/`<iframe>`/
            // `fetch` subresource tags cannot trigger login-CSRF or rate-limit lockouts, while
            // shared direct links from chat/email/QR scanners (`Sec-Fetch-Site: cross-site`) still work.
            let sfm_ok = req
                .headers
                .get("sec-fetch-mode")
                .map(|v| v.trim().eq_ignore_ascii_case("navigate"))
                .unwrap_or(true);
            let sfd_doc_ok = req
                .headers
                .get("sec-fetch-dest")
                .map(|v| v.trim().eq_ignore_ascii_case("document"))
                .unwrap_or(true);
            let sfd_same_site_iframe_ok = req
                .headers
                .get("sec-fetch-dest")
                .map(|v| v.trim().eq_ignore_ascii_case("iframe"))
                .unwrap_or(false)
                && req
                    .headers
                    .get("sec-fetch-site")
                    .map(|v| {
                        let s = v.trim();
                        s.eq_ignore_ascii_case("same-site")
                            || s.eq_ignore_ascii_case("same-origin")
                    })
                    .unwrap_or(false);
            if sfm_ok && (sfd_doc_ok || sfd_same_site_iframe_ok) {
                if let Some(raw_ticket) = parse_query_param(req.query.as_deref(), "ticket") {
                    let candidate = raw_ticket.trim();
                    if !candidate.is_empty() {
                        if let Some((sid, bound_screen)) = state.consume_preview_ticket(candidate) {
                            state.registry.record_external_activity();
                            state.registry.record_web_activity();
                            info!(
                                "[web {peer}] Admin popup preview authenticated for screen {:?}",
                                bound_screen
                            );
                            let is_popup = parse_query_param(req.query.as_deref(), "popup")
                                .as_deref()
                                == Some("1");
                            let is_doc_pip = parse_query_param(req.query.as_deref(), "doc_pip")
                                .as_deref()
                                == Some("1");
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
                            let hdrs = vec![
                                // Session cookie (no Max-Age): the preview dies with the browser
                                // session and is additionally bound to the parent admin session.
                                format!("Set-Cookie: idis_preview={sid}; HttpOnly; SameSite=Strict; Path=/{secure_attr}"),
                                redirect_loc,
                            ];
                            // Never mint/overwrite `idis_vid` on a cross-site 302 redirect; let the
                            // subsequent same-site `GET /view` observe any existing `idis_vid` first.
                            return send_response(
                                &mut stream,
                                "302 Found",
                                "text/plain; charset=utf-8",
                                &hdrs,
                                b"Redirecting to preview",
                            );
                        }
                    }
                }
            }
            if sfm_ok && sfd_doc_ok {
                if let Some(raw_tok) = parse_query_param(req.query.as_deref(), "token") {
                    let candidate = raw_tok.trim();
                    if !candidate.is_empty() {
                        if !state.check_rate_limit(peer.ip(), false) {
                            crate::metrics::inc_auth_attempt(
                                listen_ip,
                                "viewer",
                                "query_token",
                                "rate_limited",
                            );
                            if state.should_emit_rate_limit_log(peer.ip(), false, listen_ip) {
                                crate::log_events::emit(crate::log_events::LogEvent::AuthRateLimited {
                                    peer: crate::log_events::Sensitive(&peer),
                                    listen_ip: crate::log_events::Sensitive(&listen_ip),
                                    scope: crate::log_events::Public("viewer"),
                                    entry: crate::log_events::Public("query_token"),
                                });
                            }
                            return send_response(
                                &mut stream,
                                "429 Too Many Requests",
                                "text/plain; charset=utf-8",
                                &[],
                                "尝试次数过多，请 1 分钟后再试".as_bytes(),
                            );
                        }
                        if let Some(sid) = state.login_viewer_with_token(candidate, viewer_cookie) {
                            state.clear_login_failures(peer.ip(), false);
                            crate::metrics::inc_auth_attempt(
                                listen_ip,
                                "viewer",
                                "query_token",
                                "success",
                            );
                            state.registry.record_external_activity();
                            state.registry.record_web_activity();
                            info!("[web {peer}] Extended-screen viewer authenticated via URL ?token=");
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
                            return send_response(
                                &mut stream,
                                "302 Found",
                                "text/plain; charset=utf-8",
                                &hdrs,
                                b"Redirecting to /view",
                            );
                        }
                        state.record_login_failure(peer.ip(), false, listen_ip);
                        crate::metrics::inc_auth_attempt(
                            listen_ip,
                            "viewer",
                            "query_token",
                            "invalid_token",
                        );
                        crate::log_events::emit(crate::log_events::LogEvent::ViewerPasscodeFailed {
                            peer: crate::log_events::Sensitive(&peer),
                        });
                    }
                }
            }
            let extra: Vec<String> = if is_viewer || is_admin {
                vid_set_cookie.into_iter().collect()
            } else {
                Vec::new()
            };
            let is_popup_preview = is_preview
                && parse_query_param(req.query.as_deref(), "popup").as_deref() == Some("1");
            let popup_frame_ancestors = if is_popup_preview {
                let admin_port = state.web_addr.port();
                let mut origins = vec![
                    "'self'".to_string(),
                    format!("http://localhost:{admin_port}"),
                    format!("http://127.0.0.1:{admin_port}"),
                    format!("https://localhost:{admin_port}"),
                    format!("https://127.0.0.1:{admin_port}"),
                ];
                if let Some(raw_host) = req.headers.get("host") {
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
                Some(origins.join(" "))
            } else {
                None
            };
            let connect_src = csp_connect_src_for_host(&req.headers);
            let mut extra = extra;
            extra.push("Vary: Accept-Encoding".to_string());
            let body: &[u8] = if client_accepts_gzip(&req.headers) {
                extra.push("Content-Encoding: gzip".to_string());
                VIEWER_HTML_GZ
            } else {
                viewer_html_plain()
            };
            send_viewer_html_response(
                &mut stream,
                &extra,
                body,
                popup_frame_ancestors.as_deref(),
                &connect_src,
            )
        }
        ("GET", "/") if scope == ListenerScope::Viewer => {
            let loc = match req.query.as_deref().filter(|q| !q.is_empty()) {
                Some(q) => format!("Location: /view?{q}"),
                None => "Location: /view".to_string(),
            };
            send_response(
                &mut stream,
                "302 Found",
                "text/plain; charset=utf-8",
                &[loc],
                b"Redirecting to /view",
            )
        }
        ("GET", "/") | ("GET", "/admin") => {
            let connect_src = csp_connect_src_for_host(&req.headers);
            let frame_src = csp_frame_src_for_host(&req.headers);
            let mut extra = vec!["Vary: Accept-Encoding".to_string()];
            let body: &[u8] = if client_accepts_gzip(&req.headers) {
                extra.push("Content-Encoding: gzip".to_string());
                ADMIN_HTML_GZ
            } else {
                admin_html_plain()
            };
            send_admin_html_response(&mut stream, &extra, body, &connect_src, &frame_src)
        }
        ("GET", "/api/auth/status") => {
            let viewer_enabled = state.view_token.lock().unwrap().is_some() || is_preview;
            let authed = is_viewer || is_admin;
            let mut body = serde_json::json!({
                "admin_logged_in": is_admin,
                "admin_auth_required": scope == ListenerScope::Admin && !loopback_auto_admin && state.admin_token.is_some(),
                "viewer_logged_in": if scope == ListenerScope::Viewer { is_viewer } else { is_admin },
                "viewer_enabled": viewer_enabled,
                "viewer_is_preview": is_preview,
                "can_switch_screen": is_admin || is_preview,
                "viewer_target_screen": preview_screen,
            });
            if authed {
                // Refresh OS lock state on demand (without cutting active sessions' grace windows)
                // so a viewer recovering after zero-wakeup idle standby sees the live unlock state
                // instead of a stale `host_lock_disconnect_blocked: true` lockout (Iter-6 P1-C1).
                // On the Admin port, dispatch transitions asynchronously so FFmpeg restarts never
                // stall admin HTTP requests.
                if scope == ListenerScope::Viewer {
                    state.registry.refresh_host_lock_state_now(false);
                } else {
                    state.trigger_async_lock_refresh();
                }
                body["total_screen_connections"] =
                    serde_json::json!(state.registry.total_screen_connections());
                body["max_extended_screens"] =
                    serde_json::json!(state.registry.max_extended_screens());
                body["max_web_viewers"] =
                    serde_json::json!(state.registry.max_web_viewers());
                body["active_web_viewers"] =
                    serde_json::json!(state.registry.active_web_viewers());
                body["max_screen_connections"] =
                    serde_json::json!(state.registry.max_extended_screens());
                body["web_independent_screen"] =
                    serde_json::json!(state.registry.is_web_independent_screen());
                body["web_screen_mode"] = serde_json::json!(state.registry.web_screen_mode());
                body["web_require_approval"] =
                    serde_json::json!(state.registry.is_web_require_approval());
                body["viewer_approved"] = serde_json::json!(
                    is_preview || state.is_web_viewer_approved(is_admin, Some(&viewer_fp))
                );
                body["viewer_fingerprint"] = serde_json::json!(viewer_fp);
                body["viewer_label"] = serde_json::json!(viewer_label);
                if is_preview {
                    body["viewer_screen_label"] =
                        serde_json::json!(state.registry.describe_target_screen(preview_screen.as_deref()));
                }
                body["supports_independent_web_screen"] =
                    serde_json::json!(state.registry.supports_independent_web_screen());
                body["host_lock_disconnect_blocked"] =
                    serde_json::json!(state.registry.is_web_lock_disconnect_admit_blocked());
                body["debug_enabled"] = serde_json::json!(crate::debug_trace::is_enabled());
                body["debug_trace_active"] = serde_json::json!(crate::debug_trace::is_enabled());
                body["debug_logging_enabled"] =
                    serde_json::json!(crate::debug_trace::is_debug_logging_enabled());
            }
            let extra: Vec<String> = vid_set_cookie.into_iter().collect();
            send_json(&mut stream, "200 OK", &extra, &body)
        }
        ("POST", "/api/debug/event") => {
            if !is_admin && !is_viewer {
                return send_json(
                    &mut stream,
                    "401 Unauthorized",
                    &[],
                    &serde_json::json!({ "error": "unauthorized" }),
                );
            }
            if !state.check_debug_event_rate(peer.ip()) {
                return send_json(
                    &mut stream,
                    "429 Too Many Requests",
                    &[],
                    &serde_json::json!({ "error": "debug event rate limit exceeded" }),
                );
            }
            let max_debug_body = if is_admin { 4096 } else { 512 };
            if req.body.len() > max_debug_body {
                return send_json(
                    &mut stream,
                    "413 Payload Too Large",
                    &[],
                    &serde_json::json!({ "error": "debug event too large" }),
                );
            }
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&req.body) {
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
                    return send_json(&mut stream, "200 OK", &[], &serde_json::json!({ "ok": false }));
                }
                let data = val
                    .get("data")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({}));
                let clean_payload = crate::debug_trace::sanitize_json_value(serde_json::json!({
                    "peer": crate::debug_trace::redact_bundle_network_text(&peer.ip().to_string()),
                    "role": if is_admin { "admin" } else { "viewer" },
                    "detail": data,
                }));
                // Critical browser player faults (MSE/PiP/JS/WS errors) always enter the bounded
                // sanitized in-memory trace ring (`browser_fault`) so self-check catches them even
                // without `--debug`. Routine viewer telemetry still uses `"log"` category only.
                if is_critical_fault {
                    crate::metrics::inc_browser_fault(&ev_name);
                    crate::debug_trace::record("browser_fault", &ev_name, clean_payload);
                } else if is_admin {
                    crate::debug_trace::record(
                        "web_ui",
                        if ev_name.is_empty() { "ui_event" } else { &ev_name },
                        clean_payload,
                    );
                } else {
                    crate::debug_trace::record(
                        "log",
                        if ev_name.is_empty() { "viewer_ui_event" } else { &ev_name },
                        clean_payload,
                    );
                }
            }
            send_json(&mut stream, "200 OK", &[], &serde_json::json!({ "ok": true }))
        }
        ("POST", "/api/admin/login") => {
            if loopback_auto_admin {
                return send_json(&mut stream, "200 OK", &[], &serde_json::json!({ "ok": true }));
            }
            let Some(expected) = state.admin_token.as_deref() else {
                return send_json(
                    &mut stream,
                    "403 Forbidden",
                    &[],
                    &serde_json::json!({ "error": "forbidden" }),
                );
            };
            if !state.check_rate_limit(peer.ip(), true) {
                crate::metrics::inc_auth_attempt(listen_ip, "admin", "login", "rate_limited");
                if state.should_emit_rate_limit_log(peer.ip(), true, listen_ip) {
                    crate::log_events::emit(crate::log_events::LogEvent::AuthRateLimited {
                        peer: crate::log_events::Sensitive(&peer),
                        listen_ip: crate::log_events::Sensitive(&listen_ip),
                        scope: crate::log_events::Public("admin"),
                        entry: crate::log_events::Public("login"),
                    });
                }
                return send_json(
                    &mut stream,
                    "429 Too Many Requests",
                    &[],
                    &serde_json::json!({ "error": "登录失败次数过多，请 1 分钟后再试" }),
                );
            }
            let Ok(payload) = serde_json::from_slice::<LoginReq>(&req.body) else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            };
            if ct_eq(payload.token.trim(), expected) {
                state.clear_login_failures(peer.ip(), true);
                crate::metrics::inc_auth_attempt(listen_ip, "admin", "login", "success");
                state.registry.record_external_activity();
                state.revoke_admin_cookie(admin_cookie);
                let (sid, ttl_secs) = state.create_admin_session_with_ttl();
                info!("[web {peer}] Admin logged in (cookie_ttl={}h)", state.registry.admin_cookie_ttl_hours());
                let cookie = format!(
                    "Set-Cookie: idis_admin={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ttl_secs}{secure_attr}"
                );
                send_json(
                    &mut stream,
                    "200 OK",
                    &[cookie],
                    &serde_json::json!({
                        "ok": true,
                        "admin_cookie_ttl_hours": state.registry.admin_cookie_ttl_hours(),
                    }),
                )
            } else {
                state.record_login_failure(peer.ip(), true, listen_ip);
                crate::metrics::inc_auth_attempt(listen_ip, "admin", "login", "invalid_token");
                crate::log_events::emit(crate::log_events::LogEvent::AdminLoginFailed {
                    peer: crate::log_events::Sensitive(&peer),
                });
                send_json(
                    &mut stream,
                    "401 Unauthorized",
                    &[],
                    &serde_json::json!({ "error": "管理员口令错误" }),
                )
            }
        }
        ("POST", "/api/admin/logout") => {
            if admin_cookie_valid {
                if let Some(tok) = admin_cookie {
                    state.registry.kick_web_viewers_by_tag(tok);
                    // End every popup / Document PiP preview minted by this admin session as well.
                    for preview_sid in state.revoke_preview_sessions_for_admin(tok) {
                        state.registry.kick_web_viewers_by_tag(&preview_sid);
                    }
                }
                state.revoke_admin_cookie(admin_cookie);
                state.sync_viewer_listener();
            }
            let clear = format!(
                "Set-Cookie: idis_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_attr}"
            );
            send_json(
                &mut stream,
                "200 OK",
                &[clear],
                &serde_json::json!({ "ok": true }),
            )
        }
        ("POST", "/api/view/login") => {
            if state.view_token.lock().unwrap().is_none() {
                return send_json(
                    &mut stream,
                    "403 Forbidden",
                    &[],
                    &serde_json::json!({ "error": "管理员尚未开启网页副屏观看口令" }),
                );
            }
            if !state.check_rate_limit(peer.ip(), false) {
                crate::metrics::inc_auth_attempt(listen_ip, "viewer", "login", "rate_limited");
                if state.should_emit_rate_limit_log(peer.ip(), false, listen_ip) {
                    crate::log_events::emit(crate::log_events::LogEvent::AuthRateLimited {
                        peer: crate::log_events::Sensitive(&peer),
                        listen_ip: crate::log_events::Sensitive(&listen_ip),
                        scope: crate::log_events::Public("viewer"),
                        entry: crate::log_events::Public("login"),
                    });
                }
                return send_json(
                    &mut stream,
                    "429 Too Many Requests",
                    &[],
                    &serde_json::json!({ "error": "尝试次数过多，请 1 分钟后再试" }),
                );
            }
            let Ok(payload) = serde_json::from_slice::<LoginReq>(&req.body) else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            };
            if let Some(sid) = state.login_viewer_with_token(payload.token.trim(), viewer_cookie) {
                state.clear_login_failures(peer.ip(), false);
                crate::metrics::inc_auth_attempt(listen_ip, "viewer", "login", "success");
                state.registry.record_external_activity();
                state.registry.record_web_activity();
                info!("[web {peer}] Extended-screen viewer authenticated");
                let mut hdrs = vec![format!(
                    "Set-Cookie: idis_view={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure_attr}",
                    SESSION_TTL.as_secs()
                )];
                if let Some(vc) = vid_set_cookie {
                    hdrs.push(vc);
                }
                send_json(
                    &mut stream,
                    "200 OK",
                    &hdrs,
                    &serde_json::json!({ "ok": true }),
                )
            } else {
                state.record_login_failure(peer.ip(), false, listen_ip);
                crate::metrics::inc_auth_attempt(listen_ip, "viewer", "login", "invalid_token");
                crate::log_events::emit(crate::log_events::LogEvent::ViewerPasscodeFailed {
                    peer: crate::log_events::Sensitive(&peer),
                });
                send_json(
                    &mut stream,
                    "401 Unauthorized",
                    &[],
                    &serde_json::json!({ "error": "观看口令错误" }),
                )
            }
        }
        ("POST", "/api/view/request-approval") => {
            if !is_viewer && !is_admin {
                return send_json(
                    &mut stream,
                    "401 Unauthorized",
                    &[],
                    &serde_json::json!({ "error": "viewer authentication required" }),
                );
            }
            let extra: Vec<String> = vid_set_cookie.into_iter().collect();
            if state.is_web_viewer_approved(is_admin, Some(&viewer_fp)) {
                return send_json(
                    &mut stream,
                    "200 OK",
                    &extra,
                    &serde_json::json!({
                        "ok": true,
                        "approved": true,
                        "decision": "trusted",
                        "fingerprint": viewer_fp,
                    }),
                );
            }
            if state.registry.is_low_power_trusted_only() || state.registry.config().no_confirm {
                return send_json(
                    &mut stream,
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
                addr: peer.ip().to_string(),
                fingerprint: viewer_fp.clone(),
                uid: String::new(),
                name: viewer_label.clone(),
                model: "Web Browser".to_string(),
                is_usb: false,
                is_web: true,
            };
            let decision = state.enqueue_pending_approval_with_liveness(&pending, || {
                crate::transport::is_tcp_peer_closed(stream.raw_tcp())
            });
            // Final guard against ghost approval/trust if the browser tab closed (FIN/RST),
            // logged out, or the admin rotated/disabled `view_token` while waiting (P1-C1).
            let peer_closed = crate::transport::is_tcp_peer_closed(stream.raw_tcp());
            let still_authed = is_admin || state.verify_viewer_cookie(viewer_cookie);
            match decision {
                ConfirmDecision::AllowAndTrust => {
                    if peer_closed || !still_authed {
                        info!("[web {peer}] Web viewer disconnected or session invalidated before AllowAndTrust completed; skipping trust persistence");
                        if !peer_closed {
                            return send_json(
                                &mut stream,
                                "401 Unauthorized",
                                &extra,
                                &serde_json::json!({
                                    "ok": false,
                                    "approved": false,
                                    "error": "会话已失效，请重新登录",
                                }),
                            );
                        }
                        return Ok(());
                    }
                    if let Err(e) = state.registry.trust_device_and_save(
                        &viewer_fp,
                        "",
                        &viewer_label,
                        "Web Browser",
                    ) {
                        warn!("[web {peer}] Failed to persist trusted web viewer: {e:#}");
                        state.approve_web_viewer_once(&viewer_fp);
                    }
                    send_json(
                        &mut stream,
                        "200 OK",
                        &extra,
                        &serde_json::json!({
                            "ok": true,
                            "approved": true,
                            "decision": "allow_and_trust",
                            "fingerprint": viewer_fp,
                        }),
                    )
                }
                ConfirmDecision::AllowOnce => {
                    if peer_closed || !still_authed {
                        info!("[web {peer}] Web viewer disconnected or session invalidated before AllowOnce completed; skipping one-time approval");
                        if !peer_closed {
                            return send_json(
                                &mut stream,
                                "401 Unauthorized",
                                &extra,
                                &serde_json::json!({
                                    "ok": false,
                                    "approved": false,
                                    "error": "会话已失效，请重新登录",
                                }),
                            );
                        }
                        return Ok(());
                    }
                    state.approve_web_viewer_once(&viewer_fp);
                    send_json(
                        &mut stream,
                        "200 OK",
                        &extra,
                        &serde_json::json!({
                            "ok": true,
                            "approved": true,
                            "decision": "allow_once",
                            "fingerprint": viewer_fp,
                        }),
                    )
                }
                ConfirmDecision::Deny => {
                    if !still_authed && !peer_closed {
                        return send_json(
                            &mut stream,
                            "401 Unauthorized",
                            &extra,
                            &serde_json::json!({
                                "ok": false,
                                "approved": false,
                                "error": "会话已失效，请重新登录",
                            }),
                        );
                    }
                    send_json(
                        &mut stream,
                        "403 Forbidden",
                        &extra,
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
        ("POST", "/api/view/logout") => {
            // Only mutate viewer state when the caller actually owns a valid viewer/preview session
            // or open approval for this fingerprint; always clear browser cookies cleanly.
            if is_viewer_cookie || is_preview {
                // Revoke the viewer session cookie FIRST so any concurrent waking `request-approval`
                // handler sees `still_authed == false` and skips ghost trust / AllowOnce (Iter-6 P1-C3).
                if is_viewer_cookie {
                    state.revoke_viewer_cookie(viewer_cookie);
                    if let Some(tok) = viewer_cookie {
                        state.registry.kick_web_viewers_by_tag(tok);
                    }
                }
                if is_preview {
                    state.revoke_preview_cookie(preview_cookie);
                    if let Some(tok) = preview_cookie {
                        state.registry.kick_web_viewers_by_tag(tok);
                    }
                }
                state.cancel_pending_web_approvals(Some(&viewer_fp));
                state.revoke_web_viewer_once(&viewer_fp);
                state.registry.kick_web_viewers_by_fingerprint(&viewer_fp);
                state.sync_viewer_listener();
            } else {
                state.cancel_pending_web_approvals(Some(&viewer_fp));
            }
            let clear = format!(
                "Set-Cookie: idis_view=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_attr}"
            );
            let clear_preview = format!(
                "Set-Cookie: idis_preview=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_attr}"
            );
            send_json(
                &mut stream,
                "200 OK",
                &[clear, clear_preview],
                &serde_json::json!({ "ok": true }),
            )
        }
        ("GET", "/ws/stream") => {
            if !origin_matches_host(&req.headers, stream.is_tls()) {
                return send_response(&mut stream, "403 Forbidden", "text/plain", &[], b"forbidden");
            }
            let mut ws_authed = is_viewer || is_admin;
            let mut matched_query_token_gen: Option<u64> = None;
            if !ws_authed {
                if let Some(raw_tok) = parse_query_param(req.query.as_deref(), "token") {
                    let candidate = raw_tok.trim();
                    if !candidate.is_empty() {
                        if !state.check_rate_limit(peer.ip(), false) {
                            crate::metrics::inc_auth_attempt(
                                listen_ip,
                                "viewer",
                                "ws_token",
                                "rate_limited",
                            );
                            if state.should_emit_rate_limit_log(peer.ip(), false, listen_ip) {
                                crate::log_events::emit(crate::log_events::LogEvent::AuthRateLimited {
                                    peer: crate::log_events::Sensitive(&peer),
                                    listen_ip: crate::log_events::Sensitive(&listen_ip),
                                    scope: crate::log_events::Public("viewer"),
                                    entry: crate::log_events::Public("ws_token"),
                                });
                            }
                            return send_response(
                                &mut stream,
                                "429 Too Many Requests",
                                "text/plain",
                                &[],
                                b"too many authentication attempts",
                            );
                        }
                        if let Some(tok_gen) = state.verify_view_token_with_gen(candidate) {
                            state.clear_login_failures(peer.ip(), false);
                            crate::metrics::inc_auth_attempt(
                                listen_ip,
                                "viewer",
                                "ws_token",
                                "success",
                            );
                            state.registry.record_external_activity();
                            state.registry.record_web_activity();
                            info!("[web {peer}] WebSocket viewer authenticated via URL ?token=");
                            ws_authed = true;
                            matched_query_token_gen = Some(tok_gen);
                        } else {
                            state.record_login_failure(peer.ip(), false, listen_ip);
                            crate::metrics::inc_auth_attempt(
                                listen_ip,
                                "viewer",
                                "ws_token",
                                "invalid_token",
                            );
                            crate::log_events::emit(crate::log_events::LogEvent::ViewerPasscodeFailed {
                                peer: crate::log_events::Sensitive(&peer),
                            });
                        }
                    }
                }
            }
            if !ws_authed {
                return send_response(
                    &mut stream,
                    "401 Unauthorized",
                    "text/plain",
                    &[],
                    b"viewer authentication required",
                );
            }
            state.registry.refresh_host_lock_state_now(true);
            if state.registry.is_web_lock_disconnect_admit_blocked() {
                return send_json(
                    &mut stream,
                    "423 Locked",
                    &[],
                    &serde_json::json!({ "error": "主机已锁屏（当前网页端锁屏策略为自动断开），请先解锁主机" }),
                );
            }
            if state.registry.is_low_power_web_paused() {
                return send_json(
                    &mut stream,
                    "403 Forbidden",
                    &[],
                    &serde_json::json!({ "error": "当前处于极简省电模式，已暂停网页副屏观看" }),
                );
            }
            if !is_preview && state.registry.max_web_viewers() == 0 {
                return send_json(
                    &mut stream,
                    "403 Forbidden",
                    &[],
                    &serde_json::json!({ "error": "网页观看已关闭（当前网页观看上限为 0，请在管理后台调大观看上限）" }),
                );
            }
            if !is_preview && !state.is_web_viewer_approved(is_admin, Some(&viewer_fp)) {
                return send_json(
                    &mut stream,
                    "403 Forbidden",
                    &[],
                    &serde_json::json!({
                        "error": "需要管理员审批通过后才能观看",
                        "approval_required": true,
                        "fingerprint": viewer_fp,
                    }),
                );
            }
            // Trigger unified trusted-device refresh on every Web viewer stream connection.
            if !is_preview && !viewer_fp.is_empty() {
                let _ = state.registry.refresh_trusted_devices(Some(&viewer_fp));
            }
            let ws_auth = if is_admin {
                if loopback_auto_admin {
                    WsAuth::LoopbackAdmin
                } else if let Some(tok) = admin_cookie.filter(|t| state.verify_admin_cookie(Some(t))) {
                    WsAuth::AdminCookie(tok.to_string())
                } else {
                    return send_response(
                        &mut stream,
                        "401 Unauthorized",
                        "text/plain",
                        &[],
                        b"admin authentication required",
                    );
                }
            } else if is_preview {
                WsAuth::PreviewCookie(preview_cookie.unwrap_or_default().to_string())
            } else if is_viewer_cookie {
                match viewer_cookie {
                    Some(tok) => WsAuth::ViewerCookie(tok.to_string()),
                    None => WsAuth::QueryViewToken(matched_query_token_gen.unwrap_or(0)),
                }
            } else {
                WsAuth::QueryViewToken(matched_query_token_gen.unwrap_or(0))
            };
            // Only admin-issued preview popups can bind their initial target screen via URL/cookie;
            // normal external passcode viewers start on default and are assigned screens by Admin.
            let initial_target_screen = if is_preview {
                preview_screen
            } else if is_admin {
                parse_query_param(req.query.as_deref(), "screen")
            } else {
                None
            };
            handle_ws_stream(
                stream,
                peer,
                &req.headers,
                ws_auth,
                Some(viewer_fp),
                Some(viewer_label),
                initial_target_screen,
                is_preview,
                false,
                state,
                stop_a,
                stop_g,
            )
        }
        // Admin-only APIs below
        ("GET", "/api/admin/qr") => {
            let raw_text = parse_query_param(req.query.as_deref(), "text").unwrap_or_default();
            let text = raw_text.trim();
            if text.is_empty() || text.len() > 512 {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "二维码内容为空或超过 512 字节限制" }),
                );
            }
            let want_svg = parse_query_param(req.query.as_deref(), "format")
                .map(|v| v.trim().eq_ignore_ascii_case("svg"))
                .unwrap_or(false);
            match state.cached_qr_svg(text) {
                Some(svg) if want_svg => send_svg_response(&mut stream, svg.as_bytes()),
                Some(svg) => send_json(
                    &mut stream,
                    "200 OK",
                    &[],
                    &serde_json::json!({ "ok": true, "svg": svg }),
                ),
                None => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "二维码生成失败" }),
                ),
            }
        }
        ("POST", "/api/admin/qr") => {
            #[derive(Deserialize)]
            struct QrReq {
                text: String,
            }
            let Ok(payload) = serde_json::from_slice::<QrReq>(&req.body) else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            };
            let text = payload.text.trim();
            if text.is_empty() || text.len() > 512 {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "二维码内容为空或超过 512 字节限制" }),
                );
            }
            match state.cached_qr_svg(text) {
                Some(svg) => send_json(
                    &mut stream,
                    "200 OK",
                    &[],
                    &serde_json::json!({ "ok": true, "svg": svg }),
                ),
                None => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "二维码生成失败" }),
                ),
            }
        }
        ("GET", "/api/admin/state") => {
            handle_admin_state(&mut stream, &state)
        }
        ("GET", "/api/admin/events") => {
            handle_admin_events(&mut stream, &state, &stop_a, &stop_g)
        }
        ("GET", "/metrics") => {
            handle_admin_metrics(&mut stream, &state)
        }
        ("POST", "/api/admin/sessions/disconnect") => {
            let Ok(payload) = serde_json::from_slice::<DisconnectReq>(&req.body) else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            };
            if payload.key == "*" {
                info!("[web {peer}] Admin disconnected ALL sessions");
                state.registry.close_all();
            } else {
                info!("[web {peer}] Admin disconnected session {:?}", payload.key);
                state.registry.close_session(&payload.key);
            }
            send_json(&mut stream, "200 OK", &[], &serde_json::json!({ "ok": true }))
        }
        ("POST", "/api/admin/viewers/disconnect") => {
            let payload = if req.body.is_empty() {
                KickViewerReq { id: None }
            } else {
                match serde_json::from_slice::<KickViewerReq>(&req.body) {
                    Ok(p) => p,
                    Err(_) => {
                        return send_json(
                            &mut stream,
                            "400 Bad Request",
                            &[],
                            &serde_json::json!({ "error": "invalid json" }),
                        );
                    }
                }
            };
            if let Some(id) = payload.id {
                let preview_tag = state.registry.web_viewer_preview_session_tag(id);
                if let Some(Some(fp)) = state.registry.kick_web_viewer(id) {
                    state.revoke_web_viewer_once(&fp);
                }
                if preview_tag.is_some() {
                    state.revoke_preview_cookie(preview_tag.as_deref());
                    state.sync_viewer_listener();
                }
            } else {
                for fp in state.registry.kick_external_web_viewers_with_fingerprints() {
                    state.revoke_web_viewer_once(&fp);
                }
                state.clear_web_once_approvals();
                state.clear_preview_access();
                state.sync_viewer_listener();
            }
            send_json(&mut stream, "200 OK", &[], &serde_json::json!({ "ok": true }))
        }
        ("POST", "/api/admin/viewers/screen") => {
            handle_admin_viewer_set_screen(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/viewers/control") => {
            handle_admin_viewer_set_control(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/pending/decide") => {
            let Ok(payload) = serde_json::from_slice::<DecidePendingReq>(&req.body) else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            };
            let decision = match payload.decision.as_str() {
                "allow_and_trust" => ConfirmDecision::AllowAndTrust,
                "allow_once" => ConfirmDecision::AllowOnce,
                "deny" => ConfirmDecision::Deny,
                _ => {
                    return send_json(
                        &mut stream,
                        "400 Bad Request",
                        &[],
                        &serde_json::json!({ "error": "invalid decision" }),
                    );
                }
            };
            match state.resolve_pending_approval(payload.id, decision, true) {
                Ok(resolved) => {
                    info!(
                        "[web {peer}] Admin pending approval #{} => {:?} (resolved={resolved})",
                        payload.id, decision
                    );
                    send_json(
                        &mut stream,
                        "200 OK",
                        &[],
                        &serde_json::json!({ "ok": resolved }),
                    )
                }
                Err(err_msg) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": err_msg }),
                ),
            }
        }
        ("POST", "/api/admin/trusted/add") => {
            let Ok(payload) = serde_json::from_slice::<TrustedAddReq>(&req.body) else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            };
            let Some(fp_clean) = payload
                .fingerprint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "请填写设备指纹（格式 fp:<24位十六进制>）" }),
                );
            };
            if crate::trust::normalize_fingerprint(fp_clean).is_none() {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "设备指纹格式无效（示例 fp:a1b2c3d4e5f60718293a4b5c）" }),
                );
            }
            let name = payload.name.as_deref().unwrap_or("Manual Device");
            let model = payload.model.as_deref().unwrap_or("iPad");
            match state
                .registry
                .trust_device_and_save(fp_clean, "", name, model)
            {
                Ok(rec) => send_json(
                    &mut stream,
                    "200 OK",
                    &[],
                    &serde_json::json!({ "ok": true, "device": rec }),
                ),
                Err(e) => send_json(
                    &mut stream,
                    "500 Internal Server Error",
                    &[],
                    &serde_json::json!({ "error": format!("{e:#}") }),
                ),
            }
        }
        ("POST", "/api/admin/trusted/revoke") => {
            let Ok(payload) = serde_json::from_slice::<TrustedRevokeReq>(&req.body) else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            };
            let Some(fp_clean) = payload
                .fingerprint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "缺少设备指纹" }),
                );
            };
            match state.registry.revoke_trusted_device_and_save(fp_clean) {
                Ok(removed) => {
                    state.revoke_web_viewer_once(fp_clean);
                    state.registry.kick_web_viewers_by_fingerprint(fp_clean);
                    send_json(
                        &mut stream,
                        "200 OK",
                        &[],
                        &serde_json::json!({ "ok": removed }),
                    )
                }
                Err(e) => send_json(
                    &mut stream,
                    "500 Internal Server Error",
                    &[],
                    &serde_json::json!({ "error": format!("{e:#}") }),
                ),
            }
        }
        ("POST", "/api/admin/trusted/auto-control") => {
            #[derive(Deserialize)]
            struct AutoControlReq {
                fingerprint: Option<String>,
                enabled: bool,
            }
            let Ok(payload) = serde_json::from_slice::<AutoControlReq>(&req.body) else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            };
            let Some(fp_clean) = payload
                .fingerprint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "缺少设备指纹" }),
                );
            };
            match state
                .registry
                .set_trusted_auto_web_control(fp_clean, payload.enabled)
            {
                Ok(true) => send_json(
                    &mut stream,
                    "200 OK",
                    &[],
                    &serde_json::json!({
                        "ok": true,
                        "fingerprint": fp_clean,
                        "auto_web_control": payload.enabled,
                    }),
                ),
                Ok(false) => send_json(
                    &mut stream,
                    "404 Not Found",
                    &[],
                    &serde_json::json!({ "error": "未找到对应的受信设备" }),
                ),
                Err(e) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": format!("{e:#}") }),
                ),
            }
        }
        ("POST", "/api/admin/trusted/rename") => {
            handle_admin_trusted_rename(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/trusted/clear-prefs") => {
            let Ok(payload) = serde_json::from_slice::<TrustedRevokeReq>(&req.body) else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            };
            let Some(fp_clean) = payload
                .fingerprint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "缺少设备指纹" }),
                );
            };
            match state.registry.clear_trusted_device_prefs_and_save(fp_clean) {
                Ok(cleared) => send_json(
                    &mut stream,
                    "200 OK",
                    &[],
                    &serde_json::json!({ "ok": cleared }),
                ),
                Err(e) => send_json(
                    &mut stream,
                    "500 Internal Server Error",
                    &[],
                    &serde_json::json!({ "error": format!("{e:#}") }),
                ),
            }
        }
        ("POST", "/api/admin/settings") => handle_admin_settings(
            &mut stream,
            peer,
            &state,
            &req.body,
            admin_cookie,
            secure_attr,
        ),
        ("GET", "/api/admin/config") => {
            handle_admin_config_get(&mut stream, &state)
        }
        ("POST", "/api/admin/debug") => {
            #[derive(Deserialize)]
            struct DebugToggleReq {
                enabled: bool,
            }
            let Ok(payload) = serde_json::from_slice::<DebugToggleReq>(&req.body) else {
                return send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            };
            crate::debug_trace::set_runtime_debug_enabled(payload.enabled);
            info!("[web {peer}] Admin set runtime debug logging={}", payload.enabled);
            send_json(
                &mut stream,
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
        ("GET", "/api/admin/debug/bundle") => {
            handle_admin_debug_bundle(&mut stream, &state)
        }
        ("GET", "/api/admin/diagnostics/analyze") => {
            handle_admin_diagnostics_analyze(&mut stream, &state, b"{}")
        }
        ("POST", "/api/admin/diagnostics/analyze") => {
            handle_admin_diagnostics_analyze(&mut stream, &state, &req.body)
        }
        ("POST", "/api/admin/diagnostics/clear-crash") => {
            if let Some(cp) =
                crate::diagnostics::crash_log_path_for(state.registry.config_path())
            {
                crate::diagnostics::clear_last_crash_record(&cp);
            }
            send_json(&mut stream, "200 OK", &[], &serde_json::json!({ "ok": true }))
        }
        ("POST", "/api/admin/config") => {
            handle_admin_config_save(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/config/reload") => {
            handle_admin_config_reload(&mut stream, peer, &state)
        }
        ("POST", "/api/admin/config/reset") => {
            handle_admin_config_reset(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/presets/apply") => {
            handle_admin_preset_apply(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/presets/save") => {
            handle_admin_preset_save(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/presets/delete") => {
            handle_admin_preset_delete(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/presets/rename") => {
            handle_admin_preset_rename(&mut stream, peer, &state, &req.body)
        }
        ("GET", "/api/admin/screens") => {
            handle_admin_screens(&mut stream, &state)
        }
        ("POST", "/api/admin/virtual-displays") => {
            handle_admin_virtual_display_create(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/virtual-displays/toggle") => {
            handle_admin_virtual_display_toggle(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/virtual-displays/rename") => {
            handle_admin_virtual_display_rename(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/virtual-displays/remove") => {
            handle_admin_virtual_display_remove(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/sessions/screen") => {
            handle_admin_session_set_screen(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/auto-screenshot/start") => {
            handle_admin_auto_screenshot_start(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/auto-screenshot/stop") => {
            handle_admin_auto_screenshot_stop(&mut stream, peer, &state)
        }
        ("GET", "/api/admin/windows") => {
            send_json(
                &mut stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "supported": state.registry.supports_window_capture(),
                    "windows": state.registry.list_shareable_windows(),
                }),
            )
        }
        ("POST", "/api/admin/annotations/host-draw") => {
            #[derive(serde::Deserialize)]
            struct Req {
                #[serde(default)]
                screen_id: Option<String>,
                enabled: bool,
                #[serde(default)]
                color: Option<String>,
                #[serde(default)]
                width: Option<f32>,
                #[serde(default)]
                laser: Option<bool>,
            }
            match serde_json::from_slice::<Req>(&req.body) {
                Ok(p) => {
                    let sid = p.screen_id.as_deref().unwrap_or("main");
                    match state.registry.admin_set_host_draw(
                        sid,
                        p.enabled,
                        p.color.as_deref(),
                        p.width,
                        p.laser,
                    ) {
                        Ok(snap) => send_json(
                            &mut stream,
                            "200 OK",
                            &[],
                            &serde_json::json!({ "ok": true, "annotations": snap }),
                        ),
                        Err(e) => send_json(
                            &mut stream,
                            "400 Bad Request",
                            &[],
                            &serde_json::json!({ "error": format!("{e:#}") }),
                        ),
                    }
                }
                Err(_) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                ),
            }
        }
        ("POST", "/api/admin/annotations/ipad-draw") => {
            #[derive(serde::Deserialize)]
            struct Req {
                key: String,
                enabled: bool,
            }
            match serde_json::from_slice::<Req>(&req.body) {
                Ok(p) => match state.registry.set_ipad_annotation_draw(&p.key, p.enabled) {
                    Ok(active) => send_json(
                        &mut stream,
                        "200 OK",
                        &[],
                        &serde_json::json!({
                            "ok": true,
                            "enabled": active,
                            "annotations": state.registry.annotation_admin_snapshot(),
                        }),
                    ),
                    Err(e) => send_json(
                        &mut stream,
                        "400 Bad Request",
                        &[],
                        &serde_json::json!({ "error": format!("{e:#}") }),
                    ),
                },
                Err(_) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                ),
            }
        }
        ("POST", "/api/admin/annotations/undo") => {
            #[derive(serde::Deserialize, Default)]
            struct Req {
                #[serde(default)]
                screen_id: Option<String>,
            }
            let p: Req = if req.body.is_empty() {
                Req::default()
            } else {
                serde_json::from_slice(&req.body).unwrap_or_default()
            };
            let sid = p.screen_id.as_deref().unwrap_or("main");
            let undone = state.registry.admin_undo_annotation(sid);
            send_json(
                &mut stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "undone": undone,
                    "annotations": state.registry.annotation_admin_snapshot(),
                }),
            )
        }
        ("POST", "/api/admin/annotations/clear") => {
            #[derive(serde::Deserialize, Default)]
            struct Req {
                #[serde(default)]
                screen_id: Option<String>,
            }
            let p: Req = if req.body.is_empty() {
                Req::default()
            } else {
                serde_json::from_slice(&req.body).unwrap_or_default()
            };
            state.registry.admin_clear_annotations(p.screen_id.as_deref());
            send_json(
                &mut stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "annotations": state.registry.annotation_admin_snapshot(),
                }),
            )
        }
        ("POST", "/api/admin/hotkeys/trigger") => {
            #[derive(serde::Deserialize)]
            struct Req {
                id: String,
            }
            match serde_json::from_slice::<Req>(&req.body) {
                Ok(p) => match state.registry.trigger_global_hotkey_by_id(&p.id, 0) {
                    Ok(snap) => send_json(
                        &mut stream,
                        "200 OK",
                        &[],
                        &serde_json::json!({
                            "ok": snap.ok,
                            "last_hotkey": snap,
                            "annotations": state.registry.annotation_admin_snapshot(),
                        }),
                    ),
                    Err(e) => send_json(
                        &mut stream,
                        "400 Bad Request",
                        &[],
                        &serde_json::json!({ "error": format!("{e:#}") }),
                    ),
                },
                Err(_) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                ),
            }
        }
        ("POST", "/api/admin/windows/activate") => {
            #[derive(serde::Deserialize)]
            struct Req {
                window_id: u32,
                #[serde(default)]
                target_screen: Option<String>,
            }
            let parsed: Req = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => {
                    return send_json(
                        &mut stream,
                        "400 Bad Request",
                        &[],
                        &serde_json::json!({ "error": "invalid window_id" }),
                    );
                }
            };
            match state
                .registry
                .activate_shareable_window_on_screen(parsed.window_id, parsed.target_screen.as_deref())
            {
                Ok(windows) => send_json(
                    &mut stream,
                    "200 OK",
                    &[],
                    &serde_json::json!({ "ok": true, "windows": windows }),
                ),
                Err(e) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": format!("{e:#}") }),
                ),
            }
        }
        ("POST", "/api/admin/screens/browse") => {
            let admin_tag = admin_cookie
                .filter(|t| state.verify_admin_cookie(Some(t)))
                .map(str::to_string);
            handle_admin_screens_browse(&mut stream, peer, &state, &req.body, admin_tag)
        }
        ("GET", "/api/admin/screens/ws") => {
            if !origin_matches_host(&req.headers, stream.is_tls()) {
                return send_response(&mut stream, "403 Forbidden", "text/plain", &[], b"forbidden");
            }
            state.registry.refresh_host_lock_state_now(true);
            if state.registry.is_web_lock_disconnect_admit_blocked() {
                return send_json(
                    &mut stream,
                    "423 Locked",
                    &[],
                    &serde_json::json!({ "error": "主机已锁屏（当前网页端锁屏策略为自动断开），请先解锁主机" }),
                );
            }
            if state.registry.is_low_power_web_paused() {
                return send_json(
                    &mut stream,
                    "403 Forbidden",
                    &[],
                    &serde_json::json!({ "error": "当前处于极简省电模式，已暂停画中画预览" }),
                );
            }
            let raw_screen = parse_query_param(req.query.as_deref(), "screen")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let screen_id_opt = if raw_screen.is_empty() || raw_screen.eq_ignore_ascii_case("default")
            {
                None
            } else {
                match state.registry.resolve_browse_screen(&raw_screen) {
                    Ok((sid, _, _, _)) => Some(sid),
                    Err(e) => {
                        return send_json(
                            &mut stream,
                            "400 Bad Request",
                            &[],
                            &serde_json::json!({ "error": format!("{e:#}") }),
                        );
                    }
                }
            };
            let ws_auth = if loopback_auto_admin {
                WsAuth::LoopbackAdmin
            } else if let Some(tok) = admin_cookie.filter(|t| state.verify_admin_cookie(Some(t))) {
                WsAuth::AdminCookie(tok.to_string())
            } else {
                // Never fall back to an unrevocable LoopbackAdmin stream for non-loopback callers.
                return send_response(
                    &mut stream,
                    "401 Unauthorized",
                    "text/plain",
                    &[],
                    b"admin authentication required",
                );
            };
            handle_ws_stream(
                stream,
                peer,
                &req.headers,
                ws_auth,
                Some(viewer_fp),
                Some(format!("控制端画中画 · {viewer_label}")),
                screen_id_opt,
                true,
                true,
                state,
                stop_a,
                stop_g,
            )
        }
        ("POST", "/api/admin/permissions/request") => {
            handle_admin_permissions_request(&mut stream, peer, &state, &req.body)
        }
        ("GET", "/api/admin/system/status") => {
            let snap = state.system_status_snapshot();
            send_json(&mut stream, "200 OK", &[], &serde_json::json!(snap))
        }
        ("POST", "/api/admin/system/check-update") => {
            handle_admin_system_check_update(&mut stream, peer, &state)
        }
        ("POST", "/api/admin/system/update") => {
            handle_admin_system_update(&mut stream, peer, &state, &req.body)
        }
        ("POST", "/api/admin/daemon/restart") => {
            handle_admin_daemon_restart(&mut stream, peer, &state, &req.body)
        }
        _ => send_json(
            &mut stream,
            "404 Not Found",
            &[],
            &serde_json::json!({ "error": "not found" }),
        ),
    }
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

        let p_view = route_policy("GET", "/view").unwrap();
        assert!(!p_view.allows_scope(ListenerScope::Admin));
        assert!(p_view.allows_scope(ListenerScope::Viewer));
        assert!(!p_view.require_admin);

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
        ] {
            let pol = route_policy(m, path).expect("system/daemon route must be in allowlist");
            assert!(pol.allows_scope(ListenerScope::Admin));
            assert!(!pol.allows_scope(ListenerScope::Viewer));
            assert!(pol.require_admin);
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
