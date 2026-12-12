use super::http::{
    csp_connect_src_for_host, csp_frame_src_for_host, ct_eq, generate_random_hex,
    is_json_content_type, is_loopback_peer, is_safe_loopback_host, origin_matches_host,
    parse_cookies, parse_query_param, percent_encode_query_val, read_http_request_web,
    send_admin_html_response, send_json, send_response, send_svg_response,
    send_viewer_html_response,
};
use super::tls::WebStream;
use super::ws_stream::{handle_ws_stream, WsAuth};
use super::{unix_now_secs, ListenerScope, WebState, SESSION_TTL};
use crate::config::{AbrSensitivity, LockAction, QualityPreset, WebScreenMode};
use crate::session::{ConfirmDecision, PendingDevice, PollingPatch, VideoSettingsPatch};
use crate::trust::{compute_web_viewer_fingerprint, parse_web_client_label};
use crate::user_config::EdgeGesturesConfig;
use anyhow::Result;
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use tracing::{info, warn};

const ADMIN_HTML_GZ: &[u8] = include_bytes!("admin.html.gz");
const VIEWER_HTML_GZ: &[u8] = include_bytes!("viewer.html.gz");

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
struct SetViewerControlReq {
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
struct SaveConfigYamlReq {
    yaml: String,
}

#[derive(Deserialize)]
struct ResetConfigReq {
    #[serde(default = "default_true_opt")]
    keep_trusted: bool,
}

#[derive(Deserialize)]
struct PresetNameReq {
    name: String,
    #[serde(default)]
    overwrite: Option<bool>,
}

#[derive(Deserialize)]
struct RenamePresetReq {
    old_name: String,
    new_name: String,
}

#[derive(Deserialize)]
struct CreateVirtualDisplayReq {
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
struct ToggleVirtualDisplayReq {
    id: u64,
    active: bool,
}

#[derive(Deserialize)]
struct RemoveVirtualDisplayReq {
    id: u64,
}

#[derive(Deserialize)]
struct RenameVirtualDisplayReq {
    id: u64,
    name: String,
}

#[derive(Deserialize)]
struct SetViewerScreenReq {
    id: u64,
    #[serde(default)]
    screen_id: Option<String>,
}

#[derive(Deserialize)]
struct BrowseScreenReq {
    #[serde(default)]
    screen_id: Option<String>,
}

fn default_true_opt() -> bool {
    true
}

#[derive(Deserialize)]
struct UpdateSettingsReq {
    allow_input: Option<bool>,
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
            if state.registry.is_low_power() || state.registry.config().no_confirm {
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
            if state.registry.is_low_power() {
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
        ("POST", "/api/admin/windows/activate") => {
            #[derive(serde::Deserialize)]
            struct Req {
                window_id: u32,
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
            match state.registry.activate_shareable_window(parsed.window_id) {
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
            if state.registry.is_low_power() {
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

fn handle_admin_state(stream: &mut WebStream, state: &WebState) -> Result<()> {
    state.trigger_async_lock_refresh();
    let cfg = state.registry.config();
    let host = state.registry.host_info();
    let video = state.registry.video_settings();
    let view_token_opt = state.view_token.lock().unwrap().clone();
    let view_token_enabled = view_token_opt.is_some();
    let lan_ips = state.cached_lan_ipv4s();
    let wifi_addrs = state.effective_wifi_addrs();
    let mut conn = crate::netinfo::HostConnectionInfo::build_with_viewer(
        lan_ips,
        wifi_addrs.map(|(t, _)| t.ip()),
        wifi_addrs.map(|(t, d)| (t.port(), d.port())),
        Some(state.web_addr),
        state.viewer_addr(),
    );
    let tls_status = state.tls_status();
    conn.apply_tls(
        tls_status.enabled,
        tls_status.dns_name.as_deref(),
        state.registry.is_tls_allow_http(),
        Some(state.web_addr.port()),
        state.viewer_addr().map(|a| a.port()),
    );
    let wifi_idle_remaining_secs = state.wifi_remaining_idle_close().map(|d| d.as_secs());
    let web_viewer_idle_remaining_secs = state.viewer_remaining_idle_close().map(|d| d.as_secs());
    let wifi_qr_svg = conn
        .primary_wifi_endpoint()
        .and_then(|s| state.cached_qr_svg(s));
    let web_viewer_qr_svg = conn
        .primary_web_viewer_url()
        .and_then(|s| state.cached_qr_svg(s));
    let (web_viewer_token_urls, web_viewer_token_qr_svg) = if let Some(ref vt) = view_token_opt {
        let encoded = percent_encode_query_val(vt);
        let urls: Vec<String> = conn
            .web_viewer_urls
            .iter()
            .map(|u| format!("{u}#token={encoded}"))
            .collect();
        let qr = urls.first().and_then(|u| state.cached_qr_svg(u));
        (urls, qr)
    } else {
        (Vec::new(), None)
    };
    let (mux_hits, mux_misses) = state.mux_cache.stats();
    let web_p2p = state.p2p.summary(mux_hits, mux_misses);
    let shareable_windows = state.registry.list_shareable_windows_cached();
    let raw_web_viewers: Vec<_> = state
        .registry
        .list_web_viewers_with_windows(&shareable_windows)
        .into_iter()
        // The Admin console's own one-click PiP is never a viewer / push target.
        .filter(|v| !v.is_admin_pip)
        .collect();
    let sessions = state.registry.list_sessions();
    let web_viewers: Vec<serde_json::Value> = raw_web_viewers
        .iter()
        .map(|v| {
            let p2p_snap = state.p2p.viewer_snapshot(v.id);
            serde_json::json!({
                "id": v.id,
                "peer": v.peer,
                "fingerprint": v.fingerprint,
                "label": v.label,
                "connected_secs": v.connected_secs,
                "target_screen": v.target_screen,
                "screen_label": v.screen_label,
                "can_control": v.can_control,
                "is_preview_only": v.is_preview_only,
                "p2p_role": p2p_snap.p2p_role,
                "p2p_parent_id": p2p_snap.p2p_parent_id,
                "p2p_children": p2p_snap.p2p_children,
                "p2p_active": p2p_snap.p2p_active,
                "p2p_depth": p2p_snap.p2p_depth,
                "p2p_supported": p2p_snap.p2p_supported,
                "p2p_can_relay": p2p_snap.p2p_can_relay,
                "p2p_relay_priority": p2p_snap.p2p_relay_priority,
                "p2p_fallback_count": p2p_snap.p2p_fallback_count,
                "p2p_fallback_reason": p2p_snap.p2p_fallback_reason,
            })
        })
        .collect();
    let (active_preset, custom_presets) = state.registry.list_presets();
    let caps = state.registry.capabilities();
    let host_json = serde_json::json!({
        "host_name": host.host_name,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "supports_hidpi": state.registry.supports_hidpi(),
        "supports_virtual_display": caps.virtual_display,
        "supports_independent_web_screen": state.registry.supports_independent_web_screen(),
        "supports_window_capture": state.registry.supports_window_capture(),
        "capabilities": caps,
        "executable_path": std::env::current_exe().ok().map(|p| p.display().to_string()),
        "last_capture_error": state.registry.last_capture_error(),
        "config_corrupt": state.registry.is_config_corrupt(),
        "debug_enabled": crate::debug_trace::is_debug_logging_enabled(),
        "debug_logging_enabled": crate::debug_trace::is_debug_logging_enabled(),
        "debug_trace_active": crate::debug_trace::is_enabled(),
        "version": env!("CARGO_PKG_VERSION"),
        "mode": format!("{:?}", state.registry.effective_ipad_capture_mode()),
        "fps": video.fps,
        "bitrate_mbps": video.bitrate_mbps,
        "wifi": wifi_addrs.is_some(),
        "usb": !cfg.no_usb,
        "idle_exit_secs": cfg.idle_exit_secs,
        "uptime_secs": state.started_at.elapsed().as_secs(),
        "config_path": state.registry.config_path().map(|p| p.display().to_string()),
        "trusted_store": state
            .registry
            .config_path()
            .map(|p| p.display().to_string())
            .or_else(|| {
                state
                    .registry
                    .trust_store()
                    .path()
                    .map(|p| p.display().to_string())
            }),
    });
    let connection_json = serde_json::json!({
        "lan_ips": conn.lan_ips,
        "primary_ip": conn.primary_ip,
        "wifi_enabled": conn.wifi_enabled,
        "wifi_telemetry_port": conn.wifi_telemetry_port,
        "wifi_data_port": conn.wifi_data_port,
        "wifi_endpoints": conn.wifi_endpoints,
        "wifi_qr_svg": wifi_qr_svg,
        "web_bind": conn.web_bind,
        "web_localhost_only": conn.web_localhost_only,
        "web_admin_urls": conn.web_admin_urls,
        "web_viewer_bind": conn.web_viewer_bind,
        "web_viewer_port": conn.web_viewer_port,
        "web_viewer_listening": conn.web_viewer_listening,
        "web_viewer_urls": conn.web_viewer_urls,
        "web_viewer_qr_svg": web_viewer_qr_svg,
        "web_viewer_token_urls": web_viewer_token_urls,
        "web_viewer_token_qr_svg": web_viewer_token_qr_svg,
        "port_idle_close_secs": state.registry.port_idle_close_secs(),
        "wifi_idle_remaining_secs": wifi_idle_remaining_secs,
        "web_viewer_idle_remaining_secs": web_viewer_idle_remaining_secs,
        "tls_enabled": tls_status.enabled,
        "tls_mode": tls_status.mode,
        "tls_dns_name": tls_status.dns_name,
    });
    let mut settings_json = serde_json::json!({
        "allow_input": state.registry.is_input_allowed(),
        "client_cursor": state.registry.is_client_cursor(),
        "web_client_cursor": state.registry.is_web_client_cursor(),
        "input_stats": state.registry.input_stats(),
        "gestures": state.registry.gestures_config(),
        "screenshot_dir": state.registry.screenshot_dir(),
        "default_screenshot_dir": crate::user_config::default_screenshot_base_dir().to_string_lossy().into_owned(),
        "last_gesture": state.registry.last_gesture(),
        "wifi_enabled": wifi_addrs.is_some(),
        "port_idle_close_secs": state.registry.port_idle_close_secs(),
        "trust_ttl_hours": state.registry.trust_ttl_hours(),
        "trust_cleanup_mins": state.registry.trust_cleanup_mins(),
        "max_extended_screens": state.registry.max_extended_screens(),
        "active_extended_screens": state.registry.active_extended_screens(),
        "max_web_viewers": state.registry.max_web_viewers(),
        "active_web_viewers": state.registry.active_web_viewers(),
        "max_connections": state.registry.max_extended_screens(),
        "max_screen_connections": state.registry.max_extended_screens(),
        "auto_max_in_flight": state.registry.is_auto_max_in_flight(),
        "max_in_flight": state.registry.max_in_flight(),
        "total_screen_connections": state.registry.total_screen_connections(),
        "view_token_enabled": view_token_enabled,
        "view_token": view_token_opt,
        "web_independent_screen": state.registry.is_web_independent_screen(),
        "ipad_screen_mode": state.registry.ipad_screen_mode(),
        "web_screen_mode": state.registry.web_screen_mode(),
        "web_require_approval": state.registry.is_web_require_approval(),
        "lock_action": state.registry.lock_action_ipad(),
        "lock_action_ipad": state.registry.lock_action_ipad(),
        "lock_action_web": state.registry.lock_action_web(),
        "lock_delay_secs": state.registry.lock_delay_secs(),
        "auto_lock_on_disconnect_secs": state.registry.auto_lock_on_disconnect_secs(),
        "auto_lock_remaining_secs": state
            .registry
            .pending_auto_lock_remaining()
            .map(|d| d.as_secs().max(1)),
        "host_screen_locked": state.registry.is_host_screen_locked(),
        "host_lock_enforced": state.registry.is_host_lock_enforced(),
        "host_lock_paused_ipad": state.registry.is_host_lock_paused_ipad(),
        "host_lock_paused_web": state.registry.is_host_lock_paused_web(),
        "p2p_relay_enabled": state.p2p.is_enabled(),
        "low_power": state.registry.is_low_power(),
        "polling": state.registry.polling_config(),
        "ffmpeg_path": state.registry.ffmpeg_path(),
    });
    if let Some(obj) = settings_json.as_object_mut() {
        obj.insert(
            "admin_cookie_ttl_hours".to_string(),
            serde_json::json!(state.registry.admin_cookie_ttl_hours()),
        );
        obj.insert(
            "ipad_mirror_screen".to_string(),
            serde_json::json!(state.registry.ipad_mirror_screen()),
        );
        obj.insert(
            "web_mirror_screen".to_string(),
            serde_json::json!(state.registry.web_mirror_screen()),
        );
        obj.insert(
            "sidecar_touch".to_string(),
            serde_json::json!(state.registry.is_sidecar_touch()),
        );
        obj.insert(
            "tls_allow_http".to_string(),
            serde_json::json!(state.registry.is_tls_allow_http()),
        );
        obj.insert(
            "wifi_send_timeout_secs".to_string(),
            serde_json::json!(state.registry.wifi_send_timeout_secs()),
        );
        obj.insert(
            "power_policy".to_string(),
            serde_json::json!(state.registry.power_policy()),
        );
    }
    let mut cli_config_json = serde_json::json!({
        "mode": format!("{:?}", state.registry.effective_ipad_capture_mode()).to_lowercase(),
        "wifi": wifi_addrs.is_some(),
        "no_usb": cfg.no_usb,
        "no_bonjour": cfg.no_bonjour,
        "bind_addr": cfg.bind_addr,
        "telemetry_port": cfg.telemetry_port,
        "data_port": cfg.data_port,
        "host_name": cfg.host_name,
        "display_id": cfg.display_id,
        "client_cursor": state.registry.is_client_cursor(),
        "web_client_cursor": state.registry.is_web_client_cursor(),
        "abr_sensitivity": video.abr_sensitivity,
        "half_fps_when_unfocused": video.half_fps_when_unfocused,
        "web_screen_mode": state.registry.web_screen_mode(),
        "web_require_approval": state.registry.is_web_require_approval(),
        "trust_ttl_hours": state.registry.trust_ttl_hours(),
        "trust_cleanup_mins": state.registry.trust_cleanup_mins(),
        "admin_cookie_ttl_hours": state.registry.admin_cookie_ttl_hours(),
        "ping_timeout_secs": cfg.ping_timeout_secs,
        "idle_exit_secs": cfg.idle_exit_secs,
        "port_idle_close_secs": state.registry.port_idle_close_secs(),
        "trust_usb": cfg.trust_usb,
        "require_usb_confirm": cfg.require_usb_confirm,
        "low_power": state.registry.is_low_power(),
        "auto_accept": cfg.auto_accept,
        "no_confirm": cfg.no_confirm,
        "web_bind": cfg.web_bind,
        "web_width": video.web_width,
        "web_height": video.web_height,
        "web_fps": video.web_fps,
        "web_bitrate_mbps": video.web_bitrate_mbps,
        "web_hidpi": video.web_hidpi,
        "web_max_pixel_edge": video.web_max_pixel_edge,
        "qr": cfg.qr,
        "debug": crate::debug_trace::is_debug_logging_enabled(),
        "all_intra": cfg.all_intra,
        "allow_ips": cfg.allow_ips,
        "allow_fingerprints": cfg.allow_fingerprints,
        "use_system_proxy": cfg.use_system_proxy,
        "ffmpeg_path": state.registry.ffmpeg_path(),
        "has_explicit_admin_token": state.admin_token_explicit,
    });
    if let Some(obj) = cli_config_json.as_object_mut() {
        obj.insert(
            "sidecar_touch".to_string(),
            serde_json::json!(state.registry.is_sidecar_touch()),
        );
        obj.insert(
            "tls_allow_http".to_string(),
            serde_json::json!(state.registry.is_tls_allow_http()),
        );
        obj.insert(
            "wifi_send_timeout_secs".to_string(),
            serde_json::json!(state.registry.wifi_send_timeout_secs()),
        );
    }
    let trust_ttl_secs = state.registry.trust_ttl_secs();
    let mut connected_fp_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut connected_fp_started: std::collections::HashMap<String, u64> =
        std::collections::HashMap::new();
    for s in &sessions {
        if !s.authorized {
            continue;
        }
        if let Some(ref fp) = s.fingerprint {
            let norm = fp.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                *connected_fp_counts.entry(norm.clone()).or_insert(0) += 1;
                if s.connected_at_unix > 0 {
                    connected_fp_started
                        .entry(norm)
                        .and_modify(|t| *t = (*t).max(s.connected_at_unix))
                        .or_insert(s.connected_at_unix);
                }
            }
        }
    }
    for v in &raw_web_viewers {
        if !v.is_preview_only {
            if let Some(ref fp) = v.fingerprint {
                let norm = fp.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    *connected_fp_counts.entry(norm.clone()).or_insert(0) += 1;
                    if v.connected_at_unix > 0 {
                        connected_fp_started
                            .entry(norm)
                            .and_modify(|t| *t = (*t).max(v.connected_at_unix))
                            .or_insert(v.connected_at_unix);
                    }
                }
            }
        }
    }
    let mut trusted_devices_items: Vec<(bool, u64, serde_json::Value)> = state
        .registry
        .trust_store()
        .list()
        .into_iter()
        .map(|d| {
            let expires_at = d.expires_at(trust_ttl_secs);
            let fp_key = d.fingerprint.trim().to_ascii_lowercase();
            let active_connections = connected_fp_counts.get(&fp_key).copied().unwrap_or(0);
            let connected = active_connections > 0;
            let last_connected_at = if connected {
                connected_fp_started
                    .get(&fp_key)
                    .copied()
                    .unwrap_or_else(|| d.last_active_at())
            } else {
                d.last_active_at()
            };
            let mut v = serde_json::to_value(&d).unwrap_or_default();
            if let Some(obj) = v.as_object_mut() {
                let is_web = d.is_web_browser();
                obj.insert("expires_at".to_string(), serde_json::json!(expires_at));
                obj.insert("is_web".to_string(), serde_json::json!(is_web));
                obj.insert(
                    "auto_web_control".to_string(),
                    serde_json::json!(is_web && d.auto_web_control),
                );
                obj.insert("connected".to_string(), serde_json::json!(connected));
                obj.insert(
                    "active_connections".to_string(),
                    serde_json::json!(active_connections),
                );
                obj.insert(
                    "last_connected_at".to_string(),
                    serde_json::json!(last_connected_at),
                );
            }
            (connected, last_connected_at, v)
        })
        .collect();
    trusted_devices_items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let trusted_devices_json: Vec<serde_json::Value> = trusted_devices_items
        .into_iter()
        .map(|(_, _, v)| v)
        .collect();
    send_json(
        stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "host": host_json,
            "connection": connection_json,
            "video": video,
            "settings": settings_json,
            "power_status": state.registry.power_policy_snapshot(),
            "polling": state.registry.polling_config(),
            "web_screen": state.registry.web_screen_info(),
            "web_p2p": web_p2p,
            "cli_config": cli_config_json,
            "sessions": sessions,
            "web_viewers": web_viewers,
            "pending_approvals": state.list_pending_approvals(),
            "trusted_devices": trusted_devices_json,
            "active_preset": active_preset,
            "presets": custom_presets,
            "builtin_presets": crate::user_config::ConfigPreset::builtin_presets(),
            "virtual_displays": state.registry.list_standalone_virtual_displays(),
            "screens": state.registry.list_target_screens(),
            "windows": shareable_windows,
            "auto_screenshot": state.registry.auto_screenshot_status(),
            "logs": state.logs.snapshot(),
        }),
    )
}

fn handle_admin_settings(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &Arc<WebState>,
    body: &[u8],
    admin_cookie: Option<&str>,
    secure_attr: &str,
) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<UpdateSettingsReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    if let Some(hours) = payload.admin_cookie_ttl_hours {
        if !(crate::user_config::MIN_ADMIN_COOKIE_TTL_HOURS
            ..=crate::user_config::MAX_ADMIN_COOKIE_TTL_HOURS)
            .contains(&hours)
        {
            return send_json(
                stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({
                    "error": format!(
                        "管理员登录 Cookie 有效期需在 {} ~ {} 小时之间",
                        crate::user_config::MIN_ADMIN_COOKIE_TTL_HOURS,
                        crate::user_config::MAX_ADMIN_COOKIE_TTL_HOURS
                    )
                }),
            );
        }
    }
    // Pre-validate `view_token` length and `web_screen_mode` support/quota BEFORE mutating any
    // runtime or persisted settings so rejected 400 requests never leave partial side-effects (Iter-7 P2-C3).
    if payload.disable_view_token != Some(true) && payload.rotate_view_token != Some(true) {
        if let Some(ref tok) = payload.view_token {
            if tok.trim().len() < 4 {
                return send_json(
                    stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "观看口令长度至少 4 位" }),
                );
            }
        }
    }
    let req_screen_mode = payload.web_screen_mode.or_else(|| {
        payload.web_independent_screen.map(|indep| {
            if indep {
                WebScreenMode::Independent
            } else {
                WebScreenMode::FollowIpad
            }
        })
    });
    if let Some(mode) = req_screen_mode {
        if let Err(e) = state.registry.validate_web_screen_mode_switch(
            mode,
            payload.max_extended_screens,
            payload.max_web_viewers,
        ) {
            return send_json(
                stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
    }
    if payload.reset_video == Some(true) && state.registry.is_config_corrupt() {
        return send_json(
            stream,
            "409 Conflict",
            &[],
            &serde_json::json!({
                "error": "配置文件存在语法错误，当前处于只读保护模式；请先在「配置文件」修复并保存有效 YAML 后再重置视频设置"
            }),
        );
    }
    // Pre-validate all fallible settings (`gestures`, `ffmpeg_path`, `screenshot_dir`) BEFORE
    // mutating any runtime state so invalid payloads never leave partial settings applied.
    if let Some(ref g) = payload.gestures {
        let mut probe = g.clone();
        if let Err(e) = probe.validate_and_normalize() {
            return send_json(
                stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
    }
    if let Some(ref raw_ffmpeg) = payload.ffmpeg_path {
        if let Err(e) = crate::user_config::normalize_ffmpeg_path(raw_ffmpeg) {
            return send_json(
                stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
    }
    if let Some(ref raw_dir) = payload.screenshot_dir {
        if let Err(e) = crate::user_config::normalize_screenshot_dir(raw_dir) {
            return send_json(
                stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
    }

    // Batch all YAML persistence writes inside this request into ONE single atomic fsync on drop.
    let _save_batch = state.registry.begin_config_save_batch();

    if let Some(allow) = payload.allow_input {
        state.registry.set_input_allowed(allow);
    }
    if let Some(gestures) = payload.gestures {
        if let Err(e) = state.registry.set_gestures_config(gestures) {
            return send_json(
                stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
    }
    if let Some(ref raw_ffmpeg) = payload.ffmpeg_path {
        if let Err(e) = state.registry.set_ffmpeg_path(raw_ffmpeg) {
            return send_json(
                stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
    }
    if let Some(imode) = payload.ipad_screen_mode {
        state.registry.set_ipad_screen_mode(imode);
    }
    if let Some(ref imirror) = payload.ipad_mirror_screen {
        let _ = state.registry.set_ipad_mirror_screen(imirror);
    }
    if let Some(cc) = payload.client_cursor {
        state.registry.set_client_cursor(cc);
    }
    if let Some(st) = payload.sidecar_touch {
        state.registry.set_sidecar_touch(st);
    }
    if let Some(wcc) = payload.web_client_cursor {
        state.registry.set_web_client_cursor(wcc);
    }
    if let Some(wra) = payload.web_require_approval {
        let prev_wra = state.registry.is_web_require_approval();
        state.registry.set_web_require_approval(wra);
        if wra {
            if !prev_wra {
                state.clear_web_once_approvals();
            }
            state.kick_unapproved_web_viewers();
        }
    }
    if let Some(max_ext) = payload.max_extended_screens {
        state.registry.set_max_extended_screens(max_ext);
    }
    if let Some(max_web) = payload.max_web_viewers {
        state.registry.set_max_web_viewers(max_web);
    } else if payload.pause_web_viewers == Some(true) {
        state.registry.set_max_web_viewers_runtime(0);
    } else if payload.auto_open_web_viewers == Some(true) {
        state.registry.auto_open_web_viewers_runtime();
    }
    if let Some(auto_mif) = payload.auto_max_in_flight {
        if auto_mif {
            state.registry.set_auto_max_in_flight(true);
        } else if let Some(mif) = payload.max_in_flight {
            state.registry.set_max_in_flight(mif);
        } else {
            state.registry.set_auto_max_in_flight(false);
        }
    } else if let Some(mif) = payload.max_in_flight {
        state.registry.set_max_in_flight(mif);
    }
    if let Some(la) = payload.lock_action {
        state.registry.set_lock_action(la);
    }
    if let Some(la_ipad) = payload.lock_action_ipad {
        state.registry.set_lock_action_ipad(la_ipad);
    }
    if let Some(la_web) = payload.lock_action_web {
        state.registry.set_lock_action_web(la_web);
    }
    if let Some(delay) = payload.lock_delay_secs {
        state.registry.set_lock_delay_secs(delay);
    }
    if let Some(auto_lock) = payload.auto_lock_on_disconnect_secs {
        state.registry.set_auto_lock_on_disconnect_secs(auto_lock);
    }
    if let Some(lp) = payload.low_power {
        state.registry.set_low_power(lp);
        state.p2p.set_enabled(state.registry.is_p2p_relay_enabled());
    }
    if payload.reset_polling == Some(true) {
        state.registry.reset_polling_config();
    } else if payload.main_loop_ms.is_some()
        || payload.cursor_poll_ms.is_some()
        || payload.usb_retry_ms.is_some()
        || payload.admin_poll_ms.is_some()
    {
        state.registry.update_polling_config(PollingPatch {
            main_loop_ms: payload.main_loop_ms,
            cursor_poll_ms: payload.cursor_poll_ms,
            usb_retry_ms: payload.usb_retry_ms,
            admin_poll_ms: payload.admin_poll_ms,
        });
    }
    if let Some(p2p_en) = payload.p2p_relay_enabled {
        state.registry.set_p2p_relay_enabled(p2p_en);
        state.p2p.set_enabled(state.registry.is_p2p_relay_enabled());
    }
    if let Some(secs) = payload.port_idle_close_secs {
        state.registry.set_port_idle_close_secs(secs);
    }
    if let Some(secs) = payload.wifi_send_timeout_secs {
        state.registry.set_wifi_send_timeout_secs(secs);
    }
    if let Some(pp) = payload.power_policy {
        state.registry.set_power_policy(pp);
    }
    if let Some(hours) = payload.trust_ttl_hours {
        state.registry.set_trust_ttl_hours(hours);
    }
    if let Some(mins) = payload.trust_cleanup_mins {
        state.registry.set_trust_cleanup_mins(mins);
    }
    let mut refresh_admin_cookie = false;
    if let Some(hours) = payload.admin_cookie_ttl_hours {
        state.registry.set_admin_cookie_ttl_hours(hours);
        refresh_admin_cookie = true;
    }
    if let Some(allow_http) = payload.tls_allow_http {
        state.registry.set_tls_allow_http(allow_http);
    }
    if payload.revoke_all_admin_sessions == Some(true) {
        state.revoke_all_admin_cookies();
        let _ = state.prune_and_next_preview_reap();
        info!("[web {peer}] Admin rotated persistent login cookie key (revoked all other browser sessions)");
        refresh_admin_cookie = true;
    }
    if let Some(wifi_en) = payload.wifi_enabled {
        if wifi_en {
            if state.stopping.load(Ordering::Acquire)
                || state.global_stop.load(Ordering::Acquire)
            {
                return send_json(
                    stream,
                    "503 Service Unavailable",
                    &[],
                    &serde_json::json!({ "error": "server is shutting down" }),
                );
            }
            if let Err(e) = state.wifi_controller.start() {
                return send_json(
                    stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": format!("开启 iPad Wi-Fi 端口失败: {e:#}") }),
                );
            }
            info!("[web {peer}] Admin enabled iPad Wi-Fi listener");
        } else {
            state.wifi_controller.stop();
            info!("[web {peer}] Admin disabled iPad Wi-Fi listener");
        }
    }
    if let Some(ref wmirror) = payload.web_mirror_screen {
        let _ = state.registry.set_web_mirror_screen(wmirror);
    }
    if let Some(mode) = payload.web_screen_mode {
        if let Err(e) = state.registry.set_web_screen_mode(mode) {
            return send_json(
                stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
    } else if let Some(indep) = payload.web_independent_screen {
        if let Err(e) = state.registry.set_web_independent_screen(indep) {
            return send_json(
                stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
    }
    if let Some(ref raw_dir) = payload.screenshot_dir {
        if let Err(e) = state.registry.set_screenshot_dir(raw_dir) {
            return send_json(
                stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
    }
    if payload.reset_video == Some(true) {
        if let Err(e) = state.registry.reset_video_settings() {
            let status = if state.registry.is_config_corrupt() {
                "409 Conflict"
            } else {
                "500 Internal Server Error"
            };
            return send_json(
                stream,
                status,
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
        state.registry.set_client_cursor(false);
        state.registry.set_sidecar_touch(true);
        let _ = state.registry.set_ipad_mirror_screen("main");
    }
    if payload.reset_web_video == Some(true) {
        let _ = state.registry.reset_web_video_settings();
        state.registry.set_web_client_cursor(false);
        let _ = state.registry.set_web_mirror_screen("main");
        state.registry.set_p2p_relay_enabled(true);
        state.p2p.set_enabled(state.registry.is_p2p_relay_enabled());
        let _ = state.registry.set_web_screen_mode(WebScreenMode::FollowIpad);
    }
    if payload.reset_video != Some(true)
        && payload.reset_web_video != Some(true)
        && (payload.quality.is_some()
            || payload.width.is_some()
            || payload.height.is_some()
            || payload.fps.is_some()
            || payload.bitrate_mbps.is_some()
            || payload.hidpi.is_some()
            || payload.integer_scale.is_some()
            || payload.max_pixel_edge.is_some()
            || payload.adaptive_quality.is_some()
            || payload.abr_sensitivity.is_some()
            || payload.half_fps_when_unfocused.is_some()
            || payload.web_quality.is_some()
            || payload.web_width.is_some()
            || payload.web_height.is_some()
            || payload.web_fps.is_some()
            || payload.web_bitrate_mbps.is_some()
            || payload.web_hidpi.is_some()
            || payload.web_max_pixel_edge.is_some())
    {
        let _ = state.registry.update_video_settings(VideoSettingsPatch {
            quality: payload.quality,
            width: payload.width,
            height: payload.height,
            fps: payload.fps,
            bitrate_mbps: payload.bitrate_mbps,
            hidpi: payload.hidpi,
            integer_scale: payload.integer_scale,
            max_pixel_edge: payload.max_pixel_edge,
            adaptive_quality: payload.adaptive_quality,
            abr_sensitivity: payload.abr_sensitivity,
            half_fps_when_unfocused: payload.half_fps_when_unfocused,
            web_quality: payload.web_quality,
            web_width: payload.web_width,
            web_height: payload.web_height,
            web_fps: payload.web_fps,
            web_bitrate_mbps: payload.web_bitrate_mbps,
            web_hidpi: payload.web_hidpi,
            web_max_pixel_edge: payload.web_max_pixel_edge,
        });
    }
    let mut generated_token: Option<String> = None;
    if payload.disable_view_token == Some(true) {
        state.set_view_token(None);
        info!("[web {peer}] Admin disabled web extended-screen viewer passcode");
    } else if payload.rotate_view_token == Some(true) {
        let tok = generate_random_hex(8);
        state.set_view_token(Some(tok.clone()));
        generated_token = Some(tok);
        info!("[web {peer}] Admin generated a new web extended-screen viewer passcode");
    } else if let Some(tok) = payload.view_token {
        let trimmed = tok.trim().to_string();
        if trimmed.len() < 4 {
            return send_json(
                stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": "观看口令长度至少 4 位" }),
            );
        }
        state.set_view_token(Some(trimmed));
        info!("[web {peer}] Admin updated web extended-screen viewer passcode");
    }
    if let Some(action) = payload.tuning_action.as_deref() {
        let cat = payload.tuning_category.as_deref().unwrap_or("other");
        crate::metrics::inc_diagnostics_tuning_action(cat, action);
    }
    let active_view_token = state.view_token.lock().unwrap().clone();
    let viewer_addr = state.viewer_addr();
    let mut extra_headers: Vec<String> = Vec::new();
    if refresh_admin_cookie && admin_cookie.is_some() {
        let (sid, ttl_secs) = state.create_admin_session_with_ttl();
        extra_headers.push(format!(
            "Set-Cookie: idis_admin={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ttl_secs}{secure_attr}"
        ));
    }
    send_json(
        stream,
        "200 OK",
        &extra_headers,
        &serde_json::json!({
            "ok": true,
            "generated_view_token": generated_token,
            "view_token": active_view_token,
            "view_token_enabled": active_view_token.is_some(),
            "web_viewer_bind": viewer_addr.map(|a| a.to_string()),
            "web_viewer_port": viewer_addr.map(|a| a.port()),
            "web_viewer_listening": viewer_addr.is_some(),
            "wifi_enabled": state.effective_wifi_addrs().is_some(),
            "port_idle_close_secs": state.registry.port_idle_close_secs(),
            "wifi_send_timeout_secs": state.registry.wifi_send_timeout_secs(),
            "power_policy": state.registry.power_policy(),
            "trust_ttl_hours": state.registry.trust_ttl_hours(),
            "trust_cleanup_mins": state.registry.trust_cleanup_mins(),
            "admin_cookie_ttl_hours": state.registry.admin_cookie_ttl_hours(),
            "tls_allow_http": state.registry.is_tls_allow_http(),
            "max_extended_screens": state.registry.max_extended_screens(),
            "max_web_viewers": state.registry.max_web_viewers(),
            "client_cursor": state.registry.is_client_cursor(),
            "sidecar_touch": state.registry.is_sidecar_touch(),
            "web_client_cursor": state.registry.is_web_client_cursor(),
            "ipad_screen_mode": state.registry.ipad_screen_mode(),
            "ipad_mirror_screen": state.registry.ipad_mirror_screen(),
            "web_independent_screen": state.registry.is_web_independent_screen(),
            "web_screen_mode": state.registry.web_screen_mode(),
            "web_mirror_screen": state.registry.web_mirror_screen(),
            "web_require_approval": state.registry.is_web_require_approval(),
            "lock_action": state.registry.lock_action_ipad(),
            "lock_action_ipad": state.registry.lock_action_ipad(),
            "lock_action_web": state.registry.lock_action_web(),
            "lock_delay_secs": state.registry.lock_delay_secs(),
            "auto_lock_on_disconnect_secs": state.registry.auto_lock_on_disconnect_secs(),
            "auto_lock_remaining_secs": state
                .registry
                .pending_auto_lock_remaining()
                .map(|d| d.as_secs().max(1)),
            "p2p_relay_enabled": state.p2p.is_enabled(),
            "low_power": state.registry.is_low_power(),
            "polling": state.registry.polling_config(),
            "auto_max_in_flight": state.registry.is_auto_max_in_flight(),
            "max_in_flight": state.registry.max_in_flight(),
            "web_screen": state.registry.web_screen_info(),
            "video": state.registry.video_settings(),
        }),
    )
}

fn handle_admin_config_get(stream: &mut WebStream, state: &WebState) -> Result<()> {
    let cfg = state.registry.export_persisted_config();
    let yaml = match cfg.to_yaml_string() {
        Ok(y) => y,
        Err(e) => {
            return send_json(
                stream,
                "500 Internal Server Error",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
    };
    let corrupt = state.registry.is_config_corrupt();
    let raw_disk_yaml = if corrupt {
        state.registry.read_raw_config_file()
    } else {
        None
    };
    let parse_error = if corrupt {
        state.registry.config_parse_error()
    } else {
        None
    };
    send_json(
        stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "path": state.registry.config_path().map(|p| p.display().to_string()),
            "persisted": state.registry.config_path().is_some(),
            "config_corrupt": corrupt,
            "raw_disk_yaml": raw_disk_yaml,
            "parse_error": parse_error,
            "yaml": yaml,
            "config": cfg,
        }),
    )
}

fn handle_admin_metrics(stream: &mut WebStream, state: &WebState) -> Result<()> {
    let sessions = state.registry.list_sessions();
    let web_viewers = state.registry.list_web_viewers();
    let vds = state.registry.list_standalone_virtual_displays();
    let input_stats = state.registry.input_stats();
    let p2p_fallback_viewers = web_viewers
        .iter()
        .filter(|v| !v.is_admin_pip && state.p2p.viewer_snapshot(v.id).p2p_fallback_count > 0)
        .count();
    let browser_fault_events = crate::debug_trace::recent_events()
        .iter()
        .filter(|ev| {
            let cat = ev.get("cat").and_then(serde_json::Value::as_str).unwrap_or("");
            let name = ev.get("event").and_then(serde_json::Value::as_str).unwrap_or("");
            cat == "browser_fault" || crate::diagnostics::is_critical_browser_fault(name)
        })
        .count();

    let authorized: Vec<_> = sessions.iter().filter(|s| s.authorized).collect();
    let ipad_sessions_usb = authorized.iter().filter(|s| s.transport == "usb").count();
    let ipad_sessions_wifi = authorized.len().saturating_sub(ipad_sessions_usb);
    let min_actual_fps = authorized
        .iter()
        .filter(|s| s.actual_fps > 0.0)
        .map(|s| s.actual_fps)
        .fold(None, |acc: Option<f32>, f| {
            Some(acc.map_or(f, |prev| prev.min(f)))
        });
    let max_rtt_ms = authorized
        .iter()
        .filter_map(|s| s.abr.as_ref().and_then(|a| a.rtt_ms))
        .max();
    let max_in_flight = authorized.iter().map(|s| s.in_flight).max().unwrap_or(0);
    let max_abr_tier = authorized
        .iter()
        .filter_map(|s| s.abr.as_ref().map(|a| a.tier as u32))
        .max()
        .unwrap_or(0);
    let has_crash_record = crate::diagnostics::load_latest_crash_record(
        state.registry.config_path(),
        !state.registry.config().mock,
    )
    .is_some();

    let snap = crate::metrics::MetricsRuntimeSnapshot {
        uptime_secs: state.started_at.elapsed().as_secs(),
        ipad_sessions_usb,
        ipad_sessions_wifi,
        web_viewers: web_viewers.iter().filter(|v| !v.is_admin_pip).count(),
        virtual_displays: vds.iter().filter(|v| v.active).count(),
        host_locked: state.registry.is_host_screen_locked(),
        low_power: state.registry.is_low_power(),
        capture_error_active: state.registry.last_capture_error().is_some(),
        has_crash_record,
        min_actual_fps,
        max_rtt_ms,
        max_in_flight,
        max_abr_tier,
        p2p_fallback_viewers,
        input_dropped_no_permission: input_stats.dropped_no_permission,
        input_dropped_view_only: input_stats.dropped_view_only,
        input_decode_errors: input_stats.decode_errors,
        browser_fault_events,
        auth_rate_limited_ips: state.rate_limited_ip_counts(),
        process: crate::metrics::sample_process_resources(),
    };

    let body = crate::metrics::render_prometheus(&snap);
    send_response(
        stream,
        "200 OK",
        "text/plain; version=0.0.4; charset=utf-8",
        &[],
        body.as_bytes(),
    )
}

fn build_diagnostic_report(
    state: &WebState,
    symptom: crate::diagnostics::DiagnosticSymptom,
    client_events: &[crate::diagnostics::ClientDiagnosticEvent],
) -> crate::diagnostics::DiagnosticReport {
    let caps = state.registry.capabilities();
    let last_err = state.registry.last_capture_error();
    let input_stats = state.registry.input_stats();
    let sessions = state.registry.list_sessions();
    let web_viewers = state.registry.list_web_viewers();
    let (mux_hits, mux_misses) = state.mux_cache.stats();
    let web_p2p = state.p2p.summary(mux_hits, mux_misses);
    let p2p_fallback_viewers = web_viewers
        .iter()
        .filter(|v| !v.is_admin_pip && state.p2p.viewer_snapshot(v.id).p2p_fallback_count > 0)
        .count();
    let auto_shot = state.registry.auto_screenshot_status();
    let video = state.registry.video_settings();
    let view_token_enabled = state.view_token.lock().unwrap().is_some();
    let lan_ip_count = state.cached_lan_ipv4s().len();
    let wifi_enabled = state.effective_wifi_addrs().is_some();
    let pending_approvals_count = state.list_pending_approvals().len();
    let ipad_sessions: Vec<crate::diagnostics::SessionTelemetryInput> = sessions
        .iter()
        .filter(|s| s.authorized)
        .map(|s| crate::diagnostics::SessionTelemetryInput {
            transport: s.transport.clone(),
            native_width: s.native_width,
            native_height: s.native_height,
            logical_width: s.logical_width,
            logical_height: s.logical_height,
            coded_width: s.width,
            coded_height: s.height,
            hidpi: s.hidpi,
            frames_sent: s.frames_sent,
            dropped_frames: s.dropped_frames,
            actual_fps: s.actual_fps,
            actual_bitrate_kbps: s.actual_bitrate_kbps,
            in_flight: s.in_flight,
            max_in_flight: s.max_in_flight,
            auto_max_in_flight: s.auto_max_in_flight,
            abr_tier: s.abr.as_ref().map(|a| a.tier as u32).unwrap_or(0),
            rtt_ms: s.abr.as_ref().and_then(|a| a.rtt_ms),
        })
        .collect();

    let rt = crate::diagnostics::RuntimeDiagnosticInput {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        uptime_secs: state.started_at.elapsed().as_secs(),
        screen_recording_required: caps.screen_recording_permission_required,
        screen_recording_granted: caps.screen_recording_granted,
        accessibility_required: caps.accessibility_permission_required,
        accessibility_granted: caps.accessibility_granted,
        last_capture_error_code: last_err.as_ref().map(|e| e.code.clone()),
        last_capture_error_msg: last_err.as_ref().map(|e| e.message.clone()),
        config_corrupt: state.registry.is_config_corrupt(),
        config_parse_error: state.registry.config_parse_error(),
        low_power: state.registry.is_low_power(),
        allow_input: state.registry.is_input_allowed(),
        host_screen_locked: state.registry.is_host_screen_locked(),
        host_lock_enforced: state.registry.is_host_lock_enforced(),
        view_token_enabled,
        max_web_viewers: state.registry.max_web_viewers(),
        active_web_viewers: state.registry.active_web_viewers(),
        viewer_listener_active: state.viewer_addr().is_some(),
        wifi_enabled,
        lan_ip_count,
        pending_approvals_count,
        active_ipad_sessions: sessions.iter().filter(|s| s.authorized).count(),
        max_abr_tier: sessions
            .iter()
            .filter_map(|s| s.abr.as_ref().map(|a| a.tier as u32))
            .max()
            .unwrap_or(0),
        total_dropped_frames: sessions.iter().map(|s| s.dropped_frames).sum(),
        any_session_paused: sessions.iter().any(|s| s.stream_paused),
        input_dropped_no_permission: input_stats.dropped_no_permission,
        input_dropped_view_only: input_stats.dropped_view_only,
        input_decode_errors: input_stats.decode_errors,
        p2p_enabled: state.p2p.is_enabled(),
        p2p_total_viewers: web_p2p.total_viewers,
        p2p_fallback_viewers,
        p2p_inactive_reason: web_p2p.inactive_reason,
        auto_screenshot_error: auto_shot.last_error,
        last_crash: crate::diagnostics::load_latest_crash_record(
            state.registry.config_path(),
            !state.registry.config().mock,
        ),
        cfg_width: video.width,
        cfg_height: video.height,
        cfg_fps: video.fps,
        cfg_bitrate_mbps: video.bitrate_mbps,
        cfg_hidpi: video.hidpi,
        cfg_max_pixel_edge: video.max_pixel_edge,
        cfg_adaptive_quality: video.adaptive_quality,
        cfg_auto_max_in_flight: state.registry.is_auto_max_in_flight(),
        cfg_max_in_flight: state.registry.max_in_flight(),
        cfg_web_width: video.web_width,
        cfg_web_height: video.web_height,
        cfg_web_fps: video.web_fps,
        cfg_web_bitrate_mbps: video.web_bitrate_mbps,
        cfg_web_hidpi: video.web_hidpi,
        cfg_web_max_pixel_edge: video.web_max_pixel_edge,
        cfg_wifi_send_timeout_secs: state.registry.wifi_send_timeout_secs() as u32,
        ipad_sessions,
    };

    let logs = state.logs.snapshot();
    let trace_events = crate::debug_trace::recent_events();
    crate::diagnostics::analyze_with_client_events(symptom, &rt, &logs, &trace_events, client_events)
}

#[derive(Deserialize, Default)]
struct DiagnosticsAnalyzeReq {
    symptom: Option<String>,
    #[serde(default)]
    client_events: Vec<crate::diagnostics::ClientDiagnosticEvent>,
}

fn handle_admin_diagnostics_analyze(
    stream: &mut WebStream,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let req: DiagnosticsAnalyzeReq = if body.is_empty() {
        DiagnosticsAnalyzeReq::default()
    } else {
        serde_json::from_slice(body).unwrap_or_default()
    };
    let symptom = req
        .symptom
        .as_deref()
        .map(crate::diagnostics::DiagnosticSymptom::from_str_loose)
        .unwrap_or_default();
    let report = build_diagnostic_report(state, symptom, &req.client_events);
    crate::metrics::record_diagnostics_report(&report);
    send_json(stream, "200 OK", &[], &report)
}

fn handle_admin_debug_bundle(stream: &mut WebStream, state: &WebState) -> Result<()> {
    let cfg = state.registry.config();
    let (mux_hits, mux_misses) = state.mux_cache.stats();
    let web_p2p = state.p2p.summary(mux_hits, mux_misses);
    let web_viewers: Vec<serde_json::Value> = state
        .registry
        .list_web_viewers()
        .into_iter()
        .map(|v| {
            let p2p_snap = state.p2p.viewer_snapshot(v.id);
            serde_json::json!({
                "id": v.id,
                "connected_secs": v.connected_secs,
                "p2p_role": p2p_snap.p2p_role,
                "p2p_parent_id": p2p_snap.p2p_parent_id,
                "p2p_children": p2p_snap.p2p_children,
                "p2p_active": p2p_snap.p2p_active,
                "p2p_depth": p2p_snap.p2p_depth,
                "p2p_supported": p2p_snap.p2p_supported,
                "p2p_can_relay": p2p_snap.p2p_can_relay,
                "p2p_relay_priority": p2p_snap.p2p_relay_priority,
                "p2p_fallback_count": p2p_snap.p2p_fallback_count,
                "p2p_fallback_reason": p2p_snap.p2p_fallback_reason,
            })
        })
        .collect();
    let bundle = crate::debug_trace::sanitize_bundle_json(serde_json::json!({
        "schema_version": 1,
        "generated_unix_secs": unix_now_secs(),
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "mode": format!("{:?}", state.registry.effective_ipad_capture_mode()),
        "all_intra": cfg.all_intra,
        "uptime_secs": state.started_at.elapsed().as_secs(),
        "debug_enabled": crate::debug_trace::is_enabled(),
        "debug_logging_enabled": crate::debug_trace::is_debug_logging_enabled(),
        "debug_trace_active": crate::debug_trace::is_enabled(),
        "capabilities": state.registry.capabilities(),
        "config_corrupt": state.registry.is_config_corrupt(),
        "config_parse_error": state.registry.config_parse_error(),
        "effective_config": state.registry.export_user_config(),
        "persisted_config": state.registry.export_persisted_config(),
        "video": state.registry.video_settings(),
        "polling": state.registry.polling_config(),
        "web_screen": state.registry.web_screen_info(),
        "web_p2p": web_p2p,
        "sessions": state.registry.list_sessions(),
        "web_viewers": web_viewers,
        "recent_logs": state.logs.snapshot(),
        "recent_trace_events": crate::debug_trace::recent_events(),
        "diagnostics": build_diagnostic_report(state, crate::diagnostics::DiagnosticSymptom::Auto, &[]),
    }));
    send_json(stream, "200 OK", &[], &bundle)
}

fn handle_admin_config_save(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<SaveConfigYamlReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    let parsed = match crate::user_config::UserConfigFile::from_yaml_str(&payload.yaml) {
        Ok(c) => c,
        Err(e) => {
            return send_json(
                stream,
                "400 Bad Request",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
    };
    let prev_wra = state.registry.is_web_require_approval();
    let prev_fps: std::collections::HashSet<String> = state
        .registry
        .trust_store()
        .list()
        .into_iter()
        .map(|d| d.fingerprint)
        .collect();
    match state.registry.apply_user_config(parsed, true) {
        Ok(applied) => {
            state.p2p.set_enabled(applied.p2p_relay_enabled);
            let next_fps: std::collections::HashSet<String> = applied
                .trusted_devices
                .iter()
                .map(|d| d.fingerprint.clone())
                .collect();
            for removed_fp in prev_fps.difference(&next_fps) {
                state.revoke_web_viewer_once(removed_fp);
            }
            if applied.web_require_approval {
                if !prev_wra {
                    state.clear_web_once_approvals();
                }
                state.kick_unapproved_web_viewers();
            }
            let yaml = state
                .registry
                .export_persisted_config()
                .to_yaml_string()
                .unwrap_or_default();
            info!(
                "[web {peer}] Admin saved & applied YAML config ({} trusted device(s))",
                applied.trusted_devices.len()
            );
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "path": state.registry.config_path().map(|p| p.display().to_string()),
                    "yaml": yaml,
                    "config": applied,
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "500 Internal Server Error",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_config_reload(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
) -> Result<()> {
    let prev_wra = state.registry.is_web_require_approval();
    let prev_fps: std::collections::HashSet<String> = state
        .registry
        .trust_store()
        .list()
        .into_iter()
        .map(|d| d.fingerprint)
        .collect();
    match state.registry.reload_user_config_from_disk() {
        Ok(applied) => {
            state.p2p.set_enabled(applied.p2p_relay_enabled);
            let next_fps: std::collections::HashSet<String> = applied
                .trusted_devices
                .iter()
                .map(|d| d.fingerprint.clone())
                .collect();
            for removed_fp in prev_fps.difference(&next_fps) {
                state.revoke_web_viewer_once(removed_fp);
            }
            if applied.web_require_approval {
                if !prev_wra {
                    state.clear_web_once_approvals();
                }
                state.kick_unapproved_web_viewers();
            }
            let yaml = state
                .registry
                .export_persisted_config()
                .to_yaml_string()
                .unwrap_or_default();
            info!("[web {peer}] Admin reloaded YAML config from disk");
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "path": state.registry.config_path().map(|p| p.display().to_string()),
                    "yaml": yaml,
                    "config": applied,
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_config_reset(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let payload = if body.is_empty() {
        ResetConfigReq { keep_trusted: true }
    } else {
        match serde_json::from_slice::<ResetConfigReq>(body) {
            Ok(p) => p,
            Err(_) => {
                return send_json(
                    stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            }
        }
    };
    if state.registry.is_config_corrupt() && payload.keep_trusted {
        return send_json(
            stream,
            "409 Conflict",
            &[],
            &serde_json::json!({
                "error": "当前磁盘 YAML 配置存在语法错误，内存中的受信设备列表为空；为防止清空原有受信设备，请先修复 YAML 或选择不保留受信设备重置"
            }),
        );
    }
    let mut fresh = crate::user_config::UserConfigFile::default();
    if payload.keep_trusted {
        fresh.trusted_devices = state.registry.trust_store().list();
        fresh.presets = state.registry.list_presets().1;
    }
    let prev_wra = state.registry.is_web_require_approval();
    match state.registry.apply_user_config(fresh, true) {
        Ok(applied) => {
            state.p2p.set_enabled(applied.p2p_relay_enabled);
            if !payload.keep_trusted || (!prev_wra && applied.web_require_approval) {
                state.clear_web_once_approvals();
            }
            if applied.web_require_approval {
                state.kick_unapproved_web_viewers();
            }
            let yaml = applied.to_yaml_string().unwrap_or_default();
            info!(
                "[web {peer}] Admin reset YAML config (keep_trusted={})",
                payload.keep_trusted
            );
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "path": state.registry.config_path().map(|p| p.display().to_string()),
                    "yaml": yaml,
                    "config": applied,
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "500 Internal Server Error",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_preset_apply(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<PresetNameReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    let prev_wra = state.registry.is_web_require_approval();
    match state.registry.apply_preset(&payload.name) {
        Ok(applied) => {
            state.p2p.set_enabled(applied.p2p_relay_enabled);
            if applied.web_require_approval {
                if !prev_wra {
                    state.clear_web_once_approvals();
                }
                state.kick_unapproved_web_viewers();
            }
            info!("[web {peer}] Admin applied config preset {:?}", payload.name);
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "active_preset": applied.active_preset,
                    "config": applied,
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_preset_save(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<PresetNameReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    let overwrite = payload.overwrite.unwrap_or(true);
    match state
        .registry
        .save_current_as_preset_with_overwrite(&payload.name, overwrite)
    {
        Ok(preset) => {
            let (active_preset, presets) = state.registry.list_presets();
            info!("[web {peer}] Admin saved config preset {:?}", preset.name);
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "preset": preset,
                    "active_preset": active_preset,
                    "presets": presets,
                }),
            )
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let status = if !overwrite && msg.contains("预设名称已存在") {
                "409 Conflict"
            } else {
                "400 Bad Request"
            };
            send_json(stream, status, &[], &serde_json::json!({ "error": msg }))
        }
    }
}

fn handle_admin_preset_delete(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<PresetNameReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    match state.registry.delete_preset(&payload.name) {
        Ok(removed) => {
            let (active_preset, presets) = state.registry.list_presets();
            info!(
                "[web {peer}] Admin deleted config preset {:?} (removed={removed})",
                payload.name
            );
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": removed,
                    "active_preset": active_preset,
                    "presets": presets,
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_preset_rename(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<RenamePresetReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    match state
        .registry
        .rename_preset(&payload.old_name, &payload.new_name)
    {
        Ok(preset) => {
            let (active_preset, presets) = state.registry.list_presets();
            info!(
                "[web {peer}] Admin renamed config preset {:?} -> {:?}",
                payload.old_name, preset.name
            );
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "preset": preset,
                    "active_preset": active_preset,
                    "presets": presets,
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_screens(stream: &mut WebStream, state: &WebState) -> Result<()> {
    send_json(
        stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "screens": state.registry.list_target_screens(),
            "virtual_displays": state.registry.list_standalone_virtual_displays(),
        }),
    )
}

fn handle_admin_virtual_display_create(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<CreateVirtualDisplayReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    match state.registry.create_standalone_virtual_display_with_active(
        &payload.name,
        payload.width,
        payload.height,
        payload.active,
    ) {
        Ok(vd) => {
            info!(
                "[web {peer}] Admin created standalone virtual display #{} {:?} ({}x{}, active={}, display_id={})",
                vd.id, vd.name, vd.width, vd.height, vd.active, vd.display_id
            );
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "virtual_display": vd,
                    "virtual_displays": state.registry.list_standalone_virtual_displays(),
                    "screens": state.registry.list_target_screens(),
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_virtual_display_toggle(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<ToggleVirtualDisplayReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    match state
        .registry
        .set_standalone_virtual_display_active(payload.id, payload.active)
    {
        Ok(vd) => {
            info!(
                "[web {peer}] Admin set standalone virtual display #{} {:?} active={} (display_id={})",
                vd.id, vd.name, vd.active, vd.display_id
            );
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "virtual_display": vd,
                    "virtual_displays": state.registry.list_standalone_virtual_displays(),
                    "screens": state.registry.list_target_screens(),
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_virtual_display_remove(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<RemoveVirtualDisplayReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    let removed = state.registry.remove_standalone_virtual_display(payload.id);
    info!(
        "[web {peer}] Admin removed standalone virtual display #{} (removed={removed})",
        payload.id
    );
    send_json(
        stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "ok": removed,
            "virtual_displays": state.registry.list_standalone_virtual_displays(),
            "screens": state.registry.list_target_screens(),
        }),
    )
}

fn handle_admin_virtual_display_rename(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<RenameVirtualDisplayReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    match state
        .registry
        .rename_standalone_virtual_display(payload.id, &payload.name)
    {
        Ok(vd) => {
            info!(
                "[web {peer}] Admin renamed standalone virtual display #{} -> {:?}",
                vd.id, vd.name
            );
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "virtual_display": vd,
                    "virtual_displays": state.registry.list_standalone_virtual_displays(),
                    "screens": state.registry.list_target_screens(),
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_session_set_screen(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    #[derive(Deserialize)]
    struct SetSessionScreenReq {
        key: String,
        #[serde(default)]
        screen_id: Option<String>,
    }
    let Ok(payload) = serde_json::from_slice::<SetSessionScreenReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    match state
        .registry
        .set_ipad_session_target_screen(payload.key.trim(), payload.screen_id.as_deref())
    {
        Ok(applied) => {
            info!(
                "[web {peer}] Admin set iPad session {:?} target screen -> {:?}",
                payload.key, applied
            );
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "target_screen": applied,
                    "sessions": state.registry.list_sessions(),
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_trusted_rename(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    #[derive(Deserialize)]
    struct TrustedRenameReq {
        fingerprint: Option<String>,
        name: String,
    }
    let Ok(payload) = serde_json::from_slice::<TrustedRenameReq>(body) else {
        return send_json(
            stream,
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
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "缺少设备指纹" }),
        );
    };
    match state
        .registry
        .rename_trusted_device_and_save(fp_clean, &payload.name)
    {
        Ok(Some(mut rec)) => {
            if !rec.is_web_browser() {
                rec.auto_web_control = false;
            }
            info!("[web {peer}] Admin renamed trusted device");
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "device": rec,
                }),
            )
        }
        Ok(None) => send_json(
            stream,
            "404 Not Found",
            &[],
            &serde_json::json!({ "error": "未找到对应的受信设备" }),
        ),
        Err(e) => send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_auto_screenshot_start(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let Ok(cfg) = serde_json::from_slice::<crate::user_config::AutoScreenshotConfig>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    match state.registry.start_auto_screenshot(cfg) {
        Ok(status) => {
            info!(
                "[web {peer}] Admin started continuous screenshot on {:?}",
                status.screen_id
            );
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "auto_screenshot": status,
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_auto_screenshot_stop(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
) -> Result<()> {
    let status = state.registry.stop_auto_screenshot("manual");
    info!("[web {peer}] Admin stopped continuous screenshot");
    send_json(
        stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "ok": true,
            "auto_screenshot": status,
        }),
    )
}

fn handle_admin_viewer_set_screen(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<SetViewerScreenReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    let preview_tag = state.registry.web_viewer_preview_session_tag(payload.id);
    match state
        .registry
        .set_web_viewer_target_screen(payload.id, payload.screen_id.as_deref())
    {
        Ok(applied) => {
            if let Some(ref tag) = preview_tag {
                state.update_preview_session_screen(tag, applied.clone());
            }
            info!(
                "[web {peer}] Admin assigned viewer #{} target screen -> {:?}",
                payload.id, applied
            );
            let filtered_viewers: Vec<_> = state
                .registry
                .list_web_viewers()
                .into_iter()
                .filter(|v| !v.is_admin_pip)
                .collect();
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "target_screen": applied,
                    "screen_label": state.registry.describe_target_screen(applied.as_deref()),
                    "web_viewers": filtered_viewers,
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_viewer_set_control(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<SetViewerControlReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    match state
        .registry
        .set_web_viewer_control(payload.id, payload.grant)
    {
        Ok(granted) => {
            info!(
                "[web {peer}] Admin set viewer #{} remote control -> {}",
                payload.id, granted
            );
            let filtered_viewers: Vec<_> = state
                .registry
                .list_web_viewers()
                .into_iter()
                .filter(|v| !v.is_admin_pip)
                .collect();
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "granted": granted,
                    "web_controller_id": state.registry.web_controller_id(),
                    "web_viewers": filtered_viewers,
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_screens_browse(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &Arc<WebState>,
    body: &[u8],
    admin_tag: Option<String>,
) -> Result<()> {
    let Ok(payload) = serde_json::from_slice::<BrowseScreenReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    if state.registry.is_low_power() {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "当前处于极简省电模式，无法开启网页副屏弹窗预览" }),
        );
    }
    let raw_screen = payload.screen_id.as_deref().map(str::trim).unwrap_or("");
    let (screen_id_opt, screen_label, width, height) =
        if raw_screen.is_empty() || raw_screen.eq_ignore_ascii_case("default") {
            let snap = state.registry.web_screen_info();
            let w = if snap.logical_width >= 320 {
                snap.logical_width
            } else {
                snap.width.max(1280)
            };
            let h = if snap.logical_height >= 240 {
                snap.logical_height
            } else {
                snap.height.max(720)
            };
            (None, state.registry.describe_target_screen(None), w, h)
        } else {
            match state.registry.resolve_browse_screen(raw_screen) {
                Ok((sid, label, w, h)) => (Some(sid), label, w, h),
                Err(e) => {
                    return send_json(
                        stream,
                        "400 Bad Request",
                        &[],
                        &serde_json::json!({ "error": format!("{e:#}") }),
                    );
                }
            }
        };
    let ticket = state.create_preview_ticket(screen_id_opt.clone(), admin_tag);
    state.sync_viewer_listener();
    let Some(vaddr) = state.viewer_addr() else {
        return send_json(
            stream,
            "503 Service Unavailable",
            &[],
            &serde_json::json!({ "error": "网页副屏监听端口启动失败" }),
        );
    };
    let path = match screen_id_opt.as_deref() {
        Some(sid) => format!(
            "/view?popup=1&screen={}&ticket={}",
            percent_encode_query_val(sid),
            percent_encode_query_val(&ticket)
        ),
        None => format!("/view?popup=1&ticket={}", percent_encode_query_val(&ticket)),
    };
    info!(
        "[web {peer}] Admin opened popup preview for screen {:?} ({width}x{height}) on viewer port {}",
        screen_id_opt.as_deref().unwrap_or("default"),
        vaddr.port()
    );
    send_json(
        stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "ok": true,
            "viewer_port": vaddr.port(),
            "screen_id": screen_id_opt,
            "screen_label": screen_label,
            "width": width,
            "height": height,
            "path": path,
        }),
    )
}

fn handle_admin_permissions_request(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &WebState,
    body: &[u8],
) -> Result<()> {
    #[derive(Deserialize)]
    struct PermissionReq {
        #[serde(alias = "action")]
        kind: String,
    }
    let Ok(payload) = serde_json::from_slice::<PermissionReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    match state.registry.request_os_permission(&payload.kind) {
        Ok(msg) => {
            info!(
                "[web {peer}] Admin permission action kind={:?} -> {msg}",
                payload.kind
            );
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "ok": true,
                    "message": msg,
                    "capabilities": state.registry.capabilities(),
                    "last_capture_error": state.registry.last_capture_error(),
                }),
            )
        }
        Err(e) => send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": format!("{e:#}") }),
        ),
    }
}

fn handle_admin_system_check_update(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &Arc<WebState>,
) -> Result<()> {
    {
        let mut g = state.system_op.lock().unwrap();
        if matches!(g.op_state.as_str(), "updating" | "restarting") {
            return send_json(
                stream,
                "409 Conflict",
                &[],
                &serde_json::json!({ "error": "当前已有升级或重启任务正在进行，请稍候" }),
            );
        }
        g.op_state = "checking".to_string();
        g.message = "正在查询最新版本...".to_string();
        g.last_error = None;
        g.updated_at = unix_now_secs();
    }

    if state.registry.config().mock {
        let mut g = state.system_op.lock().unwrap();
        let cur = env!("CARGO_PKG_VERSION").to_string();
        g.op_state = "idle".to_string();
        g.latest_version = Some(cur.clone());
        g.update_available = false;
        g.message = format!("当前已是最新版本：v{cur}");
        g.checked_at = Some(unix_now_secs());
        g.updated_at = unix_now_secs();
        let snap = g.clone();
        drop(g);
        return send_json(
            stream,
            "200 OK",
            &[],
            &serde_json::json!({ "ok": true, "status": snap }),
        );
    }

    info!("[web {peer}] Admin triggered update check");
    match crate::update::check_latest_release_info() {
        Ok(res) => {
            let now = unix_now_secs();
            let mut g = state.system_op.lock().unwrap();
            g.op_state = "idle".to_string();
            g.current_version = res.current_version.clone();
            g.latest_version = Some(res.latest_version.clone());
            g.update_available = res.update_available;
            g.release_url = res.release_url.clone();
            g.release_notes = res.release_notes.clone();
            g.published_at = res.published_at.clone();
            g.recent_releases = res.recent_releases.clone();
            g.mise_managed = res.mise_managed;
            g.mise_tool = res.mise_tool.clone();
            g.daemon_installed = crate::daemon::is_daemon_installed(None);
            g.last_error = None;
            g.checked_at = Some(now);
            g.updated_at = now;
            g.message = if res.update_available {
                format!(
                    "发现新版本 v{}（当前 v{}）",
                    res.latest_version, res.current_version
                )
            } else {
                format!("当前已是最新版本：v{}", res.current_version)
            };
            let snap = g.clone();
            drop(g);
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({ "ok": true, "status": snap }),
            )
        }
        Err(e) => {
            let clean_err = crate::debug_trace::sanitize_log_message(&format!("{e:#}"));
            let now = unix_now_secs();
            let mut g = state.system_op.lock().unwrap();
            g.op_state = "error".to_string();
            g.last_error = Some(clean_err.clone());
            g.message = format!("检查更新失败：{clean_err}");
            g.updated_at = now;
            let snap = g.clone();
            drop(g);
            send_json(
                stream,
                "502 Bad Gateway",
                &[],
                &serde_json::json!({ "error": clean_err, "status": snap }),
            )
        }
    }
}

fn handle_admin_system_update(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &Arc<WebState>,
    body: &[u8],
) -> Result<()> {
    #[derive(Deserialize, Default)]
    struct SystemUpdateReq {
        #[serde(default = "default_true_opt")]
        migrate: bool,
        #[serde(default = "default_true_opt")]
        restart: bool,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        version: Option<String>,
    }
    let req: SystemUpdateReq = if body.is_empty() {
        SystemUpdateReq {
            migrate: true,
            restart: true,
            force: false,
            version: None,
        }
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => {
                return send_json(
                    stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            }
        }
    };

    let explicit_version = match req.version.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => match crate::update::normalize_release_tag(v) {
            Ok(norm) => Some(norm.trim_start_matches(['v', 'V']).to_string()),
            Err(e) => {
                return send_json(
                    stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": format!("{e:#}") }),
                );
            }
        },
        None => None,
    };

    let (snap, target_version_to_install) = {
        let mut g = state.system_op.lock().unwrap();
        if matches!(g.op_state.as_str(), "updating" | "restarting") {
            return send_json(
                stream,
                "409 Conflict",
                &[],
                &serde_json::json!({ "error": "当前已有升级或重启任务正在进行，请稍候" }),
            );
        }
        let now = unix_now_secs();
        let resolved_target = explicit_version
            .clone()
            .or_else(|| g.update_available.then(|| g.latest_version.clone()).flatten());
        if state.registry.config().mock {
            g.op_state = "done".to_string();
            g.message = format!(
                "模拟模式：升级任务已受理（当前 v{}，目标 {}，migrate={}, restart={}）",
                g.current_version,
                resolved_target
                    .as_deref()
                    .map(|v| format!("v{v}"))
                    .unwrap_or_else(|| "latest".to_string()),
                req.migrate,
                req.restart
            );
            g.last_error = None;
            g.updated_at = now;
            let snap = g.clone();
            drop(g);
            return send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({ "ok": true, "mock": true, "status": snap }),
            );
        }
        g.op_state = "updating".to_string();
        g.message = match resolved_target.as_deref() {
            Some(v) => format!("正在启动升级任务（目标 v{v}）..."),
            None => "正在启动升级任务...".to_string(),
        };
        g.last_error = None;
        g.daemon_installed = crate::daemon::is_daemon_installed(None);
        g.updated_at = now;
        (g.clone(), resolved_target)
    };

    info!(
        "[web {peer}] Admin triggered self-update (target={:?}, migrate={}, restart={}, force={})",
        target_version_to_install, req.migrate, req.restart, req.force
    );

    let st_bg = state.clone();
    std::thread::Builder::new()
        .name("idis-web-update".to_string())
        .spawn(move || {
            let st_stage = st_bg.clone();
            let res = crate::update::perform_self_update_structured_with_version(
                target_version_to_install.as_deref(),
                req.force,
                move |stage| {
                    if let Ok(mut g) = st_stage.system_op.lock() {
                        g.op_state = "updating".to_string();
                        g.message = stage.to_string();
                        g.updated_at = unix_now_secs();
                    }
                },
            );
            match res {
                Ok(apply) => {
                    let daemon_installed = crate::daemon::is_daemon_installed(None);
                    let should_restart = apply.updated && req.restart && daemon_installed;
                    if let Ok(mut g) = st_bg.system_op.lock() {
                        g.latest_version = Some(apply.to_version.clone());
                        g.update_available = false;
                        g.daemon_installed = daemon_installed;
                        g.last_error = None;
                        g.updated_at = unix_now_secs();
                        if should_restart {
                            g.op_state = "restarting".to_string();
                            g.message = format!(
                                "{}，正在{}守护进程，管理页面将自动重连...",
                                apply.message,
                                if req.migrate { "迁移并重启" } else { "重启" }
                            );
                        } else if apply.updated {
                            g.op_state = "done".to_string();
                            g.message = format!(
                                "{}（未检测到已注册的后台守护进程，请手动重启当前 idis 进程生效）",
                                apply.message
                            );
                        } else {
                            g.op_state = "done".to_string();
                            g.message = apply.message.clone();
                        }
                    }
                    if should_restart {
                        // Give the frontend poll enough time to observe `"restarting"` before
                        // the detached helper stops/restarts the daemon.
                        std::thread::sleep(std::time::Duration::from_millis(700));
                        let sub = if req.migrate { "migrate" } else { "reload" };
                        if let Err(e) =
                            crate::daemon::spawn_detached_daemon_subcommand(&apply.next_exe, sub)
                        {
                            let clean_err =
                                crate::debug_trace::sanitize_log_message(&format!("{e:#}"));
                            warn!("Post-update detached daemon {sub} spawn failed: {clean_err}");
                            if let Ok(mut g) = st_bg.system_op.lock() {
                                g.op_state = "error".to_string();
                                g.last_error = Some(clean_err.clone());
                                g.message = format!("升级已完成但自动重启守护进程失败：{clean_err}");
                                g.updated_at = unix_now_secs();
                            }
                        }
                    }
                }
                Err(e) => {
                    let clean_err = crate::debug_trace::sanitize_log_message(&format!("{e:#}"));
                    warn!("Web Admin self-update failed: {clean_err}");
                    if let Ok(mut g) = st_bg.system_op.lock() {
                        g.op_state = "error".to_string();
                        g.last_error = Some(clean_err.clone());
                        g.message = format!("升级失败：{clean_err}");
                        g.updated_at = unix_now_secs();
                    }
                }
            }
        })
        .ok();

    send_json(
        stream,
        "200 OK",
        &[],
        &serde_json::json!({ "ok": true, "status": snap }),
    )
}

fn handle_admin_daemon_restart(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &Arc<WebState>,
    body: &[u8],
) -> Result<()> {
    #[derive(Deserialize, Default)]
    struct DaemonRestartReq {
        #[serde(default)]
        migrate: bool,
    }
    let req: DaemonRestartReq = if body.is_empty() {
        DaemonRestartReq::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => {
                return send_json(
                    stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            }
        }
    };

    if state.registry.config().mock {
        let mut g = state.system_op.lock().unwrap();
        g.op_state = "restarting".to_string();
        g.message = "模拟模式：已受理守护进程重启请求".to_string();
        g.last_error = None;
        g.updated_at = unix_now_secs();
        let snap = g.clone();
        drop(g);
        return send_json(
            stream,
            "200 OK",
            &[],
            &serde_json::json!({
                "ok": true,
                "mock": true,
                "restarting": true,
                "message": snap.message,
                "status": snap,
            }),
        );
    }

    if !crate::daemon::is_daemon_installed(None) {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({
                "error": "未检测到已注册的后台守护进程，请先在终端运行 `idis daemon install` 注册"
            }),
        );
    }

    let snap = {
        let mut g = state.system_op.lock().unwrap();
        if matches!(g.op_state.as_str(), "updating" | "restarting") {
            return send_json(
                stream,
                "409 Conflict",
                &[],
                &serde_json::json!({ "error": "当前已有升级或重启任务正在进行，请稍候" }),
            );
        }
        g.op_state = "restarting".to_string();
        g.daemon_installed = true;
        g.last_error = None;
        g.message = if req.migrate {
            "正在迁移并重启后台守护进程，管理页面将在数秒后自动重连...".to_string()
        } else {
            "正在重启后台守护进程，管理页面将在数秒后自动重连...".to_string()
        };
        g.updated_at = unix_now_secs();
        g.clone()
    };

    let exe = match std::env::current_exe() {
        Ok(p) => p.canonicalize().unwrap_or(p),
        Err(e) => {
            let clean_err = crate::debug_trace::sanitize_log_message(&format!("{e:#}"));
            if let Ok(mut g) = state.system_op.lock() {
                g.op_state = "error".to_string();
                g.last_error = Some(clean_err.clone());
                g.message = format!("无法获取当前程序路径：{clean_err}");
                g.updated_at = unix_now_secs();
            }
            return send_json(
                stream,
                "500 Internal Server Error",
                &[],
                &serde_json::json!({ "error": clean_err }),
            );
        }
    };

    info!(
        "[web {peer}] Admin triggered daemon restart (migrate={})",
        req.migrate
    );
    let resp = send_json(
        stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "ok": true,
            "restarting": true,
            "message": snap.message,
            "status": snap,
        }),
    );

    let st_bg = state.clone();
    let sub = if req.migrate { "migrate" } else { "reload" };
    std::thread::Builder::new()
        .name("idis-web-daemon-restart".to_string())
        .spawn(move || {
            // Delay briefly so the HTTP 200 response finishes flushing to the browser before
            // the OS service manager sends SIGTERM to this daemon process.
            std::thread::sleep(std::time::Duration::from_millis(450));
            if let Err(e) = crate::daemon::spawn_detached_daemon_subcommand(&exe, sub) {
                let clean_err = crate::debug_trace::sanitize_log_message(&format!("{e:#}"));
                warn!("Detached daemon {sub} spawn failed: {clean_err}");
                if let Ok(mut g) = st_bg.system_op.lock() {
                    g.op_state = "error".to_string();
                    g.last_error = Some(clean_err.clone());
                    g.message = format!("重启守护进程失败：{clean_err}");
                    g.updated_at = unix_now_secs();
                }
            }
        })
        .ok();

    resp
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
