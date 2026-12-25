//! Built-in secure Web Admin Console & Passcode-Protected Extended Screen Viewer.
//!
//! Security posture (Secure by Default):
//! - Disabled unless `--web` is explicitly passed.
//! - Admin Console binds `127.0.0.1:8787` (localhost-only) unless `--web-bind` is explicitly changed,
//!   and only serves Admin routes (`/`, `/admin`, `/api/admin/*`).
//! - Web extended-screen viewer runs on a separate dynamic random port listening on `0.0.0.0:0`
//!   that is opened ONLY while Web viewing is enabled (`max_web_viewers > 0` and a view passcode is
//!   configured) and immediately closed when Web viewing is disabled.
//! - Admin password defaults to empty (no login required from loopback) when bound to a loopback address;
//!   when bound to a non-loopback address without `--web-admin-token`, auto-generates a cryptographically
//!   random 32-hex-char Admin token.
//! - Constant-time token verification, per-IP login brute-force rate limiting, `HttpOnly; SameSite=Strict`
//!   session cookies, `Origin` CSRF validation, connection limits, and bounded frame/request sizes.

mod auth_store;
mod http;
mod login_challenge;
mod log_buffer;
mod p2p;
mod routes;
pub mod tls;
mod ws_stream;

use crate::session::{ConfirmDecision, PendingDevice, SessionRegistry};
use anyhow::{Context, Result};
pub use http::{generate_random_hex, percent_encode_query_val};
pub use log_buffer::{LogBuffer, LogBufferLayer, LogEntry};
use p2p::P2pRelayHub;
pub use p2p::SharedWebMuxer;

/// Internal parser & topology hooks exposed strictly for deterministic Tier-0/Tier-2 fuzz tests.
#[doc(hidden)]
pub mod fuzz_hooks {
    pub use super::p2p::P2pRelayHub;
    use super::http;
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::time::{Duration, Instant};

    pub type ParsedHttpRequest = (String, String, HashMap<String, String>, Vec<u8>);

    pub fn parse_http_bytes(raw: &[u8]) -> anyhow::Result<Option<ParsedHttpRequest>> {
        let mut cursor = Cursor::new(raw);
        let dl = Instant::now() + Duration::from_secs(1);
        let req = http::read_http_request_from(&mut cursor, dl, |_| Ok(()))?;
        Ok(req.map(|r| (r.method, r.path, r.headers, r.body)))
    }

    pub fn origin_matches_host(headers: &HashMap<String, String>) -> bool {
        http::origin_matches_host(headers, false)
    }

    pub fn parse_ws_client_frame(raw: &[u8]) -> std::io::Result<Option<(u8, Vec<u8>)>> {
        let mut cursor = Cursor::new(raw);
        http::read_ws_control_frame(&mut cursor)
    }

    pub fn fuzz_verify_signed_admin_cookie(raw: &[u8]) -> bool {
        let token = String::from_utf8_lossy(raw);
        let mut store = super::auth_store::PersistentAuthStore::load_or_create(None, 1_700_000_000);
        let ok = store.verify_admin_cookie(&token, 1_700_000_050, 720 * 3600, Some("fuzz-secret"), true);
        store.revoke_cookie(&token, 1_700_000_050, Some("fuzz-secret"), true);
        ok
    }

    pub fn read_http_request_with_deadline(
        stream: &std::net::TcpStream,
        deadline: Instant,
    ) -> anyhow::Result<Option<ParsedHttpRequest>> {
        let req = http::read_http_request_with_deadline(stream, deadline)?;
        Ok(req.map(|r| (r.method, r.path, r.headers, r.body)))
    }

    pub fn read_ws_control_frame_with_deadline(
        stream: &mut std::net::TcpStream,
        idle_timeout: Duration,
        frame_deadline: Duration,
    ) -> std::io::Result<Option<(u8, Vec<u8>)>> {
        http::read_ws_control_frame_deadline(stream, idle_timeout, frame_deadline)
    }

    pub fn write_ws_frame_with_deadline<W: std::io::Write>(
        writer: &mut W,
        opcode: u8,
        payload: &[u8],
        deadline: Instant,
    ) -> std::io::Result<()> {
        http::write_ws_frame_with_deadline(writer, opcode, payload, deadline)
    }

    pub fn write_ws_frame_tcp_with_deadline(
        stream: &mut std::net::TcpStream,
        opcode: u8,
        payload: &[u8],
        deadline: Instant,
    ) -> std::io::Result<()> {
        http::write_ws_frame_tcp_deadline(stream, opcode, payload, deadline)
    }
}
use routes::handle_connection;
use serde::Serialize;
use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

pub(super) const MAX_HTTP_REQUEST_BYTES: usize = 64 * 1024;
const MAX_WEB_CONNECTIONS: usize = 64;
const MAX_WEB_CONNS_PER_IP: usize = 24;
const MAX_PENDING_APPROVALS: usize = 8;
const MAX_RATE_LIMIT_IPS: usize = 1024;
const MAX_ACTIVE_SESSIONS: usize = 256;
pub(super) const MAX_WS_CONTROL_PAYLOAD: u64 = 125;
pub(super) const HTTP_REQUEST_DEADLINE: Duration = Duration::from_secs(10);
pub(super) const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
pub(super) const AUTH_BAN_REDIRECT_URL: &str = "https://example.com";
const PENDING_APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
const LAN_IP_CACHE_TTL: Duration = Duration::from_secs(15);

/// Public view of a pending untrusted connection awaiting Web Admin approval.
#[derive(Debug, Clone, Serialize)]
pub struct PendingApprovalView {
    pub id: u64,
    pub addr: String,
    pub fingerprint: String,
    pub uid: String,
    pub name: String,
    pub model: String,
    pub is_usb: bool,
    pub is_web: bool,
    pub waiting_secs: u64,
}

struct PendingApprovalSlot {
    id: u64,
    device: PendingDevice,
    created_at: Instant,
    tty_prompted: bool,
    decision: Arc<(Mutex<Option<ConfirmDecision>>, Condvar)>,
}

fn decision_label_zh(decision: ConfirmDecision) -> &'static str {
    match decision {
        ConfirmDecision::AllowAndTrust => "允许并信任",
        ConfirmDecision::AllowOnce => "仅本次允许",
        ConfirmDecision::Deny => "拒绝",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ListenerScope {
    Admin,
    Viewer,
}

struct ViewerListenerRuntime {
    addr: SocketAddr,
    opened_at: std::time::SystemTime,
    stop: Arc<AtomicBool>,
    wake: Arc<crate::transport::WakePipe>,
    thread: Option<thread::JoinHandle<()>>,
}

struct PreviewTicket {
    screen_id: Option<String>,
    created_at: Instant,
    /// Admin session cookie that minted this ticket (`None` for loopback passwordless admin).
    admin_tag: Option<String>,
}

/// Grace period after a preview popup closes its last WebSocket (or after consuming a ticket
/// before opening its first WS) before the ephemeral preview session is reaped (`SEC-4`).
const PREVIEW_DETACH_GRACE: Duration = Duration::from_secs(30);

struct PreviewSession {
    screen_id: Option<String>,
    created_at: u64,
    /// Parent admin session: the preview stays valid only while this admin session is alive,
    /// so Admin logout (or admin session expiry) immediately revokes every popup it opened.
    admin_tag: Option<String>,
    /// Number of currently open WebSocket streams backed by this preview cookie.
    active_ws: usize,
    /// Timestamp when `active_ws` became 0 (`Some` initially until the first WS upgrades).
    detached_at: Option<Instant>,
}

pub(super) fn canonical_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

struct LoginFailureState {
    admin_attempts: std::collections::VecDeque<Instant>,
    viewer_attempts: std::collections::VecDeque<Instant>,
    strikes: u32,
    admin_strikes: u32,
    banned_until: Option<Instant>,
    last_activity_at: Instant,
    last_listen_ip: IpAddr,
    last_is_admin_scope: bool,
    last_rate_limit_logged_at: Option<Instant>,
}

impl LoginFailureState {
    fn new(listen_ip: IpAddr, is_admin_scope: bool, now: Instant) -> Self {
        Self {
            admin_attempts: std::collections::VecDeque::new(),
            viewer_attempts: std::collections::VecDeque::new(),
            strikes: 0,
            admin_strikes: 0,
            banned_until: None,
            last_activity_at: now,
            last_listen_ip: listen_ip,
            last_is_admin_scope: is_admin_scope,
            last_rate_limit_logged_at: None,
        }
    }

    fn prune_attempts(&mut self, cooldown: Duration, now: Instant) {
        while self
            .admin_attempts
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= cooldown)
        {
            self.admin_attempts.pop_front();
        }
        while self
            .viewer_attempts
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= cooldown)
        {
            self.viewer_attempts.pop_front();
        }
    }

    fn ban_remaining(&self, now: Instant) -> Option<Duration> {
        self.banned_until
            .and_then(|until| until.checked_duration_since(now))
    }
}

struct WebState {
    registry: Arc<SessionRegistry>,
    logs: LogBuffer,
    started_at: Instant,
    web_addr: SocketAddr,
    stopping: Arc<AtomicBool>,
    global_stop: Arc<AtomicBool>,
    viewer_listener_op_lock: Mutex<()>,
    viewer_listener: Mutex<Option<ViewerListenerRuntime>>,
    wifi_controller: Arc<crate::transport::wifi::WifiServerController>,
    wifi_addrs: Mutex<Option<(SocketAddr, SocketAddr)>>,
    admin_token: Option<String>,
    admin_token_explicit: bool,
    view_token: Mutex<Option<String>>,
    /// Monotonic generation bumped on every `set_view_token` rotation/disable so in-flight
    /// `?token=` WebSockets and logins can never survive token rotation.
    view_token_gen: AtomicU64,
    auth_store: Mutex<auth_store::PersistentAuthStore>,
    login_challenges: Mutex<login_challenge::LoginChallengeStore>,
    login_key_cache: Mutex<login_challenge::LoginKeyCache>,
    viewer_sessions: Mutex<HashMap<String, u64>>,
    preview_tickets: Mutex<HashMap<String, PreviewTicket>>,
    preview_sessions: Mutex<HashMap<String, PreviewSession>>,
    web_once_approved: Mutex<HashMap<String, u64>>,
    web_once_control: Mutex<HashMap<String, u64>>,
    login_failures: Mutex<HashMap<IpAddr, LoginFailureState>>,
    debug_event_rates: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    lan_ip_cache: Mutex<Option<(Instant, Vec<String>)>>,
    qr_svg_cache: Mutex<HashMap<String, String>>,
    lock_refresh_in_flight: Arc<AtomicBool>,
    next_approval_id: AtomicU64,
    pending_approvals: Mutex<Vec<PendingApprovalSlot>>,
    active_conns: AtomicUsize,
    per_ip_conns: Mutex<HashMap<IpAddr, usize>>,
    mux_cache: Arc<SharedWebMuxer>,
    p2p: Arc<P2pRelayHub>,
    tls: Option<tls::TlsRuntime>,
    system_op: Mutex<SystemOpSnapshot>,
    active_admin_sse: AtomicUsize,
    cluster_discovery: Mutex<Option<crate::cluster::discovery::ClusterDiscoveryHandle>>,
}

/// Live state of self-update & daemon restart operations exposed to Web Admin.
#[derive(Debug, Clone, Serialize)]
pub(super) struct SystemOpSnapshot {
    /// `"idle"` | `"checking"` | `"updating"` | `"restarting"` | `"done"` | `"error"`
    pub op_state: String,
    pub message: String,
    pub last_error: Option<String>,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub release_url: Option<String>,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
    pub recent_releases: Vec<crate::update::ReleaseNoteEntry>,
    pub mise_managed: bool,
    pub mise_tool: Option<String>,
    pub daemon_installed: bool,
    pub daemon_manager: String,
    pub daemon_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macos_tcc_stable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macos_codesign_summary: Option<String>,
    pub checked_at: Option<u64>,
    pub updated_at: u64,
}

impl SystemOpSnapshot {
    fn initial() -> Self {
        let env = crate::update::inspect_update_env();
        let cs = crate::macos_codesign::inspect_codesign_status();
        let (macos_tcc_stable, macos_codesign_summary) = if cs.supported {
            (Some(cs.tcc_stable), Some(cs.summary))
        } else {
            (None, None)
        };
        Self {
            op_state: "idle".to_string(),
            message: String::new(),
            last_error: None,
            current_version: env.current_version,
            latest_version: None,
            update_available: false,
            release_url: None,
            release_notes: None,
            published_at: None,
            recent_releases: Vec::new(),
            mise_managed: env.mise_managed,
            mise_tool: env.mise_tool,
            daemon_installed: env.daemon_installed,
            daemon_manager: env.daemon_manager.to_string(),
            daemon_label: env.daemon_label.to_string(),
            macos_tcc_stable,
            macos_codesign_summary,
            checked_at: None,
            updated_at: unix_now_secs(),
        }
    }
}

/// Wall-clock Unix epoch seconds (used for 12h session cookie TTLs so multi-day host sleep
/// cannot freeze monotonic clocks and extend expired sessions).
fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl WebState {
    fn tls_enabled(&self) -> bool {
        self.tls.is_some()
    }

    fn tls_status(&self) -> tls::TlsStatusInfo {
        self.tls
            .as_ref()
            .map(|t| t.status.clone())
            .unwrap_or_else(|| tls::TlsStatusInfo {
                enabled: false,
                mode: "none".to_string(),
                dns_name: None,
            })
    }

    fn tls_server_config(&self) -> Option<&Arc<rustls::ServerConfig>> {
        self.tls.as_ref().map(|t| &t.server_config)
    }

    pub(super) fn system_status_snapshot(&self) -> SystemOpSnapshot {
        let mut guard = self.system_op.lock().unwrap();
        if !self.registry.config().mock {
            guard.daemon_installed = crate::daemon::is_daemon_installed(None);
        }
        guard.clone()
    }

    fn check_debug_event_rate(&self, ip: IpAddr) -> bool {
        let ip = canonical_peer_ip(ip);
        let mut map = self.debug_event_rates.lock().unwrap();
        let now = Instant::now();
        if map.len() >= MAX_RATE_LIMIT_IPS && !map.contains_key(&ip) {
            map.retain(|_, (ts, _)| ts.elapsed() < Duration::from_secs(2));
            if map.len() >= MAX_RATE_LIMIT_IPS {
                return false;
            }
        }
        let entry = map.entry(ip).or_insert((now, 0));
        if entry.0.elapsed() >= Duration::from_secs(1) {
            *entry = (now, 1);
            true
        } else if entry.1 < 25 {
            entry.1 += 1;
            true
        } else {
            false
        }
    }

    fn cached_lan_ipv4s(&self) -> Vec<String> {
        {
            let guard = self.lan_ip_cache.lock().unwrap();
            if let Some((ts, ref ips)) = *guard {
                if ts.elapsed() < LAN_IP_CACHE_TTL {
                    return ips.clone();
                }
            }
        }
        let fresh = crate::netinfo::detect_lan_ipv4s();
        *self.lan_ip_cache.lock().unwrap() = Some((Instant::now(), fresh.clone()));
        fresh
    }

    pub(super) fn build_local_peer_endpoints(&self) -> Vec<String> {
        let scheme = if self.tls_enabled() { "https" } else { "http" };
        let port = self.web_addr.port();
        let mut out = Vec::new();
        let mut push_unique = |ep: String| {
            if !out.contains(&ep) {
                out.push(ep);
            }
        };
        if self.web_addr.ip().is_loopback() {
            push_unique(format!("{scheme}://127.0.0.1:{port}"));
            return out;
        }
        if let Some(dns) = self.tls_status().dns_name {
            push_unique(format!("https://{dns}:{port}"));
        }
        for ip in self.cached_lan_ipv4s() {
            push_unique(format!("{scheme}://{ip}:{port}"));
        }
        if let IpAddr::V4(v4) = self.web_addr.ip() {
            if !v4.is_unspecified() {
                push_unique(format!("{scheme}://{v4}:{port}"));
            }
        }
        out
    }

    pub(super) fn sync_cluster_discovery(&self) {
        let cfg = self.registry.cluster_config();
        let should_run = cfg.enabled
            && cfg.discovery_enabled
            && !self.registry.config().mock
            && !self.stopping.load(Ordering::Acquire)
            && !self.global_stop.load(Ordering::Acquire);
        if !should_run {
            let old = self.cluster_discovery.lock().unwrap().take();
            drop(old);
            return;
        }
        if self.cluster_discovery.lock().unwrap().is_some() {
            return;
        }
        let local = self
            .registry
            .local_peer_node_info(self.build_local_peer_endpoints());
        let handle = crate::cluster::discovery::ClusterDiscoveryHandle::start(
            local,
            self.registry.cluster_manager(),
        );
        let mut slot = self.cluster_discovery.lock().unwrap();
        if slot.is_none() {
            *slot = handle;
        }
    }

    /// Whether `ip` currently has an active exponential-backoff ban. Once a ban expires, the
    /// failure window is cleared while `strikes` is retained so the next offense escalates.
    fn is_ip_banned(&self, ip: IpAddr) -> bool {
        let ip = canonical_peer_ip(ip);
        let mut map = self.login_failures.lock().unwrap();
        let Some(entry) = map.get_mut(&ip) else {
            return false;
        };
        if entry.ban_remaining(Instant::now()).is_some() {
            return true;
        }
        if entry.banned_until.is_some() {
            entry.banned_until = None;
            entry.admin_attempts.clear();
            entry.viewer_attempts.clear();
        }
        false
    }

    fn check_rate_limit(&self, ip: IpAddr, _is_admin_scope: bool) -> bool {
        !self.is_ip_banned(ip)
    }

    fn evict_login_failures_if_needed(
        map: &mut HashMap<IpAddr, LoginFailureState>,
        cooldown: Duration,
        now: Instant,
    ) {
        if map.len() < MAX_RATE_LIMIT_IPS {
            return;
        }
        map.retain(|_, entry| {
            if entry.ban_remaining(now).is_some() {
                return true;
            }
            entry.prune_attempts(cooldown, now);
            !entry.admin_attempts.is_empty()
                || !entry.viewer_attempts.is_empty()
                || now.saturating_duration_since(entry.last_activity_at)
                    < Duration::from_secs(crate::user_config::MAX_AUTH_BAN_SECS)
        });
        if map.len() >= MAX_RATE_LIMIT_IPS {
            let victim = map
                .iter()
                .filter(|(_, entry)| entry.ban_remaining(now).is_none())
                .min_by_key(|(_, entry)| entry.last_activity_at)
                .map(|(k, _)| *k)
                .or_else(|| {
                    map.iter()
                        .min_by_key(|(_, entry)| entry.banned_until)
                        .map(|(k, _)| *k)
                });
            if let Some(ip) = victim {
                map.remove(&ip);
            }
        }
    }

    /// Record a passcode failure for `ip` within the configured cooldown window.
    /// Returns `true` only when this failure reaches the limit and triggers a new backoff ban.
    fn record_login_failure(&self, ip: IpAddr, is_admin_scope: bool, listen_ip: IpAddr) -> bool {
        let ip = canonical_peer_ip(ip);
        let cooldown_secs = self.registry.auth_fail_cooldown_secs();
        let max_attempts = self.registry.auth_fail_max_attempts();
        let cooldown = Duration::from_secs(cooldown_secs);
        let now = Instant::now();
        let mut map = self.login_failures.lock().unwrap();
        if !map.contains_key(&ip) {
            Self::evict_login_failures_if_needed(&mut map, cooldown, now);
        }
        let entry = map
            .entry(ip)
            .or_insert_with(|| LoginFailureState::new(listen_ip, is_admin_scope, now));
        entry.last_activity_at = now;
        entry.last_listen_ip = listen_ip;
        entry.last_is_admin_scope = is_admin_scope;
        if entry.ban_remaining(now).is_some() {
            return false;
        }
        if entry.banned_until.is_some() {
            entry.banned_until = None;
            entry.admin_attempts.clear();
            entry.viewer_attempts.clear();
        }
        entry.prune_attempts(cooldown, now);
        if is_admin_scope {
            entry.admin_attempts.push_back(now);
        } else {
            entry.viewer_attempts.push_back(now);
        }
        if entry.admin_attempts.len() + entry.viewer_attempts.len() < max_attempts as usize {
            return false;
        }
        let had_admin = !entry.admin_attempts.is_empty();
        entry.admin_attempts.clear();
        entry.viewer_attempts.clear();
        entry.strikes = entry.strikes.saturating_add(1);
        if had_admin {
            entry.admin_strikes = entry.strikes;
        }
        let ban_secs = crate::user_config::auth_fail_backoff_secs(cooldown_secs, max_attempts, entry.strikes);
        entry.banned_until = Some(now + Duration::from_secs(ban_secs));
        true
    }

    /// Returns `true` at most once per `RATE_LIMIT_WINDOW` per `peer_ip` so brute-force
    /// floods emit a structured `[IDIS-1205]` audit/diagnostic event without flooding logs.
    fn should_emit_rate_limit_log(
        &self,
        ip: IpAddr,
        _is_admin_scope: bool,
        listen_ip: IpAddr,
    ) -> bool {
        let ip = canonical_peer_ip(ip);
        let mut map = self.login_failures.lock().unwrap();
        let Some(entry) = map.get_mut(&ip) else {
            return true;
        };
        entry.last_listen_ip = listen_ip;
        let should_log = entry
            .last_rate_limit_logged_at
            .map(|t| t.elapsed() >= RATE_LIMIT_WINDOW)
            .unwrap_or(true);
        if should_log {
            entry.last_rate_limit_logged_at = Some(Instant::now());
        }
        should_log
    }

    /// Lazily count currently banned source IPs grouped by `(listen_ip, scope)` for `/metrics`.
    /// Always seeds the active Admin/Viewer listener IP(s) with 0 so alert queries never see gaps.
    fn rate_limited_ip_counts(&self) -> Vec<(String, &'static str, usize)> {
        let mut grouped: std::collections::BTreeMap<(String, &'static str), usize> =
            std::collections::BTreeMap::new();
        grouped.insert((crate::metrics::canonical_listen_ip(self.web_addr.ip()), "admin"), 0);
        if let Some(vaddr) = self.viewer_addr() {
            grouped.insert((crate::metrics::canonical_listen_ip(vaddr.ip()), "viewer"), 0);
        }
        let now = Instant::now();
        let cooldown = Duration::from_secs(self.registry.auth_fail_cooldown_secs());
        let mut map = self.login_failures.lock().unwrap();
        for entry in map.values_mut() {
            if entry.ban_remaining(now).is_some() {
                let scope = if entry.last_is_admin_scope { "admin" } else { "viewer" };
                let listen_lbl = crate::metrics::canonical_listen_ip(entry.last_listen_ip);
                *grouped.entry((listen_lbl, scope)).or_insert(0) += 1;
            } else {
                entry.banned_until = None;
            }
        }
        Self::evict_login_failures_if_needed(&mut map, cooldown, now);
        grouped
            .into_iter()
            .map(|((ip, scope), count)| (ip, scope, count))
            .collect()
    }

    fn active_banned_ip_count(&self) -> usize {
        let now = Instant::now();
        self.login_failures
            .lock()
            .map(|map| map.values().filter(|e| e.ban_remaining(now).is_some()).count())
            .unwrap_or(0)
    }

    fn ban_remaining_secs(&self, ip: IpAddr) -> u64 {
        let ip = canonical_peer_ip(ip);
        let map = self.login_failures.lock().unwrap();
        map.get(&ip)
            .and_then(|e| e.ban_remaining(Instant::now()))
            .map(|d| d.as_secs().max(1))
            .unwrap_or(0)
    }

    /// Reset failure counters on a successful login. A viewer login only clears viewer failures
    /// and never resets pending admin failures or admin backoff strikes.
    fn clear_login_failures(&self, ip: IpAddr, is_admin_scope: bool) {
        let ip = canonical_peer_ip(ip);
        let mut map = self.login_failures.lock().unwrap();
        if is_admin_scope {
            map.remove(&ip);
            return;
        }
        let now = Instant::now();
        let should_remove = if let Some(entry) = map.get_mut(&ip) {
            entry.viewer_attempts.clear();
            entry.strikes = entry.admin_strikes;
            entry.admin_attempts.is_empty()
                && entry.admin_strikes == 0
                && entry.ban_remaining(now).is_none()
        } else {
            false
        };
        if should_remove {
            map.remove(&ip);
        }
    }

    fn create_admin_session_with_ttl(&self) -> (String, u64) {
        let now = unix_now_secs();
        let ttl = self.registry.admin_cookie_ttl_secs().max(3600);
        let sid = self.auth_store.lock().unwrap().issue_admin_cookie(
            now,
            ttl,
            self.admin_token.as_deref(),
            self.admin_token_explicit,
        );
        (sid, ttl)
    }

    #[cfg(test)]
    fn create_admin_session(&self) -> String {
        self.create_admin_session_with_ttl().0
    }

    #[cfg(test)]
    fn create_viewer_session(&self) -> String {
        let sid = generate_random_hex(24);
        let now = unix_now_secs();
        let ttl = SESSION_TTL.as_secs();
        let mut map = self.viewer_sessions.lock().unwrap();
        map.retain(|_, created| now.saturating_sub(*created) < ttl);
        while map.len() >= MAX_ACTIVE_SESSIONS {
            if let Some(oldest) = map.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone()) {
                map.remove(&oldest);
            } else {
                break;
            }
        }
        map.insert(sid.clone(), now);
        sid
    }

    fn verify_admin_cookie_at(&self, token: Option<&str>, now: u64) -> bool {
        let Some(tok) = token else {
            return false;
        };
        let max_ttl = self.registry.admin_cookie_ttl_secs().max(3600);
        self.auth_store.lock().unwrap().verify_admin_cookie(
            tok,
            now,
            max_ttl,
            self.admin_token.as_deref(),
            self.admin_token_explicit,
        )
    }

    /// Verify the admin cookie and, when due, rotate its jti (see `auth_store::verify_and_rotate`).
    /// Re-links any preview tickets/sessions minted under the old cookie so popups survive rotation
    /// and are still revoked if the admin logs out with the rotated cookie.
    fn verify_admin_cookie_rotating(
        &self,
        token: Option<&str>,
    ) -> (bool, Option<auth_store::RotatedCookie>) {
        let Some(tok) = token else {
            return (false, None);
        };
        let max_ttl = self.registry.admin_cookie_ttl_secs().max(3600);
        let (valid, rotated) = self.auth_store.lock().unwrap().verify_and_rotate(
            tok,
            unix_now_secs(),
            max_ttl,
            self.admin_token.as_deref(),
            self.admin_token_explicit,
        );
        if let Some(ref rot) = rotated {
            {
                let mut tickets = self.preview_tickets.lock().unwrap();
                for ticket in tickets.values_mut() {
                    if ticket.admin_tag.as_deref() == Some(tok) {
                        ticket.admin_tag = Some(rot.cookie.clone());
                    }
                }
            }
            {
                let mut sessions = self.preview_sessions.lock().unwrap();
                for session in sessions.values_mut() {
                    if session.admin_tag.as_deref() == Some(tok) {
                        session.admin_tag = Some(rot.cookie.clone());
                    }
                }
            }
        }
        (valid, rotated)
    }

    fn verify_admin_cookie(&self, token: Option<&str>) -> bool {
        self.verify_admin_cookie_at(token, unix_now_secs())
    }

    fn verify_viewer_cookie(&self, token: Option<&str>) -> bool {
        // Viewer cookies are only valid while a view passcode is enabled.
        if self.view_token.lock().unwrap().is_none() {
            return false;
        }
        let Some(tok) = token else {
            return false;
        };
        let now = unix_now_secs();
        let ttl = SESSION_TTL.as_secs();
        let mut map = self.viewer_sessions.lock().unwrap();
        map.retain(|_, created| now.saturating_sub(*created) < ttl);
        map.contains_key(tok)
    }

    fn revoke_admin_cookie(&self, token: Option<&str>) {
        if let Some(tok) = token {
            self.auth_store.lock().unwrap().revoke_cookie(
                tok,
                unix_now_secs(),
                self.admin_token.as_deref(),
                self.admin_token_explicit,
            );
        }
    }

    fn revoke_all_admin_cookies(&self) {
        self.auth_store
            .lock()
            .unwrap()
            .revoke_all(unix_now_secs());
    }

    fn revoke_viewer_cookie(&self, token: Option<&str>) {
        if let Some(tok) = token {
            self.viewer_sessions.lock().unwrap().remove(tok);
        }
    }

    pub(super) fn cached_qr_svg(&self, payload: &str) -> Option<String> {
        if let Ok(map) = self.qr_svg_cache.lock() {
            if let Some(svg) = map.get(payload) {
                return Some(svg.clone());
            }
        }
        let svg = crate::qr::QrCode::encode(payload).ok()?.to_svg();
        if let Ok(mut map) = self.qr_svg_cache.lock() {
            if map.len() >= 24 {
                map.clear();
            }
            map.insert(payload.to_string(), svg.clone());
        }
        Some(svg)
    }

    pub(super) fn trigger_async_lock_refresh(&self) {
        if !self.registry.has_pending_lock_transition() {
            return;
        }
        if self
            .lock_refresh_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let reg = self.registry.clone();
        let flag = self.lock_refresh_in_flight.clone();
        std::thread::spawn(move || {
            reg.refresh_host_lock_state_now(false);
            flag.store(false, Ordering::Release);
        });
    }

    pub(super) fn create_preview_ticket(
        &self,
        screen_id: Option<String>,
        admin_tag: Option<String>,
    ) -> String {
        let ticket = generate_random_hex(24);
        let mut map = self.preview_tickets.lock().unwrap();
        map.retain(|_, v| v.created_at.elapsed() < Duration::from_secs(60));
        while map.len() >= 32 {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            } else {
                break;
            }
        }
        map.insert(
            ticket.clone(),
            PreviewTicket {
                screen_id,
                created_at: Instant::now(),
                admin_tag,
            },
        );
        ticket
    }

    pub(super) fn consume_preview_ticket(&self, ticket: &str) -> Option<(String, Option<String>)> {
        let entry = {
            let mut map = self.preview_tickets.lock().unwrap();
            map.retain(|_, v| v.created_at.elapsed() < Duration::from_secs(60));
            map.remove(ticket)
        }?;
        let sid = generate_random_hex(24);
        let now = unix_now_secs();
        let ttl = SESSION_TTL.as_secs();
        let mut sessions = self.preview_sessions.lock().unwrap();
        sessions.retain(|_, s| now.saturating_sub(s.created_at) < ttl);
        while sessions.len() >= MAX_ACTIVE_SESSIONS {
            if let Some(oldest) = sessions
                .iter()
                .min_by_key(|(_, s)| s.created_at)
                .map(|(k, _)| k.clone())
            {
                sessions.remove(&oldest);
            } else {
                break;
            }
        }
        sessions.insert(
            sid.clone(),
            PreviewSession {
                screen_id: entry.screen_id.clone(),
                created_at: now,
                admin_tag: entry.admin_tag.clone(),
                active_ws: 0,
                detached_at: Some(Instant::now()),
            },
        );
        self.registry.notify_lifecycle_wakeup();
        Some((sid, entry.screen_id))
    }

    pub(super) fn preview_ws_attached(&self, token: &str) {
        let mut map = self.preview_sessions.lock().unwrap();
        if let Some(sess) = map.get_mut(token) {
            sess.active_ws = sess.active_ws.saturating_add(1);
            sess.detached_at = None;
        }
    }

    pub(super) fn preview_ws_detached(&self, token: &str) {
        {
            let mut map = self.preview_sessions.lock().unwrap();
            if let Some(sess) = map.get_mut(token) {
                sess.active_ws = sess.active_ws.saturating_sub(1);
                if sess.active_ws == 0 {
                    sess.detached_at = Some(Instant::now());
                }
            }
        }
        self.registry.notify_lifecycle_wakeup();
    }

    /// Returns `Some(screen_id)` if the preview cookie is valid (`None` inner value means the
    /// preview viewer was reassigned to the global default screen), or `None` if invalid/expired.
    pub(super) fn verify_preview_cookie(&self, token: Option<&str>) -> Option<Option<String>> {
        let tok = token?;
        let now = unix_now_secs();
        let ttl = SESSION_TTL.as_secs();
        let (screen_id, admin_tag) = {
            let mut map = self.preview_sessions.lock().unwrap();
            map.retain(|_, s| {
                now.saturating_sub(s.created_at) < ttl
                    && (s.active_ws > 0
                        || s.detached_at
                            .is_none_or(|d| d.elapsed() < PREVIEW_DETACH_GRACE))
            });
            let s = map.get_mut(tok)?;
            // Refresh detach grace while the popup is actively polling `/api/auth/status` or reloading `/view`.
            if s.active_ws == 0 {
                s.detached_at = Some(Instant::now());
            }
            (s.screen_id.clone(), s.admin_tag.clone())
        };
        // Never hold `preview_sessions` while locking `admin_sessions` (no nested lock order).
        if let Some(ref parent) = admin_tag {
            if !self.verify_admin_cookie(Some(parent)) {
                self.preview_sessions.lock().unwrap().remove(tok);
                return None;
            }
        }
        Some(screen_id)
    }

    /// Revoke every preview session minted by `admin_tag` and return their preview cookies so the
    /// caller can kick the matching live WebSocket streams (Admin logout must end all popups).
    pub(super) fn revoke_preview_sessions_for_admin(&self, admin_tag: &str) -> Vec<String> {
        self.preview_tickets
            .lock()
            .unwrap()
            .retain(|_, t| t.admin_tag.as_deref() != Some(admin_tag));
        let mut map = self.preview_sessions.lock().unwrap();
        let revoked: Vec<String> = map
            .iter()
            .filter(|(_, s)| s.admin_tag.as_deref() == Some(admin_tag))
            .map(|(k, _)| k.clone())
            .collect();
        for k in &revoked {
            map.remove(k);
        }
        revoked
    }

    /// Persist an admin screen reassignment onto the backing preview cookie so browser reloads or
    /// transient WebSocket reconnects never snap the preview window back to its original screen.
    pub(super) fn update_preview_session_screen(&self, token: &str, screen_id: Option<String>) {
        let mut map = self.preview_sessions.lock().unwrap();
        if let Some(sess) = map.get_mut(token) {
            sess.screen_id = screen_id;
        }
    }

    pub(super) fn revoke_preview_cookie(&self, token: Option<&str>) {
        if let Some(tok) = token {
            self.preview_sessions.lock().unwrap().remove(tok);
        }
    }

    pub(super) fn clear_preview_access(&self) {
        self.preview_tickets.lock().unwrap().clear();
        self.preview_sessions.lock().unwrap().clear();
    }

    pub(super) fn has_active_preview_access(&self) -> bool {
        self.prune_and_next_preview_reap().0
    }

    /// Prune expired/orphaned preview tickets & detached preview sessions (without holding
    /// nested locks) and return `(has_active, next_reap_wait)` so the watchdog closes the
    /// ephemeral `0.0.0.0` Viewer port promptly even when `port_idle_close_secs == 0` (`SEC-4`).
    pub(super) fn prune_and_next_preview_reap(&self) -> (bool, Option<Duration>) {
        let mut next_wait: Option<Duration> = None;
        let ticket_ttl = Duration::from_secs(60);
        let has_ticket = {
            let mut t = self.preview_tickets.lock().unwrap();
            t.retain(|_, v| v.created_at.elapsed() < ticket_ttl);
            for v in t.values() {
                let rem = ticket_ttl.saturating_sub(v.created_at.elapsed());
                next_wait = Some(next_wait.map_or(rem, |cur| cur.min(rem)));
            }
            !t.is_empty()
        };
        let now = unix_now_secs();
        let ttl = SESSION_TTL.as_secs();
        // Collect candidate `(sid, admin_tag)` first so we never lock `admin_sessions` inside `preview_sessions`.
        let parent_checks: Vec<(String, String)> = {
            let mut s = self.preview_sessions.lock().unwrap();
            s.retain(|_, v| {
                now.saturating_sub(v.created_at) < ttl
                    && (v.active_ws > 0
                        || v.detached_at
                            .is_none_or(|d| d.elapsed() < PREVIEW_DETACH_GRACE))
            });
            s.iter()
                .filter_map(|(k, v)| v.admin_tag.as_ref().map(|tag| (k.clone(), tag.clone())))
                .collect()
        };
        let dead_parents: Vec<String> = parent_checks
            .into_iter()
            .filter(|(_, tag)| !self.verify_admin_cookie(Some(tag)))
            .map(|(k, _)| k)
            .collect();
        let has_session = {
            let mut s = self.preview_sessions.lock().unwrap();
            for k in dead_parents {
                s.remove(&k);
            }
            for v in s.values() {
                if v.active_ws == 0 {
                    if let Some(det) = v.detached_at {
                        let rem = PREVIEW_DETACH_GRACE.saturating_sub(det.elapsed());
                        next_wait = Some(next_wait.map_or(rem, |cur| cur.min(rem)));
                    }
                }
            }
            !s.is_empty()
        };
        (has_ticket || has_session, next_wait)
    }

    /// Atomically verify `candidate` against `view_token` and mint a viewer session cookie
    /// under `view_token.lock()` so a concurrent `set_view_token` rotation can never let a stale
    /// passcode insert a surviving session after `viewer_sessions.clear()`.
    pub(super) fn login_viewer_with_token(
        &self,
        candidate: &str,
        old_cookie: Option<&str>,
    ) -> Option<String> {
        let tok_guard = self.view_token.lock().unwrap();
        let expected = tok_guard.as_deref()?;
        if !http::ct_eq(candidate, expected) {
            return None;
        }
        let sid = generate_random_hex(24);
        let now = unix_now_secs();
        let ttl = SESSION_TTL.as_secs();
        let mut map = self.viewer_sessions.lock().unwrap();
        if let Some(old) = old_cookie {
            map.remove(old);
        }
        map.retain(|_, created| now.saturating_sub(*created) < ttl);
        if map.len() >= MAX_ACTIVE_SESSIONS {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(sid.clone(), now);
        Some(sid)
    }

    /// Verify a `?token=` candidate under `view_token.lock()` and return the matched `view_token_gen`.
    pub(super) fn verify_view_token_with_gen(&self, candidate: &str) -> Option<u64> {
        let tok_guard = self.view_token.lock().unwrap();
        let expected = tok_guard.as_deref()?;
        if http::ct_eq(candidate, expected) {
            Some(self.view_token_gen.load(Ordering::Acquire))
        } else {
            None
        }
    }

    pub(super) fn set_view_token(self: &Arc<Self>, new_token: Option<String>) {
        let cleaned = new_token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        {
            let mut tok_guard = self.view_token.lock().unwrap();
            *tok_guard = cleaned;
            self.view_token_gen.fetch_add(1, Ordering::AcqRel);
            // Invalidate viewer sessions & one-time approvals BEFORE releasing `view_token` lock
            // so `login_viewer_with_token` is totally ordered against rotation!
            self.viewer_sessions.lock().unwrap().clear();
            self.web_once_approved.lock().unwrap().clear();
            self.web_once_control.lock().unwrap().clear();
        }
        if self.view_token.lock().unwrap().is_none() {
            self.clear_preview_access();
        }
        self.cancel_pending_web_approvals(None);
        self.registry.kick_external_web_viewers();
        self.sync_viewer_listener();
    }

    pub(super) fn ensure_view_token(self: &Arc<Self>) -> String {
        if let Some(existing) = self
            .view_token
            .lock()
            .unwrap()
            .clone()
            .filter(|s| !s.is_empty())
        {
            return existing;
        }
        let tok = generate_random_hex(8);
        self.set_view_token(Some(tok.clone()));
        tok
    }

    pub(super) fn viewer_addr(&self) -> Option<SocketAddr> {
        self.viewer_listener
            .lock()
            .unwrap()
            .as_ref()
            .map(|rt| rt.addr)
    }

    pub(super) fn effective_wifi_addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        self.wifi_controller
            .addrs()
            .or_else(|| *self.wifi_addrs.lock().unwrap())
    }

    pub(super) fn has_pending_web_approval(&self) -> bool {
        self.pending_approvals
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.device.is_web)
    }

    pub(super) fn has_pending_wifi_approval(&self) -> bool {
        self.pending_approvals
            .lock()
            .unwrap()
            .iter()
            .any(|s| !s.device.is_web && !s.device.is_usb)
    }

    pub(super) fn viewer_idle_duration(&self) -> Option<Duration> {
        let opened_at = self
            .viewer_listener
            .lock()
            .unwrap()
            .as_ref()
            .map(|rt| rt.opened_at)?;
        // Only external Viewer-port subscribers (regular viewers + preview popups) hold the
        // Viewer port open; Admin's local `/api/admin/screens/ws` PiP never defeats `SEC-4`!
        if self.registry.active_viewer_port_subscribers() > 0 || self.has_pending_web_approval() {
            self.registry.record_web_activity();
            return None;
        }
        let last = opened_at.max(self.registry.last_web_activity());
        Some(std::time::SystemTime::now().duration_since(last).unwrap_or_default())
    }

    pub(super) fn viewer_remaining_idle_close(&self) -> Option<Duration> {
        let limit = self.registry.port_idle_close_secs();
        if limit == 0 {
            return None;
        }
        let idle = self.viewer_idle_duration()?;
        Some(Duration::from_secs(limit).saturating_sub(idle))
    }

    pub(super) fn wifi_remaining_idle_close(&self) -> Option<Duration> {
        let limit = self.registry.port_idle_close_secs();
        if limit == 0 {
            return None;
        }
        if self.has_pending_wifi_approval() {
            self.registry.record_wifi_activity();
            return None;
        }
        self.wifi_controller.remaining_idle_close(limit)
    }

    /// Reconcile the dedicated `0.0.0.0:<random_port>` Web Viewer listener with live runtime state:
    /// open while Web viewing is enabled (`max_web_viewers > 0` and a view passcode is set) and
    /// immediately closed when Web viewing is turned off or the server shuts down.
    pub(super) fn sync_viewer_listener(self: &Arc<Self>) {
        let _op_guard = self.viewer_listener_op_lock.lock().unwrap();
        let want_open = !self.stopping.load(Ordering::SeqCst)
            && !self.global_stop.load(Ordering::SeqCst)
            && !self.registry.is_low_power_web_paused()
            && ((self.registry.max_web_viewers() > 0 && self.view_token.lock().unwrap().is_some())
                || self.has_active_preview_access());

        if want_open {
            let already_open = self.viewer_listener.lock().unwrap().is_some();
            if already_open {
                return;
            }
            let (port_min, port_max) = self.registry.dynamic_port_range();
            let bind_addr = SocketAddr::from(([0, 0, 0, 0], port_min));
            let listener = match crate::netinfo::bind_tcp_listener_in_range(
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                port_min,
                port_max,
            ) {
                Ok(l) => l,
                Err(e) => {
                    crate::log_events::emit(
                        crate::log_events::LogEvent::WebViewerListenerBindFailed {
                            bind_addr: crate::log_events::Public(&bind_addr),
                            err: crate::log_events::Scrubbed(&e),
                        },
                    );
                    return;
                }
            };
            #[cfg(unix)]
            if let Err(e) = listener.set_nonblocking(true) {
                warn!("Failed to set dynamic Web Viewer listener nonblocking: {e}");
                return;
            }
            #[cfg(not(unix))]
            if let Err(e) = listener.set_nonblocking(false) {
                warn!("Failed to configure dynamic Web Viewer listener blocking mode: {e}");
                return;
            }
            let vaddr = match listener.local_addr() {
                Ok(a) => a,
                Err(e) => {
                    warn!("Failed to read dynamic Web Viewer local_addr: {e}");
                    return;
                }
            };
            let wake = match crate::transport::WakePipe::new() {
                Ok(w) => Arc::new(w),
                Err(e) => {
                    warn!("Failed to create dynamic Web Viewer wake pipe: {e}");
                    return;
                }
            };
            let local_stop = Arc::new(AtomicBool::new(false));
            let stop_a = local_stop.clone();
            let stop_g = self.global_stop.clone();
            let wake_loop = wake.clone();
            let st_loop = self.clone();
            let thread = match thread::Builder::new()
                .name("web-viewer-accept".to_string())
                .spawn(move || {
                    run_web_accept_loop(
                        listener,
                        wake_loop,
                        st_loop,
                        stop_a,
                        stop_g,
                        ListenerScope::Viewer,
                    );
                }) {
                Ok(t) => t,
                Err(e) => {
                    warn!("Failed to spawn dynamic Web Viewer accept thread: {e}");
                    return;
                }
            };
            *self.viewer_listener.lock().unwrap() = Some(ViewerListenerRuntime {
                addr: vaddr,
                opened_at: std::time::SystemTime::now(),
                stop: local_stop,
                wake,
                thread: Some(thread),
            });
            self.registry.record_web_activity();
            self.registry.notify_lifecycle_wakeup();
            info!(
                "Web extended-screen viewer listener opened on http://{vaddr}/view (0.0.0.0 random port)"
            );
            crate::debug_trace::record(
                "lifecycle",
                "web_viewer_listener_opened",
                serde_json::json!({ "addr": vaddr.to_string(), "port": vaddr.port() }),
            );
        } else {
            let old = self.viewer_listener.lock().unwrap().take();
            if let Some(mut rt) = old {
                let closed_addr = rt.addr;
                rt.stop.store(true, Ordering::SeqCst);
                rt.wake.wake();
                #[cfg(not(unix))]
                crate::transport::wake_blocking_listener_addr(closed_addr);
                self.cancel_pending_web_approvals(None);
                if let Some(t) = rt.thread.take() {
                    let _ = t.join();
                }
                self.registry.notify_lifecycle_wakeup();
                info!("Web extended-screen viewer listener closed ({closed_addr})");
                crate::debug_trace::record(
                    "lifecycle",
                    "web_viewer_listener_closed",
                    serde_json::json!({ "addr": closed_addr.to_string(), "port": closed_addr.port() }),
                );
            }
        }
    }

    /// When the dynamic random port range changes, seamlessly rebind any currently idle
    /// Web Viewer / iPad Wi-Fi listener whose active port falls outside `[min, max]`.
    /// Never disrupts active viewers or iPad sessions (those pick up the new range on next reopen).
    pub(super) fn rebind_idle_listeners_for_port_range(self: &Arc<Self>) {
        let (min_port, max_port) = self.registry.dynamic_port_range();
        let in_range = |p: u16| p >= min_port && p <= max_port;

        let rebind_viewer = {
            let _op = self.viewer_listener_op_lock.lock().unwrap();
            let should_bounce = self
                .viewer_listener
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|rt| !in_range(rt.addr.port()))
                && self.registry.list_web_viewers().is_empty()
                && !self.has_active_preview_access();
            if should_bounce {
                if let Some(mut rt) = self.viewer_listener.lock().unwrap().take() {
                    let _closed_addr = rt.addr;
                    rt.stop.store(true, Ordering::SeqCst);
                    rt.wake.wake();
                    #[cfg(not(unix))]
                    crate::transport::wake_blocking_listener_addr(_closed_addr);
                    if let Some(t) = rt.thread.take() {
                        let _ = t.join();
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if rebind_viewer {
            self.sync_viewer_listener();
        }

        let cfg = self.registry.config();
        let has_wifi_sessions = self
            .registry
            .list_sessions()
            .iter()
            .any(|s| s.transport == "wifi");
        if !has_wifi_sessions {
            if let Some((tel_addr, data_addr)) = self.wifi_controller.addrs() {
                let tel_bad = cfg.telemetry_port == 0 && !in_range(tel_addr.port());
                let data_bad = cfg.data_port == 0 && !in_range(data_addr.port());
                if tel_bad || data_bad {
                    self.wifi_controller.stop();
                    if let Err(e) = self.wifi_controller.start() {
                        warn!("Failed to rebind idle Wi-Fi listener into {min_port}-{max_port}: {e:#}");
                    }
                }
            }
        }
    }

    pub(super) fn cancel_pending_web_approvals(&self, fingerprint: Option<&str>) {
        let norm_fp = fingerprint.and_then(crate::trust::normalize_fingerprint);
        let to_wake: Vec<Arc<(Mutex<Option<ConfirmDecision>>, Condvar)>> = {
            let mut list = self.pending_approvals.lock().unwrap();
            let mut waking = Vec::new();
            list.retain(|slot| {
                let matches = slot.device.is_web
                    && match &norm_fp {
                        Some(fp) => slot.device.fingerprint.eq_ignore_ascii_case(fp),
                        None => true,
                    };
                if matches {
                    waking.push(slot.decision.clone());
                    false
                } else {
                    true
                }
            });
            waking
        };
        for pair in to_wake {
            let (lock, cvar) = &*pair;
            let mut guard = lock.lock().unwrap();
            if guard.is_none() {
                *guard = Some(ConfirmDecision::Deny);
                cvar.notify_all();
            }
        }
    }

    fn is_web_viewer_approved(&self, is_admin: bool, fingerprint: Option<&str>) -> bool {
        if !self.registry.is_web_require_approval() || is_admin {
            return true;
        }
        let Some(fp) = fingerprint.and_then(crate::trust::normalize_fingerprint) else {
            return false;
        };
        if self.registry.refresh_trusted_devices(Some(&fp)).0 {
            return true;
        }
        let now = unix_now_secs();
        let ttl = SESSION_TTL.as_secs();
        let mut map = self.web_once_approved.lock().unwrap();
        map.retain(|_, created| now.saturating_sub(*created) < ttl);
        map.contains_key(&fp)
    }

    pub(super) fn approve_web_viewer_once(&self, fingerprint: &str) {
        let Some(fp) = crate::trust::normalize_fingerprint(fingerprint) else {
            return;
        };
        let now = unix_now_secs();
        let ttl = SESSION_TTL.as_secs();
        let mut map = self.web_once_approved.lock().unwrap();
        map.retain(|_, created| now.saturating_sub(*created) < ttl);
        while map.len() >= MAX_ACTIVE_SESSIONS {
            if let Some(oldest) = map.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone()) {
                map.remove(&oldest);
            } else {
                break;
            }
        }
        map.insert(fp, now);
    }

    pub(super) fn grant_web_viewer_once_control(&self, fingerprint: &str) {
        const WEB_ONCE_CONTROL_TTL_SECS: u64 = 120;
        let Some(fp) = crate::trust::normalize_fingerprint(fingerprint) else {
            return;
        };
        let now = unix_now_secs();
        let mut map = self.web_once_control.lock().unwrap();
        map.retain(|_, created| now.saturating_sub(*created) <= WEB_ONCE_CONTROL_TTL_SECS);
        while map.len() >= MAX_ACTIVE_SESSIONS {
            if let Some(oldest) = map.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone()) {
                map.remove(&oldest);
            } else {
                break;
            }
        }
        map.insert(fp, now);
    }

    pub(super) fn consume_web_viewer_once_control(&self, fingerprint: &str) -> bool {
        const WEB_ONCE_CONTROL_TTL_SECS: u64 = 120;
        let Some(fp) = crate::trust::normalize_fingerprint(fingerprint) else {
            return false;
        };
        let now = unix_now_secs();
        let mut map = self.web_once_control.lock().unwrap();
        map.retain(|_, created| now.saturating_sub(*created) <= WEB_ONCE_CONTROL_TTL_SECS);
        map.remove(&fp).is_some()
    }

    fn revoke_web_viewer_once(&self, fingerprint: &str) {
        if let Some(fp) = crate::trust::normalize_fingerprint(fingerprint) {
            self.web_once_approved.lock().unwrap().remove(&fp);
            self.web_once_control.lock().unwrap().remove(&fp);
        }
    }

    pub(super) fn clear_web_once_approvals(&self) {
        self.web_once_approved.lock().unwrap().clear();
        self.web_once_control.lock().unwrap().clear();
    }

    pub(super) fn kick_unapproved_web_viewers(&self) -> usize {
        if !self.registry.is_web_require_approval() {
            return 0;
        }
        self.registry
            .kick_web_viewers_unless(|is_admin, fp| self.is_web_viewer_approved(is_admin, fp))
    }

    fn enqueue_pending_approval(&self, device: &PendingDevice) -> ConfirmDecision {
        self.enqueue_pending_approval_with_liveness(device, || {
            !device.is_web
                && device.session_id != 0
                && self
                    .registry
                    .is_session_peer_closed(&device.addr, device.session_id)
        })
    }

    /// Masked, HUD-safe snapshot of the head pending approval (never carries raw addresses).
    fn pending_approval_head_view(&self) -> Option<crate::session::PendingApprovalHeadView> {
        let list = self.pending_approvals.lock().unwrap();
        let slot = list.first()?;
        let kind = if slot.device.is_web {
            crate::session::PendingApprovalKind::WebViewer
        } else if slot.device.is_usb {
            crate::session::PendingApprovalKind::IpadUsb
        } else {
            crate::session::PendingApprovalKind::IpadWifi
        };
        let name = {
            let trimmed = slot.device.name.trim();
            if trimmed.is_empty() {
                "未知设备".to_string()
            } else {
                trimmed.to_string()
            }
        };
        Some(crate::session::PendingApprovalHeadView {
            kind,
            name,
            masked_addr: crate::session::mask_peer_addr_for_hud(&slot.device.addr),
        })
    }

    /// Resolve the head (oldest) pending approval with `decision`; returns `false` when the
    /// queue is empty or the slot raced away.
    fn resolve_head_pending_approval(&self, decision: ConfirmDecision) -> bool {
        let head_id = self
            .pending_approvals
            .lock()
            .unwrap()
            .first()
            .map(|s| s.id);
        match head_id {
            Some(id) => self.resolve_pending_approval(id, decision, false).unwrap_or(false),
            None => false,
        }
    }

    /// Re-render or clear the host main-display pending-approval HUD card after any queue
    /// mutation (enqueue / resolve / cancel / timeout-evict) so the card always matches the
    /// live queue and disappears immediately when nothing is pending.
    fn sync_pending_approval_hud(&self) {
        self.registry.refresh_pending_approval_hud();
    }

    /// Enqueue a pending connection approval and wait until the admin decides, the 60s timeout
    /// elapses, or `is_peer_closed()` reports that the waiting client has disconnected (evicts
    /// closed-tab zombie slots within <=250ms instead of lingering for 60s).
    pub(super) fn enqueue_pending_approval_with_liveness(
        &self,
        device: &PendingDevice,
        is_peer_closed: impl Fn() -> bool,
    ) -> ConfirmDecision {
        if self.stopping.load(Ordering::Acquire) || self.global_stop.load(Ordering::Acquire) {
            return ConfirmDecision::Deny;
        }
        let id = self.next_approval_id.fetch_add(1, Ordering::Relaxed);
        let pair = Arc::new((Mutex::new(None), Condvar::new()));
        let tty_prompted = std::io::stdin().is_terminal();
        // Supersede any stale pending slots for the same peer address & channel so retries or
        // rotating browser cookies from a single IP can never pile up zombies or exhaust all 8 slots.
        let mut superseded = Vec::new();
        let pending_count_before = {
            let mut list = self.pending_approvals.lock().unwrap();
            list.retain(|slot| {
                let same_peer = slot.device.addr == device.addr
                    && slot.device.is_web == device.is_web;
                if same_peer {
                    superseded.push((slot.id, slot.tty_prompted, slot.decision.clone()));
                    false
                } else {
                    true
                }
            });
            if list.len() >= MAX_PENDING_APPROVALS {
                warn!(
                    "[TRUST] Pending approval queue full ({MAX_PENDING_APPROVALS}); denying device from {}",
                    device.addr
                );
                return ConfirmDecision::Deny;
            }
            list.push(PendingApprovalSlot {
                id,
                device: device.clone(),
                created_at: Instant::now(),
                tty_prompted,
                decision: pair.clone(),
            });
            list.len()
        };
        let _ = pending_count_before;
        self.registry.notify_lifecycle_wakeup();
        for (old_id, old_tty, old_pair) in superseded {
            let (lock, cvar) = &*old_pair;
            let mut guard = lock.lock().unwrap();
            if guard.is_none() {
                *guard = Some(ConfirmDecision::Deny);
                cvar.notify_all();
                if old_tty {
                    println!("\n[TRUST] 审批 #{old_id} 已被新连接替换。");
                    let _ = std::io::stdout().flush();
                }
            }
        }
        self.sync_pending_approval_hud();
        info!(
            "[TRUST] Pending approval #{id} in Web Admin Console: name={:?}, addr={}, fp={}, uid={:?}",
            device.name,
            device.addr,
            device.fingerprint,
            device.uid
        );
        crate::debug_trace::record(
            "auth",
            "pending_enqueued",
            serde_json::json!({
                "approval_id": id,
                "is_usb": device.is_usb,
                "is_web": device.is_web,
                "fingerprint": device.fingerprint,
            }),
        );
        if tty_prompted {
            print!(
                "\n[TRUST] 待审批连接 #{id}: {:?} ({}) | {} | addr={} | fp={}\n  可在网页管理后台点击审批，或直接在此输入 [y=允许并信任 / o=仅本次 / n=拒绝] 后回车: ",
                device.name,
                device.model,
                if device.is_web { "Web" } else if device.is_usb { "USB" } else { "Wi-Fi" },
                device.addr,
                device.fingerprint
            );
            let _ = std::io::stdout().flush();
        }

        let started = Instant::now();
        let (lock, cvar) = &*pair;
        let mut guard = lock.lock().unwrap();
        let mut peer_gone = false;
        while guard.is_none() {
            let elapsed = started.elapsed();
            if elapsed >= PENDING_APPROVAL_TIMEOUT {
                break;
            }
            if self.stopping.load(Ordering::Acquire)
                || self.global_stop.load(Ordering::Acquire)
                || is_peer_closed()
            {
                peer_gone = true;
                break;
            }
            let wait = (PENDING_APPROVAL_TIMEOUT - elapsed).min(Duration::from_millis(250));
            let (g, _) = cvar.wait_timeout(guard, wait).unwrap();
            guard = g;
        }
        let timed_out = guard.is_none() && !peer_gone;
        let decision = guard.unwrap_or(ConfirmDecision::Deny);

        {
            let mut list = self.pending_approvals.lock().unwrap();
            list.retain(|slot| slot.id != id);
        }
        self.sync_pending_approval_hud();
        if timed_out {
            warn!(
                "[TRUST] Pending approval #{id} timed out after {}s — denying {}",
                PENDING_APPROVAL_TIMEOUT.as_secs(),
                device.addr
            );
            if tty_prompted {
                println!(
                    "\n[TRUST] 审批 #{id} 已超时（{}s），自动拒绝（{}）。",
                    PENDING_APPROVAL_TIMEOUT.as_secs(),
                    device.name
                );
                let _ = std::io::stdout().flush();
            }
        } else if peer_gone {
            info!(
                "[TRUST] Pending approval #{id} cancelled: client disconnected ({})",
                device.addr
            );
        }
        crate::debug_trace::record(
            "auth",
            "pending_resolved",
            serde_json::json!({
                "approval_id": id,
                "decision": format!("{decision:?}"),
                "timed_out": timed_out,
                "peer_gone": peer_gone,
                "wait_ms": started.elapsed().as_millis() as u64,
            }),
        );
        decision
    }

    fn cancel_pending_approvals(&self, session_id: Option<u64>, addr: Option<&str>) {
        let mut to_cancel = Vec::new();
        {
            let mut list = self.pending_approvals.lock().unwrap();
            list.retain(|slot| {
                let matches = match (session_id, addr) {
                    (Some(sid), _) => slot.device.session_id == sid,
                    (None, Some(a)) => slot.device.addr == a,
                    (None, None) => true,
                };
                if matches {
                    to_cancel.push((
                        slot.id,
                        slot.device.name.clone(),
                        slot.tty_prompted,
                        slot.decision.clone(),
                    ));
                    false
                } else {
                    true
                }
            });
        }
        self.sync_pending_approval_hud();
        for (id, name, tty_prompted, pair) in to_cancel {
            let (lock, cvar) = &*pair;
            let mut guard = lock.lock().unwrap();
            if guard.is_none() {
                *guard = Some(ConfirmDecision::Deny);
                cvar.notify_all();
                if tty_prompted {
                    println!("\n[TRUST] 审批 #{id} 已取消（{name}）。");
                    let _ = std::io::stdout().flush();
                }
            }
        }
    }

    fn list_pending_approvals(&self) -> Vec<PendingApprovalView> {
        let list = self.pending_approvals.lock().unwrap();
        list.iter()
            .map(|s| PendingApprovalView {
                id: s.id,
                addr: s.device.addr.clone(),
                fingerprint: s.device.fingerprint.clone(),
                uid: s.device.uid.clone(),
                name: s.device.name.clone(),
                model: s.device.model.clone(),
                is_usb: s.device.is_usb,
                is_web: s.device.is_web,
                waiting_secs: s.created_at.elapsed().as_secs(),
            })
            .collect()
    }

    fn resolve_pending_approval(
        &self,
        id: u64,
        decision: ConfirmDecision,
        from_web: bool,
    ) -> Result<bool, &'static str> {
        // Atomically remove the slot BEFORE notifying so immediate UI refreshes never see stale
        // entries and rapid double-clicks / double TTY inputs cannot resolve the same slot twice.
        let removed_opt = {
            let mut list = self.pending_approvals.lock().unwrap();
            list.iter()
                .position(|s| s.id == id)
                .map(|idx| list.remove(idx))
        };
        if let Some(slot) = removed_opt {
            let (lock, cvar) = &*slot.decision;
            let mut guard = lock.lock().unwrap();
            *guard = Some(decision);
            cvar.notify_all();
            drop(guard);
            self.sync_pending_approval_hud();
            if slot.tty_prompted {
                let label = decision_label_zh(decision);
                if from_web {
                    // Break the waiting prompt line in terminal so Web and CLI stay visually synchronized.
                    println!(
                        "\n[TRUST] 审批 #{} 已在网页端处理：{}（{}）。",
                        slot.id, label, slot.device.name
                    );
                } else {
                    println!(
                        "[TRUST] 审批 #{} 已在终端处理：{}（{}）。",
                        slot.id, label, slot.device.name
                    );
                }
                let _ = std::io::stdout().flush();
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Handle to the running Web control & viewer server.
pub struct WebServerHandle {
    pub addr: SocketAddr,
    pub admin_token: Option<String>,
    pub admin_token_generated: bool,
    state: Arc<WebState>,
    stop: Arc<AtomicBool>,
    wake: Arc<crate::transport::WakePipe>,
    thread: Option<thread::JoinHandle<()>>,
    idle_thread: Option<thread::JoinHandle<()>>,
}

impl WebServerHandle {
    pub fn set_wifi_addrs(&self, telemetry_addr: SocketAddr, data_addr: SocketAddr) {
        *self.state.wifi_addrs.lock().unwrap() = Some((telemetry_addr, data_addr));
    }

    /// Shared runtime controller for dynamically starting/stopping the iPad Wi-Fi listener.
    pub fn wifi_controller(&self) -> Arc<crate::transport::wifi::WifiServerController> {
        self.state.wifi_controller.clone()
    }

    /// Live `0.0.0.0:<random_port>` address of the dedicated Web Viewer listener, or `None` when closed.
    pub fn viewer_addr(&self) -> Option<SocketAddr> {
        self.state.viewer_addr()
    }

    /// Active TLS/HTTPS status (`enabled`, `mode`, optional Tailscale `dns_name`).
    pub fn tls_status(&self) -> tls::TlsStatusInfo {
        self.state.tls_status()
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.state.registry.notify_lifecycle_wakeup();
        // 1) Wake & join Admin accept thread FIRST so no new Admin HTTP settings requests can
        //    re-open Wi-Fi or Viewer listeners after we stop them.
        self.wake.wake();
        #[cfg(not(unix))]
        crate::transport::wake_blocking_listener_addr(self.addr);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.idle_thread.take() {
            let _ = t.join();
        }
        // 2) Close Viewer & Wi-Fi listeners and abort any in-flight approvals / Web viewers.
        self.state.sync_cluster_discovery();
        self.state.sync_viewer_listener();
        self.state.wifi_controller.stop();
        self.state.cancel_pending_approvals(None, None);
        self.state.registry.kick_all_web_viewers();
    }
}

impl Drop for WebServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Start the Web Admin Console & Extended-Screen Viewer server.
pub fn start_web_server(
    bind_addr: &str,
    admin_token_opt: Option<String>,
    view_token_opt: Option<String>,
    registry: Arc<SessionRegistry>,
    logs: LogBuffer,
    global_stop: Arc<AtomicBool>,
) -> Result<WebServerHandle> {
    start_web_server_with_listener(
        bind_addr,
        admin_token_opt,
        view_token_opt,
        registry,
        logs,
        global_stop,
        None,
    )
}

/// Start the Web Admin Console & Extended-Screen Viewer server, optionally adopting a
/// pre-bound OS socket-activated listener (`launchd` / `systemd`).
pub fn start_web_server_with_listener(
    bind_addr: &str,
    admin_token_opt: Option<String>,
    view_token_opt: Option<String>,
    registry: Arc<SessionRegistry>,
    logs: LogBuffer,
    global_stop: Arc<AtomicBool>,
    prebound_listener: Option<TcpListener>,
) -> Result<WebServerHandle> {
    start_web_server_with_options(
        bind_addr,
        admin_token_opt,
        view_token_opt,
        registry,
        logs,
        global_stop,
        prebound_listener,
        None,
    )
}

fn bind_host_from_addr(bind_addr: &str) -> &str {
    let trimmed = bind_addr.trim();
    match trimmed.rsplit_once(':') {
        Some((h, _)) => h.trim_matches(|c| c == '[' || c == ']'),
        None => trimmed,
    }
}

fn is_transient_bind_not_ready(bind_addr: &str, err: &anyhow::Error) -> bool {
    let host = bind_host_from_addr(bind_addr);
    if crate::daemon::is_static_socket_activation_host(host) {
        return false;
    }
    if err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::AddrNotAvailable)
    }) {
        return true;
    }
    // Dynamic VPN/Tailscale interface names (e.g. `utun4:8787`, `tailscale0:8787`) may not exist
    // yet for several seconds after OS boot/login.
    host.parse::<std::net::IpAddr>().is_err()
        && err
            .chain()
            .all(|cause| cause.downcast_ref::<std::io::Error>().is_none())
}

fn bind_web_admin_with_retry<T, F>(
    bind_addr: &str,
    global_stop: &AtomicBool,
    retry_budget: Duration,
    retry_interval: Duration,
    mut try_bind: F,
) -> Result<T>
where
    F: FnMut() -> Result<T>,
{
    let start = Instant::now();
    let mut attempts = 0u32;
    loop {
        match try_bind() {
            Ok(v) => {
                if attempts > 0 {
                    info!(
                        "Web admin listener bound to {bind_addr} after {attempts} startup retries ({:.1}s)",
                        start.elapsed().as_secs_f32()
                    );
                }
                return Ok(v);
            }
            Err(err) => {
                let elapsed = start.elapsed();
                if !is_transient_bind_not_ready(bind_addr, &err)
                    || elapsed >= retry_budget
                    || global_stop.load(Ordering::SeqCst)
                {
                    return Err(err);
                }
                if attempts == 0 {
                    warn!(
                        "Web admin bind address {bind_addr} not ready yet ({err:#}); waiting up to {}s for VPN/network interface...",
                        retry_budget.as_secs()
                    );
                }
                attempts += 1;
                let remaining = retry_budget.saturating_sub(elapsed);
                let sleep_for = retry_interval.min(remaining);
                let mut slept = Duration::ZERO;
                while slept < sleep_for && !global_stop.load(Ordering::SeqCst) {
                    let step = Duration::from_millis(100).min(sleep_for.saturating_sub(slept));
                    thread::sleep(step);
                    slept += step;
                }
            }
        }
    }
}

fn bind_web_admin_listener(
    bind_addr: &str,
    prebound_listener: Option<TcpListener>,
    global_stop: &AtomicBool,
) -> Result<(TcpListener, SocketAddr)> {
    let listener = match prebound_listener {
        Some(l) => l,
        None => bind_web_admin_with_retry(
            bind_addr,
            global_stop,
            Duration::from_secs(30),
            Duration::from_secs(1),
            || {
                let resolved_bind = crate::netinfo::resolve_bind_socket_addr(bind_addr, None)
                    .with_context(|| format!("failed to resolve Web bind address {bind_addr:?}"))?;
                TcpListener::bind(resolved_bind).with_context(|| {
                    format!(
                        "failed to bind Web control server on {resolved_bind} (from {bind_addr:?})"
                    )
                })
            },
        )?,
    };
    #[cfg(unix)]
    listener.set_nonblocking(true)?;
    #[cfg(not(unix))]
    listener.set_nonblocking(false)?;
    let addr = listener.local_addr()?;
    Ok((listener, addr))
}

fn resolve_startup_tokens(
    addr: SocketAddr,
    admin_token_opt: Option<String>,
    view_token_opt: Option<String>,
) -> (Option<String>, bool, Option<String>) {
    let (admin_token, admin_token_generated) = match admin_token_opt
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(t) => (Some(t), false),
        None if addr.ip().is_loopback() => (None, false),
        None => (Some(generate_random_hex(16)), true),
    };
    let view_token = view_token_opt
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    (admin_token, admin_token_generated, view_token)
}

fn handle_power_wifi_toggle(st: &WebState, open: bool) -> bool {
    if open {
        if st.stopping.load(Ordering::Acquire) || st.global_stop.load(Ordering::Acquire) {
            return false;
        }
        if st.wifi_controller.is_running() {
            return false;
        }
        match st.wifi_controller.start() {
            Ok(_) => true,
            Err(e) => {
                warn!("Power policy failed to reopen iPad Wi-Fi listener: {e:#}");
                false
            }
        }
    } else if st.wifi_controller.is_running() {
        st.wifi_controller.stop()
    } else {
        false
    }
}

fn handle_hotkey_wifi_port_toggle(st: &WebState) -> std::result::Result<Option<u16>, String> {
    if st.wifi_controller.is_running() {
        st.wifi_controller.stop();
        return Ok(None);
    }
    if st.stopping.load(Ordering::Acquire) || st.global_stop.load(Ordering::Acquire) {
        return Err("服务正在关闭，无法开启 iPad 无线端口".to_string());
    }
    st.wifi_controller
        .start()
        .map(|(tel_addr, _)| Some(tel_addr.port()))
        .map_err(|e| format!("开启 iPad 无线端口失败: {e:#}"))
}

fn handle_power_web_toggle(st: &Arc<WebState>, open: bool) -> bool {
    if open {
        if st.stopping.load(Ordering::Acquire)
            || st.global_stop.load(Ordering::Acquire)
            || st.registry.is_low_power_web_paused()
        {
            return false;
        }
        if st.viewer_addr().is_some() && st.registry.max_web_viewers() > 0 {
            return false;
        }
        if st.view_token.lock().unwrap().is_none() {
            st.set_view_token(Some(generate_random_hex(8)));
        }
        st.registry.auto_open_web_viewers_runtime();
        st.sync_viewer_listener();
        st.viewer_addr().is_some()
    } else {
        let was_open = st.viewer_addr().is_some() || st.registry.max_web_viewers() > 0;
        if !was_open {
            return false;
        }
        st.registry.set_max_web_viewers_runtime(0);
        st.sync_viewer_listener();
        true
    }
}

fn handle_quick_open_web_qr(
    st: &Arc<WebState>,
) -> std::result::Result<crate::session::QuickWebQrInfo, String> {
    if st.stopping.load(Ordering::Acquire) || st.global_stop.load(Ordering::Acquire) {
        return Err("服务正在停止".to_string());
    }
    let mut exited_low_power = false;
    if st.registry.is_low_power_web_paused() {
        st.registry.set_low_power(false);
        exited_low_power = true;
        info!("Quick Web QR hotkey exited Low-Power Mode to open Web sharing");
    }
    let was_open = st.viewer_addr().is_some()
        && st.registry.max_web_viewers() > 0
        && st.view_token.lock().unwrap().is_some();
    let token = {
        let existing = st.view_token.lock().unwrap().clone();
        if let Some(tok) = existing {
            tok
        } else {
            let tok = generate_random_hex(8);
            st.set_view_token(Some(tok.clone()));
            tok
        }
    };
    if st.registry.max_web_viewers() == 0 {
        st.registry.auto_open_web_viewers_runtime();
    }
    st.sync_viewer_listener();
    let Some(viewer_addr) = st.viewer_addr() else {
        return Err("网页副屏端口未能开启，请检查动态端口范围或服务日志".to_string());
    };
    let lan_ips = st.cached_lan_ipv4s();
    let wifi_addrs = st.effective_wifi_addrs();
    let mut conn = crate::netinfo::HostConnectionInfo::build_with_viewer(
        lan_ips,
        wifi_addrs.map(|(t, _)| t.ip()),
        wifi_addrs.map(|(t, d)| (t.port(), d.port())),
        Some(st.web_addr),
        Some(viewer_addr),
    );
    let tls_status = st.tls_status();
    conn.apply_tls(
        tls_status.enabled,
        tls_status.dns_name.as_deref(),
        st.registry.is_tls_allow_http(),
        Some(st.web_addr.port()),
        Some(viewer_addr.port()),
    );
    let display_url = conn
        .lan_preferred_web_viewer_url()
        .map(str::to_string)
        .unwrap_or_else(|| format!("http://127.0.0.1:{}/view", viewer_addr.port()));
    let encoded = crate::web::http::percent_encode_query_val(&token);
    let qr_url = format!("{display_url}#token={encoded}");
    Ok(crate::session::QuickWebQrInfo {
        qr_url,
        display_url,
        token,
        opened_now: !was_open,
        exited_low_power,
    })
}

/// Wire Web Admin approval queue, cancellation hook & dynamic Viewer listener lifecycle hooks into
/// `SessionRegistry` using `Weak` references so `SessionRegistry <-> WebState` never forms an Arc cycle.
fn wire_registry_callbacks(registry: &Arc<SessionRegistry>, state: &Arc<WebState>) {
    let st_ban_weak = Arc::downgrade(state);
    registry.set_banned_ip_count_provider(Some(Arc::new(move || {
        st_ban_weak
            .upgrade()
            .map(|st| st.active_banned_ip_count())
            .unwrap_or(0)
    })));
    let st_weak = Arc::downgrade(state);
    registry.set_confirm_handler(Arc::new(move |dev| {
        st_weak
            .upgrade()
            .map(|st| st.enqueue_pending_approval(dev))
            .unwrap_or(ConfirmDecision::Deny)
    }));
    let st_cancel_weak = Arc::downgrade(state);
    registry.set_cancel_pending_handler(Arc::new(move |sid, addr| {
        if let Some(st) = st_cancel_weak.upgrade() {
            st.cancel_pending_approvals(sid, addr);
        }
    }));
    let st_viewer_weak = Arc::downgrade(state);
    registry.set_web_viewer_limit_handler(Arc::new(move |max_viewers| {
        if let Some(st) = st_viewer_weak.upgrade() {
            if max_viewers == 0 {
                st.clear_preview_access();
            }
            st.sync_viewer_listener();
        }
    }));
    let st_close_web_weak = Arc::downgrade(state);
    registry.set_close_web_sharing_handler(Arc::new(move || {
        if let Some(st) = st_close_web_weak.upgrade() {
            let was_open = st.view_token.lock().unwrap().is_some() || st.viewer_addr().is_some();
            st.set_view_token(None);
            was_open
        } else {
            false
        }
    }));
    let st_pwr_wifi_weak = Arc::downgrade(state);
    registry.set_power_wifi_toggle_handler(Arc::new(move |open| {
        st_pwr_wifi_weak
            .upgrade()
            .is_some_and(|st| handle_power_wifi_toggle(&st, open))
    }));
    let st_hk_wifi_weak = Arc::downgrade(state);
    registry.set_wifi_port_toggle_handler(Arc::new(move || {
        st_hk_wifi_weak
            .upgrade()
            .ok_or_else(|| "网页控制服务未启动".to_string())
            .and_then(|st| handle_hotkey_wifi_port_toggle(&st))
    }));
    let st_pwr_web_weak = Arc::downgrade(state);
    registry.set_power_web_toggle_handler(Arc::new(move |open| {
        st_pwr_web_weak
            .upgrade()
            .is_some_and(|st| handle_power_web_toggle(&st, open))
    }));
    let st_qr_web_weak = Arc::downgrade(state);
    registry.set_quick_open_web_qr_handler(Arc::new(move || {
        st_qr_web_weak
            .upgrade()
            .ok_or_else(|| "网页控制服务未启动".to_string())
            .and_then(|st| handle_quick_open_web_qr(&st))
    }));
    // Bridge the pending approval queue into `SessionRegistry` via weak hooks so global-hotkey
    // dispatch (approve-once / deny) and the main-display HUD card can inspect & resolve the
    // head request without any `SessionRegistry <-> WebState` ownership cycle.
    let st_head_weak = Arc::downgrade(state);
    registry.set_pending_approval_head_provider(Some(Arc::new(move || {
        st_head_weak.upgrade().and_then(|st| st.pending_approval_head_view())
    })));
    let st_head_resolve_weak = Arc::downgrade(state);
    registry.set_pending_approval_head_resolver(Some(Arc::new(move |decision| {
        st_head_resolve_weak
            .upgrade()
            .is_some_and(|st| st.resolve_head_pending_approval(decision))
    })));
}

/// Allow interactive terminal input (y/o/n + Enter) to resolve pending Web approvals
/// simultaneously so users watching the terminal can approve without switching to the browser.
fn spawn_tty_approval_thread(state: &Arc<WebState>, global_stop: &Arc<AtomicBool>) {
    if !std::io::stdin().is_terminal() {
        return;
    }
    let st_tty = state.clone();
    let stop_tty = global_stop.clone();
    let _ = thread::Builder::new()
        .name("web-tty-approval".to_string())
        .spawn(move || {
            let stdin = std::io::stdin();
            let mut line = String::new();
            while !stop_tty.load(Ordering::SeqCst) {
                line.clear();
                match stdin.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        let decision = match line.trim().to_ascii_lowercase().as_str() {
                            "y" | "yes" => Some(ConfirmDecision::AllowAndTrust),
                            "o" | "once" => Some(ConfirmDecision::AllowOnce),
                            "n" | "no" | "d" | "deny" => Some(ConfirmDecision::Deny),
                            _ => None,
                        };
                        let Some(dec) = decision else {
                            continue;
                        };
                        let latest_id = {
                            let list = st_tty.pending_approvals.lock().unwrap();
                            list.last().map(|s| s.id)
                        };
                        if let Some(id) = latest_id {
                            match st_tty.resolve_pending_approval(id, dec, false) {
                                Ok(true) => {
                                    info!(
                                        "[TRUST] Terminal resolved pending approval #{id} => {dec:?}"
                                    );
                                }
                                Err(msg) => {
                                    println!("[TRUST] {msg}");
                                    let _ = std::io::stdout().flush();
                                    warn!("[TRUST] {msg}");
                                }
                                Ok(false) => {}
                            }
                        } else {
                            println!("[TRUST] 当前没有待审批的连接（可能已在网页端处理）。");
                            let _ = std::io::stdout().flush();
                        }
                    }
                    Err(_) => break,
                }
            }
        });
}

fn spawn_admin_accept_thread(
    listener: TcpListener,
    state: &Arc<WebState>,
    local_stop: &Arc<AtomicBool>,
    global_stop: &Arc<AtomicBool>,
) -> Result<(Arc<crate::transport::WakePipe>, thread::JoinHandle<()>)> {
    let wake = Arc::new(
        crate::transport::WakePipe::new().context("failed to create Web accept wake pipe")?,
    );
    let stop_a = local_stop.clone();
    let stop_g = global_stop.clone();
    let wake_loop = wake.clone();
    let st_loop = state.clone();
    let thread = thread::spawn(move || {
        run_web_accept_loop(
            listener,
            wake_loop,
            st_loop,
            stop_a,
            stop_g,
            ListenerScope::Admin,
        );
    });
    Ok((wake, thread))
}

fn merge_min_wait(next_wait: &mut Option<Duration>, candidate: Duration) {
    *next_wait = Some(next_wait.map_or(candidate, |cur| cur.min(candidate)));
}

fn run_watchdog_maintenance_tick(
    st_watch: &Arc<WebState>,
    last_trust_refresh: &mut Instant,
) -> Option<Duration> {
    let mut next_wait: Option<Duration> = None;
    let cleanup_mins = st_watch.registry.trust_cleanup_mins();
    if cleanup_mins > 0 && st_watch.registry.trust_ttl_hours() > 0 {
        let cleanup_interval = Duration::from_secs(cleanup_mins.saturating_mul(60));
        let elapsed = last_trust_refresh.elapsed();
        if elapsed >= cleanup_interval {
            let _ = st_watch.registry.refresh_trusted_devices(None);
            *last_trust_refresh = Instant::now();
            merge_min_wait(&mut next_wait, cleanup_interval);
        } else {
            merge_min_wait(&mut next_wait, cleanup_interval.saturating_sub(elapsed));
        }
    }
    let (_has_preview, preview_reap_wait) = st_watch.prune_and_next_preview_reap();
    if let Some(rem) = preview_reap_wait {
        merge_min_wait(&mut next_wait, rem.max(Duration::from_millis(250)));
    }
    // Always reconcile the ephemeral Viewer listener after pruning expired tickets /
    // detached preview sessions, even when `port_idle_close_secs == 0` (`SEC-4`).
    st_watch.sync_viewer_listener();
    // Evaluate AC / Battery power-source automation (edge-triggered on plug/unplug).
    let pwr_cfg = st_watch.registry.power_policy();
    if pwr_cfg.enabled && pwr_cfg.has_any_action() {
        st_watch.registry.tick_power_policy();
        let pwr_wait = if st_watch.registry.is_power_events_active() {
            Duration::from_secs(60)
        } else {
            Duration::from_secs(2)
        };
        merge_min_wait(&mut next_wait, pwr_wait);
    }
    next_wait
}

fn check_idle_port_closures(st_watch: &Arc<WebState>, limit: u64, next_wait: &mut Option<Duration>) {
    let limit_dur = Duration::from_secs(limit);
    if let Some(v_idle) = st_watch.viewer_idle_duration() {
        if v_idle >= limit_dur {
            info!(
                "Web extended-screen viewer port idle for {}s (limit={}s) — auto-closing.",
                v_idle.as_secs(),
                limit
            );
            st_watch.registry.set_max_web_viewers_runtime(0);
            st_watch.sync_viewer_listener();
        } else {
            merge_min_wait(next_wait, limit_dur.saturating_sub(v_idle));
        }
    }
    if !st_watch.has_pending_wifi_approval() {
        if let Some(w_idle) = st_watch.wifi_controller.idle_duration() {
            if w_idle >= limit_dur {
                info!(
                    "iPad Wi-Fi port idle for {}s (limit={}s) — auto-closing.",
                    w_idle.as_secs(),
                    limit
                );
                st_watch.wifi_controller.stop();
            } else {
                merge_min_wait(next_wait, limit_dur.saturating_sub(w_idle));
            }
        }
    }
}

fn spawn_port_idle_watchdog(
    st_watch: Arc<WebState>,
    stop_wa: Arc<AtomicBool>,
    stop_wg: Arc<AtomicBool>,
) -> Option<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("web-port-idle-watchdog".to_string())
        .spawn(move || {
            let mut last_trust_refresh = Instant::now();
            while !stop_wa.load(Ordering::SeqCst) && !stop_wg.load(Ordering::SeqCst) {
                let seq = st_watch.registry.lifecycle_seq();
                let limit = st_watch.registry.port_idle_close_secs();
                let mut next_wait = run_watchdog_maintenance_tick(&st_watch, &mut last_trust_refresh);
                if limit > 0 {
                    check_idle_port_closures(&st_watch, limit, &mut next_wait);
                }
                st_watch
                    .registry
                    .wait_lifecycle_since(seq, &stop_wa, &stop_wg, next_wait);
            }
        })
        .ok()
}

/// Start the Web Admin Console & Extended-Screen Viewer server with optional TLS (`rustls` / Tailscale cert).
#[allow(clippy::too_many_arguments)]
pub fn start_web_server_with_options(
    bind_addr: &str,
    admin_token_opt: Option<String>,
    view_token_opt: Option<String>,
    registry: Arc<SessionRegistry>,
    logs: LogBuffer,
    global_stop: Arc<AtomicBool>,
    prebound_listener: Option<TcpListener>,
    tls_runtime: Option<tls::TlsRuntime>,
) -> Result<WebServerHandle> {
    let (listener, addr) = bind_web_admin_listener(bind_addr, prebound_listener, &global_stop)?;
    let (admin_token, admin_token_generated, view_token) =
        resolve_startup_tokens(addr, admin_token_opt, view_token_opt);

    let local_stop = Arc::new(AtomicBool::new(false));
    let wifi_controller = Arc::new(crate::transport::wifi::WifiServerController::new(
        registry.config().clone(),
        registry.backend(),
        registry.clone(),
        global_stop.clone(),
    ));
    let auth_store = auth_store::PersistentAuthStore::load_or_create(
        auth_store::auth_key_path_for(registry.config_path()),
        unix_now_secs(),
    );
    let state = Arc::new(WebState {
        registry: registry.clone(),
        logs,
        started_at: Instant::now(),
        web_addr: addr,
        stopping: local_stop.clone(),
        global_stop: global_stop.clone(),
        viewer_listener_op_lock: Mutex::new(()),
        viewer_listener: Mutex::new(None),
        wifi_controller,
        wifi_addrs: Mutex::new(None),
        admin_token: admin_token.clone(),
        admin_token_explicit: admin_token.is_some() && !admin_token_generated,
        view_token: Mutex::new(view_token),
        view_token_gen: AtomicU64::new(1),
        auth_store: Mutex::new(auth_store),
        login_challenges: Mutex::new(Default::default()),
        login_key_cache: Mutex::new(Default::default()),
        viewer_sessions: Mutex::new(HashMap::new()),
        preview_tickets: Mutex::new(HashMap::new()),
        preview_sessions: Mutex::new(HashMap::new()),
        web_once_approved: Mutex::new(HashMap::new()),
        web_once_control: Mutex::new(HashMap::new()),
        login_failures: Mutex::new(HashMap::new()),
        debug_event_rates: Mutex::new(HashMap::new()),
        per_ip_conns: Mutex::new(HashMap::new()),
        lan_ip_cache: Mutex::new(None),
        qr_svg_cache: Mutex::new(HashMap::new()),
        lock_refresh_in_flight: Arc::new(AtomicBool::new(false)),
        next_approval_id: AtomicU64::new(1),
        pending_approvals: Mutex::new(Vec::new()),
        active_conns: AtomicUsize::new(0),
        mux_cache: Arc::new(SharedWebMuxer::new()),
        p2p: Arc::new(P2pRelayHub::new(registry.is_p2p_relay_enabled())),
        tls: tls_runtime,
        system_op: Mutex::new(SystemOpSnapshot::initial()),
        active_admin_sse: AtomicUsize::new(0),
        cluster_discovery: Mutex::new(None),
    });

    wire_registry_callbacks(&registry, &state);
    // Open the dedicated 0.0.0.0 random-port Web Viewer listener immediately if startup already
    // enables Web viewing (`max_web_viewers > 0` and a view passcode is configured).
    state.sync_viewer_listener();
    state.sync_cluster_discovery();
    spawn_tty_approval_thread(&state, &global_stop);
    let (wake, thread) = spawn_admin_accept_thread(listener, &state, &local_stop, &global_stop)?;
    let idle_thread =
        spawn_port_idle_watchdog(state.clone(), local_stop.clone(), global_stop.clone());

    Ok(WebServerHandle {
        addr,
        admin_token,
        admin_token_generated,
        state,
        stop: local_stop,
        wake,
        thread: Some(thread),
        idle_thread,
    })
}

fn run_web_accept_loop(
    listener: TcpListener,
    wake_loop: Arc<crate::transport::WakePipe>,
    st_loop: Arc<WebState>,
    stop_a: Arc<AtomicBool>,
    stop_g: Arc<AtomicBool>,
    scope: ListenerScope,
) {
    while !stop_a.load(Ordering::SeqCst) && !stop_g.load(Ordering::SeqCst) {
        match crate::transport::accept_interruptible(&listener, &wake_loop) {
            Ok(Some((stream, peer))) => {
                let cur = st_loop.active_conns.fetch_add(1, Ordering::AcqRel);
                if cur >= MAX_WEB_CONNECTIONS {
                    st_loop.active_conns.fetch_sub(1, Ordering::AcqRel);
                    warn!("Web server max connection limit ({MAX_WEB_CONNECTIONS}) reached; rejecting {peer}");
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let peer_ip = canonical_peer_ip(peer.ip());
                let ip_allowed = {
                    let mut ip_map = st_loop.per_ip_conns.lock().unwrap();
                    let count = ip_map.entry(peer_ip).or_insert(0);
                    if *count >= MAX_WEB_CONNS_PER_IP {
                        false
                    } else {
                        *count += 1;
                        true
                    }
                };
                if !ip_allowed {
                    st_loop.active_conns.fetch_sub(1, Ordering::AcqRel);
                    warn!("Web server per-IP connection limit ({MAX_WEB_CONNS_PER_IP}) reached for {peer}");
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                crate::transport::enable_tcp_keepalive(&stream);
                let st_c = st_loop.clone();
                let stop_c = stop_a.clone();
                let stop_gc = stop_g.clone();
                thread::spawn(move || {
                    struct ConnGuard(Arc<WebState>, IpAddr);
                    impl Drop for ConnGuard {
                        fn drop(&mut self) {
                            self.0.active_conns.fetch_sub(1, Ordering::AcqRel);
                            if let Ok(mut ip_map) = self.0.per_ip_conns.lock() {
                                if let Some(c) = ip_map.get_mut(&self.1) {
                                    *c = c.saturating_sub(1);
                                    if *c == 0 {
                                        ip_map.remove(&self.1);
                                    }
                                }
                            }
                        }
                    }
                    let _guard = ConnGuard(st_c.clone(), peer_ip);
                    let tls_cfg = st_c.tls_server_config().cloned();
                    match tls::WebStream::accept(
                        stream,
                        tls_cfg.as_ref(),
                        Instant::now() + HTTP_REQUEST_DEADLINE,
                    ) {
                        Ok(tls::AcceptOutcome::Ready(web_stream)) => {
                            if let Err(e) =
                                handle_connection(web_stream, peer, st_c, stop_c, stop_gc, scope)
                            {
                                debug!("[web {peer}] connection ended: {e:#}");
                            }
                        }
                        Ok(tls::AcceptOutcome::PlainHttpOnHttpsPort(raw_tcp)) => {
                            // Route plain HTTP on a TLS listener into `handle_connection`, which applies
                            // scope- and policy-aware HTTPS redirect (301/302) or dual-mode HTTP/WS fallback.
                            if let Err(e) = handle_connection(
                                tls::WebStream::Plain(raw_tcp),
                                peer,
                                st_c,
                                stop_c,
                                stop_gc,
                                scope,
                            ) {
                                debug!("[web {peer}] plain HTTP on TLS port ended: {e:#}");
                            }
                        }
                        Err(e) => {
                            debug!("[web {peer}] TLS accept failed: {e:#}");
                        }
                    }
                });
            }
            Ok(None) => break,
            Err(e) => {
                warn!("Web accept error ({scope:?}): {e}");
                if wake_loop.wait_timeout(Duration::from_millis(100))
                    == crate::transport::PollOutcome::Woken
                {
                    break;
                }
            }
        }
    }
}


#[cfg(test)]
mod tests {
    use super::http::{compute_ws_accept, ct_eq};

    #[test]
    fn rfc6455_websocket_accept_vector() {
        // Official RFC 6455 Section 4.2.2 test vector
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(ct_eq("secret-token-123", "secret-token-123"));
        assert!(!ct_eq("secret-token-123", "secret-token-124"));
        assert!(!ct_eq("short", "longer"));
    }

    #[test]
    fn session_cookies_and_once_approvals_expire_after_ttl() {
        use super::*;
        use clap::Parser;
        let mut cfg = crate::config::AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        cfg.web_require_approval = true;
        let reg = Arc::new(SessionRegistry::new(
            cfg,
            Arc::new(crate::platform::mock::MockBackend::new()),
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let mut web = start_web_server(
            "127.0.0.1:0",
            Some("adm".to_string()),
            Some("vw".to_string()),
            reg,
            LogBuffer::new(),
            stop.clone(),
        )
        .unwrap();
        let st = web.state.clone();
        let a_tok = st.create_admin_session();
        let v_tok = st.create_viewer_session();
        let fp = "fp:11223344556677889900aabb";
        st.approve_web_viewer_once(fp);
        assert!(st.verify_admin_cookie(Some(&a_tok)));
        assert!(st.verify_viewer_cookie(Some(&v_tok)));
        assert!(st.is_web_viewer_approved(false, Some(fp)));

        // Advance wall clock past admin cookie TTL (default 720h) and backdate viewer/allow_once past SESSION_TTL
        let admin_ttl = st.registry.admin_cookie_ttl_secs();
        let future_expired = unix_now_secs().saturating_add(admin_ttl + 2);
        let expired = unix_now_secs().saturating_sub(SESSION_TTL.as_secs() + 2);
        st.viewer_sessions.lock().unwrap().insert(v_tok.clone(), expired);
        st.web_once_approved.lock().unwrap().insert(fp.to_string(), expired);

        assert!(
            !st.verify_admin_cookie_at(Some(&a_tok), future_expired),
            "expired admin cookie must fail"
        );
        st.revoke_admin_cookie(Some(&a_tok));
        assert!(
            !st.verify_admin_cookie(Some(&a_tok)),
            "revoked admin cookie must fail immediately"
        );
        assert!(!st.verify_viewer_cookie(Some(&v_tok)), "expired viewer cookie must fail");
        assert!(!st.is_web_viewer_approved(false, Some(fp)), "expired allow_once must fail");
        assert!(st.viewer_sessions.lock().unwrap().is_empty(), "expired viewer cookie must be pruned");
        assert!(st.web_once_approved.lock().unwrap().is_empty(), "expired allow_once must be pruned");
        stop.store(true, Ordering::SeqCst);
        web.stop();
    }

    #[test]
    fn sleep_wake_does_not_reset_idle_ports_and_closes_overdue_ports_immediately() {
        use super::*;
        use clap::Parser;
        let mut cfg = crate::config::AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        cfg.bind_addr = "127.0.0.1".to_string();
        cfg.telemetry_port = 0;
        cfg.data_port = 0;
        cfg.no_bonjour = true;
        cfg.max_web_viewers = 2;
        cfg.port_idle_close_secs = 3600;
        let reg = Arc::new(SessionRegistry::new(
            cfg,
            Arc::new(crate::platform::mock::MockBackend::new()),
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let mut web = start_web_server(
            "127.0.0.1:0",
            None,
            Some("vw-pass".to_string()),
            reg.clone(),
            LogBuffer::new(),
            stop.clone(),
        )
        .unwrap();
        let st = web.state.clone();
        st.wifi_controller.start().expect("open Wi-Fi listener");
        assert!(st.wifi_controller.is_running());
        assert!(st.viewer_addr().is_some());

        // Simulate 2 hours of host sleep: monotonic clock freezes while wall clock advances 7200s.
        let two_hours_ago = std::time::SystemTime::now() - Duration::from_secs(7200);
        reg.set_port_activity_for_test(two_hours_ago, two_hours_ago);
        st.wifi_controller.set_opened_at_for_test(two_hours_ago);
        if let Some(ref mut rt) = *st.viewer_listener.lock().unwrap() {
            rt.opened_at = two_hours_ago;
        }

        // Waking with 0 connected clients must NOT reset Wi-Fi / Web port timers and must wake
        // `web-port-idle-watchdog` so both overdue ports close immediately!
        reg.on_system_wake();
        assert_eq!(
            reg.last_wifi_activity(),
            two_hours_ago,
            "on_system_wake must NOT reset last_wifi_activity when 0 Wi-Fi iPads are connected"
        );
        assert_eq!(
            reg.last_web_activity(),
            two_hours_ago,
            "on_system_wake must NOT reset last_web_activity when 0 Web viewers are connected"
        );

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline
            && (st.wifi_controller.is_running() || st.viewer_addr().is_some())
        {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            !st.wifi_controller.is_running(),
            "overdue Wi-Fi port must auto-close promptly on wake after overnight sleep"
        );
        assert!(
            st.viewer_addr().is_none(),
            "overdue Web viewer port must auto-close promptly on wake after overnight sleep"
        );

        stop.store(true, Ordering::SeqCst);
        web.stop();
    }

    #[test]
    fn auth_fail_backoff_ban_expiry_and_success_reset() {
        use super::*;
        use clap::Parser;
        let mut cfg = crate::config::AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        let reg = Arc::new(SessionRegistry::new(
            cfg,
            Arc::new(crate::platform::mock::MockBackend::new()),
        ));
        reg.set_auth_fail_cooldown_secs(1);
        reg.set_auth_fail_max_attempts(2);
        let stop = Arc::new(AtomicBool::new(false));
        let mut web = start_web_server(
            "127.0.0.1:0",
            Some("adm".to_string()),
            Some("vw".to_string()),
            reg,
            LogBuffer::new(),
            stop.clone(),
        )
        .unwrap();
        let st = web.state.clone();
        let ip: IpAddr = "192.0.2.55".parse().unwrap();

        // Attempt 1 fails, attempt 2 reaches limit -> strike 1 ban (~2s).
        assert!(!st.record_login_failure(ip, true, ip));
        assert!(st.check_rate_limit(ip, true));
        assert!(st.record_login_failure(ip, true, ip));
        assert!(st.is_ip_banned(ip));
        assert!(!st.check_rate_limit(ip, true));
        assert!(st
            .rate_limited_ip_counts()
            .contains(&("192.0.2.55".to_string(), "admin", 1)));
        assert!(st.should_emit_rate_limit_log(ip, true, ip));
        assert!(!st.should_emit_rate_limit_log(ip, true, ip));
        let strike1_remaining = {
            let map = st.login_failures.lock().unwrap();
            map.get(&ip).unwrap().ban_remaining(Instant::now()).unwrap()
        };
        assert!(strike1_remaining <= Duration::from_secs(2) && strike1_remaining > Duration::from_millis(1500));

        // Expire strike 1 ban without a successful login -> next ban doubles to ~4s (strike 2).
        st.login_failures.lock().unwrap().get_mut(&ip).unwrap().banned_until = Some(Instant::now());
        assert!(!st.is_ip_banned(ip));
        assert_eq!(st.login_failures.lock().unwrap().get(&ip).unwrap().strikes, 1);
        assert!(!st.record_login_failure(ip, true, ip));
        assert!(st.record_login_failure(ip, false, ip));
        let strike2_remaining = {
            let map = st.login_failures.lock().unwrap();
            map.get(&ip).unwrap().ban_remaining(Instant::now()).unwrap()
        };
        assert!(strike2_remaining <= Duration::from_secs(4) && strike2_remaining > Duration::from_millis(3500));

        // Successful login after ban expiry clears both attempts and strike count.
        st.login_failures.lock().unwrap().get_mut(&ip).unwrap().banned_until = Some(Instant::now());
        assert!(!st.is_ip_banned(ip));
        st.clear_login_failures(ip, true);
        assert!(st.login_failures.lock().unwrap().get(&ip).is_none());
        assert!(!st.record_login_failure(ip, true, ip));
        assert!(st.record_login_failure(ip, true, ip));
        let reset_remaining = {
            let map = st.login_failures.lock().unwrap();
            map.get(&ip).unwrap().ban_remaining(Instant::now()).unwrap()
        };
        assert!(reset_remaining <= Duration::from_secs(2) && reset_remaining > Duration::from_millis(1500));

        // Sliding cooldown window: failures older than cooldown_secs do not accumulate.
        let ip2: IpAddr = "192.0.2.56".parse().unwrap();
        assert!(!st.record_login_failure(ip2, false, ip2));
        {
            let mut map = st.login_failures.lock().unwrap();
            let e = map.get_mut(&ip2).unwrap();
            e.viewer_attempts[0] = Instant::now() - Duration::from_secs(2);
        }
        assert!(!st.record_login_failure(ip2, false, ip2), "expired failure must be evicted");
        assert!(!st.is_ip_banned(ip2));
        assert!(st.record_login_failure(ip2, false, ip2));

        // Bounded map: flooding > 1024 IPs never exceeds MAX_RATE_LIMIT_IPS.
        for i in 0..(MAX_RATE_LIMIT_IPS + 32) {
            let flood_ip = IpAddr::V4(std::net::Ipv4Addr::from((0xC000_0000u32).wrapping_add(i as u32)));
            st.record_login_failure(flood_ip, true, ip);
        }
        assert!(st.login_failures.lock().unwrap().len() <= MAX_RATE_LIMIT_IPS);

        stop.store(true, Ordering::SeqCst);
        web.stop();
    }

    #[test]
    fn viewer_login_cannot_clear_admin_failures_or_strikes() {
        use super::*;
        use clap::Parser;
        let mut cfg = crate::config::AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        let reg = Arc::new(SessionRegistry::new(
            cfg,
            Arc::new(crate::platform::mock::MockBackend::new()),
        ));
        reg.set_auth_fail_cooldown_secs(5);
        reg.set_auth_fail_max_attempts(3);
        let stop = Arc::new(AtomicBool::new(false));
        let mut web = start_web_server(
            "127.0.0.1:0",
            Some("adm".to_string()),
            Some("vw".to_string()),
            reg,
            LogBuffer::new(),
            stop.clone(),
        )
        .unwrap();
        let st = web.state.clone();
        let ip: IpAddr = "192.0.2.77".parse().unwrap();

        assert!(!st.record_login_failure(ip, true, ip));
        assert!(!st.record_login_failure(ip, true, ip));
        st.clear_login_failures(ip, false);
        assert!(
            st.record_login_failure(ip, true, ip),
            "viewer login must not clear prior admin failures"
        );
        assert!(st.is_ip_banned(ip));

        // After ban expires, viewer success must preserve admin strike count (next ban = 2x).
        st.login_failures.lock().unwrap().get_mut(&ip).unwrap().banned_until = Some(Instant::now());
        assert!(!st.is_ip_banned(ip));
        st.clear_login_failures(ip, false);
        assert_eq!(st.login_failures.lock().unwrap().get(&ip).unwrap().admin_strikes, 1);
        assert_eq!(st.login_failures.lock().unwrap().get(&ip).unwrap().strikes, 1);

        stop.store(true, Ordering::SeqCst);
        web.stop();
    }

    #[test]
    fn ipv4_mapped_ipv6_shares_ban_bucket_and_eviction_preserves_banned_ips() {
        use super::*;
        use clap::Parser;
        let mut cfg = crate::config::AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        let reg = Arc::new(SessionRegistry::new(
            cfg,
            Arc::new(crate::platform::mock::MockBackend::new()),
        ));
        reg.set_auth_fail_cooldown_secs(5);
        reg.set_auth_fail_max_attempts(2);
        let stop = Arc::new(AtomicBool::new(false));
        let mut web = start_web_server(
            "127.0.0.1:0",
            Some("adm".to_string()),
            Some("vw".to_string()),
            reg,
            LogBuffer::new(),
            stop.clone(),
        )
        .unwrap();
        let st = web.state.clone();
        let v4: IpAddr = "192.0.2.88".parse().unwrap();
        let v6_mapped: IpAddr = "::ffff:192.0.2.88".parse().unwrap();

        assert!(!st.record_login_failure(v4, true, v4));
        assert!(st.record_login_failure(v6_mapped, true, v4));
        assert!(st.is_ip_banned(v4));
        assert!(st.is_ip_banned(v6_mapped));

        // Backdate the banned IP's last_activity_at and flood with non-banned entries.
        st.login_failures
            .lock()
            .unwrap()
            .get_mut(&v4)
            .unwrap()
            .last_activity_at = Instant::now() - Duration::from_secs(3600);
        for i in 0..(MAX_RATE_LIMIT_IPS + 16) {
            let flood_ip =
                IpAddr::V4(std::net::Ipv4Addr::from((0xC612_0000u32).wrapping_add(i as u32)));
            st.record_login_failure(flood_ip, false, v4);
        }
        assert!(
            st.is_ip_banned(v4),
            "eviction must drop non-banned entries before actively banned IPs"
        );

        stop.store(true, Ordering::SeqCst);
        web.stop();
    }

    #[test]
    fn bind_web_admin_with_retry_recovers_from_boot_addr_not_available_and_fast_fails_addr_in_use() {
        use super::bind_web_admin_with_retry;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let stop = AtomicBool::new(false);
        let mut attempts = 0u32;
        let ok = bind_web_admin_with_retry(
            "100.64.0.1:8787",
            &stop,
            Duration::from_secs(2),
            Duration::from_millis(10),
            || {
                attempts += 1;
                if attempts < 3 {
                    Err(anyhow::Error::new(std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        "utun4 not ready",
                    )))
                } else {
                    Ok("bound")
                }
            },
        )
        .expect("transient AddrNotAvailable on VPN IP must retry and succeed");
        assert_eq!(ok, "bound");
        assert_eq!(attempts, 3);

        // AddrInUse must fail immediately without waiting.
        let mut in_use_attempts = 0u32;
        let err = bind_web_admin_with_retry::<(), _>(
            "100.64.0.1:8787",
            &stop,
            Duration::from_secs(2),
            Duration::from_millis(50),
            || {
                in_use_attempts += 1;
                Err(anyhow::Error::new(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    "port busy",
                )))
            },
        )
        .unwrap_err();
        assert_eq!(in_use_attempts, 1, "AddrInUse must not retry: {err:#}");

        // Loopback AddrNotAvailable does not retry either; global_stop aborts immediately.
        stop.store(true, Ordering::SeqCst);
        let mut stopped_attempts = 0u32;
        assert!(bind_web_admin_with_retry::<(), _>(
            "100.64.0.1:8787",
            &stop,
            Duration::from_secs(2),
            Duration::from_millis(50),
            || {
                stopped_attempts += 1;
                Err(anyhow::Error::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "not ready",
                )))
            },
        )
        .is_err());
        assert_eq!(stopped_attempts, 1);
    }
}
