use super::http::{
    compute_ws_accept, read_ws_control_frame_web_deadline, send_json, send_response,
    write_ws_frame_web_deadline,
};
use super::p2p::{self, MAX_SIGNAL_PAYLOAD_BYTES};
use super::tls::{WebReadHalf, WebStream, WebWriteHalf};
use super::{unix_now_secs, WebState, SESSION_TTL};
use crate::platform::{EncodedFrame, FrameWaker, RecvFrameError};
use anyhow::Result;
use std::collections::HashMap;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tracing::info;

/// Explicit WebSocket authentication provenance so 15s keepalive TTL checks validate
/// against the exact session store that authorized the connection (preventing dual Admin+Viewer
/// loopback browsers from validating `idis_view` against `admin_sessions`).
pub(super) enum WsAuth {
    AdminCookie(String),
    ViewerCookie(String),
    PreviewCookie(String),
    LoopbackAdmin,
    QueryViewToken(u64),
}

#[cfg(test)]
static TEST_WS_PING_INTERVAL_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
static TEST_WS_PONG_TIMEOUT_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[inline]
fn ws_ping_interval() -> Duration {
    #[cfg(test)]
    {
        let ms = TEST_WS_PING_INTERVAL_MS.load(Ordering::Acquire);
        if ms > 0 {
            return Duration::from_millis(ms);
        }
    }
    Duration::from_secs(15)
}

#[inline]
fn ws_pong_timeout_ms() -> u64 {
    #[cfg(test)]
    {
        let ms = TEST_WS_PONG_TIMEOUT_MS.load(Ordering::Acquire);
        if ms > 0 {
            return ms;
        }
    }
    45_000
}

struct SubFinishGuard<'a> {
    sub: Option<crate::session::WebStreamSubscription>,
    registry: &'a crate::session::SessionRegistry,
}

impl std::ops::Deref for SubFinishGuard<'_> {
    type Target = crate::session::WebStreamSubscription;

    fn deref(&self) -> &Self::Target {
        self.sub.as_ref().unwrap()
    }
}

impl Drop for SubFinishGuard<'_> {
    fn drop(&mut self) {
        if let Some(sub) = self.sub.take() {
            if sub.finish() {
                self.registry.on_independent_web_capture_stopped();
            }
            self.registry.sync_web_captures_show_cursor();
        }
    }
}

struct PreviewAttachGuard<'a> {
    state: &'a WebState,
    token: Option<String>,
}

impl Drop for PreviewAttachGuard<'_> {
    fn drop(&mut self) {
        if let Some(tok) = self.token.take() {
            self.state.preview_ws_detached(&tok);
        }
    }
}

struct WsTransport {
    closed: Arc<AtomicBool>,
    kicked_io: Arc<AtomicBool>,
    shared_writer: Arc<Mutex<WebWriteHalf>>,
    shutdown_sock: Arc<TcpStream>,
    write_failed: Arc<AtomicBool>,
    close_sent: Arc<AtomicBool>,
    last_pong_ms: Arc<AtomicU64>,
    tab_hidden: Arc<AtomicBool>,
    viewer_needs_idr: Arc<AtomicBool>,
}

impl WsTransport {
    fn new(ws_writer: WebWriteHalf, raw_shutdown_sock: TcpStream) -> Self {
        Self {
            closed: Arc::new(AtomicBool::new(false)),
            kicked_io: Arc::new(AtomicBool::new(false)),
            shared_writer: Arc::new(Mutex::new(ws_writer)),
            shutdown_sock: Arc::new(raw_shutdown_sock),
            write_failed: Arc::new(AtomicBool::new(false)),
            close_sent: Arc::new(AtomicBool::new(false)),
            last_pong_ms: Arc::new(AtomicU64::new(0)),
            tab_hidden: Arc::new(AtomicBool::new(false)),
            viewer_needs_idr: Arc::new(AtomicBool::new(true)),
        }
    }
}

struct WsSessionExit {
    p2p_registered: bool,
    write_failed: bool,
    kicked_by_lock: bool,
    kicked_by_admin: bool,
}

#[derive(Clone, Copy)]
struct SharedWriteOpts {
    cur_source: &'static str,
    is_indep: bool,
    force_init: bool,
    force_reset: bool,
}

struct SharedSourceState {
    last_sent_source: Option<(&'static str, bool)>,
    last_sent_epoch: u64,
    last_sent_init_gen: u64,
}

impl SharedSourceState {
    fn new() -> Self {
        Self {
            last_sent_source: None,
            last_sent_epoch: 0,
            last_sent_init_gen: 0,
        }
    }

    fn reset(&mut self) {
        self.last_sent_source = None;
        self.last_sent_epoch = 0;
        self.last_sent_init_gen = 0;
    }

    fn write_pkt(
        &mut self,
        writer: &mut WebWriteHalf,
        pkt: &p2p::MuxedWsPacket,
        opts: SharedWriteOpts,
    ) -> std::io::Result<()> {
        let first_init = self.last_sent_source.is_none();
        let epoch_changed = !first_init && self.last_sent_epoch != pkt.epoch;
        let need_init = first_init
            || epoch_changed
            || self.last_sent_init_gen != pkt.init_gen
            || opts.force_init
            || opts.force_reset;
        let deadline = Instant::now() + Duration::from_secs(5);
        if need_init {
            let meta = serde_json::json!({
                "type": "init",
                "codec": pkt.codec,
                "width": pkt.width,
                "height": pkt.height,
                "fps": pkt.fps,
                "source": opts.cur_source,
                "independent": opts.is_indep,
                "epoch": pkt.epoch,
                "reset": first_init || epoch_changed || opts.force_reset,
            })
            .to_string();
            self.last_sent_source = Some((opts.cur_source, opts.is_indep));
            self.last_sent_epoch = pkt.epoch;
            self.last_sent_init_gen = pkt.init_gen;
            write_ws_frame_web_deadline(writer, 0x1, meta.as_bytes(), deadline)?;
            writer.write_vectored_with_deadline(&[&pkt.init_ws_frame, &pkt.media_ws_frame], deadline)
        } else if self.last_sent_source != Some((opts.cur_source, opts.is_indep)) {
            let meta = serde_json::json!({
                "type": "source",
                "source": opts.cur_source,
                "independent": opts.is_indep,
            })
            .to_string();
            self.last_sent_source = Some((opts.cur_source, opts.is_indep));
            write_ws_frame_web_deadline(writer, 0x1, meta.as_bytes(), deadline)?;
            writer.write_vectored_with_deadline(&[&pkt.media_ws_frame], deadline)
        } else {
            writer.write_vectored_with_deadline(&[&pkt.media_ws_frame], deadline)
        }
    }
}

fn ws_auth_session_tag(ws_auth: &WsAuth) -> Option<String> {
    match ws_auth {
        WsAuth::AdminCookie(tok) | WsAuth::ViewerCookie(tok) | WsAuth::PreviewCookie(tok) => {
            Some(tok.clone())
        }
        WsAuth::LoopbackAdmin | WsAuth::QueryViewToken(_) => None,
    }
}

fn ws_auth_is_admin(ws_auth: &WsAuth) -> bool {
    matches!(
        ws_auth,
        WsAuth::AdminCookie(_) | WsAuth::PreviewCookie(_) | WsAuth::LoopbackAdmin
    )
}

fn ws_auth_valid(ws_auth: &WsAuth, state: &WebState, started_wall: Option<u64>) -> bool {
    match ws_auth {
        WsAuth::AdminCookie(tok) => state.verify_admin_cookie(Some(tok)),
        WsAuth::ViewerCookie(tok) => state.verify_viewer_cookie(Some(tok)),
        WsAuth::PreviewCookie(tok) => state.verify_preview_cookie(Some(tok)).is_some(),
        WsAuth::LoopbackAdmin => true,
        WsAuth::QueryViewToken(tok_gen) => {
            let within_ttl = started_wall
                .is_none_or(|start| unix_now_secs().saturating_sub(start) < SESSION_TTL.as_secs());
            within_ttl
                && state.view_token.lock().unwrap().is_some()
                && state.view_token_gen.load(Ordering::Acquire) == *tok_gen
        }
    }
}

fn is_ws_stopping(state: &WebState, stop_a: &AtomicBool, stop_g: &AtomicBool) -> bool {
    stop_a.load(Ordering::Acquire)
        || stop_g.load(Ordering::Acquire)
        || state.stopping.load(Ordering::Acquire)
}

fn validate_ws_upgrade_preconditions<'a>(
    stream: &mut WebStream,
    headers: &'a HashMap<String, String>,
    state: &WebState,
    stop_a: &AtomicBool,
    stop_g: &AtomicBool,
) -> Result<Option<&'a str>> {
    let Some(ws_key) = headers.get("sec-websocket-key") else {
        send_response(
            stream,
            "400 Bad Request",
            "text/plain",
            &[],
            b"missing Sec-WebSocket-Key",
        )?;
        return Ok(None);
    };
    if is_ws_stopping(state, stop_a, stop_g) {
        send_response(
            stream,
            "503 Service Unavailable",
            "text/plain",
            &[],
            b"server is shutting down",
        )?;
        return Ok(None);
    }
    Ok(Some(ws_key.as_str()))
}

fn post_sub_auth_allowed(
    ws_auth: &WsAuth,
    is_admin_ws: bool,
    viewer_fingerprint: Option<&str>,
    is_preview_only: bool,
    state: &WebState,
) -> bool {
    // `set_view_token` rotation/disable or `web_require_approval` flip can never slip past `kick_external_web_viewers`.
    let post_sub_auth_ok = ws_auth_valid(ws_auth, state, None);
    let post_sub_approval_ok =
        is_admin_ws || state.is_web_viewer_approved(false, viewer_fingerprint);
    post_sub_auth_ok
        && post_sub_approval_ok
        && (is_preview_only || state.registry.max_web_viewers() > 0)
        && !state.registry.is_low_power_web_paused()
}

fn complete_ws_upgrade(stream: &mut WebStream, ws_key: &str) -> Result<()> {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let accept = compute_ws_accept(ws_key);
    let upgrade_resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_vectored_with_deadline(
        &[upgrade_resp.as_bytes()],
        Instant::now() + Duration::from_secs(5),
    )?;
    Ok(())
}

fn abort_socket_io(sock: &TcpStream) {
    let _ = sock.shutdown(Shutdown::Both);
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        // Cancel any synchronous Winsock send/recv wedged on a zero-window TCP buffer
        // without closing the handle (avoids handle-reuse races).
        unsafe {
            let _ = windows_sys::Win32::System::IO::CancelIoEx(
                sock.as_raw_socket() as windows_sys::Win32::Foundation::HANDLE,
                std::ptr::null(),
            );
        }
    }
}

/// Register a lock-free kick hook that marks `kicked_io` and immediately shuts down the TCP
/// socket ONLY if a thread is currently wedged inside `shared_writer.lock()` (e.g. zero-window
/// slow reader), while allowing healthy idle viewers to deliver a clean RFC 6455 4001/4002 Close frame.
fn register_ws_unblock_hook(
    registry: &crate::session::SessionRegistry,
    viewer_id: u64,
    transport: &WsTransport,
) -> bool {
    let sw_chk = transport.shared_writer.clone();
    let sock_chk = transport.shutdown_sock.clone();
    let kicked_c = transport.kicked_io.clone();
    registry.set_web_viewer_unblock_hook(
        viewer_id,
        Arc::new(move || {
            kicked_c.store(true, Ordering::SeqCst);
            if sw_chk.try_lock().is_err() {
                abort_socket_io(&sock_chk);
            }
        }),
    )
}

fn send_kicked_close_and_shutdown(transport: &WsTransport, close_code: u16) {
    if let Ok(mut w) = transport.shared_writer.try_lock() {
        let _ = write_ws_frame_web_deadline(
            &mut w,
            0x8,
            &close_code.to_be_bytes(),
            Instant::now() + Duration::from_millis(200),
        );
    }
    abort_socket_io(&transport.shutdown_sock);
}

fn register_ws_p2p(
    state: &WebState,
    viewer_id: u64,
    sub: &crate::session::WebStreamSubscription,
) -> (std::sync::mpsc::Receiver<String>, bool, Arc<AtomicBool>) {
    // Register viewer with the LAN P2P relay hub ONLY when following the default shared stream
    // (viewers pinned to an individual screen must never cross-relay different displays).
    let (sig_tx, sig_rx) = std::sync::mpsc::sync_channel::<String>(64);
    let p2p_registered = sub.target_screen().is_none();
    let ws_direct_paused = if p2p_registered {
        state.p2p.register(viewer_id, sig_tx, sub.rx.waker())
    } else {
        Arc::new(AtomicBool::new(false))
    };
    (sig_rx, p2p_registered, ws_direct_paused)
}

struct WsReaderRateState {
    ctrl_win_start: Instant,
    ctrl_win_count: u32,
    sig_win_count: u32,
    input_win_count: u32,
    ping_sec: u64,
    ping_count: u32,
    last_idr_req: Instant,
    last_vis_req: Instant,
}

impl WsReaderRateState {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            ctrl_win_start: now,
            ctrl_win_count: 0,
            sig_win_count: 0,
            input_win_count: 0,
            ping_sec: 0,
            ping_count: 0,
            last_idr_req: now - Duration::from_secs(1),
            last_vis_req: now - Duration::from_secs(1),
        }
    }

    fn reset_window_if_elapsed(&mut self) {
        if self.ctrl_win_start.elapsed() >= Duration::from_secs(1) {
            self.ctrl_win_start = Instant::now();
            self.ctrl_win_count = 0;
            self.sig_win_count = 0;
            self.input_win_count = 0;
        }
    }

    fn allow_text_command(&mut self, msg_type: Option<&str>, payload_len: usize) -> bool {
        if msg_type != Some("clipboard_write") && payload_len > MAX_SIGNAL_PAYLOAD_BYTES {
            return false;
        }
        if msg_type == Some("p2p_signal") {
            self.sig_win_count = self.sig_win_count.saturating_add(1);
            return self.sig_win_count <= 200;
        }
        if msg_type == Some("input") {
            if payload_len > 512 {
                return false;
            }
            self.input_win_count = self.input_win_count.saturating_add(1);
            return self.input_win_count <= 160;
        }
        self.ctrl_win_count = self.ctrl_win_count.saturating_add(1);
        self.ctrl_win_count <= 40
    }

    fn allow_client_ping(&mut self, now_ms: u64) -> bool {
        let now_s = now_ms / 1000;
        if now_s != self.ping_sec {
            self.ping_sec = now_s;
            self.ping_count = 0;
        }
        self.ping_count = self.ping_count.saturating_add(1);
        self.ping_count <= 30
    }
}

struct WsReaderContext {
    viewer_id: u64,
    ws_started_at: Instant,
    is_admin: bool,
    preview_tok: Option<String>,
    closed: Arc<AtomicBool>,
    writer: Arc<Mutex<WebWriteHalf>>,
    write_failed: Arc<AtomicBool>,
    close_sent: Arc<AtomicBool>,
    kicked_io: Arc<AtomicBool>,
    waker: FrameWaker,
    last_pong_ms: Arc<AtomicU64>,
    state: Arc<WebState>,
    tab_hidden: Arc<AtomicBool>,
    needs_idr: Arc<AtomicBool>,
}

fn parse_relay_priority(val: &serde_json::Value) -> u8 {
    let can_relay = val
        .get("can_relay")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    val.get("relay_priority")
        .and_then(|v| v.as_u64())
        .map(|v| v.min(2) as u8)
        .unwrap_or(if can_relay { 2 } else { 0 })
}

fn parse_annotation_points(val: &serde_json::Value) -> Vec<[f32; 2]> {
    let Some(arr) = val.get("points").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut pts = Vec::with_capacity(arr.len().min(64));
    for item in arr.iter().take(64) {
        if let Some(pair) = item.as_array().filter(|p| p.len() >= 2) {
            if let (Some(px), Some(py)) = (pair[0].as_f64(), pair[1].as_f64()) {
                pts.push([px as f32, py as f32]);
            }
        }
    }
    pts
}

impl WsReaderContext {
    fn run_loop(self, mut ws_reader: WebReadHalf) {
        let mut rate = WsReaderRateState::new();
        while !self.closed.load(Ordering::Relaxed) {
            match read_ws_control_frame_web_deadline(
                &mut ws_reader,
                Duration::from_secs(2),
                Duration::from_secs(5),
            ) {
                Ok(Some((opcode, payload))) => {
                    if !self.handle_control_frame(opcode, &payload, &mut rate) {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
        self.closed.store(true, Ordering::SeqCst);
        self.waker.wake();
    }

    fn handle_control_frame(
        &self,
        opcode: u8,
        payload: &[u8],
        rate: &mut WsReaderRateState,
    ) -> bool {
        let now_ms = self.ws_started_at.elapsed().as_millis() as u64;
        match opcode {
            0x1 => {
                self.last_pong_ms.store(now_ms, Ordering::Release);
                self.handle_text_payload(payload, rate)
            }
            0x8 => {
                self.handle_client_close();
                false
            }
            0x9 => self.handle_client_ping(now_ms, payload, rate),
            // 0xA (Pong) and any other opcode prove client liveness.
            _ => {
                self.last_pong_ms.store(now_ms, Ordering::Release);
                true
            }
        }
    }

    fn handle_client_close(&self) {
        if self.kicked_io.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut w) = self.writer.lock() {
            if self.kicked_io.load(Ordering::Acquire) {
                return;
            }
            if !self.write_failed.load(Ordering::Acquire)
                && !self.close_sent.swap(true, Ordering::AcqRel)
                && write_ws_frame_web_deadline(
                    &mut w,
                    0x8,
                    &[],
                    Instant::now() + Duration::from_millis(500),
                )
                .is_err()
            {
                self.write_failed.store(true, Ordering::Release);
            }
        }
    }

    fn handle_client_ping(
        &self,
        now_ms: u64,
        payload: &[u8],
        rate: &mut WsReaderRateState,
    ) -> bool {
        self.last_pong_ms.store(now_ms, Ordering::Release);
        if !rate.allow_client_ping(now_ms) || self.kicked_io.load(Ordering::Acquire) {
            return true;
        }
        if let Ok(mut w) = self.writer.lock() {
            if self.kicked_io.load(Ordering::Acquire) {
                return false;
            }
            if self.write_failed.load(Ordering::Acquire)
                || self.close_sent.load(Ordering::Acquire)
                || write_ws_frame_web_deadline(
                    &mut w,
                    0xA,
                    payload,
                    Instant::now() + Duration::from_secs(5),
                )
                .is_err()
            {
                self.write_failed.store(true, Ordering::Release);
                return false;
            }
        }
        true
    }

    fn send_admin_text(&self, msg: &str) {
        let mut w = self.writer.lock().unwrap();
        if !self.kicked_io.load(Ordering::Acquire)
            && !self.write_failed.load(Ordering::Acquire)
            && write_ws_frame_web_deadline(
                &mut w,
                0x1,
                msg.as_bytes(),
                Instant::now() + Duration::from_secs(5),
            )
            .is_err()
        {
            self.write_failed.store(true, Ordering::Release);
        }
    }

    fn send_clipboard_text(&self, resp: &str) -> bool {
        if self.kicked_io.load(Ordering::Acquire) {
            return true;
        }
        if let Ok(mut w) = self.writer.lock() {
            if self.kicked_io.load(Ordering::Acquire) {
                return false;
            }
            if !self.write_failed.load(Ordering::Acquire)
                && !self.close_sent.load(Ordering::Acquire)
                && write_ws_frame_web_deadline(
                    &mut w,
                    0x1,
                    resp.as_bytes(),
                    Instant::now() + Duration::from_secs(5),
                )
                .is_err()
            {
                self.write_failed.store(true, Ordering::Release);
                return false;
            }
        }
        true
    }

    fn handle_text_payload(&self, payload: &[u8], rate: &mut WsReaderRateState) -> bool {
        const MAX_CLIPBOARD_WS_PAYLOAD: usize = crate::platform::MAX_CLIPBOARD_BYTES + 4096;
        if payload.len() > MAX_CLIPBOARD_WS_PAYLOAD {
            return true;
        }
        rate.reset_window_if_elapsed();
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(payload) else {
            return true;
        };
        let msg_type = val.get("type").and_then(|v| v.as_str());
        if !rate.allow_text_command(msg_type, payload.len()) {
            return true;
        }
        self.dispatch_ws_text_command(msg_type, &val, rate)
    }

    fn dispatch_ws_text_command(
        &self,
        msg_type: Option<&str>,
        val: &serde_json::Value,
        rate: &mut WsReaderRateState,
    ) -> bool {
        match msg_type {
            Some(
                t @ ("p2p_hello" | "p2p_caps" | "p2p_active" | "p2p_fallback" | "p2p_signal"),
            ) => {
                self.handle_p2p_cmd(t, val);
                true
            }
            Some(t @ ("need_idr" | "viewer_visibility" | "viewer_pip" | "viewer_cursor_mode")) => {
                self.handle_viewer_state_cmd(t, val, rate);
                true
            }
            Some(t @ ("list_screens" | "switch_screen")) if self.is_admin => {
                self.handle_admin_screen_cmd(t, val);
                true
            }
            Some("input") => {
                self.handle_input_cmd(val);
                true
            }
            Some(t @ ("send_sas" | "set_control")) => {
                self.handle_control_cmd(t, val);
                true
            }
            Some(
                t @ ("annotate_start"
                | "annotate_move"
                | "annotate_end"
                | "annotate_undo"
                | "annotate_clear"
                | "annotate_request"),
            ) => {
                self.handle_annotation_cmd(t, val);
                true
            }
            Some(t @ ("clipboard_read" | "clipboard_write")) => self.handle_clipboard_cmd(t, val),
            _ => true,
        }
    }

    fn handle_p2p_cmd(&self, msg_type: &str, val: &serde_json::Value) {
        match msg_type {
            "p2p_hello" => {
                let supported = val
                    .get("supported")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let relay_priority = parse_relay_priority(val);
                self.state
                    .p2p
                    .on_hello_with_priority(self.viewer_id, supported, relay_priority);
            }
            "p2p_caps" => {
                let relay_priority = parse_relay_priority(val);
                self.state
                    .p2p
                    .on_caps_update_with_priority(self.viewer_id, relay_priority);
            }
            "p2p_active" => {
                if let Some(pid) = val.get("parent_id").and_then(|v| v.as_u64()) {
                    self.needs_idr.store(true, Ordering::Release);
                    self.state.p2p.on_p2p_active(self.viewer_id, pid);
                }
            }
            "p2p_fallback" => {
                self.needs_idr.store(true, Ordering::Release);
                let raw_reason = val
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("client_fallback");
                let clean_reason: String = raw_reason
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(64)
                    .collect();
                let reason = if clean_reason.is_empty() {
                    "client_fallback"
                } else {
                    &clean_reason
                };
                self.state.p2p.on_p2p_fallback(self.viewer_id, reason);
            }
            "p2p_signal" => {
                if let (Some(to_id), Some(sig)) = (
                    val.get("to").and_then(|v| v.as_u64()),
                    val.get("signal").cloned(),
                ) {
                    let _ = self.state.p2p.route_signal(self.viewer_id, to_id, sig);
                }
            }
            _ => {}
        }
    }

    fn handle_viewer_state_cmd(
        &self,
        msg_type: &str,
        val: &serde_json::Value,
        rate: &mut WsReaderRateState,
    ) {
        match msg_type {
            "need_idr" => {
                if rate.last_idr_req.elapsed() >= Duration::from_millis(300) {
                    rate.last_idr_req = Instant::now();
                    self.state
                        .registry
                        .request_keyframe_for_viewer(self.viewer_id);
                }
            }
            "viewer_visibility" => {
                let visible = val.get("visible").and_then(|v| v.as_bool()).unwrap_or(true);
                // NEVER drop `visible == true` (foreground resume must be instant);
                // only rate-limit `visible == false` pause flips to >=500ms.
                if visible || rate.last_vis_req.elapsed() >= Duration::from_millis(500) {
                    if !visible {
                        rate.last_vis_req = Instant::now();
                    }
                    self.tab_hidden.store(!visible, Ordering::Release);
                    self.needs_idr.store(true, Ordering::Release);
                    self.state
                        .registry
                        .set_web_viewer_visible(self.viewer_id, visible);
                }
            }
            "viewer_pip" => {
                let active = val.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
                self.state
                    .registry
                    .set_web_viewer_pip(self.viewer_id, active);
            }
            "viewer_cursor_mode" => {
                let prefer_client = val
                    .get("mode")
                    .and_then(|v| v.as_str())
                    .is_some_and(|m| m.eq_ignore_ascii_case("client"));
                self.state
                    .registry
                    .set_web_viewer_prefer_client_cursor(self.viewer_id, prefer_client);
            }
            _ => {}
        }
    }

    fn handle_admin_screen_cmd(&self, msg_type: &str, val: &serde_json::Value) {
        match msg_type {
            "list_screens" => {
                let msg = serde_json::json!({
                    "type": "screens_list",
                    "screens": self.state.registry.list_target_screens(),
                    "windows": self.state.registry.list_shareable_windows_cached(),
                    "supports_independent": self.state.registry.supports_independent_web_screen(),
                    "supports_window_capture": self.state.registry.supports_window_capture(),
                })
                .to_string();
                self.send_admin_text(&msg);
            }
            "switch_screen" => {
                let raw_sid = val
                    .get("screen_id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let ack = match self
                    .state
                    .registry
                    .set_web_viewer_target_screen(self.viewer_id, raw_sid.as_deref())
                {
                    Ok(applied) => {
                        if let Some(ref tok) = self.preview_tok {
                            self.state
                                .update_preview_session_screen(tok, applied.clone());
                        }
                        serde_json::json!({
                            "type": "switch_screen_ack",
                            "ok": true,
                            "target_screen": applied,
                        })
                    }
                    Err(e) => serde_json::json!({
                        "type": "switch_screen_ack",
                        "ok": false,
                        "error": format!("{e:#}"),
                    }),
                }
                .to_string();
                self.send_admin_text(&ack);
            }
            _ => {}
        }
    }

    fn handle_input_cmd(&self, val: &serde_json::Value) {
        let Some(kind) = val.get("kind").and_then(|v| v.as_str()) else {
            return;
        };
        let nx = val.get("x").and_then(|v| v.as_f64());
        let ny = val.get("y").and_then(|v| v.as_f64());
        let right_click = val
            .get("right_click")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let dx = val.get("dx").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let dy = val.get("dy").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let key_code = val
            .get("key_code")
            .and_then(|v| v.as_u64())
            .and_then(|n| u16::try_from(n).ok());
        let ch = val
            .get("ch")
            .and_then(|v| v.as_u64())
            .and_then(|n| u16::try_from(n).ok());
        let text = val.get("text").and_then(|v| v.as_str());
        let modifiers = val.get("modifiers").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
        let _ = self.state.registry.inject_web_viewer_normalized_input(
            self.viewer_id,
            kind,
            nx,
            ny,
            right_click,
            dx,
            dy,
            key_code,
            ch,
            text,
            modifiers,
        );
    }

    fn handle_control_cmd(&self, msg_type: &str, val: &serde_json::Value) {
        match msg_type {
            "send_sas" => {
                if let Err(e) = self.state.registry.send_host_sas(self.viewer_id) {
                    tracing::debug!(
                        "[web-control] viewer #{} send_sas failed: {e:#}",
                        self.viewer_id
                    );
                }
            }
            "set_control" => {
                let enabled = val
                    .get("enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if let Err(e) = self
                    .state
                    .registry
                    .viewer_set_self_control(self.viewer_id, enabled)
                {
                    tracing::debug!(
                        "[web-control] viewer #{} set_control({enabled}) failed: {e:#}",
                        self.viewer_id
                    );
                }
            }
            _ => {}
        }
    }

    fn handle_annotation_cmd(&self, msg_type: &str, val: &serde_json::Value) {
        match msg_type {
            "annotate_start" => {
                let color = val.get("color").and_then(|v| v.as_str());
                let width = val.get("width").and_then(|v| v.as_f64()).unwrap_or(4.0) as f32;
                let laser = val.get("laser").and_then(|v| v.as_bool()).unwrap_or(false);
                let x = val.get("x").and_then(|v| v.as_f64());
                let y = val.get("y").and_then(|v| v.as_f64());
                if let (Some(nx), Some(ny)) = (x, y) {
                    let _ = self.state.registry.viewer_annotation_start(
                        self.viewer_id,
                        color,
                        width,
                        laser,
                        nx as f32,
                        ny as f32,
                    );
                }
            }
            "annotate_move" => {
                let pts = parse_annotation_points(val);
                if !pts.is_empty() {
                    let _ = self
                        .state
                        .registry
                        .viewer_annotation_append(self.viewer_id, &pts);
                }
            }
            "annotate_end" => {
                let _ = self.state.registry.viewer_annotation_finish(self.viewer_id);
            }
            "annotate_undo" => {
                let _ = self.state.registry.viewer_annotation_undo(self.viewer_id);
            }
            "annotate_clear" => {
                let clear_all = val
                    .get("scope")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("all"));
                let _ = self
                    .state
                    .registry
                    .viewer_annotation_clear(self.viewer_id, clear_all);
            }
            "annotate_request" => {
                let _ = self
                    .state
                    .registry
                    .viewer_request_annotation(self.viewer_id);
            }
            _ => {}
        }
    }

    fn handle_clipboard_cmd(&self, msg_type: &str, val: &serde_json::Value) -> bool {
        let resp = match msg_type {
            "clipboard_read" => match self
                .state
                .registry
                .read_host_clipboard_for_viewer(self.viewer_id)
            {
                Ok(text) => serde_json::json!({
                    "type": "clipboard_data",
                    "ok": true,
                    "text": text,
                }),
                Err(e) => serde_json::json!({
                    "type": "clipboard_data",
                    "ok": false,
                    "error": format!("{e:#}"),
                }),
            },
            "clipboard_write" => {
                let text = val.get("text").and_then(|v| v.as_str()).unwrap_or("");
                match self
                    .state
                    .registry
                    .write_host_clipboard_for_viewer(self.viewer_id, text)
                {
                    Ok(()) => serde_json::json!({
                        "type": "clipboard_ack",
                        "ok": true,
                    }),
                    Err(e) => serde_json::json!({
                        "type": "clipboard_ack",
                        "ok": false,
                        "error": format!("{e:#}"),
                    }),
                }
            }
            _ => return true,
        }
        .to_string();
        self.send_clipboard_text(&resp)
    }
}

struct WsStreamSession<'a> {
    peer: SocketAddr,
    viewer_id: u64,
    ws_auth: &'a WsAuth,
    viewer_fingerprint: Option<&'a str>,
    is_preview_only: bool,
    state: &'a WebState,
    sub: &'a crate::session::WebStreamSubscription,
    transport: &'a WsTransport,
    sig_rx: std::sync::mpsc::Receiver<String>,
    p2p_registered: bool,
    ws_direct_paused: Arc<AtomicBool>,
    ws_started_at: Instant,
    ws_started_wall: u64,
    last_ping: Instant,
    last_seen_pong_ms: u64,
    pings_sent_since_pong: u32,
    last_sent_control: bool,
    last_sent_can_toggle: bool,
    last_sent_cursor_enabled: bool,
    last_sent_cursor_forced_vd: bool,
    initial_annot_ver: u64,
    last_sent_annot_ver: u64,
    last_sent_annot_screen: String,
    shared_src: SharedSourceState,
    last_sent_lock_paused: bool,
    last_lock_epoch: u64,
    last_screen_epoch: u64,
    last_sent_screen_label: Option<String>,
    last_screen_label_epoch: u64,
    local_muxer: crate::fmp4::Fmp4Muxer,
    local_init_ws_frame: Option<Vec<u8>>,
    local_mux_epoch: u64,
    local_init_sent: bool,
    local_had_frame_gap: bool,
    local_last_sig: Option<(u32, u32, String)>,
    first_frame_sent: bool,
    last_sent_media_at: Option<Instant>,
    screen_started_at: Instant,
    offscreen_hint_sent: bool,
    zero_frame_warn_sent: bool,
    was_ws_paused: bool,
    had_frame_gap: bool,
    initial_seed_done: bool,
    viewer_awaiting_idr: bool,
    last_kf_req: Instant,
    kicked_by_admin: bool,
    kicked_by_lock: bool,
    write_failed: bool,
}

impl<'a> WsStreamSession<'a> {
    fn record_kicked(&mut self) {
        if self.state.registry.is_web_lock_disconnect_blocking() {
            self.kicked_by_lock = true;
        } else {
            self.kicked_by_admin = true;
        }
    }

    fn mark_write_failed(&mut self) {
        self.write_failed = true;
        self.transport.write_failed.store(true, Ordering::Release);
    }

    fn send_text_checked(&mut self, payload: &[u8]) -> bool {
        let mut w = self.transport.shared_writer.lock().unwrap();
        if self.transport.kicked_io.load(Ordering::Acquire) {
            self.record_kicked();
            return false;
        }
        if self.transport.write_failed.load(Ordering::Acquire)
            || write_ws_frame_web_deadline(
                &mut w,
                0x1,
                payload,
                Instant::now() + Duration::from_secs(5),
            )
            .is_err()
        {
            self.mark_write_failed();
            return false;
        }
        true
    }

    fn unregister_p2p_if_needed(&mut self) {
        if self.p2p_registered {
            let _ = self.state.p2p.unregister_and_maybe_reset(self.viewer_id, || {});
            self.ws_direct_paused.store(false, Ordering::Release);
            self.p2p_registered = false;
        }
    }

    fn throttled_request_keyframe(&mut self, target: Option<&str>, min_interval_ms: u64) {
        if self.last_kf_req.elapsed() >= Duration::from_millis(min_interval_ms) {
            self.last_kf_req = Instant::now();
            self.state.registry.request_keyframe_for_target(target);
        }
    }

    fn record_media_metrics(&mut self, is_keyframe: bool, byte_len: usize, write_elapsed: Duration) {
        let now_sent = Instant::now();
        if let Some(prev) = self.last_sent_media_at {
            crate::metrics::observe_frame_interval(
                "web",
                now_sent.saturating_duration_since(prev),
            );
        } else if !self.is_preview_only {
            crate::debug_trace::record(
                "lifecycle",
                "web_viewer_stream_healthy",
                serde_json::json!({ "viewer_id": self.viewer_id }),
            );
        }
        self.last_sent_media_at = Some(now_sent);
        crate::metrics::inc_frames_sent("web");
        crate::metrics::observe_frame_bytes(is_keyframe, byte_len);
        crate::metrics::observe_frame_write_duration("web", write_elapsed);
    }

    fn build_pinned_init_meta(
        &self,
        pinned_id: &str,
        codec: &str,
        frame: &EncodedFrame,
        fps: u32,
        reset: bool,
    ) -> String {
        let screen_label = self.state.registry.describe_target_screen(Some(pinned_id));
        serde_json::json!({
            "type": "init",
            "codec": codec,
            "width": frame.width,
            "height": frame.height,
            "fps": fps,
            "source": pinned_id,
            "target_screen": pinned_id,
            "screen_label": screen_label,
            "independent": pinned_id == "independent",
            "epoch": self.local_mux_epoch,
            "reset": reset,
        })
        .to_string()
    }

    fn run(mut self, stop_a: &AtomicBool, stop_g: &AtomicBool) -> WsSessionExit {
        while !self.transport.closed.load(Ordering::Relaxed)
            && !stop_a.load(Ordering::SeqCst)
            && !stop_g.load(Ordering::SeqCst)
            && !self.transport.write_failed.load(Ordering::Acquire)
        {
            if self.transport.kicked_io.load(Ordering::Acquire) {
                self.record_kicked();
                break;
            }
            if !self.drain_p2p_signals() || !self.maybe_send_keepalive_ping() {
                break;
            }
            let Some((cur_lock_paused, cur_target_screen)) = self.sync_edge_states() else {
                break;
            };
            if !self.maybe_seed_initial_frame(cur_lock_paused, cur_target_screen.as_deref()) {
                break;
            }
            if !self.poll_and_handle_next_frame() {
                break;
            }
        }
        WsSessionExit {
            p2p_registered: self.p2p_registered,
            write_failed: self.write_failed,
            kicked_by_lock: self.kicked_by_lock,
            kicked_by_admin: self.kicked_by_admin,
        }
    }

    // 1) Drain outbound P2P signaling messages promptly.
    fn drain_p2p_signals(&mut self) -> bool {
        while let Ok(sig_msg) = self.sig_rx.try_recv() {
            if !self.send_text_checked(sig_msg.as_bytes()) {
                return false;
            }
        }
        true
    }

    // 1b) Run periodic Ping + Pong liveness + SESSION_TTL enforcement at the TOP of EVERY
    //     loop iteration (BEFORE `recv_timeout` and BEFORE any early `continue;` on pinned
    //     PiP/Preview screens, P2P-paused viewers, hidden tabs, or IDR-wait paths).
    //     Otherwise a pinned PiP/window stream running at >8.3 fps would skip sending Pings
    //     for >45s and falsely self-terminate with `no Pong received for >45s` on the next pause.
    fn maybe_send_keepalive_ping(&mut self) -> bool {
        if self.last_ping.elapsed() < ws_ping_interval() {
            return true;
        }
        if !self.check_pong_liveness()
            || !self.check_periodic_session_valid()
            || !self.send_ping_and_hb()
        {
            return false;
        }
        self.pings_sent_since_pong = self.pings_sent_since_pong.saturating_add(1);
        if self.p2p_registered {
            self.state.p2p.maybe_rebalance_periodic();
        }
        self.last_ping = Instant::now();
        true
    }

    fn check_pong_liveness(&mut self) -> bool {
        let now_ms = self.ws_started_at.elapsed().as_millis() as u64;
        let last_p = self.transport.last_pong_ms.load(Ordering::Acquire);
        if last_p != self.last_seen_pong_ms {
            self.last_seen_pong_ms = last_p;
            self.pings_sent_since_pong = 0;
        }
        if now_ms.saturating_sub(last_p) > ws_pong_timeout_ms() && self.pings_sent_since_pong >= 2 {
            crate::log_events::emit(crate::log_events::LogEvent::WebWsPongTimeout {
                peer: crate::log_events::Sensitive(&self.peer),
                viewer_id: crate::log_events::Public(self.viewer_id),
            });
            self.write_failed = true;
            return false;
        }
        true
    }

    fn check_periodic_session_valid(&mut self) -> bool {
        let ttl_valid = ws_auth_valid(self.ws_auth, self.state, Some(self.ws_started_wall));
        let approval_valid = ws_auth_is_admin(self.ws_auth)
            || self
                .state
                .is_web_viewer_approved(false, self.viewer_fingerprint);
        let viewers_enabled = (self.is_preview_only || self.state.registry.max_web_viewers() > 0)
            && !self.state.registry.is_low_power_web_paused();
        if !ttl_valid || !approval_valid || !viewers_enabled {
            info!(
                "[web {}] Closing WebSocket: session expired or approval/trust revoked (ttl_valid={ttl_valid}, approval_valid={approval_valid}, viewers_enabled={viewers_enabled}, preview={})",
                self.peer, self.is_preview_only
            );
            if !approval_valid {
                self.kicked_by_admin = true;
            }
            return false;
        }
        true
    }

    fn send_ping_and_hb(&mut self) -> bool {
        let mut w = self.transport.shared_writer.lock().unwrap();
        let ping_dl = Instant::now() + Duration::from_secs(5);
        // Send RFC 6455 Ping (checked by server Pong watchdog) AND a lightweight JSON heartbeat
        // so the browser's JS watchdog can detect silent host sleep/network drops on static screens.
        if self.transport.kicked_io.load(Ordering::Acquire) {
            self.record_kicked();
            return false;
        }
        if self.transport.write_failed.load(Ordering::Acquire)
            || write_ws_frame_web_deadline(&mut w, 0x9, b"ping", ping_dl).is_err()
            || write_ws_frame_web_deadline(&mut w, 0x1, br#"{"type":"hb"}"#, ping_dl).is_err()
        {
            self.mark_write_failed();
            return false;
        }
        true
    }

    fn sync_edge_states(&mut self) -> Option<(bool, Option<String>)> {
        let cur_lock_paused = self.state.registry.is_host_lock_paused_web();
        if !self.sync_host_lock_state(cur_lock_paused) {
            return None;
        }
        let cur_target_screen = self.sync_target_screen_state()?;
        if !self.sync_control_state()
            || !self.sync_cursor_mode_state(cur_lock_paused)
            || !self.sync_annotation_state()
        {
            return None;
        }
        Some((cur_lock_paused, cur_target_screen))
    }

    // 2) Push host screen-lock status transitions immediately (Web-specific policy).
    fn sync_host_lock_state(&mut self, cur_lock_paused: bool) -> bool {
        if cur_lock_paused == self.last_sent_lock_paused {
            return true;
        }
        let meta = serde_json::json!({
            "type": "host_lock",
            "locked": cur_lock_paused,
        })
        .to_string();
        if !self.send_text_checked(meta.as_bytes()) {
            return false;
        }
        self.last_sent_lock_paused = cur_lock_paused;
        true
    }

    fn reset_local_muxer(&mut self, fps: u32) {
        self.local_muxer = crate::fmp4::Fmp4Muxer::new(fps.max(1));
        self.local_init_ws_frame = None;
        self.local_mux_epoch = self.local_mux_epoch.wrapping_add(1).max(1);
        self.local_init_sent = false;
        self.local_had_frame_gap = false;
        self.local_last_sig = None;
    }

    fn reset_state_for_screen_switch(&mut self, cur_screen_epoch: u64, has_target: bool) {
        self.last_screen_epoch = cur_screen_epoch;
        self.viewer_awaiting_idr = true;
        self.initial_seed_done = false;
        self.shared_src.reset();
        self.reset_local_muxer(30);
        self.first_frame_sent = false;
        self.screen_started_at = Instant::now();
        self.offscreen_hint_sent = false;
        self.zero_frame_warn_sent = false;
        if has_target {
            self.unregister_p2p_if_needed();
        }
    }

    // 2b) Detect live per-viewer target screen reassignments or standalone VD renames (lock-free epoch check).
    fn sync_target_screen_state(&mut self) -> Option<Option<String>> {
        let cur_screen_epoch = self.sub.screen_epoch();
        let cur_target_screen = self.sub.target_screen();
        let cur_label_epoch = self.state.registry.screen_label_epoch();
        let screen_switched = cur_screen_epoch != self.last_screen_epoch;
        let label_maybe_changed = !screen_switched
            && cur_target_screen.is_some()
            && cur_label_epoch != self.last_screen_label_epoch;
        if screen_switched {
            self.reset_state_for_screen_switch(cur_screen_epoch, cur_target_screen.is_some());
        }
        if screen_switched || label_maybe_changed {
            self.last_screen_label_epoch = cur_label_epoch;
            if !self.push_target_screen_source_meta(cur_target_screen.as_deref(), screen_switched) {
                return None;
            }
            if screen_switched {
                if cur_target_screen.is_none() {
                    self.state.registry.ensure_default_web_capture_ready();
                }
                self.state
                    .registry
                    .request_keyframe_for_target(cur_target_screen.as_deref());
            }
        }
        Some(cur_target_screen)
    }

    fn push_target_screen_source_meta(
        &mut self,
        cur_target_screen: Option<&str>,
        screen_switched: bool,
    ) -> bool {
        let screen_label = self
            .state
            .registry
            .describe_target_screen(cur_target_screen);
        if !screen_switched && self.last_sent_screen_label.as_deref() == Some(screen_label.as_str())
        {
            return true;
        }
        self.last_sent_screen_label = Some(screen_label.clone());
        let meta = serde_json::json!({
            "type": "source",
            "source": cur_target_screen.unwrap_or_else(|| self.state.registry.current_web_stream_source()),
            "target_screen": cur_target_screen,
            "screen_label": screen_label,
            "independent": cur_target_screen == Some("independent")
                || (cur_target_screen.is_none() && self.state.registry.is_web_independent_screen()),
        })
        .to_string();
        self.send_text_checked(meta.as_bytes())
    }

    // 2c) Push remote-control grant/revoke/self-toggle state changes immediately & switch active
    //     controller off P2P relay to direct WS for lower interactive latency.
    fn sync_control_state(&mut self) -> bool {
        let cur_is_ctrl = self.state.registry.is_web_viewer_controller(self.viewer_id);
        let cur_can_toggle = self
            .state
            .registry
            .is_web_viewer_auto_control_pinned(self.viewer_id);
        if cur_is_ctrl == self.last_sent_control && cur_can_toggle == self.last_sent_can_toggle {
            return true;
        }
        if cur_is_ctrl {
            self.unregister_p2p_if_needed();
        }
        let meta = serde_json::json!({
            "type": "control_state",
            "granted": cur_is_ctrl,
            "can_self_toggle_control": cur_can_toggle,
            "can_send_sas": self.state.registry.capabilities().can_send_sas,
        })
        .to_string();
        if !self.send_text_checked(meta.as_bytes()) {
            return false;
        }
        self.last_sent_control = cur_is_ctrl;
        self.last_sent_can_toggle = cur_can_toggle;
        true
    }

    // 2d) Client-side cursor mode (`cursor_mode` JSON edge notification).
    //     Active when `web_client_cursor` hides the server OS cursor in video so the browser
    //     keeps its own native cursor visible without bitmap overlay polling. Virtual displays
    //     always force server-rendered cursor (`forced: true`) to avoid dual-cursor conflicts.
    fn sync_cursor_mode_state(&mut self, cur_lock_paused: bool) -> bool {
        let cur_tab_hidden = self.transport.tab_hidden.load(Ordering::Acquire);
        let cur_forced_vd = self
            .state
            .registry
            .is_web_viewer_virtual_display_target(self.viewer_id);
        let cur_cursor_enabled = if cur_lock_paused || cur_tab_hidden || cur_forced_vd {
            false
        } else {
            self.state
                .registry
                .is_web_viewer_client_cursor_enabled(self.viewer_id)
        };
        if cur_cursor_enabled == self.last_sent_cursor_enabled
            && cur_forced_vd == self.last_sent_cursor_forced_vd
        {
            return true;
        }
        let meta = serde_json::json!({
            "type": "cursor_mode",
            "enabled": cur_cursor_enabled,
            "forced": cur_forced_vd,
        })
        .to_string();
        if !self.send_text_checked(meta.as_bytes()) {
            return false;
        }
        self.last_sent_cursor_enabled = cur_cursor_enabled;
        self.last_sent_cursor_forced_vd = cur_forced_vd;
        true
    }

    // 2e) Bidirectional multi-viewer screen annotations (`annotation_state` edge push).
    //     Defer the initial state until the first video frame has been emitted — or until an
    //     annotation mutates or 250ms elapses on an idle screen — so the initial WS
    //     `init` + `0x01 ftyp` + `0x02 moof` framing order remains strictly preserved.
    fn sync_annotation_state(&mut self) -> bool {
        if self.is_preview_only {
            return true;
        }
        let cur_annot_ver = self.state.registry.annotation_version();
        let cur_annot_screen = self
            .state
            .registry
            .viewer_effective_annotation_screen(self.viewer_id);
        let annot_ready = self.first_frame_sent
            || self.last_sent_media_at.is_some()
            || cur_annot_ver != self.initial_annot_ver
            || self.screen_started_at.elapsed() >= Duration::from_millis(250);
        if !annot_ready
            || (cur_annot_ver == self.last_sent_annot_ver
                && cur_annot_screen == self.last_sent_annot_screen)
        {
            return true;
        }
        let meta = self
            .state
            .registry
            .annotation_state_for_viewer(self.viewer_id)
            .to_string();
        if !self.send_text_checked(meta.as_bytes()) {
            return false;
        }
        self.last_sent_annot_ver = cur_annot_ver;
        self.last_sent_annot_screen = cur_annot_screen;
        true
    }

    fn update_pre_seed_idr_state(
        &mut self,
        cur_lock_paused: bool,
        cur_lock_blocking: bool,
        cur_tab_hidden: bool,
    ) {
        let cur_lock_epoch = self.state.registry.lock_state_epoch();
        if cur_lock_epoch != self.last_lock_epoch {
            self.last_lock_epoch = cur_lock_epoch;
            self.viewer_awaiting_idr = true;
            // Suppress pre-lock static cache seeding across lock transitions (wait for live post-unlock IDR).
            self.initial_seed_done = true;
        }
        let lock_active = cur_lock_paused || cur_lock_blocking;
        if lock_active
            || cur_tab_hidden
            || self.transport.viewer_needs_idr.swap(false, Ordering::AcqRel)
        {
            self.viewer_awaiting_idr = true;
            if lock_active {
                self.initial_seed_done = true;
            }
        }
    }

    // 3) Seed a static cached IDR on initial connect or P2P->WS fallback for instant display,
    //    WITHOUT clearing `viewer_awaiting_idr` (so no stale mid-GOP P-frame can ever pass
    //    before a real live IDR arrives!). Never seed while locked or after a lock-pause transition (P1-A2/P2-B2).
    fn maybe_seed_initial_frame(
        &mut self,
        cur_lock_paused: bool,
        cur_target_screen: Option<&str>,
    ) -> bool {
        let cur_ws_paused = self.ws_direct_paused.load(Ordering::Acquire);
        let cur_tab_hidden = self.transport.tab_hidden.load(Ordering::Acquire);
        let cur_lock_blocking = self.state.registry.is_web_lock_disconnect_blocking();
        self.update_pre_seed_idr_state(cur_lock_paused, cur_lock_blocking, cur_tab_hidden);
        let trigger_seed = !self.initial_seed_done || (self.was_ws_paused && !cur_ws_paused);
        let can_seed = !cur_lock_paused
            && !cur_lock_blocking
            && !cur_tab_hidden
            && !cur_ws_paused
            && !self.transport.kicked_io.load(Ordering::Acquire);
        if !(trigger_seed && can_seed) {
            return true;
        }
        self.initial_seed_done = true;
        self.was_ws_paused = false;
        self.viewer_awaiting_idr = true;
        let ok = match cur_target_screen {
            Some(pinned_id) => self.seed_pinned_cached_frame(pinned_id),
            None => self.seed_shared_cached_frame(),
        };
        if !ok {
            return false;
        }
        self.state
            .registry
            .request_keyframe_for_viewer(self.viewer_id);
        true
    }

    fn seed_pinned_cached_frame(&mut self, pinned_id: &str) -> bool {
        let Some((fps, frame)) = self.state.registry.cached_custom_web_idr_frame(pinned_id) else {
            return true;
        };
        self.local_muxer.set_fps(fps.max(1));
        let Some(chunk) = self
            .local_muxer
            .mux_frame(frame.width, frame.height, &frame.annex_b)
        else {
            return true;
        };
        if let Some(init_seg) = chunk.init_segment {
            self.local_init_ws_frame =
                Some(p2p::build_ws_frame_with_prefix(0x2, 0x01, &init_seg));
        }
        let Some(ref init_ws) = self.local_init_ws_frame else {
            return true;
        };
        let media_ws = p2p::build_ws_frame_with_prefix(
            0x2,
            if chunk.is_keyframe { 0x02 } else { 0x03 },
            &chunk.media_segment,
        );
        let meta = self.build_pinned_init_meta(pinned_id, &chunk.codec, &frame, fps.max(1), true);
        self.local_init_sent = true;
        self.local_last_sig = Some((frame.width, frame.height, chunk.codec.clone()));
        let mut w = self.transport.shared_writer.lock().unwrap();
        if self.transport.kicked_io.load(Ordering::Acquire) {
            drop(w);
            self.record_kicked();
            return false;
        }
        let dl = Instant::now() + Duration::from_secs(5);
        let write_err = write_ws_frame_web_deadline(&mut w, 0x1, meta.as_bytes(), dl).is_err()
            || w.write_vectored_with_deadline(&[init_ws, &media_ws], dl)
                .is_err();
        drop(w);
        if write_err {
            self.mark_write_failed();
            return false;
        }
        self.first_frame_sent = true;
        true
    }

    fn seed_shared_cached_frame(&mut self) -> bool {
        let cur_source = self.state.registry.current_web_stream_source();
        let cur_source_epoch = self.state.registry.web_source_epoch();
        let seed_pkt = self
            .state
            .mux_cache
            .latest_packet_for_source(cur_source, cur_source_epoch)
            .or_else(|| {
                self.state
                    .registry
                    .cached_web_idr_frame()
                    .filter(|(src, ep, _, _)| *src == cur_source && *ep == cur_source_epoch)
                    .and_then(|(src, ep, fps, f)| {
                        self.state.mux_cache.seed_if_empty(src, ep, fps, &f)
                    })
            });
        let Some(pkt) = seed_pkt else {
            return true;
        };
        let is_indep = self.state.registry.is_web_independent_screen();
        let mut w = self.transport.shared_writer.lock().unwrap();
        if self.transport.kicked_io.load(Ordering::Acquire) {
            drop(w);
            self.record_kicked();
            return false;
        }
        let write_err = self
            .shared_src
            .write_pkt(
                &mut w,
                &pkt,
                SharedWriteOpts {
                    cur_source,
                    is_indep,
                    force_init: true,
                    force_reset: true,
                },
            )
            .is_err();
        drop(w);
        if write_err {
            self.mark_write_failed();
            return false;
        }
        self.first_frame_sent = true;
        self.had_frame_gap = true;
        true
    }

    fn poll_and_handle_next_frame(&mut self) -> bool {
        match self
            .sub
            .rx
            .recv_timeout_shared_tagged(Duration::from_millis(120))
        {
            Ok((frame_seq, frame_source_epoch, frame, ov)) => {
                self.handle_received_frame(frame_seq, frame_source_epoch, &frame, ov)
            }
            Err(RecvFrameError::Timeout) => self.handle_recv_timeout(),
            Err(RecvFrameError::Disconnected) => {
                self.handle_recv_disconnected();
                false
            }
        }
    }

    fn handle_received_frame(
        &mut self,
        frame_seq: u64,
        frame_source_epoch: u64,
        frame: &EncodedFrame,
        ov: u64,
    ) -> bool {
        let live_target_screen = self.sub.target_screen();
        let live_screen_epoch = self.sub.screen_epoch();
        if live_screen_epoch != self.last_screen_epoch {
            self.viewer_awaiting_idr = true;
            return true;
        }
        if ov > 0 {
            self.handle_frame_overflow(frame, live_target_screen.is_none(), ov);
        }
        if let Some(ref pinned_id) = live_target_screen {
            self.send_pinned_live_frame(pinned_id, live_screen_epoch, frame_source_epoch, frame)
        } else {
            self.send_shared_live_frame(frame_seq, frame_source_epoch, frame)
        }
    }

    fn handle_frame_overflow(&mut self, frame: &EncodedFrame, is_default_stream: bool, ov: u64) {
        self.had_frame_gap = true;
        if !is_default_stream {
            self.local_had_frame_gap = true;
        }
        let got_fresh_idr =
            frame.is_keyframe && crate::protocol::annexb::is_self_contained_idr(&frame.annex_b);
        if !got_fresh_idr {
            self.viewer_awaiting_idr = true;
        }
        if is_default_stream
            && matches!(
                self.state.registry.current_web_stream_source(),
                "standalone" | "main"
            )
        {
            self.state.registry.record_web_viewer_write_sample(0, ov);
        }
    }

    fn gate_pinned_live_frame(
        &mut self,
        pinned_id: &str,
        live_screen_epoch: u64,
        frame_source_epoch: u64,
        frame: &EncodedFrame,
    ) -> bool {
        // Drop frames tagged with an older per-viewer screen_epoch (from before a screen switch).
        if frame_source_epoch != live_screen_epoch {
            self.viewer_awaiting_idr = true;
            return false;
        }
        let post_lock_epoch = self.state.registry.lock_state_epoch();
        if post_lock_epoch != self.last_lock_epoch {
            self.last_lock_epoch = post_lock_epoch;
            self.viewer_awaiting_idr = true;
            self.local_had_frame_gap = true;
        }
        if self.transport.viewer_needs_idr.swap(false, Ordering::AcqRel) {
            self.viewer_awaiting_idr = true;
        }
        if self.state.registry.is_host_lock_paused_web()
            || self.state.registry.is_web_lock_disconnect_blocking()
            || self.transport.tab_hidden.load(Ordering::Acquire)
        {
            self.viewer_awaiting_idr = true;
            self.local_had_frame_gap = true;
            return false;
        }
        if self.viewer_awaiting_idr && !frame.is_keyframe {
            self.throttled_request_keyframe(Some(pinned_id), 300);
            return false;
        }
        true
    }

    fn send_pinned_live_frame(
        &mut self,
        pinned_id: &str,
        live_screen_epoch: u64,
        frame_source_epoch: u64,
        frame: &EncodedFrame,
    ) -> bool {
        if !self.gate_pinned_live_frame(pinned_id, live_screen_epoch, frame_source_epoch, frame) {
            return true;
        }
        let vs = self.state.registry.video_settings();
        let cur_fps = if pinned_id.starts_with("ipad:") {
            vs.fps.max(1)
        } else {
            vs.web_fps.max(1)
        };
        if self.local_had_frame_gap && frame.is_keyframe {
            self.reset_local_muxer(cur_fps);
        }
        self.local_muxer.set_fps(cur_fps);
        let Some(mut chunk) = self
            .local_muxer
            .mux_frame(frame.width, frame.height, &frame.annex_b)
        else {
            self.viewer_awaiting_idr = true;
            return true;
        };
        let same_sig_reinit = self.local_init_sent
            && chunk.init_segment.is_some()
            && chunk.is_keyframe
            && self
                .local_last_sig
                .as_ref()
                .is_some_and(|(w, h, c)| *w == frame.width && *h == frame.height && c == &chunk.codec);
        if same_sig_reinit {
            self.reset_local_muxer(cur_fps);
            let Some(fresh) = self
                .local_muxer
                .mux_frame(frame.width, frame.height, &frame.annex_b)
            else {
                self.viewer_awaiting_idr = true;
                return true;
            };
            chunk = fresh;
        }
        let mut send_init = !self.local_init_sent;
        if let Some(init_seg) = chunk.init_segment {
            self.local_init_ws_frame =
                Some(p2p::build_ws_frame_with_prefix(0x2, 0x01, &init_seg));
            self.local_last_sig = Some((frame.width, frame.height, chunk.codec.clone()));
            send_init = true;
        }
        let media_ws = p2p::build_ws_frame_with_prefix(
            0x2,
            if chunk.is_keyframe { 0x02 } else { 0x03 },
            &chunk.media_segment,
        );
        let send_t0 = Instant::now();
        if !self.write_pinned_media(pinned_id, cur_fps, frame, &chunk.codec, send_init, &media_ws) {
            return false;
        }
        self.record_media_metrics(chunk.is_keyframe, chunk.media_segment.len(), send_t0.elapsed());
        self.first_frame_sent = true;
        if chunk.is_keyframe {
            self.viewer_awaiting_idr = false;
        }
        true
    }

    fn write_pinned_media(
        &mut self,
        pinned_id: &str,
        cur_fps: u32,
        frame: &EncodedFrame,
        codec: &str,
        send_init: bool,
        media_ws: &[u8],
    ) -> bool {
        let mut w = self.transport.shared_writer.lock().unwrap();
        if self.transport.kicked_io.load(Ordering::Acquire) {
            drop(w);
            self.record_kicked();
            return false;
        }
        let dl = Instant::now() + Duration::from_secs(5);
        let write_res = if send_init {
            if let Some(ref init_ws) = self.local_init_ws_frame {
                let meta = self.build_pinned_init_meta(
                    pinned_id,
                    codec,
                    frame,
                    cur_fps,
                    !self.local_init_sent,
                );
                self.local_init_sent = true;
                write_ws_frame_web_deadline(&mut w, 0x1, meta.as_bytes(), dl)
                    .and_then(|_| w.write_vectored_with_deadline(&[init_ws, media_ws], dl))
            } else {
                Ok(())
            }
        } else {
            w.write_vectored_with_deadline(&[media_ws], dl)
        };
        drop(w);
        if write_res.is_err() {
            self.mark_write_failed();
            return false;
        }
        true
    }

    fn gate_shared_live_frame(&mut self, frame_source_epoch: u64, frame: &EncodedFrame) -> bool {
        // Drop stale frames emitted before the latest source/mode/owner transition (P1-B1).
        let active_source_epoch = self.state.registry.web_source_epoch();
        if frame_source_epoch != 0 && frame_source_epoch != active_source_epoch {
            self.viewer_awaiting_idr = true;
            self.had_frame_gap = true;
            self.throttled_request_keyframe(None, 300);
            return false;
        }
        let post_lock_epoch = self.state.registry.lock_state_epoch();
        if post_lock_epoch != self.last_lock_epoch {
            self.last_lock_epoch = post_lock_epoch;
            self.viewer_awaiting_idr = true;
            self.had_frame_gap = true;
        }
        if self.transport.viewer_needs_idr.swap(false, Ordering::AcqRel) {
            self.viewer_awaiting_idr = true;
        }
        if self.state.registry.is_host_lock_paused_web()
            || self.state.registry.is_web_lock_disconnect_blocking()
        {
            self.viewer_awaiting_idr = true;
            self.had_frame_gap = true;
            return false;
        }
        if self.transport.tab_hidden.load(Ordering::Acquire) {
            self.viewer_awaiting_idr = true;
            self.had_frame_gap = true;
            return false;
        }
        if self.ws_direct_paused.load(Ordering::Acquire) {
            self.was_ws_paused = true;
            self.viewer_awaiting_idr = true;
            self.had_frame_gap = true;
            return false;
        }
        if self.viewer_awaiting_idr && !frame.is_keyframe {
            self.throttled_request_keyframe(None, 300);
            return false;
        }
        true
    }

    fn send_shared_live_frame(
        &mut self,
        frame_seq: u64,
        frame_source_epoch: u64,
        frame: &EncodedFrame,
    ) -> bool {
        if !self.gate_shared_live_frame(frame_source_epoch, frame) {
            return true;
        }
        let force_init = self.was_ws_paused;
        self.was_ws_paused = false;
        let cur_source = self.state.registry.current_web_stream_source();
        if cur_source == "idle" {
            self.viewer_awaiting_idr = true;
            return true;
        }
        let vs = self.state.registry.video_settings();
        let cur_fps = if matches!(cur_source, "standalone" | "main") {
            vs.web_fps.max(1)
        } else {
            vs.fps.max(1)
        };
        let is_indep = self.state.registry.is_web_independent_screen();
        if self
            .shared_src
            .last_sent_source
            .is_some_and(|(s, _)| s != cur_source)
        {
            self.viewer_awaiting_idr = true;
        }
        // Drop non-IDR P-frames BEFORE invoking `mux_or_get` so a stale old-source P-frame
        // never resets `SharedWebMuxer` on a live source switch (BUG-B2-3).
        if self.viewer_awaiting_idr && !frame.is_keyframe {
            self.throttled_request_keyframe(None, 300);
            return true;
        }
        let post_source_epoch = self.state.registry.web_source_epoch();
        if frame_source_epoch != 0 && frame_source_epoch != post_source_epoch {
            self.viewer_awaiting_idr = true;
            return true;
        }
        let eff_source_epoch = if frame_source_epoch != 0 {
            frame_source_epoch
        } else {
            post_source_epoch
        };
        let Some(pkt) = self.state.mux_cache.mux_or_get(
            frame_seq,
            cur_source,
            eff_source_epoch,
            cur_fps,
            frame,
        ) else {
            self.viewer_awaiting_idr = true;
            return true;
        };
        self.deliver_shared_packet(&pkt, cur_source, is_indep, force_init, frame.annex_b.len())
    }

    fn deliver_shared_packet(
        &mut self,
        pkt: &p2p::MuxedWsPacket,
        cur_source: &'static str,
        is_indep: bool,
        force_init: bool,
        annex_b_len: usize,
    ) -> bool {
        if self.shared_src.last_sent_epoch != 0 && self.shared_src.last_sent_epoch != pkt.epoch {
            self.viewer_awaiting_idr = true;
        }
        if self.viewer_awaiting_idr && !pkt.is_keyframe {
            self.throttled_request_keyframe(None, 300);
            return true;
        }
        let send_t0 = Instant::now();
        let mut w = self.transport.shared_writer.lock().unwrap();
        if self.transport.kicked_io.load(Ordering::Acquire) {
            drop(w);
            self.record_kicked();
            return false;
        }
        let force_reset = self.had_frame_gap && pkt.is_keyframe;
        let write_err = self
            .shared_src
            .write_pkt(
                &mut w,
                pkt,
                SharedWriteOpts {
                    cur_source,
                    is_indep,
                    force_init,
                    force_reset,
                },
            )
            .is_err();
        drop(w);
        if write_err {
            self.mark_write_failed();
            return false;
        }
        let write_elapsed = send_t0.elapsed();
        self.record_media_metrics(pkt.is_keyframe, annex_b_len, write_elapsed);
        self.first_frame_sent = true;
        if pkt.is_keyframe {
            self.viewer_awaiting_idr = false;
            self.had_frame_gap = false;
        }
        if matches!(cur_source, "standalone" | "main") {
            let write_ms = write_elapsed.as_millis() as u64;
            self.state
                .registry
                .record_web_viewer_write_sample(write_ms, 0);
        }
        true
    }

    fn handle_recv_timeout(&mut self) -> bool {
        let cur_ws_p = self.ws_direct_paused.load(Ordering::Acquire);
        let active_viewing = !self.transport.tab_hidden.load(Ordering::Acquire)
            && !self.state.registry.is_host_lock_paused_web()
            && !self.state.registry.is_web_lock_disconnect_blocking();
        self.maybe_retry_timeout_keyframe(cur_ws_p, active_viewing);
        if !self.maybe_send_offscreen_window_hint(active_viewing) {
            return false;
        }
        self.maybe_warn_zero_frames_after_3s(cur_ws_p, active_viewing);
        self.maybe_push_default_source_change()
    }

    fn maybe_retry_timeout_keyframe(&mut self, cur_ws_p: bool, active_viewing: bool) {
        if cur_ws_p {
            self.was_ws_paused = true;
        } else if self.viewer_awaiting_idr
            && active_viewing
            && self.last_kf_req.elapsed() >= Duration::from_millis(500)
        {
            // Retry keyframe request on static screens so a missed <80ms edge never stalls.
            self.last_kf_req = Instant::now();
            self.state
                .registry
                .request_keyframe_for_viewer(self.viewer_id);
        }
    }

    fn maybe_send_offscreen_window_hint(&mut self, active_viewing: bool) -> bool {
        if self.local_init_sent
            || self.offscreen_hint_sent
            || !active_viewing
            || self.screen_started_at.elapsed() < Duration::from_millis(2500)
        {
            return true;
        }
        let Some(ref target) = self.sub.target_screen() else {
            return true;
        };
        if !target.starts_with("window:") || !self.state.registry.is_target_window_offscreen(target)
        {
            return true;
        }
        self.offscreen_hint_sent = true;
        self.zero_frame_warn_sent = true;
        crate::log_events::emit(crate::log_events::LogEvent::WindowOffscreenOrMinimized {
            target: crate::log_events::Public(target),
        });
        let hint = serde_json::json!({
            "type": "capture_hint",
            "code": "window_offscreen",
            "message": "目标窗口已最小化或位于其他桌面，macOS 无法采集隐藏窗口画面，请先在 Mac 上切回前台",
        })
        .to_string();
        self.send_text_checked(hint.as_bytes())
    }

    fn maybe_warn_zero_frames_after_3s(&mut self, cur_ws_p: bool, active_viewing: bool) {
        if self.first_frame_sent
            || self.zero_frame_warn_sent
            || cur_ws_p
            || !active_viewing
            || self.screen_started_at.elapsed() < Duration::from_secs(3)
        {
            return;
        }
        self.zero_frame_warn_sent = true;
        let cur_target_desc = self
            .sub
            .target_screen()
            .unwrap_or_else(|| self.state.registry.current_web_stream_source().to_string());
        crate::log_events::emit(crate::log_events::LogEvent::WebWsZeroFramesAfter3s {
            viewer_id: crate::log_events::Public(self.viewer_id),
            target: crate::log_events::Public(cur_target_desc.as_str()),
        });
    }

    fn maybe_push_default_source_change(&mut self) -> bool {
        if self.sub.target_screen().is_some() {
            return true;
        }
        let cur_source = self.state.registry.current_web_stream_source();
        let is_indep = self.state.registry.is_web_independent_screen();
        if self.shared_src.last_sent_source.is_none()
            || self.shared_src.last_sent_source == Some((cur_source, is_indep))
        {
            return true;
        }
        self.viewer_awaiting_idr = true;
        let meta = serde_json::json!({
            "type": "source",
            "source": cur_source,
            "independent": is_indep,
        })
        .to_string();
        self.shared_src.last_sent_source = Some((cur_source, is_indep));
        self.send_text_checked(meta.as_bytes())
    }

    fn handle_recv_disconnected(&mut self) {
        if self.state.registry.is_web_lock_disconnect_blocking() {
            info!(
                "[web {}] Viewer stream disconnected because host screen locked (viewer_id={})",
                self.peer, self.viewer_id
            );
            self.kicked_by_lock = true;
        } else {
            info!(
                "[web {}] Viewer stream kicked/disconnected (viewer_id={})",
                self.peer, self.viewer_id
            );
            self.kicked_by_admin = true;
        }
    }
}

fn cleanup_ws_session(
    viewer_id: u64,
    state: &WebState,
    sub: SubFinishGuard<'_>,
    transport: &WsTransport,
    reader_handle: thread::JoinHandle<()>,
    exit: WsSessionExit,
) {
    transport.closed.store(true, Ordering::SeqCst);
    // Unregister from P2P hub FIRST so downstream children immediately restore direct WS video
    // before `drop(sub)` runs any blocking virtual-display/capture teardown.
    if exit.p2p_registered {
        let _remaining_viewers = state
            .p2p
            .unregister_and_maybe_reset(viewer_id, || state.mux_cache.reset());
    }
    drop(sub);
    state.registry.cleanup_viewer_annotation_state(viewer_id);
    if !exit.write_failed && !transport.write_failed.load(Ordering::Acquire) {
        if let Ok(mut w) = transport.shared_writer.try_lock() {
            if !transport.close_sent.swap(true, Ordering::AcqRel) {
                let close_payload: &[u8] = if exit.kicked_by_lock {
                    // Custom RFC 6455 close code 4002 ("host screen locked") so viewer stops auto-reconnecting.
                    &4002u16.to_be_bytes()
                } else if exit.kicked_by_admin {
                    // Custom RFC 6455 close code 4001 ("kicked by admin") so viewer stops auto-reconnecting.
                    &4001u16.to_be_bytes()
                } else {
                    &[]
                };
                let _ = write_ws_frame_web_deadline(
                    &mut w,
                    0x8,
                    close_payload,
                    Instant::now() + Duration::from_millis(200),
                );
            }
        }
    }
    // Always shut down lock-free so any blocked `reader_handle` Pong/read unblocks immediately.
    abort_socket_io(&transport.shutdown_sock);
    let _ = reader_handle.join();
}

/// Upgrade HTTP/1.1 connection to RFC 6455 WebSocket and stream extended display fMP4 frames.
#[allow(clippy::too_many_arguments)]
pub(super) fn handle_ws_stream(
    mut stream: WebStream,
    peer: SocketAddr,
    headers: &HashMap<String, String>,
    ws_auth: WsAuth,
    viewer_fingerprint: Option<String>,
    viewer_label: Option<String>,
    initial_target_screen: Option<String>,
    is_preview_only: bool,
    is_admin_pip: bool,
    state: Arc<WebState>,
    stop_a: Arc<AtomicBool>,
    stop_g: Arc<AtomicBool>,
) -> Result<()> {
    let Some(ws_key) =
        validate_ws_upgrade_preconditions(&mut stream, headers, &state, &stop_a, &stop_g)?
    else {
        return Ok(());
    };
    let session_tag = ws_auth_session_tag(&ws_auth);
    let is_admin_ws = ws_auth_is_admin(&ws_auth);
    let sub = match state.registry.subscribe_web_stream_for_screen(
        peer.to_string(),
        session_tag,
        viewer_fingerprint.clone(),
        viewer_label,
        is_admin_ws,
        initial_target_screen.as_deref(),
        is_preview_only,
        is_admin_pip,
    ) {
        Ok(s) => s,
        Err(e) => {
            let err_msg = format!("{e:#}");
            crate::log_events::emit(crate::log_events::LogEvent::WebWsStreamRejected {
                peer: crate::log_events::Sensitive(&peer),
                err: crate::log_events::Scrubbed(&err_msg),
            });
            return send_json(
                &mut stream,
                "429 Too Many Requests",
                &[],
                &serde_json::json!({ "error": format!("{e:#}") }),
            );
        }
    };
    let _preview_attach_guard = if let WsAuth::PreviewCookie(ref tok) = ws_auth {
        state.preview_ws_attached(tok);
        Some(PreviewAttachGuard {
            state: state.as_ref(),
            token: Some(tok.clone()),
        })
    } else {
        None
    };
    let sub = SubFinishGuard {
        sub: Some(sub),
        registry: &state.registry,
    };
    if !post_sub_auth_allowed(
        &ws_auth,
        is_admin_ws,
        viewer_fingerprint.as_deref(),
        is_preview_only,
        &state,
    ) || is_ws_stopping(&state, &stop_a, &stop_g)
    {
        drop(sub);
        return send_response(
            &mut stream,
            "401 Unauthorized",
            "text/plain",
            &[],
            b"viewer session revoked during upgrade",
        );
    }
    if !is_preview_only
        && viewer_fingerprint
            .as_deref()
            .is_some_and(|fp| state.consume_web_viewer_once_control(fp))
    {
        let _ = state.registry.set_web_viewer_control(sub.id, true);
    }
    complete_ws_upgrade(&mut stream, ws_key)?;
    info!(
        "[web {peer}] Extended-screen WebSocket stream started (viewer_id={})",
        sub.id
    );

    let (ws_reader, ws_writer, raw_shutdown_sock) = stream.into_ws_split()?;
    let transport = WsTransport::new(ws_writer, raw_shutdown_sock);
    if !register_ws_unblock_hook(&state.registry, sub.id, &transport) {
        let close_code: u16 = if state.registry.is_web_lock_disconnect_blocking() {
            4002
        } else {
            4001
        };
        drop(sub);
        send_kicked_close_and_shutdown(&transport, close_code);
        return Ok(());
    }

    let ws_started_at = Instant::now();
    let ws_started_wall = unix_now_secs();
    let viewer_id = sub.id;
    let (sig_rx, p2p_registered, ws_direct_paused) = register_ws_p2p(&state, viewer_id, &sub);

    // Reader thread handles client Ping/Pong/Close frames AND P2P/stream JSON control frames with a
    // short 2s read timeout so shutdown is prompt and frozen tabs are evicted within 45s.
    let preview_tok = match &ws_auth {
        WsAuth::PreviewCookie(tok) => Some(tok.clone()),
        _ => None,
    };
    let reader_ctx = WsReaderContext {
        viewer_id,
        ws_started_at,
        is_admin: is_admin_ws,
        preview_tok,
        closed: transport.closed.clone(),
        writer: transport.shared_writer.clone(),
        write_failed: transport.write_failed.clone(),
        close_sent: transport.close_sent.clone(),
        kicked_io: transport.kicked_io.clone(),
        waker: sub.rx.waker(),
        last_pong_ms: transport.last_pong_ms.clone(),
        state: state.clone(),
        tab_hidden: transport.tab_hidden.clone(),
        needs_idr: transport.viewer_needs_idr.clone(),
    };
    let _ = ws_reader.set_read_timeout(Some(Duration::from_secs(2)));
    let reader_handle = thread::spawn(move || reader_ctx.run_loop(ws_reader));

    let now = Instant::now();
    let session = WsStreamSession {
        peer,
        viewer_id,
        ws_auth: &ws_auth,
        viewer_fingerprint: viewer_fingerprint.as_deref(),
        is_preview_only,
        state: &state,
        sub: &sub,
        transport: &transport,
        sig_rx,
        p2p_registered,
        ws_direct_paused,
        ws_started_at,
        ws_started_wall,
        last_ping: now,
        last_seen_pong_ms: 0,
        pings_sent_since_pong: 0,
        last_sent_control: false,
        last_sent_can_toggle: false,
        last_sent_cursor_enabled: false,
        last_sent_cursor_forced_vd: false,
        initial_annot_ver: state.registry.annotation_version(),
        last_sent_annot_ver: 0,
        last_sent_annot_screen: String::new(),
        shared_src: SharedSourceState::new(),
        last_sent_lock_paused: false,
        last_lock_epoch: state.registry.lock_state_epoch(),
        last_screen_epoch: sub.screen_epoch(),
        last_sent_screen_label: None,
        last_screen_label_epoch: state.registry.screen_label_epoch(),
        local_muxer: crate::fmp4::Fmp4Muxer::new(30),
        local_init_ws_frame: None,
        local_mux_epoch: 1,
        local_init_sent: false,
        local_had_frame_gap: false,
        local_last_sig: None,
        first_frame_sent: false,
        last_sent_media_at: None,
        screen_started_at: now,
        offscreen_hint_sent: false,
        zero_frame_warn_sent: false,
        was_ws_paused: false,
        had_frame_gap: false,
        initial_seed_done: false,
        viewer_awaiting_idr: true,
        last_kf_req: now - Duration::from_secs(1),
        kicked_by_admin: false,
        kicked_by_lock: false,
        write_failed: false,
    };
    let exit = session.run(&stop_a, &stop_g);
    cleanup_ws_session(viewer_id, &state, sub, &transport, reader_handle, exit);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::{start_web_server, LogBuffer, SessionRegistry};
    use std::io::{Read, Write};
    use std::net::TcpStream;

    struct PingOverrideGuard;
    impl Drop for PingOverrideGuard {
        fn drop(&mut self) {
            TEST_WS_PING_INTERVAL_MS.store(0, Ordering::Release);
            TEST_WS_PONG_TIMEOUT_MS.store(0, Ordering::Release);
        }
    }

    fn read_ws_frame_client(sock: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 2];
        sock.read_exact(&mut hdr)?;
        let opcode = hdr[0] & 0x0F;
        let len_code = hdr[1] & 0x7F;
        let len = match len_code {
            126 => {
                let mut b = [0u8; 2];
                sock.read_exact(&mut b)?;
                u16::from_be_bytes(b) as usize
            }
            127 => {
                let mut b = [0u8; 8];
                sock.read_exact(&mut b)?;
                u64::from_be_bytes(b) as usize
            }
            n => n as usize,
        };
        let mut payload = vec![0u8; len];
        if len > 0 {
            sock.read_exact(&mut payload)?;
        }
        Ok((opcode, payload))
    }

    fn send_masked_ws_frame(sock: &mut TcpStream, opcode: u8, payload: &[u8]) -> std::io::Result<()> {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut buf = Vec::with_capacity(14 + payload.len());
        buf.push(0x80 | (opcode & 0x0F));
        if payload.len() < 126 {
            buf.push(0x80 | (payload.len() as u8));
        } else {
            buf.push(0x80 | 126);
            buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        buf.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            buf.push(b ^ mask[i & 3]);
        }
        sock.write_all(&buf)
    }

    fn ws_connect(addr: SocketAddr, path: &str) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(600))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        let mut b = [0u8; 1];
        while !resp.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            resp.push(b[0]);
        }
        let head = String::from_utf8_lossy(&resp);
        assert!(head.starts_with("HTTP/1.1 101"), "expected 101, got: {head}");
        s
    }

    #[test]
    fn pinned_pip_high_fps_stream_sends_pings_and_survives_pong_timeout() {
        use clap::Parser;

        let _guard = PingOverrideGuard;
        TEST_WS_PING_INTERVAL_MS.store(60, Ordering::Release);
        TEST_WS_PONG_TIMEOUT_MS.store(180, Ordering::Release);

        let mut cfg = crate::config::AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock));
        let vd = reg
            .create_standalone_virtual_display("PiP测试屏", 640, 360)
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let mut web = start_web_server(
            "127.0.0.1:0",
            None,
            None,
            reg.clone(),
            LogBuffer::new(),
            stop.clone(),
        )
        .unwrap();
        let addr = web.addr;

        // 1) Healthy pinned PiP client replying Pong to Pings must receive >=2 Pings + >=2 `hb`
        //    even while continuous 30fps frames arrive every ~33ms, and stay alive well past 180ms!
        let ws_path = format!("/api/admin/screens/ws?screen=vd:{}", vd.id);
        let mut sock = ws_connect(addr, &ws_path);
        let start = Instant::now();
        let mut pings = 0usize;
        let mut hbs = 0usize;
        let mut media_frames = 0usize;
        while start.elapsed() < Duration::from_millis(360) {
            let (op, payload) = read_ws_frame_client(&mut sock)
                .expect("healthy pinned PiP WS must NOT be closed by false Pong timeout");
            match op {
                0x9 => {
                    pings += 1;
                    send_masked_ws_frame(&mut sock, 0xA, &payload).unwrap();
                }
                0x1 => {
                    if payload == br#"{"type":"hb"}"# {
                        hbs += 1;
                    }
                }
                0x2 => {
                    media_frames += 1;
                }
                0x8 => panic!("server unexpectedly closed healthy pinned PiP WebSocket"),
                _ => {}
            }
        }
        assert!(
            media_frames >= 3,
            "expected continuous pinned video frames, got {media_frames}"
        );
        assert!(
            pings >= 2 && hbs >= 2,
            "pinned PiP high-FPS stream must still send periodic Pings & heartbeats (pings={pings}, hbs={hbs})"
        );
        drop(sock);

        // 2) Frozen client ignoring Pings must still be evicted promptly once >pong_timeout_ms elapses
        let mut frozen = ws_connect(addr, &ws_path);
        let frozen_start = Instant::now();
        let mut frozen_closed = false;
        while frozen_start.elapsed() < Duration::from_millis(1200) {
            match read_ws_frame_client(&mut frozen) {
                Ok((0x8, _)) | Err(_) => {
                    frozen_closed = true;
                    break;
                }
                Ok(_) => {}
            }
        }
        assert!(
            frozen_closed,
            "frozen pinned PiP WebSocket ignoring Pings must still be closed by server watchdog"
        );

        stop.store(true, Ordering::SeqCst);
        reg.close_all();
        web.stop();
    }
}
