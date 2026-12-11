use super::http::{
    compute_ws_accept, read_ws_control_frame_web_deadline, send_json, send_response,
    write_ws_frame_web_deadline,
};
use super::p2p::{self, MAX_SIGNAL_PAYLOAD_BYTES};
use super::tls::{WebStream, WebWriteHalf};
use super::{unix_now_secs, WebState, SESSION_TTL};
use crate::platform::RecvFrameError;
use anyhow::Result;
use std::collections::HashMap;
use std::net::{Shutdown, SocketAddr};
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
    let Some(ws_key) = headers.get("sec-websocket-key") else {
        return send_response(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            &[],
            b"missing Sec-WebSocket-Key",
        );
    };
    if stop_a.load(Ordering::Acquire)
        || stop_g.load(Ordering::Acquire)
        || state.stopping.load(Ordering::Acquire)
    {
        return send_response(
            &mut stream,
            "503 Service Unavailable",
            "text/plain",
            &[],
            b"server is shutting down",
        );
    }
    let session_tag = match &ws_auth {
        WsAuth::AdminCookie(tok) | WsAuth::ViewerCookie(tok) | WsAuth::PreviewCookie(tok) => {
            Some(tok.clone())
        }
        WsAuth::LoopbackAdmin | WsAuth::QueryViewToken(_) => None,
    };
    let is_admin_ws = matches!(
        ws_auth,
        WsAuth::AdminCookie(_) | WsAuth::PreviewCookie(_) | WsAuth::LoopbackAdmin
    );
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
                if self.registry.is_web_client_cursor() {
                    self.registry.sync_web_captures_show_cursor();
                }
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
    // `set_view_token` rotation/disable or `web_require_approval` flip can never slip past `kick_external_web_viewers`.
    let post_sub_auth_ok = match &ws_auth {
        WsAuth::AdminCookie(tok) => state.verify_admin_cookie(Some(tok)),
        WsAuth::ViewerCookie(tok) => state.verify_viewer_cookie(Some(tok)),
        WsAuth::PreviewCookie(tok) => state.verify_preview_cookie(Some(tok)).is_some(),
        WsAuth::LoopbackAdmin => true,
        WsAuth::QueryViewToken(tok_gen) => {
            state.view_token.lock().unwrap().is_some()
                && state.view_token_gen.load(Ordering::Acquire) == *tok_gen
        }
    };
    let post_sub_approval_ok =
        is_admin_ws || state.is_web_viewer_approved(false, viewer_fingerprint.as_deref());
    if !post_sub_auth_ok
        || !post_sub_approval_ok
        || (!is_preview_only && state.registry.max_web_viewers() == 0)
        || state.registry.is_low_power()
        || stop_a.load(Ordering::Acquire)
        || stop_g.load(Ordering::Acquire)
        || state.stopping.load(Ordering::Acquire)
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

    info!(
        "[web {peer}] Extended-screen WebSocket stream started (viewer_id={})",
        sub.id
    );

    let closed = Arc::new(AtomicBool::new(false));
    let kicked_io = Arc::new(AtomicBool::new(false));
    let (mut ws_reader, ws_writer, raw_shutdown_sock) = stream.into_ws_split()?;
    let shutdown_sock = Arc::new(raw_shutdown_sock);
    let shared_writer = Arc::new(Mutex::new(ws_writer));
    // Register a lock-free kick hook that marks `kicked_io` and immediately shuts down the TCP
    // socket ONLY if a thread is currently wedged inside `shared_writer.lock()` (e.g. zero-window
    // slow reader), while allowing healthy idle viewers to deliver a clean RFC 6455 4001/4002 Close frame.
    {
        let sw_chk = shared_writer.clone();
        let sock_chk = shutdown_sock.clone();
        let kicked_c = kicked_io.clone();
        let registered = state
            .registry
            .set_web_viewer_unblock_hook(sub.id, Arc::new(move || {
                kicked_c.store(true, Ordering::SeqCst);
                if sw_chk.try_lock().is_err() {
                    let _ = sock_chk.shutdown(Shutdown::Both);
                }
            }));
        if !registered {
            let close_code: u16 = if state.registry.is_web_lock_disconnect_blocking() {
                4002
            } else {
                4001
            };
            drop(sub);
            if let Ok(mut w) = shared_writer.try_lock() {
                let _ = write_ws_frame_web_deadline(
                    &mut w,
                    0x8,
                    &close_code.to_be_bytes(),
                    Instant::now() + Duration::from_millis(200),
                );
            }
            let _ = shutdown_sock.shutdown(Shutdown::Both);
            return Ok(());
        }
    }
    let ws_started_at = Instant::now();
    let ws_started_wall = unix_now_secs();
    let last_pong_ms = Arc::new(AtomicU64::new(0));

    // Register viewer with the LAN P2P relay hub ONLY when following the default shared stream
    // (viewers pinned to an individual screen must never cross-relay different displays).
    let (sig_tx, sig_rx) = std::sync::mpsc::sync_channel::<String>(64);
    let viewer_id = sub.id;
    let mut p2p_registered = sub.target_screen().is_none();
    let ws_direct_paused = if p2p_registered {
        state.p2p.register(viewer_id, sig_tx, sub.rx.waker())
    } else {
        Arc::new(AtomicBool::new(false))
    };

    // Reader thread handles client Ping/Pong/Close frames AND P2P/stream JSON control frames with a
    // short 2s read timeout so shutdown is prompt and frozen tabs are evicted within 45s.
    let tab_hidden = Arc::new(AtomicBool::new(false));
    let viewer_needs_idr = Arc::new(AtomicBool::new(true));
    let reader_closed = closed.clone();
    let reader_writer = shared_writer.clone();
    let reader_write_failed = Arc::new(AtomicBool::new(false));
    let main_write_failed = reader_write_failed.clone();
    let close_sent = Arc::new(AtomicBool::new(false));
    let reader_close_sent = close_sent.clone();
    let reader_kicked = kicked_io.clone();
    let reader_waker = sub.rx.waker();
    let reader_pong = last_pong_ms.clone();
    let reader_p2p = state.p2p.clone();
    let reader_registry = state.registry.clone();
    let reader_state = state.clone();
    let reader_is_admin = is_admin_ws;
    let reader_preview_tok = match &ws_auth {
        WsAuth::PreviewCookie(tok) => Some(tok.clone()),
        _ => None,
    };
    let reader_tab_hidden = tab_hidden.clone();
    let reader_needs_idr = viewer_needs_idr.clone();
    let _ = ws_reader.set_read_timeout(Some(Duration::from_secs(2)));
    let reader_handle = thread::spawn(move || {
        let mut ctrl_win_start = Instant::now();
        let mut ctrl_win_count: u32 = 0;
        let mut sig_win_count: u32 = 0;
        let mut input_win_count: u32 = 0;
        let mut ping_sec: u64 = 0;
        let mut ping_count: u32 = 0;
        let mut last_idr_req = Instant::now() - Duration::from_secs(1);
        let mut last_vis_req = Instant::now() - Duration::from_secs(1);
        while !reader_closed.load(Ordering::Relaxed) {
            match read_ws_control_frame_web_deadline(
                &mut ws_reader,
                Duration::from_secs(2),
                Duration::from_secs(5),
            ) {
                Ok(Some((opcode, payload))) => {
                    let now_ms = ws_started_at.elapsed().as_millis() as u64;
                    match opcode {
                        0x1 => {
                            reader_pong.store(now_ms, Ordering::Release);
                            const MAX_CLIPBOARD_WS_PAYLOAD: usize =
                                crate::platform::MAX_CLIPBOARD_BYTES + 4096;
                            if payload.len() <= MAX_CLIPBOARD_WS_PAYLOAD {
                                if ctrl_win_start.elapsed() >= Duration::from_secs(1) {
                                    ctrl_win_start = Instant::now();
                                    ctrl_win_count = 0;
                                    sig_win_count = 0;
                                    input_win_count = 0;
                                }
                                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&payload)
                                {
                                    let msg_type = val.get("type").and_then(|v| v.as_str());
                                    if msg_type != Some("clipboard_write")
                                        && payload.len() > MAX_SIGNAL_PAYLOAD_BYTES
                                    {
                                        continue;
                                    }
                                    if msg_type == Some("p2p_signal") {
                                        sig_win_count = sig_win_count.saturating_add(1);
                                        if sig_win_count > 200 {
                                            continue;
                                        }
                                    } else if msg_type == Some("input") {
                                        if payload.len() > 512 {
                                            continue;
                                        }
                                        input_win_count = input_win_count.saturating_add(1);
                                        if input_win_count > 160 {
                                            continue;
                                        }
                                    } else {
                                        ctrl_win_count = ctrl_win_count.saturating_add(1);
                                        if ctrl_win_count > 40 {
                                            continue;
                                        }
                                    }
                                    match msg_type {
                                        Some("p2p_hello") => {
                                            let supported = val
                                                .get("supported")
                                                .and_then(|v| v.as_bool())
                                                .unwrap_or(false);
                                            let can_relay = val
                                                .get("can_relay")
                                                .and_then(|v| v.as_bool())
                                                .unwrap_or(false);
                                            let relay_priority = val
                                                .get("relay_priority")
                                                .and_then(|v| v.as_u64())
                                                .map(|v| v.min(2) as u8)
                                                .unwrap_or(if can_relay { 2 } else { 0 });
                                            reader_p2p.on_hello_with_priority(
                                                viewer_id,
                                                supported,
                                                relay_priority,
                                            );
                                        }
                                        Some("p2p_caps") => {
                                            let can_relay = val
                                                .get("can_relay")
                                                .and_then(|v| v.as_bool())
                                                .unwrap_or(false);
                                            let relay_priority = val
                                                .get("relay_priority")
                                                .and_then(|v| v.as_u64())
                                                .map(|v| v.min(2) as u8)
                                                .unwrap_or(if can_relay { 2 } else { 0 });
                                            reader_p2p.on_caps_update_with_priority(
                                                viewer_id,
                                                relay_priority,
                                            );
                                        }
                                        Some("p2p_active") => {
                                            if let Some(pid) =
                                                val.get("parent_id").and_then(|v| v.as_u64())
                                            {
                                                reader_needs_idr.store(true, Ordering::Release);
                                                reader_p2p.on_p2p_active(viewer_id, pid);
                                            }
                                        }
                                        Some("p2p_fallback") => {
                                            reader_needs_idr.store(true, Ordering::Release);
                                            let raw_reason = val
                                                .get("reason")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("client_fallback");
                                            let clean_reason: String = raw_reason
                                                .chars()
                                                .filter(|c| !c.is_control())
                                                .take(64)
                                                .collect();
                                            reader_p2p.on_p2p_fallback(
                                                viewer_id,
                                                if clean_reason.is_empty() {
                                                    "client_fallback"
                                                } else {
                                                    &clean_reason
                                                },
                                            );
                                        }
                                        Some("p2p_signal") => {
                                            if let (Some(to_id), Some(sig)) = (
                                                val.get("to").and_then(|v| v.as_u64()),
                                                val.get("signal").cloned(),
                                            ) {
                                                let _ = reader_p2p
                                                    .route_signal(viewer_id, to_id, sig);
                                            }
                                        }
                                        Some("need_idr") => {
                                            if last_idr_req.elapsed() >= Duration::from_millis(300)
                                            {
                                                last_idr_req = Instant::now();
                                                reader_registry
                                                    .request_keyframe_for_viewer(viewer_id);
                                            }
                                        }
                                        Some("viewer_visibility") => {
                                            let visible = val
                                                .get("visible")
                                                .and_then(|v| v.as_bool())
                                                .unwrap_or(true);
                                            // NEVER drop `visible == true` (foreground resume must be instant);
                                            // only rate-limit `visible == false` pause flips to >=500ms.
                                            if visible
                                                || last_vis_req.elapsed()
                                                    >= Duration::from_millis(500)
                                            {
                                                if !visible {
                                                    last_vis_req = Instant::now();
                                                }
                                                reader_tab_hidden
                                                    .store(!visible, Ordering::Release);
                                                reader_needs_idr.store(true, Ordering::Release);
                                                reader_registry
                                                    .set_web_viewer_visible(viewer_id, visible);
                                            }
                                        }
                                        Some("viewer_pip") => {
                                            let active = val
                                                .get("active")
                                                .and_then(|v| v.as_bool())
                                                .unwrap_or(false);
                                            reader_registry.set_web_viewer_pip(viewer_id, active);
                                        }
                                        Some("viewer_cursor_mode") => {
                                            let prefer_client = val
                                                .get("mode")
                                                .and_then(|v| v.as_str())
                                                .is_some_and(|m| m.eq_ignore_ascii_case("client"));
                                            reader_registry
                                                .set_web_viewer_prefer_client_cursor(
                                                    viewer_id,
                                                    prefer_client,
                                                );
                                        }
                                        Some("list_screens") if reader_is_admin => {
                                            let msg = serde_json::json!({
                                                "type": "screens_list",
                                                "screens": reader_registry.list_target_screens(),
                                                "windows": reader_registry.list_shareable_windows_cached(),
                                                "supports_independent": reader_registry.supports_independent_web_screen(),
                                                "supports_window_capture": reader_registry.supports_window_capture(),
                                            })
                                            .to_string();
                                            let mut w = reader_writer.lock().unwrap();
                                            if !reader_kicked.load(Ordering::Acquire)
                                                && !reader_write_failed.load(Ordering::Acquire)
                                                && write_ws_frame_web_deadline(
                                                    &mut w,
                                                    0x1,
                                                    msg.as_bytes(),
                                                    Instant::now() + Duration::from_secs(5),
                                                )
                                                .is_err()
                                            {
                                                reader_write_failed.store(true, Ordering::Release);
                                            }
                                        }
                                        Some("switch_screen") if reader_is_admin => {
                                            let raw_sid = val
                                                .get("screen_id")
                                                .and_then(|v| v.as_str())
                                                .map(|s| s.trim().to_string())
                                                .filter(|s| !s.is_empty());
                                            let ack = match reader_registry
                                                .set_web_viewer_target_screen(
                                                    viewer_id,
                                                    raw_sid.as_deref(),
                                                ) {
                                                Ok(applied) => {
                                                    if let Some(ref tok) = reader_preview_tok {
                                                        reader_state.update_preview_session_screen(
                                                            tok,
                                                            applied.clone(),
                                                        );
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
                                            let mut w = reader_writer.lock().unwrap();
                                            if !reader_kicked.load(Ordering::Acquire)
                                                && !reader_write_failed.load(Ordering::Acquire)
                                                && write_ws_frame_web_deadline(
                                                    &mut w,
                                                    0x1,
                                                    ack.as_bytes(),
                                                    Instant::now() + Duration::from_secs(5),
                                                )
                                                .is_err()
                                            {
                                                reader_write_failed.store(true, Ordering::Release);
                                            }
                                        }
                                        Some("input") => {
                                            if let Some(kind) =
                                                val.get("kind").and_then(|v| v.as_str())
                                            {
                                                let nx = val.get("x").and_then(|v| v.as_f64());
                                                let ny = val.get("y").and_then(|v| v.as_f64());
                                                let right_click = val
                                                    .get("right_click")
                                                    .and_then(|v| v.as_bool())
                                                    .unwrap_or(false);
                                                let dx = val
                                                    .get("dx")
                                                    .and_then(|v| v.as_f64())
                                                    .unwrap_or(0.0);
                                                let dy = val
                                                    .get("dy")
                                                    .and_then(|v| v.as_f64())
                                                    .unwrap_or(0.0);
                                                let key_code = val
                                                    .get("key_code")
                                                    .and_then(|v| v.as_u64())
                                                    .and_then(|n| u16::try_from(n).ok());
                                                let ch = val
                                                    .get("ch")
                                                    .and_then(|v| v.as_u64())
                                                    .and_then(|n| u16::try_from(n).ok());
                                                let text =
                                                    val.get("text").and_then(|v| v.as_str());
                                                let modifiers = val
                                                    .get("modifiers")
                                                    .and_then(|v| v.as_u64())
                                                    .unwrap_or(0)
                                                    as u8;
                                                let _ = reader_registry
                                                    .inject_web_viewer_normalized_input(
                                                        viewer_id,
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
                                        }
                                        Some("send_sas") => {
                                            if let Err(e) = reader_registry.send_host_sas(viewer_id)
                                            {
                                                tracing::debug!(
                                                    "[web-control] viewer #{viewer_id} send_sas failed: {e:#}"
                                                );
                                            }
                                        }
                                        Some("set_control") => {
                                            let enabled = val
                                                .get("enabled")
                                                .and_then(|v| v.as_bool())
                                                .unwrap_or(false);
                                            if let Err(e) = reader_registry
                                                .viewer_set_self_control(viewer_id, enabled)
                                            {
                                                tracing::debug!(
                                                    "[web-control] viewer #{viewer_id} set_control({enabled}) failed: {e:#}"
                                                );
                                            }
                                        }
                                        Some("clipboard_read") => {
                                            let resp = match reader_registry
                                                .read_host_clipboard_for_viewer(viewer_id)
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
                                            }
                                            .to_string();
                                            if !reader_kicked.load(Ordering::Acquire) {
                                                if let Ok(mut w) = reader_writer.lock() {
                                                    if !reader_write_failed.load(Ordering::Acquire)
                                                        && !reader_close_sent.load(Ordering::Acquire)
                                                        && write_ws_frame_web_deadline(
                                                            &mut w,
                                                            0x1,
                                                            resp.as_bytes(),
                                                            Instant::now() + Duration::from_secs(5),
                                                        )
                                                        .is_err()
                                                    {
                                                        reader_write_failed
                                                            .store(true, Ordering::Release);
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        Some("clipboard_write") => {
                                            let text = val
                                                .get("text")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("");
                                            let resp = match reader_registry
                                                .write_host_clipboard_for_viewer(viewer_id, text)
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
                                            .to_string();
                                            if !reader_kicked.load(Ordering::Acquire) {
                                                if let Ok(mut w) = reader_writer.lock() {
                                                    if !reader_write_failed.load(Ordering::Acquire)
                                                        && !reader_close_sent.load(Ordering::Acquire)
                                                        && write_ws_frame_web_deadline(
                                                            &mut w,
                                                            0x1,
                                                            resp.as_bytes(),
                                                            Instant::now() + Duration::from_secs(5),
                                                        )
                                                        .is_err()
                                                    {
                                                        reader_write_failed
                                                            .store(true, Ordering::Release);
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        0x8 => {
                            if !reader_kicked.load(Ordering::Acquire) {
                                if let Ok(mut w) = reader_writer.lock() {
                                    if !reader_write_failed.load(Ordering::Acquire)
                                        && !reader_close_sent.swap(true, Ordering::AcqRel)
                                        && write_ws_frame_web_deadline(
                                            &mut w,
                                            0x8,
                                            &[],
                                            Instant::now() + Duration::from_millis(500),
                                        )
                                        .is_err()
                                    {
                                        reader_write_failed.store(true, Ordering::Release);
                                    }
                                }
                            }
                            break;
                        }
                        0x9 => {
                            reader_pong.store(now_ms, Ordering::Release);
                            let now_s = now_ms / 1000;
                            if now_s != ping_sec {
                                ping_sec = now_s;
                                ping_count = 0;
                            }
                            ping_count = ping_count.saturating_add(1);
                            if ping_count <= 30 && !reader_kicked.load(Ordering::Acquire) {
                                if let Ok(mut w) = reader_writer.lock() {
                                    if reader_write_failed.load(Ordering::Acquire)
                                        || reader_close_sent.load(Ordering::Acquire)
                                        || write_ws_frame_web_deadline(
                                            &mut w,
                                            0xA,
                                            &payload,
                                            Instant::now() + Duration::from_secs(5),
                                        )
                                        .is_err()
                                    {
                                        reader_write_failed.store(true, Ordering::Release);
                                        break;
                                    }
                                }
                            }
                        }
                        0xA => {
                            reader_pong.store(now_ms, Ordering::Release);
                        }
                        _ => {
                            reader_pong.store(now_ms, Ordering::Release);
                        }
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
        reader_closed.store(true, Ordering::SeqCst);
        reader_waker.wake();
    });

    let mut last_ping = Instant::now();
    let mut last_seen_pong_ms: u64 = 0;
    let mut pings_sent_since_pong: u32 = 0;
    let mut last_sent_control = false;
    let mut last_sent_can_toggle = false;
    let mut last_sent_cursor_enabled = false;
    let mut last_cursor_state: Option<(bool, u16, u16, u16, u16)> = None;
    let mut last_cursor_png_hash: u64 = 0;
    let mut cursor_png_probed = false;
    let mut last_cursor_poll = Instant::now() - Duration::from_secs(1);
    let mut last_cursor_png_poll = Instant::now() - Duration::from_secs(1);
    let mut last_cursor_motion = Instant::now() - Duration::from_secs(1);
    let mut last_sent_source: Option<(&'static str, bool)> = None;
    let mut last_sent_epoch: u64 = 0;
    let mut last_sent_init_gen: u64 = 0;
    let mut last_sent_lock_paused = false;
    let mut last_lock_epoch = state.registry.lock_state_epoch();
    let mut last_screen_epoch = sub.screen_epoch();
    let mut last_sent_screen_label: Option<String> = None;
    let mut last_screen_label_epoch: u64 = state.registry.screen_label_epoch();
    let mut local_muxer = crate::fmp4::Fmp4Muxer::new(30);
    let mut local_init_ws_frame: Option<Vec<u8>> = None;
    let mut local_mux_epoch: u64 = 1;
    let mut local_init_sent = false;
    let mut first_frame_sent = false;
    let mut last_sent_media_at: Option<Instant> = None;
    let mut screen_started_at = Instant::now();
    let mut offscreen_hint_sent = false;
    let mut zero_frame_warn_sent = false;
    let mut was_ws_paused = false;
    let mut had_frame_gap = false;
    let mut initial_seed_done = false;
    let mut viewer_awaiting_idr = true;
    let mut last_kf_req = Instant::now() - Duration::from_secs(1);
    let mut kicked_by_admin = false;
    let mut kicked_by_lock = false;
    let mut write_failed = false;

    let write_shared_pkt = |writer: &mut WebWriteHalf,
                            pkt: &p2p::MuxedWsPacket,
                            cur_source: &'static str,
                            is_indep: bool,
                            last_src: &mut Option<(&'static str, bool)>,
                            last_epoch: &mut u64,
                            last_init_gen: &mut u64,
                            force_init: bool,
                            force_reset: bool|
     -> std::io::Result<()> {
        let first_init = last_src.is_none();
        let epoch_changed = !first_init && *last_epoch != pkt.epoch;
        let need_init = first_init
            || epoch_changed
            || *last_init_gen != pkt.init_gen
            || force_init
            || force_reset;
        let deadline = Instant::now() + Duration::from_secs(5);
        if need_init {
            let meta = serde_json::json!({
                "type": "init",
                "codec": pkt.codec,
                "width": pkt.width,
                "height": pkt.height,
                "fps": pkt.fps,
                "source": cur_source,
                "independent": is_indep,
                "epoch": pkt.epoch,
                "reset": first_init || epoch_changed || force_reset,
            })
            .to_string();
            *last_src = Some((cur_source, is_indep));
            *last_epoch = pkt.epoch;
            *last_init_gen = pkt.init_gen;
            write_ws_frame_web_deadline(writer, 0x1, meta.as_bytes(), deadline)?;
            writer.write_vectored_with_deadline(&[&pkt.init_ws_frame, &pkt.media_ws_frame], deadline)
        } else if *last_src != Some((cur_source, is_indep)) {
            let meta = serde_json::json!({
                "type": "source",
                "source": cur_source,
                "independent": is_indep,
            })
            .to_string();
            *last_src = Some((cur_source, is_indep));
            write_ws_frame_web_deadline(writer, 0x1, meta.as_bytes(), deadline)?;
            writer.write_vectored_with_deadline(&[&pkt.media_ws_frame], deadline)
        } else {
            writer.write_vectored_with_deadline(&[&pkt.media_ws_frame], deadline)
        }
    };

    while !closed.load(Ordering::Relaxed)
        && !stop_a.load(Ordering::SeqCst)
        && !stop_g.load(Ordering::SeqCst)
        && !main_write_failed.load(Ordering::Acquire)
    {
        // 1) Drain outbound P2P signaling messages promptly.
        let mut kicked_exit = false;
        while let Ok(sig_msg) = sig_rx.try_recv() {
            let mut w = shared_writer.lock().unwrap();
            if kicked_io.load(Ordering::Acquire) {
                if state.registry.is_web_lock_disconnect_blocking() {
                    kicked_by_lock = true;
                } else {
                    kicked_by_admin = true;
                }
                kicked_exit = true;
                break;
            }
            if main_write_failed.load(Ordering::Acquire)
                || write_ws_frame_web_deadline(
                    &mut w,
                    0x1,
                    sig_msg.as_bytes(),
                    Instant::now() + Duration::from_secs(5),
                )
                .is_err()
            {
                write_failed = true;
                main_write_failed.store(true, Ordering::Release);
                break;
            }
        }
        if write_failed || kicked_exit {
            break;
        }

        // 1b) Run periodic Ping + Pong liveness + SESSION_TTL enforcement at the TOP of EVERY
        //     loop iteration (BEFORE `recv_timeout` and BEFORE any early `continue;` on pinned
        //     PiP/Preview screens, P2P-paused viewers, hidden tabs, or IDR-wait paths).
        //     Otherwise a pinned PiP/window stream running at >8.3 fps would skip sending Pings
        //     for >45s and falsely self-terminate with `no Pong received for >45s` on the next pause.
        let ping_every = ws_ping_interval();
        if last_ping.elapsed() >= ping_every {
            let now_ms = ws_started_at.elapsed().as_millis() as u64;
            let last_p = last_pong_ms.load(Ordering::Acquire);
            if last_p != last_seen_pong_ms {
                last_seen_pong_ms = last_p;
                pings_sent_since_pong = 0;
            }
            if now_ms.saturating_sub(last_p) > ws_pong_timeout_ms() && pings_sent_since_pong >= 2 {
                crate::log_events::emit(crate::log_events::LogEvent::WebWsPongTimeout {
                    peer: crate::log_events::Sensitive(&peer),
                    viewer_id: crate::log_events::Public(sub.id),
                });
                write_failed = true;
                break;
            }
            let ttl_valid = match &ws_auth {
                WsAuth::AdminCookie(tok) => state.verify_admin_cookie(Some(tok)),
                WsAuth::ViewerCookie(tok) => state.verify_viewer_cookie(Some(tok)),
                WsAuth::PreviewCookie(tok) => state.verify_preview_cookie(Some(tok)).is_some(),
                WsAuth::LoopbackAdmin => true,
                WsAuth::QueryViewToken(tok_gen) => {
                    unix_now_secs().saturating_sub(ws_started_wall) < SESSION_TTL.as_secs()
                        && state.view_token.lock().unwrap().is_some()
                        && state.view_token_gen.load(Ordering::Acquire) == *tok_gen
                }
            };
            let approval_valid = matches!(
                ws_auth,
                WsAuth::AdminCookie(_) | WsAuth::PreviewCookie(_) | WsAuth::LoopbackAdmin
            ) || state.is_web_viewer_approved(false, viewer_fingerprint.as_deref());
            let viewers_enabled =
                (is_preview_only || state.registry.max_web_viewers() > 0)
                    && !state.registry.is_low_power();
            if !ttl_valid || !approval_valid || !viewers_enabled {
                info!(
                    "[web {peer}] Closing WebSocket: session expired or approval/trust revoked (ttl_valid={ttl_valid}, approval_valid={approval_valid}, viewers_enabled={viewers_enabled}, preview={is_preview_only})"
                );
                if !approval_valid {
                    kicked_by_admin = true;
                }
                break;
            }
            {
                let mut w = shared_writer.lock().unwrap();
                let ping_dl = Instant::now() + Duration::from_secs(5);
                // Send RFC 6455 Ping (checked by server Pong watchdog) AND a lightweight JSON heartbeat
                // so the browser's JS watchdog can detect silent host sleep/network drops on static screens.
                if kicked_io.load(Ordering::Acquire) {
                    if state.registry.is_web_lock_disconnect_blocking() {
                        kicked_by_lock = true;
                    } else {
                        kicked_by_admin = true;
                    }
                    break;
                }
                if main_write_failed.load(Ordering::Acquire)
                    || write_ws_frame_web_deadline(&mut w, 0x9, b"ping", ping_dl).is_err()
                    || write_ws_frame_web_deadline(&mut w, 0x1, br#"{"type":"hb"}"#, ping_dl)
                        .is_err()
                {
                    write_failed = true;
                    main_write_failed.store(true, Ordering::Release);
                    break;
                }
            }
            pings_sent_since_pong = pings_sent_since_pong.saturating_add(1);
            if p2p_registered {
                state.p2p.maybe_rebalance_periodic();
            }
            last_ping = Instant::now();
        }

        // 2) Push host screen-lock status transitions immediately (Web-specific policy).
        let cur_lock_paused = state.registry.is_host_lock_paused_web();
        if cur_lock_paused != last_sent_lock_paused {
            let meta = serde_json::json!({
                "type": "host_lock",
                "locked": cur_lock_paused,
            })
            .to_string();
            let mut w = shared_writer.lock().unwrap();
            if kicked_io.load(Ordering::Acquire) {
                if state.registry.is_web_lock_disconnect_blocking() {
                    kicked_by_lock = true;
                } else {
                    kicked_by_admin = true;
                }
                break;
            }
            if main_write_failed.load(Ordering::Acquire)
                || write_ws_frame_web_deadline(
                    &mut w,
                    0x1,
                    meta.as_bytes(),
                    Instant::now() + Duration::from_secs(5),
                )
                .is_err()
            {
                write_failed = true;
                main_write_failed.store(true, Ordering::Release);
                break;
            }
            last_sent_lock_paused = cur_lock_paused;
        }

        // 2b) Detect live per-viewer target screen reassignments or standalone VD renames (lock-free epoch check).
        let cur_screen_epoch = sub.screen_epoch();
        let cur_target_screen = sub.target_screen();
        let cur_label_epoch = state.registry.screen_label_epoch();
        let screen_switched = cur_screen_epoch != last_screen_epoch;
        let label_maybe_changed = !screen_switched
            && cur_target_screen.is_some()
            && cur_label_epoch != last_screen_label_epoch;
        if screen_switched {
            last_screen_epoch = cur_screen_epoch;
            viewer_awaiting_idr = true;
            initial_seed_done = false;
            last_sent_source = None;
            last_sent_epoch = 0;
            last_sent_init_gen = 0;
            local_muxer = crate::fmp4::Fmp4Muxer::new(30);
            local_init_ws_frame = None;
            local_mux_epoch = local_mux_epoch.wrapping_add(1).max(1);
            local_init_sent = false;
            first_frame_sent = false;
            last_cursor_state = None;
            last_cursor_png_hash = 0;
            cursor_png_probed = false;
            screen_started_at = Instant::now();
            offscreen_hint_sent = false;
            zero_frame_warn_sent = false;
            if cur_target_screen.is_some() && p2p_registered {
                let _ = state.p2p.unregister_and_maybe_reset(viewer_id, || {});
                ws_direct_paused.store(false, Ordering::Release);
                p2p_registered = false;
            }
        }
        if screen_switched || label_maybe_changed {
            last_screen_label_epoch = cur_label_epoch;
            let screen_label = state
                .registry
                .describe_target_screen(cur_target_screen.as_deref());
            if screen_switched || last_sent_screen_label.as_deref() != Some(screen_label.as_str()) {
                last_sent_screen_label = Some(screen_label.clone());
                let meta = serde_json::json!({
                    "type": "source",
                    "source": cur_target_screen.as_deref().unwrap_or_else(|| state.registry.current_web_stream_source()),
                    "target_screen": cur_target_screen,
                    "screen_label": screen_label,
                    "independent": cur_target_screen.as_deref() == Some("independent")
                        || (cur_target_screen.is_none() && state.registry.is_web_independent_screen()),
                })
                .to_string();
                let mut w = shared_writer.lock().unwrap();
                if kicked_io.load(Ordering::Acquire) {
                    if state.registry.is_web_lock_disconnect_blocking() {
                        kicked_by_lock = true;
                    } else {
                        kicked_by_admin = true;
                    }
                    break;
                }
                if main_write_failed.load(Ordering::Acquire)
                    || write_ws_frame_web_deadline(
                        &mut w,
                        0x1,
                        meta.as_bytes(),
                        Instant::now() + Duration::from_secs(5),
                    )
                    .is_err()
                {
                    write_failed = true;
                    main_write_failed.store(true, Ordering::Release);
                    break;
                }
            }
            if screen_switched {
                if cur_target_screen.is_none() {
                    state.registry.ensure_default_web_capture_ready();
                }
                state
                    .registry
                    .request_keyframe_for_target(cur_target_screen.as_deref());
            }
        }

        // 2c) Push remote-control grant/revoke/self-toggle state changes immediately & switch active
        //     controller off P2P relay to direct WS for lower interactive latency.
        let cur_is_ctrl = state.registry.is_web_viewer_controller(viewer_id);
        let cur_can_toggle = state.registry.is_web_viewer_auto_control_pinned(viewer_id);
        if cur_is_ctrl != last_sent_control || cur_can_toggle != last_sent_can_toggle {
            if cur_is_ctrl && p2p_registered {
                let _ = state.p2p.unregister_and_maybe_reset(viewer_id, || {});
                ws_direct_paused.store(false, Ordering::Release);
                p2p_registered = false;
            }
            let meta = serde_json::json!({
                "type": "control_state",
                "granted": cur_is_ctrl,
                "can_self_toggle_control": cur_can_toggle,
                "can_send_sas": state.registry.capabilities().can_send_sas,
            })
            .to_string();
            let mut w = shared_writer.lock().unwrap();
            if kicked_io.load(Ordering::Acquire) {
                if state.registry.is_web_lock_disconnect_blocking() {
                    kicked_by_lock = true;
                } else {
                    kicked_by_admin = true;
                }
                break;
            }
            if main_write_failed.load(Ordering::Acquire)
                || write_ws_frame_web_deadline(
                    &mut w,
                    0x1,
                    meta.as_bytes(),
                    Instant::now() + Duration::from_secs(5),
                )
                .is_err()
            {
                write_failed = true;
                main_write_failed.store(true, Ordering::Release);
                break;
            }
            last_sent_control = cur_is_ctrl;
            last_sent_can_toggle = cur_can_toggle;
        }

        // 2d) Client-side cursor overlay (`cursor_mode` JSON + 0x04 position + 0x05 PNG shape).
        //     Active when `web_client_cursor` is enabled on a Web-owned capture (with no active PiP
        //     viewer on that capture), OR when mirroring an iPad session whose `client_cursor` hides
        //     the OS cursor. Works for both direct WS viewers and P2P relay child viewers.
        let cur_tab_hidden_for_cursor = tab_hidden.load(Ordering::Acquire);
        let cursor_src = if cur_lock_paused || cur_tab_hidden_for_cursor {
            None
        } else {
            state.registry.resolve_web_viewer_cursor_source(viewer_id)
        };
        let cur_cursor_enabled = cursor_src.as_ref().is_some_and(|(_, _, en)| *en);
        if cur_cursor_enabled != last_sent_cursor_enabled {
            let meta = serde_json::json!({
                "type": "cursor_mode",
                "enabled": cur_cursor_enabled,
            })
            .to_string();
            let mut w = shared_writer.lock().unwrap();
            if kicked_io.load(Ordering::Acquire) {
                if state.registry.is_web_lock_disconnect_blocking() {
                    kicked_by_lock = true;
                } else {
                    kicked_by_admin = true;
                }
                break;
            }
            if main_write_failed.load(Ordering::Acquire)
                || write_ws_frame_web_deadline(
                    &mut w,
                    0x1,
                    meta.as_bytes(),
                    Instant::now() + Duration::from_secs(5),
                )
                .is_err()
            {
                write_failed = true;
                main_write_failed.store(true, Ordering::Release);
                break;
            }
            last_sent_cursor_enabled = cur_cursor_enabled;
            last_cursor_state = None;
            last_cursor_png_hash = 0;
            cursor_png_probed = false;
            last_cursor_poll = Instant::now() - Duration::from_secs(1);
            last_cursor_png_poll = Instant::now() - Duration::from_secs(1);
        }
        if cur_cursor_enabled {
            let poll_interval = if last_cursor_motion.elapsed() < Duration::from_millis(300) {
                Duration::from_millis(16)
            } else {
                Duration::from_millis(33)
            };
            if last_cursor_poll.elapsed() >= poll_interval {
                last_cursor_poll = Instant::now();
                if let Some((ref cap_hdl, (vw, vh), true)) = cursor_src {
                    if vw > 0 && vh > 0 {
                        if let Ok(g) = cap_hdl.try_lock() {
                            let cur_pos = g.query_cursor();
                            let mut png_frame: Option<Vec<u8>> = None;
                            if let Some(ref c) = cur_pos {
                                if c.visible
                                    && (!cursor_png_probed
                                        || last_cursor_png_poll.elapsed()
                                            >= Duration::from_millis(125))
                                {
                                    cursor_png_probed = true;
                                    last_cursor_png_poll = Instant::now();
                                    if let Some(png) =
                                        g.cursor_image_png_if_changed(&mut last_cursor_png_hash)
                                    {
                                        let mut buf = Vec::with_capacity(4 + png.len());
                                        buf.extend_from_slice(
                                            &(vw.min(u16::MAX as u32) as u16).to_be_bytes(),
                                        );
                                        buf.extend_from_slice(
                                            &(vh.min(u16::MAX as u32) as u16).to_be_bytes(),
                                        );
                                        buf.extend_from_slice(&png);
                                        png_frame =
                                            Some(p2p::build_ws_frame_with_prefix(0x2, 0x05, &buf));
                                    }
                                }
                            }
                            let fresh_pos = if png_frame.is_some() {
                                g.query_cursor().or(cur_pos)
                            } else {
                                cur_pos
                            };
                            drop(g);
                            let mut pos_frame: Option<Vec<u8>> = None;
                            if let Some(c) = fresh_pos {
                                let vw16 = vw.min(u16::MAX as u32) as u16;
                                let vh16 = vh.min(u16::MAX as u32) as u16;
                                let x16 = c.x.min(vw).min(u16::MAX as u32) as u16;
                                let y16 = c.y.min(vh).min(u16::MAX as u32) as u16;
                                let next_state = (c.visible, x16, y16, vw16, vh16);
                                if png_frame.is_some() || last_cursor_state != Some(next_state) {
                                    last_cursor_state = Some(next_state);
                                    last_cursor_motion = Instant::now();
                                    let mut payload = [0u8; 9];
                                    payload[0] = u8::from(c.visible);
                                    payload[1..3].copy_from_slice(&x16.to_be_bytes());
                                    payload[3..5].copy_from_slice(&y16.to_be_bytes());
                                    payload[5..7].copy_from_slice(&vw16.to_be_bytes());
                                    payload[7..9].copy_from_slice(&vh16.to_be_bytes());
                                    pos_frame = Some(p2p::build_ws_frame_with_prefix(
                                        0x2, 0x04, &payload,
                                    ));
                                }
                            }
                            if png_frame.is_some() || pos_frame.is_some() {
                                let mut w = shared_writer.lock().unwrap();
                                if kicked_io.load(Ordering::Acquire) {
                                    if state.registry.is_web_lock_disconnect_blocking() {
                                        kicked_by_lock = true;
                                    } else {
                                        kicked_by_admin = true;
                                    }
                                    break;
                                }
                                let dl = Instant::now() + Duration::from_secs(5);
                                let write_res = match (&png_frame, &pos_frame) {
                                    (Some(pf), Some(posf)) => {
                                        w.write_vectored_with_deadline(&[pf, posf], dl)
                                    }
                                    (Some(pf), None) => w.write_vectored_with_deadline(&[pf], dl),
                                    (None, Some(posf)) => {
                                        w.write_vectored_with_deadline(&[posf], dl)
                                    }
                                    (None, None) => Ok(()),
                                };
                                drop(w);
                                if write_res.is_err() {
                                    write_failed = true;
                                    main_write_failed.store(true, Ordering::Release);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3) Seed a static cached IDR on initial connect or P2P->WS fallback for instant display,
        //    WITHOUT clearing `viewer_awaiting_idr` (so no stale mid-GOP P-frame can ever pass
        //    before a real live IDR arrives!). Never seed while locked or after a lock-pause transition (P1-A2/P2-B2).
        let cur_ws_paused = ws_direct_paused.load(Ordering::Acquire);
        let cur_tab_hidden = tab_hidden.load(Ordering::Acquire);
        let cur_lock_blocking = state.registry.is_web_lock_disconnect_blocking();
        let cur_lock_epoch = state.registry.lock_state_epoch();
        if cur_lock_epoch != last_lock_epoch {
            last_lock_epoch = cur_lock_epoch;
            viewer_awaiting_idr = true;
            // Suppress pre-lock static cache seeding across lock transitions (wait for live post-unlock IDR).
            initial_seed_done = true;
        }
        if cur_lock_paused
            || cur_lock_blocking
            || cur_tab_hidden
            || viewer_needs_idr.swap(false, Ordering::AcqRel)
        {
            viewer_awaiting_idr = true;
            if cur_lock_paused || cur_lock_blocking {
                initial_seed_done = true;
            }
        }
        let need_static_seed = (!initial_seed_done || (was_ws_paused && !cur_ws_paused))
            && !kicked_io.load(Ordering::Acquire)
            && !cur_lock_paused
            && !cur_lock_blocking
            && !cur_tab_hidden
            && !cur_ws_paused;
        if need_static_seed {
            initial_seed_done = true;
            was_ws_paused = false;
            viewer_awaiting_idr = true;
            if let Some(ref pinned_id) = cur_target_screen {
                if let Some((fps, frame)) = state.registry.cached_custom_web_idr_frame(pinned_id) {
                    local_muxer.set_fps(fps.max(1));
                    if let Some(chunk) =
                        local_muxer.mux_frame(frame.width, frame.height, &frame.annex_b)
                    {
                        if let Some(init_seg) = chunk.init_segment {
                            local_init_ws_frame =
                                Some(p2p::build_ws_frame_with_prefix(0x2, 0x01, &init_seg));
                        }
                        if let Some(ref init_ws) = local_init_ws_frame {
                            let media_ws = p2p::build_ws_frame_with_prefix(
                                0x2,
                                if chunk.is_keyframe { 0x02 } else { 0x03 },
                                &chunk.media_segment,
                            );
                            let screen_label =
                                state.registry.describe_target_screen(Some(pinned_id));
                            let meta = serde_json::json!({
                                "type": "init",
                                "codec": chunk.codec,
                                "width": frame.width,
                                "height": frame.height,
                                "fps": fps.max(1),
                                "source": pinned_id,
                                "target_screen": pinned_id,
                                "screen_label": screen_label,
                                "independent": pinned_id == "independent",
                                "epoch": local_mux_epoch,
                                "reset": true,
                            })
                            .to_string();
                            local_init_sent = true;
                            let mut w = shared_writer.lock().unwrap();
                            if kicked_io.load(Ordering::Acquire) {
                                if state.registry.is_web_lock_disconnect_blocking() {
                                    kicked_by_lock = true;
                                } else {
                                    kicked_by_admin = true;
                                }
                                break;
                            }
                            let dl = Instant::now() + Duration::from_secs(5);
                            if write_ws_frame_web_deadline(&mut w, 0x1, meta.as_bytes(), dl)
                                .is_err()
                                || w.write_vectored_with_deadline(&[init_ws, &media_ws], dl)
                                    .is_err()
                            {
                                write_failed = true;
                                main_write_failed.store(true, Ordering::Release);
                                break;
                            }
                            first_frame_sent = true;
                        }
                    }
                }
            } else {
                let cur_source = state.registry.current_web_stream_source();
                let cur_source_epoch = state.registry.web_source_epoch();
                let seed_pkt = state
                    .mux_cache
                    .latest_packet_for_source(cur_source, cur_source_epoch)
                    .or_else(|| {
                        state
                            .registry
                            .cached_web_idr_frame()
                            .filter(|(src, ep, _, _)| *src == cur_source && *ep == cur_source_epoch)
                            .and_then(|(src, ep, fps, f)| {
                                state.mux_cache.seed_if_empty(src, ep, fps, &f)
                            })
                    });
                if let Some(pkt) = seed_pkt {
                    let is_indep = state.registry.is_web_independent_screen();
                    let mut w = shared_writer.lock().unwrap();
                    if kicked_io.load(Ordering::Acquire) {
                        if state.registry.is_web_lock_disconnect_blocking() {
                            kicked_by_lock = true;
                        } else {
                            kicked_by_admin = true;
                        }
                        break;
                    }
                    if write_shared_pkt(
                        &mut w,
                        &pkt,
                        cur_source,
                        is_indep,
                        &mut last_sent_source,
                        &mut last_sent_epoch,
                        &mut last_sent_init_gen,
                        true,
                        true,
                    )
                    .is_err()
                    {
                        write_failed = true;
                        main_write_failed.store(true, Ordering::Release);
                        break;
                    }
                    first_frame_sent = true;
                    had_frame_gap = true;
                }
            }
            state.registry.request_keyframe_for_viewer(viewer_id);
        }

        let recv_timeout = if cur_cursor_enabled {
            if last_cursor_motion.elapsed() < Duration::from_millis(300) {
                Duration::from_millis(16)
            } else {
                Duration::from_millis(33)
            }
        } else {
            Duration::from_millis(120)
        };
        match sub.rx.recv_timeout_shared_tagged(recv_timeout) {
            Ok((frame_seq, frame_source_epoch, frame, ov)) => {
                let live_target_screen = sub.target_screen();
                let live_screen_epoch = sub.screen_epoch();
                if live_screen_epoch != last_screen_epoch {
                    viewer_awaiting_idr = true;
                    continue;
                }
                if ov > 0 {
                    had_frame_gap = true;
                    let got_fresh_idr = frame.is_keyframe
                        && crate::protocol::annexb::is_self_contained_idr(&frame.annex_b);
                    if !got_fresh_idr {
                        viewer_awaiting_idr = true;
                    }
                    if live_target_screen.is_none()
                        && matches!(
                            state.registry.current_web_stream_source(),
                            "standalone" | "main"
                        )
                    {
                        state.registry.record_web_viewer_write_sample(0, ov);
                    }
                }
                if let Some(ref pinned_id) = live_target_screen {
                    // Drop frames tagged with an older per-viewer screen_epoch (from before a screen switch).
                    if frame_source_epoch != live_screen_epoch {
                        viewer_awaiting_idr = true;
                        continue;
                    }
                    let post_lock_epoch = state.registry.lock_state_epoch();
                    if post_lock_epoch != last_lock_epoch {
                        last_lock_epoch = post_lock_epoch;
                        viewer_awaiting_idr = true;
                    }
                    if viewer_needs_idr.swap(false, Ordering::AcqRel) {
                        viewer_awaiting_idr = true;
                    }
                    if state.registry.is_host_lock_paused_web()
                        || state.registry.is_web_lock_disconnect_blocking()
                        || tab_hidden.load(Ordering::Acquire)
                    {
                        viewer_awaiting_idr = true;
                        continue;
                    }
                    if viewer_awaiting_idr && !frame.is_keyframe {
                        if last_kf_req.elapsed() >= Duration::from_millis(300) {
                            last_kf_req = Instant::now();
                            state
                                .registry
                                .request_keyframe_for_target(Some(pinned_id.as_str()));
                        }
                        continue;
                    }
                    let vs = state.registry.video_settings();
                    let cur_fps = if pinned_id.starts_with("ipad:") {
                        vs.fps.max(1)
                    } else {
                        vs.web_fps.max(1)
                    };
                    local_muxer.set_fps(cur_fps);
                    let Some(chunk) =
                        local_muxer.mux_frame(frame.width, frame.height, &frame.annex_b)
                    else {
                        viewer_awaiting_idr = true;
                        continue;
                    };
                    let mut send_init = !local_init_sent;
                    if let Some(init_seg) = chunk.init_segment {
                        local_init_ws_frame =
                            Some(p2p::build_ws_frame_with_prefix(0x2, 0x01, &init_seg));
                        send_init = true;
                    }
                    let media_ws = p2p::build_ws_frame_with_prefix(
                        0x2,
                        if chunk.is_keyframe { 0x02 } else { 0x03 },
                        &chunk.media_segment,
                    );
                    let send_t0 = Instant::now();
                    let mut w = shared_writer.lock().unwrap();
                    if kicked_io.load(Ordering::Acquire) {
                        if state.registry.is_web_lock_disconnect_blocking() {
                            kicked_by_lock = true;
                        } else {
                            kicked_by_admin = true;
                        }
                        break;
                    }
                    let dl = Instant::now() + Duration::from_secs(5);
                    let write_res = if send_init {
                        if let Some(ref init_ws) = local_init_ws_frame {
                            let screen_label =
                                state.registry.describe_target_screen(Some(pinned_id));
                            let meta = serde_json::json!({
                                "type": "init",
                                "codec": chunk.codec,
                                "width": frame.width,
                                "height": frame.height,
                                "fps": cur_fps,
                                "source": pinned_id,
                                "target_screen": pinned_id,
                                "screen_label": screen_label,
                                "independent": pinned_id == "independent",
                                "epoch": local_mux_epoch,
                                "reset": !local_init_sent,
                            })
                            .to_string();
                            local_init_sent = true;
                            write_ws_frame_web_deadline(&mut w, 0x1, meta.as_bytes(), dl).and_then(
                                |_| w.write_vectored_with_deadline(&[init_ws, &media_ws], dl),
                            )
                        } else {
                            Ok(())
                        }
                    } else {
                        w.write_vectored_with_deadline(&[&media_ws], dl)
                    };
                    drop(w);
                    if write_res.is_err() {
                        write_failed = true;
                        main_write_failed.store(true, Ordering::Release);
                        break;
                    }
                    let now_sent = Instant::now();
                    if let Some(prev) = last_sent_media_at {
                        crate::metrics::observe_frame_interval("web", now_sent.saturating_duration_since(prev));
                    }
                    last_sent_media_at = Some(now_sent);
                    crate::metrics::inc_frames_sent("web");
                    crate::metrics::observe_frame_bytes(chunk.is_keyframe, chunk.media_segment.len());
                    crate::metrics::observe_frame_write_duration("web", send_t0.elapsed());
                    first_frame_sent = true;
                    if chunk.is_keyframe {
                        viewer_awaiting_idr = false;
                    }
                    continue;
                }
                // Drop stale frames emitted before the latest source/mode/owner transition (P1-B1).
                let active_source_epoch = state.registry.web_source_epoch();
                if frame_source_epoch != 0 && frame_source_epoch != active_source_epoch {
                    viewer_awaiting_idr = true;
                    if last_kf_req.elapsed() >= Duration::from_millis(300) {
                        last_kf_req = Instant::now();
                        state.registry.request_keyframe_for_target(None);
                    }
                    continue;
                }
                let post_lock_epoch = state.registry.lock_state_epoch();
                if post_lock_epoch != last_lock_epoch {
                    last_lock_epoch = post_lock_epoch;
                    viewer_awaiting_idr = true;
                }
                if viewer_needs_idr.swap(false, Ordering::AcqRel) {
                    viewer_awaiting_idr = true;
                }
                if state.registry.is_host_lock_paused_web()
                    || state.registry.is_web_lock_disconnect_blocking()
                {
                    viewer_awaiting_idr = true;
                    continue;
                }
                if tab_hidden.load(Ordering::Acquire) {
                    viewer_awaiting_idr = true;
                    had_frame_gap = true;
                    continue;
                }
                if ws_direct_paused.load(Ordering::Acquire) {
                    was_ws_paused = true;
                    viewer_awaiting_idr = true;
                    had_frame_gap = true;
                    continue;
                }
                if viewer_awaiting_idr && !frame.is_keyframe {
                    if last_kf_req.elapsed() >= Duration::from_millis(300) {
                        last_kf_req = Instant::now();
                        state.registry.request_keyframe_for_target(None);
                    }
                    continue;
                }
                let force_init = was_ws_paused;
                was_ws_paused = false;
                let cur_source = state.registry.current_web_stream_source();
                if cur_source == "idle" {
                    viewer_awaiting_idr = true;
                    continue;
                }
                let vs = state.registry.video_settings();
                let cur_fps = if matches!(cur_source, "standalone" | "main") {
                    vs.web_fps.max(1)
                } else {
                    vs.fps.max(1)
                };
                let is_indep = state.registry.is_web_independent_screen();
                if last_sent_source.is_some_and(|(s, _)| s != cur_source) {
                    viewer_awaiting_idr = true;
                }
                // Drop non-IDR P-frames BEFORE invoking `mux_or_get` so a stale old-source P-frame
                // never resets `SharedWebMuxer` on a live source switch (BUG-B2-3).
                if viewer_awaiting_idr && !frame.is_keyframe {
                    if last_kf_req.elapsed() >= Duration::from_millis(300) {
                        last_kf_req = Instant::now();
                        state.registry.request_keyframe_for_target(None);
                    }
                    continue;
                }
                let post_source_epoch = state.registry.web_source_epoch();
                if frame_source_epoch != 0 && frame_source_epoch != post_source_epoch {
                    viewer_awaiting_idr = true;
                    continue;
                }
                let eff_source_epoch = if frame_source_epoch != 0 {
                    frame_source_epoch
                } else {
                    post_source_epoch
                };
                if let Some(pkt) = state.mux_cache.mux_or_get(
                    frame_seq,
                    cur_source,
                    eff_source_epoch,
                    cur_fps,
                    &frame,
                ) {
                    if last_sent_epoch != 0 && last_sent_epoch != pkt.epoch {
                        viewer_awaiting_idr = true;
                    }
                    if viewer_awaiting_idr && !pkt.is_keyframe {
                        if last_kf_req.elapsed() >= Duration::from_millis(300) {
                            last_kf_req = Instant::now();
                            state.registry.request_keyframe_for_target(None);
                        }
                        continue;
                    }
                    let send_t0 = Instant::now();
                    let mut w = shared_writer.lock().unwrap();
                    if kicked_io.load(Ordering::Acquire) {
                        if state.registry.is_web_lock_disconnect_blocking() {
                            kicked_by_lock = true;
                        } else {
                            kicked_by_admin = true;
                        }
                        break;
                    }
                    let force_reset = had_frame_gap && pkt.is_keyframe;
                    if write_shared_pkt(
                        &mut w,
                        &pkt,
                        cur_source,
                        is_indep,
                        &mut last_sent_source,
                        &mut last_sent_epoch,
                        &mut last_sent_init_gen,
                        force_init,
                        force_reset,
                    )
                    .is_err()
                    {
                        write_failed = true;
                        main_write_failed.store(true, Ordering::Release);
                        break;
                    }
                    drop(w);
                    let write_elapsed = send_t0.elapsed();
                    let now_sent = Instant::now();
                    if let Some(prev) = last_sent_media_at {
                        crate::metrics::observe_frame_interval("web", now_sent.saturating_duration_since(prev));
                    }
                    last_sent_media_at = Some(now_sent);
                    crate::metrics::inc_frames_sent("web");
                    crate::metrics::observe_frame_bytes(pkt.is_keyframe, frame.annex_b.len());
                    crate::metrics::observe_frame_write_duration("web", write_elapsed);
                    first_frame_sent = true;
                    if pkt.is_keyframe {
                        viewer_awaiting_idr = false;
                        had_frame_gap = false;
                    }
                    if matches!(cur_source, "standalone" | "main") {
                        let write_ms = write_elapsed.as_millis() as u64;
                        state.registry.record_web_viewer_write_sample(write_ms, 0);
                    }
                } else {
                    viewer_awaiting_idr = true;
                }
            }
            Err(RecvFrameError::Timeout) => {
                let cur_ws_p = ws_direct_paused.load(Ordering::Acquire);
                if cur_ws_p {
                    was_ws_paused = true;
                } else if viewer_awaiting_idr
                    && !tab_hidden.load(Ordering::Acquire)
                    && !state.registry.is_host_lock_paused_web()
                    && !state.registry.is_web_lock_disconnect_blocking()
                    && last_kf_req.elapsed() >= Duration::from_millis(500)
                {
                    // Retry keyframe request on static screens so a missed <80ms edge never stalls.
                    last_kf_req = Instant::now();
                    state.registry.request_keyframe_for_viewer(viewer_id);
                }
                if !local_init_sent
                    && !offscreen_hint_sent
                    && screen_started_at.elapsed() >= Duration::from_millis(2500)
                    && !tab_hidden.load(Ordering::Acquire)
                    && !state.registry.is_host_lock_paused_web()
                    && !state.registry.is_web_lock_disconnect_blocking()
                {
                    if let Some(ref target) = sub.target_screen() {
                        if target.starts_with("window:")
                            && state.registry.is_target_window_offscreen(target)
                        {
                            offscreen_hint_sent = true;
                            zero_frame_warn_sent = true;
                            crate::log_events::emit(
                                crate::log_events::LogEvent::WindowOffscreenOrMinimized {
                                    target: crate::log_events::Public(target),
                                },
                            );
                            let hint = serde_json::json!({
                                "type": "capture_hint",
                                "code": "window_offscreen",
                                "message": "目标窗口已最小化或位于其他桌面，macOS 无法采集隐藏窗口画面，请先在 Mac 上切回前台",
                            })
                            .to_string();
                            let mut w = shared_writer.lock().unwrap();
                            if kicked_io.load(Ordering::Acquire) {
                                if state.registry.is_web_lock_disconnect_blocking() {
                                    kicked_by_lock = true;
                                } else {
                                    kicked_by_admin = true;
                                }
                                break;
                            }
                            if main_write_failed.load(Ordering::Acquire)
                                || write_ws_frame_web_deadline(
                                    &mut w,
                                    0x1,
                                    hint.as_bytes(),
                                    Instant::now() + Duration::from_secs(5),
                                )
                                .is_err()
                            {
                                write_failed = true;
                                main_write_failed.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                }
                if !first_frame_sent
                    && !zero_frame_warn_sent
                    && !cur_ws_p
                    && screen_started_at.elapsed() >= Duration::from_secs(3)
                    && !tab_hidden.load(Ordering::Acquire)
                    && !state.registry.is_host_lock_paused_web()
                    && !state.registry.is_web_lock_disconnect_blocking()
                {
                    zero_frame_warn_sent = true;
                    let cur_target_desc = sub
                        .target_screen()
                        .unwrap_or_else(|| state.registry.current_web_stream_source().to_string());
                    crate::log_events::emit(
                        crate::log_events::LogEvent::WebWsZeroFramesAfter3s {
                            viewer_id: crate::log_events::Public(sub.id),
                            target: crate::log_events::Public(cur_target_desc.as_str()),
                        },
                    );
                }
                if sub.target_screen().is_none() {
                    let cur_source = state.registry.current_web_stream_source();
                    let is_indep = state.registry.is_web_independent_screen();
                    if last_sent_source.is_some() && last_sent_source != Some((cur_source, is_indep)) {
                        viewer_awaiting_idr = true;
                        let meta = serde_json::json!({
                            "type": "source",
                            "source": cur_source,
                            "independent": is_indep,
                        })
                        .to_string();
                        last_sent_source = Some((cur_source, is_indep));
                        let mut w = shared_writer.lock().unwrap();
                        if kicked_io.load(Ordering::Acquire) {
                            if state.registry.is_web_lock_disconnect_blocking() {
                                kicked_by_lock = true;
                            } else {
                                kicked_by_admin = true;
                            }
                            break;
                        }
                        if main_write_failed.load(Ordering::Acquire)
                            || write_ws_frame_web_deadline(
                                &mut w,
                                0x1,
                                meta.as_bytes(),
                                Instant::now() + Duration::from_secs(5),
                            )
                            .is_err()
                        {
                            write_failed = true;
                            main_write_failed.store(true, Ordering::Release);
                            break;
                        }
                    }
                }
            }
            Err(RecvFrameError::Disconnected) => {
                if state.registry.is_web_lock_disconnect_blocking() {
                    info!(
                        "[web {peer}] Viewer stream disconnected because host screen locked (viewer_id={})",
                        sub.id
                    );
                    kicked_by_lock = true;
                } else {
                    info!(
                        "[web {peer}] Viewer stream kicked/disconnected (viewer_id={})",
                        sub.id
                    );
                    kicked_by_admin = true;
                }
                break;
            }
        }
    }

    closed.store(true, Ordering::SeqCst);
    // Unregister from P2P hub FIRST so downstream children immediately restore direct WS video
    // before `drop(sub)` runs any blocking virtual-display/capture teardown.
    if p2p_registered {
        let _remaining_viewers = state
            .p2p
            .unregister_and_maybe_reset(viewer_id, || state.mux_cache.reset());
    }
    drop(sub);
    if !write_failed && !main_write_failed.load(Ordering::Acquire) {
        if let Ok(mut w) = shared_writer.try_lock() {
            if !close_sent.swap(true, Ordering::AcqRel) {
                let close_payload: &[u8] = if kicked_by_lock {
                    // Custom RFC 6455 close code 4002 ("host screen locked") so viewer stops auto-reconnecting.
                    &4002u16.to_be_bytes()
                } else if kicked_by_admin {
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
    let _ = shutdown_sock.shutdown(Shutdown::Both);
    let _ = reader_handle.join();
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
        cfg.trusted_devices_file = Some("none".to_string());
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
