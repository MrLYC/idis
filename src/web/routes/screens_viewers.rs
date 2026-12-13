use super::{
    BrowseScreenReq, CreateVirtualDisplayReq, RemoveVirtualDisplayReq, RenameVirtualDisplayReq,
    SetViewerControlReq, SetViewerScreenReq, ToggleVirtualDisplayReq,
};
use crate::web::http::{percent_encode_query_val, send_json};
use crate::web::tls::WebStream;
use crate::web::WebState;
use anyhow::Result;
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::info;

pub(super) fn handle_admin_screens(stream: &mut WebStream, state: &WebState) -> Result<()> {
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

pub(super) fn handle_admin_virtual_display_create(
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

pub(super) fn handle_admin_virtual_display_toggle(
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

pub(super) fn handle_admin_virtual_display_remove(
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

pub(super) fn handle_admin_virtual_display_rename(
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

pub(super) fn handle_admin_session_set_screen(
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

pub(super) fn handle_admin_trusted_rename(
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

pub(super) fn handle_admin_auto_screenshot_start(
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

pub(super) fn handle_admin_auto_screenshot_stop(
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

pub(super) fn handle_admin_viewer_set_screen(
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

pub(super) fn handle_admin_viewer_set_control(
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

pub(super) fn handle_admin_screens_browse(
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
    if state.registry.is_low_power_web_paused() {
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
            if let Err(e) = state
                .registry
                .ensure_screen_target_not_privacy_blocked(raw_screen)
            {
                return send_json(
                    stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": format!("{e:#}") }),
                );
            }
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

pub(super) fn handle_admin_permissions_request(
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

