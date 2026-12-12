use super::{PresetNameReq, RenamePresetReq, ResetConfigReq, SaveConfigYamlReq};
use crate::web::http::send_json;
use crate::web::tls::WebStream;
use crate::web::WebState;
use anyhow::Result;
use std::net::SocketAddr;
use tracing::info;

pub(super) fn handle_admin_config_get(stream: &mut WebStream, state: &WebState) -> Result<()> {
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


pub(super) fn handle_admin_config_save(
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

pub(super) fn handle_admin_config_reload(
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

pub(super) fn handle_admin_config_reset(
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

pub(super) fn handle_admin_preset_apply(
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

pub(super) fn handle_admin_preset_save(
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

pub(super) fn handle_admin_preset_delete(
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

pub(super) fn handle_admin_preset_rename(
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

