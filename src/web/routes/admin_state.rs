use super::UpdateSettingsReq;
use crate::config::WebScreenMode;
use crate::session::{PollingPatch, VideoSettingsPatch};
use crate::web::http::{generate_random_hex, percent_encode_query_val, send_json};
use crate::web::tls::WebStream;
use crate::web::WebState;
use anyhow::Result;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::info;

pub(super) fn handle_admin_state(stream: &mut WebStream, state: &WebState) -> Result<()> {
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
                "annotation_color": v.annotation_color,
                "connected_secs": v.connected_secs,
                "target_screen": v.target_screen,
                "screen_label": v.screen_label,
                "can_control": v.can_control,
                "can_annotate": v.can_annotate,
                "annotation_requested": v.annotation_requested,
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
        "default_screenshot_dir": crate::user_config::default_screenshot_base_dir_for_config(
            state.registry.config_path(),
        )
        .to_string_lossy()
        .into_owned(),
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
            "virtual_display_server_cursor".to_string(),
            serde_json::json!(true),
        );
        obj.insert(
            "admin_cookie_ttl_hours".to_string(),
            serde_json::json!(state.registry.admin_cookie_ttl_hours()),
        );
        obj.insert(
            "auth_fail_cooldown_secs".to_string(),
            serde_json::json!(state.registry.auth_fail_cooldown_secs()),
        );
        obj.insert(
            "auth_fail_max_attempts".to_string(),
            serde_json::json!(state.registry.auth_fail_max_attempts()),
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
        let (dp_min, dp_max) = state.registry.dynamic_port_range();
        obj.insert("dynamic_port_min".to_string(), serde_json::json!(dp_min));
        obj.insert("dynamic_port_max".to_string(), serde_json::json!(dp_max));
        obj.insert(
            "wifi_send_timeout_secs".to_string(),
            serde_json::json!(state.registry.wifi_send_timeout_secs()),
        );
        obj.insert(
            "power_policy".to_string(),
            serde_json::json!(state.registry.power_policy()),
        );
        obj.insert(
            "low_power_policy".to_string(),
            serde_json::json!(state.registry.low_power_policy()),
        );
        let (dp_min, dp_max) = state.registry.dynamic_port_range();
        obj.insert("dynamic_port_min".to_string(), serde_json::json!(dp_min));
        obj.insert("dynamic_port_max".to_string(), serde_json::json!(dp_max));
        obj.insert(
            "allow_annotations".to_string(),
            serde_json::json!(state.registry.is_annotations_allowed()),
        );
        obj.insert(
            "annotation_require_approval".to_string(),
            serde_json::json!(state.registry.is_annotation_approval_required()),
        );
        obj.insert(
            "web_control_toggle_hotkey".to_string(),
            serde_json::json!(state.registry.web_control_toggle_hotkey()),
        );
        obj.insert(
            "exit_annotation_hotkey".to_string(),
            serde_json::json!(state.registry.exit_annotation_hotkey()),
        );
        obj.insert(
            "hotkey_record_cancel_key".to_string(),
            serde_json::json!(state.registry.hotkey_record_cancel_key()),
        );
        obj.insert(
            "global_hotkeys".to_string(),
            serde_json::json!(state.registry.global_hotkeys()),
        );
        obj.insert(
            "global_hotkeys_supported".to_string(),
            serde_json::json!(state.registry.supports_global_hotkeys()),
        );
        obj.insert(
            "last_hotkey".to_string(),
            serde_json::json!(state.registry.last_hotkey_snapshot()),
        );
        obj.insert(
            "host_hud".to_string(),
            serde_json::json!(state.registry.host_hud_config()),
        );
        let mask_enabled = state.registry.is_privacy_blur_enabled();
        obj.insert(
            "privacy_blur_enabled".to_string(),
            serde_json::json!(mask_enabled),
        );
        obj.insert(
            "window_mask_enabled".to_string(),
            serde_json::json!(mask_enabled),
        );
        obj.insert(
            "privacy_blurred_windows".to_string(),
            serde_json::json!(state.registry.privacy_blurred_windows()),
        );
        obj.insert(
            "window_mask_label".to_string(),
            serde_json::json!(state.registry.window_mask_label()),
        );
        obj.insert(
            "window_mask_style".to_string(),
            serde_json::json!(state.registry.window_mask_style()),
        );
        obj.insert(
            "window_mask_color".to_string(),
            serde_json::json!(state.registry.window_mask_color()),
        );
        obj.insert(
            "window_mask_groups".to_string(),
            serde_json::json!(state.registry.window_mask_groups()),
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
        "require_usb_confirm": cfg.effective_require_usb_confirm(),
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
        let (dp_min, dp_max) = state.registry.dynamic_port_range();
        obj.insert("dynamic_port_min".to_string(), serde_json::json!(dp_min));
        obj.insert("dynamic_port_max".to_string(), serde_json::json!(dp_max));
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
    let privacy_blurred_windows = state.registry.privacy_blurred_windows();
    let window_mask_groups = state.registry.window_mask_groups();
    let windows_json = super::enrich_shareable_windows_with_privacy_blur(
        &shareable_windows,
        &privacy_blurred_windows,
        &window_mask_groups,
    );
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
            "annotations": state.registry.annotation_admin_snapshot(),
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
            "windows": windows_json,
            "auto_screenshot": state.registry.auto_screenshot_status(),
            "cluster": state.registry.cluster_snapshot(),
            "logs": state.logs.snapshot(),
        }),
    )
}

struct SettingsError {
    status: &'static str,
    message: String,
}

impl SettingsError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: "400 Bad Request",
            message: message.into(),
        }
    }
}

fn send_settings_error(stream: &mut WebStream, err: SettingsError) -> Result<()> {
    send_json(
        stream,
        err.status,
        &[],
        &serde_json::json!({ "error": err.message }),
    )
}

fn validate_fallible_hotkeys(
    payload: &UpdateSettingsReq,
) -> std::result::Result<(), SettingsError> {
    if let Some(ref raw_hk) = payload.web_control_toggle_hotkey {
        if let Err(e) = crate::user_config::normalize_web_control_toggle_hotkey(raw_hk) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(ref raw_hk) = payload.exit_annotation_hotkey {
        if let Err(e) = crate::user_config::normalize_exit_annotation_hotkey(raw_hk) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(ref raw_cancel) = payload.hotkey_record_cancel_key {
        if let Err(e) = crate::user_config::normalize_hotkey_record_cancel_key(raw_cancel) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(ref groups) = payload.window_mask_groups {
        let mut probe = groups.clone();
        if let Err(e) = crate::user_config::validate_and_normalize_window_mask_groups(&mut probe) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    Ok(())
}

fn validate_fallible_paths_and_gestures(
    payload: &UpdateSettingsReq,
) -> std::result::Result<(), SettingsError> {
    validate_fallible_hotkeys(payload)?;
    // Pre-validate all fallible settings (`gestures`, `ffmpeg_path`, `screenshot_dir`) BEFORE
    // mutating any runtime state so invalid payloads never leave partial settings applied.
    if let Some(ref g) = payload.gestures {
        let mut probe = g.clone();
        if let Err(e) = probe.validate_and_normalize() {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(ref raw_ffmpeg) = payload.ffmpeg_path {
        if let Err(e) = crate::user_config::normalize_ffmpeg_path(raw_ffmpeg) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(ref raw_dir) = payload.screenshot_dir {
        if let Err(e) = crate::user_config::normalize_screenshot_dir(raw_dir) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    Ok(())
}

fn validate_settings_request(
    state: &WebState,
    payload: &UpdateSettingsReq,
) -> std::result::Result<(), SettingsError> {
    if let Some(hours) = payload.admin_cookie_ttl_hours {
        if !(crate::user_config::MIN_ADMIN_COOKIE_TTL_HOURS
            ..=crate::user_config::MAX_ADMIN_COOKIE_TTL_HOURS)
            .contains(&hours)
        {
            return Err(SettingsError::bad_request(format!(
                "管理员登录 Cookie 有效期需在 {} ~ {} 小时之间",
                crate::user_config::MIN_ADMIN_COOKIE_TTL_HOURS,
                crate::user_config::MAX_ADMIN_COOKIE_TTL_HOURS
            )));
        }
    }
    if payload.auth_fail_cooldown_secs.is_some() || payload.auth_fail_max_attempts.is_some() {
        let next_cooldown = payload
            .auth_fail_cooldown_secs
            .unwrap_or_else(|| state.registry.auth_fail_cooldown_secs());
        let next_max = payload
            .auth_fail_max_attempts
            .unwrap_or_else(|| state.registry.auth_fail_max_attempts());
        if let Err(e) = crate::user_config::validate_auth_fail_policy(next_cooldown, next_max) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    // Pre-validate `view_token` length and `web_screen_mode` support/quota BEFORE mutating any
    // runtime or persisted settings so rejected 400 requests never leave partial side-effects (Iter-7 P2-C3).
    if payload.disable_view_token != Some(true) && payload.rotate_view_token != Some(true) {
        if let Some(ref tok) = payload.view_token {
            if tok.trim().len() < 4 {
                return Err(SettingsError::bad_request("观看口令长度至少 4 位"));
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
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if payload.reset_video == Some(true) && state.registry.is_config_corrupt() {
        return Err(SettingsError {
            status: "409 Conflict",
            message: "配置文件存在语法错误，当前处于只读保护模式；请先在「配置文件」修复并保存有效 YAML 后再重置视频设置".to_string(),
        });
    }
    validate_dynamic_port_range_req(state, payload)?;
    validate_auto_open_web_not_low_power_paused(state, payload)?;
    validate_mirror_screens_not_privacy_blocked(state, payload)?;
    validate_fallible_paths_and_gestures(payload)
}

fn validate_auto_open_web_not_low_power_paused(
    state: &WebState,
    payload: &UpdateSettingsReq,
) -> std::result::Result<(), SettingsError> {
    if payload.auto_open_web_viewers != Some(true)
        || payload.max_web_viewers.is_some()
        || payload.pause_web_viewers == Some(true)
    {
        return Ok(());
    }
    let next_lp = payload
        .low_power
        .unwrap_or_else(|| state.registry.is_low_power());
    let next_pause_web = payload
        .low_power_policy
        .as_ref()
        .map(|p| p.pause_web_sharing)
        .unwrap_or_else(|| state.registry.low_power_policy().pause_web_sharing);
    if next_lp && next_pause_web {
        return Err(SettingsError {
            status: "409 Conflict",
            message: "当前处于省电模式（已暂停对外网页分享），无法开启网页分享端口；请先关闭省电模式或在省电策略中取消「暂停网页分享」".to_string(),
        });
    }
    Ok(())
}

fn validate_dynamic_port_range_req(
    state: &WebState,
    payload: &UpdateSettingsReq,
) -> std::result::Result<(), SettingsError> {
    if payload.dynamic_port_min.is_some() || payload.dynamic_port_max.is_some() {
        let (cur_min, cur_max) = state.registry.dynamic_port_range();
        let next_min = payload.dynamic_port_min.unwrap_or(cur_min);
        let next_max = payload.dynamic_port_max.unwrap_or(cur_max);
        if let Err(e) = crate::user_config::normalize_dynamic_port_range(next_min, next_max) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    Ok(())
}

fn validate_mirror_screens_not_privacy_blocked(
    state: &WebState,
    payload: &UpdateSettingsReq,
) -> std::result::Result<(), SettingsError> {
    if let Some(ref raw) = payload.ipad_mirror_screen {
        if let Err(e) = state.registry.ensure_screen_target_not_privacy_blocked(raw) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(ref raw) = payload.web_mirror_screen {
        if let Err(e) = state.registry.ensure_screen_target_not_privacy_blocked(raw) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    Ok(())
}

fn apply_window_mask_settings(
    state: &WebState,
    payload: &mut UpdateSettingsReq,
) -> std::result::Result<(), SettingsError> {
    if payload.window_mask_enabled.is_some()
        || payload.window_mask_label.is_some()
        || payload.window_mask_style.is_some()
        || payload.window_mask_color.is_some()
        || payload.window_mask_groups.is_some()
    {
        if let Err(e) = state
            .registry
            .update_window_mask(crate::session::WindowMaskUpdate {
                enabled: payload.window_mask_enabled,
                window_mask_label: payload.window_mask_label.take(),
                window_mask_style: payload.window_mask_style.take(),
                window_mask_color: payload.window_mask_color.take(),
                window_mask_groups: payload.window_mask_groups.take(),
                ..Default::default()
            })
        {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    Ok(())
}

fn apply_annotation_and_interaction_hotkey_settings(
    state: &WebState,
    payload: &mut UpdateSettingsReq,
) -> std::result::Result<(), SettingsError> {
    if let Some(allow_annot) = payload.allow_annotations {
        state.registry.set_allow_annotations(allow_annot);
    }
    if let Some(req_appr) = payload.annotation_require_approval {
        state.registry.set_annotation_require_approval(req_appr);
    }
    if let Some(ref raw_hk) = payload.web_control_toggle_hotkey {
        if let Err(e) = state.registry.set_web_control_toggle_hotkey(raw_hk) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(ref raw_hk) = payload.exit_annotation_hotkey {
        if let Err(e) = state.registry.set_exit_annotation_hotkey(raw_hk) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(ref raw_cancel) = payload.hotkey_record_cancel_key {
        if let Err(e) = state.registry.set_hotkey_record_cancel_key(raw_cancel) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(hud) = payload.host_hud {
        state.registry.set_host_hud_config(hud);
    }
    apply_window_mask_settings(state, payload)
}

fn apply_core_and_input_settings(
    state: &WebState,
    payload: &mut UpdateSettingsReq,
) -> std::result::Result<(), SettingsError> {
    if let Some(allow) = payload.allow_input {
        state.registry.set_input_allowed(allow);
    }
    apply_annotation_and_interaction_hotkey_settings(state, payload)?;
    if let Some(hotkeys) = payload.global_hotkeys.take() {
        if let Err(e) = state.registry.set_global_hotkeys(hotkeys) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(gestures) = payload.gestures.take() {
        if let Err(e) = state.registry.set_gestures_config(gestures) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(ref raw_ffmpeg) = payload.ffmpeg_path {
        if let Err(e) = state.registry.set_ffmpeg_path(raw_ffmpeg) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(imode) = payload.ipad_screen_mode {
        state.registry.set_ipad_screen_mode(imode);
    }
    if let Some(ref imirror) = payload.ipad_mirror_screen {
        if let Err(e) = state.registry.set_ipad_mirror_screen(imirror) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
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
    Ok(())
}

fn apply_viewer_limit_and_approval_settings(state: &WebState, payload: &UpdateSettingsReq) {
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
}

fn apply_lock_power_and_polling_settings(state: &WebState, payload: &mut UpdateSettingsReq) {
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
    if let Some(lpp) = payload.low_power_policy.take() {
        state.registry.set_low_power_policy(lpp);
        state.p2p.set_enabled(state.registry.is_p2p_relay_enabled());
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
}

fn apply_security_and_wifi_settings(
    peer: SocketAddr,
    state: &Arc<WebState>,
    payload: &mut UpdateSettingsReq,
) -> std::result::Result<bool, SettingsError> {
    if let Some(secs) = payload.port_idle_close_secs {
        state.registry.set_port_idle_close_secs(secs);
    }
    let mut port_range_changed = false;
    if payload.dynamic_port_min.is_some() || payload.dynamic_port_max.is_some() {
        let (cur_min, cur_max) = state.registry.dynamic_port_range();
        let next_min = payload.dynamic_port_min.unwrap_or(cur_min);
        let next_max = payload.dynamic_port_max.unwrap_or(cur_max);
        let prev = (cur_min, cur_max);
        let next = state
            .registry
            .set_dynamic_port_range(next_min, next_max)
            .map_err(|e| SettingsError::bad_request(format!("{e:#}")))?;
        port_range_changed = next != prev;
    }
    if let Some(secs) = payload.wifi_send_timeout_secs {
        state.registry.set_wifi_send_timeout_secs(secs);
    }
    if let Some(pp) = payload.power_policy.take() {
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
    if let Some(secs) = payload.auth_fail_cooldown_secs {
        state.registry.set_auth_fail_cooldown_secs(secs);
    }
    if let Some(max_attempts) = payload.auth_fail_max_attempts {
        state.registry.set_auth_fail_max_attempts(max_attempts);
    }
    if let Some(allow_http) = payload.tls_allow_http {
        state.registry.set_tls_allow_http(allow_http);
    }
    if payload.revoke_all_admin_sessions == Some(true) {
        state.revoke_all_admin_cookies();
        state.registry.notify_lifecycle_wakeup();
        let _ = state.prune_and_next_preview_reap();
        info!("[web {peer}] Admin rotated persistent login cookie key (revoked all other browser sessions)");
        refresh_admin_cookie = true;
    }
    if let Some(wifi_en) = payload.wifi_enabled {
        if wifi_en {
            if state.stopping.load(Ordering::Acquire)
                || state.global_stop.load(Ordering::Acquire)
            {
                return Err(SettingsError {
                    status: "503 Service Unavailable",
                    message: "server is shutting down".to_string(),
                });
            }
            if let Err(e) = state.wifi_controller.start() {
                return Err(SettingsError::bad_request(format!(
                    "开启 iPad Wi-Fi 端口失败: {e:#}"
                )));
            }
            info!("[web {peer}] Admin enabled iPad Wi-Fi listener");
        } else {
            state.wifi_controller.stop();
            info!("[web {peer}] Admin disabled iPad Wi-Fi listener");
        }
    }
    if port_range_changed && payload.wifi_enabled.is_none() {
        state.rebind_idle_listeners_for_port_range();
    }
    Ok(refresh_admin_cookie)
}

fn apply_web_screen_and_screenshot_settings(
    state: &WebState,
    payload: &UpdateSettingsReq,
) -> std::result::Result<(), SettingsError> {
    if let Some(ref wmirror) = payload.web_mirror_screen {
        if let Err(e) = state.registry.set_web_mirror_screen(wmirror) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(mode) = payload.web_screen_mode {
        if let Err(e) = state.registry.set_web_screen_mode(mode) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    } else if let Some(indep) = payload.web_independent_screen {
        if let Err(e) = state.registry.set_web_independent_screen(indep) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    if let Some(ref raw_dir) = payload.screenshot_dir {
        if let Err(e) = state.registry.set_screenshot_dir(raw_dir) {
            return Err(SettingsError::bad_request(format!("{e:#}")));
        }
    }
    Ok(())
}

fn apply_video_settings(
    state: &WebState,
    payload: &UpdateSettingsReq,
) -> std::result::Result<(), SettingsError> {
    if payload.reset_video == Some(true) {
        if let Err(e) = state.registry.reset_video_settings() {
            let status = if state.registry.is_config_corrupt() {
                "409 Conflict"
            } else {
                "500 Internal Server Error"
            };
            return Err(SettingsError {
                status,
                message: format!("{e:#}"),
            });
        }
        state.registry.set_client_cursor(false);
        state.registry.set_sidecar_touch(true);
        let _ = state.registry.set_ipad_mirror_screen("main");
    }
    if payload.reset_web_video == Some(true) {
        let _ = state.registry.reset_web_video_settings();
        state.registry.set_web_client_cursor(true);
        let _ = state.registry.set_web_mirror_screen("main");
        state.registry.set_p2p_relay_enabled(true);
        state.p2p.set_enabled(state.registry.is_p2p_relay_enabled());
        let _ = state.registry.set_web_screen_mode(WebScreenMode::FollowIpad);
    }
    let has_video_patch = [
        payload.quality.is_some(),
        payload.width.is_some(),
        payload.height.is_some(),
        payload.fps.is_some(),
        payload.bitrate_mbps.is_some(),
        payload.hidpi.is_some(),
        payload.integer_scale.is_some(),
        payload.max_pixel_edge.is_some(),
        payload.adaptive_quality.is_some(),
        payload.abr_sensitivity.is_some(),
        payload.half_fps_when_unfocused.is_some(),
        payload.web_quality.is_some(),
        payload.web_width.is_some(),
        payload.web_height.is_some(),
        payload.web_fps.is_some(),
        payload.web_bitrate_mbps.is_some(),
        payload.web_hidpi.is_some(),
        payload.web_max_pixel_edge.is_some(),
    ]
    .contains(&true);
    if payload.reset_video != Some(true) && payload.reset_web_video != Some(true) && has_video_patch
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
    Ok(())
}

fn apply_view_token_and_tuning_settings(
    peer: SocketAddr,
    state: &Arc<WebState>,
    payload: &mut UpdateSettingsReq,
) -> std::result::Result<Option<String>, SettingsError> {
    let mut generated_token: Option<String> = None;
    if payload.disable_view_token == Some(true) {
        state.set_view_token(None);
        info!("[web {peer}] Admin disabled web extended-screen viewer passcode");
    } else if payload.rotate_view_token == Some(true) {
        let tok = generate_random_hex(8);
        state.set_view_token(Some(tok.clone()));
        generated_token = Some(tok);
        info!("[web {peer}] Admin generated a new web extended-screen viewer passcode");
    } else if let Some(tok) = payload.view_token.take() {
        let trimmed = tok.trim().to_string();
        if trimmed.len() < 4 {
            return Err(SettingsError::bad_request("观看口令长度至少 4 位"));
        }
        state.set_view_token(Some(trimmed));
        info!("[web {peer}] Admin updated web extended-screen viewer passcode");
    }
    if let Some(action) = payload.tuning_action.as_deref() {
        let cat = payload.tuning_category.as_deref().unwrap_or("other");
        crate::metrics::inc_diagnostics_tuning_action(cat, action);
    }
    Ok(generated_token)
}

fn apply_all_admin_settings(
    peer: SocketAddr,
    state: &Arc<WebState>,
    payload: &mut UpdateSettingsReq,
) -> std::result::Result<(bool, Option<String>), SettingsError> {
    apply_core_and_input_settings(state, payload)?;
    apply_lock_power_and_polling_settings(state, payload);
    apply_viewer_limit_and_approval_settings(state, payload);
    let refresh_admin_cookie = apply_security_and_wifi_settings(peer, state, payload)?;
    apply_web_screen_and_screenshot_settings(state, payload)?;
    apply_video_settings(state, payload)?;
    let generated_token = apply_view_token_and_tuning_settings(peer, state, payload)?;
    state.sync_viewer_listener();
    Ok((refresh_admin_cookie, generated_token))
}

fn build_settings_response(
    state: &WebState,
    generated_token: Option<String>,
    refresh_admin_cookie: bool,
    admin_cookie: Option<&str>,
    secure_attr: &str,
) -> (Vec<String>, serde_json::Value) {
    let active_view_token = state.view_token.lock().unwrap().clone();
    let viewer_addr = state.viewer_addr();
    let mut extra_headers: Vec<String> = Vec::new();
    if refresh_admin_cookie && admin_cookie.is_some() {
        let (sid, ttl_secs) = state.create_admin_session_with_ttl();
        extra_headers.push(format!(
            "Set-Cookie: idis_admin={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ttl_secs}{secure_attr}"
        ));
    }
    let mut resp = serde_json::json!({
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
        "low_power_policy": state.registry.low_power_policy(),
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
    });
    if let Some(obj) = resp.as_object_mut() {
        obj.insert(
            "auth_fail_cooldown_secs".to_string(),
            serde_json::json!(state.registry.auth_fail_cooldown_secs()),
        );
        obj.insert(
            "auth_fail_max_attempts".to_string(),
            serde_json::json!(state.registry.auth_fail_max_attempts()),
        );
        let (dp_min, dp_max) = state.registry.dynamic_port_range();
        obj.insert("dynamic_port_min".to_string(), serde_json::json!(dp_min));
        obj.insert("dynamic_port_max".to_string(), serde_json::json!(dp_max));
        obj.insert(
            "allow_annotations".to_string(),
            serde_json::json!(state.registry.is_annotations_allowed()),
        );
        obj.insert(
            "annotation_require_approval".to_string(),
            serde_json::json!(state.registry.is_annotation_approval_required()),
        );
        obj.insert(
            "web_control_toggle_hotkey".to_string(),
            serde_json::json!(state.registry.web_control_toggle_hotkey()),
        );
        obj.insert(
            "exit_annotation_hotkey".to_string(),
            serde_json::json!(state.registry.exit_annotation_hotkey()),
        );
        obj.insert(
            "hotkey_record_cancel_key".to_string(),
            serde_json::json!(state.registry.hotkey_record_cancel_key()),
        );
        obj.insert(
            "global_hotkeys".to_string(),
            serde_json::json!(state.registry.global_hotkeys()),
        );
        obj.insert(
            "host_hud".to_string(),
            serde_json::json!(state.registry.host_hud_config()),
        );
        let mask_enabled = state.registry.is_privacy_blur_enabled();
        obj.insert(
            "privacy_blur_enabled".to_string(),
            serde_json::json!(mask_enabled),
        );
        obj.insert(
            "window_mask_enabled".to_string(),
            serde_json::json!(mask_enabled),
        );
        obj.insert(
            "privacy_blurred_windows".to_string(),
            serde_json::json!(state.registry.privacy_blurred_windows()),
        );
        obj.insert(
            "window_mask_label".to_string(),
            serde_json::json!(state.registry.window_mask_label()),
        );
        obj.insert(
            "window_mask_style".to_string(),
            serde_json::json!(state.registry.window_mask_style()),
        );
        obj.insert(
            "window_mask_color".to_string(),
            serde_json::json!(state.registry.window_mask_color()),
        );
        obj.insert(
            "window_mask_groups".to_string(),
            serde_json::json!(state.registry.window_mask_groups()),
        );
    }
    (extra_headers, resp)
}

pub(super) fn handle_admin_settings(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &Arc<WebState>,
    body: &[u8],
    admin_cookie: Option<&str>,
    secure_attr: &str,
) -> Result<()> {
    let Ok(mut payload) = serde_json::from_slice::<UpdateSettingsReq>(body) else {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({ "error": "invalid json" }),
        );
    };
    if let Err(err) = validate_settings_request(state, &payload) {
        return send_settings_error(stream, err);
    }

    // Batch all YAML persistence writes inside this request into ONE single atomic fsync on drop.
    let _save_batch = state.registry.begin_config_save_batch();

    let (refresh_admin_cookie, generated_token) =
        match apply_all_admin_settings(peer, state, &mut payload) {
            Ok(outcome) => outcome,
            Err(err) => return send_settings_error(stream, err),
        };
    let (extra_headers, resp) = build_settings_response(
        state,
        generated_token,
        refresh_admin_cookie,
        admin_cookie,
        secure_attr,
    );
    send_json(stream, "200 OK", &extra_headers, &resp)
}

const MAX_ADMIN_SSE_CLIENTS: usize = 8;

struct AdminSseGuard<'a> {
    counter: &'a std::sync::atomic::AtomicUsize,
}

impl Drop for AdminSseGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Real-time Server-Sent Events (`/api/admin/events`) pushing immediate wakeups to Web Admin
/// whenever session/approval/settings/power-policy/system-op state changes (zero polling CPU).
pub(super) fn handle_admin_events(
    stream: &mut WebStream,
    state: &Arc<WebState>,
    local_stop: &Arc<AtomicBool>,
    global_stop: &Arc<AtomicBool>,
    admin_cookie: Option<&str>,
) -> Result<()> {
    let mut cur = state.active_admin_sse.load(Ordering::Acquire);
    loop {
        if cur >= MAX_ADMIN_SSE_CLIENTS {
            return send_json(
                stream,
                "429 Too Many Requests",
                &[],
                &serde_json::json!({ "error": "too many concurrent admin event streams" }),
            );
        }
        match state.active_admin_sse.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(next) => cur = next,
        }
    }
    let _guard = AdminSseGuard {
        counter: &state.active_admin_sse,
    };

    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let headers = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: text/event-stream; charset=utf-8\r\n",
        "Cache-Control: no-cache, no-store\r\n",
        "Connection: keep-alive\r\n",
        "X-Accel-Buffering: no\r\n",
        "X-Content-Type-Options: nosniff\r\n",
        "\r\n"
    );
    stream.write_all(headers.as_bytes())?;

    let snapshot_sig = |st: &WebState| -> (u64, usize, u64) {
        let seq = st.registry.lifecycle_seq();
        let pending = st.pending_approvals.lock().map(|g| g.len()).unwrap_or(0);
        let sys_ts = st.system_op.lock().map(|g| g.updated_at).unwrap_or(0);
        (seq, pending, sys_ts)
    };

    let mut last_sig = snapshot_sig(state);
    let init_evt = format!(
        "retry: 3000\nevent: ready\ndata: {{\"seq\":{},\"pending\":{}}}\n\n",
        last_sig.0, last_sig.1
    );
    stream.write_all(init_evt.as_bytes())?;
    stream.flush()?;

    while !local_stop.load(Ordering::Acquire) && !global_stop.load(Ordering::Acquire) {
        state.registry.wait_lifecycle_since(
            last_sig.0,
            local_stop,
            global_stop,
            Some(Duration::from_secs(15)),
        );
        if local_stop.load(Ordering::Acquire) || global_stop.load(Ordering::Acquire) {
            break;
        }
        if let Some(tok) = admin_cookie {
            if !state.verify_admin_cookie(Some(tok)) {
                break;
            }
        }
        let next_sig = snapshot_sig(state);
        if next_sig != last_sig {
            last_sig = next_sig;
            let payload = format!(
                "event: state\ndata: {{\"seq\":{},\"pending\":{}}}\n\n",
                next_sig.0, next_sig.1
            );
            if stream.write_all(payload.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
        } else if stream.write_all(b": ping\n\n").is_err() || stream.flush().is_err() {
            break;
        }
    }
    Ok(())
}

