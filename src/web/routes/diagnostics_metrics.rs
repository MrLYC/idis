use crate::web::http::{send_json, send_response};
use crate::web::tls::WebStream;
use crate::web::{unix_now_secs, WebState};
use anyhow::Result;
use serde::Deserialize;

pub(super) fn handle_admin_metrics(stream: &mut WebStream, state: &WebState) -> Result<()> {
    let sessions = state.registry.list_sessions();
    let web_viewers = state.registry.list_web_viewers();
    let vds = state.registry.list_standalone_virtual_displays();
    let input_stats = state.registry.input_stats();
    let p2p_fallback_viewers = web_viewers
        .iter()
        .filter(|v| {
            if v.is_admin_pip {
                return false;
            }
            let ps = state.p2p.viewer_snapshot(v.id);
            ps.p2p_fallback_count > 0 && !ps.p2p_active
        })
        .count();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let recent_cutoff_ms = now_ms.saturating_sub(300_000);
    let browser_fault_events = crate::debug_trace::recent_events()
        .iter()
        .filter(|ev| {
            let ts_ms = ev.get("ts_unix_ms").and_then(serde_json::Value::as_u64).unwrap_or(0);
            if ts_ms > 0 && ts_ms < recent_cutoff_ms {
                return false;
            }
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

    let win_fw_blocked = state.registry.windows_firewall_inbound_status().is_blocking();
    let linux_fw_status = state.registry.linux_firewall_inbound_status();
    let active_web_count = web_viewers.iter().filter(|v| !v.is_admin_pip).count();
    let has_lan_passthrough = ipad_sessions_wifi > 0 || active_web_count > 0;
    let snap = crate::metrics::MetricsRuntimeSnapshot {
        uptime_secs: state.started_at.elapsed().as_secs(),
        usb_enabled: !state.registry.config().no_usb,
        ipad_sessions_usb,
        ipad_sessions_wifi,
        web_viewers: active_web_count,
        virtual_displays: vds.iter().filter(|v| v.active).count(),
        host_locked: state.registry.is_host_screen_locked(),
        low_power: state.registry.is_low_power(),
        capture_error_active: state.registry.last_capture_error().is_some(),
        capture_degraded: state.registry.is_capture_degraded(),
        has_crash_record,
        windows_firewall_blocked: win_fw_blocked,
        host_firewall_blocked: win_fw_blocked || linux_fw_status.is_confirmed_blocking(),
        host_firewall_unverified: linux_fw_status.is_unverified_blocking() && !has_lan_passthrough,
        wifi_enabled: state.effective_wifi_addrs().is_some(),
        web_viewer_listening: state.viewer_addr().is_some(),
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

pub(super) fn build_diagnostic_report(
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
    let usb_enabled = !state.registry.config().no_usb;
    let usb_metrics = crate::metrics::usb_metrics_snapshot();
    let active_usb_sessions = sessions
        .iter()
        .filter(|s| s.authorized && s.transport == "usb")
        .count();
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
            target_fps: s.abr.as_ref().map(|a| a.target_fps).unwrap_or(0),
            unfocused_fps_halved: s.abr.as_ref().is_some_and(|a| a.unfocused_fps_halved),
            rtt_ms: s.abr.as_ref().and_then(|a| a.rtt_ms),
        })
        .collect();

    let codesign_status = match state.registry.codesign_status_override() {
        Some(overridden) => Some(overridden),
        None => (!state.registry.config().mock).then(crate::macos_codesign::inspect_codesign_status),
    };
    let virtual_displays = state.registry.list_standalone_virtual_displays();
    let active_virtual_displays = virtual_displays.iter().filter(|v| v.active).count();
    let inactive_virtual_display_names: Vec<String> = virtual_displays
        .iter()
        .filter(|v| !v.active)
        .map(|v| v.name.clone())
        .collect();

    let (window_mask_active_rules, window_mask_matched_windows) =
        state.registry.window_mask_diagnostic_counts();
    let rt = crate::diagnostics::RuntimeDiagnosticInput {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        uptime_secs: state.started_at.elapsed().as_secs(),
        screen_recording_required: caps.screen_recording_permission_required,
        screen_recording_granted: caps.screen_recording_granted,
        accessibility_required: caps.accessibility_permission_required,
        accessibility_granted: caps.accessibility_granted,
        macos_codesign_configured: codesign_status.as_ref().is_some_and(|c| c.configured),
        macos_tcc_stable: codesign_status.as_ref().is_some_and(|c| c.tcc_stable),
        macos_codesign_summary: codesign_status
            .filter(|c| c.supported && !c.summary.is_empty())
            .map(|c| c.summary),
        active_virtual_displays,
        inactive_virtual_display_names,
        sidecar_touch_enabled: state.registry.is_sidecar_touch(),
        sidecar_tap_ready: state.registry.sidecar_tap_ready(),
        last_capture_error_code: last_err.as_ref().map(|e| e.code.clone()),
        last_capture_error_msg: last_err.as_ref().map(|e| e.message.clone()),
        config_corrupt: state.registry.is_config_corrupt(),
        config_parse_error: state.registry.config_parse_error(),
        low_power: state.registry.is_low_power(),
        low_power_policy: Some(state.registry.low_power_policy()),
        allow_input: state.registry.is_input_allowed(),
        host_screen_locked: state.registry.is_host_screen_locked(),
        host_lock_enforced: state.registry.is_host_lock_enforced(),
        view_token_enabled,
        max_web_viewers: state.registry.max_web_viewers(),
        active_web_viewers: state.registry.active_web_viewers(),
        viewer_listener_active: state.viewer_addr().is_some(),
        web_admin_non_loopback: !state.web_addr.ip().is_loopback(),
        tls_enabled: state.tls_status().enabled,
        wifi_enabled,
        lan_ip_count,
        windows_firewall_status: state.registry.windows_firewall_inbound_status(),
        linux_firewall_status: state.registry.linux_firewall_inbound_status(),
        linux_capture_env: state.registry.linux_capture_env_status(),
        capture_degraded: state.registry.is_capture_degraded(),
        win_no_active_display: state.registry.is_win_no_active_display(),
        dynamic_port_min: state.registry.dynamic_port_range().0,
        dynamic_port_max: state.registry.dynamic_port_range().1,
        usb_enabled,
        usb_usbmuxd_up: usb_metrics.usbmuxd_up,
        usb_usbmuxd_reconnects: usb_metrics.usbmuxd_reconnects_total,
        usb_attached_devices: usb_metrics.attached_devices as usize,
        usb_detach_events: usb_metrics.detached_events_total,
        usb_connect_refused: usb_metrics.connect_refused_total,
        usb_connect_io_errors: usb_metrics.connect_io_error_total,
        usb_disconnect_errors: usb_metrics.disconnect_read_error_total
            + usb_metrics.disconnect_write_error_total
            + usb_metrics.disconnect_preauth_timeout_total,
        active_usb_sessions,
        pending_approvals_count,
        active_ipad_sessions: sessions.iter().filter(|s| s.authorized).count(),
        max_abr_tier: sessions
            .iter()
            .filter(|s| s.authorized)
            .filter_map(|s| s.abr.as_ref().map(|a| a.tier as u32))
            .max()
            .unwrap_or(0),
        total_dropped_frames: sessions
            .iter()
            .filter(|s| s.authorized)
            .map(|s| s.dropped_frames)
            .sum(),
        any_session_paused: sessions
            .iter()
            .filter(|s| s.authorized)
            .any(|s| s.stream_paused),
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
        global_hotkey_failures: state.registry.global_hotkey_failures(),
        window_mask_active_rules,
        window_mask_matched_windows,
        window_mask_overlay_supported: state.registry.supports_native_annotation_overlay(),
        annotation_pending_requests: state.registry.annotation_pending_requests_count(),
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

pub(super) fn handle_admin_diagnostics_analyze(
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

pub(super) fn handle_admin_debug_bundle(stream: &mut WebStream, state: &WebState) -> Result<()> {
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

