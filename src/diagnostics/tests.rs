use super::*;
use std::path::Path;

#[test]
fn knowledge_graph_integrity_is_valid() {
    let mut ids = HashSet::new();
    for n in GRAPH_NODES {
        assert!(ids.insert(n.id), "duplicate node id: {}", n.id);
        assert!(!n.source_files.is_empty(), "node {} missing source_files", n.id);
        assert!(n.layer <= 2, "node {} layer must be 0..=2", n.id);
    }
    for e in GRAPH_EDGES {
        assert!(ids.contains(e.from), "dangling edge.from: {}", e.from);
        assert!(ids.contains(e.to), "dangling edge.to: {}", e.to);
        assert_ne!(e.from, e.to, "self-loop edge on {}", e.from);
    }
    for entry in crate::log_events::CATALOG {
        if let Some(diag) = &entry.diagnostic {
            assert!(
                ids.contains(diag.node_id),
                "catalog event {} points to unknown node: {}",
                entry.id,
                diag.node_id
            );
        }
    }
}

#[test]
fn direct_event_id_binds_knowledge_graph_without_substring_matching() {
    let now = 1_700_000_500u64;
    let rt = RuntimeDiagnosticInput {
        version: "0.5.6".into(),
        os: "macos".into(),
        arch: "arm64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        // Keep accessibility_required=false so neither the live permission probe nor live
        // recovery suppression interferes with verifying direct `event_id` -> `also_implicates`.
        accessibility_required: false,
        accessibility_granted: false,
        ..Default::default()
    };
    // Intentionally use completely arbitrary reworded text that matches ZERO legacy substrings:
    // direct `event_id` binding must still attribute `web_stream` (IDIS-3206) and `permissions` -> `input_gestures` (IDIS-3401).
    let logs = vec![
        LogEntry {
            ts: now - 3,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3206".into()),
            message: "[IDIS-3206] completely reworded tls warning".into(),
        },
        LogEntry {
            ts: now - 2,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3401".into()),
            message: "[IDIS-3401] completely reworded input drop".into(),
        },
    ];
    let report = analyze_at(now, DiagnosticSymptom::Auto, &rt, &logs, &[]);
    assert_eq!(report.overall_status, Severity::Warn);
    assert!(
        report.root_cause_ids.contains(&"web_stream".to_string()),
        "IDIS-3206 must directly bind web_stream: {:?}",
        report.root_cause_ids
    );
    assert!(
        report.root_cause_ids.contains(&"permissions".to_string()),
        "IDIS-3401 also_implicates must surface permissions root cause: {:?}",
        report.root_cause_ids
    );
    assert!(
        report.downstream_ids.contains(&"input_gestures".to_string()),
        "IDIS-3401 must mark input_gestures downstream of permissions: {:?}",
        report.downstream_ids
    );
    let ws_node = report.nodes.iter().find(|n| n.id == "web_stream").unwrap();
    assert_eq!(ws_node.evidence[0].event_id.as_deref(), Some("IDIS-3206"));

    // Plain uncoded text without `event_id` or `[IDIS-XXXX]` must NOT trigger substring matches.
    let uncoded = vec![LogEntry {
        ts: now - 1,
        level: "WARN".into(),
        target: "idis::web::routes".into(),
        event_id: None,
        message: "TLS initialization failed without event code".into(),
    }];
    let r_uncoded = analyze_at(now, DiagnosticSymptom::Auto, &rt, &uncoded, &[]);
    assert_eq!(r_uncoded.overall_status, Severity::Ok);
    assert!(r_uncoded.root_cause_ids.is_empty());
}

#[test]
fn causal_attribution_separates_root_cause_from_downstream() {
    let now = 1_700_000_500u64;
    let rt = RuntimeDiagnosticInput {
        version: "0.5.3".into(),
        os: "macos".into(),
        arch: "arm64".into(),
        screen_recording_required: true,
        screen_recording_granted: false,
        ..Default::default()
    };
    let logs = vec![
        LogEntry {
            ts: now - 10,
            level: "ERROR".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-2202".into()),
            message: "[IDIS-2202] failed to start display capture/encoder: denied".into(),
        },
        LogEntry {
            ts: now - 5,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3203".into()),
            message: "[IDIS-3203] Standalone capture backend terminated unexpectedly".into(),
        },
    ];
    let report = analyze_at(now, DiagnosticSymptom::BlackScreen, &rt, &logs, &[]);
    assert_eq!(report.overall_status, Severity::Error);
    assert!(
        report.root_cause_ids.contains(&"permissions".to_string()),
        "permissions must be identified as root cause: {:?}",
        report.root_cause_ids
    );
    assert!(
        report.downstream_ids.contains(&"capture_macos".to_string()),
        "capture_macos must be attributed as downstream of permissions: {:?}",
        report.downstream_ids
    );
    assert!(
        report.downstream_ids.contains(&"web_stream".to_string()),
        "web_stream must be attributed as downstream of capture_macos: {:?}",
        report.downstream_ids
    );
    assert!(report.issue_url.starts_with(GITHUB_NEW_ISSUE_BASE));
    assert!(report.feedback_markdown.contains("系统权限门禁"));
    assert!(
        !report.feedback_markdown.contains("涉及代码")
            && !report.feedback_markdown.contains("定位代码")
            && !report.feedback_markdown.contains("src/platform/macos.rs"),
        "self-check feedback_markdown must not expose source code locations:\n{}",
        report.feedback_markdown
    );
}

#[test]
fn stale_logs_beyond_window_do_not_trigger_false_red_alert() {
    let now = 1_700_005_000u64;
    let rt = RuntimeDiagnosticInput {
        version: "0.5.3".into(),
        os: "macos".into(),
        arch: "arm64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        accessibility_required: true,
        accessibility_granted: true,
        ..Default::default()
    };
    let old_logs = vec![LogEntry {
        ts: now - 1800, // 30 minutes ago
        level: "ERROR".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-2301".into()),
        message: "[IDIS-2301] FFmpeg capture process exited unexpectedly".into(),
    }];
    let report = analyze_at(now, DiagnosticSymptom::Auto, &rt, &old_logs, &[]);
    assert_eq!(report.overall_status, Severity::Info);
    assert!(report.root_cause_ids.is_empty());
}

#[test]
fn feedback_report_and_issue_url_scrub_all_pii() {
    let now = 1_700_000_500u64;
    let rt = RuntimeDiagnosticInput {
        version: "0.5.3".into(),
        os: "macos".into(),
        arch: "arm64".into(),
        config_corrupt: true,
        config_parse_error: Some(
            "failed to parse /Users/alice/secret.yaml with token=supersecret99 from 192.168.1.42".into(),
        ),
        ..Default::default()
    };
    let logs = vec![LogEntry {
        ts: now - 2,
        level: "WARN".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-1202".into()),
        message: "[IDIS-1202] Failed viewer passcode attempt from 100.88.12.34 fp:aabbccddeeff0011".into(),
    }];
    let report = analyze_at(now, DiagnosticSymptom::CannotConnect, &rt, &logs, &[]);
    for secret in ["alice", "supersecret99", "192.168.1.42", "100.88.12.34", "aabbccddeeff0011"] {
        assert!(
            !report.feedback_markdown.contains(secret),
            "feedback_markdown leaked PII `{secret}`:\n{}",
            report.feedback_markdown
        );
        assert!(
            !report.issue_url.contains(secret),
            "issue_url leaked PII `{secret}`"
        );
    }
}

#[test]
fn browser_player_causal_attribution_distinguishes_root_cause_and_downstream() {
    let now = 1_700_000_500u64;
    let rt = RuntimeDiagnosticInput {
        version: "0.5.4".into(),
        os: "macos".into(),
        arch: "arm64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        accessibility_required: true,
        accessibility_granted: true,
        ..Default::default()
    };

    // Case 1: Standalone browser MSE error -> browser_player is root_cause
    let client_events = vec![ClientDiagnosticEvent {
        ts_ms: (now - 3) * 1000,
        kind: "mse_error".into(),
        summary: "MSE SourceBuffer appendBuffer 失败".into(),
        detail: "QuotaExceededError on /Users/alice/app".into(),
    }];
    let r1 = analyze_at_with_client_events(
        now,
        DiagnosticSymptom::BlackScreen,
        &rt,
        &[],
        &[],
        &client_events,
    );
    assert_eq!(r1.nodes.len(), 13);
    assert_eq!(r1.analyzed_client_event_count, 1);
    assert!(
        r1.root_cause_ids.contains(&"browser_player".to_string()),
        "standalone browser fault must be root_cause: {:?}",
        r1.root_cause_ids
    );
    assert!(!r1.feedback_markdown.contains("alice"));

    // Case 2: Backend web_stream error + viewer trace mse_error -> web_stream is root_cause, browser_player is downstream
    let backend_logs = vec![LogEntry {
        ts: now - 4,
        level: "ERROR".into(),
        target: "idis::web::mod".into(),
        event_id: Some("IDIS-3201".into()),
        message: "[IDIS-3201] Web viewer listener failed to bind".into(),
    }];
    let trace_events = vec![serde_json::json!({
        "ts_unix_ms": (now - 2) * 1000,
        "cat": "browser_fault",
        "event": "ws_error",
        "data": {"code": 1006}
    })];
    let r2 = analyze_at_with_client_events(
        now,
        DiagnosticSymptom::CannotConnect,
        &rt,
        &backend_logs,
        &trace_events,
        &[],
    );
    assert!(
        r2.root_cause_ids.contains(&"web_stream".to_string()),
        "web_stream should be root cause: {:?}",
        r2.root_cause_ids
    );
    assert!(
        r2.downstream_ids.contains(&"browser_player".to_string()),
        "browser_player should be downstream of web_stream: {:?}",
        r2.downstream_ids
    );
}

#[test]
fn crash_record_round_trip_and_pii_redaction() {
    let dir = std::env::temp_dir().join(format!(
        "idis-crash-test-{}",
        std::process::id()
    ));
    let path = dir.join("last-crash.log");
    let _ = std::fs::remove_file(&path);

    write_crash_record_to(
        &path,
        "/Users/bob/src/session/mod.rs:42",
        "panic in /Users/bob/project token=secret123 192.168.1.99",
    );
    let loaded = read_last_crash_record(&path).expect("crash record should load");
    assert!(!loaded.message.contains("bob"));
    assert!(!loaded.message.contains("secret123"));
    assert!(!loaded.message.contains("192.168.1.99"));
    assert!(!loaded.location.contains("bob"));
    assert!(loaded.location.contains("src/session/mod.rs:42"));

    let rt = RuntimeDiagnosticInput {
        version: "0.5.4".into(),
        os: "macos".into(),
        arch: "arm64".into(),
        last_crash: Some(loaded),
        ..Default::default()
    };
    let report = analyze_at(1_700_000_500, DiagnosticSymptom::Auto, &rt, &[], &[]);
    assert!(report.has_crash_record);
    assert_eq!(report.overall_status, Severity::Error);
    assert!(report.root_cause_ids.contains(&"config_lifecycle".to_string()));
    assert!(report.feedback_markdown.contains("进程崩溃"));

    clear_last_crash_record(&path);
    assert!(read_last_crash_record(&path).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rust_backtrace_and_macos_ips_crash_parsing_attribution_and_dismissal() {
    // 1) Rust backtrace skips panic-hook boilerplate & scrubs PII
    let raw_bt = "\
   0: std::backtrace::Backtrace::force_capture
         at /rustc/hash/library/std/src/backtrace.rs:330:18
   1: idis::diagnostics::install_panic_hook::{{closure}}
         at /Users/alice/idis/src/diagnostics.rs:140:22
   2: std::panicking::rust_panic_with_hook
         at /rustc/hash/library/std/src/panicking.rs:800:13
   3: idis::web::ws_stream::handle_ws_stream
         at /Users/alice/idis/src/web/ws_stream.rs:1330:9
   4: idis::web::routes::handle_connection
         at /home/bob/work/src/web/routes.rs:1600:5
";
    let frames = parse_scrubbed_rust_backtrace(raw_bt);
    assert_eq!(frames.len(), 2, "boilerplate frames should be trimmed: {frames:?}");
    assert!(frames[0].contains("handle_ws_stream") && frames[0].contains("src/web/ws_stream.rs:1330:9"));
    assert!(!frames[0].contains("alice"));
    assert!(!frames[1].contains("bob"));

    let dir = std::env::temp_dir().join(format!("idis-ips-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let panic_path = dir.join("idis-last-crash.log");
    write_crash_record_with_backtrace(
        &panic_path,
        "/Users/alice/src/web/ws_stream.rs:1330:9",
        "index out of bounds",
        &frames,
    );
    let panic_rec = read_last_crash_record(&panic_path).expect("panic record with backtrace");
    assert_eq!(panic_rec.backtrace.len(), 2);
    assert_eq!(classify_crash_node(&panic_rec), "web_stream");

    // 2) macOS .ips native crash parsing + attribution to capture_macos + stack in markdown
    let ips_dir = dir.join("DiagnosticReports");
    std::fs::create_dir_all(&ips_dir).unwrap();
    let other_ips = ips_dir.join("Safari-2026-01-01.ips");
    std::fs::write(&other_ips, "{\"app_name\":\"Safari\"}\n{\"procName\":\"Safari\"}").unwrap();

    let idis_ips_content = r#"{"app_name":"idis","app_version":"0.5.6","bug_type":"309"}
{
  "procName": "idis",
  "app_version": "0.5.6",
  "cpuType": "ARM-64",
  "faultingThread": 0,
  "exception": {
"type": "EXC_BAD_ACCESS",
"signal": "SIGSEGV",
"subtype": "KERN_INVALID_ADDRESS at 0x0000000000000018 from /Users/carol/idis"
  },
  "termination": {
"reasons": ["Namespace SIGNAL, Code 11 Segmentation fault: 11"]
  },
  "usedImages": [
{ "name": "libsystem_kernel.dylib", "path": "/usr/lib/system/libsystem_kernel.dylib" },
{ "name": "idis", "path": "/Users/carol/.local/bin/idis" },
{ "name": "ScreenCaptureKit", "path": "/System/Library/Frameworks/ScreenCaptureKit.framework/ScreenCaptureKit" }
  ],
  "threads": [
{
  "triggered": true,
  "frames": [
    { "imageIndex": 0, "symbol": "__pthread_kill", "symbolLocation": 8 },
    { "imageIndex": 1, "symbol": "id_macos_capture_start", "symbolLocation": 144 },
    { "imageIndex": 2, "symbol": "-[SCStream startCaptureWithCompletionHandler:]", "symbolLocation": 52 }
  ]
}
  ]
}"#;
    let ips_path = ips_dir.join("idis-2026-12-06-104500.ips");
    std::fs::write(&ips_path, idis_ips_content).unwrap();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let parsed = scan_macos_ips_reports_in(&ips_dir, now, 0).expect("must find & parse idis .ips");
    assert_eq!(parsed.kind, "macos_ips");
    assert_eq!(parsed.signal.as_deref(), Some("EXC_BAD_ACCESS (SIGSEGV)"));
    assert!(parsed.location.contains("id_macos_capture_start+144"), "got {}", parsed.location);
    assert!(!parsed.message.contains("carol"), "must scrub username in .ips message");
    assert_eq!(parsed.backtrace.len(), 3);
    assert_eq!(classify_crash_node(&parsed), "capture_macos");

    let rt = RuntimeDiagnosticInput {
        version: "0.5.6".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        last_crash: Some(parsed),
        ..Default::default()
    };
    let report = analyze_at(now, DiagnosticSymptom::BlackScreen, &rt, &[], &[]);
    assert!(report.has_crash_record);
    assert_eq!(report.overall_status, Severity::Error);
    assert!(
        report.root_cause_ids.contains(&"capture_macos".to_string()),
        "native ScreenCaptureKit crash must attribute capture_macos: {:?}",
        report.root_cause_ids
    );
    assert!(report.feedback_markdown.contains("最近崩溃调用栈"));
    assert!(report.feedback_markdown.contains("id_macos_capture_start+144"));
    assert!(!report.feedback_markdown.contains("carol"));

    // 3) Dismissing crash suppresses older .ips reports without deleting the system .ips file!
    clear_last_crash_record(&panic_path);
    let dismissed = read_crash_dismissed_ts(&panic_path);
    assert!(dismissed >= now.saturating_sub(2));
    assert!(
        scan_macos_ips_reports_in(&ips_dir, now, dismissed + 1).is_none(),
        "dismissed .ips must no longer re-trigger crash alert"
    );
    assert!(ips_path.exists(), "must never delete Apple's system .ips file");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn quantitative_tuning_covers_resolution_mismatch_slow_decode_network_and_browser() {
    let now = 1_700_000_500u64;

    // Case 1: iPad resolution oversampling (5120x2880 coded vs 2360x1640 native) + aspect mismatch
    let rt_res = RuntimeDiagnosticInput {
        version: "0.5.6".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        active_ipad_sessions: 1,
        cfg_width: 2560,
        cfg_height: 1440,
        cfg_fps: 60,
        cfg_bitrate_mbps: 24,
        cfg_hidpi: 2,
        cfg_max_pixel_edge: 0,
        cfg_adaptive_quality: true,
        cfg_auto_max_in_flight: true,
        ipad_sessions: vec![SessionTelemetryInput {
            transport: "wifi".into(),
            native_width: 2360,
            native_height: 1640,
            logical_width: 2560,
            logical_height: 1440,
            coded_width: 5120,
            coded_height: 2880,
            hidpi: 2,
            frames_sent: 300,
            dropped_frames: 0,
            actual_fps: 60.0,
            actual_bitrate_kbps: 20000,
            ..Default::default()
        }],
        ..Default::default()
    };
    let r_res = analyze_at(now, DiagnosticSymptom::LagStutter, &rt_res, &[], &[]);
    let res_rec = r_res
        .recommended_tuning
        .iter()
        .find(|r| r.category == "resolution_mismatch")
        .expect("must recommend resolution alignment for 3.8x oversampled iPad");
    assert_eq!(res_rec.settings_patch["hidpi"], 1);
    assert_eq!(res_rec.settings_patch["max_pixel_edge"], 2360);
    assert!(r_res.root_cause_ids.contains(&"virtual_display".to_string()));

    // Case 2: Slow client hardware decoder over USB (high RTT + low actual_fps)
    let rt_dec = RuntimeDiagnosticInput {
        version: "0.5.6".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        active_ipad_sessions: 1,
        cfg_fps: 60,
        cfg_bitrate_mbps: 16,
        cfg_hidpi: 2,
        cfg_max_pixel_edge: 0,
        cfg_adaptive_quality: true,
        cfg_auto_max_in_flight: false,
        cfg_max_in_flight: 6,
        ipad_sessions: vec![SessionTelemetryInput {
            transport: "usb".into(),
            native_width: 2048,
            native_height: 1536,
            logical_width: 1024,
            logical_height: 768,
            coded_width: 2048,
            coded_height: 1536,
            hidpi: 2,
            frames_sent: 120,
            dropped_frames: 5,
            actual_fps: 22.0,
            actual_bitrate_kbps: 5000,
            in_flight: 6,
            max_in_flight: 6,
            auto_max_in_flight: false,
            abr_tier: 0,
            rtt_ms: Some(190),
            ..Default::default()
        }],
        ..Default::default()
    };
    let r_dec = analyze_at(now, DiagnosticSymptom::LagStutter, &rt_dec, &[], &[]);
    let dec_rec = r_dec
        .recommended_tuning
        .iter()
        .find(|r| r.category == "client_decode_slow")
        .expect("must detect slow USB client decoder");
    assert_eq!(dec_rec.settings_patch["hidpi"], 1);
    assert_eq!(dec_rec.settings_patch["max_pixel_edge"], 1600);
    assert_eq!(dec_rec.settings_patch["fps"], 24);
    assert_eq!(dec_rec.settings_patch["auto_max_in_flight"], true);
    let rt_dec_applied = RuntimeDiagnosticInput {
        cfg_hidpi: 1,
        cfg_max_pixel_edge: 1600,
        cfg_fps: 24,
        cfg_auto_max_in_flight: true,
        ..rt_dec
    };
    let r_dec2 = analyze_at(now, DiagnosticSymptom::LagStutter, &rt_dec_applied, &[], &[]);
    assert!(
        !r_dec2.recommended_tuning.iter().any(|r| r.category == "client_decode_slow"),
        "client_decode_slow must converge in 1 click after applying its patch"
    );

    // Case 2b: Moderate RTT (<180ms) on a 2048x1536 iPad already aligned at max_pixel_edge=2048
    // must NOT nag the user to shrink 2048px -> 1920px (non-integer scaling blur for ~12% pixels);
    // and static low-RTT desktop with zero drops must NOT false-positive as client_decode_slow.
    let rt_2048_aligned = RuntimeDiagnosticInput {
        version: "0.6.4".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        active_ipad_sessions: 1,
        cfg_fps: 30,
        cfg_bitrate_mbps: 12,
        cfg_hidpi: 1,
        cfg_max_pixel_edge: 2048,
        cfg_adaptive_quality: true,
        cfg_auto_max_in_flight: true,
        cfg_max_in_flight: 4,
        ipad_sessions: vec![SessionTelemetryInput {
            transport: "usb".into(),
            native_width: 2048,
            native_height: 1536,
            logical_width: 1024,
            logical_height: 768,
            coded_width: 2048,
            coded_height: 1536,
            hidpi: 1,
            frames_sent: 200,
            dropped_frames: 0,
            actual_fps: 28.0,
            actual_bitrate_kbps: 6000,
            in_flight: 2,
            max_in_flight: 4,
            auto_max_in_flight: true,
            abr_tier: 0,
            rtt_ms: Some(120),
            ..Default::default()
        }],
        ..Default::default()
    };
    let r_2048 = analyze_at(now, DiagnosticSymptom::LagStutter, &rt_2048_aligned, &[], &[]);
    assert!(
        !r_2048
            .recommended_tuning
            .iter()
            .any(|r| r.settings_patch.get("max_pixel_edge").is_some()),
        "must not recommend shrinking 2048px -> 1920px when already 1:1 aligned and RTT < 180ms"
    );
    let rt_static_desktop = RuntimeDiagnosticInput {
        cfg_fps: 60,
        cfg_max_pixel_edge: 2048,
        cfg_auto_max_in_flight: true,
        ipad_sessions: vec![SessionTelemetryInput {
            transport: "wifi".into(),
            native_width: 2048,
            native_height: 1536,
            logical_width: 1024,
            logical_height: 768,
            coded_width: 2048,
            coded_height: 1536,
            hidpi: 2,
            frames_sent: 100,
            dropped_frames: 0,
            actual_fps: 10.0,
            actual_bitrate_kbps: 2000,
            in_flight: 3,
            max_in_flight: 4,
            auto_max_in_flight: true,
            abr_tier: 0,
            rtt_ms: Some(25),
            ..Default::default()
        }],
        ..rt_2048_aligned
    };
    let r_static = analyze_at(now, DiagnosticSymptom::Auto, &rt_static_desktop, &[], &[]);
    assert!(
        !r_static
            .recommended_tuning
            .iter()
            .any(|r| r.category == "client_decode_slow"),
        "static low-RTT desktop with zero drops must not trigger client_decode_slow"
    );

    // Case 3: Wi-Fi network congestion (ABR T2 + 15% drop ratio + ABR disabled)
    let rt_net = RuntimeDiagnosticInput {
        version: "0.5.6".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        active_ipad_sessions: 1,
        max_abr_tier: 2,
        total_dropped_frames: 45,
        cfg_fps: 60,
        cfg_bitrate_mbps: 20,
        cfg_hidpi: 1,
        cfg_max_pixel_edge: 0,
        cfg_adaptive_quality: false,
        cfg_auto_max_in_flight: false,
        cfg_max_in_flight: 6,
        ipad_sessions: vec![SessionTelemetryInput {
            transport: "wifi".into(),
            native_width: 2360,
            native_height: 1640,
            logical_width: 1180,
            logical_height: 820,
            coded_width: 1180,
            coded_height: 820,
            hidpi: 1,
            frames_sent: 255,
            dropped_frames: 45,
            actual_fps: 36.0,
            actual_bitrate_kbps: 9500,
            in_flight: 5,
            max_in_flight: 6,
            auto_max_in_flight: false,
            abr_tier: 2,
            rtt_ms: Some(145),
            ..Default::default()
        }],
        ..Default::default()
    };
    let r_net = analyze_at(now, DiagnosticSymptom::LagStutter, &rt_net, &[], &[]);
    let net_rec = r_net
        .recommended_tuning
        .iter()
        .find(|r| r.category == "network_congestion")
        .expect("must compute concrete Wi-Fi tuning values");
    let rec_br = net_rec.settings_patch["bitrate_mbps"].as_u64().unwrap();
    assert!((4..=8).contains(&rec_br), "expected safe bitrate 4..=8 Mbps, got {rec_br}");
    assert_eq!(net_rec.settings_patch["fps"], 30);
    assert_eq!(net_rec.settings_patch["adaptive_quality"], true);
    assert_eq!(net_rec.settings_patch["auto_max_in_flight"], true);

    // Case 4: Browser OOM tab_crash triggers concrete web viewer downgrade patch
    let rt_web = RuntimeDiagnosticInput {
        version: "0.5.6".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        cfg_web_fps: 60,
        cfg_web_bitrate_mbps: 16,
        cfg_web_hidpi: 2,
        cfg_web_max_pixel_edge: 0,
        ..Default::default()
    };
    let ce = vec![ClientDiagnosticEvent {
        ts_ms: (now - 5) * 1000,
        kind: "tab_crash".into(),
        summary: "标签页崩溃重载".into(),
        detail: "age=12s".into(),
    }];
    let r_web = analyze_at_with_client_events(now, DiagnosticSymptom::LagStutter, &rt_web, &[], &[], &ce);
    let web_rec = r_web
        .recommended_tuning
        .iter()
        .find(|r| r.category == "browser_decode_pressure")
        .expect("tab_crash must recommend concrete web viewer settings");
    assert_eq!(web_rec.settings_patch["web_bitrate_mbps"], 6);
    assert_eq!(web_rec.settings_patch["web_fps"], 24);
    assert_eq!(web_rec.settings_patch["web_hidpi"], 1);
    assert_eq!(web_rec.settings_patch["web_max_pixel_edge"], 1600);
    assert!(r_web.feedback_markdown.contains("自检定量调优建议"));
    // Verify 1-click fixed-point idempotency after applying browser_decode_pressure patch
    let rt_web_applied = RuntimeDiagnosticInput {
        cfg_web_fps: 24,
        cfg_web_bitrate_mbps: 6,
        cfg_web_hidpi: 1,
        cfg_web_max_pixel_edge: 1600,
        ..rt_web
    };
    let r_web2 = analyze_at_with_client_events(now, DiagnosticSymptom::LagStutter, &rt_web_applied, &[], &[], &ce);
    assert!(
        !r_web2.recommended_tuning.iter().any(|r| r.category == "browser_decode_pressure"),
        "browser_decode_pressure must converge in 1 click after applying its patch"
    );
}

#[test]
fn all_node_source_files_and_unique_topo_ranks_exist() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut ranks = HashSet::new();
    for n in GRAPH_NODES {
        assert!(
            ranks.insert(n.topo_rank),
            "duplicate topo_rank {} on node {}",
            n.topo_rank,
            n.id
        );
        assert!(
            (n.topo_rank as usize) < GRAPH_NODES.len(),
            "topo_rank {} out of bounds for node {}",
            n.topo_rank,
            n.id
        );
        for rel in n.source_files {
            let p = root.join(rel);
            assert!(
                p.exists(),
                "DRIFT GUARD FAILED: node {} references non-existent source file `{}`",
                n.id,
                rel
            );
        }
    }
    assert_eq!(ranks.len(), GRAPH_NODES.len());
}

#[test]
fn critical_browser_faults_bidirectional_parity_with_frontend() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = [
        "src/web/viewer.html",
        "web-ui/src/utils/clientDiagnostics.ts",
        "web-ui/src/api.ts",
        "web-ui/src/utils/directPip.ts",
    ];
    let mut emitted = HashSet::new();
    for rel in files {
        let content = std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        for (marker, quote) in [
            ("reportViewerFault('", '\''),
            ("reportViewerFault(\"", '"'),
            ("recordClientFault('", '\''),
            ("recordClientFault(\"", '"'),
        ] {
            let mut rest = content.as_str();
            while let Some(idx) = rest.find(marker) {
                let after = &rest[idx + marker.len()..];
                if let Some(end) = after.find(quote) {
                    emitted.insert(after[..end].to_string());
                    rest = &after[end + 1..];
                } else {
                    break;
                }
            }
        }
    }
    let backend: HashSet<String> = CRITICAL_BROWSER_FAULTS.iter().map(|s| (*s).to_string()).collect();
    for f in &backend {
        assert!(
            emitted.contains(f),
            "DRIFT GUARD FAILED: backend CRITICAL_BROWSER_FAULTS entry `{f}` is never emitted by frontend"
        );
    }
    for f in &emitted {
        assert!(
            backend.contains(f),
            "DRIFT GUARD FAILED: frontend emits `{f}` which is missing from CRITICAL_BROWSER_FAULTS"
        );
    }
}

#[test]
fn tla_diagnostics_spec_matches_rust_graph_topology() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tla = std::fs::read_to_string(root.join("docs/tla/DiagnosticsCausalGraph.tla"))
        .expect("docs/tla/DiagnosticsCausalGraph.tla must exist");

    // 1) Verify every node id & exact topo_rank matches TLA+ Nodes & TopoRank.
    let mut tla_edge_count = 0usize;
    for line in tla.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("<<\"") && trimmed.contains("\", \"") {
            tla_edge_count += 1;
        }
    }
    assert_eq!(
        tla_edge_count,
        GRAPH_EDGES.len(),
        "TLA+ Edges cardinality ({tla_edge_count}) diverged from GRAPH_EDGES ({})",
        GRAPH_EDGES.len()
    );
    for n in GRAPH_NODES {
        let node_lit = format!("\"{}\"", n.id);
        assert!(
            tla.contains(&node_lit),
            "TLA+ DiagnosticsCausalGraph.tla missing node `{}`",
            n.id
        );
        let rank_pattern = format!("|-> {}", n.topo_rank);
        let has_rank_line = tla.lines().any(|l| {
            let t = l.trim();
            t.starts_with(n.id) && t.contains(&rank_pattern)
        });
        assert!(
            has_rank_line,
            "TLA+ DiagnosticsCausalGraph.tla TopoRank mismatch for `{}` (expected {})",
            n.id,
            n.topo_rank
        );
    }
    for e in GRAPH_EDGES {
        let edge_lit = format!("<<\"{}\", \"{}\">>", e.from, e.to);
        assert!(
            tla.contains(&edge_lit),
            "TLA+ DiagnosticsCausalGraph.tla missing edge {edge_lit}"
        );
    }
}

#[test]
fn same_layer_cycle_and_exhaustive_attribution_invariants() {
    // 1) Explicit regression test for the same-layer mutual cycle `web_stream <-> p2p_relay`
    let now = 1_700_000_500u64;
    let rt = RuntimeDiagnosticInput {
        version: "0.5.4".into(),
        os: "macos".into(),
        arch: "arm64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        accessibility_required: true,
        accessibility_granted: true,
        p2p_enabled: true,
        p2p_total_viewers: 2,
        p2p_fallback_viewers: 1,
        ..Default::default()
    };
    let warn_logs = vec![LogEntry {
        ts: now - 3,
        level: "WARN".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-3202".into()),
        message: "[IDIS-3202] Viewer WS timeout: no Pong received for >45s".into(),
    }];
    let report = analyze_at(now, DiagnosticSymptom::LagStutter, &rt, &warn_logs, &[]);
    assert_eq!(report.overall_status, Severity::Warn);
    assert_eq!(
        report.root_cause_ids,
        vec!["web_stream".to_string()],
        "equal-severity web_stream<->p2p_relay cycle must elect web_stream as root cause, never empty!"
    );
    assert_eq!(report.downstream_ids, vec!["p2p_relay".to_string()]);
    assert!(
        report.summary.contains("定位到 1 处疑似根因"),
        "summary must reflect located fault: {}",
        report.summary
    );

    // 2) Exhaustive invariant check over ALL 2^13 = 8,192 (Ok/Warn) subsets of all 13 nodes
    let rank_lookup: HashMap<&'static str, u8> =
        GRAPH_NODES.iter().map(|n| (n.id, n.topo_rank)).collect();
    for mask in 1u32..(1u32 << GRAPH_NODES.len()) {
        let mut status = HashMap::with_capacity(GRAPH_NODES.len());
        for (i, n) in GRAPH_NODES.iter().enumerate() {
            let s = if (mask & (1 << i)) != 0 { Severity::Warn } else { Severity::Ok };
            status.insert(n.id, s);
        }
        let caused_by = compute_causal_attribution(&status);
        let roots: Vec<&str> = GRAPH_NODES
            .iter()
            .filter(|n| status[n.id] >= Severity::Warn && !caused_by.contains_key(n.id))
            .map(|n| n.id)
            .collect();
        assert!(!roots.is_empty(), "mask={mask:#x} had abnormal nodes but empty root_cause_ids!");
        // Verify strict dominance asymmetry
        for (to, froms) in &caused_by {
            for from in froms {
                assert!(
                    !caused_by.get(from).is_some_and(|v| v.contains(to)),
                    "mutual dominance cycle between {from} and {to} at mask={mask:#x}"
                );
            }
        }
    }

    // 3) Exhaustive mixed-severity (Ok/Warn/Error = 3^6 = 729) over the entire cyclic core
    let cyclic_core = [
        "virtual_display",
        "capture_macos",
        "usb_transport",
        "wifi_transport",
        "web_stream",
        "p2p_relay",
    ];
    let sevs = [Severity::Ok, Severity::Warn, Severity::Error];
    for mut code in 1usize..729usize {
        let mut status: HashMap<&'static str, Severity> =
            GRAPH_NODES.iter().map(|n| (n.id, Severity::Ok)).collect();
        for node in cyclic_core {
            status.insert(node, sevs[code % 3]);
            code /= 3;
        }
        let caused_by = compute_causal_attribution(&status);
        let roots: Vec<&str> = GRAPH_NODES
            .iter()
            .filter(|n| status[n.id] >= Severity::Warn && !caused_by.contains_key(n.id))
            .map(|n| n.id)
            .collect();
        assert!(!roots.is_empty(), "mixed-severity cyclic core produced empty root causes!");
        for (to, froms) in &caused_by {
            for from in froms {
                assert!(edge_dominates(status[from], rank_lookup[from], status[to], rank_lookup[to]));
                assert!(!edge_dominates(status[to], rank_lookup[to], status[from], rank_lookup[from]));
            }
        }
    }
}

#[test]
fn offscreen_window_log_triggers_capture_macos_root_cause() {
    let now = 1_700_000_500u64;
    let rt = RuntimeDiagnosticInput {
        version: "0.5.4".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        ..Default::default()
    };
    let logs = vec![LogEntry {
        ts: now - 5,
        level: "WARN".to_string(),
        target: "idis::events".to_string(),
        event_id: Some("IDIS-2201".into()),
        message: "[IDIS-2201] [web-screen:window:42] Target window is off-screen or minimized (on_screen=false) — macOS ScreenCaptureKit cannot deliver frames until restored".to_string(),
    }];
    let report = analyze_at(now, DiagnosticSymptom::Auto, &rt, &logs, &[]);
    assert_eq!(report.overall_status, Severity::Warn);
    assert!(
        report.root_cause_ids.contains(&"capture_macos".to_string()),
        "expected capture_macos root cause, got: {:?}",
        report.root_cause_ids
    );
}

#[test]
fn gray_failure_probes_surface_in_self_check() {
    let now = 1_700_000_500u64;
    let rt = RuntimeDiagnosticInput {
        version: "0.5.4".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        ..Default::default()
    };
    // 1) Universal backend 3s zero-frame WARN -> web_stream root cause
    let zero_logs = vec![LogEntry {
        ts: now - 2,
        level: "WARN".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-3205".into()),
        message: "[IDIS-3205] [web-stream] WebSocket viewer #7 received zero video frames after 3s (target=standalone)".into(),
    }];
    let r1 = analyze_at(now, DiagnosticSymptom::Auto, &rt, &zero_logs, &[]);
    assert_eq!(r1.overall_status, Severity::Warn);
    assert!(
        r1.root_cause_ids.contains(&"web_stream".to_string()),
        "expected web_stream root cause for 3s zero-frame WARN, got: {:?}",
        r1.root_cause_ids
    );

    // 2) Frontend gray-failure probes:
    //    - pip_black_frame & pip_close_failed elevate immediately to browser_player Warn root cause
    //    - single self-healed mse_stall stays Info (no false alarm on static desktop), while >=3
    //      recent mse_stall events escalate to Warn root cause!
    for kind in ["pip_black_frame", "pip_close_failed"] {
        let ce = vec![ClientDiagnosticEvent {
            ts_ms: (now - 1) * 1000,
            kind: kind.into(),
            summary: format!("probe {kind}"),
            detail: "synthetic".into(),
        }];
        let r = analyze_at_with_client_events(now, DiagnosticSymptom::Auto, &rt, &[], &[], &ce);
        assert_eq!(r.overall_status, Severity::Warn, "kind={kind} must elevate status to Warn");
        assert!(
            r.root_cause_ids.contains(&"browser_player".to_string()),
            "kind={kind} must surface browser_player root cause, got: {:?}",
            r.root_cause_ids
        );
    }
    let single_stall = vec![ClientDiagnosticEvent {
        ts_ms: (now - 1) * 1000,
        kind: "mse_stall".into(),
        summary: "probe mse_stall".into(),
        detail: "synthetic".into(),
    }];
    let r_single_stall =
        analyze_at_with_client_events(now, DiagnosticSymptom::Auto, &rt, &[], &[], &single_stall);
    assert_eq!(
        r_single_stall.overall_status,
        Severity::Info,
        "single auto-recovered mse_stall must stay Info, not Warn"
    );
    assert!(
        r_single_stall.root_cause_ids.is_empty(),
        "single auto-recovered mse_stall must not trigger root_cause_ids"
    );
    let repeated_stalls: Vec<ClientDiagnosticEvent> = (0..3)
        .map(|i| ClientDiagnosticEvent {
            ts_ms: (now - 1 - i) * 1000,
            kind: "mse_stall".into(),
            summary: "probe mse_stall".into(),
            detail: "synthetic".into(),
        })
        .collect();
    let r_rep_stalls = analyze_at_with_client_events(
        now,
        DiagnosticSymptom::Auto,
        &rt,
        &[],
        &[],
        &repeated_stalls,
    );
    assert_eq!(r_rep_stalls.overall_status, Severity::Warn);
    assert!(
        r_rep_stalls.root_cause_ids.contains(&"browser_player".to_string()),
        "3+ recent mse_stall events must surface browser_player root cause"
    );

    // 2b) Transient `/api/admin/state` Failed to fetch must stay Info (never false browser_player root cause),
    //     while HTTP 500 on explicit API action still elevates to Warn.
    let transient_fetch = vec![ClientDiagnosticEvent {
        ts_ms: (now - 2) * 1000,
        kind: "api_error".into(),
        summary: "API 网络中断: /api/admin/state".into(),
        detail: "Failed to fetch".into(),
    }];
    let r_tf = analyze_at_with_client_events(
        now,
        DiagnosticSymptom::Auto,
        &rt,
        &[],
        &[],
        &transient_fetch,
    );
    assert_eq!(
        r_tf.overall_status,
        Severity::Info,
        "recovered transient /api/admin/state Failed to fetch must stay Info, not Warn"
    );
    assert!(
        r_tf.root_cause_ids.is_empty(),
        "recovered transient Failed to fetch must not trigger root_cause_ids"
    );
    let api_500 = vec![ClientDiagnosticEvent {
        ts_ms: (now - 2) * 1000,
        kind: "api_error".into(),
        summary: "API 500: /api/admin/settings".into(),
        detail: "internal error".into(),
    }];
    let r_500 =
        analyze_at_with_client_events(now, DiagnosticSymptom::Auto, &rt, &[], &[], &api_500);
    assert_eq!(r_500.overall_status, Severity::Warn);

    // 2c) Historical input_dropped_no_permission must NOT warn once accessibility IS granted,
    //     and transient P2P handshake state must stay Info.
    let mut rt_recovered = rt.clone();
    rt_recovered.accessibility_granted = true;
    rt_recovered.input_dropped_no_permission = 5;
    rt_recovered.p2p_enabled = true;
    rt_recovered.p2p_total_viewers = 2;
    rt_recovered.p2p_inactive_reason = Some("WebRTC 握手中".into());
    let r_rec = analyze_at(now, DiagnosticSymptom::Auto, &rt_recovered, &[], &[]);
    assert_eq!(
        r_rec.overall_status,
        Severity::Info,
        "recovered accessibility + transient P2P handshake must stay Info, got: {:?}",
        r_rec.root_cause_ids
    );
    assert!(
        r_rec.root_cause_ids.is_empty(),
        "recovered accessibility + transient P2P handshake must not trigger root_cause_ids"
    );

    // 3) TLS/Tailscale cert init failure log -> web_stream root cause
    let tls_logs = vec![LogEntry {
        ts: now - 3,
        level: "WARN".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-3206".into()),
        message: "[IDIS-3206] TLS initialization failed (falling back to plain HTTP): tailscale cert failed".into(),
    }];
    let r_tls = analyze_at(now, DiagnosticSymptom::CannotConnect, &rt, &tls_logs, &[]);
    assert_eq!(r_tls.overall_status, Severity::Warn);
    assert!(
        r_tls.root_cause_ids.contains(&"web_stream".to_string()),
        "TLS init failure must surface web_stream root cause, got: {:?}",
        r_tls.root_cause_ids
    );

    // 4) Auth brute-force 429 rate-limit log (IDIS-1205) -> auth_lock Error root cause
    let bf_logs = vec![LogEntry {
        ts: now - 2,
        level: "WARN".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-1205".into()),
        message: "[IDIS-1205] [web <redacted> -> <redacted>] Rate-limited brute-force authentication attempt (scope=admin, entry=login)".into(),
    }];
    let r_bf = analyze_at(now, DiagnosticSymptom::Auto, &rt, &bf_logs, &[]);
    assert_eq!(r_bf.overall_status, Severity::Error);
    assert!(
        r_bf.root_cause_ids.contains(&"auth_lock".to_string()),
        "IDIS-1205 brute-force 429 must surface auth_lock root cause, got: {:?}",
        r_bf.root_cause_ids
    );

    // 5) Wi-Fi / USB video send deadline failure logs (IDIS-3107 / IDIS-3004)
    let wifi_send_logs = vec![LogEntry {
        ts: now - 2,
        level: "WARN".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-3107".into()),
        message: "[IDIS-3107] [<redacted>] Wi-Fi video send failed after 137513 frames: write_vectored frame deadline exceeded (5001ms)".into(),
    }];
    let r_wsend = analyze_at(now, DiagnosticSymptom::Auto, &rt, &wifi_send_logs, &[]);
    assert_eq!(r_wsend.overall_status, Severity::Warn);
    assert!(
        r_wsend.root_cause_ids.contains(&"wifi_transport".to_string()),
        "IDIS-3107 video send failure must surface wifi_transport root cause, got: {:?}",
        r_wsend.root_cause_ids
    );

    let usb_send_logs = vec![LogEntry {
        ts: now - 2,
        level: "WARN".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-3004".into()),
        message: "[IDIS-3004] [<redacted>] USB video send failed after 500 frames: broken pipe".into(),
    }];
    let r_usend = analyze_at(now, DiagnosticSymptom::CannotConnect, &rt, &usb_send_logs, &[]);
    assert_eq!(r_usend.overall_status, Severity::Warn);
    assert!(
        r_usend.root_cause_ids.contains(&"usb_transport".to_string()),
        "IDIS-3004 video send failure must surface usb_transport root cause, got: {:?}",
        r_usend.root_cause_ids
    );
}

#[test]
fn long_session_low_drop_ratio_does_not_false_positive_or_downgrade_bitrate() {
    let now = 1_796_958_217u64;
    // 1) Long-running 66-minute session: 53,931 frames sent, 148 cumulative drops (0.27%),
    //    ABR back at T0, steady Wi-Fi RTT 72ms -> must be healthy with zero bitrate downgrade.
    let rt_long = RuntimeDiagnosticInput {
        version: "0.6.1".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        active_ipad_sessions: 1,
        max_abr_tier: 0,
        total_dropped_frames: 148,
        cfg_fps: 30,
        cfg_bitrate_mbps: 10,
        cfg_hidpi: 2,
        cfg_adaptive_quality: true,
        cfg_auto_max_in_flight: true,
        cfg_max_in_flight: 4,
        ipad_sessions: vec![SessionTelemetryInput {
            transport: "wifi".into(),
            native_width: 2048,
            native_height: 1536,
            logical_width: 1024,
            logical_height: 768,
            coded_width: 2048,
            coded_height: 1536,
            hidpi: 2,
            frames_sent: 53_931,
            dropped_frames: 148,
            actual_fps: 15.0,
            actual_bitrate_kbps: 200,
            in_flight: 1,
            max_in_flight: 3,
            auto_max_in_flight: true,
            abr_tier: 0,
            rtt_ms: Some(72),
            ..Default::default()
        }],
        ..Default::default()
    };
    let r_long = analyze_at(now, DiagnosticSymptom::Auto, &rt_long, &[], &[]);
    assert_eq!(
        r_long.overall_status,
        Severity::Ok,
        "0.27% lifetime drop ratio at ABR T0 must not false-warn: {:?}",
        r_long.root_cause_ids
    );
    assert!(
        !r_long.root_cause_ids.contains(&"wifi_transport".to_string()),
        "wifi_transport must not be flagged for 0.27% lifetime drops"
    );
    assert!(
        !r_long
            .recommended_tuning
            .iter()
            .any(|r| r.category == "network_congestion"),
        "must not repeatedly recommend bitrate downgrade on healthy long-running session: {:?}",
        r_long.recommended_tuning
    );

    // 2) Genuine high drop ratio (45 drops / 195 total = 23.1%) while ABR is still T0:
    //    must flag wifi_transport AND distinguish ABR T0 vs congestion tier T2 cleanly.
    let rt_drop = RuntimeDiagnosticInput {
        total_dropped_frames: 45,
        ipad_sessions: vec![SessionTelemetryInput {
            frames_sent: 150,
            dropped_frames: 45,
            ..rt_long.ipad_sessions[0].clone()
        }],
        ..rt_long.clone()
    };
    let r_drop = analyze_at(now, DiagnosticSymptom::Auto, &rt_drop, &[], &[]);
    assert_eq!(r_drop.overall_status, Severity::Warn);
    assert!(r_drop.root_cause_ids.contains(&"wifi_transport".to_string()));
    let rec = r_drop
        .recommended_tuning
        .iter()
        .find(|r| r.category == "network_congestion")
        .expect("23% drop ratio must trigger network_congestion recommendation");
    assert!(
        rec.summary.contains("ABR 档位 T0 · 拥塞等级 T2"),
        "summary must not mislabel congestion tier as ABR tier: {}",
        rec.summary
    );

    // 3) Zero-delivered stalled stream fallback (>= 30 drops, 0 frames sent) still warns.
    let rt_stalled = RuntimeDiagnosticInput {
        total_dropped_frames: 40,
        ipad_sessions: vec![SessionTelemetryInput {
            frames_sent: 0,
            dropped_frames: 40,
            ..rt_long.ipad_sessions[0].clone()
        }],
        ..rt_long
    };
    let r_stalled = analyze_at(now, DiagnosticSymptom::Auto, &rt_stalled, &[], &[]);
    assert_eq!(r_stalled.overall_status, Severity::Warn);
    assert!(r_stalled.root_cause_ids.contains(&"wifi_transport".to_string()));
}

#[test]
fn wifi_send_timeout_diagnostics_detects_disconnect_and_converges_in_one_click() {
    let now = 1_700_005_000u64;
    let base_rt = RuntimeDiagnosticInput {
        version: "0.6.4".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        accessibility_required: true,
        accessibility_granted: true,
        wifi_enabled: true,
        cfg_wifi_send_timeout_secs: 8,
        ..Default::default()
    };

    // 1) Recent IDIS-3107 write timeout at SO_SNDTIMEO=8s -> recommends 12s, converges in 1 click
    let recent_logs = vec![LogEntry {
        ts: now - 10,
        level: "WARN".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-3107".into()),
        message: "[IDIS-3107] [<redacted>] Wi-Fi video send failed after 65321 frames: write timeout (SO_SNDTIMEO=8s, elapsed=8003ms): Resource temporarily unavailable (os error 35)".into(),
    }];
    let r1 = analyze_at(now, DiagnosticSymptom::Auto, &base_rt, &recent_logs, &[]);
    assert_eq!(r1.overall_status, Severity::Warn);
    assert!(r1.root_cause_ids.contains(&"wifi_transport".to_string()));
    let rec1 = r1
        .recommended_tuning
        .iter()
        .find(|r| r.category == "wifi_send_timeout")
        .expect("IDIS-3107 write timeout must emit wifi_send_timeout tuning recommendation");
    assert_eq!(rec1.settings_patch["wifi_send_timeout_secs"], 12);

    // Apply 1-click patch (8s -> 12s) and re-analyze -> must converge cleanly!
    let rt_applied = RuntimeDiagnosticInput {
        cfg_wifi_send_timeout_secs: 12,
        ..base_rt.clone()
    };
    let r1_after = analyze_at(now, DiagnosticSymptom::Auto, &rt_applied, &recent_logs, &[]);
    assert!(
        !r1_after
            .recommended_tuning
            .iter()
            .any(|r| r.category == "wifi_send_timeout"),
        "wifi_send_timeout recommendation must converge in 1 click after applying 12s, got {:?}",
        r1_after.recommended_tuning
    );

    // 2) Historical (>15m ago) legacy v0.6.3 `os error 35` IDIS-3107 log while still at 8s
    //    must STILL surface actionable Warn + tuning recommendation, and converge once raised to 12s.
    let legacy_hist_logs = vec![LogEntry {
        ts: now - 2400, // 40 minutes ago
        level: "WARN".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-3107".into()),
        message: "[IDIS-3107] [<redacted>] Wi-Fi video send failed after 65321 frames: Resource temporarily unavailable (os error 35)".into(),
    }];
    let r_hist = analyze_at(now, DiagnosticSymptom::Auto, &base_rt, &legacy_hist_logs, &[]);
    assert_eq!(r_hist.overall_status, Severity::Warn);
    assert!(r_hist.root_cause_ids.contains(&"wifi_transport".to_string()));
    let rec_hist = r_hist
        .recommended_tuning
        .iter()
        .find(|r| r.category == "wifi_send_timeout")
        .expect("historical legacy EAGAIN disconnect must still suggest raising wifi_send_timeout_secs");
    assert_eq!(rec_hist.settings_patch["wifi_send_timeout_secs"], 12);

    let r_hist_after = analyze_at(now, DiagnosticSymptom::Auto, &rt_applied, &legacy_hist_logs, &[]);
    assert!(
        !r_hist_after
            .recommended_tuning
            .iter()
            .any(|r| r.category == "wifi_send_timeout"),
        "historical legacy disconnect must clear once timeout raised to 12s"
    );

    // 3) Non-timeout peer reset (Broken pipe / Connection reset) must NOT suggest raising timeout
    let reset_logs = vec![LogEntry {
        ts: now - 5,
        level: "WARN".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-3107".into()),
        message: "[IDIS-3107] [<redacted>] Wi-Fi video send failed after 100 frames: Broken pipe (os error 32)".into(),
    }];
    let r_reset = analyze_at(now, DiagnosticSymptom::Auto, &base_rt, &reset_logs, &[]);
    assert!(
        !r_reset
            .recommended_tuning
            .iter()
            .any(|r| r.category == "wifi_send_timeout"),
        "Broken pipe must not false-recommend raising wifi_send_timeout_secs"
    );
}

#[test]
fn wifi_send_timeout_real_device_deadline_and_so_sndtimeo_takes_max_and_converges() {
    let exact_msg = "[IDIS-3107] [<redacted>] Wi-Fi video send failed after 29257 frames: write_vectored frame deadline exceeded (8001ms, SO_SNDTIMEO=7s)";
    assert_eq!(parse_wifi_send_timeout_evidence(exact_msg), Some(8));
    assert_eq!(
        parse_wifi_send_timeout_evidence("write_vectored frame deadline exceeded (3000ms, SO_SNDTIMEO=8s)"),
        Some(8)
    );
    assert_eq!(
        parse_wifi_send_timeout_evidence("write_vectored frame deadline exceeded (12004ms)"),
        Some(12)
    );
    assert_eq!(
        parse_wifi_send_timeout_evidence("Broken pipe (os error 32)"),
        None
    );

    let now = 1_700_006_000u64;
    let base_rt = RuntimeDiagnosticInput {
        version: "0.8.1".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        accessibility_required: true,
        accessibility_granted: true,
        wifi_enabled: true,
        cfg_wifi_send_timeout_secs: 8,
        ..Default::default()
    };
    let logs = vec![LogEntry {
        ts: now - 3600, // historical (>15m ago) to verify Warn evidence is NOT suppressed
        level: "WARN".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-3107".into()),
        message: exact_msg.into(),
    }];

    let r_before = analyze_at(now, DiagnosticSymptom::Auto, &base_rt, &logs, &[]);
    assert_eq!(r_before.overall_status, Severity::Warn);
    assert!(r_before.root_cause_ids.contains(&"wifi_transport".to_string()));
    let wifi_node = r_before.nodes.iter().find(|n| n.id == "wifi_transport").unwrap();
    assert!(
        wifi_node
            .evidence
            .iter()
            .any(|ev| ev.severity == Severity::Warn && ev.event_id.as_deref() == Some("IDIS-3107")),
        "expected Warn IDIS-3107 evidence on wifi_transport, got {:?}",
        wifi_node.evidence
    );
    let rec = r_before
        .recommended_tuning
        .iter()
        .find(|r| r.category == "wifi_send_timeout")
        .expect("deadline exceeded (8001ms, SO_SNDTIMEO=7s) at 8s config must recommend 12s");
    assert_eq!(rec.settings_patch["wifi_send_timeout_secs"], 12);

    let rt_after = RuntimeDiagnosticInput {
        cfg_wifi_send_timeout_secs: 12,
        ..base_rt
    };
    let r_after = analyze_at(now, DiagnosticSymptom::Auto, &rt_after, &logs, &[]);
    assert!(
        !r_after
            .recommended_tuning
            .iter()
            .any(|r| r.category == "wifi_send_timeout"),
        "recommendation must converge to None after raising wifi_send_timeout_secs to 12s, got {:?}",
        r_after.recommended_tuning
    );
}

#[test]
fn scan_macos_ips_reports_in_dirs_picks_newest_across_user_and_system_dirs() {
    let base = std::env::temp_dir().join(format!("idis-ips-dirs-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let user_dir = base.join("user_diag");
    let sys_dir = base.join("sys_diag");
    let missing_dir = base.join("does_not_exist");
    std::fs::create_dir_all(&user_dir).unwrap();
    std::fs::create_dir_all(&sys_dir).unwrap();

    let make_ips = |symbol: &str| {
        format!(
            r#"{{"app_name":"idis","timestamp":"2026-12-06 10:45:00.00 +0800"}}
{{
  "procName": "idis",
  "app_version": "0.8.1",
  "cpuType": "ARM-64",
  "exception": {{ "type": "EXC_BAD_ACCESS", "signal": "SIGSEGV" }},
  "usedImages": [
    {{ "name": "idis", "path": "/usr/local/bin/idis" }}
  ],
  "threads": [
    {{
      "triggered": true,
      "frames": [
        {{ "imageIndex": 0, "symbol": "{symbol}", "symbolLocation": 16 }}
      ]
    }}
  ]
}}"#
        )
    };

    let now_time = SystemTime::now();
    let now_secs = now_time.duration_since(UNIX_EPOCH).unwrap().as_secs();

    let older_path = user_dir.join("idis-2026-12-06-100000.ips");
    std::fs::write(&older_path, make_ips("older_user_crash_sym")).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&older_path)
        .unwrap()
        .set_modified(now_time - std::time::Duration::from_secs(180))
        .unwrap();

    let newer_path = sys_dir.join("idis_2026-12-06-104500.ips");
    std::fs::write(&newer_path, make_ips("newer_sys_crash_sym")).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&newer_path)
        .unwrap()
        .set_modified(now_time - std::time::Duration::from_secs(20))
        .unwrap();

    // Picks newer system report even when user_dir is listed first
    let picked = scan_macos_ips_reports_in_dirs(&[&user_dir, &sys_dir], now_secs, 0)
        .expect("must find newest .ips across both dirs");
    assert!(
        picked.location.contains("newer_sys_crash_sym"),
        "expected newer system dir crash, got {}",
        picked.location
    );

    // Works when first directory does not exist (fallback to second directory)
    let fallback = scan_macos_ips_reports_in_dirs(&[&missing_dir, &sys_dir], now_secs, 0)
        .expect("must fall back to existing directory");
    assert!(fallback.location.contains("newer_sys_crash_sym"));

    // Now make user_dir report newer than sys_dir -> must pick user_dir report
    std::fs::File::options()
        .write(true)
        .open(&older_path)
        .unwrap()
        .set_modified(now_time - std::time::Duration::from_secs(5))
        .unwrap();
    let picked_user = scan_macos_ips_reports_in_dirs(&[&user_dir, &sys_dir], now_secs, 0)
        .expect("must pick newer user dir crash");
    assert!(
        picked_user.location.contains("older_user_crash_sym"),
        "expected newer user dir crash, got {}",
        picked_user.location
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn usb_live_probes_and_log_codes_detect_usbmuxd_offline_app_closed_flapping_and_io_errors() {
    let now = 1_700_009_000u64;
    let healthy_rt = RuntimeDiagnosticInput {
        version: "0.7.0".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        uptime_secs: 60,
        screen_recording_required: true,
        screen_recording_granted: true,
        accessibility_required: true,
        accessibility_granted: true,
        usb_enabled: true,
        usb_usbmuxd_up: true,
        ..Default::default()
    };
    let r_ok = analyze_at(now, DiagnosticSymptom::Auto, &healthy_rt, &[], &[]);
    assert_eq!(r_ok.overall_status, Severity::Ok);
    assert!(!r_ok.root_cause_ids.contains(&"usb_transport".to_string()));

    // 1) usbmuxd offline after reconnect failures -> Warn on usb_transport
    let rt_down = RuntimeDiagnosticInput {
        usb_usbmuxd_up: false,
        usb_usbmuxd_reconnects: 2,
        ..healthy_rt.clone()
    };
    let r_down = analyze_at(now, DiagnosticSymptom::Auto, &rt_down, &[], &[]);
    assert_eq!(r_down.overall_status, Severity::Warn);
    assert!(r_down.root_cause_ids.contains(&"usb_transport".to_string()));
    let usb_node = r_down.nodes.iter().find(|n| n.id == "usb_transport").unwrap();
    assert!(usb_node.evidence.iter().any(|e| e.summary.contains("usbmuxd")));

    // 2) Device attached via USB, usbmuxd up, but iPad app not open (port 2345 refused >= 3)
    let rt_app_closed = RuntimeDiagnosticInput {
        usb_attached_devices: 1,
        active_usb_sessions: 0,
        usb_connect_refused: 4,
        ..healthy_rt.clone()
    };
    let r_refused = analyze_at(
        now,
        DiagnosticSymptom::CannotConnect,
        &rt_app_closed,
        &[],
        &[],
    );
    assert_eq!(r_refused.overall_status, Severity::Warn);
    assert!(r_refused.root_cause_ids.contains(&"usb_transport".to_string()));
    let usb_node2 = r_refused.nodes.iter().find(|n| n.id == "usb_transport").unwrap();
    assert!(usb_node2.evidence.iter().any(|e| e.summary.contains("2345")));

    // 3) Frequent physical cable detach flapping (>= 3)
    let rt_flap = RuntimeDiagnosticInput {
        usb_detach_events: 4,
        ..healthy_rt.clone()
    };
    let r_flap = analyze_at(now, DiagnosticSymptom::Auto, &rt_flap, &[], &[]);
    assert_eq!(r_flap.overall_status, Severity::Warn);
    assert!(r_flap.root_cause_ids.contains(&"usb_transport".to_string()));
    let usb_node3 = r_flap.nodes.iter().find(|n| n.id == "usb_transport").unwrap();
    assert!(usb_node3.evidence.iter().any(|e| e.summary.contains("频繁闪断")));

    // 4) USB IO / read / write disconnect errors + structured log events IDIS-3005 / IDIS-3006
    let rt_io = RuntimeDiagnosticInput {
        usb_connect_io_errors: 3,
        usb_disconnect_errors: 2,
        ..healthy_rt.clone()
    };
    let r_io = analyze_at(now, DiagnosticSymptom::Auto, &rt_io, &[], &[]);
    assert_eq!(r_io.overall_status, Severity::Warn);
    assert!(r_io.root_cause_ids.contains(&"usb_transport".to_string()));

    let usb_logs = vec![
        LogEntry {
            ts: now - 5,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3005".into()),
            message: "[IDIS-3005] usbmuxd (<redacted>) unavailable: connection refused".into(),
        },
        LogEntry {
            ts: now - 3,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3006".into()),
            message: "[IDIS-3006] [<redacted>] USB PeerTalk read error: Connection reset by peer".into(),
        },
    ];
    let r_logs = analyze_at(now, DiagnosticSymptom::Auto, &healthy_rt, &usb_logs, &[]);
    assert_eq!(r_logs.overall_status, Severity::Warn);
    assert!(r_logs.root_cause_ids.contains(&"usb_transport".to_string()));
    let usb_node_logs = r_logs.nodes.iter().find(|n| n.id == "usb_transport").unwrap();
    assert!(usb_node_logs.evidence.iter().any(|e| e.event_id.as_deref() == Some("IDIS-3005")));
    assert!(usb_node_logs.evidence.iter().any(|e| e.event_id.as_deref() == Some("IDIS-3006")));
}

#[test]
fn pareto_probes_tcc_inactive_vd_sidecar_tap_and_recovered_log_suppression() {
    let now = 1_710_000_500u64;
    let base_rt = RuntimeDiagnosticInput {
        os: "macos".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        accessibility_required: true,
        accessibility_granted: true,
        allow_input: true,
        wifi_enabled: true,
        lan_ip_count: 1,
        usb_enabled: true,
        usb_usbmuxd_up: true,
        ..Default::default()
    };

    // 1a) macOS codesign configured but not trusted in System.keychain, while effective TCC
    //     grants are healthy -> Info convenience notice only; `permissions` must NOT be a
    //     root-cause suspect (regression: it used to fire Warn and hoist 系统权限门禁).
    let rt_tcc_warn = RuntimeDiagnosticInput {
        macos_codesign_configured: true,
        macos_tcc_stable: false,
        macos_codesign_summary: Some("本地证书未写入系统信任域".into()),
        ..base_rt.clone()
    };
    let r_tcc_warn = analyze_at(now, DiagnosticSymptom::Auto, &rt_tcc_warn, &[], &[]);
    assert_eq!(r_tcc_warn.overall_status, Severity::Info);
    assert!(!r_tcc_warn.root_cause_ids.contains(&"permissions".to_string()));
    let perm_node = r_tcc_warn
        .nodes
        .iter()
        .find(|n| n.id == "permissions")
        .expect("permissions node");
    assert!(
        perm_node
            .evidence
            .iter()
            .all(|e| e.severity < Severity::Warn),
        "healthy TCC must demote codesign-trust evidence below Warn: {:?}",
        perm_node.evidence
    );

    // 1a-2) Same codesign gap but a real TCC grant is missing -> Warn root cause is kept,
    //       because unstable signing plausibly contributes to the lost permission.
    let rt_tcc_missing = RuntimeDiagnosticInput {
        screen_recording_granted: false,
        macos_codesign_configured: true,
        macos_tcc_stable: false,
        macos_codesign_summary: Some("本地证书未写入系统信任域".into()),
        ..base_rt.clone()
    };
    let r_tcc_missing = analyze_at(now, DiagnosticSymptom::Auto, &rt_tcc_missing, &[], &[]);
    assert_eq!(r_tcc_missing.overall_status, Severity::Error);
    assert!(r_tcc_missing.root_cause_ids.contains(&"permissions".to_string()));

    // 1b) Unconfigured ad-hoc signing stays Info (never cries wolf on default install)
    let rt_tcc_info = RuntimeDiagnosticInput {
        macos_codesign_configured: false,
        macos_tcc_stable: false,
        macos_codesign_summary: Some("临时签名".into()),
        ..base_rt.clone()
    };
    let r_tcc_info = analyze_at(now, DiagnosticSymptom::Auto, &rt_tcc_info, &[], &[]);
    assert_eq!(r_tcc_info.overall_status, Severity::Info);
    assert!(r_tcc_info.root_cause_ids.is_empty());

    // 1c) Stable TCC stays Ok
    let rt_tcc_ok = RuntimeDiagnosticInput {
        macos_codesign_configured: true,
        macos_tcc_stable: true,
        macos_codesign_summary: Some("升级免重授权".into()),
        ..base_rt.clone()
    };
    let r_tcc_ok = analyze_at(now, DiagnosticSymptom::Auto, &rt_tcc_ok, &[], &[]);
    assert_eq!(r_tcc_ok.overall_status, Severity::Ok);

    // 2) Inactive standalone virtual display: Warn under WindowOrVd when 0 active, Info under Auto
    let rt_vd_inactive = RuntimeDiagnosticInput {
        active_virtual_displays: 0,
        inactive_virtual_display_names: vec!["隐藏屏".into()],
        ..base_rt.clone()
    };
    let r_vd_warn = analyze_at(now, DiagnosticSymptom::WindowOrVd, &rt_vd_inactive, &[], &[]);
    assert_eq!(r_vd_warn.overall_status, Severity::Warn);
    assert!(r_vd_warn.root_cause_ids.contains(&"virtual_display".to_string()));
    let r_vd_info = analyze_at(now, DiagnosticSymptom::Auto, &rt_vd_inactive, &[], &[]);
    assert_eq!(r_vd_info.overall_status, Severity::Info);
    assert!(r_vd_info.root_cause_ids.is_empty());

    // 3) Sidecar CGEventTap not ready -> Warn on input_gestures when iPad active or InputFailed
    let rt_tap_down = RuntimeDiagnosticInput {
        sidecar_touch_enabled: true,
        sidecar_tap_ready: Some(false),
        active_ipad_sessions: 1,
        ..base_rt.clone()
    };
    let r_tap_down = analyze_at(now, DiagnosticSymptom::Auto, &rt_tap_down, &[], &[]);
    assert_eq!(r_tap_down.overall_status, Severity::Warn);
    assert!(r_tap_down.root_cause_ids.contains(&"input_gestures".to_string()));
    let rt_tap_up = RuntimeDiagnosticInput {
        sidecar_touch_enabled: true,
        sidecar_tap_ready: Some(true),
        active_ipad_sessions: 1,
        ..base_rt.clone()
    };
    assert_eq!(analyze_at(now, DiagnosticSymptom::Auto, &rt_tap_up, &[], &[]).overall_status, Severity::Ok);

    // 4) Live-state recovery suppresses stale in-window logs to Info (已恢复)
    let rt_recovered = RuntimeDiagnosticInput {
        active_usb_sessions: 1,
        active_ipad_sessions: 1,
        ..base_rt.clone()
    };
    let stale_recovered_logs = vec![
        LogEntry {
            ts: now - 10,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-1001".into()),
            message: "[IDIS-1001] Screen Recording permission denied".into(),
        },
        LogEntry {
            ts: now - 8,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3401".into()),
            message: "[IDIS-3401] input dropped no accessibility".into(),
        },
        LogEntry {
            ts: now - 6,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3005".into()),
            message: "[IDIS-3005] usbmuxd unavailable".into(),
        },
    ];
    let r_rec = analyze_at(now, DiagnosticSymptom::Auto, &rt_recovered, &stale_recovered_logs, &[]);
    assert_eq!(r_rec.overall_status, Severity::Info, "recovered logs must downgrade to Info: {:?}", r_rec.root_cause_ids);
    assert!(r_rec.root_cause_ids.is_empty());
    let perm_node = r_rec.nodes.iter().find(|n| n.id == "permissions").unwrap();
    assert!(perm_node.evidence.iter().any(|e| e.summary.contains("已恢复")));
}

#[test]
fn v082_live_probes_and_log_code_bindings_cover_hotkeys_mask_and_annotations() {
    let now = 1_700_050_000u64;
    let base_rt = RuntimeDiagnosticInput {
        version: "0.8.2".into(),
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        accessibility_required: true,
        accessibility_granted: true,
        allow_input: true,
        wifi_enabled: true,
        lan_ip_count: 1,
        viewer_listener_active: true,
        ..Default::default()
    };

    // 1) Global hotkey registration failures -> Warn root-cause on `input_gestures`
    let rt_hk = RuntimeDiagnosticInput {
        global_hotkey_failures: vec!["ctrl+alt+a".into(), "cmd+shift+d".into()],
        ..base_rt.clone()
    };
    let r_hk = analyze_at(now, DiagnosticSymptom::Auto, &rt_hk, &[], &[]);
    assert_eq!(r_hk.overall_status, Severity::Warn);
    assert!(r_hk.root_cause_ids.contains(&"input_gestures".to_string()));
    let input_node = r_hk.nodes.iter().find(|n| n.id == "input_gestures").unwrap();
    assert!(input_node
        .evidence
        .iter()
        .any(|e| e.remediation.contains("操控手势 → 快捷键管理")));

    // 2) Active window mask rules without platform overlay support -> Warn on `window_share`
    let rt_mask_unavail = RuntimeDiagnosticInput {
        window_mask_active_rules: 3,
        window_mask_matched_windows: 1,
        window_mask_overlay_supported: false,
        ..base_rt.clone()
    };
    let r_mask = analyze_at(now, DiagnosticSymptom::Auto, &rt_mask_unavail, &[], &[]);
    assert_eq!(r_mask.overall_status, Severity::Warn);
    assert!(r_mask.root_cause_ids.contains(&"window_share".to_string()));

    // Supported overlay stays Ok
    let rt_mask_ok = RuntimeDiagnosticInput {
        window_mask_active_rules: 3,
        window_mask_matched_windows: 2,
        window_mask_overlay_supported: true,
        ..base_rt.clone()
    };
    assert_eq!(
        analyze_at(now, DiagnosticSymptom::Auto, &rt_mask_ok, &[], &[]).overall_status,
        Severity::Ok
    );

    // 3) Pending annotation approval requests -> Info hint (never Warn/root cause)
    let rt_annot = RuntimeDiagnosticInput {
        annotation_pending_requests: 2,
        ..base_rt.clone()
    };
    let r_annot = analyze_at(now, DiagnosticSymptom::Auto, &rt_annot, &[], &[]);
    assert_eq!(r_annot.overall_status, Severity::Info);
    assert!(r_annot.root_cause_ids.is_empty());
    let auth_node = r_annot.nodes.iter().find(|n| n.id == "auth_lock").unwrap();
    assert!(auth_node.evidence.iter().any(|e| e.summary.contains("涂鸦权限审批")));

    // 4) Structured LogCode bindings: IDIS-3405 -> input_gestures; IDIS-2104 & IDIS-2105 -> window_share
    let logs = vec![
        LogEntry {
            ts: now - 5,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3405".into()),
            message: "[IDIS-3405] [hotkey] Failed to register global hotkey 'ctrl+alt+a'".into(),
        },
        LogEntry {
            ts: now - 4,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-2104".into()),
            message: "[IDIS-2104] [window-mask] Blocked window share".into(),
        },
        LogEntry {
            ts: now - 3,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-2105".into()),
            message: "[IDIS-2105] [window-mask] Native window mask overlay unavailable".into(),
        },
    ];
    let r_logs = analyze_at(now, DiagnosticSymptom::Auto, &base_rt, &logs, &[]);
    assert_eq!(r_logs.overall_status, Severity::Warn);
    let log_input = r_logs.nodes.iter().find(|n| n.id == "input_gestures").unwrap();
    assert!(log_input
        .evidence
        .iter()
        .any(|e| e.event_id.as_deref() == Some("IDIS-3405")));
    let log_ws = r_logs.nodes.iter().find(|n| n.id == "window_share").unwrap();
    assert!(log_ws
        .evidence
        .iter()
        .any(|e| e.event_id.as_deref() == Some("IDIS-2104")));
    assert!(log_ws
        .evidence
        .iter()
        .any(|e| e.event_id.as_deref() == Some("IDIS-2105")));
}

#[test]
fn non_macos_uninstalled_usbmuxd_is_info_in_auto_but_warn_for_cannot_connect_or_macos() {
    let now = 1_710_005_000u64;
    let win_rt = RuntimeDiagnosticInput {
        version: "0.7.2".into(),
        os: "windows".into(),
        arch: "x86_64".into(),
        uptime_secs: 120,
        usb_enabled: true,
        usb_usbmuxd_up: false,
        usb_usbmuxd_reconnects: 5,
        ..Default::default()
    };

    // Pure-web Windows PC under `auto` stays clean (Info, not a root-cause Warn).
    let r_win_auto = analyze_at(now, DiagnosticSymptom::Auto, &win_rt, &[], &[]);
    assert_eq!(r_win_auto.overall_status, Severity::Info);
    assert!(r_win_auto.root_cause_ids.is_empty());
    assert!(!r_win_auto.root_cause_ids.contains(&"usb_transport".to_string()));
    let usb_auto = r_win_auto.nodes.iter().find(|n| n.id == "usb_transport").unwrap();
    assert_eq!(usb_auto.status, Severity::Info);
    assert!(usb_auto
        .evidence
        .iter()
        .any(|e| e.summary.contains("未安装 Apple USB 驱动") && e.remediation.contains("--no-usb")));

    // Explicit `cannot_connect` on Windows still raises Warn root cause.
    let r_win_conn = analyze_at(now, DiagnosticSymptom::CannotConnect, &win_rt, &[], &[]);
    assert_eq!(r_win_conn.overall_status, Severity::Warn);
    assert!(r_win_conn.root_cause_ids.contains(&"usb_transport".to_string()));

    // Non-macOS with prior USB activity keeps Warn root cause even in `auto`.
    let win_prior_usb = RuntimeDiagnosticInput {
        usb_connect_refused: 1,
        ..win_rt.clone()
    };
    let r_win_prior = analyze_at(now, DiagnosticSymptom::Auto, &win_prior_usb, &[], &[]);
    assert_eq!(r_win_prior.overall_status, Severity::Warn);
    assert!(r_win_prior.root_cause_ids.contains(&"usb_transport".to_string()));

    // macOS keeps Warn root cause in `auto`.
    let mac_rt = RuntimeDiagnosticInput {
        os: "macos".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        accessibility_required: true,
        accessibility_granted: true,
        ..win_rt
    };
    let r_mac_auto = analyze_at(now, DiagnosticSymptom::Auto, &mac_rt, &[], &[]);
    assert_eq!(r_mac_auto.overall_status, Severity::Warn);
    assert!(r_mac_auto.root_cause_ids.contains(&"usb_transport".to_string()));
}

#[test]
fn admin_ui_tab_crash_uses_admin_remediation_and_never_downgrades_web_viewer_bitrate() {
    let now = 1_710_006_000u64;
    let rt = RuntimeDiagnosticInput {
        version: "0.7.2".into(),
        os: "windows".into(),
        arch: "x86_64".into(),
        cfg_web_fps: 60,
        cfg_web_bitrate_mbps: 16,
        cfg_web_hidpi: 2,
        cfg_web_max_pixel_edge: 0,
        ..Default::default()
    };

    // 1) Admin UI `tab_crash` via mirrored trace event (`data.source = "admin_ui"`)
    let trace = vec![serde_json::json!({
        "ts_unix_ms": (now - 10) * 1000,
        "cat": "browser_fault",
        "event": "tab_crash",
        "data": {
            "source": "admin_ui",
            "summary": "管理端标签页上次疑似异常崩溃或内存溢出重载",
            "detail": "prev_alive_age=18s"
        }
    })];
    let r_trace = analyze_at_with_client_events(now, DiagnosticSymptom::Auto, &rt, &[], &trace, &[]);
    assert!(
        !r_trace
            .recommended_tuning
            .iter()
            .any(|rec| rec.category == "browser_decode_pressure"),
        "admin_ui tab_crash trace event must NOT recommend lowering web viewer bitrate"
    );
    let bp_trace = r_trace.nodes.iter().find(|n| n.id == "browser_player").unwrap();
    assert!(bp_trace.evidence.iter().any(|e| {
        e.summary == "管理端标签页曾异常退出或重载"
            && e.remediation.contains("仪表盘刷新周期")
            && !e.remediation.contains("码率")
    }));

    // 2) Admin UI `tab_crash` via live client_events ring
    let ce = vec![ClientDiagnosticEvent {
        ts_ms: (now - 8) * 1000,
        kind: "tab_crash".into(),
        summary: "管理端标签页上次疑似异常崩溃或内存溢出重载".into(),
        detail: "prev_alive_age=15s".into(),
    }];
    let r_ce = analyze_at_with_client_events(now, DiagnosticSymptom::Auto, &rt, &[], &[], &ce);
    assert!(
        !r_ce
            .recommended_tuning
            .iter()
            .any(|rec| rec.category == "browser_decode_pressure"),
        "admin_ui tab_crash client event must NOT recommend lowering web viewer bitrate"
    );
    let bp_ce = r_ce.nodes.iter().find(|n| n.id == "browser_player").unwrap();
    assert!(bp_ce.evidence.iter().any(|e| {
        e.summary == "管理端标签页曾异常退出或重载"
            && e.remediation.contains("仪表盘刷新周期")
            && !e.remediation.contains("码率")
    }));
}

#[test]
fn windows_firewall_blocking_surfaces_wifi_transport_error_root_cause_and_clears_when_allowed() {
    use crate::platform::WindowsFirewallInboundStatus;

    let now = 1_710_009_000u64;
    let base_rt = RuntimeDiagnosticInput {
        version: "0.8.2".into(),
        os: "windows".into(),
        arch: "x86_64".into(),
        wifi_enabled: true,
        lan_ip_count: 1,
        max_web_viewers: 4,
        ..Default::default()
    };

    // 1) MissingAllowRule -> Severity::Error root cause on wifi_transport across auto/cannot_connect/black_screen
    let rt_missing = RuntimeDiagnosticInput {
        windows_firewall_status: WindowsFirewallInboundStatus::MissingAllowRule,
        ..base_rt.clone()
    };
    for symptom in [
        DiagnosticSymptom::Auto,
        DiagnosticSymptom::CannotConnect,
        DiagnosticSymptom::BlackScreen,
    ] {
        let rep = analyze_at(now, symptom, &rt_missing, &[], &[]);
        assert_eq!(rep.overall_status, Severity::Error);
        assert!(
            rep.root_cause_ids.contains(&"wifi_transport".to_string()),
            "symptom={symptom:?} must flag wifi_transport root cause: {:?}",
            rep.root_cause_ids
        );
        let node = rep.nodes.iter().find(|n| n.id == "wifi_transport").unwrap();
        assert_eq!(node.status, Severity::Error);
        assert!(node.evidence.iter().any(|e| {
            e.severity == Severity::Error
                && e.summary.contains("Windows 防火墙未放行当前路径的 idis.exe 入站连接")
                && e.remediation.contains("idis daemon migrate")
                && e.source_hint == "src/platform/windows.rs"
        }));
    }

    // 2) ExplicitlyBlocked -> Severity::Error with explicit block summary
    let rt_blocked = RuntimeDiagnosticInput {
        windows_firewall_status: WindowsFirewallInboundStatus::ExplicitlyBlocked,
        ..base_rt.clone()
    };
    let rep_blocked = analyze_at(now, DiagnosticSymptom::Auto, &rt_blocked, &[], &[]);
    assert_eq!(rep_blocked.overall_status, Severity::Error);
    assert!(rep_blocked
        .root_cause_ids
        .contains(&"wifi_transport".to_string()));
    let node_blocked = rep_blocked
        .nodes
        .iter()
        .find(|n| n.id == "wifi_transport")
        .unwrap();
    assert!(node_blocked.evidence.iter().any(|e| {
        e.severity == Severity::Error
            && e.summary
                .contains("Windows 防火墙存在明确拦截规则，已阻断当前 idis.exe 入站连接")
    }));

    // 3) Allowed -> clears completely to Severity::Ok with zero root causes
    let rt_allowed = RuntimeDiagnosticInput {
        windows_firewall_status: WindowsFirewallInboundStatus::Allowed,
        ..base_rt
    };
    let rep_ok = analyze_at(now, DiagnosticSymptom::Auto, &rt_allowed, &[], &[]);
    assert_eq!(rep_ok.overall_status, Severity::Ok);
    assert!(rep_ok.root_cause_ids.is_empty());

    // 4) CannotConnect still surfaces Windows firewall blocking even when Wi-Fi is currently idle-closed
    let rt_idle_closed = RuntimeDiagnosticInput {
        version: "0.8.4".into(),
        os: "windows".into(),
        arch: "x86_64".into(),
        wifi_enabled: false,
        max_web_viewers: 0,
        windows_firewall_status: WindowsFirewallInboundStatus::MissingAllowRule,
        ..Default::default()
    };
    let rep_idle = analyze_at(
        now,
        DiagnosticSymptom::CannotConnect,
        &rt_idle_closed,
        &[],
        &[],
    );
    assert_eq!(rep_idle.overall_status, Severity::Error);
    assert!(rep_idle
        .root_cause_ids
        .contains(&"wifi_transport".to_string()));
    let wifi_node = rep_idle
        .nodes
        .iter()
        .find(|n| n.id == "wifi_transport")
        .unwrap();
    assert!(wifi_node
        .evidence
        .iter()
        .any(|e| e.summary.contains("Windows 防火墙未放行")));
    assert!(wifi_node
        .evidence
        .iter()
        .any(|e| e.summary.contains("iPad Wi-Fi 无线连接当前未开启")));
}

#[test]
fn linux_firewall_capture_env_degraded_and_config_scrub_diagnostics() {
    use crate::platform::{LinuxCaptureEnvStatus, LinuxFirewallInboundStatus};

    let now = 1_710_010_000u64;
    let base_linux = RuntimeDiagnosticInput {
        version: "0.8.4".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        wifi_enabled: true,
        lan_ip_count: 1,
        view_token_enabled: true,
        max_web_viewers: 4,
        viewer_listener_active: true,
        dynamic_port_min: 54000,
        dynamic_port_max: 55000,
        ..Default::default()
    };

    // 1) Linux UFW confirmed blocked -> Error on wifi_transport referencing actual dynamic port range
    let rep_ufw_err = analyze_at(
        now,
        DiagnosticSymptom::Auto,
        &RuntimeDiagnosticInput {
            linux_firewall_status: LinuxFirewallInboundStatus::UfwConfirmedBlocked,
            ..base_linux.clone()
        },
        &[],
        &[],
    );
    assert_eq!(rep_ufw_err.overall_status, Severity::Error);
    assert!(rep_ufw_err
        .root_cause_ids
        .contains(&"wifi_transport".to_string()));
    let ufw_node = rep_ufw_err
        .nodes
        .iter()
        .find(|n| n.id == "wifi_transport")
        .unwrap();
    assert!(ufw_node
        .evidence
        .iter()
        .any(|e| e.severity == Severity::Error
            && e.remediation.contains("sudo ufw allow 54000:55000/tcp")));

    // 2) Linux UFW unverified default-DROP: Info on auto, Warn on CannotConnect, suppressed when LAN session active
    let rt_unverified = RuntimeDiagnosticInput {
        linux_firewall_status: LinuxFirewallInboundStatus::UfwUnverifiedDefaultDrop,
        ..base_linux.clone()
    };
    let rep_auto = analyze_at(now, DiagnosticSymptom::Auto, &rt_unverified, &[], &[]);
    assert_eq!(rep_auto.overall_status, Severity::Info);
    let rep_conn = analyze_at(
        now,
        DiagnosticSymptom::CannotConnect,
        &rt_unverified,
        &[],
        &[],
    );
    assert_eq!(rep_conn.overall_status, Severity::Warn);
    assert!(rep_conn
        .root_cause_ids
        .contains(&"wifi_transport".to_string()));
    let rep_active = analyze_at(
        now,
        DiagnosticSymptom::CannotConnect,
        &RuntimeDiagnosticInput {
            active_web_viewers: 1,
            ..rt_unverified
        },
        &[],
        &[],
    );
    assert_eq!(rep_active.overall_status, Severity::Ok);

    // 3) Linux firewalld active -> Warn on CannotConnect with firewall-cmd port range
    let rep_fwd = analyze_at(
        now,
        DiagnosticSymptom::CannotConnect,
        &RuntimeDiagnosticInput {
            linux_firewall_status: LinuxFirewallInboundStatus::FirewalldActive,
            ..base_linux.clone()
        },
        &[],
        &[],
    );
    assert_eq!(rep_fwd.overall_status, Severity::Warn);
    let fwd_node = rep_fwd
        .nodes
        .iter()
        .find(|n| n.id == "wifi_transport")
        .unwrap();
    assert!(fwd_node
        .evidence
        .iter()
        .any(|e| e.remediation.contains("--add-port=54000-55000/tcp")));

    // 4) Linux proactive capture env (missing ffmpeg + missing DISPLAY + Wayland)
    let rep_env = analyze_at(
        now,
        DiagnosticSymptom::BlackScreen,
        &RuntimeDiagnosticInput {
            linux_capture_env: LinuxCaptureEnvStatus {
                checked: true,
                ffmpeg_available: false,
                display_missing: true,
                is_wayland: true,
            },
            ..base_linux.clone()
        },
        &[],
        &[],
    );
    assert_eq!(rep_env.overall_status, Severity::Error);
    let cap_node = rep_env
        .nodes
        .iter()
        .find(|n| n.id == "capture_ffmpeg")
        .unwrap();
    assert!(cap_node
        .evidence
        .iter()
        .any(|e| e.severity == Severity::Error && e.summary.contains("ffmpeg")));
    assert!(cap_node
        .evidence
        .iter()
        .any(|e| e.severity == Severity::Error && e.summary.contains("DISPLAY")));
    assert!(cap_node
        .evidence
        .iter()
        .any(|e| e.severity == Severity::Warn && e.summary.contains("Wayland")));

    // 5) Capture degraded (gdigrab fallback) surfaces Warn on capture_ffmpeg
    let rep_deg = analyze_at(
        now,
        DiagnosticSymptom::LagStutter,
        &RuntimeDiagnosticInput {
            os: "windows".into(),
            capture_degraded: true,
            ..base_linux.clone()
        },
        &[],
        &[],
    );
    assert_eq!(rep_deg.overall_status, Severity::Warn);
    let deg_node = rep_deg
        .nodes
        .iter()
        .find(|n| n.id == "capture_ffmpeg")
        .unwrap();
    assert!(deg_node
        .evidence
        .iter()
        .any(|e| e.severity == Severity::Warn && e.summary.contains("gdigrab")));

    // 6) config_parse_error scrubs home usernames across Unix/macOS/Windows paths
    let rep_cfg = analyze_at(
        now,
        DiagnosticSymptom::Auto,
        &RuntimeDiagnosticInput {
            config_corrupt: true,
            config_parse_error: Some(
                "failed to parse /home/alice/.config/idis/config.yaml and C:\\Users\\bob\\idis.yaml"
                    .into(),
            ),
            ..base_linux
        },
        &[],
        &[],
    );
    let cfg_node = rep_cfg
        .nodes
        .iter()
        .find(|n| n.id == "config_lifecycle")
        .unwrap();
    let cfg_detail = &cfg_node.evidence[0].detail;
    assert!(!cfg_detail.contains("alice"), "must scrub Unix home username: {cfg_detail}");
    assert!(!cfg_detail.contains("bob"), "must scrub Windows home username: {cfg_detail}");
}

#[test]
fn diagnostics_folds_duplicate_history_logs_and_downgrades_recovered_ws_error() {
    let now = 1_710_020_000u64;
    let base_rt = RuntimeDiagnosticInput {
        version: "0.8.4".into(),
        os: "windows".into(),
        arch: "x86_64".into(),
        wifi_enabled: true,
        lan_ip_count: 1,
        view_token_enabled: true,
        max_web_viewers: 4,
        viewer_listener_active: true,
        ..Default::default()
    };

    // 1) Same event_id (IDIS-1204) in both history (>5m) and recent (<5m) folds into 1 recent_log,
    // while distinct history-only IDIS-1202 remains preserved.
    let logs = vec![
        LogEntry {
            ts: now - 3600,
            level: "INFO".into(),
            target: "idis::session::lock_policy".into(),
            event_id: Some("IDIS-1204".into()),
            message: "[IDIS-1204] Host screen locked (old)".into(),
        },
        LogEntry {
            ts: now - 1800,
            level: "WARN".into(),
            target: "idis::web::routes".into(),
            event_id: Some("IDIS-1202".into()),
            message: "[IDIS-1202] Failed viewer passcode attempt".into(),
        },
        LogEntry {
            ts: now - 30,
            level: "INFO".into(),
            target: "idis::session::lock_policy".into(),
            event_id: Some("IDIS-1204".into()),
            message: "[IDIS-1204] Host screen locked (recent)".into(),
        },
    ];

    // 2) ws_error followed by a newer `web_viewer_stream_healthy` lifecycle event downgrades to Info
    let recovered_traces = vec![
        serde_json::json!({
            "ts_unix_ms": (now - 120) * 1000,
            "cat": "browser_fault",
            "event": "ws_error",
            "data": {"detail": {"code": 1006, "got_frame": true}, "role": "viewer"}
        }),
        serde_json::json!({
            "ts_unix_ms": (now - 60) * 1000,
            "cat": "lifecycle",
            "event": "web_viewer_stream_healthy",
            "data": {"viewer_id": 23}
        }),
    ];
    let rep_recovered = analyze_at(now, DiagnosticSymptom::Auto, &base_rt, &logs, &recovered_traces);
    assert_eq!(rep_recovered.overall_status, Severity::Info);
    assert!(rep_recovered.root_cause_ids.is_empty());

    let auth_node = rep_recovered
        .nodes
        .iter()
        .find(|n| n.id == "auth_lock")
        .unwrap();
    let lock_entries: Vec<_> = auth_node
        .evidence
        .iter()
        .filter(|e| e.event_id.as_deref() == Some("IDIS-1204"))
        .collect();
    assert_eq!(
        lock_entries.len(),
        1,
        "IDIS-1204 must appear once (folding redundant history_log), got: {:?}",
        auth_node.evidence
    );
    assert_eq!(lock_entries[0].kind, "recent_log");
    assert!(
        auth_node
            .evidence
            .iter()
            .any(|e| e.event_id.as_deref() == Some("IDIS-1202") && e.kind == "history_log"),
        "distinct history-only IDIS-1202 must remain visible"
    );

    let bp_node = rep_recovered
        .nodes
        .iter()
        .find(|n| n.id == "browser_player")
        .unwrap();
    assert_eq!(bp_node.status, Severity::Info);
    assert!(bp_node
        .evidence
        .iter()
        .any(|e| e.severity == Severity::Info && e.summary.contains("已恢复")));

    // 3) A fresh ws_error occurring AFTER the last healthy stream event MUST still report Warn
    let unrecovered_traces = vec![
        serde_json::json!({
            "ts_unix_ms": (now - 120) * 1000,
            "cat": "lifecycle",
            "event": "web_viewer_stream_healthy",
            "data": {"viewer_id": 22}
        }),
        serde_json::json!({
            "ts_unix_ms": (now - 15) * 1000,
            "cat": "browser_fault",
            "event": "ws_error",
            "data": {"detail": {"code": 1006}, "role": "viewer"}
        }),
    ];
    let rep_warn = analyze_at(now, DiagnosticSymptom::Auto, &base_rt, &[], &unrecovered_traces);
    assert_eq!(rep_warn.overall_status, Severity::Warn);
    assert!(rep_warn
        .root_cause_ids
        .contains(&"browser_player".to_string()));
}

#[test]
fn handshake_policy_decline_plaintext_admin_and_usbmuxd_escalation_rules() {
    let now = 1_700_020_000u64;
    let base = RuntimeDiagnosticInput {
        version: "0.7.0".into(),
        os: "windows".into(),
        uptime_secs: 600,
        screen_recording_required: true,
        screen_recording_granted: true,
        accessibility_required: true,
        accessibility_granted: true,
        ..Default::default()
    };
    // IDIS-1206 binds by event_id into auth_lock.
    let logs = vec![LogEntry {
        ts: now - 2,
        level: "WARN".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-1206".into()),
        message: "[IDIS-1206] [<redacted>] Handshake declined by access policy (reason=low_power_trusted_only)".into(),
    }];
    let r = analyze_at(now, DiagnosticSymptom::Auto, &base, &logs, &[]);
    assert!(r.root_cause_ids.contains(&"auth_lock".to_string()));

    // Non-loopback admin without TLS warns; with TLS or loopback it does not.
    let exposed = RuntimeDiagnosticInput {
        web_admin_non_loopback: true,
        ..base.clone()
    };
    let r = analyze_at(now, DiagnosticSymptom::Auto, &exposed, &[], &[]);
    assert_eq!(r.overall_status, Severity::Warn);
    let node = r.nodes.iter().find(|n| n.id == "auth_lock").unwrap();
    assert!(node.evidence.iter().any(|e| e.remediation.contains("--tls-tailscale")));
    for rt in [
        RuntimeDiagnosticInput { tls_enabled: true, ..exposed.clone() },
        base.clone(),
    ] {
        let r = analyze_at(now, DiagnosticSymptom::Auto, &rt, &[], &[]);
        assert_eq!(r.overall_status, Severity::Ok);
    }

    // usbmuxd: never-seen on non-macOS stays Info even after thousands of reconnects under Auto;
    // escalates to Warn with deduplicated hint on CannotConnect or prior USB activity.
    let usb = |n: u64| RuntimeDiagnosticInput {
        usb_enabled: true,
        usb_usbmuxd_up: false,
        usb_usbmuxd_reconnects: n,
        ..base.clone()
    };
    let r = analyze_at(now, DiagnosticSymptom::Auto, &usb(5), &[], &[]);
    assert_eq!(r.overall_status, Severity::Info);
    let r = analyze_at(now, DiagnosticSymptom::Auto, &usb(9834), &[], &[]);
    assert_eq!(r.overall_status, Severity::Info);
    let r = analyze_at(now, DiagnosticSymptom::CannotConnect, &usb(20), &[], &[]);
    assert_eq!(r.overall_status, Severity::Warn);
    let node = r.nodes.iter().find(|n| n.id == "usb_transport").unwrap();
    assert!(node.evidence.iter().any(|e| {
        e.remediation.contains("27015")
            && e.remediation.matches("Apple Mobile Device Service").count() == 1
    }));
}

#[test]
fn win_no_active_display_and_unfocused_low_power_fps_rules() {
    let now = 1_700_000_000u64;
    let rt_headless = RuntimeDiagnosticInput {
        os: "windows".into(),
        arch: "x86_64".into(),
        capture_degraded: true,
        win_no_active_display: true,
        ..Default::default()
    };
    let r_black = analyze_at(now, DiagnosticSymptom::BlackScreen, &rt_headless, &[], &[]);
    assert_eq!(r_black.overall_status, Severity::Error);
    assert!(r_black.root_cause_ids.contains(&"capture_ffmpeg".to_string()));
    let cap_node = r_black.nodes.iter().find(|n| n.id == "capture_ffmpeg").unwrap();
    assert!(cap_node.evidence.iter().any(|e| e.remediation.contains("虚拟显示器")));
    assert!(
        !cap_node.evidence.iter().any(|e| e.summary.contains("GDI gdigrab")),
        "headless evidence must replace duplicate generic gdigrab fallback warning"
    );

    let r_auto = analyze_at(now, DiagnosticSymptom::Auto, &rt_headless, &[], &[]);
    assert_eq!(r_auto.overall_status, Severity::Warn);

    let log_ev = LogEntry {
        ts: now,
        level: "WARN".into(),
        target: "idis::events".into(),
        event_id: Some("IDIS-2306".into()),
        message: "[IDIS-2306] Windows DXGI found no active display output (output_idx=0)".into(),
    };
    let r_log = analyze_at(
        now,
        DiagnosticSymptom::BlackScreen,
        &RuntimeDiagnosticInput {
            os: "windows".into(),
            arch: "x86_64".into(),
            ..Default::default()
        },
        &[log_ev],
        &[],
    );
    assert!(r_log.root_cause_ids.contains(&"capture_ffmpeg".to_string()));

    // Reproduce macOS host telemetry: cfg_fps=30, low_power=true, unfocused_fps_halved=true,
    // target_fps=15, actual_fps=15.9, in_flight=1, max_in_flight=2, 22 lifetime drops / 44000 frames, RTT=43ms.
    let rt_mbp = RuntimeDiagnosticInput {
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        low_power: true,
        active_ipad_sessions: 1,
        cfg_fps: 30,
        cfg_bitrate_mbps: 16,
        cfg_hidpi: 2,
        cfg_auto_max_in_flight: true,
        ipad_sessions: vec![SessionTelemetryInput {
            transport: "wifi".into(),
            native_width: 2048,
            native_height: 1536,
            logical_width: 1024,
            logical_height: 768,
            coded_width: 2048,
            coded_height: 1536,
            hidpi: 2,
            frames_sent: 44_000,
            dropped_frames: 22,
            actual_fps: 15.9,
            actual_bitrate_kbps: 4000,
            in_flight: 1,
            max_in_flight: 2,
            auto_max_in_flight: true,
            abr_tier: 0,
            target_fps: 15,
            unfocused_fps_halved: true,
            rtt_ms: Some(43),
        }],
        ..Default::default()
    };
    let r_mbp = analyze_at(now, DiagnosticSymptom::Auto, &rt_mbp, &[], &[]);
    assert!(
        !r_mbp.recommended_tuning.iter().any(|t| t.category == "client_decode_slow"),
        "full-speed 15fps under low_power + unfocused_fps_halved must NOT false-positive as slow decoder"
    );
    let wifi_node = r_mbp.nodes.iter().find(|n| n.id == "wifi_transport").unwrap();
    assert_eq!(wifi_node.status, Severity::Ok);
}

#[test]
fn diagnostics_respects_custom_low_power_policy() {
    let now = 1_700_000_000u64;
    let custom_lp = crate::user_config::LowPowerConfig {
        pause_web_sharing: false,
        disable_p2p: false,
        override_video: false,
        trusted_devices_only: false,
        allow_display_sleep: true,
        hardware_power_efficiency: true,
        ..Default::default()
    };
    let rt = RuntimeDiagnosticInput {
        os: "macos".into(),
        arch: "aarch64".into(),
        screen_recording_required: true,
        screen_recording_granted: true,
        accessibility_required: true,
        accessibility_granted: true,
        low_power: true,
        low_power_policy: Some(custom_lp.clone()),
        wifi_enabled: true,
        lan_ip_count: 1,
        view_token_enabled: true,
        max_web_viewers: 1,
        viewer_listener_active: true,
        ..Default::default()
    };
    for sym in [
        DiagnosticSymptom::LagStutter,
        DiagnosticSymptom::BlackScreen,
        DiagnosticSymptom::CannotConnect,
    ] {
        let rep = analyze_at(now, sym, &rt, &[], &[]);
        assert_eq!(rep.overall_status, Severity::Info, "sym={sym:?}: {rep:?}");
        assert!(rep.root_cause_ids.is_empty(), "sym={sym:?}: {rep:?}");
        let cfg_node = rep
            .nodes
            .iter()
            .find(|n| n.id == "config_lifecycle")
            .unwrap();
        let det = &cfg_node.evidence[0].detail;
        assert!(!det.contains("暂停对外网页观看"), "detail={det}");
        assert!(!det.contains("15fps"), "detail={det}");
        assert!(det.contains("允许显示器休眠"), "detail={det}");
    }

    // With pause_web_sharing=false, web_stream live-state checks MUST still run under low_power.
    let rt_web_down = RuntimeDiagnosticInput {
        view_token_enabled: true,
        max_web_viewers: 1,
        viewer_listener_active: false,
        ..rt
    };
    let rep_web = analyze_at(now, DiagnosticSymptom::Auto, &rt_web_down, &[], &[]);
    assert!(
        rep_web.root_cause_ids.contains(&"web_stream".to_string()),
        "web_stream probe must remain active when pause_web_sharing=false: {rep_web:?}"
    );
}
