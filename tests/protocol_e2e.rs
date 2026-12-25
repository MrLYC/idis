use idis::config::{AppConfig, CaptureMode};
use idis::platform::mock::{MockBackend, SYNTHETIC_H264_ANNEX_B};
use idis::protocol::framing::{
    read_canal_block, read_pt_frame, write_canal_block, write_pt_frame, PT_FRAME_TYPE_DATA,
    PT_FRAME_TYPE_TELEMETRY,
};
use idis::protocol::keyed_archive::{archive, ArchivedValue};
use idis::protocol::messages::{InputEvent, MessagePacket, MessageType};
use idis::protocol::video::{parse_video_header, COMPRESSION_H264};
use idis::session::{ConfirmDecision, SessionRegistry};
use idis::transport::usbmux::{serve_peertalk_stream, UsbmuxStream};
use idis::transport::wifi::start_wifi_server;
use std::collections::BTreeMap;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;


/// Serialize tests that emit global `IDIS-1205` auth-ban logs so
/// `brute_force_login_metrics_listen_ip_and_diagnostics_e2e` observes an exact delta.
static AUTH_BAN_LOG_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Challenge-response admin login helpers (the plaintext passcode is never sent).
fn raw_challenge(connect: std::net::SocketAddr, host: &str) -> (String, String, u32) {
    let req = format!(
        "POST /api/admin/login/challenge HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    use std::io::{Read, Write};
    let mut s = TcpStream::connect(connect).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).to_string();
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    // Rate-limited / banned (302) challenge: fall back to a bogus nonce so the login is rejected too.
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body.trim()) else {
        return ("00".into(), "00".into(), 1);
    };
    let Some(nonce) = v["nonce"].as_str() else {
        return ("00".into(), "00".into(), 1);
    };
    (
        nonce.to_string(),
        v["salt"].as_str().unwrap().to_string(),
        v["iterations"].as_u64().unwrap() as u32,
    )
}

/// `{"nonce","proof"}` login body for `passcode` after a fresh challenge (Host header spoofable).
fn login_body_host(connect: std::net::SocketAddr, host: &str, passcode: &str) -> String {
    let (nonce, salt, iters) = raw_challenge(connect, host);
    let proof = idis::util::compute_login_proof(passcode, &salt, &nonce, iters);
    format!(r#"{{"nonce":"{nonce}","proof":"{proof}"}}"#)
}

fn login_body(addr: std::net::SocketAddr, passcode: &str) -> String {
    login_body_host(addr, &addr.to_string(), passcode)
}

fn raw_login_req(addr: std::net::SocketAddr, passcode: &str) -> String {
    let body = login_body(addr, passcode);
    format!(
        "POST /api/admin/login HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn test_config() -> AppConfig {
    AppConfig {
        command: None,
        mode: CaptureMode::Extend,
        quality: None,
        fps: 30,
        bitrate_mbps: 16,
        all_intra: false,
        width: 0,
        height: 0,
        hidpi: 1,
        integer_scale: false,
        max_pixel_edge: 0,
        no_adaptive_quality: false,
        abr_sensitivity: None,
        on_lock: idis::config::LockAction::Pause,
        on_lock_ipad: None,
        on_lock_web: None,
        on_lock_delay_secs: 10,
        auto_lock_on_disconnect_secs: 0,
        screenshot_dir: None,
        display_id: 0,
        capture_rect: None,
        encoder: "libx264".to_string(),
        ffmpeg_path: "ffmpeg".to_string(),
        bind_addr: "127.0.0.1".to_string(),
        telemetry_port: 0,
        data_port: 0,
        host_name: "TestHost".to_string(),
        wifi: true,
        no_bonjour: true,
        no_usb: true,
        allow_input: true,
        no_allow_input: false,
        usbmuxd_addr: "127.0.0.1:0".to_string(),
        client_cursor: false,
        no_client_cursor: false,
        sidecar_touch: false,
        no_sidecar_touch: false,
        half_fps_unfocused: false,
        no_half_fps_unfocused: false,
        allow_fingerprints: Vec::new(),
        allow_ips: Vec::new(),
        config_file: Some("none".to_string()),
        max_extended_screens: 2,
        max_web_viewers: 0,
        idle_exit_secs: 300,
        port_idle_close_secs: 300,
        dynamic_port_range: "53434-59898".to_string(),
        wifi_send_timeout_secs: 8,
        trust_ttl_hours: 72,
        trust_cleanup_mins: 120,
        admin_cookie_ttl_hours: 720,
        auto_accept: true,
        no_confirm: false,
        require_usb_confirm: false,
        no_require_usb_confirm: true,
        low_power: false,
        no_low_power: false,
        ping_timeout_secs: 20,
        max_in_flight: idis::config::MaxInFlight::Fixed(3),
        proxy: None,
        use_system_proxy: false,
        web: false,
        web_bind: "127.0.0.1:0".to_string(),
        web_admin_token: None,
        web_view_token: None,
        tls_cert: None,
        tls_key: None,
        tls_tailscale: false,
        tls_allow_http: false,
        no_tls_allow_http: false,
        web_width: 1280,
        web_height: 720,
        web_fps: 30,
        web_bitrate_mbps: 16,
        web_hidpi: 1,
        web_max_pixel_edge: 0,
        web_screen_mode: None,
        web_require_approval: false,
        no_web_require_approval: false,
        web_client_cursor: false,
        no_web_client_cursor: false,
        qr: false,
        debug: false,
        mock: true,
        windows_service: false,
        windows_service_worker: false,
        windows_service_stop_event: None,
    }
}

fn make_handshake_packet(w: i64, h: i64, proto: &str) -> Vec<u8> {
    make_handshake_packet_custom("ipad-air-test-uid", "iPad Air", w, h, proto)
}

fn make_handshake_packet_custom(
    uid: &str,
    name: &str,
    w: i64,
    h: i64,
    proto: &str,
) -> Vec<u8> {
    let mut dict = BTreeMap::new();
    dict.insert(
        "uniqueIdentifier".to_string(),
        ArchivedValue::String(uid.to_string()),
    );
    dict.insert("name".to_string(), ArchivedValue::String(name.to_string()));
    dict.insert(
        "model".to_string(),
        ArchivedValue::String("iPad".to_string()),
    );
    dict.insert(
        "systemVersion".to_string(),
        ArchivedValue::String("12.5.7".to_string()),
    );
    dict.insert(
        "clientVersion".to_string(),
        ArchivedValue::String("3.3.0".to_string()),
    );
    dict.insert(
        "clientDataProtocolVersionKey".to_string(),
        ArchivedValue::String(proto.to_string()),
    );
    dict.insert(
        "clientOrientationKey".to_string(),
        ArchivedValue::Int(if w > h { 1 } else { 0 }),
    );
    dict.insert("screenWidth".to_string(), ArchivedValue::Int(w));
    dict.insert("screenHeight".to_string(), ArchivedValue::Int(h));
    dict.insert(
        "MSMClientTelemetryCursorSupportedKey".to_string(),
        ArchivedValue::Bool(false),
    );
    MessagePacket::new_send("Handshake", ArchivedValue::Dict(dict))
        .encode()
        .unwrap()
}

fn make_touch_event_bytes(phase: i64, x: f64, y: f64) -> Vec<u8> {
    let mut tf = BTreeMap::new();
    tf.insert("_phase".to_string(), ArchivedValue::Int(phase));
    tf.insert("_tapCount".to_string(), ArchivedValue::Int(1));
    tf.insert("_location.x".to_string(), ArchivedValue::Real(x));
    tf.insert("_location.y".to_string(), ArchivedValue::Real(y));
    let touch = ArchivedValue::Object {
        class_name: "MSMTouch".to_string(),
        classes: vec!["MSMTouch".to_string(), "NSObject".to_string()],
        fields: tf,
    };
    let mut ef = BTreeMap::new();
    ef.insert("_subtype".to_string(), ArchivedValue::Int(0));
    ef.insert("_allTouches".to_string(), ArchivedValue::Set(vec![touch]));
    let ev = ArchivedValue::Object {
        class_name: "MSMTouchEvent".to_string(),
        classes: vec![
            "MSMTouchEvent".to_string(),
            "MSMEvent".to_string(),
            "NSObject".to_string(),
        ],
        fields: ef,
    };
    archive(&ev).unwrap()
}

#[test]
fn wifi_full_session_handshake_stream_ping_and_input() {
    let cfg = test_config();
    let backend = Arc::new(MockBackend::new());
    let registry = Arc::new(SessionRegistry::new(cfg.clone(), backend.clone()));
    let stop = Arc::new(AtomicBool::new(false));

    let mut srv = start_wifi_server(cfg, backend.clone(), registry.clone(), stop.clone()).unwrap();

    let mut tel = TcpStream::connect(srv.telemetry_addr).unwrap();
    tel.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    write_canal_block(&mut tel, &make_handshake_packet(1024, 768, "5")).unwrap();

    let ac_bytes = read_canal_block(&mut tel).unwrap().unwrap();
    let ac = MessagePacket::decode(&ac_bytes).unwrap();
    assert_eq!(ac.msg_type, MessageType::Send);
    assert_eq!(ac.name_method, "AccessConfirmed");
    let ac_dict = ac.param.as_dict().unwrap();
    assert_eq!(ac_dict.get("isAccess").and_then(|v| v.as_bool()), Some(true));
    let srv_info = ac_dict.get("serverInfo").unwrap().as_dict().unwrap();
    assert_eq!(
        srv_info
            .get("hostDataProtocolVersionKey")
            .and_then(|v| v.as_str()),
        Some("5")
    );

    let port_bytes = read_canal_block(&mut tel).unwrap().unwrap();
    let port_pkt = MessagePacket::decode(&port_bytes).unwrap();
    assert_eq!(port_pkt.name_method, "VideoServiceAccessibleOnPort");
    let data_port = port_pkt.param.as_u64().unwrap() as u16;
    assert_eq!(data_port, srv.data_addr.port());

    let mut data = TcpStream::connect(("127.0.0.1", data_port)).unwrap();
    data.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    let frame_bytes = read_canal_block(&mut data).unwrap().unwrap();
    let hdr = parse_video_header(&frame_bytes).unwrap();
    assert_eq!(hdr.header_len, 17);
    assert_eq!(hdr.width, 1024);
    assert_eq!(hdr.height, 768);
    assert_eq!(hdr.compression, COMPRESSION_H264);
    assert_eq!(hdr.bytes_per_row, Some(4096));
    assert_eq!(&frame_bytes[hdr.payload_offset..], SYNTHETIC_H264_ANNEX_B);

    let ping = MessagePacket::new_request("Ping", ArchivedValue::Null, 5.0);
    write_canal_block(&mut tel, &ping.encode().unwrap()).unwrap();
    let pong_bytes = read_canal_block(&mut tel).unwrap().unwrap();
    let pong = MessagePacket::decode(&pong_bytes).unwrap();
    assert_eq!(pong.msg_type, MessageType::Response);
    assert_eq!(pong.name_method, "Ping");
    assert!(matches!(pong.result, ArchivedValue::Date(_)));

    let touch_bytes = make_touch_event_bytes(0, 512.0, 384.0);
    write_canal_block(&mut data, &touch_bytes).unwrap();

    // Rotate Landscape (1) -> Portrait (0) -> back to Landscape ("1" string form)
    let orient_portrait = MessagePacket::new_send("OrientationChange", ArchivedValue::Int(0));
    write_canal_block(&mut tel, &orient_portrait.encode().unwrap()).unwrap();
    thread::sleep(Duration::from_millis(80));

    let orient_landscape =
        MessagePacket::new_send("OrientationChange", ArchivedValue::String("1".to_string()));
    write_canal_block(&mut tel, &orient_landscape.encode().unwrap()).unwrap();

    thread::sleep(Duration::from_millis(150));
    let inputs = backend.recorded_inputs.lock().unwrap().clone();
    assert!(
        inputs.contains(&InputEvent::MouseDown {
            x: 512.0,
            y: 384.0,
            right_click: false,
            tap_count: 1,
        }),
        "expected touch event, got {inputs:?}"
    );
    let resizes = backend.recorded_resizes.lock().unwrap().clone();
    assert!(
        resizes.contains(&(768, 1024)),
        "expected portrait orientation resize to 768x1024, got {resizes:?}"
    );
    assert!(
        resizes.contains(&(1024, 768)),
        "expected landscape orientation resize back to 1024x768, got {resizes:?}"
    );

    drop(data);
    drop(tel);
    stop.store(true, Ordering::SeqCst);
    registry.close_all();
    srv.stop();
}

#[test]
fn usb_peertalk_multiplexed_handshake_ping_start_and_stream() {
    let cfg = test_config();
    let backend = Arc::new(MockBackend::new());
    let registry = Arc::new(SessionRegistry::new(cfg, backend.clone()));

    // Cross-platform loopback TCP pair (works on macOS, Linux, and Windows!)
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client_sock = TcpStream::connect(addr).unwrap();
    let (server_sock, _) = listener.accept().unwrap();
    client_sock
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();

    let reg_bg = registry.clone();
    let srv_thread = thread::spawn(move || {
        let _ = serve_peertalk_stream(
            UsbmuxStream::Tcp(server_sock),
            "127.0.0.1:usb-test".to_string(),
            reg_bg,
        );
    });

    write_pt_frame(
        &mut client_sock,
        PT_FRAME_TYPE_TELEMETRY,
        1,
        &make_handshake_packet(1024, 768, "5"),
    )
    .unwrap();

    let f1 = read_pt_frame(&mut client_sock).unwrap().unwrap();
    assert_eq!(f1.frame_type, PT_FRAME_TYPE_TELEMETRY);
    assert_eq!(
        MessagePacket::decode(&f1.payload).unwrap().name_method,
        "AccessConfirmed"
    );

    let f2 = read_pt_frame(&mut client_sock).unwrap().unwrap();
    assert_eq!(f2.frame_type, PT_FRAME_TYPE_TELEMETRY);
    assert_eq!(
        MessagePacket::decode(&f2.payload).unwrap().name_method,
        "VideoServiceAccessibleOnPort"
    );

    let ping_start = MessagePacket::new_request(
        "Ping",
        ArchivedValue::String("START".to_string()),
        5.0,
    );
    write_pt_frame(
        &mut client_sock,
        PT_FRAME_TYPE_TELEMETRY,
        2,
        &ping_start.encode().unwrap(),
    )
    .unwrap();

    let mut got_pong = false;
    let mut got_video = false;
    for _ in 0..10 {
        let f = read_pt_frame(&mut client_sock).unwrap().unwrap();
        if f.frame_type == PT_FRAME_TYPE_TELEMETRY {
            let p = MessagePacket::decode(&f.payload).unwrap();
            if p.name_method == "Ping" && p.msg_type == MessageType::Response {
                got_pong = true;
            }
        } else if f.frame_type == PT_FRAME_TYPE_DATA {
            let h = parse_video_header(&f.payload).unwrap();
            assert_eq!(h.compression, COMPRESSION_H264);
            assert_eq!(h.width, 1024);
            assert_eq!(h.height, 768);
            got_video = true;
        }
        if got_pong && got_video {
            break;
        }
    }
    assert!(got_pong, "did not receive USB Ping response");
    assert!(got_video, "did not receive USB H.264 frame on PT type 101");

    write_pt_frame(
        &mut client_sock,
        PT_FRAME_TYPE_DATA,
        3,
        &make_touch_event_bytes(1, 200.0, 150.0),
    )
    .unwrap();
    thread::sleep(Duration::from_millis(120));

    let inputs = backend.recorded_inputs.lock().unwrap().clone();
    assert!(inputs.contains(&InputEvent::MouseDragged { x: 200.0, y: 150.0 }));

    drop(client_sock);
    let _ = srv_thread.join();
    registry.close_all();
}

#[test]
fn wifi_access_control_declines_non_whitelisted_fingerprint_and_reaps_timeout() {
    let mut cfg = test_config();
    cfg.auto_accept = false;
    cfg.no_confirm = true;
    cfg.allow_fingerprints = vec!["fp:000000000000000000000001".to_string()];
    let backend = Arc::new(MockBackend::new());
    let registry = Arc::new(SessionRegistry::new(cfg.clone(), backend.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut srv = start_wifi_server(cfg, backend, registry.clone(), stop.clone()).unwrap();

    // Client whose handshake fingerprint is not in --allow-fingerprint should be declined with isAccess=false, reason=4
    let mut tel = TcpStream::connect(srv.telemetry_addr).unwrap();
    tel.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write_canal_block(&mut tel, &make_handshake_packet(1024, 768, "5")).unwrap();
    let resp_bytes = read_canal_block(&mut tel).unwrap().unwrap();
    let resp = MessagePacket::decode(&resp_bytes).unwrap();
    assert_eq!(resp.name_method, "AccessConfirmed");
    let d = resp.param.as_dict().unwrap();
    assert_eq!(d.get("isAccess").and_then(|v| v.as_bool()), Some(false));
    assert_eq!(d.get("reason").and_then(|v| v.as_i64()), Some(4));

    // Verify timeout reaper cleans up an idle session
    let mut cfg2 = test_config();
    cfg2.ping_timeout_secs = 1;
    let backend2 = Arc::new(MockBackend::new());
    let reg2 = Arc::new(SessionRegistry::new(cfg2.clone(), backend2.clone()));
    let mut srv2 = start_wifi_server(cfg2, backend2, reg2.clone(), stop.clone()).unwrap();
    let mut tel2 = TcpStream::connect(srv2.telemetry_addr).unwrap();
    tel2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write_canal_block(&mut tel2, &make_handshake_packet(1024, 768, "5")).unwrap();
    let _ = read_canal_block(&mut tel2).unwrap().unwrap();
    assert_eq!(reg2.active_session_count(), 1);
    thread::sleep(Duration::from_millis(60));
    assert_eq!(reg2.reap_timed_out_with_limit(Duration::from_millis(50)), 1);
    assert_eq!(reg2.active_session_count(), 0);

    stop.store(true, Ordering::SeqCst);
    registry.close_all();
    reg2.close_all();
    srv.stop();
    srv2.stop();
}

#[test]
fn wifi_trust_confirm_persist_fingerprint_rename_and_connection_limit() {
    use idis::transport::FrameWriter;
    use std::sync::atomic::AtomicUsize;

    struct DummyWriter;
    impl FrameWriter for DummyWriter {
        fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
        fn close(&self) {}
    }

    let trust_file = std::env::temp_dir().join(format!(
        "idis_e2e_trust_{}.yaml",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&trust_file);

    // 1) First connection triggers confirmation with deterministic SHA-256 fingerprint -> AllowAndTrust persists it
    let mut cfg = test_config();
    cfg.auto_accept = false;
    cfg.max_extended_screens = 1;
    cfg.config_file = Some(trust_file.to_string_lossy().to_string());

    let backend = Arc::new(MockBackend::new());
    let reg1 = Arc::new(SessionRegistry::new(cfg.clone(), backend.clone()));
    let prompt_count = Arc::new(AtomicUsize::new(0));
    let seen_fp = Arc::new(std::sync::Mutex::new(String::new()));
    let pc = prompt_count.clone();
    let sfp = seen_fp.clone();
    reg1.set_confirm_handler(Arc::new(move |dev| {
        pc.fetch_add(1, Ordering::SeqCst);
        assert!(dev.fingerprint.starts_with("fp:"));
        assert_eq!(dev.fingerprint.len(), 27);
        *sfp.lock().unwrap() = dev.fingerprint.clone();
        ConfirmDecision::AllowAndTrust
    }));

    let w1: Arc<dyn FrameWriter> = Arc::new(DummyWriter);
    let sid1 = reg1
        .register_telemetry("192.168.1.42".to_string(), w1.clone(), 5027, false)
        .expect("first session should register");

    reg1.handle_telemetry_bytes("192.168.1.42", &make_handshake_packet(1024, 768, "5"))
        .unwrap();
    assert!(reg1.is_authorized("192.168.1.42"));
    assert_eq!(prompt_count.load(Ordering::SeqCst), 1);
    let trusted_fp = seen_fp.lock().unwrap().clone();
    assert!(reg1.trust_store().is_trusted(Some(&trusted_fp)));

    // 2) Once an authorized session occupies max_extended_screens=1, a second distinct device is declined at handshake
    let sid_other = reg1
        .register_telemetry("192.168.1.99".to_string(), w1.clone(), 5027, false)
        .expect("pre-auth slot allows handshake inspection");
    reg1.handle_telemetry_bytes_for_session(
        "192.168.1.99",
        Some(sid_other),
        &make_handshake_packet_custom("other-ipad-uid", "Other iPad", 1024, 768, "5"),
    )
    .unwrap();
    assert!(
        !reg1.is_authorized("192.168.1.99"),
        "second distinct device must be declined when max_extended_screens=1 is occupied"
    );
    assert!(
        reg1.is_authorized("192.168.1.42"),
        "existing authorized session must remain untouched"
    );
    assert_eq!(
        prompt_count.load(Ordering::SeqCst),
        1,
        "quota-declined second device must not trigger a futile approval prompt or persist trust"
    );
    reg1.close_session_if_id("192.168.1.42", sid1);

    // 2c) --allow-ip gate rejects non-whitelisted source IPs before handshake
    let mut ip_cfg = test_config();
    ip_cfg.allow_ips = vec!["192.168.1.42".to_string()];
    let reg_ip = Arc::new(SessionRegistry::new(ip_cfg, backend.clone()));
    assert!(
        reg_ip
            .register_telemetry("192.168.1.99".to_string(), w1.clone(), 5027, false)
            .is_none(),
        "source IP outside --allow-ip must be rejected"
    );
    assert!(reg_ip
        .register_telemetry("192.168.1.42".to_string(), w1.clone(), 5027, false)
        .is_some());
    reg_ip.close_all();

    // 3) Restart with a fresh SessionRegistry loading the same trust file:
    //    same device on a new IP AND rotated orientation (portrait 768x1024) must auto-pass WITHOUT prompting!
    let reg2 = Arc::new(SessionRegistry::new(cfg.clone(), backend.clone()));
    let prompt_count2 = Arc::new(AtomicUsize::new(0));
    let pc2 = prompt_count2.clone();
    reg2.set_confirm_handler(Arc::new(move |_| {
        pc2.fetch_add(1, Ordering::SeqCst);
        ConfirmDecision::Deny
    }));

    assert!(reg2
        .register_telemetry("192.168.1.88".to_string(), w1.clone(), 5027, false)
        .is_some());
    reg2.handle_telemetry_bytes("192.168.1.88", &make_handshake_packet(768, 1024, "5"))
        .unwrap();
    assert!(
        reg2.is_authorized("192.168.1.88"),
        "persisted trusted fingerprint must auto-approve across IP change, restart, and rotation"
    );
    assert_eq!(prompt_count2.load(Ordering::SeqCst), 0);
    reg2.close_all();

    // 4) Renaming the device changes its fingerprint -> must NOT auto-pass -> triggers prompt -> Denied
    assert!(reg2
        .register_telemetry("192.168.1.77".to_string(), w1.clone(), 5027, false)
        .is_some());
    reg2.handle_telemetry_bytes(
        "192.168.1.77",
        &make_handshake_packet_custom("ipad-air-test-uid", "iPad Air Renamed", 1024, 768, "5"),
    )
    .unwrap();
    assert!(
        !reg2.is_authorized("192.168.1.77"),
        "renamed device produces a new fingerprint and must require re-trust"
    );
    assert_eq!(prompt_count2.load(Ordering::SeqCst), 1);

    // 5) Explicit interactive AllowOnce authorizes THAT session without persisting to trust store
    let reg4 = Arc::new(SessionRegistry::new(cfg.clone(), backend));
    reg4.set_confirm_handler(Arc::new(|_| ConfirmDecision::AllowOnce));
    let sid4 = reg4
        .register_telemetry("192.168.1.67".to_string(), w1.clone(), 5027, false)
        .unwrap();
    reg4.handle_telemetry_bytes_for_session(
        "192.168.1.67",
        Some(sid4),
        &make_handshake_packet_custom("temp-ipad-uid", "Guest iPad", 1024, 768, "5"),
    )
    .unwrap();
    assert!(reg4.is_authorized("192.168.1.67"));
    assert_eq!(
        reg4.trust_store().list().len(),
        1,
        "AllowOnce must not persist guest device to trust store"
    );
    assert!(reg4
        .attach_data_channel_checked("192.168.1.67", Some(sid4), w1)
        .is_ok());
    reg4.close_all();

    let _ = std::fs::remove_file(&trust_file);
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[test]
fn ffmpeg_pipeline_produces_valid_h264_annexb_frames() {
    use idis::platform::ffmpeg_capture::{FfmpegPipelineSpec, FfmpegProcess};
    use idis::platform::IPAD_MAX_PIXEL_EDGE;
    use std::process::Command;

    if Command::new("ffmpeg").arg("-version").output().is_err() {
        return; // skip if ffmpeg not installed in environment
    }

    let (tx, rx) = idis::platform::bounded_frame_channel(4);
    let spec = FfmpegPipelineSpec {
        ffmpeg_path: "ffmpeg".to_string(),
        input_args: vec![
            "-f".to_string(),
            "lavfi".to_string(),
            "-i".to_string(),
            "testsrc=size=320x240:rate=15".to_string(),
            "-t".to_string(),
            "1".to_string(),
        ],
        video_filter_prefix: None,
        content_viewport: None,
        out_width: 320,
        out_height: 240,
        max_pixel_edge: IPAD_MAX_PIXEL_EDGE,
        fps: 15,
        bitrate_mbps: 2,
        all_intra: false,
        encoder: "libx264".to_string(),
    };
    let mut proc = FfmpegProcess::spawn(&spec, tx).unwrap();
    let frame = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("expected at least one H.264 Annex-B frame from ffmpeg");
    assert_eq!(frame.width, 320);
    assert_eq!(frame.height, 240);
    // Must start with Annex-B start code + SPS NAL (0x67)
    assert!(frame.annex_b.len() > 16);
    assert_eq!(&frame.annex_b[0..4], &[0, 0, 0, 1]);
    assert_eq!(frame.annex_b[4] & 0x1F, 7, "first NAL must be SPS");

    // Verify Fmp4Muxer turns real H.264 Annex-B frames into a spec-compliant MP4 readable by ffprobe
    let mut muxer = idis::fmp4::Fmp4Muxer::new(15);
    let chunk = muxer
        .mux_frame(frame.width, frame.height, &frame.annex_b)
        .expect("Fmp4Muxer must mux real ffmpeg frame");
    let init = chunk.init_segment.expect("first frame must emit fMP4 init segment");
    let mut mp4_bytes = init;
    mp4_bytes.extend_from_slice(&chunk.media_segment);
    if let Ok(frame2) = rx.recv_timeout(Duration::from_secs(2)) {
        if let Some(chunk2) = muxer.mux_frame(frame2.width, frame2.height, &frame2.annex_b) {
            mp4_bytes.extend_from_slice(&chunk2.media_segment);
        }
    }
    proc.stop();

    if Command::new("ffprobe").arg("-version").output().is_ok() {
        let tmp_mp4 = std::env::temp_dir().join(format!("idis_fmp4_test_{}.mp4", std::process::id()));
        std::fs::write(&tmp_mp4, &mp4_bytes).unwrap();
        let probe = Command::new("ffprobe")
            .args([
                "-v",
                "error",
                "-select_streams",
                "v:0",
                "-show_entries",
                "stream=codec_name,width,height",
                "-of",
                "csv=p=0",
            ])
            .arg(&tmp_mp4)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&tmp_mp4);
        let stdout = String::from_utf8_lossy(&probe.stdout);
        let stderr = String::from_utf8_lossy(&probe.stderr);
        assert!(
            probe.status.success(),
            "ffprobe rejected generated fMP4: stderr={stderr}"
        );
        assert!(
            stdout.trim() == "h264,320,240",
            "expected ffprobe h264,320,240, got {stdout:?}"
        );
    }
}

#[test]
fn web_admin_control_and_passcode_viewer_stream() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        let cookies: Vec<String> = lines
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .collect();
        (status, cookies, body_out.to_string())
    }

    fn read_ws_frame_client(s: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 2];
        s.read_exact(&mut hdr).unwrap();
        let opcode = hdr[0] & 0x0F;
        let mut len = (hdr[1] & 0x7F) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            s.read_exact(&mut ext).unwrap();
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            s.read_exact(&mut ext).unwrap();
            len = u64::from_be_bytes(ext) as usize;
        }
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).unwrap();
        (opcode, payload)
    }

    let cfg = test_config();
    let backend = Arc::new(MockBackend::new());
    let registry = Arc::new(SessionRegistry::new(cfg, backend));
    let stop = Arc::new(AtomicBool::new(false));

    // 0) Default admin password policy:
    //    - Loopback bind with no admin token => empty password (passwordless loopback access)
    //    - Non-loopback bind with no admin token => auto-generated random password (401 without login)
    {
        let mut h_loop = start_web_server(
            "127.0.0.1:0",
            None,
            None,
            registry.clone(),
            LogBuffer::new(),
            stop.clone(),
        )
        .unwrap();
        assert!(h_loop.admin_token.is_none());
        assert!(!h_loop.admin_token_generated);
        let (code, _, _) = http_call(h_loop.addr, "GET", "/api/admin/state", None, None);
        assert_eq!(code, 200, "loopback bind with no admin token should default to empty password");

        // DNS Rebinding defense: forged Host header on loopback passwordless server MUST be 401!
        {
            let mut s = TcpStream::connect(h_loop.addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!(
                "GET /api/admin/state HTTP/1.1\r\nHost: evil.rebind.test:{}\r\n\r\n",
                h_loop.addr.port()
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut raw = Vec::new();
            let _ = s.read_to_end(&mut raw);
            let text = String::from_utf8_lossy(&raw);
            assert!(
                text.starts_with("HTTP/1.1 401"),
                "loopback passwordless admin must reject DNS-rebound Host header, got: {text}"
            );
        }
        h_loop.stop();

        let mut h_lan = start_web_server(
            "0.0.0.0:0",
            None,
            None,
            registry.clone(),
            LogBuffer::new(),
            stop.clone(),
        )
        .unwrap();
        let gen_tok = h_lan
            .admin_token
            .clone()
            .expect("non-loopback bind without explicit admin token must generate a random token");
        assert!(gen_tok.len() >= 16);
        assert!(h_lan.admin_token_generated);
        let lan_loop = SocketAddr::from(([127, 0, 0, 1], h_lan.addr.port()));
        // Direct local loopback access without explicit --web-admin-token is passwordless
        let (code, _, _) = http_call(lan_loop, "GET", "/api/admin/state", None, None);
        assert_eq!(
            code, 200,
            "direct loopback access on 0.0.0.0 bind without explicit --web-admin-token should be passwordless"
        );
        let (code, _, status_body) = http_call(lan_loop, "GET", "/api/auth/status", None, None);
        assert_eq!(code, 200);
        let status_json: serde_json::Value = serde_json::from_str(&status_body).unwrap();
        assert_eq!(status_json["admin_logged_in"], true);
        assert_eq!(status_json["admin_auth_required"], false);

        // Non-loopback Host (e.g. LAN IP) or reverse-proxied request MUST still require the random token
        for raw_req in [
            format!(
                "GET /api/admin/state HTTP/1.1\r\nHost: 192.168.1.50:{}\r\nConnection: close\r\n\r\n",
                h_lan.addr.port()
            ),
            format!(
                "GET /api/admin/state HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Forwarded-For: 192.168.1.50\r\nConnection: close\r\n\r\n",
                h_lan.addr.port()
            ),
            format!(
                "GET /api/admin/state HTTP/1.1\r\nHost: 0.0.0.0:{}\r\nConnection: close\r\n\r\n",
                h_lan.addr.port()
            ),
        ] {
            let mut s = TcpStream::connect(lan_loop).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(raw_req.as_bytes()).unwrap();
            let mut raw = Vec::new();
            let _ = s.read_to_end(&mut raw);
            let text = String::from_utf8_lossy(&raw);
            assert!(
                text.starts_with("HTTP/1.1 401"),
                "LAN/proxied/0.0.0.0 access without token must be 401, got: {text}"
            );
        }

        // LAN/proxied client can still authenticate using the auto-generated random token
        {
            let body = login_body_host(
                lan_loop,
                &format!("192.168.1.50:{}", h_lan.addr.port()),
                &gen_tok,
            );
            let login_req = format!(
                "POST /api/admin/login HTTP/1.1\r\n\
                 Host: 192.168.1.50:{port}\r\n\
                 Origin: http://192.168.1.50:{port}\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {len}\r\n\
                 Connection: close\r\n\r\n\
                 {body}",
                port = h_lan.addr.port(),
                len = body.len()
            );
            let mut s = TcpStream::connect(lan_loop).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(login_req.as_bytes()).unwrap();
            let mut raw = Vec::new();
            let _ = s.read_to_end(&mut raw);
            let text = String::from_utf8_lossy(&raw);
            assert!(
                text.starts_with("HTTP/1.1 200") && text.contains("Set-Cookie: idis_admin="),
                "LAN client must be able to log in with generated random token, got: {text}"
            );
        }
        h_lan.stop();

        // Explicit --web-admin-token on non-loopback (0.0.0.0) bind:
        // Direct localhost/127.0.0.1 access MUST stay passwordless while LAN/proxied access requires the explicit token!
        let mut h_lan_explicit = start_web_server(
            "0.0.0.0:0",
            Some("explicit-lan-pass".to_string()),
            None,
            registry.clone(),
            LogBuffer::new(),
            stop.clone(),
        )
        .unwrap();
        let lan_exp_loop = SocketAddr::from(([127, 0, 0, 1], h_lan_explicit.addr.port()));
        let (code, _, _) = http_call(lan_exp_loop, "GET", "/api/admin/state", None, None);
        assert_eq!(
            code, 200,
            "direct loopback access on 0.0.0.0 bind with explicit --web-admin-token must remain passwordless"
        );
        let (code, _, status_body) = http_call(lan_exp_loop, "GET", "/api/auth/status", None, None);
        assert_eq!(code, 200);
        let status_json: serde_json::Value = serde_json::from_str(&status_body).unwrap();
        assert_eq!(status_json["admin_logged_in"], true);
        assert_eq!(status_json["admin_auth_required"], false);
        // Non-loopback Host (e.g. LAN/Tailscale domain) or proxied request must still require explicit token
        {
            let raw_req = format!(
                "GET /api/admin/state HTTP/1.1\r\nHost: host.example.test:{}\r\nConnection: close\r\n\r\n",
                h_lan_explicit.addr.port()
            );
            let mut s = TcpStream::connect(lan_exp_loop).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(raw_req.as_bytes()).unwrap();
            let mut raw = Vec::new();
            let _ = s.read_to_end(&mut raw);
            let text = String::from_utf8_lossy(&raw);
            assert!(
                text.starts_with("HTTP/1.1 401"),
                "remote Host on 0.0.0.0 bind with explicit token must require login, got: {text}"
            );
        }
        h_lan_explicit.stop();
    }

    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("super-admin-secret".to_string()),
        None, // viewer disabled by default
        registry.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let addr = web.addr;

    // 1) Unauthenticated admin state must be 401
    let (code, _, _) = http_call(addr, "GET", "/api/admin/state", None, None);
    assert_eq!(code, 401);

    // 2) Wrong admin token -> 401, right admin token -> 200 + session cookie
    let (code, _, _) = http_call(addr, "POST", "/api/admin/login", None, Some(login_body(addr, "wrong").as_str()));
    assert_eq!(code, 401);
    let (code, cookies, _) = http_call(
        addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(addr, "super-admin-secret").as_str()),
    );
    assert_eq!(code, 200);
    let admin_cookie = cookies.into_iter().find(|c| c.starts_with("idis_admin=")).unwrap();

    // 3) Viewer port is closed while disabled & Admin port strictly rejects Viewer routes with 404
    assert!(
        web.viewer_addr().is_none(),
        "dynamic Web Viewer listener must stay closed while max_web_viewers=0"
    );
    let (code, _, _) = http_call(addr, "POST", "/api/view/login", None, Some(r#"{"token":"watch1234"}"#));
    assert_eq!(code, 404, "Admin port must return 404 for /api/view/login");

    // Verify /api/admin/state reports split limits (without process CPU/memory stats)
    let (code, _, state_body) = http_call(addr, "GET", "/api/admin/state", Some(&admin_cookie), None);
    assert_eq!(code, 200);
    let st_json: serde_json::Value = serde_json::from_str(&state_body).unwrap();
    assert!(st_json["host"].get("process").is_none());
    assert_eq!(st_json["settings"]["max_extended_screens"], 2);
    assert_eq!(st_json["settings"]["max_web_viewers"], 0);
    assert_eq!(st_json["connection"]["web_viewer_listening"], false);

    let (code, _, _) = http_call(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"allow_input":false,"max_extended_screens":1,"max_web_viewers":1,"max_in_flight":2,"integer_scale":true,"view_token":"watch1234"}"#),
    );
    assert_eq!(code, 200);
    assert!(!registry.is_input_allowed());
    assert_eq!(registry.max_extended_screens(), 1);
    assert_eq!(registry.max_web_viewers(), 1);
    assert_eq!(registry.max_in_flight(), 2);
    assert!(registry.video_settings().integer_scale);
    let raw_vaddr = web
        .viewer_addr()
        .expect("enabling max_web_viewers + view_token must open dynamic 0.0.0.0 viewer port");
    assert!(raw_vaddr.ip().is_unspecified());
    assert_ne!(raw_vaddr.port(), addr.port());
    let vaddr = std::net::SocketAddr::from(([127, 0, 0, 1], raw_vaddr.port()));

    // 4) Admin adds & revokes a trusted device (deterministic handshake fingerprint)
    let (code, _, _) = http_call(
        addr,
        "POST",
        "/api/admin/trusted/add",
        Some(&admin_cookie),
        Some(r#"{"name":"No FP Device"}"#),
    );
    assert_eq!(code, 400, "adding trusted device without fingerprint must fail");
    let (code, _, _) = http_call(
        addr,
        "POST",
        "/api/admin/trusted/add",
        Some(&admin_cookie),
        Some(r#"{"fingerprint":"fp:a1b2c3d4e5f60718293a4b5c","name":"Test iPad"}"#),
    );
    assert_eq!(code, 200);
    assert!(registry
        .trust_store()
        .is_trusted(Some("fp:a1b2c3d4e5f60718293a4b5c")));
    let (code, _, _) = http_call(
        addr,
        "POST",
        "/api/admin/trusted/revoke",
        Some(&admin_cookie),
        Some(r#"{"fingerprint":"fp:a1b2c3d4e5f60718293a4b5c"}"#),
    );
    assert_eq!(code, 200);
    assert!(!registry
        .trust_store()
        .is_trusted(Some("fp:a1b2c3d4e5f60718293a4b5c")));

    // 5) Viewer logs in with passcode (both POST and standalone URL `?token=xxx`) on the dedicated Viewer port and upgrades /ws/stream
    let (code, _, _) = http_call(vaddr, "POST", "/api/view/login", None, Some(r#"{"token":"badpass"}"#));
    assert_eq!(code, 401);

    // Admin token MUST NOT be accepted as standalone viewer `?token=`
    let (code, bad_cookies, _) = http_call(vaddr, "GET", "/view?token=super-admin-secret", None, None);
    assert_eq!(code, 200);
    assert!(bad_cookies.is_empty());

    // Valid standalone viewer `?token=watch1234` sets HttpOnly viewer cookie and redirects to clean `/view`
    let (code, qcookies, _) = http_call(vaddr, "GET", "/view?token=watch1234", None, None);
    assert_eq!(code, 302);
    let url_viewer_cookie = qcookies
        .into_iter()
        .find(|c| c.starts_with("idis_view="))
        .expect("valid /view?token= must set idisplay_view cookie");
    // Standalone viewer cookie must NOT grant admin privileges (401 on Admin port, 404 on Viewer port)
    let (code, _, _) = http_call(addr, "GET", "/api/admin/state", Some(&url_viewer_cookie), None);
    assert_eq!(code, 401);
    let (code, _, _) = http_call(vaddr, "GET", "/api/admin/state", Some(&url_viewer_cookie), None);
    assert_eq!(code, 404);

    let (code, vcookies, _) = http_call(
        vaddr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"watch1234"}"#),
    );
    assert_eq!(code, 200);
    let viewer_cookie = vcookies.into_iter().find(|c| c.starts_with("idis_view=")).unwrap();

    // Unauthenticated WebSocket must fail with 401 on Viewer port (and 404 on Admin port)
    let (code, _, _) = http_call(vaddr, "GET", "/ws/stream", None, None);
    assert_eq!(code, 401);
    let (code, _, _) = http_call(addr, "GET", "/ws/stream", Some(&admin_cookie), None);
    assert_eq!(code, 404);

    // Authenticated WebSocket upgrade receives JSON init + binary fMP4 init (0x01) + binary media (0x02)
    let mut ws = TcpStream::connect(vaddr).unwrap();
    ws.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let ws_req = format!(
        "GET /ws/stream HTTP/1.1\r\n\
         Host: {vaddr}\r\n\
         Origin: http://{vaddr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Cookie: {viewer_cookie}\r\n\r\n"
    );
    ws.write_all(ws_req.as_bytes()).unwrap();
    let mut resp_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !resp_buf.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut byte).unwrap();
        resp_buf.push(byte[0]);
    }
    let resp_hdr = String::from_utf8_lossy(&resp_buf);
    assert!(resp_hdr.contains("101 Switching Protocols"), "got {resp_hdr}");
    assert!(resp_hdr.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    let meta: serde_json::Value = loop {
        let (op1, p1) = read_ws_frame_client(&mut ws);
        assert_eq!(op1, 0x1, "expected JSON control/init text frame before fMP4");
        let v: serde_json::Value = serde_json::from_slice(&p1).unwrap();
        if v["type"] == "init" {
            break v;
        }
    };
    assert_eq!(meta["type"], "init");
    assert_eq!(meta["width"], 1280);
    assert_eq!(meta["height"], 720);
    assert_eq!(
        meta["reset"], true,
        "first init of every new WebSocket must set reset=true so reconnecting browsers reset MSE timeline"
    );

    let (op2, p2) = read_ws_frame_client(&mut ws);
    assert_eq!(op2, 0x2, "expected binary fMP4 init frame");
    assert_eq!(p2[0], 0x01);
    assert_eq!(&p2[5..9], b"ftyp");

    let (op3, p3) = read_ws_frame_client(&mut ws);
    assert_eq!(op3, 0x2, "expected binary fMP4 media frame");
    assert_eq!(p3[0], 0x02);
    assert_eq!(&p3[5..9], b"moof");

    // 5b) While 1 Web Viewer is active and max_screen_connections=1:
    //     - idle_duration() must be None (active screen connection)
    //     - a 2nd distinct Web Viewer session must be rejected with HTTP 429
    //     - HTML response CSP must allow `media-src 'self' blob:` for MSE playback
    assert!(registry.idle_duration().is_none());
    {
        let mut s = TcpStream::connect(vaddr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!("GET /view HTTP/1.1\r\nHost: {vaddr}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.contains("media-src 'self' blob:"),
            "CSP must allow blob: media for MSE fMP4 playback"
        );
    }
    let ws_req2 = format!(
        "GET /ws/stream HTTP/1.1\r\n\
         Host: {vaddr}\r\n\
         Origin: http://{vaddr}\r\n\
         Cookie: {url_viewer_cookie}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    let mut ws2 = TcpStream::connect(vaddr).unwrap();
    ws2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    ws2.write_all(ws_req2.as_bytes()).unwrap();
    let mut resp2 = Vec::new();
    let _ = ws2.read_to_end(&mut resp2);
    let resp2_text = String::from_utf8_lossy(&resp2);
    assert!(
        resp2_text.starts_with("HTTP/1.1 429"),
        "expected 429 when max_screen_connections=1 is full for a 2nd viewer, got {resp2_text}"
    );

    // 5c) Live video quality preset & resolution hot-reconfigure from Web Admin Console
    let (code, _, body) = http_call(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"quality":"high","width":1920,"height":1080,"hidpi":2}"#),
    );
    assert_eq!(code, 200);
    let resp_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp_json["video"]["width"], 1920);
    assert_eq!(resp_json["video"]["height"], 1080);
    assert_eq!(resp_json["video"]["fps"], 60);
    assert_eq!(resp_json["video"]["bitrate_mbps"], 24);
    assert_eq!(resp_json["video"]["hidpi"], 2);
    let vs = registry.video_settings();
    assert_eq!((vs.width, vs.height, vs.fps, vs.bitrate_mbps, vs.hidpi), (1920, 1080, 60, 24, 2));

    // 5d) Reset video settings back to defaults from Web Admin Console
    let (code, _, body) = http_call(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"reset_video":true}"#),
    );
    assert_eq!(code, 200);
    let reset_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(reset_json["video"]["width"], 0);
    assert_eq!(reset_json["video"]["height"], 0);
    assert_eq!(reset_json["video"]["fps"], 30);
    assert_eq!(reset_json["video"]["bitrate_mbps"], 16);
    assert_eq!(reset_json["video"]["hidpi"], 1);
    let vs_reset = registry.video_settings();
    assert_eq!((vs_reset.width, vs_reset.height, vs_reset.fps, vs_reset.bitrate_mbps, vs_reset.hidpi), (0, 0, 30, 16, 1));

    // 6) Admin disables view token -> viewer is kicked, dedicated viewer port closes, and idle timer resumes
    let (code, _, _) = http_call(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"disable_view_token":true}"#),
    );
    assert_eq!(code, 200);
    assert!(
        web.viewer_addr().is_none(),
        "disabling view_token must immediately close the dynamic viewer port"
    );
    assert!(
        TcpStream::connect_timeout(&vaddr, Duration::from_millis(300)).is_err(),
        "closed viewer port {vaddr} must refuse new TCP connections"
    );

    drop(ws);
    thread::sleep(Duration::from_millis(80));
    let idle1 = registry
        .idle_duration()
        .expect("idle_duration must be Some once all screen connections are closed");
    assert!(idle1 >= Duration::from_millis(40));

    // Unauthenticated probe MUST NOT reset the idle-exit timer; authenticated admin access DOES reset it
    let (code, _, _) = http_call(addr, "GET", "/api/auth/status", None, None);
    assert_eq!(code, 200);
    let idle_unauth = registry.idle_duration().unwrap();
    assert!(
        idle_unauth >= idle1,
        "unauthenticated probe must NOT reset idle timer (idle1={idle1:?}, after={idle_unauth:?})"
    );
    let (code, _, _) = http_call(addr, "GET", "/api/auth/status", Some(&admin_cookie), None);
    assert_eq!(code, 200);
    let idle2 = registry.idle_duration().unwrap();
    assert!(idle2 < idle_unauth, "authenticated web HTTP access must reset idle timer");

    stop.store(true, Ordering::SeqCst);
    registry.close_all();
    web.stop();
}

#[test]
fn web_independent_screen_coexists_with_ipad_and_switches_live() {
    use idis::transport::FrameWriter;
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;

    struct CountingWriter(Arc<AtomicUsize>);
    impl FrameWriter for CountingWriter {
        fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn close(&self) {}
    }

    let mut cfg = test_config();
    cfg.max_extended_screens = 2;
    cfg.max_web_viewers = 4;
    cfg.max_in_flight = idis::config::MaxInFlight::Fixed(0);
    cfg.web_width = 1280;
    cfg.web_height = 720;
    cfg.fps = 30;
    let backend = Arc::new(MockBackend::new());
    let registry = Arc::new(SessionRegistry::new(cfg, backend));

    assert!(registry.supports_independent_web_screen());
    assert!(!registry.is_web_independent_screen());

    // 1) Connect an iPad reporting 1024x768 and attach its data channel
    let tel_count = Arc::new(AtomicUsize::new(0));
    let data_count = Arc::new(AtomicUsize::new(0));
    let tel_w: Arc<dyn FrameWriter> = Arc::new(CountingWriter(tel_count));
    let data_w: Arc<dyn FrameWriter> = Arc::new(CountingWriter(data_count.clone()));
    assert!(registry
        .register_telemetry("192.168.1.20".to_string(), tel_w, 5027, false)
        .is_some());
    registry
        .handle_telemetry_bytes("192.168.1.20", &make_handshake_packet(1024, 768, "5"))
        .unwrap();
    let (_sid, _dgen) = registry
        .attach_data_channel("192.168.1.20", data_w)
        .unwrap();

    // Wait for first iPad frame to arrive on data sink
    let deadline = Instant::now() + Duration::from_secs(3);
    while data_count.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        data_count.load(Ordering::SeqCst) > 0,
        "iPad should receive video frames"
    );

    // 2) Subscribe Web viewer in default follow-iPad mode -> must get iPad's 1024x768 frames
    let sub = registry
        .subscribe_web_stream("127.0.0.1:50001".to_string(), None)
        .unwrap();
    let f_follow = sub
        .rx
        .recv_timeout(Duration::from_secs(2))
        .expect("Web viewer should receive iPad frame in follow mode");
    assert_eq!((f_follow.width, f_follow.height), (1024, 768));
    assert_eq!(registry.current_web_stream_source(), "ipad");
    let info_follow = registry.web_screen_info();
    assert_eq!(info_follow.source, "ipad");
    assert!(!info_follow.independent);
    assert!(info_follow.active);

    // 3) Live toggle to independent Web extended screen -> Web switches to 1280x720 while iPad keeps streaming!
    assert!(registry.set_web_independent_screen(true).unwrap());
    assert!(registry.is_web_independent_screen());
    assert_eq!(registry.current_web_stream_source(), "standalone");

    // Wait for standalone 1280x720 frame and verify NO 1024x768 iPad frames interleave afterwards
    let mut saw_standalone = false;
    let switch_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < switch_deadline {
        if let Ok(f) = sub.rx.recv_timeout(Duration::from_millis(200)) {
            if (f.width, f.height) == (1280, 720) {
                saw_standalone = true;
                break;
            }
        }
    }
    assert!(
        saw_standalone,
        "Web viewer must switch to independent 1280x720 virtual display"
    );
    // Subsequent frames must all stay 1280x720 (no interleaving from iPad's 1024x768 stream)
    for _ in 0..3 {
        let f = sub
            .rx
            .recv_timeout(Duration::from_secs(1))
            .expect("independent Web stream should keep delivering frames");
        assert_eq!(
            (f.width, f.height),
            (1280, 720),
            "iPad frames must not interleave into independent Web stream"
        );
    }
    // Verify iPad session is still actively streaming concurrently
    let before_ipad_count = data_count.load(Ordering::SeqCst);
    thread::sleep(Duration::from_millis(120));
    let after_ipad_count = data_count.load(Ordering::SeqCst);
    assert!(
        after_ipad_count > before_ipad_count,
        "iPad stream must keep running concurrently while Web uses independent screen"
    );
    let info_indep = registry.web_screen_info();
    assert_eq!(info_indep.source, "standalone");
    assert!(info_indep.independent);
    assert!(info_indep.active);
    assert_eq!((info_indep.width, info_indep.height), (1280, 720));

    // 4) Live toggle back to follow-iPad mode -> standalone shuts down and Web immediately gets iPad 1024x768
    assert!(!registry.set_web_independent_screen(false).unwrap());
    assert_eq!(registry.current_web_stream_source(), "ipad");
    let mut saw_ipad_again = false;
    let back_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < back_deadline {
        if let Ok(f) = sub.rx.recv_timeout(Duration::from_millis(200)) {
            if (f.width, f.height) == (1024, 768) {
                saw_ipad_again = true;
                break;
            }
        }
    }
    assert!(
        saw_ipad_again,
        "Web viewer must switch back to iPad 1024x768 stream cleanly"
    );
    for _ in 0..3 {
        let f = sub
            .rx
            .recv_timeout(Duration::from_secs(1))
            .expect("follow-iPad stream should keep delivering frames");
        assert_eq!(
            (f.width, f.height),
            (1024, 768),
            "standalone frames must not interleave after switching back to follow-iPad"
        );
    }

    drop(sub);
    registry.close_all();
}

#[test]
fn sleep_disconnect_and_reconnect_resilience() {
    use idis::protocol::framing::read_canal_block_limited_deadline;
    use idis::transport::FrameWriter;
    use std::io::Write;
    use std::time::Instant;

    struct DummyWriter {
        closed: AtomicBool,
    }
    impl FrameWriter for DummyWriter {
        fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }
        fn is_peer_closed(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }
    }

    // 1) Same-device reconnect on new DHCP IP (same MAC) & Wi-Fi -> USB switch must supersede
    //    stale session cleanly even under max_screen_connections = 1!
    let mut cfg = test_config();
    cfg.max_extended_screens = 1;
    let backend = Arc::new(MockBackend::new());
    let registry = Arc::new(SessionRegistry::new(cfg, backend));

    let w1 = Arc::new(DummyWriter {
        closed: AtomicBool::new(false),
    });
    let sid1 = registry
        .register_telemetry("192.168.1.10".to_string(), w1.clone(), 5028, false)
        .expect("initial Wi-Fi registration must succeed");
    registry
        .handle_telemetry_bytes_for_session(
            "192.168.1.10",
            Some(sid1),
            &make_handshake_packet(1024, 768, "5"),
        )
        .unwrap();
    assert!(registry.is_authorized("192.168.1.10"));
    assert_eq!(registry.total_screen_connections(), 1);

    // Same iPad roams to new DHCP IP (same handshake fingerprint) while old socket is still half-open
    let w2 = Arc::new(DummyWriter {
        closed: AtomicBool::new(false),
    });
    let sid2 = registry
        .register_telemetry("192.168.1.99".to_string(), w2.clone(), 5028, false)
        .expect("same-device reconnect from new IP must be allowed into pre-auth under max=1");
    registry
        .handle_telemetry_bytes_for_session(
            "192.168.1.99",
            Some(sid2),
            &make_handshake_packet(1024, 768, "5"),
        )
        .unwrap();
    assert!(registry.is_authorized("192.168.1.99"));
    assert!(!registry.is_authorized("192.168.1.10"));
    assert!(w1.closed.load(Ordering::SeqCst), "superseded Wi-Fi session must be closed");

    // Same iPad switches from Wi-Fi to USB (matching hs.uid) under max_screen_connections = 1
    let w_usb_t = Arc::new(DummyWriter {
        closed: AtomicBool::new(false),
    });
    let w_usb_d = Arc::new(DummyWriter {
        closed: AtomicBool::new(false),
    });
    let sid_usb = registry
        .register_usb_telemetry(
            "127.0.0.1:usb-7".to_string(),
            w_usb_t.clone(),
            w_usb_d,
            2345,
        )
        .expect("USB pre-auth must be allowed so on_handshake can supersede same device");
    registry
        .handle_telemetry_bytes_for_session(
            "127.0.0.1:usb-7",
            Some(sid_usb),
            &make_handshake_packet(1024, 768, "5"),
        )
        .unwrap();
    assert!(registry.is_authorized("127.0.0.1:usb-7"));
    assert!(!registry.is_authorized("192.168.1.99"));
    assert!(w2.closed.load(Ordering::SeqCst), "Wi-Fi session superseded by USB must be closed");

    // 2) Loopback Web viewer replacement across IPv4 127.0.0.1 <-> IPv6 [::1] under max_web_viewers = 1
    registry.close_all();
    assert!(
        registry.subscribe_web_stream("127.0.0.1:50000".to_string(), None).is_err(),
        "default max_web_viewers=0 must reject Web viewing"
    );
    registry.set_max_web_viewers(1);
    let sub_v4 = registry
        .subscribe_web_stream("127.0.0.1:50001".to_string(), None)
        .expect("initial IPv4 loopback viewer must succeed");
    let sub_v6 = registry
        .subscribe_web_stream("[::1]:50002".to_string(), None)
        .expect("IPv6 loopback reconnect must replace stale IPv4 loopback viewer under max=1");
    drop(sub_v4);
    drop(sub_v6);

    // 3) Idle pre-handshake USB session must NOT defeat idle_duration() or inflate total_screen_connections()
    let idle_usb_t = Arc::new(DummyWriter {
        closed: AtomicBool::new(false),
    });
    let idle_usb_d = Arc::new(DummyWriter {
        closed: AtomicBool::new(false),
    });
    let _ = registry.register_usb_telemetry(
        "127.0.0.1:usb-99".to_string(),
        idle_usb_t,
        idle_usb_d,
        2345,
    );
    assert_eq!(registry.total_screen_connections(), 0);
    assert!(
        registry.idle_duration().is_some(),
        "idle pre-handshake USB session must not block --idle-exit-secs"
    );

    // 4) Slowloris byte-by-byte trickle must fail at wall-clock deadline (not reset SO_RCVTIMEO)
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let trickler = thread::spawn(move || {
        let mut c = TcpStream::connect(addr).unwrap();
        let _ = c.write_all(&[10, 0, 0, 0]);
        for _ in 0..6 {
            thread::sleep(Duration::from_millis(80));
            if c.write_all(b"A").is_err() {
                break;
            }
        }
    });
    let (mut srv, _) = listener.accept().unwrap();
    let started = Instant::now();
    let res = read_canal_block_limited_deadline(
        &mut srv,
        1024,
        Instant::now() + Duration::from_millis(200),
    );
    assert!(res.is_err(), "Slowloris trickle must time out at hard deadline");
    assert!(
        started.elapsed() < Duration::from_millis(600),
        "deadline reader must abort promptly, took {:?}",
        started.elapsed()
    );
    drop(srv);
    let _ = trickler.join();

    // 5) System wake grace refreshes activity so sessions aren't instantaneously reaped
    registry.on_system_wake();
    registry.close_all();
}

#[test]
fn yaml_config_persistence_web_admin_and_debug_mode() {
    use idis::debug_trace;
    use idis::user_config::UserConfigFile;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_json(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
            b.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, body_out.to_string())
    }

    // 1) --debug logging toggle enables debug_trace in-memory + runtime debug logging
    debug_trace::set_debug_logging(true);
    assert!(debug_trace::is_enabled());
    debug_trace::record("test", "debug_mode_smoke", serde_json::json!({ "ok": true }));
    debug_trace::set_debug_logging(false);

    // 2) Unified YAML config file round-trip + Web Admin API management
    let cfg_path = std::env::temp_dir().join(format!(
        "idis-e2e-config-{}-{}.yaml",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&cfg_path);

    let mut cfg = test_config();
    cfg.config_file = Some(cfg_path.display().to_string());
    let backend = Arc::new(MockBackend::new());
    let registry = Arc::new(SessionRegistry::new(cfg, backend));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        None,
        None,
        registry.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();

    // GET /api/auth/status includes active_web_viewers so /view viewer capacity warnings work
    let (code, auth_body) = http_json(web.addr, "GET", "/api/auth/status", None);
    assert_eq!(code, 200);
    let auth_v: serde_json::Value = serde_json::from_str(&auth_body).unwrap();
    assert_eq!(auth_v["active_web_viewers"].as_u64(), Some(0));

    // GET /api/admin/config returns initial YAML, path, and config_corrupt=false
    let (code, body) = http_json(web.addr, "GET", "/api/admin/config", None);
    assert_eq!(code, 200, "GET /api/admin/config failed: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["path"].as_str(), Some(cfg_path.to_str().unwrap()));
    assert_eq!(v["config_corrupt"].as_bool(), Some(false));
    assert!(v["yaml"].as_str().unwrap().contains("trusted_devices"));

    // One-shot CLI `--allow-input` override must NEVER leak onto disk when trusting a device!
    // (test_config() sets allow_input=true while persisted baseline starts at allow_input=false)
    registry
        .trust_device_and_save("fp:12223344556677889900aabb", "u-cli-iso", "IsoPad", "iPad")
        .unwrap();
    let disk_after_cli_iso = UserConfigFile::from_yaml_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert!(
        !disk_after_cli_iso.allow_input,
        "one-shot CLI --allow-input must NEVER be persisted into ~/.config/idis.yaml by unrelated trust saves"
    );

    // POST /api/admin/config rejects invalid fingerprint in trusted_devices
    let bad_req = serde_json::json!({
        "yaml": "trusted_devices:\n  - fingerprint: \"-\"\n    name: BadDevice\n"
    })
    .to_string();
    let (code, _) = http_json(web.addr, "POST", "/api/admin/config", Some(&bad_req));
    assert_eq!(code, 400, "invalid fingerprint in YAML must be rejected with 400");

    // POST /api/admin/config saves & hot-applies valid YAML with trusted device + per-device prefs
    // Note: `low_power: true` enforces invariants (max_web_viewers=0, p2p_relay_enabled=false, Eco 4M/15fps).
    let valid_yaml = r#"version: 1
allow_input: true
low_power: true
p2p_relay_enabled: true
max_extended_screens: 3
max_web_viewers: 2
lock_action_ipad: disconnect
lock_action_web: pause
lock_delay_secs: 15
ipad:
  fps: 60
  bitrate_mbps: 24
  hidpi: 2
trusted_devices:
  - fingerprint: "fp:020000000001a1b2c3d4e5f6"
    name: "测试平板"
    model: "iPad"
    fps: 15
    bitrate_mbps: 4
    hidpi: 2
"#;
    let save_req = serde_json::json!({ "yaml": valid_yaml }).to_string();
    let (code, body) = http_json(web.addr, "POST", "/api/admin/config", Some(&save_req));
    assert_eq!(code, 200, "POST /api/admin/config failed: {body}");
    assert!(registry.is_low_power());
    assert!(!registry.is_p2p_relay_enabled(), "low_power invariant must force p2p_relay_enabled=false");
    assert_eq!(registry.max_extended_screens(), 3);
    assert_eq!(registry.max_web_viewers(), 0, "low_power invariant must force max_web_viewers=0");
    assert_eq!(registry.video_settings().fps, 15);
    assert_eq!(registry.video_settings().bitrate_mbps, 4);
    assert_eq!(registry.lock_delay_secs(), 15);
    assert!(registry
        .trust_store()
        .is_trusted(Some("fp:020000000001a1b2c3d4e5f6")));
    let dev = registry
        .trust_store()
        .get_device("fp:020000000001a1b2c3d4e5f6")
        .expect("trusted device must exist");
    assert_eq!(dev.prefs.fps, Some(15));
    assert_eq!(dev.prefs.bitrate_mbps, Some(4));
    assert_eq!(dev.prefs.hidpi, Some(2));
    assert!(cfg_path.exists(), "YAML config file must be written to disk");

    // Trusting another device must NEVER clobber ~/.config/idis.yaml with legacy TSV format!
    registry
        .trust_device_and_save("fp:aabbccddeeff001122334455", "u2", "TestPad", "iPad")
        .unwrap();
    let disk_after_trust = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(
        disk_after_trust.contains("trusted_devices:"),
        "idis.yaml must remain valid YAML after trust_device_and_save, got:\n{disk_after_trust}"
    );
    assert!(
        !disk_after_trust.starts_with("# idis trusted devices"),
        "TrustStore must never overwrite idis.yaml with legacy TSV"
    );

    // Edit file directly on disk and POST /api/admin/config/reload (must NOT overwrite disk or clobber per-device prefs)
    let mut on_disk = UserConfigFile::from_yaml_str(&disk_after_trust).unwrap();
    on_disk.low_power = false;
    on_disk.max_web_viewers = 5;
    let custom_yaml_on_disk = on_disk.to_yaml_string().unwrap();
    std::fs::write(&cfg_path, &custom_yaml_on_disk).unwrap();
    let mtime_before = std::fs::metadata(&cfg_path).unwrap().modified().unwrap();
    std::thread::sleep(Duration::from_millis(20));
    let (code, body) = http_json(web.addr, "POST", "/api/admin/config/reload", Some("{}"));
    assert_eq!(code, 200, "POST /api/admin/config/reload failed: {body}");
    assert!(!registry.is_low_power());
    assert_eq!(registry.max_web_viewers(), 5);
    assert_eq!(
        std::fs::metadata(&cfg_path).unwrap().modified().unwrap(),
        mtime_before,
        "reload_user_config_from_disk(persist=false) must perform ZERO disk writes"
    );

    // Sanitizer must redact view_token, cookie, hyphenated MACs, and control chars
    let san = debug_trace::sanitize_log_message(
        "view_token=supersecret cookie=idis_admin=abc123 mac AA-BB-CC-DD-EE-FF \x1b[31mred",
    );
    assert!(!san.contains("supersecret"), "view_token leaked: {san}");
    assert!(!san.contains("abc123"), "cookie leaked: {san}");
    assert!(!san.contains("AA-BB-CC-DD-EE-FF"), "hyphen MAC leaked: {san}");
    assert!(!san.contains('\x1b'), "ANSI control char leaked: {san}");

    // POST /api/admin/config/reset resets global preferences while preserving trusted devices
    let (code, body) = http_json(
        web.addr,
        "POST",
        "/api/admin/config/reset",
        Some(r#"{"keep_trusted":true}"#),
    );
    assert_eq!(code, 200, "POST /api/admin/config/reset failed: {body}");
    assert_eq!(registry.max_web_viewers(), 0);
    assert_eq!(registry.max_extended_screens(), 2);
    assert!(
        registry
            .trust_store()
            .is_trusted(Some("fp:020000000001a1b2c3d4e5f6")),
        "reset with keep_trusted=true must preserve trusted devices"
    );

    stop.store(true, Ordering::SeqCst);
    registry.close_all();
    web.stop();

    // Corrupt YAML read-only protection: startup must NOT overwrite broken file on subsequent saves
    let corrupt_content = "trusted_devices: [unclosed_yaml\n";
    std::fs::write(&cfg_path, corrupt_content).unwrap();
    let mut cfg2 = test_config();
    cfg2.config_file = Some(cfg_path.display().to_string());
    let reg2 = SessionRegistry::new(cfg2, Arc::new(MockBackend::new()));
    reg2.set_max_extended_screens(4);
    assert_eq!(
        std::fs::read_to_string(&cfg_path).unwrap(),
        corrupt_content,
        "corrupt idis.yaml must NOT be overwritten by automatic saves"
    );
    let _ = std::fs::remove_file(&cfg_path);
}

#[test]
fn iteration3_ippp_fmp4_vectored_write_and_p1_security_invariants() {
    use idis::debug_trace::sanitize_json_value;
    use idis::fmp4::Fmp4Muxer;
    use idis::protocol::framing::{read_canal_block, write_canal_parts};
    use idis::protocol::video::{build_video_header, parse_video_header};
    use idis::session::VideoSettingsPatch;
    use idis::transport::FrameWriter;
    use std::io::{Cursor, Write};

    // 1) IPPP fMP4 muxer: IDR produces init + keyframe chunk, subsequent P-frame produces non-keyframe chunk
    let mut muxer = Fmp4Muxer::new(30);
    let c1 = muxer
        .mux_frame(1280, 720, SYNTHETIC_H264_ANNEX_B)
        .expect("IDR must mux cleanly");
    assert!(c1.init_segment.is_some());
    assert!(c1.is_keyframe);
    // Synthetic P-frame (NAL type 1 = non-IDR slice)
    let p_frame: &[u8] = &[0x00, 0x00, 0x00, 0x01, 0x41, 0x9a, 0x24, 0x6c, 0x41, 0x00];
    let c2 = muxer
        .mux_frame(1280, 720, p_frame)
        .expect("P-frame after IDR must mux cleanly");
    assert!(c2.init_segment.is_none());
    assert!(!c2.is_keyframe);
    assert!(!c2.media_segment.is_empty());

    // 2) Short-write-safe vectored canal framing with stack video header matches parse_video_header
    struct ShortWriter {
        max_chunk: usize,
        out: Vec<u8>,
    }
    impl Write for ShortWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.max_chunk);
            self.out.extend_from_slice(&buf[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (hdr, hdr_len) = build_video_header(1280, 720, 5120, COMPRESSION_H264, 4);
    let mut sw = ShortWriter {
        max_chunk: 3,
        out: Vec::new(),
    };
    write_canal_parts(&mut sw, &[&hdr[..hdr_len], p_frame]).unwrap();
    let mut cursor = Cursor::new(sw.out);
    let block = read_canal_block(&mut cursor).unwrap().unwrap();
    let parsed = parse_video_header(&block).unwrap();
    assert_eq!((parsed.width, parsed.height, parsed.compression), (1280, 720, COMPRESSION_H264));
    assert_eq!(&block[parsed.payload_offset..], p_frame);

    // 3) Debug JSON sanitizer redacts sensitive key names (token/cookie/fingerprint/mac/uid/name/secret)
    let dirty = serde_json::json!({
        "admin_token": "tok_secret_123",
        "fingerprint": "fp:020000000001a1b2c3d4e5f6",
        "uid": "00000000-0000-4000-8000-000000000001",
        "name": "Alice iPad",
        "safe_fps": 30
    });
    let clean = sanitize_json_value(dirty);
    let dumped = clean.to_string();
    assert!(!dumped.contains("tok_secret_123"), "token leaked: {dumped}");
    assert!(!dumped.contains("fp:020000"), "fingerprint leaked: {dumped}");
    assert!(!dumped.contains("00000000-0000-4000"), "uid leaked: {dumped}");
    assert!(!dumped.contains("Alice iPad"), "device name leaked: {dumped}");
    assert_eq!(clean["safe_fps"], 30);

    // 4) Data channel attachment strictly rejects unauthorized sessions and mismatched session_ids
    struct DummyWriter;
    impl FrameWriter for DummyWriter {
        fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
        fn close(&self) {}
    }
    let mut cfg = test_config();
    cfg.auto_accept = false;
    cfg.no_confirm = true;
    let reg = SessionRegistry::new(cfg, Arc::new(MockBackend::new()));
    let sid = reg
        .register_telemetry("10.0.0.50".to_string(), Arc::new(DummyWriter), 56846, false)
        .unwrap();
    assert!(
        reg.attach_data_channel_checked("10.0.0.50", Some(sid), Arc::new(DummyWriter))
            .is_err(),
        "data channel must be rejected before authorization"
    );
    let hs = make_handshake_packet(1024, 768, "4.0");
    let pkt = MessagePacket::decode(&hs).unwrap();
    let parsed_hs = idis::protocol::messages::ClientHandshake::from_archived(&pkt.param).unwrap();
    let expected_fp = idis::trust::compute_device_fingerprint(&parsed_hs);
    reg.trust_device_and_save(&expected_fp, &parsed_hs.uid, &parsed_hs.name, &parsed_hs.model)
        .unwrap();
    reg.handle_telemetry_bytes_for_session("10.0.0.50", Some(sid), &hs)
        .unwrap();
    assert!(reg.is_authorized("10.0.0.50"));
    assert!(
        reg.attach_data_channel_checked("10.0.0.50", Some(sid + 999), Arc::new(DummyWriter))
            .is_err(),
        "mismatched session_id must be rejected"
    );
    assert!(
        reg.attach_data_channel_checked("10.0.0.50", Some(sid), Arc::new(DummyWriter))
            .is_ok(),
        "authorized session with matching session_id must attach cleanly"
    );
    reg.close_all();

    // 5) Reversible low_power + update_video_settings does not leak CLI overrides into persisted_baseline
    let tmp_cfg = std::env::temp_dir().join(format!("idis_iter3_cfg_{}.yaml", std::process::id()));
    let _ = std::fs::remove_file(&tmp_cfg);
    let mut base_yaml = idis::user_config::UserConfigFile {
        max_web_viewers: 4,
        p2p_relay_enabled: true,
        ..Default::default()
    };
    base_yaml.ipad.fps = 30;
    base_yaml.ipad.bitrate_mbps = 16;
    base_yaml.ipad.hidpi = 2;
    idis::user_config::save_yaml_file(&tmp_cfg, &base_yaml).unwrap();

    let mut cfg3 = test_config();
    cfg3.config_file = Some(tmp_cfg.display().to_string());
    cfg3.fps = 60; // temporary CLI override
    let reg3 = SessionRegistry::new(cfg3, Arc::new(MockBackend::new()));
    assert_eq!(reg3.video_settings().fps, 60);
    // Patching an unrelated field (integer_scale) must NOT leak CLI fps=60 into persisted baseline!
    reg3.update_video_settings(VideoSettingsPatch {
        integer_scale: Some(true),
        ..Default::default()
    })
    .unwrap();
    let exported = reg3.export_persisted_config();
    assert_eq!(exported.ipad.fps, 30, "CLI override fps=60 must not leak into persisted baseline");
    assert!(exported.ipad.integer_scale);

    // Reversible low_power toggle: true -> false restores max_web_viewers/p2p/hidpi/fps
    reg3.set_low_power(true);
    assert!(reg3.is_low_power());
    assert_eq!(reg3.max_web_viewers(), 0);
    assert!(!reg3.is_p2p_relay_enabled());
    assert_eq!(reg3.video_settings().fps, 15);
    assert_eq!(reg3.video_settings().bitrate_mbps, 4);

    reg3.set_low_power(false);
    assert!(!reg3.is_low_power());
    assert_eq!(reg3.max_web_viewers(), 4);
    assert!(reg3.is_p2p_relay_enabled());
    assert_eq!(reg3.video_settings().hidpi, 2);
    assert_eq!(reg3.video_settings().fps, 60);
    let _ = std::fs::remove_file(&tmp_cfg);
}

#[test]
fn iteration4_atomic_frameslot_seed_if_empty_corrupt_raw_yaml_and_debug_bundle() {
    use idis::platform::{latest_frame_channel, EncodedFrame};
    use idis::web::{start_web_server, LogBuffer, SharedWebMuxer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_json(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
            b.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, body_out.to_string())
    }

    // 1) FrameSlot atomic (seq, frame, overwritten) return under single lock
    let (tx, rx) = latest_frame_channel();
    let mk = |_seq: u64, kf: bool| {
        Arc::new(EncodedFrame {
            width: 1280,
            height: 720,
            bytes_per_row: 5120,
            annex_b: SYNTHETIC_H264_ANNEX_B.to_vec(),
            is_keyframe: kf,
        })
    };
    assert!(tx.send_latest_shared(1, mk(1, true)));
    assert!(tx.send_latest_shared(2, mk(2, false)));
    assert!(tx.send_latest_shared(3, mk(3, false)));
    let (seq, _f, ov) = rx.recv_timeout_shared(Duration::from_millis(50)).unwrap();
    assert_eq!(seq, 3);
    assert_eq!(ov, 2, "must atomically report 2 overwritten frames");
    assert!(tx.send_latest_shared(4, mk(4, true)));
    let (seq2, _f2, ov2) = rx.recv_timeout_shared(Duration::from_millis(50)).unwrap();
    assert_eq!(seq2, 4);
    assert_eq!(ov2, 0);

    // 2) SharedWebMuxer::seed_if_empty never clobbers live seq/packet
    let mux = SharedWebMuxer::new();
    let f_idr = EncodedFrame {
        width: 1280,
        height: 720,
        bytes_per_row: 5120,
        annex_b: SYNTHETIC_H264_ANNEX_B.to_vec(),
        is_keyframe: true,
    };
    let seeded = mux.seed_if_empty("ipad", 1, 30, &f_idr).unwrap();
    assert_eq!(seeded.seq, 0);
    let live = mux.mux_or_get(10, "ipad", 1, 30, &f_idr).unwrap();
    assert_eq!(live.seq, 10);
    let seeded_again = mux.seed_if_empty("ipad", 1, 30, &f_idr).unwrap();
    assert_eq!(
        seeded_again.seq, 10,
        "seed_if_empty must return existing live IDR without resetting seq"
    );

    // 3) Corrupt YAML returns raw_disk_yaml + parse_error; /api/admin/debug & /api/admin/debug/bundle work
    let tmp_cfg = std::env::temp_dir().join(format!("idis_iter4_corrupt_{}.yaml", std::process::id()));
    let broken = "trusted_devices:\n  - mac: [broken_yaml\n";
    std::fs::write(&tmp_cfg, broken).unwrap();
    let mut cfg = test_config();
    cfg.config_file = Some(tmp_cfg.display().to_string());
    let reg = Arc::new(SessionRegistry::new(cfg, Arc::new(MockBackend::new())));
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

    let (code, body) = http_json(web.addr, "GET", "/api/admin/config", None);
    assert_eq!(code, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["config_corrupt"], true);
    assert_eq!(v["raw_disk_yaml"], broken);
    assert!(
        v["parse_error"].as_str().is_some_and(|s| !s.is_empty()),
        "parse_error must be populated on corrupt YAML: {body}"
    );

    let (code, body) = http_json(
        web.addr,
        "POST",
        "/api/admin/debug",
        Some(r#"{"enabled":true}"#),
    );
    assert_eq!(code, 200, "POST /api/admin/debug failed: {body}");
    let (code, body) = http_json(web.addr, "GET", "/api/admin/debug/bundle", None);
    assert_eq!(code, 200, "GET /api/admin/debug/bundle failed: {body}");
    let bundle: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(bundle["schema_version"], 1);
    assert_eq!(bundle["config_corrupt"], true);
    assert!(bundle["capabilities"]["virtual_display"].is_boolean());
    assert!(bundle["recent_trace_events"].is_array());
    let (code, _) = http_json(
        web.addr,
        "POST",
        "/api/admin/debug",
        Some(r#"{"enabled":false}"#),
    );
    assert_eq!(code, 200);

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_file(&tmp_cfg);
}

#[test]
fn web_approval_main_screen_dynamic_cursor_and_unfocused_half_fps() {
    use idis::config::WebScreenMode;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookies: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Chrome/130.0.0.0 Safari/537.36\r\nConnection: close\r\n"
        );
        if let Some(c) = cookies {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if let Some(b) = body {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
                b.len()
            ));
        } else {
            req.push_str("\r\n");
        }
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let mut lines = head.lines();
        let status = lines
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        let set_cookies = lines
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .collect();
        (status, set_cookies, body_out.to_string())
    }

    fn ws_connect(addr: SocketAddr, cookie_hdr: &str) -> Result<TcpStream, (u16, String)> {
        let mut ws = TcpStream::connect(addr).unwrap();
        ws.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET /ws/stream HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Origin: http://{addr}\r\n\
             User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Chrome/130.0.0.0 Safari/537.36\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Cookie: {cookie_hdr}\r\n\r\n"
        );
        ws.write_all(req.as_bytes()).unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut b).unwrap();
            head.push(b[0]);
        }
        let hdr = String::from_utf8_lossy(&head).to_string();
        if hdr.contains("101 Switching Protocols") {
            Ok(ws)
        } else {
            let status = hdr
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            let mut rest = Vec::new();
            let _ = ws.read_to_end(&mut rest);
            Err((status, String::from_utf8_lossy(&rest).to_string()))
        }
    }

    let tmp_cfg = std::env::temp_dir().join(format!(
        "idis_e2e_4feat_{}.yaml",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp_cfg);

    let mock = Arc::new(MockBackend::new());
    mock.live_abr_quality.store(true, Ordering::Release);
    let mut cfg = test_config();
    cfg.config_file = Some(tmp_cfg.display().to_string());
    cfg.max_extended_screens = 1;
    cfg.max_web_viewers = 4;
    cfg.web_require_approval = true;
    let wifi_cfg = cfg.clone();
    let registry = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("admin-sec-4feat".to_string()),
        Some("view-sec-4feat".to_string()),
        registry.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let addr = web.addr;
    let vaddr = std::net::SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));

    // Login as admin
    let (code, acookies, _) = http_req(
        addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(addr, "admin-sec-4feat").as_str()),
    );
    assert_eq!(code, 200);
    let admin_cookie = acookies
        .into_iter()
        .find(|c| c.starts_with("idis_admin="))
        .unwrap();

    // --- F1: Web Viewer Approval (AllowOnce + AllowAndTrust + Revoke Kick) ---
    let (code, vcookies1, _) = http_req(
        vaddr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"view-sec-4feat"}"#),
    );
    assert_eq!(code, 200);
    let v1_cookie_hdr = vcookies1.join("; ");
    assert!(
        vcookies1.iter().any(|c| c.starts_with("idis_vid=")),
        "viewer login must mint persistent idisplay_vid cookie"
    );

    // Unapproved viewer is blocked at /ws/stream with 403 approval_required
    let err = ws_connect(vaddr, &v1_cookie_hdr).expect_err("unapproved viewer must be blocked");
    assert_eq!(err.0, 403);
    assert!(
        err.1.contains("\"approval_required\":true"),
        "expected approval_required=true, got {}",
        err.1
    );

    // Viewer 1 requests approval; Admin approves AllowOnce
    let v1_hdr_clone = v1_cookie_hdr.clone();
    let req_handle = thread::spawn(move || {
        http_req(vaddr, "POST", "/api/view/request-approval", Some(&v1_hdr_clone), Some("{}"))
    });
    let pending_id = {
        let mut found = None;
        for _ in 0..40 {
            let (_, _, st) = http_req(addr, "GET", "/api/admin/state", Some(&admin_cookie), None);
            let v: serde_json::Value = serde_json::from_str(&st).unwrap();
            if let Some(arr) = v["pending_approvals"].as_array() {
                if let Some(item) = arr.iter().find(|p| p["is_web"] == true) {
                    found = item["id"].as_u64();
                    break;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        found.expect("web viewer pending approval must appear in admin state")
    };
    let (code, _, _) = http_req(
        addr,
        "POST",
        "/api/admin/pending/decide",
        Some(&admin_cookie),
        Some(&format!(r#"{{"id":{pending_id},"decision":"allow_once"}}"#)),
    );
    assert_eq!(code, 200);
    let (code, _, body) = req_handle.join().unwrap();
    assert_eq!(code, 200, "allow_once response failed: {body}");
    let dec: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(dec["approved"], true);
    assert_eq!(dec["decision"], "allow_once");
    assert!(
        registry.trust_store().list().is_empty(),
        "allow_once must NOT persist viewer to TrustStore"
    );

    // Viewer 1 can now connect to /ws/stream
    let ws1 = ws_connect(vaddr, &v1_cookie_hdr).expect("allow_once viewer must connect");
    drop(ws1);

    // Viewer 2 requests approval; Admin approves AllowAndTrust
    let (code, vcookies2, _) = http_req(
        vaddr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"view-sec-4feat"}"#),
    );
    assert_eq!(code, 200);
    let v2_cookie_hdr = vcookies2.join("; ");
    let v2_hdr_clone = v2_cookie_hdr.clone();
    let req2 = thread::spawn(move || {
        http_req(vaddr, "POST", "/api/view/request-approval", Some(&v2_hdr_clone), Some("{}"))
    });
    let pending_id2 = {
        let mut found = None;
        for _ in 0..40 {
            let (_, _, st) = http_req(addr, "GET", "/api/admin/state", Some(&admin_cookie), None);
            let v: serde_json::Value = serde_json::from_str(&st).unwrap();
            if let Some(arr) = v["pending_approvals"].as_array() {
                if let Some(item) = arr.iter().find(|p| p["is_web"] == true) {
                    found = item["id"].as_u64();
                    break;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        found.expect("viewer 2 pending approval must appear")
    };
    let (code, _, _) = http_req(
        addr,
        "POST",
        "/api/admin/pending/decide",
        Some(&admin_cookie),
        Some(&format!(r#"{{"id":{pending_id2},"decision":"allow_and_trust"}}"#)),
    );
    assert_eq!(code, 200);
    let (code, _, body2) = req2.join().unwrap();
    assert_eq!(code, 200, "allow_and_trust failed: {body2}");
    let dec2: serde_json::Value = serde_json::from_str(&body2).unwrap();
    let v2_fp = dec2["fingerprint"].as_str().unwrap().to_string();
    assert!(v2_fp.starts_with("fp:"));
    assert!(
        registry.trust_store().is_trusted(Some(&v2_fp)),
        "allow_and_trust must persist web viewer fingerprint to TrustStore"
    );

    // --- F2: Web Watch Host Primary Display (web_screen_mode: "main") ---
    mock.recorded_capture_modes.lock().unwrap().clear();
    let (code, _, body) = http_req(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"web_screen_mode":"main"}"#),
    );
    assert_eq!(code, 200, "switching to main screen mode failed: {body}");
    assert_eq!(registry.web_screen_mode(), WebScreenMode::Main);

    let mut ws2 = ws_connect(vaddr, &v2_cookie_hdr).expect("trusted viewer 2 must connect");
    let (_, _, st_main) = http_req(addr, "GET", "/api/admin/state", Some(&admin_cookie), None);
    let st_v: serde_json::Value = serde_json::from_str(&st_main).unwrap();
    assert_eq!(st_v["web_screen"]["mode"], "main");
    assert_eq!(st_v["web_screen"]["source"], "main");
    assert_eq!(
        st_v["settings"]["active_extended_screens"], 0,
        "watching host primary display must NOT consume an extended screen slot"
    );
    assert!(
        mock.recorded_capture_modes
            .lock()
            .unwrap()
            .contains(&CaptureMode::Main),
        "MockBackend must receive CaptureMode::Main"
    );

    // Revoking Viewer 2's fingerprint kicks active WebSocket and blocks reconnect
    let (code, _, _) = http_req(
        addr,
        "POST",
        "/api/admin/trusted/revoke",
        Some(&admin_cookie),
        Some(&format!(r#"{{"fingerprint":"{v2_fp}"}}"#)),
    );
    assert_eq!(code, 200);
    // Drain ws2 until EOF/close
    ws2.set_read_timeout(Some(Duration::from_millis(800))).unwrap();
    let mut drain = [0u8; 256];
    let mut closed = false;
    for _ in 0..20 {
        match ws2.read(&mut drain) {
            Ok(0) => {
                closed = true;
                break;
            }
            Ok(_) => continue,
            Err(_) => {
                closed = true;
                break;
            }
        }
    }
    assert!(closed, "revoking trusted web viewer must close active WS stream");
    let err2 = ws_connect(vaddr, &v2_cookie_hdr).expect_err("revoked viewer must be blocked");
    assert_eq!(err2.0, 403);

    // --- F3 & F4: Dynamic Client Cursor Toggle + Unfocused Half-FPS on Active iPad ---
    let mut wifi = start_wifi_server(wifi_cfg, mock.clone(), registry.clone(), stop.clone()).unwrap();
    let mut tel = TcpStream::connect(wifi.telemetry_addr).unwrap();
    tel.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    write_canal_block(&mut tel, &make_handshake_packet(1024, 768, "5")).unwrap();
    let _hs_reply = read_canal_block(&mut tel).unwrap().unwrap();
    let _port_reply = read_canal_block(&mut tel).unwrap().unwrap();
    let mut data = TcpStream::connect(wifi.data_addr).unwrap();
    data.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    // Wait until MockBackend captures start and video frames flow
    let first_video = read_canal_block(&mut data).unwrap().unwrap();
    assert!(!first_video.is_empty());

    // F3a: iPad Extend mode owns a virtual display -> always server-rendered cursor (never hidden).
    mock.recorded_show_cursor.lock().unwrap().clear();
    let (code, _, _) = http_req(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"client_cursor":true}"#),
    );
    assert_eq!(code, 200);
    let (code, _, _) = http_req(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"client_cursor":false}"#),
    );
    assert_eq!(code, 200);
    assert!(
        mock.recorded_show_cursor.lock().unwrap().is_empty(),
        "iPad virtual extended display must keep host cursor composited regardless of client_cursor"
    );

    // F3b: Switch iPad to mirror the physical main display -> client_cursor live-toggles show_cursor.
    let (code, _, _) = http_req(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"ipad_screen_mode":"main"}"#),
    );
    assert_eq!(code, 200);
    mock.recorded_show_cursor.lock().unwrap().clear();
    let (code, _, _) = http_req(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"client_cursor":true}"#),
    );
    assert_eq!(code, 200);
    let (code, _, _) = http_req(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"client_cursor":false}"#),
    );
    assert_eq!(code, 200);
    assert_eq!(
        *mock.recorded_show_cursor.lock().unwrap(),
        vec![false, true],
        "toggling client_cursor must live-toggle OS cursor visibility on physical mirror capture"
    );

    // F4: Enable half_fps_when_unfocused, move cursor off iPad for >1.5s, verify FPS halves to 15, then restores to 30
    mock.recorded_quality_updates.lock().unwrap().clear();
    let (code, _, _) = http_req(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"half_fps_when_unfocused":true}"#),
    );
    assert_eq!(code, 200);

    // Keep draining data frames in background so data channel never stalls while focus check runs
    let stop_drain = Arc::new(AtomicBool::new(false));
    let stop_drain_c = stop_drain.clone();
    let drain_thread = thread::spawn(move || {
        data.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        while !stop_drain_c.load(Ordering::Acquire) {
            let _ = read_canal_block(&mut data);
        }
    });

    mock.cursor_visible.store(false, Ordering::Release);
    let mut saw_halved = false;
    for _ in 0..30 {
        if mock
            .recorded_quality_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(fps, _, _)| *fps == 15)
        {
            saw_halved = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        saw_halved,
        "unfocused iPad must halve FPS from 30 to 15 after 1.5s grace; updates={:?}",
        *mock.recorded_quality_updates.lock().unwrap()
    );
    let (_, _, st_half) = http_req(addr, "GET", "/api/admin/state", Some(&admin_cookie), None);
    let st_half_v: serde_json::Value = serde_json::from_str(&st_half).unwrap();
    assert_eq!(
        st_half_v["sessions"][0]["abr"]["unfocused_fps_halved"], true,
        "admin state must report unfocused_fps_halved=true"
    );

    // Move cursor back onto iPad -> instant recovery to 30 FPS
    mock.recorded_quality_updates.lock().unwrap().clear();
    mock.cursor_visible.store(true, Ordering::Release);
    let mut saw_restored = false;
    for _ in 0..15 {
        if mock
            .recorded_quality_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(fps, _, _)| *fps == 30)
        {
            saw_restored = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        saw_restored,
        "returning cursor to iPad must immediately restore 30 FPS; updates={:?}",
        *mock.recorded_quality_updates.lock().unwrap()
    );

    stop_drain.store(true, Ordering::Release);
    let _ = drain_thread.join();
    drop(tel);
    stop.store(true, Ordering::SeqCst);
    registry.close_all();
    wifi.stop();
    web.stop();
    let _ = std::fs::remove_file(&tmp_cfg);
}

#[test]
fn iter1_ippp_dpb_multi_ipad_abr_focus_and_cursor_e2e() {
    use idis::platform::mock::SYNTHETIC_H264_P_FRAME;
    use idis::platform::EncodedFrame;
    use idis::protocol::video::parse_video_header;
    use std::net::UdpSocket;

    let mock = Arc::new(MockBackend::new());
    mock.manual_frame_mode.store(true, Ordering::Release);
    mock.live_abr_quality.store(true, Ordering::Release);
    *mock.cursor_png.lock().unwrap() = Some(vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4]);

    let mut cfg = test_config();
    cfg.max_extended_screens = 2;
    cfg.max_web_viewers = 4;
    let wifi_cfg = cfg.clone();
    let registry = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut wifi = start_wifi_server(wifi_cfg, mock.clone(), registry.clone(), stop.clone()).unwrap();

    // Bind a loopback UDP socket to test real 9-byte UDP cursor delivery + hide packet on toggle OFF!
    let udp_recv = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_recv
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let udp_port = udp_recv.local_addr().unwrap().port();

    // Connect iPad #1 with telemetry cursor + UDP cursor enabled
    let mut tel1 = TcpStream::connect(wifi.telemetry_addr).unwrap();
    tel1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut hs1 = BTreeMap::new();
    hs1.insert("uid".to_string(), ArchivedValue::String("ipad-1-uid".to_string()));
    hs1.insert("name".to_string(), ArchivedValue::String("iPad One".to_string()));
    hs1.insert("model".to_string(), ArchivedValue::String("iPad Air".to_string()));
    hs1.insert("screenWidth".to_string(), ArchivedValue::Int(1024));
    hs1.insert("screenHeight".to_string(), ArchivedValue::Int(768));
    hs1.insert("clientOrientationKey".to_string(), ArchivedValue::Int(1));
    hs1.insert("clientDataProtocolVersionKey".to_string(), ArchivedValue::String("5".to_string()));
    hs1.insert("udpPort".to_string(), ArchivedValue::Int(udp_port as i64));
    hs1.insert("MSMClientTelemetryCursorSupportedKey".to_string(), ArchivedValue::Bool(true));
    let pkt1 = MessagePacket::new_send("Handshake", ArchivedValue::Dict(hs1));
    write_canal_block(&mut tel1, &pkt1.encode().unwrap()).unwrap();
    let _ = read_canal_block(&mut tel1).unwrap().unwrap(); // AccessConfirmed
    let _ = read_canal_block(&mut tel1).unwrap().unwrap(); // VideoServiceAccessibleOnPort

    let mut data1 = TcpStream::connect(wifi.data_addr).unwrap();
    data1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    // Wait for iPad #1's capture to register on the session BEFORE subscribing FollowIpad Web viewer
    // (avoids transient standalone capture creation at frame_senders[1] under CPU load; Iter-7 P2-B2).
    for _ in 0..80 {
        if registry.list_sessions().iter().any(|s| s.streaming) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let ipad1_cap_idx = mock.frame_senders.lock().unwrap().len() - 1;

    // Subscribe a FollowIpad Web viewer directly to verify IPPP + Multi-iPad non-interleaving
    let web_sub = registry
        .subscribe_web_stream("127.0.0.1:55555".to_string(), None)
        .unwrap();

    // 1) Cursor thread starts OFF: zero cursor polling + initial ChangeCursorVisible(false)
    thread::sleep(Duration::from_millis(120));
    assert_eq!(
        mock.query_cursor_calls.load(Ordering::Acquire),
        0,
        "cursor_thread must do ZERO cursor polling while client_cursor=false"
    );
    let init_cur = read_canal_block(&mut tel1).unwrap().unwrap();
    let init_cur_pkt = MessagePacket::decode(&init_cur).unwrap();
    assert_eq!(init_cur_pkt.name_method, "ChangeCursorVisible");

    // 2) IPPP DPB Gate (GAP-B1): P-frame BEFORE first IDR is dropped; IDR passes; P after IDR passes!
    let make_frame = |w: u32, h: u32, is_idr: bool| EncodedFrame {
        width: w,
        height: h,
        bytes_per_row: w * 4,
        annex_b: if is_idr {
            SYNTHETIC_H264_ANNEX_B.to_vec()
        } else {
            SYNTHETIC_H264_P_FRAME.to_vec()
        },
        is_keyframe: is_idr,
    };
    mock.push_frame_to(ipad1_cap_idx, make_frame(1024, 768, false)); // Dropped!
    thread::sleep(Duration::from_millis(30));
    mock.push_frame_to(ipad1_cap_idx, make_frame(1024, 768, true)); // IDR passes!
    let f1 = read_canal_block(&mut data1).unwrap().unwrap();
    let h1 = parse_video_header(&f1).unwrap();
    assert_eq!(&f1[h1.payload_offset..], SYNTHETIC_H264_ANNEX_B);
    let wf1 = web_sub.rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(wf1.is_keyframe);
    assert_eq!(wf1.width, 1024);

    // Ack frame so flow control allows P-frame cleanly
    let ack = MessagePacket::new_send("FrameReceived", ArchivedValue::Null);
    write_canal_block(&mut tel1, &ack.encode().unwrap()).unwrap();
    thread::sleep(Duration::from_millis(20));
    mock.push_frame_to(ipad1_cap_idx, make_frame(1024, 768, false));
    let f2 = read_canal_block(&mut data1).unwrap().unwrap();
    let h2 = parse_video_header(&f2).unwrap();
    assert_eq!(&f2[h2.payload_offset..], SYNTHETIC_H264_P_FRAME);
    let wf2 = web_sub.rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(!wf2.is_keyframe);

    // 3) StopStream / StartStream (GAP-A4) + FollowIpad shared capture pause matrix
    mock.recorded_pauses.lock().unwrap().clear();
    let stop_pkt = MessagePacket::new_send("StopStream", ArchivedValue::Null);
    write_canal_block(&mut tel1, &stop_pkt.encode().unwrap()).unwrap();
    thread::sleep(Duration::from_millis(60));
    registry.set_web_viewer_visible(web_sub.id, false);
    thread::sleep(Duration::from_millis(60));
    assert!(
        mock.recorded_pauses.lock().unwrap().contains(&true),
        "StopStream + hidden FollowIpad Web viewer must pause capture"
    );
    registry.set_web_viewer_visible(web_sub.id, true);
    let start_pkt = MessagePacket::new_send("StartStream", ArchivedValue::Null);
    write_canal_block(&mut tel1, &start_pkt.encode().unwrap()).unwrap();
    thread::sleep(Duration::from_millis(60));
    assert!(
        mock.recorded_pauses.lock().unwrap().last() == Some(&false),
        "StartStream must resume capture"
    );

    // 4) Dynamic client_cursor ON -> UDP packet + PNG -> OFF -> UDP hide packet (BUG-B6)!
    registry.set_client_cursor(true);
    let mut udp_buf = [0u8; 32];
    let (n, _) = udp_recv
        .recv_from(&mut udp_buf)
        .expect("UDP cursor packet must arrive when client_cursor=true");
    assert_eq!(n, 9);
    assert_eq!(udp_buf[8], 0, "UDP cursor byte[8]==0 means visible");
    assert!(mock.query_cursor_calls.load(Ordering::Acquire) > 0);

    registry.set_client_cursor(false);
    let mut saw_udp_hide = false;
    for _ in 0..20 {
        match udp_recv.recv_from(&mut udp_buf) {
            Ok((9, _)) if udp_buf[8] == 1 => {
                saw_udp_hide = true;
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    assert!(
        saw_udp_hide,
        "BUG-B6 regression: toggling client_cursor=false must send UDP hide packet (byte[8]=1)"
    );

    // 5) Focus-FPS fault-injection retry (BUG-B4): fail update_stream_quality once, then recover!
    mock.fail_quality_updates.store(true, Ordering::Release);
    mock.recorded_quality_updates.lock().unwrap().clear();
    let _ = registry.update_video_settings(idis::session::VideoSettingsPatch {
        half_fps_when_unfocused: Some(true),
        ..Default::default()
    });
    mock.cursor_visible.store(false, Ordering::Release);
    thread::sleep(Duration::from_millis(1800));
    assert!(mock.recorded_quality_updates.lock().unwrap().is_empty());
    mock.fail_quality_updates.store(false, Ordering::Release);
    let mut retried_ok = false;
    for _ in 0..15 {
        if mock
            .recorded_quality_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(fps, _, _)| *fps == 15)
        {
            retried_ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }
    assert!(
        retried_ok,
        "BUG-B4 regression: focus-FPS update must retry after transient update_stream_quality error"
    );

    // 6) ResolutionChange (BUG-A4) updates resize
    let mut rc = BTreeMap::new();
    rc.insert("screenWidth".to_string(), ArchivedValue::Int(2048));
    rc.insert("screenHeight".to_string(), ArchivedValue::Int(1536));
    let rc_pkt = MessagePacket::new_send("ResolutionChange", ArchivedValue::Dict(rc));
    write_canal_block(&mut tel1, &rc_pkt.encode().unwrap()).unwrap();
    let mut saw_resize = false;
    for _ in 0..20 {
        if mock.recorded_resizes.lock().unwrap().contains(&(2048, 1536)) {
            saw_resize = true;
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert!(saw_resize, "ResolutionChange must resize capture to 2048x1536");

    // 7) BUG-B3 regression: 2nd iPad connects concurrently in FollowIpad mode -> Web viewer
    //    must ONLY receive frames from iPad #1 (no interleaving!), then fail over when iPad #1 closes!
    let usb_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let usb_addr = usb_listener.local_addr().unwrap();
    let reg_u = registry.clone();
    let usb_srv = thread::spawn(move || {
        let (srv_stream, _) = usb_listener.accept().unwrap();
        let _ = serve_peertalk_stream(UsbmuxStream::Tcp(srv_stream), "usb:2".to_string(), reg_u);
    });
    let mut usb_cli = TcpStream::connect(usb_addr).unwrap();
    usb_cli.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write_pt_frame(
        &mut usb_cli,
        PT_FRAME_TYPE_TELEMETRY,
        1,
        &make_handshake_packet_custom("ipad-2-usb-uid", "iPad Two", 1280, 960, "5"),
    )
    .unwrap();
    let _ = read_pt_frame(&mut usb_cli).unwrap().unwrap(); // AccessConfirmed
    let _ = read_pt_frame(&mut usb_cli).unwrap().unwrap(); // VideoServiceAccessibleOnPort
    let ping_start = MessagePacket::new_request(
        "Ping",
        ArchivedValue::String("START".to_string()),
        5.0,
    );
    write_pt_frame(
        &mut usb_cli,
        PT_FRAME_TYPE_TELEMETRY,
        2,
        &ping_start.encode().unwrap(),
    )
    .unwrap();
    for _ in 0..80 {
        if registry
            .list_sessions()
            .iter()
            .filter(|s| s.streaming)
            .count()
            >= 2
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        registry
            .list_sessions()
            .iter()
            .filter(|s| s.streaming)
            .count()
            >= 2
    );
    let ipad2_cap_idx = mock.frame_senders.lock().unwrap().len() - 1;
    while web_sub.rx.recv_timeout(Duration::from_millis(20)).is_ok() {}
    mock.push_frame_to(ipad2_cap_idx, make_frame(1280, 960, true));
    assert!(
        web_sub.rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "BUG-B3 regression: secondary iPad #2 must NOT interleave frames into FollowIpad Web viewer"
    );
    drop(data1);
    drop(tel1);
    registry.close_session("127.0.0.1");
    thread::sleep(Duration::from_millis(80));
    mock.push_frame_to(ipad2_cap_idx, make_frame(1280, 960, true));
    let failover_f = web_sub
        .rx
        .recv_timeout(Duration::from_secs(1))
        .expect("iPad #2 must seamlessly take over FollowIpad after iPad #1 disconnects");
    assert_eq!(failover_f.width, 1280);

    drop(web_sub);
    drop(usb_cli);
    stop.store(true, Ordering::SeqCst);
    registry.close_all();
    wifi.stop();
    let _ = usb_srv.join();
}

#[test]
fn iter1_web_security_instant_approval_kick_csrf_and_corrupt_reset() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn raw_http(addr: SocketAddr, raw_req: &str) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(raw_req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let mut lines = head.lines();
        let status = lines
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        let cookies = lines
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .collect();
        (status, cookies, body.to_string())
    }

    let tmp_cfg = std::env::temp_dir().join(format!("idis_iter1_sec_{}.yaml", std::process::id()));
    let _ = std::fs::remove_file(&tmp_cfg);
    let mut cfg = test_config();
    cfg.config_file = Some(tmp_cfg.display().to_string());
    cfg.max_web_viewers = 4;
    let reg = Arc::new(SessionRegistry::new(cfg, Arc::new(MockBackend::new())));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("admin-iter1-sec".to_string()),
        Some("view-iter1-sec".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let addr = web.addr;

    // 1) GAP-C2: Proxy header spoofing blocks loopback auto-admin; CSRF Origin / Content-Type rejected!
    let (code, acookies, _) = raw_http(
        addr,
        &raw_login_req(addr, "admin-iter1-sec"),
    );
    assert_eq!(code, 200);
    let admin_cookie = acookies
        .into_iter()
        .find(|c| c.starts_with("idis_admin="))
        .unwrap();

    let (code, _, _) = raw_http(
        addr,
        &format!(
            "POST /api/admin/settings HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    );
    assert_eq!(code, 403, "Cross-origin POST must be rejected with 403");

    let (code, _, _) = raw_http(
        addr,
        &format!(
            "POST /api/admin/settings HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    );
    assert_eq!(code, 403, "Non-JSON Content-Type POST must be rejected with 403");

    // 2) BUG-C2 regression: Toggling web_require_approval false -> true IMMEDIATELY kicks active unapproved WS (<1s)!
    let vaddr = std::net::SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));
    let (code, vcookies, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nContent-Type: application/json\r\nContent-Length: 26\r\nConnection: close\r\n\r\n{{\"token\":\"view-iter1-sec\"}}"
        ),
    );
    assert_eq!(code, 200);
    let v_cookie_hdr = vcookies.join("; ");
    let mut ws = TcpStream::connect(vaddr).unwrap();
    ws.set_read_timeout(Some(Duration::from_millis(800))).unwrap();
    let ws_req = format!(
        "GET /ws/stream HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {v_cookie_hdr}\r\n\r\n"
    );
    ws.write_all(ws_req.as_bytes()).unwrap();
    let mut hdr = Vec::new();
    let mut b = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut b).unwrap();
        hdr.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&hdr).contains("101 Switching Protocols"));

    let t_kick = std::time::Instant::now();
    let body = r#"{"web_require_approval":true}"#;
    let (code, _, _) = raw_http(
        addr,
        &format!(
            "POST /api/admin/settings HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(code, 200);
    let mut drain = [0u8; 256];
    let mut closed = false;
    for _ in 0..20 {
        match ws.read(&mut drain) {
            Ok(0) | Err(_) => {
                closed = true;
                break;
            }
            Ok(_) => continue,
        }
    }
    assert!(closed, "toggling web_require_approval=true must immediately close unapproved WS");
    assert!(
        t_kick.elapsed() < Duration::from_secs(2),
        "instant kick took too long: {:?}",
        t_kick.elapsed()
    );

    // 3) BUG-C4 regression: single IP with rotating cookies cannot occupy >1 pending approval slot
    let view_tok_cookie = vcookies
        .iter()
        .find(|c| c.starts_with("idis_view="))
        .unwrap()
        .clone();
    let vc1 = format!("{view_tok_cookie}; idis_vid=aaaaaaaaaaaaaaaa");
    let vc2 = format!("{view_tok_cookie}; idis_vid=bbbbbbbbbbbbbbbb");
    let t1 = thread::spawn(move || {
        raw_http(
            vaddr,
            &format!(
                "POST /api/view/request-approval HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nCookie: {vc1}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            ),
        )
    });
    thread::sleep(Duration::from_millis(80));
    let t2 = thread::spawn(move || {
        raw_http(
            vaddr,
            &format!(
                "POST /api/view/request-approval HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nCookie: {vc2}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            ),
        )
    });
    let (c1, _, _) = t1.join().unwrap();
    assert_eq!(c1, 403, "duplicate web approval from same IP must supersede earlier slot");
    let (_, _, st) = raw_http(
        addr,
        &format!("GET /api/admin/state HTTP/1.1\r\nHost: {addr}\r\nCookie: {admin_cookie}\r\nConnection: close\r\n\r\n"),
    );
    let st_v: serde_json::Value = serde_json::from_str(&st).unwrap();
    let arr = st_v["pending_approvals"].as_array().unwrap();
    assert_eq!(arr.len(), 1, "single IP must occupy at most 1 web pending slot");
    let pid = arr[0]["id"].as_u64().unwrap();
    let deny_body = format!(r#"{{"id":{pid},"decision":"deny"}}"#);
    let _ = raw_http(
        addr,
        &format!(
            "POST /api/admin/pending/decide HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{deny_body}",
            deny_body.len()
        ),
    );
    let (c2, _, _) = t2.join().unwrap();
    assert_eq!(c2, 403);

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_file(&tmp_cfg);

    // 4) Proxy header spoofing blocks loopback auto-admin + BUG-C3 corrupt YAML reset returns 409
    let tmp_bad = std::env::temp_dir().join(format!("idis_iter1_reset_{}.yaml", std::process::id()));
    let broken = "trusted_devices:\n  - [corrupt_yaml\n";
    std::fs::write(&tmp_bad, broken).unwrap();
    let mut cfg2 = test_config();
    cfg2.config_file = Some(tmp_bad.display().to_string());
    let reg2 = Arc::new(SessionRegistry::new(cfg2, Arc::new(MockBackend::new())));
    let stop2 = Arc::new(AtomicBool::new(false));
    let mut web2 = start_web_server(
        "127.0.0.1:0",
        None,
        None,
        reg2.clone(),
        LogBuffer::new(),
        stop2.clone(),
    )
    .unwrap();
    let (code, _, _) = raw_http(
        web2.addr,
        &format!(
            "GET /api/admin/state HTTP/1.1\r\nHost: {}\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n",
            web2.addr
        ),
    );
    assert_eq!(code, 401, "X-Forwarded-For must disable loopback auto-admin");
    let reset_body = r#"{"keep_trusted":true}"#;
    let (code, _, _) = raw_http(
        web2.addr,
        &format!(
            "POST /api/admin/config/reset HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reset_body}",
            web2.addr,
            web2.addr,
            reset_body.len()
        ),
    );
    assert_eq!(code, 409, "reset with keep_trusted=true must return 409 when disk YAML is corrupt");
    assert_eq!(
        std::fs::read_to_string(&tmp_bad).unwrap(),
        broken,
        "corrupt disk YAML must remain untouched"
    );
    stop2.store(true, Ordering::SeqCst);
    reg2.close_all();
    web2.stop();
    let _ = std::fs::remove_file(&tmp_bad);
}

static USB_WATCHER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn iter2_usbmux_watcher_lifecycle_split_frames_and_detach_race() {
    let _usb_test_guard = USB_WATCHER_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    use idis::transport::usbmux::start_usbmux_watcher;
    use plist::{Dictionary, Value};
    use std::io::{Read, Write};

    fn read_usbmux_msg(s: &mut TcpStream) -> Option<(u32, Dictionary)> {
        let mut hdr = [0u8; 16];
        if s.read_exact(&mut hdr).is_err() {
            return None;
        }
        let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let tag = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
        let mut body = vec![0u8; len.saturating_sub(16)];
        s.read_exact(&mut body).ok()?;
        let val = Value::from_reader(std::io::Cursor::new(&body)).ok()?;
        Some((tag, val.into_dictionary()?))
    }

    fn write_usbmux_msg(s: &mut TcpStream, tag: u32, dict: &Dictionary) {
        let mut xml = Vec::new();
        Value::Dictionary(dict.clone()).to_writer_xml(&mut xml).unwrap();
        let total = (16 + xml.len()) as u32;
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&total.to_le_bytes());
        hdr[4..8].copy_from_slice(&1u32.to_le_bytes());
        hdr[8..12].copy_from_slice(&8u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&tag.to_le_bytes());
        s.write_all(&hdr).unwrap();
        s.write_all(&xml).unwrap();
        s.flush().unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mux_addr = listener.local_addr().unwrap();
    let srv_stop = Arc::new(AtomicBool::new(false));
    let srv_stop_c = srv_stop.clone();
    let saw_network_connect = Arc::new(AtomicBool::new(false));
    let saw_network_c = saw_network_connect.clone();
    let saw_swapped_port = Arc::new(AtomicBool::new(false));
    let saw_swapped_c = saw_swapped_port.clone();
    let detach_trigger = Arc::new(AtomicBool::new(false));
    let detach_trigger_c = detach_trigger.clone();

    let mux_srv = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let mut listen_sock: Option<TcpStream> = None;
        let mut sent_attach = false;
        let mut sent_detach = false;
        let mut connect_count = 0usize;
        let start = std::time::Instant::now();
        while !srv_stop_c.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(10) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                if let Some((tag, dict)) = read_usbmux_msg(&mut s) {
                    let mt = dict.get("MessageType").and_then(|v| v.as_string()).unwrap_or("");
                    if mt == "Listen" {
                        let mut ok = Dictionary::new();
                        ok.insert("MessageType".into(), Value::String("Result".into()));
                        ok.insert("Number".into(), Value::Integer(0i64.into()));
                        write_usbmux_msg(&mut s, tag, &ok);
                        // First send a Network device (MUST be ignored!)
                        let mut net_props = Dictionary::new();
                        net_props.insert("ConnectionType".into(), Value::String("Network".into()));
                        let mut net_att = Dictionary::new();
                        net_att.insert("MessageType".into(), Value::String("Attached".into()));
                        net_att.insert("DeviceID".into(), Value::Integer(99i64.into()));
                        net_att.insert("Properties".into(), Value::Dictionary(net_props));
                        write_usbmux_msg(&mut s, 0, &net_att);
                        // Then send USB DeviceID=7
                        let mut usb_props = Dictionary::new();
                        usb_props.insert("ConnectionType".into(), Value::String("USB".into()));
                        let mut usb_att = Dictionary::new();
                        usb_att.insert("MessageType".into(), Value::String("Attached".into()));
                        usb_att.insert("DeviceID".into(), Value::Integer(7i64.into()));
                        usb_att.insert("Properties".into(), Value::Dictionary(usb_props));
                        write_usbmux_msg(&mut s, 0, &usb_att);
                        sent_attach = true;
                        listen_sock = Some(s);
                    } else if mt == "Connect" {
                        let dev_id = dict.get("DeviceID").and_then(|v| v.as_signed_integer()).unwrap_or(0);
                        let port_num = dict.get("PortNumber").and_then(|v| v.as_signed_integer()).unwrap_or(0);
                        if dev_id == 99 {
                            saw_network_c.store(true, Ordering::Release);
                        }
                        if port_num == i64::from(2345u16.swap_bytes()) {
                            saw_swapped_c.store(true, Ordering::Release);
                        }
                        let mut ok = Dictionary::new();
                        ok.insert("MessageType".into(), Value::String("Result".into()));
                        ok.insert("Number".into(), Value::Integer(0i64.into()));
                        write_usbmux_msg(&mut s, tag, &ok);
                        connect_count += 1;
                        let my_conn = connect_count;
                        // Serve PeerTalk client over this proxied connection!
                        let stop_inner = srv_stop_c.clone();
                        thread::spawn(move || {
                            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                            // Send handshake in split 7-byte chunks to verify split PeerTalk framing
                            let hs_payload = make_handshake_packet_custom(
                                &format!("usb-watch-{my_conn}"),
                                "USB Watcher iPad",
                                1024,
                                768,
                                "5",
                            );
                            let mut pt_buf = Vec::new();
                            write_pt_frame(&mut pt_buf, PT_FRAME_TYPE_TELEMETRY, 1, &hs_payload).unwrap();
                            for ch in pt_buf.chunks(7) {
                                let _ = s.write_all(ch);
                                thread::sleep(Duration::from_millis(2));
                            }
                            let _ = read_pt_frame(&mut s); // AccessConfirmed
                            let _ = read_pt_frame(&mut s); // VideoServiceAccessibleOnPort
                            let ping_start = MessagePacket::new_request(
                                "Ping",
                                ArchivedValue::String("START".into()),
                                5.0,
                            );
                            let _ = write_pt_frame(
                                &mut s,
                                PT_FRAME_TYPE_TELEMETRY,
                                2,
                                &ping_start.encode().unwrap(),
                            );
                            // Also send non-standard frame_type=105 touch event!
                            let touch_bytes = make_touch_event_bytes(0, 123.0, 234.0);
                            let _ = write_pt_frame(&mut s, 105, 3, &touch_bytes);
                            while !stop_inner.load(Ordering::Acquire) {
                                match read_pt_frame(&mut s) {
                                    Ok(Some(_)) => continue,
                                    _ => break,
                                }
                            }
                        });
                    }
                }
            }
            if sent_attach && !sent_detach && detach_trigger_c.load(Ordering::Acquire) {
                sent_detach = true;
                if let Some(ref mut ls) = listen_sock {
                    // Rapid Detached(7) + re-Attached(7) to verify attach_gen isolation!
                    let mut det = Dictionary::new();
                    det.insert("MessageType".into(), Value::String("Detached".into()));
                    det.insert("DeviceID".into(), Value::Integer(7i64.into()));
                    write_usbmux_msg(ls, 0, &det);
                    let mut usb_props = Dictionary::new();
                    usb_props.insert("ConnectionType".into(), Value::String("USB".into()));
                    let mut usb_att = Dictionary::new();
                    usb_att.insert("MessageType".into(), Value::String("Attached".into()));
                    usb_att.insert("DeviceID".into(), Value::Integer(7i64.into()));
                    usb_att.insert("Properties".into(), Value::Dictionary(usb_props));
                    write_usbmux_msg(ls, 0, &usb_att);
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    let mock = Arc::new(MockBackend::new());
    let mut cfg = test_config();
    cfg.no_usb = false;
    cfg.require_usb_confirm = false;
    cfg.allow_input = true;
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let global_stop = Arc::new(AtomicBool::new(false));
    let mut watcher = start_usbmux_watcher(mux_addr.to_string(), reg.clone(), global_stop.clone());

    // Wait for USB gen=1 session + frame_type=105 touch injection
    let mut saw_gen1 = false;
    for _ in 0..60 {
        if reg
            .list_sessions()
            .iter()
            .any(|s| s.key == "127.0.0.1:usb-7-1" && s.streaming)
        {
            saw_gen1 = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(saw_gen1, "usbmux watcher must connect USB DeviceID=7 gen=1");
    assert!(!saw_network_connect.load(Ordering::Acquire), "Network device must be ignored");
    assert!(saw_swapped_port.load(Ordering::Acquire), "Connect must send byte-swapped port 2345");
    let mut saw_touch = false;
    for _ in 0..40 {
        if mock.recorded_inputs.lock().unwrap().iter().any(|e| matches!(e, InputEvent::MouseDown { x, y, .. } if (*x - 123.0).abs() < 1.0 && (*y - 234.0).abs() < 1.0)) {
            saw_touch = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(saw_touch, "frame_type=105 touch event must be injected");

    // Trigger rapid Detached(7) + Attached(7) -> gen=2 must come online and survive gen=1 teardown!
    detach_trigger.store(true, Ordering::Release);
    let mut saw_gen2 = false;
    for _ in 0..60 {
        let sess = reg.list_sessions();
        if sess.iter().any(|s| s.key == "127.0.0.1:usb-7-2" && s.streaming)
            && !sess.iter().any(|s| s.key == "127.0.0.1:usb-7-1")
        {
            saw_gen2 = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(saw_gen2, "rapid detach+reattach must bring up gen=2 and tear down gen=1 cleanly");

    // Stopping watcher must NOT mutate caller's global_stop (Bug A5 fix)!
    watcher.stop();
    assert!(!global_stop.load(Ordering::Acquire), "UsbmuxWatcherHandle::stop must NOT set caller global_stop");
    srv_stop.store(true, Ordering::Release);
    reg.close_all();
    let _ = mux_srv.join();
}

#[test]
fn iter2_ws_stream_ippp_failover_mode_switch_p2p_and_security_matrix_e2e() {
    let _auth_ban_guard = AUTH_BAN_LOG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use idis::platform::mock::SYNTHETIC_H264_P_FRAME;
    use idis::platform::EncodedFrame;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn raw_http(addr: SocketAddr, req: &str) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let mut lines = head.lines();
        let status = lines
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        let cookies = lines
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .collect();
        (status, cookies, body.to_string())
    }

    fn ws_open(addr: SocketAddr, cookie: &str) -> TcpStream {
        let mut ws = TcpStream::connect(addr).unwrap();
        ws.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "GET /ws/stream HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n"
        );
        ws.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&hdr).contains("101 Switching Protocols"));
        ws
    }

    fn read_ws_frame_client(ws: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut h = [0u8; 2];
        ws.read_exact(&mut h).unwrap();
        let opcode = h[0] & 0x0F;
        let len_code = h[1] & 0x7F;
        let len = match len_code {
            126 => {
                let mut b = [0u8; 2];
                ws.read_exact(&mut b).unwrap();
                u16::from_be_bytes(b) as usize
            }
            127 => {
                let mut b = [0u8; 8];
                ws.read_exact(&mut b).unwrap();
                u64::from_be_bytes(b) as usize
            }
            n => n as usize,
        };
        let mut pay = vec![0u8; len];
        ws.read_exact(&mut pay).unwrap();
        (opcode, pay)
    }

    fn send_ws_masked_frame(ws: &mut TcpStream, opcode: u8, payload: &[u8]) {
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut out = vec![0x80 | (opcode & 0x0F)];
        if payload.len() < 126 {
            out.push(0x80 | (payload.len() as u8));
        } else {
            out.push(0x80 | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i % 4]);
        }
        ws.write_all(&out).unwrap();
    }

    let mock = Arc::new(MockBackend::new());
    mock.manual_frame_mode.store(true, Ordering::Release);
    mock.live_abr_quality.store(true, Ordering::Release);
    let mut cfg = test_config();
    cfg.max_extended_screens = 3;
    cfg.max_web_viewers = 4;
    let wifi_cfg = cfg.clone();
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut wifi = start_wifi_server(wifi_cfg, mock.clone(), reg.clone(), stop.clone()).unwrap();
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("adm-iter2-sec".to_string()),
        Some("view-iter2-sec".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let addr = web.addr;
    let vaddr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));

    // 1) GAP-C2: Security header matrix (Sec-Fetch-Site: cross-site, Origin: null, duplicate Host, /view?token= subresource guard)
    let (code, _, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    );
    assert_eq!(code, 403, "Sec-Fetch-Site: cross-site POST must be 403");
    let (code, _, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: null\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    );
    assert_eq!(code, 403, "Origin: null POST must be 403");
    let (code, _, _) = raw_http(
        addr,
        &format!("GET /api/auth/status HTTP/1.1\r\nHost: {addr}\r\nHost: evil.local\r\nConnection: close\r\n\r\n"),
    );
    assert_eq!(code, 0, "duplicate Host header must abort connection");
    let (code, sub_cookies, _) = raw_http(
        vaddr,
        &format!(
            "GET /view?token=view-iter2-sec HTTP/1.1\r\nHost: {vaddr}\r\nSec-Fetch-Mode: no-cors\r\nSec-Fetch-Dest: image\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(code, 200);
    assert!(sub_cookies.is_empty(), "subresource /view?token= must NOT mint auth cookie");

    // 2) Login as admin & 3 viewers BEFORE exercising 8-fail -> 9th 429 rate-limit & bucket isolation!
    let (code, acookies, _) = raw_http(
        addr,
        &raw_login_req(addr, "adm-iter2-sec"),
    );
    assert_eq!(code, 200);
    let admin_cookie = acookies.into_iter().find(|c| c.starts_with("idis_admin=")).unwrap();
    let mut viewer_cookies = Vec::new();
    for _ in 0..3 {
        let (cv, vc, _) = raw_http(
            vaddr,
            &format!(
                "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nContent-Type: application/json\r\nContent-Length: 26\r\nConnection: close\r\n\r\n{{\"token\":\"view-iter2-sec\"}}"
            ),
        );
        assert_eq!(cv, 200);
        viewer_cookies.push(vc.into_iter().find(|c| c.starts_with("idis_view=")).unwrap());
    }

    // 3) BUG-B2-2 + BUG-B2-3 E2E: Connect 2 same-resolution (1024x768) IPPP iPads + real /ws/stream!
    let mut tel1 = TcpStream::connect(wifi.telemetry_addr).unwrap();
    tel1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write_canal_block(&mut tel1, &make_handshake_packet_custom("fp-i1", "iPad 1", 1024, 768, "5")).unwrap();
    let _ = read_canal_block(&mut tel1).unwrap().unwrap();
    let _ = read_canal_block(&mut tel1).unwrap().unwrap();
    let mut data1 = TcpStream::connect(wifi.data_addr).unwrap();
    data1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    for _ in 0..40 {
        if !mock.frame_senders.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let ipad1_idx = 0;

    let usb_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let usb_a = usb_l.local_addr().unwrap();
    let reg_u = reg.clone();
    let usb_t = thread::spawn(move || {
        let (s, _) = usb_l.accept().unwrap();
        let _ = serve_peertalk_stream(UsbmuxStream::Tcp(s), "usb:failover2".to_string(), reg_u);
    });
    let mut usb_c = TcpStream::connect(usb_a).unwrap();
    usb_c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write_pt_frame(
        &mut usb_c,
        PT_FRAME_TYPE_TELEMETRY,
        1,
        &make_handshake_packet_custom("fp-i2", "iPad 2", 1024, 768, "5"),
    )
    .unwrap();
    let _ = read_pt_frame(&mut usb_c).unwrap().unwrap();
    let _ = read_pt_frame(&mut usb_c).unwrap().unwrap();
    write_pt_frame(
        &mut usb_c,
        PT_FRAME_TYPE_TELEMETRY,
        2,
        &MessagePacket::new_request("Ping", ArchivedValue::String("START".into()), 5.0)
            .encode()
            .unwrap(),
    )
    .unwrap();
    for _ in 0..40 {
        if mock.frame_senders.lock().unwrap().len() >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let ipad2_idx = 1;

    let make_f = |is_idr: bool| EncodedFrame {
        width: 1024,
        height: 768,
        bytes_per_row: 4096,
        annex_b: if is_idr {
            SYNTHETIC_H264_ANNEX_B.to_vec()
        } else {
            SYNTHETIC_H264_P_FRAME.to_vec()
        },
        is_keyframe: is_idr,
    };

    // Open real /ws/stream on dedicated Viewer port
    let mut ws = ws_open(vaddr, &viewer_cookies[0]);
    // Push IDR on iPad #1 -> WS receives JSON init + 0x01 ftyp + 0x02 IDR
    mock.push_frame_to(ipad1_idx, make_f(true));
    let _ = read_canal_block(&mut data1).unwrap();
    let (op1, _) = read_ws_frame_client(&mut ws);
    assert_eq!(op1, 0x1);
    let mut bin_frames = Vec::new();
    for _ in 0..8 {
        let (op, payload) = read_ws_frame_client(&mut ws);
        if op == 0x2 {
            bin_frames.push(payload);
            if bin_frames.len() == 2 {
                break;
            }
        }
    }
    assert_eq!(bin_frames.len(), 2, "expected ftyp + IDR binary frames");
    assert_eq!(bin_frames[0][0], 0x01);
    assert_eq!(bin_frames[1][0], 0x02);

    // Verify RFC 6455 Ping -> Pong control frame over live WS (skipping any interleaved video frames).
    send_ws_masked_frame(&mut ws, 0x9, b"hi-ping");
    let mut saw_pong = false;
    for _ in 0..8 {
        let (op_f, p_f) = read_ws_frame_client(&mut ws);
        if op_f == 0xA {
            assert_eq!(p_f.as_slice(), b"hi-ping");
            saw_pong = true;
            break;
        }
    }
    assert!(saw_pong, "WS server must answer RFC 6455 Ping with matching Pong");

    // BUG-B2-2 regression: Close iPad #1, immediately push P-frame on same-resolution iPad #2!
    // WS MUST NOT receive a 0x03 P-frame from iPad #2 before iPad #2 emits an IDR!
    drop(data1);
    drop(tel1);
    reg.close_session("127.0.0.1");
    thread::sleep(Duration::from_millis(40));
    mock.push_frame_to(ipad2_idx, make_f(false)); // P-frame from iPad #2 MUST be gated!
    thread::sleep(Duration::from_millis(60));
    mock.push_frame_to(ipad2_idx, make_f(true)); // IDR from iPad #2 MUST pass!
    let mut saw_idr_after_failover = false;
    for _ in 0..8 {
        let (op, pay) = read_ws_frame_client(&mut ws);
        if op == 0x2 {
            assert_ne!(
                pay[0], 0x03,
                "BUG-B2-2 regression: iPad #2 P-frame (0x03) leaked onto iPad #1 Web DPB before IDR!"
            );
            if pay[0] == 0x02 {
                saw_idr_after_failover = true;
                break;
            }
        }
    }
    assert!(saw_idr_after_failover, "iPad #2 IDR must arrive after failover");

    // 4) GAP-C5: max_web_viewers partial eviction (3 -> 1 keeps 1, closes 2) & POST /api/debug/event caps!
    let mut ws2 = ws_open(vaddr, &viewer_cookies[1]);
    let ws3 = ws_open(vaddr, &viewer_cookies[2]);
    assert_eq!(reg.active_web_viewers(), 3);
    reg.set_max_web_viewers(1);
    assert_eq!(reg.active_web_viewers(), 1, "lowering max_web_viewers 3->1 must evict 2 excess viewers");
    ws2.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    ws3.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let mut d = [0u8; 512];
    let mut ws2_closed = false;
    for _ in 0..32 {
        match ws2.read(&mut d) {
            Ok(0) | Err(_) => {
                ws2_closed = true;
                break;
            }
            Ok(_) => continue,
        }
    }
    assert!(ws2_closed, "evicted excess viewer ws2 must close promptly");

    // POST /api/debug/event: unauth -> 401; admin >4096B -> 413
    let (c_unauth, _, _) = raw_http(
        addr,
        &format!(
            "POST /api/debug/event HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    );
    assert_eq!(c_unauth, 401);
    let big_body = format!("{{\"event\":\"x\",\"pad\":\"{}\"}}", "a".repeat(4200));
    idis::debug_trace::set_debug_logging(true);
    let (c_big, _, _) = raw_http(
        addr,
        &format!(
            "POST /api/debug/event HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_body}",
            big_body.len()
        ),
    );
    idis::debug_trace::set_debug_logging(false);
    assert_eq!(c_big, 413, "oversized /api/debug/event payload must return 413 when debug enabled");

    // 5) 8 failed viewer logins -> 9th is 302 redirect to https://example.com across both listeners.
    for _ in 0..8 {
        let (c, _, _) = raw_http(
            vaddr,
            &format!(
                "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{{\"token\":\"wrong\"}}"
            ),
        );
        assert_eq!(c, 401);
    }
    let (c9, _, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nContent-Type: application/json\r\nContent-Length: 26\r\nConnection: close\r\n\r\n{{\"token\":\"view-iter2-sec\"}}"
        ),
    );
    assert_eq!(c9, 302, "9th viewer attempt must redirect banned IP with 302");
    let (c_adm, _, _) = raw_http(addr, &raw_login_req(addr, "adm-iter2-sec"));
    assert_eq!(c_adm, 302, "per-IP ban must redirect admin requests from the banned IP too");

    drop(ws);
    drop(ws2);
    drop(ws3);
    drop(usb_c);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    wifi.stop();
    web.stop();
    let _ = usb_t.join();
}

#[test]
fn iter3_ippp_dpb_stress_p2p_visibility_and_mode_switch_e2e() {
    use idis::platform::mock::SYNTHETIC_H264_P_FRAME;
    use idis::platform::EncodedFrame;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_json(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, cookies, resp_body.to_string())
    }

    fn ws_open(addr: SocketAddr, cookie: &str) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET /ws/stream HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 101"));
        s
    }

    fn ws_read(ws: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
        let mut h = [0u8; 2];
        if ws.read_exact(&mut h).is_err() {
            return None;
        }
        let op = h[0] & 0x0f;
        let mut len = (h[1] & 0x7f) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            ws.read_exact(&mut ext).ok()?;
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            ws.read_exact(&mut ext).ok()?;
            len = u64::from_be_bytes(ext) as usize;
        }
        let mut payload = vec![0u8; len];
        ws.read_exact(&mut payload).ok()?;
        Some((op, payload))
    }

    fn ws_send_text(ws: &mut TcpStream, txt: &str) {
        let payload = txt.as_bytes();
        let mask = [0x12, 0x34, 0x56, 0x78];
        let mut f = vec![0x81u8];
        if payload.len() < 126 {
            f.push(0x80 | (payload.len() as u8));
        } else {
            f.push(0x80 | 126);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        f.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            f.push(b ^ mask[i % 4]);
        }
        ws.write_all(&f).unwrap();
    }

    let mock = Arc::new(MockBackend::new());
    mock.manual_frame_mode.store(true, Ordering::Release);
    let mut cfg = test_config();
    cfg.max_web_viewers = 4;
    cfg.max_in_flight = idis::config::MaxInFlight::Fixed(1);
    let wifi_cfg = cfg.clone();
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut wifi = start_wifi_server(wifi_cfg, mock.clone(), reg.clone(), stop.clone()).unwrap();
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("adm-iter3-dpb".to_string()),
        Some("view-iter3-dpb".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let addr = web.addr;
    let vaddr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));
    let (code, ac, _) = http_json(
        addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(addr, "adm-iter3-dpb").as_str()),
    );
    assert_eq!(code, 200);
    let admin_cookie = ac.into_iter().find(|c| c.starts_with("idis_admin=")).unwrap();
    let (cv1, vc1, _) = http_json(
        vaddr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"view-iter3-dpb"}"#),
    );
    assert_eq!(cv1, 200);
    let view_cookie_1 = vc1.into_iter().find(|c| c.starts_with("idis_view=")).unwrap();
    let (cv2, vc2, _) = http_json(
        vaddr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"view-iter3-dpb"}"#),
    );
    assert_eq!(cv2, 200);
    let view_cookie_2 = vc2.into_iter().find(|c| c.starts_with("idis_view=")).unwrap();

    // Connect iPad #1 over Wi-Fi with max_in_flight=1
    let mut tel = TcpStream::connect(wifi.telemetry_addr).unwrap();
    tel.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write_canal_block(&mut tel, &make_handshake_packet_custom("dpb-u1", "DPB iPad", 1024, 768, "5")).unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let mut data = TcpStream::connect(wifi.data_addr).unwrap();
    data.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    for _ in 0..40 {
        if !mock.frame_senders.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let ipad_cap_idx = 0;

    let make_f = |is_idr: bool| EncodedFrame {
        width: 1024,
        height: 768,
        bytes_per_row: 4096,
        annex_b: if is_idr {
            SYNTHETIC_H264_ANNEX_B.to_vec()
        } else {
            SYNTHETIC_H264_P_FRAME.to_vec()
        },
        is_keyframe: is_idr,
    };

    // Open 2 live WS viewers (`ws1` root, `ws2` child) on dedicated Viewer port
    let mut ws1 = ws_open(vaddr, &view_cookie_1);
    let mut ws2 = ws_open(vaddr, &view_cookie_2);
    ws_send_text(
        &mut ws1,
        r#"{"type":"p2p_hello","supported":true,"can_relay":true,"relay_priority":3}"#,
    );
    ws_send_text(
        &mut ws2,
        r#"{"type":"p2p_hello","supported":true,"can_relay":true,"relay_priority":1}"#,
    );

    // Wait for P2P assignment on ws2 (`p2p_assign_parent`) and record assigned parent_id
    ws2.set_read_timeout(Some(Duration::from_millis(800))).unwrap();
    let mut assigned_parent_id: Option<u64> = None;
    for _ in 0..10 {
        if let Some((0x1, payload)) = ws_read(&mut ws2) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                if v.get("type").and_then(|t| t.as_str()) == Some("p2p_assign_parent") {
                    assigned_parent_id = v.get("parent_id").and_then(|p| p.as_u64());
                    break;
                }
            }
        }
    }
    let parent_id = assigned_parent_id.expect("2nd WS viewer must receive p2p_assign_parent from P2P hub");

    // 1) Push IDR #1 -> ws1 receives 0x02 IDR; iPad receives IDR #1 and sends `FrameReceived` ACK
    //    to arm FlowControl (`acked_ever = true`). Then push IDR #2 without ACKing so `in_flight == 1 == max_in_flight`!
    let ack = MessagePacket::new_send("FrameReceived", ArchivedValue::Null)
        .encode()
        .unwrap();
    mock.push_frame_to(ipad_cap_idx, make_f(true));
    let _ = read_canal_block(&mut data).unwrap().unwrap();
    write_canal_block(&mut tel, &ack).unwrap();
    thread::sleep(Duration::from_millis(30));

    let mut ws1_got_idr = false;
    ws1.set_read_timeout(Some(Duration::from_millis(800))).unwrap();
    for _ in 0..10 {
        if let Some((op, pay)) = ws_read(&mut ws1) {
            if op == 0x2 && pay.first() == Some(&0x02) {
                ws1_got_idr = true;
                break;
            }
        }
    }
    assert!(ws1_got_idr, "ws1 must receive initial IDR");

    // Push IDR #2 without ACKing -> saturates max_in_flight=1.
    // Wait for BOTH iPad (`data`) AND `ws1` to consume IDR #2 before pushing P-frame #1 so P-frame #1
    // never overwrites unread IDR #2 inside `ws1`'s 1-slot FrameSlot on coarser Windows timers!
    mock.push_frame_to(ipad_cap_idx, make_f(true));
    let _ = read_canal_block(&mut data).unwrap().unwrap();
    let mut ws1_got_idr2 = false;
    ws1.set_read_timeout(Some(Duration::from_millis(800))).unwrap();
    for _ in 0..8 {
        if let Some((op, pay)) = ws_read(&mut ws1) {
            if op == 0x2 && pay.first() == Some(&0x02) {
                ws1_got_idr2 = true;
                break;
            }
        }
    }
    assert!(ws1_got_idr2, "ws1 must receive IDR #2 before P-frame overflow burst");

    // 2) pending_queue overflow (>4 P-frames while iPad max_in_flight=1 is saturated within <120ms):
    //    - First push 1 P-frame and confirm ws1 receives it cleanly (`ws1_p_count >= 1`).
    //    - Then push 6 more P-frames 5ms apart (still <120ms even under Windows 15.6ms timer ticks)
    //      so iPad pending_queue (cap=4) overflows deterministically!
    let mut ws1_p_count = 0usize;
    mock.push_frame_to(ipad_cap_idx, make_f(false));
    ws1.set_read_timeout(Some(Duration::from_millis(800))).unwrap();
    for _ in 0..8 {
        if let Some((op, pay)) = ws_read(&mut ws1) {
            if op == 0x2 && pay.first() == Some(&0x03) {
                ws1_p_count += 1;
                break;
            }
        }
    }
    for _ in 0..6 {
        mock.push_frame_to(ipad_cap_idx, make_f(false));
        thread::sleep(Duration::from_millis(5));
    }
    ws1.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    while let Some((op, pay)) = ws_read(&mut ws1) {
        if op == 0x2 && pay.first() == Some(&0x03) {
            ws1_p_count += 1;
        }
    }
    assert!(
        ws1_p_count >= 1,
        "FollowIpad Web viewer must continue receiving P-frames even while iPad pending_queue overflows"
    );
    // Now ACK IDR #2 -> push another P-frame -> iPad MUST NOT receive bare P-frame (awaiting IDR)!
    write_canal_block(&mut tel, &ack).unwrap();
    thread::sleep(Duration::from_millis(40));
    mock.push_frame_to(ipad_cap_idx, make_f(false));
    data.set_read_timeout(Some(Duration::from_millis(180))).unwrap();
    assert!(
        read_canal_block(&mut data).is_err(),
        "after pending_queue overflow, iPad must drop bare P-frame until fresh IDR"
    );
    mock.push_frame_to(ipad_cap_idx, make_f(true));
    data.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let resync_idr = read_canal_block(&mut data).unwrap().unwrap();
    let rh = parse_video_header(&resync_idr).unwrap();
    assert_eq!(&resync_idr[rh.payload_offset..], SYNTHETIC_H264_ANNEX_B);
    write_canal_block(&mut tel, &ack).unwrap();

    // 3) P2P active -> WS direct pauses on ws2 -> p2p_fallback -> ws2 drops P-frame until IDR!
    ws_send_text(
        &mut ws2,
        &format!(r#"{{"type":"p2p_active","parent_id":{parent_id}}}"#),
    );
    thread::sleep(Duration::from_millis(40));
    // Drain any queued ws2 frames before testing direct pause
    ws2.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    while ws_read(&mut ws2).is_some() {}
    mock.push_frame_to(ipad_cap_idx, make_f(false));
    let mut ws2_saw_bin_while_p2p = false;
    while let Some((op, _)) = ws_read(&mut ws2) {
        if op == 0x2 {
            ws2_saw_bin_while_p2p = true;
        }
    }
    assert!(
        !ws2_saw_bin_while_p2p,
        "ws2 must receive ZERO binary video frames while p2p_active"
    );
    ws_send_text(&mut ws2, r#"{"type":"p2p_fallback","reason":"test"}"#);
    thread::sleep(Duration::from_millis(40));
    mock.push_frame_to(ipad_cap_idx, make_f(false)); // MUST be dropped on ws2!
    let mut ws2_saw_p_before_idr = false;
    while let Some((op, pay)) = ws_read(&mut ws2) {
        if op == 0x2 && pay.first() == Some(&0x03) {
            ws2_saw_p_before_idr = true;
        }
    }
    assert!(
        !ws2_saw_p_before_idr,
        "after p2p_fallback, ws2 MUST NOT receive P-frame before fresh IDR"
    );
    mock.push_frame_to(ipad_cap_idx, make_f(true));
    ws2.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut ws2_saw_idr = false;
    for _ in 0..8 {
        if let Some((op, pay)) = ws_read(&mut ws2) {
            if op == 0x2 && pay.first() == Some(&0x02) {
                ws2_saw_idr = true;
                break;
            }
        }
    }
    assert!(ws2_saw_idr, "ws2 must recover cleanly on fresh IDR after p2p_fallback");

    // 4) P1-B1 + P1-B3 regression: follow_ipad -> main -> follow_ipad must NOT leak iPad P-frame!
    let (c_m, _, _) = http_json(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"web_screen_mode":"main"}"#),
    );
    assert_eq!(c_m, 200);
    // Push a P-frame on iPad while in Main mode -> sets web_follow_needs_idr=true
    mock.push_frame_to(ipad_cap_idx, make_f(false));
    thread::sleep(Duration::from_millis(40));
    // Switch straight back to follow_ipad and push P-frame -> MUST NOT reach ws1 before IDR!
    let (c_f, _, _) = http_json(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"web_screen_mode":"follow_ipad"}"#),
    );
    assert_eq!(c_f, 200);
    ws1.set_read_timeout(Some(Duration::from_millis(120))).unwrap();
    while ws_read(&mut ws1).is_some() {}
    mock.push_frame_to(ipad_cap_idx, make_f(false));
    let mut leaked_p = false;
    while let Some((op, pay)) = ws_read(&mut ws1) {
        if op == 0x2 && pay.first() == Some(&0x03) {
            leaked_p = true;
        }
    }
    assert!(
        !leaked_p,
        "P1-B1 regression: follow_ipad -> main -> follow_ipad must NOT leak P-frame before IDR"
    );

    // 5) viewer_visibility: false pauses standalone Main capture; true unpauses it!
    drop(ws2);
    let (c_m2, _, _) = http_json(
        addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"web_screen_mode":"main"}"#),
    );
    assert_eq!(c_m2, 200);
    mock.recorded_pauses.lock().unwrap().clear();
    ws_send_text(&mut ws1, r#"{"type":"viewer_visibility","visible":false}"#);
    let mut saw_pause = false;
    for _ in 0..20 {
        if mock.recorded_pauses.lock().unwrap().contains(&true) {
            saw_pause = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(saw_pause, "viewer_visibility=false must pause standalone capture");
    mock.recorded_pauses.lock().unwrap().clear();
    ws_send_text(&mut ws1, r#"{"type":"viewer_visibility","visible":true}"#);
    let mut saw_unpause = false;
    for _ in 0..20 {
        if mock.recorded_pauses.lock().unwrap().contains(&false) {
            saw_unpause = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(saw_unpause, "viewer_visibility=true must resume standalone capture");

    drop(ws1);
    drop(data);
    drop(tel);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    wifi.stop();
    web.stop();
}


#[test]
fn iter3_live_abr_and_non_abr_focus_fps_matrix_e2e() {
    use idis::platform::mock::SYNTHETIC_H264_P_FRAME;
    use idis::platform::EncodedFrame;

    // Part 1: live_abr_quality=false -> unfocused half-FPS must NOT call update_stream_quality
    //         and must report unfocused_fps_halved=false.
    {
        let mock = Arc::new(MockBackend::new());
        mock.live_abr_quality.store(false, Ordering::Release);
        mock.cursor_visible.store(false, Ordering::Release);
        let mut cfg = test_config();
        cfg.half_fps_unfocused = true;
        let wifi_cfg = cfg.clone();
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
        let stop = Arc::new(AtomicBool::new(false));
        let mut wifi = start_wifi_server(wifi_cfg, mock.clone(), reg.clone(), stop.clone()).unwrap();

        let mut tel = TcpStream::connect(wifi.telemetry_addr).unwrap();
        tel.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        write_canal_block(&mut tel, &make_handshake_packet_custom("noabr-u1", "NoABR iPad", 1024, 768, "5")).unwrap();
        let _ = read_canal_block(&mut tel).unwrap().unwrap();
        let _ = read_canal_block(&mut tel).unwrap().unwrap();
        let mut data = TcpStream::connect(wifi.data_addr).unwrap();
        data.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let _ = read_canal_block(&mut data);
        thread::sleep(Duration::from_millis(350));
        assert!(
            mock.recorded_quality_updates.lock().unwrap().is_empty(),
            "non-ABR backend must never receive focus-FPS update_stream_quality calls"
        );
        let list = reg.list_sessions();
        assert_eq!(list.len(), 1);
        assert!(
            !list[0].abr.as_ref().is_some_and(|a| a.unfocused_fps_halved),
            "non-ABR backend must report unfocused_fps_halved=false"
        );
        drop(data);
        drop(tel);
        stop.store(true, Ordering::SeqCst);
        reg.close_all();
        wifi.stop();
    }

    // Part 2: live_abr_quality=true + sustained frame drops -> live ABR steps down Tier 0 -> >=1,
    //         then disabling adaptive_quality restores Tier 0!
    {
        let mock = Arc::new(MockBackend::new());
        mock.manual_frame_mode.store(true, Ordering::Release);
        mock.live_abr_quality.store(true, Ordering::Release);
        let mut cfg = test_config();
        cfg.max_in_flight = idis::config::MaxInFlight::Fixed(1);
        let wifi_cfg = cfg.clone();
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
        let stop = Arc::new(AtomicBool::new(false));
        let mut wifi = start_wifi_server(wifi_cfg, mock.clone(), reg.clone(), stop.clone()).unwrap();

        let mut tel = TcpStream::connect(wifi.telemetry_addr).unwrap();
        tel.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        write_canal_block(&mut tel, &make_handshake_packet_custom("abr-u1", "ABR iPad", 1024, 768, "5")).unwrap();
        let _ = read_canal_block(&mut tel).unwrap().unwrap();
        let _ = read_canal_block(&mut tel).unwrap().unwrap();
        let mut data = TcpStream::connect(wifi.data_addr).unwrap();
        data.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        for _ in 0..40 {
            if !mock.frame_senders.lock().unwrap().is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        let make_f = |is_idr: bool| EncodedFrame {
            width: 1024,
            height: 768,
            bytes_per_row: 4096,
            annex_b: if is_idr {
                SYNTHETIC_H264_ANNEX_B.to_vec()
            } else {
                SYNTHETIC_H264_P_FRAME.to_vec()
            },
            is_keyframe: is_idr,
        };
        // Arm FlowControl (`acked_ever = true`) with 1 ACK, then saturate max_in_flight=1 and
        // generate heavy drops across 2+ consecutive 1s windows so live ABR steps down!
        let ack = MessagePacket::new_send("FrameReceived", ArchivedValue::Null)
            .encode()
            .unwrap();
        mock.push_frame_to(0, make_f(true));
        let _ = read_canal_block(&mut data).unwrap().unwrap();
        write_canal_block(&mut tel, &ack).unwrap();
        thread::sleep(Duration::from_millis(25));
        mock.push_frame_to(0, make_f(true));
        let _ = read_canal_block(&mut data).unwrap().unwrap();

        let mut stepped_down = false;
        for _tick in 0..70 {
            for _ in 0..6 {
                mock.push_frame_to(0, make_f(true));
                thread::sleep(Duration::from_millis(8));
            }
            thread::sleep(Duration::from_millis(45));
            if let Some(s) = reg.list_sessions().first() {
                if s.abr.as_ref().is_some_and(|a| a.tier >= 1)
                    && !mock.recorded_quality_updates.lock().unwrap().is_empty()
                {
                    stepped_down = true;
                    break;
                }
            }
        }
        assert!(
            stepped_down,
            "live data_channel ABR must step down under sustained frame drops; updates={:?}",
            *mock.recorded_quality_updates.lock().unwrap()
        );
        assert!(
            !mock.recorded_quality_updates.lock().unwrap().is_empty(),
            "ABR step-down must invoke update_stream_quality on capture backend"
        );

        // Toggle adaptive_quality=false -> must reset ABR back to Tier 0!
        let _ = reg.update_video_settings(idis::session::VideoSettingsPatch {
            adaptive_quality: Some(false),
            ..Default::default()
        });
        let mut restored_t0 = false;
        for _ in 0..25 {
            thread::sleep(Duration::from_millis(100));
            if let Some(s) = reg.list_sessions().first() {
                if s.abr.as_ref().is_some_and(|a| a.tier == 0) {
                    restored_t0 = true;
                    break;
                }
            }
        }
        assert!(restored_t0, "disabling adaptive_quality must restore ABR to Tier 0");

        drop(data);
        drop(tel);
        stop.store(true, Ordering::SeqCst);
        reg.close_all();
        wifi.stop();
    }
}

#[test]
fn iter3_web_eviction_ghost_trust_and_cli_builder_bridge_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use std::process::Command;

    fn raw_http(addr: SocketAddr, req: &str) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, cookies, body.to_string())
    }

    fn ws_try(addr: SocketAddr, cookie: &str) -> Result<TcpStream, u16> {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "GET /ws/stream HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        let head = String::from_utf8_lossy(&hdr);
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        if code == 101 {
            Ok(s)
        } else {
            Err(code)
        }
    }

    fn assert_ws_closed(mut ws: TcpStream, label: &str) {
        ws.set_read_timeout(Some(Duration::from_millis(600))).unwrap();
        let mut buf = [0u8; 256];
        let mut closed = false;
        for _ in 0..20 {
            match ws.read(&mut buf) {
                Ok(0) | Err(_) => {
                    closed = true;
                    break;
                }
                Ok(_) => continue,
            }
        }
        assert!(closed, "{label}: WS must close promptly");
    }

    let mock = Arc::new(MockBackend::new());
    let mut cfg = test_config();
    cfg.max_web_viewers = 4;
    cfg.web_require_approval = true;
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("adm-iter3-sec".to_string()),
        Some("view-init".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let addr = web.addr;
    let vaddr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));

    // Login Admin
    let (c, ac, _) = raw_http(
        addr,
        &raw_login_req(addr, "adm-iter3-sec"),
    );
    assert_eq!(c, 200);
    let admin_cookie = ac.into_iter().find(|x| x.starts_with("idis_admin=")).unwrap();

    // Login Viewer A (AllowOnce) on Viewer port
    let (c, vc, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nUser-Agent: TestBrowser/1\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{{\"token\":\"view-init\"}}"
        ),
    );
    assert_eq!(c, 200);
    let v_cookie = vc.join("; ");

    // Approve Viewer A with AllowOnce
    let v_cookie_c = v_cookie.clone();
    let req_t = thread::spawn(move || {
        raw_http(
            vaddr,
            &format!(
                "POST /api/view/request-approval HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nUser-Agent: TestBrowser/1\r\nCookie: {v_cookie_c}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            ),
        )
    });
    let mut pid = None;
    for _ in 0..40 {
        let (_, _, st) = raw_http(
            addr,
            &format!("GET /api/admin/state HTTP/1.1\r\nHost: {addr}\r\nCookie: {admin_cookie}\r\nConnection: close\r\n\r\n"),
        );
        let v: serde_json::Value = serde_json::from_str(&st).unwrap();
        if let Some(id) = v["pending_approvals"][0]["id"].as_u64() {
            pid = Some(id);
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let dec = format!(r#"{{"id":{},"decision":"allow_once"}}"#, pid.unwrap());
    let (cd, _, _) = raw_http(
        addr,
        &format!(
            "POST /api/admin/pending/decide HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{dec}",
            dec.len()
        ),
    );
    assert_eq!(cd, 200);
    assert_eq!(req_t.join().unwrap().0, 200);

    // 1) P1-C2: Unrelated YAML save (keeping max_web_viewers=4 & web_require_approval=true)
    //    must NOT evict valid AllowOnce Viewer A!
    let ws_a = ws_try(vaddr, &v_cookie).expect("AllowOnce viewer must open WS");
    let mut cfg_snapshot = reg.export_user_config();
    cfg_snapshot.lock_delay_secs = 15;
    let yaml_str = cfg_snapshot.to_yaml_string().unwrap();
    let save_body = serde_json::json!({ "yaml": yaml_str }).to_string();
    let (cs, _, _) = raw_http(
        addr,
        &format!(
            "POST /api/admin/config HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{save_body}",
            save_body.len()
        ),
    );
    assert_eq!(cs, 200);
    assert_eq!(reg.active_web_viewers(), 1, "P1-C2: unrelated YAML save must keep AllowOnce viewer connected");

    // 2) Kick-all `/api/admin/viewers/disconnect` (id=None) closes ws_a AND revokes AllowOnce!
    let (ck, _, _) = raw_http(
        addr,
        &format!(
            "POST /api/admin/viewers/disconnect HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    );
    assert_eq!(ck, 200);
    assert_ws_closed(ws_a, "kick-all");
    assert_eq!(
        ws_try(vaddr, &v_cookie).unwrap_err(),
        403,
        "kick-all must revoke AllowOnce so viewer cannot silently reconnect"
    );

    // 3) P2-C4: Ghost AllowOnce & Ghost AllowAndTrust aborted when client closes (FIN) before admin decides!
    {
        let mut s_fin = TcpStream::connect(vaddr).unwrap();
        let req = format!(
            "POST /api/view/request-approval HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nUser-Agent: GhostFin/1\r\nCookie: {v_cookie}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        s_fin.write_all(req.as_bytes()).unwrap();
        let mut gid = None;
        for _ in 0..40 {
            let (_, _, st) = raw_http(
                addr,
                &format!("GET /api/admin/state HTTP/1.1\r\nHost: {addr}\r\nCookie: {admin_cookie}\r\nConnection: close\r\n\r\n"),
            );
            let v: serde_json::Value = serde_json::from_str(&st).unwrap();
            if let Some(id) = v["pending_approvals"][0]["id"].as_u64() {
                gid = Some(id);
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        // Close client BEFORE admin clicks AllowOnce!
        drop(s_fin);
        thread::sleep(Duration::from_millis(40));
        let dec = format!(r#"{{"id":{},"decision":"allow_once"}}"#, gid.unwrap());
        let _ = raw_http(
            addr,
            &format!(
                "POST /api/admin/pending/decide HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{dec}",
                dec.len()
            ),
        );
        thread::sleep(Duration::from_millis(50));
        assert_eq!(
            ws_try(vaddr, &v_cookie).unwrap_err(),
            403,
            "P2-C4: disconnected peer must NOT be granted ghost AllowOnce approval"
        );
    }

    // 4) rotate_view_token evicts active viewer WS; /api/view/logout evicts viewer WS; /api/admin/logout revokes admin cookie!
    reg.set_web_require_approval(false);
    let ws_v = ws_try(vaddr, &v_cookie).unwrap();
    let (cr, _, rot_body) = raw_http(
        addr,
        &format!(
            "POST /api/admin/settings HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: 26\r\nConnection: close\r\n\r\n{{\"rotate_view_token\":true}}"
        ),
    );
    assert_eq!(cr, 200);
    assert_ws_closed(ws_v, "rotate_view_token");
    let rot_json: serde_json::Value = serde_json::from_str(&rot_body).unwrap();
    let new_tok = rot_json["generated_view_token"].as_str().unwrap().to_string();
    let login_new_body = format!(r#"{{"token":"{new_tok}"}}"#);
    let (cn, vc_new, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{login_new_body}",
            login_new_body.len()
        ),
    );
    assert_eq!(cn, 200);
    let v_cookie_new = vc_new.join("; ");
    let ws_v2 = ws_try(vaddr, &v_cookie_new).unwrap();
    let (cvl, _, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/logout HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nCookie: {v_cookie_new}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    );
    assert_eq!(cvl, 200);
    assert_ws_closed(ws_v2, "/api/view/logout");

    let (cl, _, _) = raw_http(
        addr,
        &format!(
            "POST /api/admin/logout HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    );
    assert_eq!(cl, 200);
    let (c_after_lo, _, _) = raw_http(
        addr,
        &format!("GET /api/admin/state HTTP/1.1\r\nHost: {addr}\r\nCookie: {admin_cookie}\r\nConnection: close\r\n\r\n"),
    );
    assert_eq!(c_after_lo, 401);

    // 5) low_power closes dynamic Viewer port immediately!
    reg.set_web_require_approval(true);
    reg.set_low_power(true);
    assert!(
        web.viewer_addr().is_none(),
        "low_power must close dynamic Web Viewer listener immediately"
    );
    assert!(
        TcpStream::connect_timeout(&vaddr, Duration::from_millis(300)).is_err(),
        "low_power must refuse connections on previously open viewer port"
    );

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();

    // 6) Rust <-> JS CLI Builder Contract Bridge: run admin.html's `buildCliCommand()` via Node.js
    //    and parse EVERY emitted CLI command with Rust's real `clap::Parser` (`AppConfig::try_parse_from`)!
    use clap::Parser;
    let node_script = r#"
import { buildCliCommand } from './web-ui/src/utils/cliBuilder.mjs';
const profiles = [
  {
    cli_config: {
      mode: 'extend', wifi: true, no_usb: false, no_bonjour: false, bind_addr: '0.0.0.0',
      telemetry_port: 5026, data_port: 5027, host_name: 'Mac', display_id: 0,
      client_cursor: true, half_fps_when_unfocused: true, web_screen_mode: 'main', web_require_approval: true,
      ping_timeout_secs: 20, idle_exit_secs: 300, require_usb_confirm: false,
      low_power: false, auto_accept: false, no_confirm: false, web_bind: '0.0.0.0:8787',
      web_width: 1280, web_height: 720, web_fps: 30, web_bitrate_mbps: 16, web_hidpi: 1,
      web_max_pixel_edge: 0, qr: false, debug: false, all_intra: false, allow_ips: ['192.168.1.5'], allow_fingerprints: ['fp:0123456789abcdef01234567'],
    },
    video: { width: 1440, height: 900, fps: 45, bitrate_mbps: 20, hidpi: 2, integer_scale: true, max_pixel_edge: 2048, adaptive_quality: false, half_fps_when_unfocused: true, web_width: 1920, web_height: 1080, web_fps: 25, web_bitrate_mbps: 12, web_hidpi: 2, web_max_pixel_edge: 1920 },
    settings: { allow_input: true, client_cursor: true, max_extended_screens: 3, max_web_viewers: 4, auto_max_in_flight: false, max_in_flight: 4, web_screen_mode: 'main', web_require_approval: true, lock_action_ipad: 'disconnect', lock_action_web: 'keep', lock_delay_secs: 15, low_power: false },
  },
  {
    cli_config: {
      mode: 'mirror', wifi: false, no_usb: true, no_bonjour: true, bind_addr: '127.0.0.1',
      telemetry_port: 5126, data_port: 5127, host_name: 'Studio', display_id: 2,
      client_cursor: false, half_fps_when_unfocused: false, web_screen_mode: 'independent', web_require_approval: false,
      ping_timeout_secs: 30, idle_exit_secs: 0, require_usb_confirm: true,
      low_power: true, auto_accept: false, no_confirm: true, web_bind: '127.0.0.1:9999',
      web_width: 1280, web_height: 720, web_fps: 30, web_bitrate_mbps: 16, web_hidpi: 1,
      web_max_pixel_edge: 0, qr: true, debug: true, all_intra: true, allow_ips: [], allow_fingerprints: [],
    },
    video: { width: 0, height: 0, fps: 15, bitrate_mbps: 6, hidpi: 1, integer_scale: false, max_pixel_edge: 0, adaptive_quality: true, half_fps_when_unfocused: false, web_width: 1280, web_height: 720, web_fps: 30, web_bitrate_mbps: 16, web_hidpi: 1, web_max_pixel_edge: 0 },
    settings: { allow_input: false, client_cursor: false, max_extended_screens: 1, max_web_viewers: 0, auto_max_in_flight: true, max_in_flight: 2, web_screen_mode: 'independent', web_require_approval: false, lock_action_ipad: 'pause', lock_action_web: 'pause', lock_delay_secs: 10, low_power: true },
  },
];
console.log(JSON.stringify(profiles.map(p => buildCliCommand(p, { includeToken: false, showAll: false, multiline: false }))));
"#;
    let out = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(node_script)
        .output()
        .expect("node must be available to run CLI builder contract bridge");
    assert!(
        out.status.success(),
        "node script failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cmds: Vec<String> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(cmds.len(), 2);

    // Split shell-quoted tokens cleanly and verify Rust clap parses EVERY emitted command!
    fn split_shell(cmd: &str) -> Vec<String> {
        let mut tokens = Vec::new();
        let mut cur = String::new();
        let mut in_sq = false;
        let mut in_dq = false;
        for ch in cmd.chars() {
            match ch {
                '\'' if !in_dq => in_sq = !in_sq,
                '"' if !in_sq => in_dq = !in_dq,
                c if c.is_whitespace() && !in_sq && !in_dq => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                c => cur.push(c),
            }
        }
        if !cur.is_empty() {
            tokens.push(cur);
        }
        tokens
    }

    let p1 = AppConfig::try_parse_from(split_shell(&cmds[0]))
        .unwrap_or_else(|e| panic!("buildCliCommand profile 1 failed clap parse ({:?}): {e}", cmds[0]));
    assert!(p1.client_cursor);
    assert!(p1.half_fps_unfocused);
    assert!(p1.web_require_approval);
    assert_eq!(p1.web_screen_mode, Some(idis::config::WebScreenMode::Main));
    assert_eq!(p1.fps, 45);
    assert_eq!(p1.hidpi, 2);
    assert!(p1.integer_scale);
    assert!(p1.no_adaptive_quality);

    let p2 = AppConfig::try_parse_from(split_shell(&cmds[1]))
        .unwrap_or_else(|e| panic!("buildCliCommand profile 2 failed clap parse ({:?}): {e}", cmds[1]));
    assert!(p2.low_power);
    assert!(p2.no_confirm);
    assert!(p2.all_intra);
    assert!(p2.require_usb_confirm);
    assert_eq!(p2.web_screen_mode, Some(idis::config::WebScreenMode::Independent));
}

#[test]
fn iter4_quiet_lock_pause_idr_clear_and_closed_tab_approval_eviction_e2e() {
    use idis::platform::mock::SYNTHETIC_H264_P_FRAME;
    use idis::platform::EncodedFrame;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn raw_http(addr: SocketAddr, req: &str) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, cookies, body.to_string())
    }

    // Part 1 (P2-B3): Quiet/hardware-paused capture (no frames arriving -> Timeout branch) under
    // `host_lock_paused_ipad` MUST clear `last_sent_idr` so host unlock does NOT re-send pre-lock IDR!
    let mock = Arc::new(MockBackend::new());
    mock.manual_frame_mode.store(true, Ordering::Release);
    let mut cfg = test_config();
    cfg.max_web_viewers = 4;
    cfg.web_require_approval = true;
    let wifi_cfg = cfg.clone();
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    reg.set_lock_action_ipad(idis::config::LockAction::Pause);
    reg.set_lock_delay_secs(0);
    let stop = Arc::new(AtomicBool::new(false));
    let mut wifi = start_wifi_server(wifi_cfg, mock.clone(), reg.clone(), stop.clone()).unwrap();
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("adm-iter4-sec".to_string()),
        Some("view-iter4".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();

    let mut tel = TcpStream::connect(wifi.telemetry_addr).unwrap();
    tel.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    write_canal_block(&mut tel, &make_handshake_packet_custom("u-quiet", "Quiet", 1024, 768, "5")).unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let mut data = TcpStream::connect(wifi.data_addr).unwrap();
    data.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    for _ in 0..40 {
        if !mock.frame_senders.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    // Send 1 pre-lock IDR so `last_sent_idr` is populated on data_channel
    mock.push_frame_to(
        0,
        EncodedFrame {
            width: 1024,
            height: 768,
            bytes_per_row: 4096,
            annex_b: SYNTHETIC_H264_ANNEX_B.to_vec(),
            is_keyframe: true,
        },
    );
    let _ = read_canal_block(&mut data).unwrap().unwrap();

    // Lock host (ipad=pause, delay=0) WITHOUT pushing any frames (simulates macOS SCStream pause -> Timeout branch!)
    mock.screen_locked.store(true, Ordering::Release);
    reg.on_host_screen_lock_changed(true);
    thread::sleep(Duration::from_millis(220)); // >120ms recv_timeout so Timeout branch runs while locked!

    // Unlock host -> MUST NOT re-send stale pre-lock `last_sent_idr`!
    mock.screen_locked.store(false, Ordering::Release);
    reg.on_host_screen_lock_changed(false);
    data.set_read_timeout(Some(Duration::from_millis(250))).unwrap();
    assert!(
        read_canal_block(&mut data).is_err(),
        "P2-B3: unlocking after quiet/hardware-paused lock MUST NOT re-send stale pre-lock last_sent_idr"
    );
    // And a bare P-frame must still be gated until a fresh post-unlock IDR arrives
    mock.push_frame_to(
        0,
        EncodedFrame {
            width: 1024,
            height: 768,
            bytes_per_row: 4096,
            annex_b: SYNTHETIC_H264_P_FRAME.to_vec(),
            is_keyframe: false,
        },
    );
    assert!(read_canal_block(&mut data).is_err(), "bare P-frame after unlock must be gated");
    mock.push_frame_to(
        0,
        EncodedFrame {
            width: 1024,
            height: 768,
            bytes_per_row: 4096,
            annex_b: SYNTHETIC_H264_ANNEX_B.to_vec(),
            is_keyframe: true,
        },
    );
    data.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    assert!(read_canal_block(&mut data).unwrap().is_some(), "fresh post-unlock IDR must deliver cleanly");

    // Part 2 (P2-C4): Closed-tab Web viewer pending approval slot is evicted within <1s (NOT lingering 60s!)
    let addr = web.addr;
    let vaddr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));
    let (_, ac, _) = raw_http(
        addr,
        &raw_login_req(addr, "adm-iter4-sec"),
    );
    let admin_cookie = ac.into_iter().find(|c| c.starts_with("idis_admin=")).unwrap();
    let (_, vc, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nContent-Type: application/json\r\nContent-Length: 22\r\nConnection: close\r\n\r\n{{\"token\":\"view-iter4\"}}"
        ),
    );
    let v_cookie = vc.join("; ");

    let mut s_tab = TcpStream::connect(vaddr).unwrap();
    let req = format!(
        "POST /api/view/request-approval HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nCookie: {v_cookie}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    s_tab.write_all(req.as_bytes()).unwrap();
    // Confirm pending slot appeared
    let mut saw_pending = false;
    for _ in 0..30 {
        let (_, _, st) = raw_http(
            addr,
            &format!("GET /api/admin/state HTTP/1.1\r\nHost: {addr}\r\nCookie: {admin_cookie}\r\nConnection: close\r\n\r\n"),
        );
        let v: serde_json::Value = serde_json::from_str(&st).unwrap();
        if v["pending_approvals"].as_array().is_some_and(|a| !a.is_empty()) {
            saw_pending = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(saw_pending, "pending web approval must enqueue");
    // Close browser tab immediately -> pending slot MUST vanish within <= 1s (not linger 60s)!
    drop(s_tab);
    let mut evicted = false;
    for _ in 0..25 {
        thread::sleep(Duration::from_millis(50));
        let (_, _, st) = raw_http(
            addr,
            &format!("GET /api/admin/state HTTP/1.1\r\nHost: {addr}\r\nCookie: {admin_cookie}\r\nConnection: close\r\n\r\n"),
        );
        let v: serde_json::Value = serde_json::from_str(&st).unwrap();
        if v["pending_approvals"].as_array().is_some_and(|a| a.is_empty()) {
            evicted = true;
            break;
        }
    }
    assert!(evicted, "P2-C4: closed-tab Web viewer pending slot must evict within <=1s instead of lingering 60s");

    drop(data);
    drop(tel);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    wifi.stop();
    web.stop();
}


#[test]
fn iter5_web_logout_token_rotate_yaml_baseline_and_static_source_switch_e2e() {
    use idis::platform::mock::SYNTHETIC_H264_P_FRAME;
    use idis::platform::EncodedFrame;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn raw_http(addr: SocketAddr, req: &str) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, cookies, body.to_string())
    }

    fn ws_open(addr: SocketAddr, cookie: &str) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "GET /ws/stream HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 101"));
        s
    }

    fn ws_read(ws: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
        let mut h = [0u8; 2];
        if ws.read_exact(&mut h).is_err() {
            return None;
        }
        let op = h[0] & 0x0f;
        let mut len = (h[1] & 0x7f) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            ws.read_exact(&mut ext).ok()?;
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            ws.read_exact(&mut ext).ok()?;
            len = u64::from_be_bytes(ext) as usize;
        }
        let mut payload = vec![0u8; len];
        ws.read_exact(&mut payload).ok()?;
        Some((op, payload))
    }

    let tmp_dir = std::env::temp_dir().join(format!("idis_iter5_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let cfg_file = tmp_dir.join("idis.yaml");

    let mock = Arc::new(MockBackend::new());
    mock.manual_frame_mode.store(true, Ordering::Release);
    let mut cfg = test_config();
    cfg.config_file = Some(cfg_file.display().to_string());
    cfg.max_web_viewers = 4;
    cfg.web_require_approval = true;
    let wifi_cfg = cfg.clone();
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut wifi = start_wifi_server(wifi_cfg, mock.clone(), reg.clone(), stop.clone()).unwrap();
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("adm-iter5-sec".to_string()),
        Some("view-iter5".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let addr = web.addr;
    let vaddr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));

    let (_, ac, _) = raw_http(
        addr,
        &raw_login_req(addr, "adm-iter5-sec"),
    );
    let admin_cookie = ac.into_iter().find(|c| c.starts_with("idis_admin=")).unwrap();

    // 1) P1-C1: POST /api/view/logout while POST /api/view/request-approval is blocking cancels the pending slot!
    let (_, vc1, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nContent-Type: application/json\r\nContent-Length: 22\r\nConnection: close\r\n\r\n{{\"token\":\"view-iter5\"}}"
        ),
    );
    let v_cookie1 = vc1.join("; ");
    let vc1_c = v_cookie1.clone();
    let t_appr1 = thread::spawn(move || {
        raw_http(
            vaddr,
            &format!(
                "POST /api/view/request-approval HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nCookie: {vc1_c}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            ),
        )
    });
    for _ in 0..30 {
        let (_, _, st) = raw_http(
            addr,
            &format!("GET /api/admin/state HTTP/1.1\r\nHost: {addr}\r\nCookie: {admin_cookie}\r\nConnection: close\r\n\r\n"),
        );
        let v: serde_json::Value = serde_json::from_str(&st).unwrap();
        if v["pending_approvals"].as_array().is_some_and(|a| !a.is_empty()) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let (c_lo, _, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/logout HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nCookie: {v_cookie1}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    );
    assert_eq!(c_lo, 200);
    let (c_a1, _, _) = t_appr1.join().unwrap();
    assert_eq!(c_a1, 401, "Iter-7 P2-C4: viewer logout must cancel in-flight approval request with 401 Unauthorized");
    assert!(reg.trust_store().list().is_empty());

    // P1-C1 (b): rotate_view_token while POST /api/view/request-approval is blocking cancels pending slot!
    let (_, vc2, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nContent-Type: application/json\r\nContent-Length: 22\r\nConnection: close\r\n\r\n{{\"token\":\"view-iter5\"}}"
        ),
    );
    let v_cookie2 = vc2.join("; ");
    let vc2_c = v_cookie2.clone();
    let t_appr2 = thread::spawn(move || {
        raw_http(
            vaddr,
            &format!(
                "POST /api/view/request-approval HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nCookie: {vc2_c}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            ),
        )
    });
    for _ in 0..30 {
        let (_, _, st) = raw_http(
            addr,
            &format!("GET /api/admin/state HTTP/1.1\r\nHost: {addr}\r\nCookie: {admin_cookie}\r\nConnection: close\r\n\r\n"),
        );
        let v: serde_json::Value = serde_json::from_str(&st).unwrap();
        if v["pending_approvals"].as_array().is_some_and(|a| !a.is_empty()) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let (c_rot, _, _) = raw_http(
        addr,
        &format!(
            "POST /api/admin/settings HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: 26\r\nConnection: close\r\n\r\n{{\"rotate_view_token\":true}}"
        ),
    );
    assert_eq!(c_rot, 200);
    let (c_a2, _, _) = t_appr2.join().unwrap();
    assert_eq!(c_a2, 401, "Iter-7 P2-C4: rotating view_token must immediately cancel in-flight web approval with 401 Unauthorized");

    // 2) P1-C2: POST /api/admin/config & /reload with low_power: true return preserved baseline YAML (fps: 60, max_web_viewers: 4)
    let lp_yaml = "version: 1\nlow_power: true\nmax_web_viewers: 4\np2p_relay_enabled: true\nipad:\n  fps: 60\n  bitrate_mbps: 24\n  hidpi: 2\n";
    let save_body = serde_json::json!({ "yaml": lp_yaml }).to_string();
    let (c_sv, _, sv_resp) = raw_http(
        addr,
        &format!(
            "POST /api/admin/config HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{save_body}",
            save_body.len()
        ),
    );
    assert_eq!(c_sv, 200);
    let sv_json: serde_json::Value = serde_json::from_str(&sv_resp).unwrap();
    let returned_yaml = sv_json["yaml"].as_str().unwrap();
    let parsed_ret = idis::user_config::UserConfigFile::from_yaml_str(returned_yaml).unwrap();
    assert_eq!(
        parsed_ret.ipad.fps, 60,
        "P1-C2: POST /api/admin/config must return preserved baseline YAML (fps=60), not eco runtime 15"
    );
    assert_eq!(parsed_ret.max_web_viewers, 4);
    let (c_rl, _, rl_resp) = raw_http(
        addr,
        &format!(
            "POST /api/admin/config/reload HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    );
    assert_eq!(c_rl, 200);
    let rl_json: serde_json::Value = serde_json::from_str(&rl_resp).unwrap();
    let parsed_rl =
        idis::user_config::UserConfigFile::from_yaml_str(rl_json["yaml"].as_str().unwrap()).unwrap();
    assert_eq!(
        parsed_rl.ipad.fps, 60,
        "P1-C2: POST /api/admin/config/reload must return preserved baseline YAML (fps=60)"
    );
    reg.set_low_power(false);

    // 3) P2-C1: GET /api/auth/status reports host_lock_disconnect_blocked=true when host is locked with web=disconnect
    reg.set_lock_action_web(idis::config::LockAction::Disconnect);
    reg.set_lock_delay_secs(0);
    mock.screen_locked.store(true, Ordering::Release);
    reg.on_host_screen_lock_changed(true);
    let (c_st, _, st_body) = raw_http(
        addr,
        &format!("GET /api/auth/status HTTP/1.1\r\nHost: {addr}\r\nCookie: {admin_cookie}\r\nConnection: close\r\n\r\n"),
    );
    assert_eq!(c_st, 200);
    let st_v: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_v["host_lock_disconnect_blocked"], true);
    mock.screen_locked.store(false, Ordering::Release);
    reg.on_host_screen_lock_changed(false);

    // 4) P1-B1: Static iPad FollowIpad -> Main (emits IDR) -> FollowIpad (leftover Main IDR + iPad P-frame)
    //    MUST NOT mux iPad P-frame onto Main's IDR!
    let mut tel = TcpStream::connect(wifi.telemetry_addr).unwrap();
    tel.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    write_canal_block(&mut tel, &make_handshake_packet_custom("u-st5", "Static5", 1280, 720, "5")).unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let mut data = TcpStream::connect(wifi.data_addr).unwrap();
    data.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    for _ in 0..40 {
        if !mock.frame_senders.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let ipad_idx = 0;
    let make_f = |is_idr: bool| EncodedFrame {
        width: 1280,
        height: 720,
        bytes_per_row: 1280 * 4,
        annex_b: if is_idr {
            SYNTHETIC_H264_ANNEX_B.to_vec()
        } else {
            SYNTHETIC_H264_P_FRAME.to_vec()
        },
        is_keyframe: is_idr,
    };
    // Exiting low_power re-opens the dynamic Viewer listener; set a known view_token and open WS on it
    let vaddr2 = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));
    let tok_body = r#"{"view_token":"view-iter5-p4","web_require_approval":false}"#;
    let (ct, _, _) = raw_http(
        addr,
        &format!(
            "POST /api/admin/settings HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tok_body}",
            tok_body.len()
        ),
    );
    assert_eq!(ct, 200);
    let login_p4 = r#"{"token":"view-iter5-p4"}"#;
    let (cv3, vc3, _) = raw_http(
        vaddr2,
        &format!(
            "POST /api/view/login HTTP/1.1\r\nHost: {vaddr2}\r\nOrigin: http://{vaddr2}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{login_p4}",
            login_p4.len()
        ),
    );
    assert_eq!(cv3, 200);
    let v_cookie3 = vc3.into_iter().find(|c| c.starts_with("idis_view=")).unwrap();
    let mut ws = ws_open(vaddr2, &v_cookie3);
    mock.push_frame_to(ipad_idx, make_f(true));
    let _ = read_canal_block(&mut data).unwrap().unwrap();
    ws.set_read_timeout(Some(Duration::from_millis(800))).unwrap();
    let mut saw_init_epoch = false;
    for _ in 0..10 {
        if let Some((op, pay)) = ws_read(&mut ws) {
            if op == 0x1 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&pay) {
                    if v.get("type").and_then(|t| t.as_str()) == Some("init")
                        && v.get("epoch").and_then(|e| e.as_u64()).is_some()
                    {
                        saw_init_epoch = true;
                    }
                }
            }
            if op == 0x2 && pay.first() == Some(&0x02) {
                break;
            }
        }
    }
    assert!(saw_init_epoch, "P1-B2: init JSON must include numeric epoch field");

    // Switch to Main (standalone starts -> emits 1 Main IDR) WITHOUT pushing any frame on iPad (static iPad!)
    reg.set_web_screen_mode(idis::config::WebScreenMode::Main).unwrap();
    let main_idx = mock.frame_senders.lock().unwrap().len() - 1;
    mock.push_frame_to(main_idx, make_f(true));
    thread::sleep(Duration::from_millis(20));
    // Immediately switch back to FollowIpad BEFORE draining WS, then push a bare P-frame on iPad!
    reg.set_web_screen_mode(idis::config::WebScreenMode::FollowIpad).unwrap();
    thread::sleep(Duration::from_millis(30));
    ws.set_read_timeout(Some(Duration::from_millis(150))).unwrap();
    while ws_read(&mut ws).is_some() {}
    mock.push_frame_to(ipad_idx, make_f(false)); // MUST be dropped (web_follow_needs_idr=true on epoch change)!
    let mut leaked_p = false;
    while let Some((op, pay)) = ws_read(&mut ws) {
        if op == 0x2 && pay.first() == Some(&0x03) {
            leaked_p = true;
        }
    }
    assert!(
        !leaked_p,
        "P1-B1: static iPad FollowIpad -> Main -> FollowIpad MUST NOT leak bare P-frame before fresh iPad IDR"
    );

    drop(ws);
    drop(data);
    drop(tel);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    wifi.stop();
    web.stop();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn iter6_standalone_epoch_lock_resume_mux_cache_and_auth_status_e2e() {
    use idis::config::LockAction;
    use idis::platform::mock::SYNTHETIC_H264_P_FRAME;
    use idis::platform::EncodedFrame;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn raw_http(addr: SocketAddr, req: &str) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, cookies, body.to_string())
    }

    fn ws_open(addr: SocketAddr, cookie: &str) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "GET /ws/stream HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 101"));
        s
    }

    fn ws_read(ws: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
        let mut h = [0u8; 2];
        if ws.read_exact(&mut h).is_err() {
            return None;
        }
        let op = h[0] & 0x0f;
        let mut len = (h[1] & 0x7f) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            ws.read_exact(&mut ext).ok()?;
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            ws.read_exact(&mut ext).ok()?;
            len = u64::from_be_bytes(ext) as usize;
        }
        let mut payload = vec![0u8; len];
        ws.read_exact(&mut payload).ok()?;
        Some((op, payload))
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "idis_iter6_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let mock = Arc::new(MockBackend::new());
    mock.manual_frame_mode.store(true, Ordering::Release);
    let mut cfg = test_config();
    cfg.config_file = Some(tmp_dir.join("idis.yaml").display().to_string());
    cfg.max_web_viewers = 4;
    cfg.auto_accept = true;
    cfg.on_lock_delay_secs = 0;
    let wifi_cfg = cfg.clone();

    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    reg.set_lock_action_web(LockAction::Pause);
    reg.set_lock_delay_secs(0);
    let stop = Arc::new(AtomicBool::new(false));
    let mut wifi = start_wifi_server(wifi_cfg, mock.clone(), reg.clone(), stop.clone()).unwrap();
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("admin-i6".into()),
        Some("view-i6".into()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let addr = web.addr;
    let vaddr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));

    let (st_a, ac, _) = raw_http(
        addr,
        &raw_login_req(addr, "admin-i6"),
    );
    assert_eq!(st_a, 200);
    let admin_cookie = ac.into_iter().find(|c| c.starts_with("idis_admin=")).unwrap();
    let (st_v, vc1, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nContent-Type: application/json\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{{\"token\":\"view-i6\"}}"
        ),
    );
    assert_eq!(st_v, 200);
    let view_cookie_1 = vc1.into_iter().find(|c| c.starts_with("idis_view=")).unwrap();

    // Iter-6 P1-C3: Re-logging in with an existing viewer cookie MUST revoke the old cookie!
    let (st_v2, vc2, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nCookie: {view_cookie_1}\r\nContent-Type: application/json\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{{\"token\":\"view-i6\"}}"
        ),
    );
    assert_eq!(st_v2, 200);
    let view_cookie_2 = vc2.into_iter().find(|c| c.starts_with("idis_view=")).unwrap();
    assert_ne!(view_cookie_1, view_cookie_2);
    let (_, _, old_auth_body) = raw_http(
        vaddr,
        &format!(
            "GET /api/auth/status HTTP/1.1\r\nHost: {vaddr}\r\nCookie: {view_cookie_1}\r\nConnection: close\r\n\r\n"
        ),
    );
    let old_auth: serde_json::Value = serde_json::from_str(&old_auth_body).unwrap();
    assert_eq!(
        old_auth["viewer_logged_in"], false,
        "Iter-6 P1-C3: re-login must revoke prior viewer cookie"
    );
    let (st_va, vca, _) = raw_http(
        vaddr,
        &format!(
            "POST /api/view/login HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nContent-Type: application/json\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{{\"token\":\"view-i6\"}}"
        ),
    );
    assert_eq!(st_va, 200);
    let view_cookie_a = vca.into_iter().find(|c| c.starts_with("idis_view=")).unwrap();

    let make_f = |is_idr: bool| EncodedFrame {
        width: 1280,
        height: 720,
        bytes_per_row: 1280 * 4,
        annex_b: if is_idr {
            SYNTHETIC_H264_ANNEX_B.to_vec()
        } else {
            SYNTHETIC_H264_P_FRAME.to_vec()
        },
        is_keyframe: is_idr,
    };

    // 1) Iter-6 P0-B1 (Case 1) + P1-B2: Standalone Main Web survives lock-pause -> unlock, AND a second
    //    viewer connecting right after unlock (before live post-unlock IDR) MUST NOT receive stale pre-lock IDR!
    reg.set_web_screen_mode(idis::config::WebScreenMode::Main).unwrap();
    let mut ws1 = ws_open(vaddr, &view_cookie_a);
    for _ in 0..40 {
        if !mock.frame_senders.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let main_idx = mock.frame_senders.lock().unwrap().len() - 1;
    mock.push_frame_to(main_idx, make_f(true));
    ws1.set_read_timeout(Some(Duration::from_millis(800))).unwrap();
    let mut got_pre_lock_idr = false;
    for _ in 0..10 {
        if let Some((0x2, pay)) = ws_read(&mut ws1) {
            if pay.first() == Some(&0x02) {
                got_pre_lock_idr = true;
                break;
            }
        }
    }
    assert!(got_pre_lock_idr, "viewer 1 should receive initial Main IDR");

    // Lock with web=Pause -> Unlock (Viewer 1 stays connected so SharedWebMuxer.reset() does NOT run!)
    mock.screen_locked.store(true, Ordering::Release);
    reg.on_host_screen_lock_changed(true);
    thread::sleep(Duration::from_millis(30));
    mock.screen_locked.store(false, Ordering::Release);
    reg.on_host_screen_lock_changed(false);
    thread::sleep(Duration::from_millis(30));

    // Viewer 2 joins BEFORE any live post-unlock IDR is pushed -> MUST NOT get stale pre-lock IDR from SharedWebMuxer!
    let mut ws2 = ws_open(vaddr, &view_cookie_2);
    ws2.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let mut ws2_leaked_pre_lock = false;
    while let Some((op, pay)) = ws_read(&mut ws2) {
        if op == 0x2 && (pay.first() == Some(&0x02) || pay.first() == Some(&0x03)) {
            ws2_leaked_pre_lock = true;
        }
    }
    assert!(
        !ws2_leaked_pre_lock,
        "Iter-6 P1-B2: SharedWebMuxer MUST NOT serve stale pre-lock IDR across lock-pause epoch bump"
    );

    // Now push a fresh post-unlock IDR on the SAME standalone capture -> BOTH ws1 and ws2 MUST receive it!
    ws1.set_read_timeout(Some(Duration::from_millis(150))).unwrap();
    while ws_read(&mut ws1).is_some() {}
    mock.push_frame_to(main_idx, make_f(true));
    ws1.set_read_timeout(Some(Duration::from_millis(800))).unwrap();
    ws2.set_read_timeout(Some(Duration::from_millis(800))).unwrap();
    let mut ws1_got_post_unlock = false;
    for _ in 0..10 {
        if let Some((0x2, pay)) = ws_read(&mut ws1) {
            if pay.first() == Some(&0x02) {
                ws1_got_post_unlock = true;
                break;
            }
        }
    }
    let mut ws2_got_post_unlock = false;
    for _ in 0..10 {
        if let Some((0x2, pay)) = ws_read(&mut ws2) {
            if pay.first() == Some(&0x02) {
                ws2_got_post_unlock = true;
                break;
            }
        }
    }
    assert!(
        ws1_got_post_unlock && ws2_got_post_unlock,
        "Iter-6 P0-B1: standalone Web capture must re-sync web_source_epoch after lock-pause -> unlock (ws1={ws1_got_post_unlock}, ws2={ws2_got_post_unlock})"
    );
    drop(ws2);

    // 2) Iter-6 P0-B1 (Case 3): Connect an iPad in FollowIpad -> switch to Main -> disconnect iPad ->
    //    Main standalone capture MUST still deliver IDRs!
    reg.set_web_screen_mode(idis::config::WebScreenMode::FollowIpad).unwrap();
    let mut tel = TcpStream::connect(wifi.telemetry_addr).unwrap();
    tel.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    write_canal_block(&mut tel, &make_handshake_packet_custom("u-i6-owner", "Iter6Owner", 1280, 720, "5")).unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let data = TcpStream::connect(wifi.data_addr).unwrap();
    data.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    for _ in 0..40 {
        if reg.list_sessions().iter().any(|s| s.streaming) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    reg.set_web_screen_mode(idis::config::WebScreenMode::Main).unwrap();
    let main_idx2 = mock.frame_senders.lock().unwrap().len() - 1;
    // Disconnect the former FollowIpad owner iPad while Web is in Main!
    drop(data);
    drop(tel);
    for _ in 0..40 {
        if reg.list_sessions().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    ws1.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    while ws_read(&mut ws1).is_some() {}
    mock.push_frame_to(main_idx2, make_f(true));
    ws1.set_read_timeout(Some(Duration::from_millis(800))).unwrap();
    let mut ws1_after_ipad_drop = false;
    for _ in 0..10 {
        if let Some((0x2, pay)) = ws_read(&mut ws1) {
            if pay.first() == Some(&0x02) {
                ws1_after_ipad_drop = true;
                break;
            }
        }
    }
    assert!(
        ws1_after_ipad_drop,
        "Iter-6 P0-B1: disconnecting former FollowIpad iPad while Web is in Main must NOT break Main stream"
    );

    // 3) Iter-6 P1-C1: Idle standby unlock recovery via GET /api/auth/status!
    reg.set_lock_action_web(LockAction::Disconnect);
    mock.screen_locked.store(true, Ordering::Release);
    reg.on_host_screen_lock_changed(true);
    drop(ws1);
    assert!(reg.is_web_lock_disconnect_admit_blocked());
    // Simulate OS unlock during zero-wakeup idle standby (main loop did NOT call on_host_screen_lock_changed!)
    mock.screen_locked.store(false, Ordering::Release);
    let (st_as, _, auth_body) = raw_http(
        vaddr,
        &format!(
            "GET /api/auth/status HTTP/1.1\r\nHost: {vaddr}\r\nCookie: {view_cookie_2}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(st_as, 200);
    let auth_json: serde_json::Value = serde_json::from_str(&auth_body).unwrap();
    assert_eq!(
        auth_json["host_lock_disconnect_blocked"], false,
        "Iter-6 P1-C1: GET /api/auth/status must refresh OS lock state so viewers recover after idle unlock"
    );

    // 4) Iter-7 P2-C3: Short view_token + max_web_viewers=1 MUST return 400 WITHOUT opening max_web_viewers!
    reg.set_max_web_viewers(0);
    let bad_tok_body = r#"{"view_token":"ab","max_web_viewers":1}"#;
    let (st_bad_tok, _, _) = raw_http(
        addr,
        &format!(
            "POST /api/admin/settings HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {admin_cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_tok_body}",
            bad_tok_body.len()
        ),
    );
    assert_eq!(st_bad_tok, 400);
    assert_eq!(
        reg.max_web_viewers(), 0,
        "Iter-7 P2-C3: rejected short view_token must NOT leave max_web_viewers mutated to 1"
    );

    // 5) Iter-7 P2-C1: POST /api/admin/settings { reset_video: true } under corrupt YAML MUST return
    //    409 Conflict WITHOUT flipping client_cursor!
    reg.set_client_cursor(true);
    let tmp_corrupt = tmp_dir.join("corrupt_i7.yaml");
    std::fs::write(&tmp_corrupt, "trusted_devices:\n  - [broken\n").unwrap();
    let mut cfg_c = test_config();
    cfg_c.config_file = Some(tmp_corrupt.display().to_string());
    let reg_c = Arc::new(SessionRegistry::new(cfg_c, Arc::new(MockBackend::new())));
    reg_c.set_client_cursor(true);
    let stop_c = Arc::new(AtomicBool::new(false));
    let mut web_c = start_web_server(
        "127.0.0.1:0",
        Some("adm-c7".into()),
        None,
        reg_c.clone(),
        LogBuffer::new(),
        stop_c.clone(),
    )
    .unwrap();
    let (_, ac_c, _) = raw_http(
        web_c.addr,
        &raw_login_req(web_c.addr, "adm-c7"),
    );
    let adm_c_cookie = ac_c.into_iter().find(|c| c.starts_with("idis_admin=")).unwrap();
    let rv_body = r#"{"reset_video":true}"#;
    let (st_rv, _, _) = raw_http(
        web_c.addr,
        &format!(
            "POST /api/admin/settings HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nCookie: {adm_c_cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rv_body}",
            web_c.addr, web_c.addr, rv_body.len()
        ),
    );
    assert_eq!(st_rv, 409, "Iter-7 P2-C1: reset_video under corrupt YAML must return 409 Conflict");
    assert!(reg_c.is_client_cursor(), "Iter-7 P2-C1: failed reset_video must NOT mutate client_cursor");
    stop_c.store(true, Ordering::SeqCst);
    reg_c.close_all();
    web_c.stop();

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    wifi.stop();
    web.stop();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn web_admin_virtual_displays_browse_popup_and_per_viewer_screen_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_call_full(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let body_str = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nConnection: close\r\n",
            addr.port(),
            addr.port()
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !body_str.is_empty() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_str.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(body_str);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (hdr, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (code, hdr.to_string(), b.to_string())
    }

    fn extract_cookie(hdr: &str, name: &str) -> Option<String> {
        let prefix = format!("{name}=");
        for line in hdr.lines() {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("set-cookie:") {
                let val = line.split_once(':')?.1.trim();
                let first = val.split(';').next()?.trim();
                if first.starts_with(&prefix) {
                    return Some(first.to_string());
                }
            }
        }
        None
    }

    fn ws_open_path(addr: SocketAddr, path: &str, cookie: &str) -> TcpStream {
        let mut ws = TcpStream::connect(addr).unwrap();
        ws.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n",
            addr.port(),
            addr.port()
        );
        ws.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        let hs = String::from_utf8_lossy(&hdr);
        assert!(hs.contains("101 Switching Protocols"), "WS upgrade failed: {hs}");
        ws
    }

    fn ws_read(ws: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
        let mut h = [0u8; 2];
        if ws.read_exact(&mut h).is_err() {
            return None;
        }
        let op = h[0] & 0x0f;
        let len7 = (h[1] & 0x7f) as usize;
        let len = if len7 < 126 {
            len7
        } else if len7 == 126 {
            let mut ext = [0u8; 2];
            ws.read_exact(&mut ext).ok()?;
            u16::from_be_bytes(ext) as usize
        } else {
            let mut ext = [0u8; 8];
            ws.read_exact(&mut ext).ok()?;
            u64::from_be_bytes(ext) as usize
        };
        let mut payload = vec![0u8; len];
        ws.read_exact(&mut payload).ok()?;
        Some((op, payload))
    }

    let mut cfg = test_config();
    cfg.max_web_viewers = 0;
    let mock = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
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

    // 0) Removed window-routing mutation endpoint MUST return 404; read-only single-window listing returns 200
    assert_eq!(http_call_full(addr, "GET", "/api/admin/windows", None, None).0, 200);
    assert_eq!(
        http_call_full(addr, "POST", "/api/admin/window-rules/upsert", None, Some("{}")).0,
        404
    );

    // 1) Create ephemeral virtual display via POST /api/admin/virtual-displays
    let (code, _, body) = http_call_full(
        addr,
        "POST",
        "/api/admin/virtual-displays",
        None,
        Some(r#"{"name":"预览屏","width":1280,"height":720}"#),
    );
    assert_eq!(code, 200, "create virtual display failed: {body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let vd_id = created["virtual_display"]["id"].as_u64().unwrap();
    let vd_display_id = created["virtual_display"]["display_id"].as_u64().unwrap() as u32;
    assert!(vd_display_id >= 100);

    // 2) GET /api/admin/screens lists main + virtual display
    let (code, _, screens_body) = http_call_full(addr, "GET", "/api/admin/screens", None, None);
    assert_eq!(code, 200);
    let screens_json: serde_json::Value = serde_json::from_str(&screens_body).unwrap();
    let screens = screens_json["screens"].as_array().unwrap();
    assert!(screens.iter().any(|s| s["kind"] == "main"));
    assert!(screens.iter().any(|s| s["kind"] == "virtual" && s["name"] == "预览屏"));

    // 3) Admin clicks "浏览" even while max_web_viewers == 0 and view_token == None!
    let vd_screen_id = format!("vd:{vd_id}");
    let browse_body_req = format!(r#"{{"screen_id":"{vd_screen_id}"}}"#);
    let (code, _, browse_body) = http_call_full(
        addr,
        "POST",
        "/api/admin/screens/browse",
        None,
        Some(&browse_body_req),
    );
    assert_eq!(code, 200, "browse virtual display failed: {browse_body}");
    let browse_json: serde_json::Value = serde_json::from_str(&browse_body).unwrap();
    let ticket_path = browse_json["path"].as_str().unwrap().to_string();
    let viewer_port = browse_json["viewer_port"].as_u64().unwrap() as u16;
    assert_eq!(browse_json["screen_id"], vd_screen_id);
    assert!(browse_json["screen_label"].as_str().unwrap().contains("预览屏"));
    assert_eq!(
        reg.max_web_viewers(),
        0,
        "browsing a virtual display must NOT silently bump max_web_viewers from 0"
    );
    let vaddr = SocketAddr::from(([127, 0, 0, 1], viewer_port));
    assert!(web.viewer_addr().is_some(), "browse must dynamically open viewer listener");

    // 4) Exchange single-use ticket on viewer port -> 302 + idis_preview cookie; replay rejected!
    assert!(ticket_path.starts_with("/view?popup=1&screen=") && ticket_path.contains("&ticket="));
    let (r_code, r_hdr, _) = http_call_full(vaddr, "GET", &ticket_path, None, None);
    assert_eq!(r_code, 302, "ticket exchange must redirect: {r_hdr}");
    let preview_cookie = extract_cookie(&r_hdr, "idis_preview")
        .expect("ticket exchange must set idis_preview cookie");
    // Popup preview HTML with valid idis_preview cookie scopes frame-ancestors to admin port (for Document PiP iframe),
    // whereas normal unauthenticated/non-popup /view retains strict X-Frame-Options: DENY + frame-ancestors 'none'.
    let (pv_code, pv_hdr, _) = http_call_full(
        vaddr,
        "GET",
        &format!("/view?popup=1&screen=vd%3A{vd_id}"),
        Some(&preview_cookie),
        None,
    );
    assert_eq!(pv_code, 200);
    assert!(
        !pv_hdr.contains("X-Frame-Options: DENY")
            && pv_hdr.contains(&format!("http://127.0.0.1:{}", addr.port())),
        "authenticated popup preview must allow same-host admin Document PiP framing: {pv_hdr}"
    );
    let (norm_code, norm_hdr, _) = http_call_full(vaddr, "GET", "/view", None, None);
    assert_eq!(norm_code, 200);
    assert!(
        norm_hdr.contains("X-Frame-Options: DENY") && norm_hdr.contains("frame-ancestors 'none'"),
        "normal /view must retain strict X-Frame-Options: DENY and frame-ancestors 'none': {norm_hdr}"
    );

    let (_, replay_hdr, _) = http_call_full(vaddr, "GET", &ticket_path, None, None);
    assert!(
        extract_cookie(&replay_hdr, "idis_preview").is_none(),
        "single-use preview ticket must not be replayable"
    );

    // 5) Popup connects to /ws/stream?screen=vd:<id> with idis_preview cookie and receives fMP4 stream!
    let mut preview_ws = ws_open_path(vaddr, &format!("/ws/stream?screen=vd%3A{vd_id}"), &preview_cookie);
    let mut got_init = false;
    let mut got_bin = false;
    for _ in 0..16 {
        if let Some((op, payload)) = ws_read(&mut preview_ws) {
            if op == 0x1 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if v["type"] == "init" && v["target_screen"] == vd_screen_id {
                        got_init = true;
                    }
                }
            } else if op == 0x2 && !payload.is_empty() {
                got_bin = true;
            }
            if got_init && got_bin {
                break;
            }
        }
    }
    assert!(got_init && got_bin, "preview popup must receive init JSON + binary fMP4 frames");
    assert!(
        mock.recorded_capture_display_ids
            .lock()
            .unwrap()
            .contains(&vd_display_id),
        "browsing standalone virtual display must capture its exact display_id"
    );
    assert_eq!(
        mock.live_virtual_display_ids().len(),
        1,
        "browsing standalone virtual display must not spawn an extra ghost virtual display"
    );

    // 5b) Small virtual display resolution (480x320) is accepted cleanly and removable.
    let (small_code, _, small_body) = http_call_full(
        addr,
        "POST",
        "/api/admin/virtual-displays",
        None,
        Some(r#"{"name":"超小屏","width":480,"height":320}"#),
    );
    assert_eq!(small_code, 200, "small virtual display create failed: {small_body}");
    let small_json: serde_json::Value = serde_json::from_str(&small_body).unwrap();
    assert_eq!(small_json["virtual_display"]["width"], 480);
    assert_eq!(small_json["virtual_display"]["height"], 320);
    let small_id = small_json["virtual_display"]["id"].as_u64().unwrap();
    let (rm_code, _, _) = http_call_full(
        addr,
        "POST",
        "/api/admin/virtual-displays/remove",
        None,
        Some(&format!(r#"{{"id":{small_id}}}"#)),
    );
    assert_eq!(rm_code, 200);

    // 6) Enable regular Web viewer & dynamically reassign its watched screen via POST /api/admin/viewers/screen
    let (sc, _, sb) = http_call_full(
        addr,
        "POST",
        "/api/admin/settings",
        None,
        Some(r#"{"max_web_viewers":2,"view_token":"pw-screen-99"}"#),
    );
    assert_eq!(sc, 200, "enable web viewer failed: {sb}");
    let (lc, lhdr, lb) = http_call_full(
        vaddr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"pw-screen-99"}"#),
    );
    assert_eq!(lc, 200, "viewer login failed: {lb}");
    let viewer_cookie = extract_cookie(&lhdr, "idis_view").expect("viewer cookie missing");
    let mut viewer_ws = ws_open_path(vaddr, "/ws/stream", &viewer_cookie);
    // Read at least one frame to confirm subscription is live
    let _ = ws_read(&mut viewer_ws);
    let (_, _, st_body) = http_call_full(addr, "GET", "/api/admin/state", None, None);
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    let viewers = st_json["web_viewers"].as_array().unwrap();
    let regular_viewer = viewers
        .iter()
        .find(|v| v["target_screen"].is_null())
        .expect("regular viewer must appear in admin state");
    let regular_id = regular_viewer["id"].as_u64().unwrap();

    // Assign regular viewer -> vd:1
    let assign_req = format!(r#"{{"id":{regular_id},"screen_id":"{vd_screen_id}"}}"#);
    let (ac, _, ab) = http_call_full(
        addr,
        "POST",
        "/api/admin/viewers/screen",
        None,
        Some(&assign_req),
    );
    assert_eq!(ac, 200, "assign viewer screen failed: {ab}");
    let assign_json: serde_json::Value = serde_json::from_str(&ab).unwrap();
    assert_eq!(assign_json["target_screen"], vd_screen_id);

    // Regular viewer WS must receive a live `source` / `init` notification for `vd:<id>`
    let mut saw_switched = false;
    for _ in 0..24 {
        if let Some((op, payload)) = ws_read(&mut viewer_ws) {
            if op == 0x1 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if v["target_screen"] == vd_screen_id {
                        saw_switched = true;
                        break;
                    }
                }
            }
        }
    }
    assert!(saw_switched, "viewer WS must receive target_screen switch notification");

    // 6.5) Deactivate virtual display via POST /api/admin/virtual-displays/toggle ->
    //      preserves entry & serial_num, hides from /api/admin/screens, rejects browse,
    //      and re-activates with identical serial_num!
    let orig_serial = created["virtual_display"]["serial_num"].as_u64().unwrap_or(0);
    assert!(orig_serial > 0, "virtual_display must report non-zero serial_num");
    let deact_payload = format!(r#"{{"id":{vd_id},"active":false}}"#);
    let (dc, _, db) = http_call_full(
        addr,
        "POST",
        "/api/admin/virtual-displays/toggle",
        None,
        Some(&deact_payload),
    );
    assert_eq!(dc, 200, "deactivate virtual display failed: {db}");
    let deact_json: serde_json::Value = serde_json::from_str(&db).unwrap();
    assert_eq!(deact_json["virtual_display"]["active"], false);
    assert_eq!(deact_json["virtual_display"]["display_id"], 0);
    assert_eq!(deact_json["virtual_display"]["serial_num"], orig_serial);
    assert!(
        !deact_json["screens"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == vd_screen_id),
        "inactive virtual display must be excluded from live screens list"
    );
    assert!(!reg.has_standalone_virtual_displays());

    let browse_inactive_req = format!(r#"{{"screen_id":"{vd_screen_id}"}}"#);
    let (bic, _, bib) = http_call_full(
        addr,
        "POST",
        "/api/admin/screens/browse",
        None,
        Some(&browse_inactive_req),
    );
    assert_eq!(bic, 400, "browsing an inactive virtual display must return 400, got: {bib}");

    let react_payload = format!(r#"{{"id":{vd_id},"active":true}}"#);
    let (rc, _, rb) = http_call_full(
        addr,
        "POST",
        "/api/admin/virtual-displays/toggle",
        None,
        Some(&react_payload),
    );
    assert_eq!(rc, 200, "reactivate virtual display failed: {rb}");
    let react_json: serde_json::Value = serde_json::from_str(&rb).unwrap();
    assert_eq!(react_json["virtual_display"]["active"], true);
    assert!(react_json["virtual_display"]["display_id"].as_u64().unwrap_or(0) > 0);
    assert_eq!(react_json["virtual_display"]["serial_num"], orig_serial);
    assert!(
        react_json["screens"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == vd_screen_id),
        "reactivated virtual display must reappear in live screens list"
    );
    assert!(reg.has_standalone_virtual_displays());

    // 7) Destroy virtual display -> kicks preview popup & cleans up cleanly
    let rm_payload = format!(r#"{{"id":{vd_id}}}"#);
    let (code, _, _) = http_call_full(
        addr,
        "POST",
        "/api/admin/virtual-displays/remove",
        None,
        Some(&rm_payload),
    );
    assert_eq!(code, 200);
    assert!(!reg.has_standalone_virtual_displays());

    drop(preview_ws);
    drop(viewer_ws);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}


#[test]
fn web_admin_and_dynamic_viewer_port_separation_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_call_with_host(
        addr: SocketAddr,
        method: &str,
        path: &str,
        host: Option<&str>,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let host_val = host
            .map(ToString::to_string)
            .unwrap_or_else(|| addr.to_string());
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_val}\r\nOrigin: http://{host_val}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, head.to_string(), resp_body.to_string())
    }

    fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        http_call_with_host(addr, method, path, None, cookie, body)
    }

    let mock = Arc::new(MockBackend::new());
    let mut cfg = test_config();
    cfg.max_web_viewers = 0;
    let reg = Arc::new(SessionRegistry::new(cfg, mock));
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
    let admin_addr = web.addr;

    // 1) Default state: Admin listens on 127.0.0.1:<port>, dynamic Viewer listener is CLOSED
    assert!(admin_addr.ip().is_loopback());
    assert!(web.viewer_addr().is_none());
    assert_eq!(http_call(admin_addr, "GET", "/", None, None).0, 200);
    // Unauthenticated GET /view on Admin port (non-loopback Host bypasses loopback auto-admin)
    // redirects to login (`/?next=%2Fview`) without serving viewer.html or opening the viewer port.
    let (v_unauth_code, v_unauth_head, v_unauth_body) = http_call_with_host(
        admin_addr,
        "GET",
        "/view",
        Some("remote.example.com"),
        None,
        None,
    );
    assert_eq!(v_unauth_code, 302);
    assert!(
        v_unauth_head.contains("Location: /?next=%2Fview"),
        "unauthenticated Admin /view must redirect to login, got headers:\n{v_unauth_head}"
    );
    assert!(
        !v_unauth_body.contains("screenVideo"),
        "Admin /view must never serve viewer.html"
    );
    assert!(
        web.viewer_addr().is_none(),
        "unauthenticated Admin /view must NOT open dynamic viewer listener"
    );
    assert_eq!(http_call(admin_addr, "GET", "/screen", None, None).0, 404);
    assert_eq!(
        http_call(admin_addr, "POST", "/api/view/login", None, Some(r#"{"token":"abcd"}"#)).0,
        404
    );
    assert_eq!(http_call(admin_addr, "GET", "/ws/stream", None, None).0, 404);
    let (st_code, _, st_body) = http_call(admin_addr, "GET", "/api/admin/state", None, None);
    assert_eq!(st_code, 200);
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["connection"]["web_viewer_listening"], false);
    assert!(st_json["connection"]["web_viewer_port"].is_null());
    assert_eq!(st_json["connection"]["web_viewer_urls"].as_array().unwrap().len(), 0);

    // 2) Turning on Web viewing (max_web_viewers=2 + view_token) opens random port on 0.0.0.0
    let (code, _, set_body) = http_call(
        admin_addr,
        "POST",
        "/api/admin/settings",
        None,
        Some(r#"{"max_web_viewers":2,"view_token":"split-view-99"}"#),
    );
    assert_eq!(code, 200, "settings failed: {set_body}");
    let set_json: serde_json::Value = serde_json::from_str(&set_body).unwrap();
    let raw_vaddr = web
        .viewer_addr()
        .expect("dynamic Viewer listener must open on 0.0.0.0:<random>");
    assert!(raw_vaddr.ip().is_unspecified(), "viewer must bind 0.0.0.0, got {raw_vaddr}");
    assert_ne!(raw_vaddr.port(), admin_addr.port());
    assert_eq!(set_json["web_viewer_listening"], true);
    assert_eq!(set_json["web_viewer_port"], raw_vaddr.port());
    assert_eq!(set_json["web_viewer_bind"], format!("0.0.0.0:{}", raw_vaddr.port()));

    let vaddr = SocketAddr::from(([127, 0, 0, 1], raw_vaddr.port()));
    let (st_code2, _, st_body2) = http_call(admin_addr, "GET", "/api/admin/state", None, None);
    assert_eq!(st_code2, 200);
    let st_json2: serde_json::Value = serde_json::from_str(&st_body2).unwrap();
    assert_eq!(st_json2["connection"]["web_viewer_listening"], true);
    assert_eq!(st_json2["connection"]["web_viewer_port"], raw_vaddr.port());
    assert!(
        st_json2["connection"]["web_viewer_urls"][0]
            .as_str()
            .unwrap()
            .contains(&format!(":{}/view", raw_vaddr.port()))
    );

    // 3) Viewer port strictly serves Viewer routes ONLY (never grants loopback auto-admin!)
    let (c_root, h_root, _) = http_call(vaddr, "GET", "/?token=abc", None, None);
    assert_eq!(c_root, 302);
    assert!(h_root.contains("Location: /view?token=abc"), "got headers:\n{h_root}");
    assert_eq!(http_call(vaddr, "GET", "/view", None, None).0, 200);
    assert_eq!(http_call(vaddr, "GET", "/admin", None, None).0, 404);
    assert_eq!(http_call(vaddr, "GET", "/api/admin/state", None, None).0, 404);
    assert_eq!(
        http_call(vaddr, "POST", "/api/admin/settings", None, Some(r#"{"allow_input":true}"#)).0,
        404
    );
    let (c_auth, _, auth_body) = http_call(vaddr, "GET", "/api/auth/status", None, None);
    assert_eq!(c_auth, 200);
    let auth_v: serde_json::Value = serde_json::from_str(&auth_body).unwrap();
    assert_eq!(auth_v["admin_logged_in"], false, "Viewer port must NEVER grant loopback auto-admin");
    assert_eq!(auth_v["viewer_logged_in"], false);

    // 4) Low-power mode closes the random port immediately; exiting low-power re-opens it
    let (c_lp, _, _) = http_call(admin_addr, "POST", "/api/admin/settings", None, Some(r#"{"low_power":true}"#));
    assert_eq!(c_lp, 200);
    assert!(web.viewer_addr().is_none(), "low_power=true must close viewer port");
    assert!(
        TcpStream::connect_timeout(&vaddr, Duration::from_millis(300)).is_err(),
        "old viewer port {vaddr} must be closed under low_power"
    );
    let (c_lp_off, _, _) = http_call(admin_addr, "POST", "/api/admin/settings", None, Some(r#"{"low_power":false}"#));
    assert_eq!(c_lp_off, 200);
    let raw_vaddr2 = web
        .viewer_addr()
        .expect("exiting low_power must re-open dynamic 0.0.0.0 viewer port");
    assert!(raw_vaddr2.ip().is_unspecified());
    let vaddr2 = SocketAddr::from(([127, 0, 0, 1], raw_vaddr2.port()));
    assert_eq!(http_call(vaddr2, "GET", "/view", None, None).0, 200);

    // 5) Closing Web viewing (`max_web_viewers: 0`) closes the random port immediately
    let (c_off, _, off_body) = http_call(
        admin_addr,
        "POST",
        "/api/admin/settings",
        None,
        Some(r#"{"max_web_viewers":0}"#),
    );
    assert_eq!(c_off, 200, "disable failed: {off_body}");
    assert!(web.viewer_addr().is_none(), "max_web_viewers=0 must close viewer port");
    assert!(
        TcpStream::connect_timeout(&vaddr2, Duration::from_millis(300)).is_err(),
        "closed viewer port {vaddr2} must refuse new connections"
    );

    // 6) Re-opening then clicking `disable_view_token: true` also closes the random port
    let (c_on, _, _) = http_call(admin_addr, "POST", "/api/admin/settings", None, Some(r#"{"max_web_viewers":1}"#));
    assert_eq!(c_on, 200);
    let vaddr3 = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));
    assert_eq!(http_call(vaddr3, "GET", "/view", None, None).0, 200);
    let (c_dt, _, _) = http_call(
        admin_addr,
        "POST",
        "/api/admin/settings",
        None,
        Some(r#"{"disable_view_token":true}"#),
    );
    assert_eq!(c_dt, 200);
    assert!(web.viewer_addr().is_none(), "disable_view_token must close viewer port");
    assert!(TcpStream::connect_timeout(&vaddr3, Duration::from_millis(300)).is_err());

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}


#[test]
fn wifi_port_dynamic_toggle_and_port_idle_auto_close_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, cookies, resp_body.to_string())
    }

    let mock = Arc::new(MockBackend::new());
    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.max_web_viewers = 0;
    cfg.port_idle_close_secs = 0;
    let reg = Arc::new(SessionRegistry::new(cfg, mock));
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
    let admin_addr = web.addr;
    let wifi_ctrl = web.wifi_controller();

    // 1) Initially both iPad Wi-Fi port and Web Viewer port are CLOSED
    assert!(!wifi_ctrl.is_running());
    assert!(web.viewer_addr().is_none());

    // 2) Dynamically turn ON iPad Wi-Fi port via Admin API -> opens real telemetry/data listeners!
    let (code, _, body) = http_call(
        admin_addr,
        "POST",
        "/api/admin/settings",
        None,
        Some(r#"{"wifi_enabled":true}"#),
    );
    assert_eq!(code, 200, "enabling wifi failed: {body}");
    let (tel_addr, data_addr) = wifi_ctrl.addrs().expect("Wi-Fi listener must be open");
    assert!(TcpStream::connect_timeout(&tel_addr, Duration::from_millis(300)).is_ok());
    assert!(TcpStream::connect_timeout(&data_addr, Duration::from_millis(300)).is_ok());
    let (_, _, st_body) = http_call(admin_addr, "GET", "/api/admin/state", None, None);
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["connection"]["wifi_enabled"], true);
    assert_eq!(st_json["settings"]["wifi_enabled"], true);
    assert_eq!(st_json["host"]["wifi"], true);

    // 3) Dynamically turn OFF iPad Wi-Fi port -> closes listeners immediately!
    let (code, _, _) = http_call(
        admin_addr,
        "POST",
        "/api/admin/settings",
        None,
        Some(r#"{"wifi_enabled":false}"#),
    );
    assert_eq!(code, 200);
    assert!(!wifi_ctrl.is_running());
    assert!(TcpStream::connect_timeout(&tel_addr, Duration::from_millis(300)).is_err());

    // 4) Idle auto-close: open BOTH Wi-Fi + Web Viewer, connect 1 active Web viewer, set port_idle_close_secs=1:
    //    - Idle Wi-Fi port (0 clients) MUST auto-close after 1s
    //    - Active Web Viewer port (1 client) MUST STAY OPEN
    //    - Once the Web viewer disconnects, Web Viewer port MUST auto-close after 1s while keeping view_token!
    let (code, _, _) = http_call(
        admin_addr,
        "POST",
        "/api/admin/settings",
        None,
        Some(r#"{"wifi_enabled":true,"max_web_viewers":2,"view_token":"idle-tok-99"}"#),
    );
    assert_eq!(code, 200);
    let (tel_addr2, _) = wifi_ctrl.addrs().expect("Wi-Fi port must re-open");
    let vaddr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));
    let (cv, vc, _) = http_call(
        vaddr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"idle-tok-99"}"#),
    );
    assert_eq!(cv, 200);
    let v_cookie = vc.into_iter().find(|c| c.starts_with("idis_view=")).unwrap();
    let mut ws = TcpStream::connect(vaddr).unwrap();
    ws.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let ws_req = format!(
        "GET /ws/stream HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {v_cookie}\r\n\r\n"
    );
    ws.write_all(ws_req.as_bytes()).unwrap();
    let mut hdr = Vec::new();
    let mut b = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut b).unwrap();
        hdr.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&hdr).contains("101 Switching Protocols"));
    assert_eq!(reg.active_web_viewers(), 1);

    let (code, _, _) = http_call(
        admin_addr,
        "POST",
        "/api/admin/settings",
        None,
        Some(r#"{"port_idle_close_secs":1}"#),
    );
    assert_eq!(code, 200);
    assert_eq!(reg.port_idle_close_secs(), 1);

    // Wait up to 6s for idle Wi-Fi port to auto-close (generous ceiling for busy CI runners)
    let mut wifi_auto_closed = false;
    for _ in 0..120 {
        if !wifi_ctrl.is_running() {
            wifi_auto_closed = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(wifi_auto_closed, "idle iPad Wi-Fi port must auto-close after port_idle_close_secs=1");
    assert!(TcpStream::connect_timeout(&tel_addr2, Duration::from_millis(250)).is_err());
    // Active Web Viewer port MUST still be open!
    assert!(
        web.viewer_addr().is_some(),
        "Web Viewer port with an active WS client must NOT auto-close"
    );

    // Drop the active Web viewer -> Web Viewer port MUST auto-close after 1s while keeping view_token!
    drop(ws);
    let mut viewer_auto_closed = false;
    for _ in 0..120 {
        if web.viewer_addr().is_none() {
            viewer_auto_closed = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        viewer_auto_closed,
        "Web Viewer port must auto-close after last viewer disconnects + port_idle_close_secs=1"
    );
    assert!(TcpStream::connect_timeout(&vaddr, Duration::from_millis(250)).is_err());
    let (_, _, st_after) = http_call(admin_addr, "GET", "/api/admin/state", None, None);
    let st_after_json: serde_json::Value = serde_json::from_str(&st_after).unwrap();
    assert_eq!(st_after_json["settings"]["view_token_enabled"], true, "idle close must preserve view_token");
    assert_eq!(st_after_json["connection"]["web_viewer_listening"], false);

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}


#[test]
fn macos_permission_guidance_and_capture_error_lifecycle_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, cookies, resp_body.to_string())
    }

    let mock = Arc::new(MockBackend::new());
    mock.screen_recording_permission_required
        .store(true, Ordering::Release);
    mock.screen_recording_granted
        .store(false, Ordering::Release);
    mock.accessibility_permission_required
        .store(true, Ordering::Release);
    mock.accessibility_granted.store(false, Ordering::Release);

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.web_screen_mode = Some(idis::config::WebScreenMode::Independent);
    cfg.max_web_viewers = 2;
    cfg.web_require_approval = false;
    cfg.auto_accept = true;
    cfg.port_idle_close_secs = 0;

    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        None,
        Some("perm-tok-1".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;
    let wifi_ctrl = web.wifi_controller();
    let (cw, _, _) = http_call(
        admin_addr,
        "POST",
        "/api/admin/settings",
        None,
        Some(r#"{"wifi_enabled":true}"#),
    );
    assert_eq!(cw, 200);
    let (tel_addr, data_addr) = wifi_ctrl.addrs().expect("Wi-Fi listener must open");

    // 1) Initial /api/admin/state must disclose missing Screen Recording & Accessibility permissions + executable_path
    let (c0, _, body0) = http_call(admin_addr, "GET", "/api/admin/state", None, None);
    assert_eq!(c0, 200);
    let st0: serde_json::Value = serde_json::from_str(&body0).unwrap();
    assert_eq!(
        st0["host"]["capabilities"]["screen_recording_permission_required"],
        true
    );
    assert_eq!(
        st0["host"]["capabilities"]["screen_recording_granted"],
        false
    );
    assert_eq!(
        st0["host"]["capabilities"]["accessibility_permission_required"],
        true
    );
    assert_eq!(st0["host"]["capabilities"]["accessibility_granted"], false);
    assert!(
        st0["host"]["executable_path"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "admin state must include host.executable_path so user knows which binary to tick in System Settings"
    );
    assert!(st0["host"]["last_capture_error"].is_null());

    // 2) Connecting an iPad while Screen Recording is denied must fail cleanly and record `screen_recording_denied`
    let mut tel = TcpStream::connect(tel_addr).unwrap();
    tel.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let hs_pkt = make_handshake_packet_custom("PERM-UID-1", "PermTest-iPad", 1024, 768, "5");
    write_canal_block(&mut tel, &hs_pkt).unwrap();
    let mut got_port = false;
    for _ in 0..4 {
        if let Some(blk) = read_canal_block(&mut tel).unwrap() {
            if let Ok(pkt) = MessagePacket::decode(&blk) {
                if pkt.name_method == "VideoServiceAccessibleOnPort" {
                    got_port = true;
                    break;
                }
            }
        }
    }
    assert!(got_port, "expected VideoServiceAccessibleOnPort after handshake");
    let _data = TcpStream::connect(data_addr).unwrap();

    // Wait briefly for start_capture() to fail & record last_capture_error
    let mut saw_perm_err = false;
    for _ in 0..40 {
        let (_, _, b) = http_call(admin_addr, "GET", "/api/admin/state", None, None);
        let j: serde_json::Value = serde_json::from_str(&b).unwrap();
        if j["host"]["last_capture_error"]["code"] == "screen_recording_denied" {
            assert_eq!(j["host"]["last_capture_error"]["source"], "ipad");
            assert!(
                j["host"]["last_capture_error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("屏幕录制")
            );
            saw_perm_err = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        saw_perm_err,
        "iPad capture failure when Screen Recording is denied must surface code=screen_recording_denied in admin state"
    );
    drop(_data);
    drop(tel);

    // 3) Admin triggers guided permission approval buttons -> backend hooks invoked with clear Chinese guidance
    let (cr1, _, rb1) = http_call(
        admin_addr,
        "POST",
        "/api/admin/permissions/request",
        None,
        Some(r#"{"kind":"screen_recording"}"#),
    );
    assert_eq!(cr1, 200);
    let rj1: serde_json::Value = serde_json::from_str(&rb1).unwrap();
    assert_eq!(rj1["ok"], true);
    assert!(rj1["message"].as_str().unwrap_or("").contains("屏幕录制"));

    let (cr2, _, rb2) = http_call(
        admin_addr,
        "POST",
        "/api/admin/permissions/request",
        None,
        Some(r#"{"kind":"accessibility"}"#),
    );
    assert_eq!(cr2, 200);
    let rj2: serde_json::Value = serde_json::from_str(&rb2).unwrap();
    assert_eq!(rj2["ok"], true);
    assert!(rj2["message"].as_str().unwrap_or("").contains("辅助功能"));
    assert_eq!(
        *mock.recorded_permission_requests.lock().unwrap(),
        vec!["screen_recording".to_string(), "accessibility".to_string()]
    );

    // 4) Simulate user granting permission + clicking "重新检测权限" -> auto-clears screen_recording_denied!
    mock.auto_grant_screen_recording_on_recheck
        .store(true, Ordering::Release);
    let (cr3, _, rb3) = http_call(
        admin_addr,
        "POST",
        "/api/admin/permissions/request",
        None,
        Some(r#"{"kind":"recheck"}"#),
    );
    assert_eq!(cr3, 200);
    let rj3: serde_json::Value = serde_json::from_str(&rb3).unwrap();
    assert_eq!(rj3["capabilities"]["screen_recording_granted"], true);
    assert!(
        rj3["last_capture_error"].is_null(),
        "recheck after Screen Recording is granted must auto-clear screen_recording_denied"
    );
    assert_eq!(mock.recheck_permission_calls.load(Ordering::Acquire), 1);

    // 5) Transient non-permission capture error -> code=capture_failed, dismissable AND auto-cleared on next success
    mock.fail_next_start_capture.store(true, Ordering::Release);
    let vaddr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));
    let (cv, vc, _) = http_call(
        vaddr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"perm-tok-1"}"#),
    );
    assert_eq!(cv, 200);
    let v_cookie = vc.into_iter().find(|c| c.starts_with("idis_view=")).unwrap();
    let mut ws_fail = TcpStream::connect(vaddr).unwrap();
    ws_fail
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let ws_req = format!(
        "GET /ws/stream HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {v_cookie}\r\n\r\n"
    );
    ws_fail.write_all(ws_req.as_bytes()).unwrap();
    let mut resp_buf = [0u8; 512];
    let _ = ws_fail.read(&mut resp_buf);
    drop(ws_fail);

    let (_, _, st_fail_b) = http_call(admin_addr, "GET", "/api/admin/state", None, None);
    let st_fail: serde_json::Value = serde_json::from_str(&st_fail_b).unwrap();
    assert_eq!(st_fail["host"]["last_capture_error"]["code"], "capture_failed");
    assert_eq!(st_fail["host"]["last_capture_error"]["source"], "web");

    // Dismiss error explicitly
    let (cd, _, db) = http_call(
        admin_addr,
        "POST",
        "/api/admin/permissions/request",
        None,
        Some(r#"{"kind":"dismiss_capture_error"}"#),
    );
    assert_eq!(cd, 200);
    let dj: serde_json::Value = serde_json::from_str(&db).unwrap();
    assert!(dj["last_capture_error"].is_null());

    // Fail once more, then connect successfully -> must auto-clear last_capture_error!
    mock.fail_next_start_capture.store(true, Ordering::Release);
    let mut ws_fail2 = TcpStream::connect(vaddr).unwrap();
    ws_fail2.write_all(ws_req.as_bytes()).unwrap();
    let _ = ws_fail2.read(&mut resp_buf);
    drop(ws_fail2);
    let (_, _, st_fail2_b) = http_call(admin_addr, "GET", "/api/admin/state", None, None);
    let st_fail2: serde_json::Value = serde_json::from_str(&st_fail2_b).unwrap();
    assert_eq!(st_fail2["host"]["last_capture_error"]["code"], "capture_failed");

    let mut ws_ok = TcpStream::connect(vaddr).unwrap();
    ws_ok
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    ws_ok.write_all(ws_req.as_bytes()).unwrap();
    let mut hdr = Vec::new();
    let mut b1 = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") {
        ws_ok.read_exact(&mut b1).unwrap();
        hdr.push(b1[0]);
    }
    assert!(String::from_utf8_lossy(&hdr).contains("101 Switching Protocols"));
    let (_, _, st_ok_b) = http_call(admin_addr, "GET", "/api/admin/state", None, None);
    let st_ok: serde_json::Value = serde_json::from_str(&st_ok_b).unwrap();
    assert!(
        st_ok["host"]["last_capture_error"].is_null(),
        "successful capture must auto-clear previous last_capture_error"
    );

    drop(ws_ok);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}


#[test]
fn edge_gesture_lock_host_and_close_web_sharing_e2e() {
    use idis::user_config::{EdgeGesturesConfig, GestureAction};
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, cookies, resp_body.to_string())
    }

    let mock = Arc::new(MockBackend::new());
    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.max_web_viewers = 2;
    cfg.web_screen_mode = Some(idis::config::WebScreenMode::Independent);
    cfg.web_require_approval = false;
    cfg.auto_accept = true;
    cfg.allow_input = false; // Must still work while touch-locked!
    cfg.port_idle_close_secs = 0;

    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    reg.set_gestures_config(EdgeGesturesConfig {
        enabled: true,
        edge_zone_pct: 10,
        min_swipe_pct: 8,
        screenshot_dir: String::new(),
        move_cursor_on_hotkey: false,
        left_top_swipe_right: GestureAction::CloseWebSharing,
        left_bottom_swipe_right: GestureAction::LockHost,
        right_top_swipe_left: GestureAction::None,
        right_bottom_swipe_left: GestureAction::None,
        ..Default::default()
    })
    .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        None,
        Some("share-tok-7".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;
    let wifi_ctrl = web.wifi_controller();
    assert_eq!(
        http_call(
            admin_addr,
            "POST",
            "/api/admin/settings",
            None,
            Some(r#"{"wifi_enabled":true}"#)
        )
        .0,
        200
    );
    let (tel_addr, data_addr) = wifi_ctrl.addrs().expect("Wi-Fi listener must open");

    // 1) Connect an active Web viewer on the dynamic viewer port
    let vaddr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));
    let (cv, vc, _) = http_call(
        vaddr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"share-tok-7"}"#),
    );
    assert_eq!(cv, 200);
    let v_cookie = vc.into_iter().find(|c| c.starts_with("idis_view=")).unwrap();
    let mut ws = TcpStream::connect(vaddr).unwrap();
    ws.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let ws_req = format!(
        "GET /ws/stream HTTP/1.1\r\nHost: {vaddr}\r\nOrigin: http://{vaddr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {v_cookie}\r\n\r\n"
    );
    ws.write_all(ws_req.as_bytes()).unwrap();
    let mut hdr = Vec::new();
    let mut b1 = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut b1).unwrap();
        hdr.push(b1[0]);
    }
    assert!(String::from_utf8_lossy(&hdr).contains("101 Switching Protocols"));
    assert_eq!(reg.active_web_viewers(), 1);

    // 2) Connect iPad over Wi-Fi (1024x768)
    let mut tel = TcpStream::connect(tel_addr).unwrap();
    tel.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    write_canal_block(
        &mut tel,
        &make_handshake_packet_custom("GEST-LOCK-1", "Gesture-iPad", 1024, 768, "5"),
    )
    .unwrap();
    for _ in 0..4 {
        if let Some(blk) = read_canal_block(&mut tel).unwrap() {
            if let Ok(pkt) = MessagePacket::decode(&blk) {
                if pkt.name_method == "VideoServiceAccessibleOnPort" {
                    break;
                }
            }
        }
    }
    let mut data = TcpStream::connect(data_addr).unwrap();
    data.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    // Wait until iPad session is streaming
    let _ = read_canal_block(&mut data).unwrap();

    // 3) Swipe left-top -> right: CloseWebSharing disables view_token, closes viewer port, kicks viewer!
    write_canal_block(&mut data, &make_touch_event_bytes(0, 12.0, 150.0)).unwrap();
    write_canal_block(&mut data, &make_touch_event_bytes(1, 260.0, 155.0)).unwrap();
    write_canal_block(&mut data, &make_touch_event_bytes(3, 260.0, 155.0)).unwrap();
    let mut closed = false;
    for _ in 0..40 {
        if web.viewer_addr().is_none() && reg.active_web_viewers() == 0 {
            closed = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        closed,
        "CloseWebSharing edge gesture must close viewer port and disconnect active Web viewer"
    );
    let (_, _, st_b) = http_call(admin_addr, "GET", "/api/admin/state", None, None);
    let st_j: serde_json::Value = serde_json::from_str(&st_b).unwrap();
    assert_eq!(st_j["settings"]["view_token_enabled"], false);
    assert_eq!(st_j["connection"]["web_viewer_listening"], false);

    // 4) Swipe left-bottom -> right: LockHost locks the host OS screen!
    write_canal_block(&mut data, &make_touch_event_bytes(0, 12.0, 620.0)).unwrap();
    write_canal_block(&mut data, &make_touch_event_bytes(1, 260.0, 625.0)).unwrap();
    write_canal_block(&mut data, &make_touch_event_bytes(3, 260.0, 625.0)).unwrap();
    let mut locked = false;
    for _ in 0..40 {
        if mock.lock_host_screen_calls.load(Ordering::Acquire) == 1 && reg.is_host_screen_locked() {
            locked = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        locked,
        "LockHost edge gesture must invoke backend.lock_host_screen() and mark host locked"
    );

    drop(ws);
    drop(data);
    drop(tel);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}


#[test]
fn web_viewer_remote_control_mvp_e2e() {
    use idis::protocol::messages::InputEvent;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use std::time::Instant;

    fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, cookies, resp_body.to_string())
    }

    fn send_ws_text(ws: &mut TcpStream, msg: &str) {
        let payload = msg.as_bytes();
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x81);
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        ws.write_all(&frame).unwrap();
    }

    fn wait_for_control_state(ws: &mut TcpStream, expected: bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let mut h = [0u8; 2];
            if ws.read_exact(&mut h).is_err() {
                continue;
            }
            let opcode = h[0] & 0x0F;
            let len7 = (h[1] & 0x7F) as usize;
            let len = if len7 == 126 {
                let mut b = [0u8; 2];
                if ws.read_exact(&mut b).is_err() {
                    break;
                }
                u16::from_be_bytes(b) as usize
            } else if len7 == 127 {
                let mut b = [0u8; 8];
                if ws.read_exact(&mut b).is_err() {
                    break;
                }
                u64::from_be_bytes(b) as usize
            } else {
                len7
            };
            let mut body = vec![0u8; len];
            if ws.read_exact(&mut body).is_err() {
                break;
            }
            if opcode == 0x1 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                    if v.get("type").and_then(|t| t.as_str()) == Some("control_state")
                        && v.get("granted").and_then(|g| g.as_bool()) == Some(expected)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    let mut cfg = test_config();
    cfg.auto_accept = true;
    cfg.wifi = false;
    cfg.max_web_viewers = 4;
    cfg.web_screen_mode = Some(idis::config::WebScreenMode::Main);
    cfg.web_require_approval = false;
    cfg.port_idle_close_secs = 0;

    let mock = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        None,
        Some("ctrlview".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;
    let raw_viewer_addr = web.viewer_addr().expect("viewer listener must be open");
    let viewer_addr = SocketAddr::from(([127, 0, 0, 1], raw_viewer_addr.port()));

    let open_viewer = |addr: SocketAddr| -> TcpStream {
        let (st, cookies, _) = http_call(
            addr,
            "POST",
            "/api/view/login",
            None,
            Some(r#"{"token":"ctrlview"}"#),
        );
        assert_eq!(st, 200);
        let cookie = cookies
            .into_iter()
            .find(|c| c.starts_with("idis_view="))
            .expect("missing idis_view cookie");
        let mut ws = TcpStream::connect(addr).unwrap();
        ws.set_read_timeout(Some(Duration::from_millis(250))).unwrap();
        let req = format!(
            "GET /ws/stream HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n"
        );
        ws.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        while !hdr.ends_with(b"\r\n\r\n") {
            let mut b1 = [0u8; 1];
            ws.read_exact(&mut b1).unwrap();
            hdr.push(b1[0]);
        }
        assert!(String::from_utf8_lossy(&hdr).contains("101 Switching Protocols"));
        ws
    };

    let mut ws_a = open_viewer(viewer_addr);
    let mut ws_b = open_viewer(viewer_addr);
    let viewers = reg.list_web_viewers();
    assert_eq!(viewers.len(), 2);
    let id_a = viewers[0].id;
    let id_b = viewers[1].id;
    assert!(!viewers[0].can_control && !viewers[1].can_control);

    // 1) Unprivileged viewer A cannot inject input
    send_ws_text(&mut ws_a, r#"{"type":"input","kind":"down","x":0.5,"y":0.5}"#);
    thread::sleep(Duration::from_millis(80));
    assert!(
        mock.recorded_inputs.lock().unwrap().is_empty(),
        "unprivileged viewer must NOT be allowed to inject input"
    );

    // 2) Admin promotes Viewer A -> receives control_state(true) -> mouse/wheel/keyboard injected!
    let (st, _, _) = http_call(
        admin_addr,
        "POST",
        "/api/admin/viewers/control",
        None,
        Some(&format!(r#"{{"id":{id_a},"grant":true}}"#)),
    );
    assert_eq!(st, 200);
    assert!(
        wait_for_control_state(&mut ws_a, true),
        "Viewer A must receive control_state granted=true"
    );

    send_ws_text(&mut ws_a, r#"{"type":"input","kind":"move","x":0.25,"y":0.5}"#);
    send_ws_text(&mut ws_a, r#"{"type":"input","kind":"down","x":0.25,"y":0.5}"#);
    send_ws_text(&mut ws_a, r#"{"type":"input","kind":"drag","x":0.5,"y":0.5}"#);
    send_ws_text(&mut ws_a, r#"{"type":"input","kind":"wheel","x":0.5,"y":0.5,"dx":0,"dy":-10}"#);
    send_ws_text(&mut ws_a, r#"{"type":"input","kind":"key_text","text":"你好"}"#);
    send_ws_text(&mut ws_a, r#"{"type":"input","kind":"key_mod","ch":99,"modifiers":2}"#);

    let mut saw_all = false;
    for _ in 0..40 {
        let evs = mock.recorded_inputs.lock().unwrap().clone();
        if evs.iter().any(|e| matches!(e, InputEvent::MouseMoved { .. }))
            && evs.iter().any(|e| matches!(e, InputEvent::MouseDown { .. }))
            && evs.iter().any(|e| matches!(e, InputEvent::MouseDragged { .. }))
            && evs.iter().any(|e| matches!(e, InputEvent::Scroll { .. }))
            && evs.iter().any(|e| matches!(e, InputEvent::KeyText { text } if text == "你好"))
            && evs.iter().any(|e| matches!(e, InputEvent::KeyModified { ch: Some(99), modifiers: 2, .. }))
        {
            saw_all = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(saw_all, "authorized controller must inject move/down/drag/wheel/text/mod events");

    // 3) Promoting Viewer B while Viewer A is mid-drag revokes A AND synthesizes safety MouseUp!
    let (st, _, _) = http_call(
        admin_addr,
        "POST",
        "/api/admin/viewers/control",
        None,
        Some(&format!(r#"{{"id":{id_b},"grant":true}}"#)),
    );
    assert_eq!(st, 200);
    assert!(
        wait_for_control_state(&mut ws_a, false),
        "Viewer A must receive control_state granted=false on transfer"
    );
    assert!(
        wait_for_control_state(&mut ws_b, true),
        "Viewer B must receive control_state granted=true"
    );
    assert!(
        mock.recorded_inputs
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, InputEvent::MouseUp { .. })),
        "revoking a mid-drag controller must synthesize safety MouseUp"
    );

    // 4) Switching Viewer B's target screen auto-revokes control!
    let (st, _, _) = http_call(
        admin_addr,
        "POST",
        "/api/admin/viewers/screen",
        None,
        Some(&format!(r#"{{"id":{id_b},"screen_id":"main"}}"#)),
    );
    assert_eq!(st, 200);
    assert_eq!(reg.web_controller_id(), 0);
    assert!(
        wait_for_control_state(&mut ws_b, false),
        "switching controller target_screen must auto-revoke control"
    );

    // 5) Re-grant Viewer B, then toggling global allow_input=false acts as emergency stop!
    let (st, _, _) = http_call(
        admin_addr,
        "POST",
        "/api/admin/viewers/control",
        None,
        Some(&format!(r#"{{"id":{id_b},"grant":true}}"#)),
    );
    assert_eq!(st, 200);
    assert_eq!(reg.web_controller_id(), id_b);
    reg.set_input_allowed(true);
    reg.set_input_allowed(false);
    assert_eq!(reg.web_controller_id(), 0);

    drop(ws_a);
    drop(ws_b);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}


#[test]
fn trusted_device_global_ttl_renew_and_cleanup_e2e() {
    use idis::trust::TrustedDevice;
    use idis::user_config::UserConfigFile;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, resp_body.to_string())
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let stale_ts = now.saturating_sub(100 * 3600); // > 72h ago
    let fresh_ts = now.saturating_sub(24 * 3600); // 1 day ago (within 72h)

    let tmp_yaml = std::env::temp_dir().join(format!(
        "idis_trust_ttl_e2e_{}_{}.yaml",
        std::process::id(),
        now
    ));
    let seed_yaml = UserConfigFile {
        trusted_devices: vec![
            TrustedDevice {
                fingerprint: "fp:111111111111111111111111".to_string(),
                mac: String::new(),
                uid: "ipad-stale-1".to_string(),
                name: "Stale iPad".to_string(),
                model: "iPad13,4".to_string(),
                trusted_at: stale_ts,
                last_seen_at: None,
                ..Default::default()
            },
            TrustedDevice {
                fingerprint: "fp:222222222222222222222222".to_string(),
                mac: String::new(),
                uid: "fp:222222222222222222222222".to_string(),
                name: "Stale Chrome".to_string(),
                model: "Web Browser".to_string(),
                trusted_at: stale_ts,
                last_seen_at: None,
                ..Default::default()
            },
            TrustedDevice {
                fingerprint: "fp:333333333333333333333333".to_string(),
                mac: String::new(),
                uid: "fp:333333333333333333333333".to_string(),
                name: "Fresh Safari".to_string(),
                model: "Web Browser".to_string(),
                trusted_at: fresh_ts,
                last_seen_at: None,
                ..Default::default()
            },
            TrustedDevice {
                fingerprint: "fp:666666666666666666666666".to_string(),
                mac: String::new(),
                uid: "ipad-fresh-2".to_string(),
                name: "Fresh iPad".to_string(),
                model: "iPad14,5".to_string(),
                trusted_at: fresh_ts,
                last_seen_at: None,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    idis::user_config::save_yaml_file(&tmp_yaml, &seed_yaml).unwrap();

    let mut cfg = test_config();
    cfg.config_file = Some(tmp_yaml.to_string_lossy().to_string());
    cfg.wifi = false;
    cfg.max_web_viewers = 4;
    cfg.web_screen_mode = Some(idis::config::WebScreenMode::Main);
    cfg.port_idle_close_secs = 0;

    let mock = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg, mock));

    // Startup check prunes BOTH stale iPad and stale Web device uniformly, keeping fresh ones.
    assert!(!reg
        .trust_store()
        .is_trusted(Some("fp:111111111111111111111111")));
    assert!(!reg
        .trust_store()
        .is_trusted(Some("fp:222222222222222222222222")));
    assert!(reg
        .trust_store()
        .is_trusted(Some("fp:333333333333333333333333")));
    assert!(reg
        .trust_store()
        .is_trusted(Some("fp:666666666666666666666666")));

    // Reconnecting valid device resets its remaining validity to the global TTL (~72h from now).
    assert!(reg.refresh_trusted_devices(Some("fp:333333333333333333333333")).0);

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

    // 1) Admin state exposes global defaults + uniform expires_at for all trusted devices
    let (st, body) = http_call(web.addr, "GET", "/api/admin/state", None);
    assert_eq!(st, 200);
    let state: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(state["settings"]["trust_ttl_hours"], 72);
    assert_eq!(state["settings"]["trust_cleanup_mins"], 120);
    assert_eq!(state["cli_config"]["trust_ttl_hours"], 72);
    assert_eq!(state["cli_config"]["trust_cleanup_mins"], 120);
    let devices = state["trusted_devices"].as_array().unwrap();
    let fresh_ipad = devices
        .iter()
        .find(|d| d["fingerprint"] == "fp:666666666666666666666666")
        .unwrap();
    assert!(fresh_ipad["expires_at"].as_u64().is_some());
    assert_eq!(fresh_ipad["connected"], false);
    assert_eq!(fresh_ipad["active_connections"], 0);
    assert!(
        fresh_ipad["last_connected_at"].as_u64().unwrap_or(0) > 0,
        "trusted device must expose non-zero last_connected_at: {fresh_ipad}"
    );
    let fresh_web = devices
        .iter()
        .find(|d| d["fingerprint"] == "fp:333333333333333333333333")
        .unwrap();
    assert_eq!(fresh_web["connected"], false);
    assert!(fresh_web["last_connected_at"].as_u64().unwrap_or(0) >= now - 5);
    let fresh_exp = fresh_web["expires_at"].as_u64().unwrap();
    assert!(
        fresh_exp >= now + 71 * 3600,
        "renewed device expires_at ({fresh_exp}) must be reset to ~72h from now ({now})"
    );

    // 2) Update global TTL to 24h & periodic check interval to 30m via admin settings API
    let (st, body) = http_call(
        web.addr,
        "POST",
        "/api/admin/settings",
        Some(r#"{"trust_ttl_hours":24,"trust_cleanup_mins":30}"#),
    );
    assert_eq!(st, 200);
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp["trust_ttl_hours"], 24);
    assert_eq!(resp["trust_cleanup_mins"], 30);
    assert_eq!(reg.trust_ttl_hours(), 24);
    assert_eq!(reg.trust_cleanup_mins(), 30);

    // 3) Periodic refresh: connected client is renewed (reset to global TTL), offline expired is pruned.
    let mut next_devs = reg.trust_store().list();
    next_devs.push(TrustedDevice {
        fingerprint: "fp:444444444444444444444444".to_string(),
        mac: String::new(),
        uid: "fp:444444444444444444444444".to_string(),
        name: "Inactive Old".to_string(),
        model: "iPad".to_string(),
        trusted_at: now.saturating_sub(48 * 3600),
        last_seen_at: None,
        ..Default::default()
    });
    next_devs.push(TrustedDevice {
        fingerprint: "fp:555555555555555555555555".to_string(),
        mac: String::new(),
        uid: "fp:555555555555555555555555".to_string(),
        name: "Active Old".to_string(),
        model: "Web Browser".to_string(),
        trusted_at: now.saturating_sub(48 * 3600),
        last_seen_at: None,
        ..Default::default()
    });
    reg.trust_store().replace_all_in_memory(next_devs);

    let active_sub = reg
        .subscribe_web_stream_for_screen(
            "127.0.0.1:50000".to_string(),
            None,
            Some("fp:555555555555555555555555".to_string()),
            Some("Active Old".to_string()),
            false,
            Some("main"),
            false,
            false,
        )
        .unwrap();
    let (_, pruned) = reg.refresh_trusted_devices(None);
    assert_eq!(pruned, 1, "only the offline expired device should be pruned");
    assert!(!reg
        .trust_store()
        .is_trusted(Some("fp:444444444444444444444444")));
    assert!(
        reg.trust_store()
            .is_trusted(Some("fp:555555555555555555555555")),
        "currently connected client must be renewed instead of pruned"
    );

    drop(active_sub);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_file(&tmp_yaml);
}

#[test]
fn web_viewer_idis_vid_samesite_lax_and_no_302_clobber_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn raw_get(addr: SocketAddr, path: &str, cookie: Option<&str>) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/130.0.0.0 Safari/537.36\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let set_cookies: Vec<String> = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("set-cookie").then(|| v.trim().to_string())
            })
            .collect();
        (code, set_cookies, body.to_string())
    }

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.max_web_viewers = 4;
    cfg.web_screen_mode = Some(idis::config::WebScreenMode::Main);
    cfg.web_require_approval = true;
    cfg.port_idle_close_secs = 0;

    let reg = Arc::new(SessionRegistry::new(cfg, Arc::new(MockBackend::new())));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        None,
        Some("sharetok123".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let raw_viewer_addr = web.viewer_addr().expect("viewer listener must be open");
    let viewer_addr = SocketAddr::from(([127, 0, 0, 1], raw_viewer_addr.port()));

    // 1) Cross-site GET /view?token= without cookies MUST return 302 with idis_view ONLY,
    //    and MUST NOT emit `Set-Cookie: idis_vid=...` (which would clobber an existing trusted cookie).
    let (st1, sc1, _) = raw_get(viewer_addr, "/view?token=sharetok123", None);
    assert_eq!(st1, 302);
    let view_cookie = sc1
        .iter()
        .find(|c| c.starts_with("idis_view="))
        .expect("302 must set idis_view")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    assert!(
        !sc1.iter().any(|c| c.starts_with("idis_vid=")),
        "302 redirect on /view?token= must NOT mint/overwrite idis_vid: {sc1:?}"
    );

    // 2) Same-site follow-up GET /view mints `idis_vid` with `SameSite=Lax` when genuinely absent.
    let (st2, sc2, _) = raw_get(viewer_addr, "/view", Some(&view_cookie));
    assert_eq!(st2, 200);
    let vid_hdr = sc2
        .iter()
        .find(|c| c.starts_with("idis_vid="))
        .expect("same-site GET /view must mint idis_vid when absent");
    assert!(
        vid_hdr.contains("SameSite=Lax"),
        "idis_vid must use SameSite=Lax so cross-site link opens keep device identity: {vid_hdr}"
    );
    let vid_cookie = vid_hdr.split(';').next().unwrap().to_string();
    let combined_cookie = format!("{view_cookie}; {vid_cookie}");

    // 3) Check fingerprint via /api/auth/status, trust it, then repeat cross-site /view?token= (no cookies)
    //    followed by same-site /api/auth/status with preserved `idis_vid` -> still approved & identical fp!
    let (st3, _, b3) = raw_get(viewer_addr, "/api/auth/status", Some(&combined_cookie));
    assert_eq!(st3, 200);
    let v3: serde_json::Value = serde_json::from_str(&b3).unwrap();
    let fp1 = v3["viewer_fingerprint"].as_str().unwrap().to_string();
    assert_eq!(v3["viewer_approved"], false);

    reg.trust_device_and_save(&fp1, "", "Chrome / macOS", "Web Browser")
        .unwrap();

    // Simulate clicking share URL again from external app (even if cookies omitted on 302!):
    let (st4, sc4, _) = raw_get(viewer_addr, "/view?token=sharetok123", None);
    assert_eq!(st4, 302);
    assert!(!sc4.iter().any(|c| c.starts_with("idis_vid=")));
    let view_cookie2 = sc4
        .iter()
        .find(|c| c.starts_with("idis_view="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let combined_cookie2 = format!("{view_cookie2}; {vid_cookie}");
    let (st5, _, b5) = raw_get(viewer_addr, "/api/auth/status", Some(&combined_cookie2));
    assert_eq!(st5, 200);
    let v5: serde_json::Value = serde_json::from_str(&b5).unwrap();
    assert_eq!(v5["viewer_fingerprint"].as_str().unwrap(), fp1);
    assert_eq!(v5["viewer_approved"], true);

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}


#[test]
fn macos_single_window_share_view_only_and_browse_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_call_full(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let body_str = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nConnection: close\r\n",
            addr.port(),
            addr.port()
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !body_str.is_empty() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_str.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(body_str);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (hdr, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (code, hdr.to_string(), b.to_string())
    }

    fn extract_cookie(hdr: &str, name: &str) -> Option<String> {
        let prefix = format!("{name}=");
        for line in hdr.lines() {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("set-cookie:") {
                let val = line.split_once(':')?.1.trim();
                let first = val.split(';').next()?.trim();
                if first.starts_with(&prefix) {
                    return Some(first.to_string());
                }
            }
        }
        None
    }

    fn ws_open_path(addr: SocketAddr, path: &str, cookie: &str) -> TcpStream {
        let mut ws = TcpStream::connect(addr).unwrap();
        ws.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n",
            addr.port(),
            addr.port()
        );
        ws.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        let hs = String::from_utf8_lossy(&hdr);
        assert!(hs.contains("101 Switching Protocols"), "WS upgrade failed: {hs}");
        ws
    }

    fn ws_read(ws: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
        let mut h = [0u8; 2];
        if ws.read_exact(&mut h).is_err() {
            return None;
        }
        let op = h[0] & 0x0f;
        let len7 = (h[1] & 0x7f) as usize;
        let len = if len7 < 126 {
            len7
        } else if len7 == 126 {
            let mut ext = [0u8; 2];
            ws.read_exact(&mut ext).ok()?;
            u16::from_be_bytes(ext) as usize
        } else {
            let mut ext = [0u8; 8];
            ws.read_exact(&mut ext).ok()?;
            u64::from_be_bytes(ext) as usize
        };
        let mut payload = vec![0u8; len];
        ws.read_exact(&mut payload).ok()?;
        Some((op, payload))
    }

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.auto_accept = false;
    cfg.max_web_viewers = 2;
    cfg.web_screen_mode = Some(idis::config::WebScreenMode::Main);
    cfg.web_require_approval = false;
    cfg.port_idle_close_secs = 0;

    let mock = Arc::new(MockBackend::new());
    {
        let mut wins = mock.shareable_windows.lock().unwrap();
        wins.push(idis::platform::ShareableWindowInfo {
            id: 777,
            app: "Safari".to_string(),
            title: "Docs".to_string(),
            width: 800,
            height: 600,
            on_screen: true,
        });
        wins.push(idis::platform::ShareableWindowInfo {
            id: 778,
            app: "Notes".to_string(),
            title: "Memo".to_string(),
            width: 420,
            height: 320,
            on_screen: true,
        });
    }

    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        None,
        Some("win-tok-1".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], web.addr.port()));
    let vaddr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().expect("viewer port").port()));

    // 1) GET /api/admin/windows & GET /api/admin/state report window-capture support and window list
    let (wc, _, wb) = http_call_full(addr, "GET", "/api/admin/windows", None, None);
    assert_eq!(wc, 200, "GET /api/admin/windows failed: {wb}");
    let wjson: serde_json::Value = serde_json::from_str(&wb).unwrap();
    assert_eq!(wjson["supported"], true);
    let wlist = wjson["windows"].as_array().unwrap();
    assert_eq!(wlist.len(), 2);
    assert_eq!(wlist[0]["id"], 777);
    assert_eq!(wlist[0]["app"], "Safari");

    let (sc, _, sb) = http_call_full(addr, "GET", "/api/admin/state", None, None);
    assert_eq!(sc, 200);
    let sjson: serde_json::Value = serde_json::from_str(&sb).unwrap();
    assert_eq!(sjson["host"]["supports_window_capture"], true);
    assert_eq!(sjson["windows"].as_array().unwrap().len(), 2);

    // 2) Admin browses single window via POST /api/admin/screens/browse -> ticket -> fMP4 stream capturing window_id 777
    let (bc, _, bb) = http_call_full(
        addr,
        "POST",
        "/api/admin/screens/browse",
        None,
        Some(r#"{"screen_id":"window:777"}"#),
    );
    assert_eq!(bc, 200, "browse single window failed: {bb}");
    let bjson: serde_json::Value = serde_json::from_str(&bb).unwrap();
    assert_eq!(bjson["screen_id"], "window:777");
    assert!(
        bjson["screen_label"].as_str().unwrap_or("").contains("Safari"),
        "expected Safari in screen_label: {bjson}"
    );
    let ticket_path = bjson["path"].as_str().unwrap().to_string();
    let (rc, rhdr, _) = http_call_full(vaddr, "GET", &ticket_path, None, None);
    assert_eq!(rc, 302, "window preview ticket exchange failed: {rhdr}");
    let preview_cookie =
        extract_cookie(&rhdr, "idis_preview").expect("preview cookie missing");

    let mut preview_ws = ws_open_path(vaddr, "/ws/stream?screen=window%3A777", &preview_cookie);
    let mut got_init = false;
    let mut got_bin = false;
    for _ in 0..20 {
        if let Some((op, payload)) = ws_read(&mut preview_ws) {
            if op == 0x1 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if v["type"] == "init" && v["target_screen"] == "window:777" {
                        got_init = true;
                    }
                }
            } else if op == 0x2 && !payload.is_empty() {
                got_bin = true;
            }
            if got_init && got_bin {
                break;
            }
        }
    }
    assert!(got_init && got_bin, "single-window preview must receive init + fMP4 frames");
    assert!(
        mock.recorded_capture_window_ids
            .lock()
            .unwrap()
            .contains(&777),
        "single-window capture must start backend with window_id=777"
    );

    // 3) Regular Web viewer granted control -> switched to window:777 -> control strictly revoked & permanently blocked
    let (lc, lhdr, lb) = http_call_full(
        vaddr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"win-tok-1"}"#),
    );
    assert_eq!(lc, 200, "viewer login failed: {lb}");
    let viewer_cookie = extract_cookie(&lhdr, "idis_view").expect("viewer cookie missing");
    let mut viewer_ws = ws_open_path(vaddr, "/ws/stream", &viewer_cookie);
    let _ = ws_read(&mut viewer_ws);

    let (_, _, st_body) = http_call_full(addr, "GET", "/api/admin/state", None, None);
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    let regular_id = st_json["web_viewers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["is_preview_only"] != true)
        .expect("regular viewer missing")["id"]
        .as_u64()
        .unwrap();

    // Grant control while on main screen
    let (gc, _, gb) = http_call_full(
        addr,
        "POST",
        "/api/admin/viewers/control",
        None,
        Some(&format!(r#"{{"id":{regular_id},"grant":true}}"#)),
    );
    assert_eq!(gc, 200, "granting control on main screen should succeed: {gb}");

    // Switch viewer to single window -> auto-revokes control
    let (ac, _, ab) = http_call_full(
        addr,
        "POST",
        "/api/admin/viewers/screen",
        None,
        Some(&format!(r#"{{"id":{regular_id},"screen_id":"window:777"}}"#)),
    );
    assert_eq!(ac, 200, "switching viewer to window:777 failed: {ab}");
    let ajson: serde_json::Value = serde_json::from_str(&ab).unwrap();
    assert_eq!(ajson["target_screen"], "window:777");

    // Re-granting control on window:777 MUST be rejected (400 view-only)
    let (deny_c, _, deny_b) = http_call_full(
        addr,
        "POST",
        "/api/admin/viewers/control",
        None,
        Some(&format!(r#"{{"id":{regular_id},"grant":true}}"#)),
    );
    assert_eq!(deny_c, 400, "granting control on single window must return 400: {deny_b}");
    assert!(
        deny_b.contains("仅支持观看"),
        "single-window control error must explain view-only restriction: {deny_b}"
    );

    // Self-toggle control & direct normalized input injection MUST both be rejected
    assert!(
        !reg.viewer_set_self_control(regular_id, true).unwrap(),
        "viewer_set_self_control must return Ok(false) on window:777"
    );
    assert!(
        !reg.inject_web_viewer_normalized_input(
            regular_id,
            "down",
            Some(0.5),
            Some(0.5),
            false,
            0.0,
            0.0,
            None,
            None,
            None,
            0,
        )
        .unwrap(),
        "inject_web_viewer_normalized_input must return Ok(false) on window:777"
    );

    // State reflects viewer on window:777 with has_control=false & can_self_toggle_control=false
    let (_, _, st2_body) = http_call_full(addr, "GET", "/api/admin/state", None, None);
    let st2_json: serde_json::Value = serde_json::from_str(&st2_body).unwrap();
    let v_after = st2_json["web_viewers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == regular_id)
        .expect("viewer still connected");
    assert_eq!(v_after["target_screen"], "window:777");
    assert_eq!(v_after["can_control"], false);
    assert!(!reg.is_web_viewer_controller(regular_id));
    assert!(!reg.is_web_viewer_auto_control_pinned(regular_id));

    // 4) A3 + A9 regression:
    //    - Trusted connected viewer must expose a stable session-start `last_connected_at` across polls (not ticking `now_unix`).
    //    - Unapproved pending iPad session presenting a trusted fingerprint must NOT count as `connected: true`.
    if let Some(viewer_fp) = v_after["fingerprint"].as_str() {
        reg.trust_device_and_save(viewer_fp, "", "Chrome / macOS", "Web Browser")
            .unwrap();
        let (_, _, poll1) = http_call_full(addr, "GET", "/api/admin/state", None, None);
        let p1: serde_json::Value = serde_json::from_str(&poll1).unwrap();
        let td1 = p1["trusted_devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["fingerprint"] == viewer_fp)
            .expect("trusted web viewer missing");
        assert_eq!(td1["connected"], true);
        assert_eq!(td1["active_connections"], 1);
        let ts1 = td1["last_connected_at"].as_u64().unwrap();
        assert!(ts1 > 0);
        std::thread::sleep(Duration::from_millis(1100));
        let (_, _, poll2) = http_call_full(addr, "GET", "/api/admin/state", None, None);
        let p2: serde_json::Value = serde_json::from_str(&poll2).unwrap();
        let td2 = p2["trusted_devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["fingerprint"] == viewer_fp)
            .expect("trusted web viewer missing on second poll");
        assert_eq!(
            td2["last_connected_at"].as_u64().unwrap(),
            ts1,
            "A3 regression: online trusted device last_connected_at must remain stable (session start time) across polls"
        );
    }

    // Register an unapproved pending iPad session BEFORE trusting its fingerprint -> stays unauthorized (`authorized == false`).
    use idis::transport::FrameWriter;
    struct PendingDummyWriter;
    impl FrameWriter for PendingDummyWriter {
        fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
        fn close(&self) {}
    }
    let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
    let rx_lock = std::sync::Mutex::new(Some(unblock_rx));
    reg.set_confirm_handler(Arc::new(move |_| {
        if let Some(rx) = rx_lock.lock().unwrap().take() {
            let _ = rx.recv_timeout(Duration::from_secs(5));
        }
        ConfirmDecision::Deny
    }));
    let pending_writer: Arc<dyn FrameWriter> = Arc::new(PendingDummyWriter);
    let pending_sid = reg
        .register_telemetry("192.168.9.77".to_string(), pending_writer, 5027, false)
        .expect("pending iPad telemetry should register");
    let reg_pending = reg.clone();
    let pending_handle = std::thread::spawn(move || {
        let _ = reg_pending.handle_telemetry_bytes_for_session(
            "192.168.9.77",
            Some(pending_sid),
            &make_handshake_packet_custom("unapproved-uid-99", "Pending iPad", 1024, 768, "5"),
        );
    });
    let mut pending_fp = None;
    for _ in 0..50 {
        if let Some(fp) = reg
            .list_sessions()
            .into_iter()
            .find(|s| s.id == pending_sid)
            .and_then(|s| s.fingerprint)
        {
            pending_fp = Some(fp);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let pending_fp = pending_fp.expect("pending session fingerprint");
    assert!(!reg.is_authorized("192.168.9.77"));
    reg.trust_device_and_save(&pending_fp, "unapproved-uid-99", "Pending iPad", "iPad")
        .unwrap();
    let (_, _, st3_body) = http_call_full(addr, "GET", "/api/admin/state", None, None);
    let st3: serde_json::Value = serde_json::from_str(&st3_body).unwrap();
    let pending_td = st3["trusted_devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["fingerprint"] == pending_fp)
        .expect("trusted entry for pending iPad");
    assert_eq!(
        pending_td["connected"], false,
        "A9 regression: unapproved pending iPad session must NOT mark trusted device as connected"
    );
    assert_eq!(pending_td["active_connections"], 0);
    let _ = unblock_tx.send(());
    let _ = pending_handle.join();

    // 5) A5 regression: targeted keyframe request for a window:777 viewer must ONLY hit window_id=777,
    //    never spamming unrelated captures (e.g. main screen / iPad captures).
    {
        mock.recorded_keyframe_targets.lock().unwrap().clear();
        reg.request_keyframe_for_viewer(regular_id);
        let kf_targets = mock.recorded_keyframe_targets.lock().unwrap().clone();
        assert!(
            !kf_targets.is_empty() && kf_targets.iter().all(|&(_, wid)| wid == 777),
            "A5 regression: targeted keyframe for window:777 viewer must ONLY hit window 777, got {kf_targets:?}"
        );
    }

    // 5b) B4 regression: /api/admin/state uses the 1.5s window list cache & eliminates N+1 per viewer,
    //     while explicit GET /api/admin/windows always performs a fresh enumeration.
    {
        let _ = http_call_full(addr, "GET", "/api/admin/windows", None, None);
        mock.list_windows_calls.store(0, Ordering::SeqCst);
        for _ in 0..3 {
            let (c, _, _) = http_call_full(addr, "GET", "/api/admin/state", None, None);
            assert_eq!(c, 200);
        }
        assert_eq!(
            mock.list_windows_calls.load(Ordering::SeqCst),
            0,
            "B4 regression: rapid /api/admin/state polls must reuse cached window list with zero N+1 backend calls"
        );
        let (wc, _, _) = http_call_full(addr, "GET", "/api/admin/windows", None, None);
        assert_eq!(wc, 200);
        assert_eq!(
            mock.list_windows_calls.load(Ordering::SeqCst),
            1,
            "B4 regression: explicit GET /api/admin/windows must refresh the window list immediately"
        );
    }

    // 6) B1 regression: when the shared window closes (backend closes FrameSender), preview-only popup is
    //    kicked cleanly and regular viewer automatically returns to default screen (target_screen == null).
    let win_sender_idx = mock
        .recorded_capture_window_ids
        .lock()
        .unwrap()
        .iter()
        .position(|&wid| wid == 777)
        .expect("window 777 capture index");
    assert!(mock.close_capture_sender(win_sender_idx));

    // Regular viewer must switch back to default screen (`target_screen == null`) promptly
    let mut returned_to_default = false;
    for _ in 0..40 {
        let (_, _, st_body) = http_call_full(addr, "GET", "/api/admin/state", None, None);
        let st_val: serde_json::Value = serde_json::from_str(&st_body).unwrap();
        if let Some(v) = st_val["web_viewers"]
            .as_array()
            .and_then(|arr| arr.iter().find(|v| v["id"] == regular_id))
        {
            if v["target_screen"].is_null() {
                returned_to_default = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        returned_to_default,
        "B1 regression: closing shared window:777 must automatically return regular viewer to default screen"
    );
    // Preview-only popup watching window:777 must be evicted cleanly
    let mut preview_evicted = false;
    for _ in 0..40 {
        let (_, _, st_body) = http_call_full(addr, "GET", "/api/admin/state", None, None);
        let st_val: serde_json::Value = serde_json::from_str(&st_body).unwrap();
        let has_preview = st_val["web_viewers"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v["is_preview_only"] == true));
        if !has_preview {
            preview_evicted = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        preview_evicted,
        "B1 regression: closing shared window:777 must kick preview-only popup instead of freezing forever"
    );

    drop(preview_ws);
    drop(viewer_ws);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}


#[test]
fn preview_viewer_persists_default_screen_switch_when_max_viewers_zero_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_call_full(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let body_str = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nConnection: close\r\n",
            addr.port(),
            addr.port()
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !body_str.is_empty() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_str.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(body_str);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (hdr, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (code, hdr.to_string(), b.to_string())
    }

    fn extract_cookie(hdr: &str, name: &str) -> Option<String> {
        let prefix = format!("{name}=");
        for line in hdr.lines() {
            if line.to_ascii_lowercase().starts_with("set-cookie:") {
                let val = line.split_once(':')?.1.trim();
                let first = val.split(';').next()?.trim();
                if first.starts_with(&prefix) {
                    return Some(first.to_string());
                }
            }
        }
        None
    }

    fn ws_open_path(addr: SocketAddr, path: &str, cookie: &str) -> TcpStream {
        let mut ws = TcpStream::connect(addr).unwrap();
        ws.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n",
            addr.port(),
            addr.port()
        );
        ws.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        let hs = String::from_utf8_lossy(&hdr);
        assert!(hs.contains("101 Switching Protocols"), "WS upgrade failed: {hs}");
        ws
    }

    fn ws_read(ws: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
        let mut h = [0u8; 2];
        if ws.read_exact(&mut h).is_err() {
            return None;
        }
        let op = h[0] & 0x0f;
        let len7 = (h[1] & 0x7f) as usize;
        let len = if len7 < 126 {
            len7
        } else if len7 == 126 {
            let mut ext = [0u8; 2];
            ws.read_exact(&mut ext).ok()?;
            u16::from_be_bytes(ext) as usize
        } else {
            let mut ext = [0u8; 8];
            ws.read_exact(&mut ext).ok()?;
            u64::from_be_bytes(ext) as usize
        };
        let mut payload = vec![0u8; len];
        ws.read_exact(&mut payload).ok()?;
        Some((op, payload))
    }

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.auto_accept = false;
    cfg.max_web_viewers = 0; // Secure default: external viewers disabled, admin preview still allowed!
    cfg.web_screen_mode = Some(idis::config::WebScreenMode::Main);
    cfg.web_require_approval = false;
    cfg.port_idle_close_secs = 0;

    let mock = Arc::new(MockBackend::new());
    mock.shareable_windows
        .lock()
        .unwrap()
        .push(idis::platform::ShareableWindowInfo {
            id: 901,
            app: "Terminal".to_string(),
            title: "Shell".to_string(),
            width: 800,
            height: 600,
            on_screen: true,
        });
    let reg = Arc::new(SessionRegistry::new(cfg, mock));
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
    let addr = SocketAddr::from(([127, 0, 0, 1], web.addr.port()));

    // 1) Browse window:901 while max_web_viewers == 0 -> mints preview cookie bound to window:901
    let (bc, _, bbody) = http_call_full(
        addr,
        "POST",
        "/api/admin/screens/browse",
        None,
        Some(r#"{"screen_id":"window:901"}"#),
    );
    assert_eq!(bc, 200, "browse window:901 failed: {bbody}");
    let bjson: serde_json::Value = serde_json::from_str(&bbody).unwrap();
    let vport = bjson["viewer_port"].as_u64().unwrap() as u16;
    let vpath = bjson["path"].as_str().unwrap();
    let vaddr = SocketAddr::from(([127, 0, 0, 1], vport));
    let (rc, rhdr, _) = http_call_full(vaddr, "GET", vpath, None, None);
    assert_eq!(rc, 302);
    let preview_cookie =
        extract_cookie(&rhdr, "idis_preview").expect("preview cookie missing");

    let mut preview_ws = ws_open_path(vaddr, "/ws/stream?screen=window%3A901", &preview_cookie);
    let mut saw_win_init = false;
    for _ in 0..20 {
        if let Some((0x1, payload)) = ws_read(&mut preview_ws) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                if v["type"] == "init" && v["target_screen"] == "window:901" {
                    saw_win_init = true;
                    break;
                }
            }
        }
    }
    assert!(saw_win_init, "preview viewer must initialize on window:901");

    let (_, _, st_body) = http_call_full(addr, "GET", "/api/admin/state", None, None);
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    let preview_id = st_json["web_viewers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["is_preview_only"] == true)
        .expect("preview viewer missing")["id"]
        .as_u64()
        .unwrap();

    // 2) Switch preview viewer to default screen (`screen_id: null`) even when max_web_viewers == 0.
    //    Must succeed, start standalone default capture, and persist onto the backing preview cookie.
    let (sc, _, sb) = http_call_full(
        addr,
        "POST",
        "/api/admin/viewers/screen",
        None,
        Some(&format!(r#"{{"id":{preview_id},"screen_id":null}}"#)),
    );
    assert_eq!(sc, 200, "switching preview viewer to default failed: {sb}");
    let sjson: serde_json::Value = serde_json::from_str(&sb).unwrap();
    assert!(sjson["target_screen"].is_null());

    // Auth status with the same preview cookie must now report `viewer_target_screen == null` (not window:901!)
    let (ac, _, abody) = http_call_full(vaddr, "GET", "/api/auth/status", Some(&preview_cookie), None);
    assert_eq!(ac, 200);
    let ajson: serde_json::Value = serde_json::from_str(&abody).unwrap();
    assert_eq!(ajson["viewer_is_preview"], true);
    assert!(
        ajson["viewer_target_screen"].is_null(),
        "preview cookie must persist reassigned default screen across reloads: {abody}"
    );

    // Reconnecting WebSocket with the same preview cookie must stay on default (`target_screen: null`)
    // and stream frames even though `max_web_viewers == 0`, NEVER snapping back to window:901!
    drop(preview_ws);
    std::thread::sleep(Duration::from_millis(60));
    let mut preview_ws2 = ws_open_path(vaddr, "/ws/stream", &preview_cookie);
    let mut got_default_init = false;
    let mut got_default_bin = false;
    for _ in 0..30 {
        if let Some((op, payload)) = ws_read(&mut preview_ws2) {
            if op == 0x1 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if v["type"] == "init" {
                        assert!(
                            v["target_screen"].is_null(),
                            "reconnected preview viewer must stay on default screen, not snap back: {v}"
                        );
                        got_default_init = true;
                    }
                }
            } else if op == 0x2 && !payload.is_empty() {
                got_default_bin = true;
            }
            if got_default_init && got_default_bin {
                break;
            }
        }
    }
    assert!(
        got_default_init && got_default_bin,
        "reconnected preview viewer on default screen must receive init + frames even when max_web_viewers == 0"
    );

    // 3) Direct 1-click default screen browse (`screen_id: null`) works even when max_web_viewers == 0,
    //    allowing Admin to preview what remote viewers see by default without first browsing another screen.
    let (dc, _, dbody) = http_call_full(
        addr,
        "POST",
        "/api/admin/screens/browse",
        None,
        Some(r#"{"screen_id":null}"#),
    );
    assert_eq!(dc, 200, "direct default screen browse failed: {dbody}");
    let djson: serde_json::Value = serde_json::from_str(&dbody).unwrap();
    assert!(djson["screen_id"].is_null());
    let dpath = djson["path"].as_str().unwrap();
    assert!(
        dpath.starts_with("/view?popup=1&ticket="),
        "default screen browse path should omit screen=: {dpath}"
    );
    let (drc, drhdr, _) = http_call_full(vaddr, "GET", dpath, None, None);
    assert_eq!(drc, 302);
    assert!(
        !drhdr.to_ascii_lowercase().contains("max-age="),
        "idis_preview must be a session cookie (no Max-Age): {drhdr}"
    );
    let default_preview_cookie =
        extract_cookie(&drhdr, "idis_preview").expect("default preview cookie missing");
    let mut default_ws = ws_open_path(vaddr, "/ws/stream", &default_preview_cookie);
    let mut got_direct_default_init = false;
    for _ in 0..20 {
        if let Some((0x1, payload)) = ws_read(&mut default_ws) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                if v["type"] == "init" && v["target_screen"].is_null() {
                    got_direct_default_init = true;
                    break;
                }
            }
        }
    }
    assert!(
        got_direct_default_init,
        "direct default-screen preview popup must initialize on default screen"
    );

    // 4) Direct same-origin Admin PiP WebSocket (`GET /api/admin/screens/ws`) works on Admin port
    //    (even when max_web_viewers == 0) for both single windows (`window:901`) and default screen,
    //    while remaining strictly unreachable on the Viewer port and hidden from `web_viewers`.
    let (v_ws_code, _, _) = http_call_full(vaddr, "GET", "/api/admin/screens/ws?screen=window:901", None, None);
    assert_eq!(v_ws_code, 404, "viewer port must never expose /api/admin/screens/ws");

    let mut admin_pip_ws = ws_open_path(addr, "/api/admin/screens/ws?screen=window:901", "");
    let mut got_pip_init = false;
    let mut got_pip_bin = false;
    for _ in 0..30 {
        if let Some((op, payload)) = ws_read(&mut admin_pip_ws) {
            if op == 0x1 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if v["type"] == "init" && v["target_screen"] == "window:901" {
                        got_pip_init = true;
                    }
                }
            } else if op == 0x2 && !payload.is_empty() {
                got_pip_bin = true;
            }
            if got_pip_init && got_pip_bin {
                break;
            }
        }
    }
    assert!(
        got_pip_init && got_pip_bin,
        "direct admin PiP WebSocket must stream window:901 init + binary frames on admin port"
    );

    // Admin's own one-click PiP (`is_admin_pip=true`) MUST NOT appear in `/api/admin/state` `web_viewers`
    // so pushing a window never hijacks the admin's own PiP or lists it as a kickable viewer.
    let (sc, _, sbody) = http_call_full(addr, "GET", "/api/admin/state", None, None);
    assert_eq!(sc, 200);
    let sjson: serde_json::Value = serde_json::from_str(&sbody).unwrap();
    let admin_pip_leaked = sjson["web_viewers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["label"].as_str().unwrap_or("").contains("控制端画中画"));
    assert!(
        !admin_pip_leaked,
        "admin one-click PiP stream must be excluded from web_viewers: {sbody}"
    );

    drop(admin_pip_ws);
    drop(default_ws);
    drop(preview_ws2);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}


#[test]
fn admin_logout_revokes_preview_sessions_and_kicks_pip_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n");
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if let Some(b) = body {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                b.len()
            ));
        }
        req.push_str("Connection: close\r\n\r\n");
        if let Some(b) = body {
            req.push_str(b);
        }
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, head.to_string(), resp_body.to_string())
    }

    fn extract_cookie(head: &str, name: &str) -> Option<String> {
        let prefix = format!("{name}=");
        for line in head.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("set-cookie") {
                    let pair = v.trim().split(';').next().unwrap_or("");
                    if pair.starts_with(&prefix) {
                        return Some(pair.to_string());
                    }
                }
            }
        }
        None
    }

    fn ws_open(addr: SocketAddr, path: &str, cookie: &str) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        assert!(
            String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 101"),
            "ws upgrade failed: {}",
            String::from_utf8_lossy(&hdr)
        );
        s
    }

    fn ws_is_closed(ws: &mut TcpStream) -> bool {
        let mut h = [0u8; 2];
        for _ in 0..40 {
            match ws.read_exact(&mut h) {
                Err(_) => return true,
                Ok(()) => {
                    let op = h[0] & 0x0f;
                    let len7 = (h[1] & 0x7f) as usize;
                    let len = if len7 < 126 {
                        len7
                    } else if len7 == 126 {
                        let mut ext = [0u8; 2];
                        if ws.read_exact(&mut ext).is_err() {
                            return true;
                        }
                        u16::from_be_bytes(ext) as usize
                    } else {
                        let mut ext = [0u8; 8];
                        if ws.read_exact(&mut ext).is_err() {
                            return true;
                        }
                        u64::from_be_bytes(ext) as usize
                    };
                    let mut payload = vec![0u8; len];
                    if ws.read_exact(&mut payload).is_err() {
                        return true;
                    }
                    if op == 0x8 {
                        return true;
                    }
                }
            }
        }
        false
    }

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.max_web_viewers = 0;
    cfg.web_screen_mode = Some(idis::config::WebScreenMode::Main);
    cfg.port_idle_close_secs = 0;

    let mock = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg, mock));
    let stop = Arc::new(AtomicBool::new(false));
    // Explicit admin token on loopback enforces cookie auth (so logout revokes sessions).
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("logout-adm-secret".to_string()),
        None,
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let addr = web.addr;

    // Unauthenticated direct PiP WS must be rejected with 401.
    let (unauth_code, _, _) = http_call(addr, "GET", "/api/admin/screens/ws", None, None);
    assert_eq!(unauth_code, 401, "unauthenticated /api/admin/screens/ws must return 401");

    // Admin logs in, opens BOTH a popup preview and a direct PiP stream.
    let (lc, lhdr, _) = http_call(
        addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(addr, "logout-adm-secret").as_str()),
    );
    assert_eq!(lc, 200);
    let admin_cookie = extract_cookie(&lhdr, "idis_admin").expect("admin cookie missing");

    let (bc, _, bbody) = http_call(
        addr,
        "POST",
        "/api/admin/screens/browse",
        Some(&admin_cookie),
        Some(r#"{"screen_id":null}"#),
    );
    assert_eq!(bc, 200, "browse failed: {bbody}");
    let bjson: serde_json::Value = serde_json::from_str(&bbody).unwrap();
    let vaddr = SocketAddr::from(([127, 0, 0, 1], bjson["viewer_port"].as_u64().unwrap() as u16));
    let bpath = bjson["path"].as_str().unwrap();
    let (rc, rhdr, _) = http_call(vaddr, "GET", bpath, None, None);
    assert_eq!(rc, 302);
    let preview_cookie = extract_cookie(&rhdr, "idis_preview").expect("preview cookie missing");

    let mut popup_ws = ws_open(vaddr, "/ws/stream", &preview_cookie);
    let mut pip_ws = ws_open(addr, "/api/admin/screens/ws", &admin_cookie);

    // Admin logs out -> MUST kick BOTH the direct PiP WS and the popup preview WS, and revoke the preview cookie!
    let (oc, _, _) = http_call(addr, "POST", "/api/admin/logout", Some(&admin_cookie), Some("{}"));
    assert_eq!(oc, 200);

    assert!(ws_is_closed(&mut pip_ws), "admin logout must kick live direct PiP WebSocket");
    assert!(ws_is_closed(&mut popup_ws), "admin logout must kick live popup preview WebSocket");

    // SEC-4: With no public view_token/max_web_viewers, revoking the last preview session on
    // Admin logout MUST immediately close the ephemeral 0.0.0.0 Viewer listener!
    assert!(
        web.viewer_addr().is_none(),
        "ephemeral viewer listener must close immediately on admin logout"
    );
    assert!(
        TcpStream::connect(vaddr).is_err(),
        "closed viewer port must refuse connections after admin logout"
    );

    // Even if a fresh Admin session re-opens the Viewer listener, the revoked preview cookie must stay dead.
    let (lc2, lhdr2, _) = http_call(
        addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(addr, "logout-adm-secret").as_str()),
    );
    assert_eq!(lc2, 200);
    let admin_cookie2 = extract_cookie(&lhdr2, "idis_admin").expect("second admin cookie missing");
    let (bc2, _, bbody2) = http_call(
        addr,
        "POST",
        "/api/admin/screens/browse",
        Some(&admin_cookie2),
        Some(r#"{"screen_id":null}"#),
    );
    assert_eq!(bc2, 200, "second browse failed: {bbody2}");
    let bjson2: serde_json::Value = serde_json::from_str(&bbody2).unwrap();
    let vaddr2 = SocketAddr::from(([127, 0, 0, 1], bjson2["viewer_port"].as_u64().unwrap() as u16));

    let (post_auth, _, post_body) =
        http_call(vaddr2, "GET", "/api/auth/status", Some(&preview_cookie), None);
    assert_eq!(post_auth, 200);
    let post_json: serde_json::Value = serde_json::from_str(&post_body).unwrap();
    assert_eq!(
        post_json["viewer_is_preview"], false,
        "preview cookie must be revoked after parent admin logout: {post_body}"
    );
    let (reopen_code, _, _) = http_call(vaddr2, "GET", "/ws/stream", Some(&preview_cookie), None);
    assert_eq!(
        reopen_code, 401,
        "revoked preview cookie must be rejected with 401 on /ws/stream"
    );

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}


#[test]
fn qr_svg_permissions_csp_and_ws_single_close_contract() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use std::time::Instant;

    fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), body_out.to_string())
    }

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.max_web_viewers = 0;
    cfg.web_screen_mode = Some(idis::config::WebScreenMode::Main);
    cfg.port_idle_close_secs = 0;

    let mock = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg, mock));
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

    // 1) /api/admin/qr returns JSON by default AND image/svg+xml when format=svg
    let (q_json_code, q_json_hdr, q_json_body) =
        http_call(addr, "GET", "/api/admin/qr?text=hello", None, None);
    assert_eq!(q_json_code, 200);
    assert!(q_json_hdr.to_ascii_lowercase().contains("application/json"));
    let q_json: serde_json::Value = serde_json::from_str(&q_json_body).unwrap();
    assert_eq!(q_json["ok"], true);
    assert!(q_json["svg"].as_str().unwrap_or("").contains("<svg"));

    let (q_svg_code, q_svg_hdr, q_svg_body) =
        http_call(addr, "GET", "/api/admin/qr?format=svg&text=hello", None, None);
    assert_eq!(q_svg_code, 200);
    assert!(q_svg_hdr.to_ascii_lowercase().contains("image/svg+xml"));
    assert!(q_svg_body.trim_start().starts_with("<svg"));

    // 2) /api/admin/permissions/request accepts { "kind": "recheck" } (and legacy alias "action")
    let (pk_code, _, pk_body) = http_call(
        addr,
        "POST",
        "/api/admin/permissions/request",
        None,
        Some(r#"{"kind":"recheck"}"#),
    );
    assert_eq!(pk_code, 200, "permissions kind=recheck failed: {pk_body}");
    let (pa_code, _, pa_body) = http_call(
        addr,
        "POST",
        "/api/admin/permissions/request",
        None,
        Some(r#"{"action":"recheck"}"#),
    );
    assert_eq!(pa_code, 200, "permissions action alias failed: {pa_body}");

    // 3) Popup preview /view?popup=1 CSP frame-ancestors must NOT contain invalid [::1] literals
    let (bc, _, bbody) = http_call(
        addr,
        "POST",
        "/api/admin/screens/browse",
        None,
        Some(r#"{"screen_id":null}"#),
    );
    assert_eq!(bc, 200, "browse failed: {bbody}");
    let bjson: serde_json::Value = serde_json::from_str(&bbody).unwrap();
    let vaddr = SocketAddr::from(([127, 0, 0, 1], bjson["viewer_port"].as_u64().unwrap() as u16));
    let bpath = bjson["path"].as_str().unwrap();
    let (rc, rhdr, _) = http_call(vaddr, "GET", bpath, None, None);
    assert_eq!(rc, 302);
    let preview_cookie = rhdr
        .lines()
        .find_map(|line| {
            let low = line.to_ascii_lowercase();
            if low.starts_with("set-cookie:") {
                let rest = line.split_once(':')?.1.trim();
                let first = rest.split(';').next()?.trim();
                first.starts_with("idis_preview=").then(|| first.to_string())
            } else {
                None
            }
        })
        .expect("preview cookie missing");
    let (vc, vhdr, _) = http_call(vaddr, "GET", "/view?popup=1", Some(&preview_cookie), None);
    assert_eq!(vc, 200);
    assert!(
        !vhdr.contains("[::1]"),
        "popup /view CSP frame-ancestors must not contain [::1]: {vhdr}"
    );

    // 4) Client-initiated WebSocket Close receives at most ONE Close frame (no duplicate Close)
    let mut ws = TcpStream::connect(addr).unwrap();
    ws.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let ws_req = format!(
        "GET /api/admin/screens/ws HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    ws.write_all(ws_req.as_bytes()).unwrap();
    let mut hs = Vec::new();
    let mut b1 = [0u8; 1];
    while !hs.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut b1).unwrap();
        hs.push(b1[0]);
    }
    assert!(String::from_utf8_lossy(&hs).starts_with("HTTP/1.1 101"));
    // Send masked RFC 6455 Close frame (FIN=1, opcode=0x8, MASK=1, len=0, mask=0x11223344)
    ws.write_all(&[0x88, 0x80, 0x11, 0x22, 0x33, 0x44]).unwrap();
    let mut close_count = 0usize;
    let mut hdr2 = [0u8; 2];
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match ws.read_exact(&mut hdr2) {
            Ok(()) => {
                let opcode = hdr2[0] & 0x0F;
                let len7 = (hdr2[1] & 0x7F) as usize;
                let plen = if len7 == 126 {
                    let mut ex = [0u8; 2];
                    if ws.read_exact(&mut ex).is_err() {
                        break;
                    }
                    u16::from_be_bytes(ex) as usize
                } else if len7 == 127 {
                    let mut ex = [0u8; 8];
                    if ws.read_exact(&mut ex).is_err() {
                        break;
                    }
                    u64::from_be_bytes(ex) as usize
                } else {
                    len7
                };
                if plen > 0 {
                    let mut skip = vec![0u8; plen];
                    if ws.read_exact(&mut skip).is_err() {
                        break;
                    }
                }
                if opcode == 0x8 {
                    close_count += 1;
                }
            }
            Err(_) => break,
        }
    }
    assert_eq!(
        close_count, 1,
        "server must reply with exactly ONE WebSocket Close frame, got {close_count}"
    );

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}


#[test]
fn pause_web_viewers_and_non_destructive_reset_web_video_e2e() {
    use idis::config::WebScreenMode;
    use idis::user_config::UserConfigFile;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_json(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, body_out.to_string())
    }

    let cfg_path = std::env::temp_dir().join(format!(
        "idis_pause_reset_e2e_{}_{}.yaml",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&cfg_path);

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.max_web_viewers = 0;
    cfg.port_idle_close_secs = 0;
    cfg.config_file = Some(cfg_path.display().to_string());

    let mock = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg, mock));
    // Persist baseline max_web_viewers = 4 explicitly (0 -> 4 writes idis.yaml).
    reg.set_max_web_viewers(4);
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        None,
        Some("keepme99".into()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let addr = web.addr;

    // Viewer port should start open with max_web_viewers = 4 and token "keepme99".
    assert!(web.viewer_addr().is_some(), "viewer port should start open");
    assert_eq!(reg.max_web_viewers(), 4);

    // 1. Unified UI Pause (`pause_web_viewers: true`): closes external port at runtime,
    //    preserves `view_token` AND preserves persisted `max_web_viewers = 4` on disk (CFG-3 + SEC-4).
    let (st, _) = http_json(addr, "POST", "/api/admin/settings", Some(r#"{"pause_web_viewers":true}"#));
    assert_eq!(st, 200);
    assert_eq!(reg.max_web_viewers(), 0, "runtime max_web_viewers must drop to 0 on pause");
    assert!(web.viewer_addr().is_none(), "viewer port must close on runtime pause");
    let raw_disk = std::fs::read_to_string(&cfg_path).unwrap();
    let persisted = UserConfigFile::from_yaml_str(&raw_disk).unwrap();
    assert_eq!(persisted.max_web_viewers, 4, "pause_web_viewers MUST NOT overwrite disk max_web_viewers baseline");

    let (st, state_body) = http_json(addr, "GET", "/api/admin/state", None);
    assert_eq!(st, 200);
    let state_json: serde_json::Value = serde_json::from_str(&state_body).unwrap();
    assert_eq!(state_json["settings"]["view_token_enabled"], true, "pause must preserve view_token");
    assert_eq!(state_json["settings"]["view_token"], "keepme99");

    // 2. Resume via `auto_open_web_viewers: true`: restores baseline (4) & re-opens viewer port.
    let (st, _) = http_json(addr, "POST", "/api/admin/settings", Some(r#"{"auto_open_web_viewers":true}"#));
    assert_eq!(st, 200);
    assert_eq!(reg.max_web_viewers(), 4, "auto_open_web_viewers must restore persisted baseline 4");
    assert!(web.viewer_addr().is_some(), "viewer port must reopen cleanly on resume");

    // 3. Switch web screen mode to `main`, then call `reset_web_video: true`:
    //    must reset mode to `follow_ipad` WITHOUT closing viewer port or clobbering max_web_viewers!
    let (st, _) = http_json(addr, "POST", "/api/admin/settings", Some(r#"{"web_screen_mode":"main"}"#));
    assert_eq!(st, 200);
    assert_eq!(reg.web_screen_mode(), WebScreenMode::Main);

    let (st, _) = http_json(addr, "POST", "/api/admin/settings", Some(r#"{"reset_web_video":true}"#));
    assert_eq!(st, 200);
    assert_eq!(reg.web_screen_mode(), WebScreenMode::FollowIpad, "reset_web_video must reset web_screen_mode");
    assert_eq!(reg.max_web_viewers(), 4, "reset_web_video MUST NOT clobber max_web_viewers to 0");
    assert!(web.viewer_addr().is_some(), "reset_web_video MUST NOT close external viewer port");

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_file(&cfg_path);
}

/// Serializes E2E tests that inject browser/fault events into the process-global `debug_trace`
/// ring so parallel test threads cannot race on recovery timestamps or cross-contaminate evidence.
static DIAG_TRACE_E2E_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn diagnostics_knowledge_graph_analyze_and_bundle_e2e() {
    let _diag_trace_guard = DIAG_TRACE_E2E_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, body_out.to_string())
    }

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.max_web_viewers = 0;
    cfg.port_idle_close_secs = 0;

    let mock = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg, mock));
    let logs = LogBuffer::new();
    // Seed a realistic causal chain in logs: Screen Recording permission denied -> capture start failed.
    logs.push(
        "WARN".into(),
        "idis::events".into(),
        "[IDIS-1001] macOS Screen Recording permission is NOT granted for /Users/secretuser/idis".into(),
    );
    logs.push(
        "ERROR".into(),
        "idis::events".into(),
        "[IDIS-2202] failed to start display capture/encoder: denied from 192.168.50.99".into(),
    );

    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("adminpass99".into()),
        None,
        reg.clone(),
        logs,
        stop.clone(),
    )
    .unwrap();
    let addr = web.addr;

    // 1) Unauthenticated request must be rejected with 401.
    let (unauth_code, _) = http_req(
        addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        None,
        Some(r#"{"symptom":"black_screen"}"#),
    );
    assert_eq!(unauth_code, 401);

    // 2) Login as Admin and obtain cookie.
    let mut login_s = TcpStream::connect(addr).unwrap();
    login_s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let login_req = raw_login_req(addr, "adminpass99");
    login_s.write_all(login_req.as_bytes()).unwrap();
    let mut raw_login = Vec::new();
    let _ = login_s.read_to_end(&mut raw_login);
    let login_txt = String::from_utf8_lossy(&raw_login);
    let admin_cookie = login_txt
        .lines()
        .find_map(|l| {
            let lower = l.to_ascii_lowercase();
            if lower.starts_with("set-cookie:") && l.contains("idis_admin=") {
                l.split_once(':').map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
            } else {
                None
            }
        })
        .expect("admin login must set idis_admin cookie");

    // 3) Critical viewer fault is accepted by POST /api/debug/event even when --debug is OFF,
    //    and POST /api/admin/diagnostics/analyze combines backend logs + viewer fault + client_events.
    let (ev_code, _) = http_req(
        addr,
        "POST",
        "/api/debug/event",
        Some(&admin_cookie),
        Some(r#"{"event":"mse_error","data":{"codec":"avc1.640028","msg":"decode failed"}}"#),
    );
    assert_eq!(ev_code, 200);

    let analyze_payload = serde_json::json!({
        "symptom": "black_screen",
        "client_events": [{
            "ts_ms": 0,
            "kind": "pip_error",
            "summary": "PiP failed on /Users/secretuser/app",
            "detail": "NotAllowedError"
        }]
    })
    .to_string();
    let (code, body) = http_req(
        addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&admin_cookie),
        Some(&analyze_payload),
    );
    assert_eq!(code, 200, "diagnostics analyze failed: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["overall_status"], "error");
    assert_eq!(json["nodes"].as_array().unwrap().len(), 13);
    assert_eq!(json["analyzed_client_event_count"], 1);
    let browser_node = json["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "browser_player")
        .expect("browser_player node must exist");
    assert_eq!(browser_node["status"], "error");
    assert!(
        browser_node["evidence"].as_array().unwrap().len() >= 2,
        "browser_player must capture both viewer mse_error and admin pip_error: {browser_node}"
    );
    let roots: Vec<&str> = json["root_cause_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(roots.contains(&"permissions"), "expected permissions in root_cause_ids: {roots:?}");
    let downstream: Vec<&str> = json["downstream_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(downstream.contains(&"capture_macos"), "expected capture_macos in downstream_ids: {downstream:?}");
    assert!(downstream.contains(&"browser_player"), "expected browser_player in downstream_ids: {downstream:?}");
    let issue_url = json["issue_url"].as_str().unwrap_or("");
    assert!(issue_url.starts_with("https://github.com/MrLYC/idis/issues/new?"));
    let md = json["feedback_markdown"].as_str().unwrap_or("");
    assert!(!md.contains("secretuser"), "feedback_markdown must redact home username");
    assert!(!md.contains("192.168.50.99"), "feedback_markdown must redact LAN IP");
    assert!(!issue_url.contains("secretuser"), "issue_url must redact home username");

    // 3b) POST /api/admin/diagnostics/clear-crash enforces auth and succeeds for admin.
    let (cc_unauth, _) = http_req(addr, "POST", "/api/admin/diagnostics/clear-crash", None, Some("{}"));
    assert_eq!(cc_unauth, 401);
    let (cc_ok, _) = http_req(addr, "POST", "/api/admin/diagnostics/clear-crash", Some(&admin_cookie), Some("{}"));
    assert_eq!(cc_ok, 200);

    // 4) GET /api/admin/debug/bundle also embeds the diagnostics analysis summary.
    let (b_code, b_body) = http_req(addr, "GET", "/api/admin/debug/bundle", Some(&admin_cookie), None);
    assert_eq!(b_code, 200);
    let bundle: serde_json::Value = serde_json::from_str(&b_body).unwrap();
    assert_eq!(bundle["diagnostics"]["overall_status"], "error");

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}


#[test]
fn diagnostics_all_13_nodes_fault_injection_matrix_e2e() {
    let _diag_trace_guard = DIAG_TRACE_E2E_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use idis::diagnostics::{crash_log_path_for, write_crash_record_to};
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, body_out.to_string())
    }

    // Helper: spin up a fresh isolated real WebServer with its own temp config dir & LogBuffer
    // and run `POST /api/admin/diagnostics/analyze` after injecting a real fault.
    let run_case = |label: &str,
                    symptom: &str,
                    setup: &dyn Fn(&SessionRegistry, &LogBuffer, &std::path::Path, std::net::SocketAddr, &str),
                    client_events: serde_json::Value|
     -> serde_json::Value {
        let dir = std::env::temp_dir().join(format!(
            "idis-diag13-{}-{}-{}",
            std::process::id(),
            label,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("idis.yaml");
        std::fs::write(&cfg_path, "version: 1\nallow_input: true\n").unwrap();

        let mut cfg = test_config();
        cfg.web = true;
        cfg.no_confirm = true;
        cfg.config_file = Some(cfg_path.to_string_lossy().to_string());

        let mock = Arc::new(MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock));
        let logs = LogBuffer::new();
        let stop = Arc::new(AtomicBool::new(false));
        let mut web = start_web_server(
            "127.0.0.1:0",
            Some("diagpass99".into()),
            Some("viewpass99".into()),
            reg.clone(),
            logs.clone(),
            stop.clone(),
        )
        .unwrap();
        let addr = web.addr;

        // Login as Admin to get session cookie
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let lreq = raw_login_req(addr, "diagpass99");
        s.write_all(lreq.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let cookie = String::from_utf8_lossy(&raw)
            .lines()
            .find_map(|l| {
                if l.to_ascii_lowercase().starts_with("set-cookie:") && l.contains("idis_admin=") {
                    l.split_once(':').map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .expect("admin cookie");

        setup(&reg, &logs, &cfg_path, addr, &cookie);

        let payload = serde_json::json!({
            "symptom": symptom,
            "client_events": client_events,
        })
        .to_string();
        let (code, body) = http_req(
            addr,
            "POST",
            "/api/admin/diagnostics/analyze",
            Some(&cookie),
            Some(&payload),
        );
        assert_eq!(code, 200, "[{label}] analyze failed: {body}");
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["nodes"].as_array().unwrap().len(), 13, "[{label}] must always return 13 nodes");

        stop.store(true, Ordering::SeqCst);
        reg.close_all();
        web.stop();
        let _ = std::fs::remove_dir_all(&dir);
        json
    };

    let has_node = |report: &serde_json::Value, key: &str, node_id: &str| -> bool {
        report[key]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(node_id))
    };

    // 1. permissions -> root_cause, capture_macos -> downstream
    let r = run_case(
        "permissions",
        "black_screen",
        &|_, logs, _, _, _| {
            logs.push("WARN".into(), "idis::events".into(), "[IDIS-1001] Screen Recording permission denied".into());
            logs.push("ERROR".into(), "idis::events".into(), "[IDIS-2202] capture/encoder start failed".into());
        },
        serde_json::json!([]),
    );
    assert!(has_node(&r, "root_cause_ids", "permissions"), "permissions must be root_cause: {r}");
    assert!(has_node(&r, "downstream_ids", "capture_macos"), "capture_macos must be downstream: {r}");

    // 2. config_lifecycle (real crash file isolated to temp config dir + clear-crash + low_power!)
    let r = run_case(
        "config_crash",
        "black_screen",
        &|_, _, cfg_path, addr, cookie| {
            let cp = crash_log_path_for(Some(cfg_path)).unwrap();
            write_crash_record_to(&cp, "/Users/e2euser/src/main.rs:88", "fatal panic token=xyz999 192.168.42.7");
            assert!(cp.exists());
            let (c1, b1) = http_req(addr, "POST", "/api/admin/diagnostics/analyze", Some(cookie), Some(r#"{"symptom":"auto"}"#));
            assert_eq!(c1, 200);
            let j1: serde_json::Value = serde_json::from_str(&b1).unwrap();
            assert_eq!(j1["has_crash_record"], true);
            assert!(j1["root_cause_ids"].as_array().unwrap().iter().any(|v| v == "config_lifecycle"));
            let md1 = j1["feedback_markdown"].as_str().unwrap();
            assert!(!md1.contains("e2euser") && !md1.contains("xyz999") && !md1.contains("192.168.42.7"));
            let (c2, _) = http_req(addr, "POST", "/api/admin/diagnostics/clear-crash", Some(cookie), Some("{}"));
            assert_eq!(c2, 200);
            assert!(!cp.exists(), "clear-crash must delete isolated idis-last-crash.log");
            let (c3, _) = http_req(addr, "POST", "/api/admin/settings", Some(cookie), Some(r#"{"low_power":true}"#));
            assert_eq!(c3, 200);
        },
        serde_json::json!([]),
    );
    assert_eq!(r["has_crash_record"], false);
    assert!(has_node(&r, "root_cause_ids", "config_lifecycle"), "low_power must flag config_lifecycle: {r}");

    // 3. auth_lock (host screen locked with immediate enforcement)
    let r = run_case(
        "auth_lock",
        "black_screen",
        &|reg, _, _, addr, cookie| {
            let (c, _) = http_req(addr, "POST", "/api/admin/settings", Some(cookie), Some(r#"{"lock_delay_secs":0}"#));
            assert_eq!(c, 200);
            reg.on_host_screen_lock_changed(true);
        },
        serde_json::json!([]),
    );
    assert!(has_node(&r, "root_cause_ids", "auth_lock"), "host lock must flag auth_lock: {r}");

    // 4. virtual_display
    let r = run_case(
        "virtual_display",
        "window_or_vd",
        &|_, logs, _, _, _| {
            logs.push("ERROR".into(), "idis::events".into(), "[IDIS-2011] [macos] vd_create_failed: max virtual displays".into());
        },
        serde_json::json!([]),
    );
    assert!(has_node(&r, "root_cause_ids", "virtual_display"), "virtual_display must be root_cause: {r}");

    // 5. window_share -> web_stream
    let r = run_case(
        "window_share",
        "window_or_vd",
        &|_, logs, _, _, _| {
            logs.push("WARN".into(), "idis::events".into(), "[IDIS-2112] [macos] sc_window_gone_in_stream: window closed".into());
            logs.push("WARN".into(), "idis::events".into(), "[IDIS-3202] no Pong received for >45s".into());
        },
        serde_json::json!([]),
    );
    assert!(has_node(&r, "root_cause_ids", "window_share"), "window_share must be root_cause: {r}");
    assert!(has_node(&r, "downstream_ids", "web_stream"), "web_stream must be downstream: {r}");

    // 6. capture_macos (standalone, permissions OK)
    let r = run_case(
        "capture_macos",
        "black_screen",
        &|_, logs, _, _, _| {
            logs.push("ERROR".into(), "idis::events".into(), "[IDIS-2202] display capture/encoder timeout".into());
        },
        serde_json::json!([]),
    );
    assert!(has_node(&r, "root_cause_ids", "capture_macos"), "capture_macos must be root_cause: {r}");

    // 7. capture_ffmpeg
    let r = run_case(
        "capture_ffmpeg",
        "black_screen",
        &|_, logs, _, _, _| {
            logs.push("ERROR".into(), "idis::events".into(), "[IDIS-2301] FFmpeg capture exited".into());
        },
        serde_json::json!([]),
    );
    assert!(has_node(&r, "root_cause_ids", "capture_ffmpeg"), "capture_ffmpeg must be root_cause: {r}");

    // 8. usb_transport
    let r = run_case(
        "usb_transport",
        "cannot_connect",
        &|_, logs, _, _, _| {
            logs.push("WARN".into(), "idis::events".into(), "[IDIS-3001] USB pre-auth deadline exceeded".into());
        },
        serde_json::json!([]),
    );
    assert!(has_node(&r, "root_cause_ids", "usb_transport"), "usb_transport must be root_cause: {r}");

    // 9. wifi_transport (Bonjour + video send deadline timeout IDIS-3107)
    let r = run_case(
        "wifi_transport",
        "cannot_connect",
        &|_, logs, _, _, _| {
            logs.push("WARN".into(), "idis::events".into(), "[IDIS-3105] Bonjour advertisement unavailable: socket failed".into());
        },
        serde_json::json!([]),
    );
    assert!(has_node(&r, "root_cause_ids", "wifi_transport"), "wifi_transport must be root_cause: {r}");
    let r = run_case(
        "wifi_transport_send_timeout",
        "auto",
        &|_, logs, _, _, _| {
            logs.push(
                "WARN".into(),
                "idis::events".into(),
                "[IDIS-3107] [<redacted>] Wi-Fi video send failed after 137513 frames: write_vectored frame deadline exceeded (5001ms)".into(),
            );
        },
        serde_json::json!([]),
    );
    assert!(has_node(&r, "root_cause_ids", "wifi_transport"), "IDIS-3107 must flag wifi_transport: {r}");
    let r = run_case(
        "usb_transport_send_failed",
        "cannot_connect",
        &|_, logs, _, _, _| {
            logs.push(
                "WARN".into(),
                "idis::events".into(),
                "[IDIS-3004] [<redacted>] USB video send failed after 42 frames: broken pipe".into(),
            );
        },
        serde_json::json!([]),
    );
    assert!(has_node(&r, "root_cause_ids", "usb_transport"), "IDIS-3004 must flag usb_transport: {r}");

    // 10. web_stream (paused web viewing under cannot_connect)
    let r = run_case(
        "web_stream",
        "cannot_connect",
        &|_, _, _, addr, cookie| {
            let (c, _) = http_req(addr, "POST", "/api/admin/settings", Some(cookie), Some(r#"{"max_web_viewers":0}"#));
            assert_eq!(c, 200);
        },
        serde_json::json!([]),
    );
    assert!(has_node(&r, "root_cause_ids", "web_stream"), "paused web viewing must flag web_stream: {r}");

    // 11. p2p_relay
    let r = run_case(
        "p2p_relay",
        "lag_stutter",
        &|_, logs, _, _, _| {
            logs.push("WARN".into(), "idis::events".into(), "[IDIS-3301] P2P child viewer fell back to WS direct".into());
        },
        serde_json::json!([]),
    );
    assert!(has_node(&r, "root_cause_ids", "p2p_relay"), "p2p_relay must be root_cause: {r}");

    // 12. input_gestures (global allow_input=false under input_failed)
    let r = run_case(
        "input_gestures",
        "input_failed",
        &|_, _, _, addr, cookie| {
            let (c, _) = http_req(addr, "POST", "/api/admin/settings", Some(cookie), Some(r#"{"allow_input":false}"#));
            assert_eq!(c, 200);
        },
        serde_json::json!([]),
    );
    assert!(has_node(&r, "root_cause_ids", "input_gestures"), "allow_input=false must flag input_gestures: {r}");

    // 13. browser_player (standalone client_events + viewer fault with --debug OFF)
    let r = run_case(
        "browser_player",
        "black_screen",
        &|_, _, _, addr, cookie| {
            let (c, _) = http_req(
                addr,
                "POST",
                "/api/debug/event",
                Some(cookie),
                Some(r#"{"event":"codec_unsupported","data":{"codec":"avc1.deadbeef"}}"#),
            );
            assert_eq!(c, 200);
        },
        serde_json::json!([
            { "ts_ms": 0, "kind": "pip_error", "summary": "管理端画中画失败", "detail": "NotAllowedError" },
            { "ts_ms": 0, "kind": "api_error", "summary": "API 500: /api/admin/test", "detail": "internal" }
        ]),
    );
    assert!(has_node(&r, "root_cause_ids", "browser_player"), "browser_player must be root_cause: {r}");
    assert_eq!(r["analyzed_client_event_count"], 2);
    assert!(r["feedback_markdown"].as_str().unwrap().contains("前端事件 2 条"));

    // 14. Inactive standalone virtual display closed-loop: inactive -> Warn under window_or_vd; reactivate -> clears
    let r_vd_inactive = run_case(
        "vd_inactive",
        "window_or_vd",
        &|_, _, _, addr, cookie| {
            let (c1, b1) = http_req(
                addr,
                "POST",
                "/api/admin/virtual-displays",
                Some(cookie),
                Some(r#"{"name":"隐身屏","width":1280,"height":800}"#),
            );
            assert_eq!(c1, 200, "create vd failed: {b1}");
            let v1: serde_json::Value = serde_json::from_str(&b1).unwrap();
            let vd_id = v1["virtual_display"]["id"].as_u64().expect("vd id");
            let (c2, b2) = http_req(
                addr,
                "POST",
                "/api/admin/virtual-displays/toggle",
                Some(cookie),
                Some(&format!(r#"{{"id":{vd_id},"active":false}}"#)),
            );
            assert_eq!(c2, 200, "deactivate vd failed: {b2}");
        },
        serde_json::json!([]),
    );
    assert!(
        has_node(&r_vd_inactive, "root_cause_ids", "virtual_display"),
        "inactive virtual display under window_or_vd must flag virtual_display: {r_vd_inactive}"
    );
}

#[test]
fn https_tls_redirect_window_activate_and_controller_clipboard_e2e() {
    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpStream};

    // Ephemeral test CA + CA:FALSE ECDSA P-256 leaf cert for `localhost` / `127.0.0.1` (zero PII).
    const TEST_CA_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIBkjCCATmgAwIBAgIUJrs8vC+jBhkWIhIziBhb49unToAwCgYIKoZIzj0EAwIw\n\
FjEUMBIGA1UEAwwLVGVzdExvY2FsQ0EwIBcNMjYxMjA1MTU1ODM4WhgPMjEyNjEx\n\
MTExNTU4MzhaMBYxFDASBgNVBAMMC1Rlc3RMb2NhbENBMFkwEwYHKoZIzj0CAQYI\n\
KoZIzj0DAQcDQgAEIYbQeZ1WrKeNeyBNOEZ4acUMZh48KBdyc+ebCEMp9GG0pDdd\n\
+FizeZu1cEBCMjHmKXeYmJMoVE1yZgZeJyMexqNjMGEwHQYDVR0OBBYEFLq0gKA1\n\
5jC2a3jnas6xTarYR+XhMB8GA1UdIwQYMBaAFLq0gKA15jC2a3jnas6xTarYR+Xh\n\
MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgIEMAoGCCqGSM49BAMCA0cA\n\
MEQCIDFDoJ3bv01sMewQ2IKixW/Gsc+EaOBl4te3XWVsw0B7AiA2qldLRtgO/UNz\n\
uaikSOnOA9Q9gTr1rxTfSVku8TvZ1g==\n\
-----END CERTIFICATE-----\n";
    const TEST_CERT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIBwTCCAWegAwIBAgIUPt5Pg12GHKR6Tkx9Fdyd8ftnntQwCgYIKoZIzj0EAwIw\n\
FjEUMBIGA1UEAwwLVGVzdExvY2FsQ0EwIBcNMjYxMjA1MTU1ODM4WhgPMjEyNjEx\n\
MTExNTU4MzhaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqG\n\
SM49AwEHA0IABK2MdNXtrRM5CedMIyOMfmP3TEKa7v4TStVzTFQLugbG8O7kmPBz\n\
S0f98ZJ4mqD6uHV3grNhrokNaoC6ezLo+bqjgZIwgY8wDAYDVR0TAQH/BAIwADAO\n\
BgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMwEYIJ\n\
bG9jYWxob3N0hwR/AAABMB0GA1UdDgQWBBS4EbdCLW2yTDzI6u5lc7rGsNCMtzAf\n\
BgNVHSMEGDAWgBS6tICgNeYwtmt452rOsU2q2Efl4TAKBggqhkjOPQQDAgNIADBF\n\
AiEAhwVIIZdasaICzhy0zy+93/0FTl6wZEF7w22qDwQl010CIDRy4tC7dM8D5pXM\n\
Id0Q5NbtTIGRq486W63kW9bu0Ch6\n\
-----END CERTIFICATE-----\n";
    const TEST_KEY_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg3yHPuizbj9S1IvWG\n\
PrtoNr2AMD4NSghH6GQd8PYOciChRANCAAStjHTV7a0TOQnnTCMjjH5j90xCmu7+\n\
E0rVc0xUC7oGxvDu5Jjwc0tH/fGSeJqg+rh1d4KzYa6JDWqAunsy6Pm6\n\
-----END PRIVATE KEY-----\n";

    let backend = Arc::new(MockBackend::default());
    *backend.shareable_windows.lock().unwrap() = vec![idis::platform::ShareableWindowInfo {
        id: 505,
        app: "iTerm2".to_string(),
        title: String::new(),
        width: 900,
        height: 600,
        on_screen: false,
    }];
    *backend.clipboard_text.lock().unwrap() = "initial-host-secret".to_string();

    let mut cfg = test_config();
    cfg.max_web_viewers = 2;
    cfg.allow_input = true;
    let reg = Arc::new(SessionRegistry::new(cfg, backend.clone()));
    let logs = idis::web::LogBuffer::new();
    let stop = Arc::new(AtomicBool::new(false));
    let tls_rt = idis::web::tls::load_tls_from_pem_bytes(
        TEST_CERT_PEM,
        TEST_KEY_PEM,
        "tailscale",
        Some("demo-host.tail1234.ts.net".to_string()),
    )
    .expect("load test TLS cert");

    let mut web = idis::web::start_web_server_with_options(
        "127.0.0.1:0",
        Some("adminpass123".to_string()),
        Some("viewpass123".to_string()),
        reg.clone(),
        logs,
        stop.clone(),
        None,
        Some(tls_rt),
    )
    .expect("start HTTPS web server");
    let admin_addr = SocketAddr::from(([127, 0, 0, 1], web.addr.port()));
    let viewer_addr = SocketAddr::from((
        [127, 0, 0, 1],
        web.viewer_addr().expect("viewer HTTPS listener active").port(),
    ));

    let plain_req = |addr: SocketAddr, host_hdr: &str, method: &str, path: &str, body: Option<&str>| -> (u16, String, String) {
        let mut raw = TcpStream::connect(addr).expect("connect plain");
        raw.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        raw.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nOrigin: http://{host_hdr}\r\nConnection: close\r\n"
        );
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        raw.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        let _ = raw.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp).into_owned();
        let (hdr, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code: u16 = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (code, hdr.to_string(), body_part.to_string())
    };

    // 1a) Plain HTTP for the verified Tailscale cert DNS name must 301-redirect to https://
    {
        let host_hdr = format!("demo-host.tail1234.ts.net:{}", admin_addr.port());
        let (code, hdr, _) = plain_req(admin_addr, &host_hdr, "GET", "/admin", None);
        assert_eq!(code, 301, "expected 301 redirect for Tailscale DNS, got: {hdr}");
        assert!(
            hdr.contains(&format!("Location: https://demo-host.tail1234.ts.net:{}/admin", admin_addr.port())),
            "expected https Location header, got: {hdr}"
        );
    }

    // 1b) Plain HTTP via IP on Admin port (default tls_allow_http=false) must 302-redirect to Tailscale DNS (never https://<IP>)
    {
        let host_hdr = format!("127.0.0.1:{}", admin_addr.port());
        let (code, hdr, _) = plain_req(admin_addr, &host_hdr, "GET", "/admin?x=1", None);
        assert_eq!(code, 302, "expected 302 redirect for Admin IP when tls_allow_http=false, got: {hdr}");
        assert!(
            hdr.contains(&format!("Location: https://demo-host.tail1234.ts.net:{}/admin?x=1", admin_addr.port())),
            "Admin IP redirect must target verified Tailscale DNS (zero cert warning), got: {hdr}"
        );
    }

    // 1c) Plain HTTP via IP on Viewer port MUST work directly (no cert warning for LAN viewers) & omit `; Secure`
    {
        let host_hdr = format!("127.0.0.1:{}", viewer_addr.port());
        let (code, hdr, body) = plain_req(viewer_addr, &host_hdr, "GET", "/view", None);
        assert_eq!(code, 200, "LAN HTTP GET /view must succeed directly in Tailscale dual-mode: {hdr}");
        assert!(body.to_ascii_lowercase().contains("<!doctype html>"));
        let (code, hdr, _) = plain_req(
            viewer_addr,
            &host_hdr,
            "POST",
            "/api/view/login",
            Some(r#"{"token":"viewpass123"}"#),
        );
        assert_eq!(code, 200, "LAN HTTP viewer login must succeed: {hdr}");
        assert!(hdr.contains("Set-Cookie: idis_view="), "expected idis_view cookie: {hdr}");
        assert!(
            !hdr.contains("; Secure"),
            "plain HTTP Set-Cookie must NOT include `; Secure`: {hdr}"
        );

        // Tailscale DNS on Viewer port still 301-upgrades to https://<dns>:<viewer_port>/view
        let dns_viewer_host = format!("demo-host.tail1234.ts.net:{}", viewer_addr.port());
        let (code, hdr, _) = plain_req(viewer_addr, &dns_viewer_host, "GET", "/view", None);
        assert_eq!(code, 301, "Tailscale DNS HTTP on Viewer port must 301-upgrade to HTTPS: {hdr}");
        assert!(
            hdr.contains(&format!("Location: https://demo-host.tail1234.ts.net:{}/view", viewer_addr.port())),
            "Viewer redirect must preserve viewer_port, got: {hdr}"
        );
    }

    // Build rustls ClientConfig trusting TEST_CA_PEM
    use rustls::pki_types::pem::PemObject as _;
    let mut root_store = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(TEST_CA_PEM) {
        root_store.add(cert.unwrap()).unwrap();
    }
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );

    let https_req = |addr: SocketAddr, method: &str, path: &str, cookie: Option<&str>, body: Option<&str>| -> (u16, String, String) {
        let tcp = TcpStream::connect(addr).expect("tcp connect");
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let conn = rustls::ClientConnection::new(client_cfg.clone(), sni).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost:{}\r\nOrigin: https://localhost:{}\r\nConnection: close\r\n",
            addr.port(),
            addr.port()
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        tls.write_all(req.as_bytes()).unwrap();
        tls.flush().unwrap();
        let mut raw = Vec::new();
        let _ = tls.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (hdr, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code: u16 = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (code, hdr.to_string(), body_part.to_string())
    };

    // 2) Large HTTPS response (>100 KiB GET / admin.html) MUST stream completely without WriteZero (Issue #1 Bug 2)
    let (code, _, html_body) = https_req(admin_addr, "GET", "/", None, None);
    assert_eq!(code, 200, "HTTPS GET / must succeed without WriteZero");
    assert!(
        html_body.len() > 100_000 && html_body.to_ascii_lowercase().contains("<!doctype html>"),
        "HTTPS GET / must deliver full admin.html (>100 KiB), got {} bytes",
        html_body.len()
    );

    // 2b) HTTPS login sets `; Secure` cookie + `/api/admin/state` exposes TLS Tailscale metadata
    let (cc, _, ch_body) = https_req(
        admin_addr,
        "POST",
        "/api/admin/login/challenge",
        None,
        Some("{}"),
    );
    assert_eq!(cc, 200, "HTTPS login challenge: {ch_body}");
    let chj: serde_json::Value = serde_json::from_str(ch_body.trim()).unwrap();
    let (ch_nonce, ch_salt) = (chj["nonce"].as_str().unwrap(), chj["salt"].as_str().unwrap());
    let ch_proof = idis::util::compute_login_proof(
        "adminpass123",
        ch_salt,
        ch_nonce,
        chj["iterations"].as_u64().unwrap() as u32,
    );
    let https_login = format!(r#"{{"nonce":"{ch_nonce}","proof":"{ch_proof}"}}"#);
    let (code, hdr, _) = https_req(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(https_login.as_str()),
    );
    assert_eq!(code, 200);
    assert!(hdr.contains("; Secure"), "HTTPS Set-Cookie must include Secure attribute: {hdr}");
    let admin_cookie = hdr
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .and_then(|v| v.split(';').next())
        .unwrap()
        .to_string();

    let (code, _, st_body) = https_req(admin_addr, "GET", "/api/admin/state", Some(&admin_cookie), None);
    assert_eq!(code, 200);
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["connection"]["tls_enabled"], true);
    assert_eq!(st_json["connection"]["tls_mode"], "tailscale");
    assert_eq!(st_json["connection"]["tls_dns_name"], "demo-host.tail1234.ts.net");
    assert_eq!(st_json["settings"]["tls_allow_http"], false);
    assert_eq!(
        st_json["connection"]["web_admin_urls"].as_array().unwrap().len(),
        1,
        "when tls_allow_http=false, web_admin_urls should only advertise verified Tailscale HTTPS: {}",
        st_json["connection"]["web_admin_urls"]
    );
    assert!(
        st_json["connection"]["web_admin_urls"][0]
            .as_str()
            .unwrap()
            .starts_with("https://demo-host.tail1234.ts.net:"),
        "primary admin URL must be Tailscale HTTPS: {}",
        st_json["connection"]["web_admin_urls"]
    );

    // 2c) Toggle tls_allow_http=true via Admin API -> plain HTTP Admin access via IP works & omits `; Secure`
    let (code, _, set_body) = https_req(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"tls_allow_http":true}"#),
    );
    assert_eq!(code, 200, "enabling tls_allow_http must succeed: {set_body}");
    let set_json: serde_json::Value = serde_json::from_str(&set_body).unwrap();
    assert_eq!(set_json["tls_allow_http"], true);

    let (code, _, st_allow_body) = https_req(admin_addr, "GET", "/api/admin/state", Some(&admin_cookie), None);
    assert_eq!(code, 200);
    let st_allow_json: serde_json::Value = serde_json::from_str(&st_allow_body).unwrap();
    assert_eq!(st_allow_json["settings"]["tls_allow_http"], true);
    let admin_urls = st_allow_json["connection"]["web_admin_urls"].as_array().unwrap();
    assert!(
        admin_urls.iter().any(|u| u.as_str().unwrap_or("").starts_with("http://127.0.0.1:")),
        "when tls_allow_http=true, IP admin URL must remain http:// (never https://<IP>): {admin_urls:?}"
    );
    assert!(
        !admin_urls.iter().any(|u| u.as_str().unwrap_or("").starts_with("https://127.0.0.1:")),
        "must never advertise broken https://<IP>: {admin_urls:?}"
    );

    {
        let ip_host = format!("127.0.0.1:{}", admin_addr.port());
        let (code, hdr, _) = plain_req(
            admin_addr,
            &ip_host,
            "POST",
            "/api/admin/login",
            Some(login_body(admin_addr, "adminpass123").as_str()),
        );
        assert_eq!(code, 200, "plain HTTP Admin login via IP must succeed when tls_allow_http=true: {hdr}");
        assert!(hdr.contains("Set-Cookie: idis_admin="));
        assert!(
            !hdr.contains("; Secure"),
            "plain HTTP Admin Set-Cookie must NOT include `; Secure`: {hdr}"
        );

        // Verified Tailscale DNS still 301-upgrades to HTTPS even when tls_allow_http=true
        let dns_host = format!("demo-host.tail1234.ts.net:{}", admin_addr.port());
        let (code, hdr, _) = plain_req(admin_addr, &dns_host, "GET", "/admin", None);
        assert_eq!(code, 301, "Tailscale DNS must still 301-upgrade to HTTPS: {hdr}");
    }

    // Turn tls_allow_http back off -> plain HTTP Admin via IP immediately returns 302 to Tailscale DNS again
    let (code, _, _) = https_req(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"tls_allow_http":false}"#),
    );
    assert_eq!(code, 200);
    {
        let ip_host = format!("127.0.0.1:{}", admin_addr.port());
        let (code, hdr, _) = plain_req(admin_addr, &ip_host, "GET", "/admin", None);
        assert_eq!(code, 302, "disabling tls_allow_http must immediately restore 302 redirect: {hdr}");
    }

    // 3) POST /api/admin/windows/activate brings Stage Manager / off-screen window on_screen=true
    let (code, _, act_body) = https_req(
        admin_addr,
        "POST",
        "/api/admin/windows/activate",
        Some(&admin_cookie),
        Some(r#"{"window_id":505}"#),
    );
    assert_eq!(code, 200, "activate failed: {act_body}");
    let act_json: serde_json::Value = serde_json::from_str(&act_body).unwrap();
    assert_eq!(act_json["ok"], true);
    assert_eq!(act_json["windows"][0]["on_screen"], true);
    assert_eq!(*backend.activated_windows.lock().unwrap(), vec![505]);

    // 4) Full-duplex WSS over TLS + 5-layer controller-only clipboard sync gate
    let (code, vhdr, _) = https_req(
        viewer_addr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"viewpass123"}"#),
    );
    assert_eq!(code, 200);
    let viewer_cookie = vhdr
        .lines()
        .filter_map(|l| l.strip_prefix("Set-Cookie: "))
        .filter_map(|v| v.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");

    let tcp = TcpStream::connect(viewer_addr).expect("connect wss");
    tcp.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
    let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let conn = rustls::ClientConnection::new(client_cfg.clone(), sni).unwrap();
    let mut wss = rustls::StreamOwned::new(conn, tcp);
    let ws_req = format!(
        "GET /ws/stream HTTP/1.1\r\nHost: localhost:{}\r\nOrigin: https://localhost:{}\r\nCookie: {viewer_cookie}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        viewer_addr.port(),
        viewer_addr.port()
    );
    wss.write_all(ws_req.as_bytes()).unwrap();
    wss.flush().unwrap();
    let mut upgrade_buf = Vec::new();
    let mut b1 = [0u8; 1];
    while !upgrade_buf.windows(4).any(|w| w == b"\r\n\r\n") {
        wss.read_exact(&mut b1).unwrap();
        upgrade_buf.push(b1[0]);
    }
    assert!(String::from_utf8_lossy(&upgrade_buf).starts_with("HTTP/1.1 101"));

    let send_ws_text = |s: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>, txt: &str| {
        let data = txt.as_bytes();
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut frame = Vec::with_capacity(data.len() + 14);
        frame.push(0x81);
        if data.len() < 126 {
            frame.push(0x80 | (data.len() as u8));
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, byte) in data.iter().enumerate() {
            frame.push(byte ^ mask[i % 4]);
        }
        s.write_all(&frame).unwrap();
        s.flush().unwrap();
    };
    let read_ws_json_of_type = |s: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>, want: &str| -> serde_json::Value {
        for _ in 0..80 {
            let mut h = [0u8; 2];
            s.read_exact(&mut h).unwrap();
            let opcode = h[0] & 0x0F;
            let mut len = (h[1] & 0x7F) as usize;
            if len == 126 {
                let mut ext = [0u8; 2];
                s.read_exact(&mut ext).unwrap();
                len = u16::from_be_bytes(ext) as usize;
            } else if len == 127 {
                let mut ext = [0u8; 8];
                s.read_exact(&mut ext).unwrap();
                len = u64::from_be_bytes(ext) as usize;
            }
            let mut payload = vec![0u8; len];
            if len > 0 {
                s.read_exact(&mut payload).unwrap();
            }
            if opcode == 0x1 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if v.get("type").and_then(|t| t.as_str()) == Some(want) {
                        return v;
                    }
                }
            }
        }
        panic!("did not receive WS JSON message of type {want}");
    };

    // 4a) Read-only viewer MUST be denied clipboard read & write
    send_ws_text(&mut wss, r#"{"type":"clipboard_read"}"#);
    let denied = read_ws_json_of_type(&mut wss, "clipboard_data");
    assert_eq!(denied["ok"], false, "read-only viewer must not read host clipboard: {denied}");

    // 4b) Grant active controller role -> clipboard write + read succeeds over WSS!
    let vid = {
        let (_, _, sbody) = https_req(admin_addr, "GET", "/api/admin/state", Some(&admin_cookie), None);
        let sj: serde_json::Value = serde_json::from_str(&sbody).unwrap();
        sj["web_viewers"][0]["id"].as_u64().expect("viewer id present")
    };
    let (code, _, _) = https_req(
        admin_addr,
        "POST",
        "/api/admin/viewers/control",
        Some(&admin_cookie),
        Some(&format!(r#"{{"id":{vid},"grant":true}}"#)),
    );
    assert_eq!(code, 200);

    send_ws_text(&mut wss, r#"{"type":"clipboard_write","text":"hello-controller-sync"}"#);
    let ack = read_ws_json_of_type(&mut wss, "clipboard_ack");
    assert_eq!(ack["ok"], true, "active controller clipboard_write failed: {ack}");
    assert_eq!(*backend.clipboard_text.lock().unwrap(), "hello-controller-sync");

    send_ws_text(&mut wss, r#"{"type":"clipboard_read"}"#);
    let got = read_ws_json_of_type(&mut wss, "clipboard_data");
    assert_eq!(got["ok"], true);
    assert_eq!(got["text"], "hello-controller-sync");

    // 4c) Host screen lock MUST immediately block controller clipboard read!
    backend.screen_locked.store(true, Ordering::SeqCst);
    reg.refresh_host_lock_state_now(true);
    reg.set_lock_delay_secs(0);
    reg.tick_host_lock_policy();
    send_ws_text(&mut wss, r#"{"type":"clipboard_read"}"#);
    let locked_resp = read_ws_json_of_type(&mut wss, "clipboard_data");
    assert_eq!(locked_resp["ok"], false, "locked host must block clipboard read: {locked_resp}");

    drop(wss);
    web.stop();
}

#[test]
fn admin_system_update_and_daemon_restart_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), body_out.to_string())
    }

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.max_web_viewers = 0;
    cfg.port_idle_close_secs = 0;
    let reg = Arc::new(SessionRegistry::new(cfg, Arc::new(MockBackend::new())));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("syspass99".into()),
        None,
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let addr = web.addr;

    // 1) All 4 system/daemon endpoints MUST enforce Admin authentication (401 when unauthenticated).
    for (method, path) in [
        ("GET", "/api/admin/system/status"),
        ("POST", "/api/admin/system/check-update"),
        ("POST", "/api/admin/system/update"),
        ("POST", "/api/admin/daemon/restart"),
    ] {
        let (code, _, _) = http_req(addr, method, path, None, Some("{}"));
        assert_eq!(code, 401, "{method} {path} must require admin auth");
    }

    // 2) Login as Admin
    let (lcode, lhead, _) = http_req(addr, "POST", "/api/admin/login", None, Some(login_body(addr, "syspass99").as_str()));
    assert_eq!(lcode, 200);
    let admin_cookie = lhead
        .lines()
        .find_map(|l| {
            if l.to_ascii_lowercase().starts_with("set-cookie:") && l.contains("idis_admin=") {
                l.split_once(':').map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
            } else {
                None
            }
        })
        .expect("admin cookie");

    // 3) GET /api/admin/system/status returns structured metadata without leaking executable paths
    let (c_st, _, b_st) = http_req(addr, "GET", "/api/admin/system/status", Some(&admin_cookie), None);
    assert_eq!(c_st, 200, "system/status failed: {b_st}");
    let j_st: serde_json::Value = serde_json::from_str(&b_st).unwrap();
    assert_eq!(j_st["current_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(j_st["op_state"], "idle");
    assert!(j_st.get("daemon_installed").and_then(|v| v.as_bool()).is_some());
    assert!(j_st.get("mise_managed").and_then(|v| v.as_bool()).is_some());

    // 4) POST /api/admin/system/check-update succeeds in mock mode
    let (c_chk, _, b_chk) = http_req(
        addr,
        "POST",
        "/api/admin/system/check-update",
        Some(&admin_cookie),
        Some("{}"),
    );
    assert_eq!(c_chk, 200, "check-update failed: {b_chk}");
    let j_chk: serde_json::Value = serde_json::from_str(&b_chk).unwrap();
    assert_eq!(j_chk["ok"], true);
    assert_eq!(j_chk["status"]["latest_version"], env!("CARGO_PKG_VERSION"));

    // 5) POST /api/admin/system/update succeeds safely in mock mode
    let (c_upd, _, b_upd) = http_req(
        addr,
        "POST",
        "/api/admin/system/update",
        Some(&admin_cookie),
        Some(r#"{"migrate":true,"restart":true}"#),
    );
    assert_eq!(c_upd, 200, "system/update failed: {b_upd}");
    let j_upd: serde_json::Value = serde_json::from_str(&b_upd).unwrap();
    assert_eq!(j_upd["ok"], true);
    assert_eq!(j_upd["mock"], true);
    assert_eq!(j_upd["status"]["op_state"], "done");

    // 6) POST /api/admin/daemon/restart succeeds safely in mock mode
    let (c_rst, _, b_rst) = http_req(
        addr,
        "POST",
        "/api/admin/daemon/restart",
        Some(&admin_cookie),
        Some(r#"{"migrate":false}"#),
    );
    assert_eq!(c_rst, 200, "daemon/restart failed: {b_rst}");
    let j_rst: serde_json::Value = serde_json::from_str(&b_rst).unwrap();
    assert_eq!(j_rst["ok"], true);
    assert_eq!(j_rst["restarting"], true);
    assert_eq!(j_rst["status"]["op_state"], "restarting");

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}

#[test]
fn ipad_simulated_client_diagnostics_tuning_and_apply_e2e() {
    use idis::platform::mock::SYNTHETIC_H264_P_FRAME;
    use idis::platform::EncodedFrame;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), body_out.to_string())
    }

    // Deliberately misconfigured host: 2560x1440 @ HiDPI 2x (5120x2880 coded!) + 60fps + 24Mbps + max_in_flight=1
    let mock = Arc::new(MockBackend::new());
    mock.manual_frame_mode.store(true, Ordering::Release);
    mock.live_abr_quality.store(true, Ordering::Release);
    let mut cfg = test_config();
    cfg.width = 2560;
    cfg.height = 1440;
    cfg.hidpi = 2;
    cfg.fps = 60;
    cfg.bitrate_mbps = 24;
    cfg.max_in_flight = idis::config::MaxInFlight::Fixed(1);
    cfg.max_web_viewers = 0;
    let wifi_cfg = cfg.clone();

    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut wifi = start_wifi_server(wifi_cfg, mock.clone(), reg.clone(), stop.clone()).unwrap();
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("tunepass99".into()),
        None,
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;

    // 1) Connect a real simulated iPad TCP client with native 2048x1536 (4:3) screen
    let mut tel = TcpStream::connect(wifi.telemetry_addr).unwrap();
    tel.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    write_canal_block(
        &mut tel,
        &make_handshake_packet_custom("sim-tune-u1", "Sim iPad Pro", 2048, 1536, "5"),
    )
    .unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let mut data = TcpStream::connect(wifi.data_addr).unwrap();
    data.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    for _ in 0..40 {
        if !mock.frame_senders.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let make_f = |is_idr: bool| EncodedFrame {
        width: 5120,
        height: 2880,
        bytes_per_row: 20480,
        annex_b: if is_idr {
            SYNTHETIC_H264_ANNEX_B.to_vec()
        } else {
            SYNTHETIC_H264_P_FRAME.to_vec()
        },
        is_keyframe: is_idr,
    };

    // Arm FlowControl with 1 ACK, then push bursts without ACKing so real dropped_frames & ABR T>=1 accumulate!
    let ack = MessagePacket::new_send("FrameReceived", ArchivedValue::Null)
        .encode()
        .unwrap();
    mock.push_frame_to(0, make_f(true));
    let _ = read_canal_block(&mut data).unwrap().unwrap();
    write_canal_block(&mut tel, &ack).unwrap();
    thread::sleep(Duration::from_millis(60));

    // Saturate max_in_flight=1 and push sustained IDR frames without ACKing until real ABR steps down to Tier >= 1!
    mock.push_frame_to(0, make_f(true));
    let _ = read_canal_block(&mut data).unwrap().unwrap();
    let mut abr_stepped = false;
    for _tick in 0..70 {
        for _ in 0..6 {
            mock.push_frame_to(0, make_f(true));
            thread::sleep(Duration::from_millis(8));
        }
        thread::sleep(Duration::from_millis(45));
        if let Some(s) = reg.list_sessions().first() {
            if s.abr.as_ref().is_some_and(|a| a.tier >= 1) {
                abr_stepped = true;
                break;
            }
        }
    }
    assert!(abr_stepped, "simulated iPad congestion must drive live ABR to Tier >= 1");

    // 2) Login as Admin and run POST /api/admin/diagnostics/analyze
    let (lcode, lhead, _) = http_req(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "tunepass99").as_str()),
    );
    assert_eq!(lcode, 200);
    let cookie = lhead
        .lines()
        .find_map(|l| {
            if l.to_ascii_lowercase().starts_with("set-cookie:") && l.contains("idis_admin=") {
                l.split_once(':').map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
            } else {
                None
            }
        })
        .expect("admin cookie");

    let (acode, _, abody) = http_req(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&cookie),
        Some(r#"{"symptom":"lag_stutter"}"#),
    );
    assert_eq!(acode, 200, "analyze failed: {abody}");
    let report: serde_json::Value = serde_json::from_str(&abody).unwrap();
    let recs = report["recommended_tuning"]
        .as_array()
        .expect("recommended_tuning must be populated for oversampled + congested iPad");

    let res_rec = recs
        .iter()
        .find(|r| r["category"] == "resolution_mismatch")
        .expect("must detect resolution_mismatch from live simulated iPad session");
    assert_eq!(res_rec["settings_patch"]["hidpi"], 1);
    assert_eq!(res_rec["settings_patch"]["max_pixel_edge"], 2048);
    assert_eq!(res_rec["settings_patch"]["width"], 0);
    assert_eq!(res_rec["settings_patch"]["height"], 0);

    let net_rec = recs
        .iter()
        .find(|r| r["category"] == "network_congestion")
        .expect("must detect network_congestion from real simulated iPad drops/ABR");
    let rec_br = net_rec["settings_patch"]["bitrate_mbps"]
        .as_u64()
        .expect("must compute concrete bitrate_mbps");
    assert!((2..24).contains(&rec_br), "recommended bitrate must drop below 24Mbps, got {rec_br}");

    // 3) Closed-loop: apply the EXACT settings_patch returned by self-check to POST /api/admin/settings!
    let patch_str = serde_json::to_string(&res_rec["settings_patch"]).unwrap();
    let (scode, _, sbody) = http_req(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&cookie),
        Some(&patch_str),
    );
    assert_eq!(scode, 200, "applying settings_patch failed: {sbody}");

    // 4) Re-run diagnostics and confirm resolution_mismatch is RESOLVED!
    let (a2code, _, a2body) = http_req(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&cookie),
        Some(r#"{"symptom":"lag_stutter"}"#),
    );
    assert_eq!(a2code, 200);
    let report2: serde_json::Value = serde_json::from_str(&a2body).unwrap();
    let still_mismatch = report2["recommended_tuning"]
        .as_array()
        .map(|arr| arr.iter().any(|r| r["category"] == "resolution_mismatch"))
        .unwrap_or(false);
    assert!(
        !still_mismatch,
        "resolution_mismatch must disappear after applying its settings_patch: {report2}"
    );

    drop(data);
    drop(tel);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    wifi.stop();
    web.stop();
}

#[test]
fn ipad_simulated_usb_slow_decode_tuning_and_apply_e2e() {
    use idis::platform::EncodedFrame;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), body_out.to_string())
    }

    let mock = Arc::new(MockBackend::new());
    mock.manual_frame_mode.store(true, Ordering::Release);
    let mut cfg = test_config();
    cfg.width = 0;
    cfg.height = 0;
    cfg.hidpi = 2;
    cfg.fps = 60;
    cfg.bitrate_mbps = 16;
    cfg.max_pixel_edge = 0;
    cfg.max_in_flight = idis::config::MaxInFlight::Fixed(2);
    cfg.max_web_viewers = 0;

    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("usbslow99".into()),
        None,
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;

    // 1) Connect a real simulated USB PeerTalk iPad client (2048x1536)
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let usb_addr = listener.local_addr().unwrap();
    let mut client_sock = TcpStream::connect(usb_addr).unwrap();
    let (server_sock, _) = listener.accept().unwrap();
    client_sock
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();

    let reg_bg = reg.clone();
    let srv_thread = thread::spawn(move || {
        let _ = serve_peertalk_stream(
            UsbmuxStream::Tcp(server_sock),
            "127.0.0.1:usb-slow-decode".to_string(),
            reg_bg,
        );
    });

    write_pt_frame(
        &mut client_sock,
        PT_FRAME_TYPE_TELEMETRY,
        1,
        &make_handshake_packet(2048, 1536, "5"),
    )
    .unwrap();
    let _ = read_pt_frame(&mut client_sock).unwrap().unwrap();
    let _ = read_pt_frame(&mut client_sock).unwrap().unwrap();

    let ping_start = MessagePacket::new_request(
        "Ping",
        ArchivedValue::String("START".to_string()),
        5.0,
    );
    write_pt_frame(
        &mut client_sock,
        PT_FRAME_TYPE_TELEMETRY,
        2,
        &ping_start.encode().unwrap(),
    )
    .unwrap();

    for _ in 0..40 {
        if !mock.frame_senders.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let make_f = || EncodedFrame {
        width: 2048,
        height: 1536,
        bytes_per_row: 8192,
        annex_b: SYNTHETIC_H264_ANNEX_B.to_vec(),
        is_keyframe: true,
    };
    let ack = MessagePacket::new_send("FrameReceived", ArchivedValue::Null)
        .encode()
        .unwrap();

    // 2) Simulate a slow hardware decoder on USB: hold every received frame for 135ms before ACKing
    //    until the live 1s stats publisher records real EWMA RTT >= 100ms!
    let mut seq_tag = 10u32;
    let mut rtt_observed = false;
    for _ in 0..16 {
        mock.push_frame_to(0, make_f());
        // Drain until we get the video data frame (skip Ping response / telemetry)
        for _ in 0..5 {
            let f = read_pt_frame(&mut client_sock).unwrap().unwrap();
            if f.frame_type == PT_FRAME_TYPE_DATA {
                break;
            }
        }
        thread::sleep(Duration::from_millis(135));
        seq_tag += 1;
        write_pt_frame(&mut client_sock, PT_FRAME_TYPE_TELEMETRY, seq_tag, &ack).unwrap();
        if let Some(s) = reg.list_sessions().first() {
            if s.transport == "usb" && s.abr.as_ref().and_then(|a| a.rtt_ms).is_some_and(|r| r >= 100) {
                rtt_observed = true;
                break;
            }
        }
    }
    assert!(
        rtt_observed,
        "simulated slow-decode USB client must register real EWMA RTT >= 100ms; sessions={:?}",
        reg.list_sessions()
    );

    // 3) Login as Admin and run POST /api/admin/diagnostics/analyze
    let (lcode, lhead, _) = http_req(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "usbslow99").as_str()),
    );
    assert_eq!(lcode, 200);
    let cookie = lhead
        .lines()
        .find_map(|l| {
            if l.to_ascii_lowercase().starts_with("set-cookie:") && l.contains("idis_admin=") {
                l.split_once(':')
                    .map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
            } else {
                None
            }
        })
        .expect("admin cookie");

    let (acode, _, abody) = http_req(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&cookie),
        Some(r#"{"symptom":"lag_stutter"}"#),
    );
    assert_eq!(acode, 200, "analyze failed: {abody}");
    let report: serde_json::Value = serde_json::from_str(&abody).unwrap();
    let recs = report["recommended_tuning"]
        .as_array()
        .expect("recommended_tuning must be populated for slow-decode USB client");
    let dec_rec = recs
        .iter()
        .find(|r| r["category"] == "client_decode_slow")
        .expect("must detect client_decode_slow from real USB high-RTT telemetry");
    assert_eq!(dec_rec["settings_patch"]["hidpi"], 1);
    let rec_edge = dec_rec["settings_patch"]["max_pixel_edge"].as_u64().unwrap();
    assert!((1600..=2048).contains(&rec_edge), "unexpected decode max_pixel_edge: {rec_edge}");
    let rec_fps = dec_rec["settings_patch"]["fps"].as_u64().unwrap();
    assert!((24..=30).contains(&rec_fps), "unexpected decode fps: {rec_fps}");
    assert_eq!(dec_rec["settings_patch"]["auto_max_in_flight"], true);

    // 4) Apply exact settings_patch via POST /api/admin/settings and verify 1-click convergence!
    let patch_str = serde_json::to_string(&dec_rec["settings_patch"]).unwrap();
    let (scode, _, sbody) = http_req(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&cookie),
        Some(&patch_str),
    );
    assert_eq!(scode, 200, "applying client_decode_slow settings_patch failed: {sbody}");

    let (a2code, _, a2body) = http_req(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&cookie),
        Some(r#"{"symptom":"lag_stutter"}"#),
    );
    assert_eq!(a2code, 200);
    let report2: serde_json::Value = serde_json::from_str(&a2body).unwrap();
    let still_slow = report2["recommended_tuning"]
        .as_array()
        .map(|arr| arr.iter().any(|r| r["category"] == "client_decode_slow"))
        .unwrap_or(false);
    assert!(
        !still_slow,
        "client_decode_slow must converge in 1 click after applying its settings_patch: {report2}"
    );

    drop(client_sock);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = srv_thread.join();
}

#[test]
fn prometheus_metrics_endpoint_admin_only_and_histograms_e2e() {
    let _diag_trace_guard = DIAG_TRACE_E2E_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use idis::platform::EncodedFrame;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_get(addr: SocketAddr, path: &str, cookie: Option<&str>) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\n{ck}Connection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), body_out.to_string())
    }

    fn http_post(
        addr: SocketAddr,
        path: &str,
        cookie: Option<&str>,
        body: &str,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), body_out.to_string())
    }

    let mock = Arc::new(MockBackend::new());
    mock.manual_frame_mode.store(true, Ordering::Release);
    let mut cfg = test_config();
    cfg.max_web_viewers = 2;
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("metricpass9".into()),
        Some("viewpass99".into()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;
    let viewer_port = web.viewer_addr().expect("viewer listener must be active").port();
    let viewer_addr = SocketAddr::from(([127, 0, 0, 1], viewer_port));

    // 1) Unauthenticated Admin /metrics -> 401; Viewer port /metrics -> 404 (strict isolation!)
    let (unauth_code, _, _) = http_get(admin_addr, "/metrics", None);
    assert_eq!(unauth_code, 401, "password-protected Admin /metrics must require auth");
    let (viewer_code, _, _) = http_get(viewer_addr, "/metrics", None);
    assert_eq!(viewer_code, 404, "Viewer port must strictly block /metrics with 404");

    // 2) Connect a simulated USB client, stream 2 frames + ACKs so real histograms populate
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let usb_addr = listener.local_addr().unwrap();
    let mut client_sock = TcpStream::connect(usb_addr).unwrap();
    let (server_sock, _) = listener.accept().unwrap();
    client_sock
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let reg_bg = reg.clone();
    let srv_thread = thread::spawn(move || {
        let _ = serve_peertalk_stream(
            UsbmuxStream::Tcp(server_sock),
            "127.0.0.1:usb-metrics".to_string(),
            reg_bg,
        );
    });
    write_pt_frame(
        &mut client_sock,
        PT_FRAME_TYPE_TELEMETRY,
        1,
        &make_handshake_packet(1024, 768, "5"),
    )
    .unwrap();
    let _ = read_pt_frame(&mut client_sock).unwrap().unwrap();
    let _ = read_pt_frame(&mut client_sock).unwrap().unwrap();
    let ping_start = MessagePacket::new_request(
        "Ping",
        ArchivedValue::String("START".to_string()),
        5.0,
    );
    write_pt_frame(
        &mut client_sock,
        PT_FRAME_TYPE_TELEMETRY,
        2,
        &ping_start.encode().unwrap(),
    )
    .unwrap();
    for _ in 0..40 {
        if !mock.frame_senders.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let ack = MessagePacket::new_send("FrameReceived", ArchivedValue::Null)
        .encode()
        .unwrap();
    for seq in 0..2u32 {
        mock.push_frame_to(
            0,
            EncodedFrame {
                width: 1024,
                height: 768,
                bytes_per_row: 4096,
                annex_b: SYNTHETIC_H264_ANNEX_B.to_vec(),
                is_keyframe: true,
            },
        );
        for _ in 0..5 {
            let f = read_pt_frame(&mut client_sock).unwrap().unwrap();
            if f.frame_type == PT_FRAME_TYPE_DATA {
                break;
            }
        }
        thread::sleep(Duration::from_millis(12));
        write_pt_frame(&mut client_sock, PT_FRAME_TYPE_TELEMETRY, 10 + seq, &ack).unwrap();
    }
    thread::sleep(Duration::from_millis(40));

    // 3) Login as Admin, report a browser fault + run self-check, then scrape GET /metrics
    let (lcode, lhead, _) = http_post(admin_addr, "/api/admin/login", None, &login_body(admin_addr, "metricpass9"));
    assert_eq!(lcode, 200);
    let cookie = lhead
        .lines()
        .find_map(|l| {
            if l.to_ascii_lowercase().starts_with("set-cookie:") && l.contains("idis_admin=") {
                l.split_once(':')
                    .map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
            } else {
                None
            }
        })
        .expect("admin cookie");

    let (ev_code, _, _) = http_post(
        admin_addr,
        "/api/debug/event",
        Some(&cookie),
        r#"{"event":"tab_crash","data":{"page":"viewer"}}"#,
    );
    assert_eq!(ev_code, 200);
    let (diag_code, _, _) = http_post(
        admin_addr,
        "/api/admin/diagnostics/analyze",
        Some(&cookie),
        r#"{"symptom":"lag_stutter"}"#,
    );
    assert_eq!(diag_code, 200);
    let (apply_code, _, _) = http_post(
        admin_addr,
        "/api/admin/settings",
        Some(&cookie),
        r#"{"web_bitrate_mbps":6,"web_max_pixel_edge":1600,"tuning_action":"apply","tuning_category":"browser_decode_pressure"}"#,
    );
    assert_eq!(apply_code, 200);
    let (undo_code, _, _) = http_post(
        admin_addr,
        "/api/admin/settings",
        Some(&cookie),
        r#"{"web_bitrate_mbps":16,"web_max_pixel_edge":0,"tuning_action":"undo","tuning_category":"browser_decode_pressure"}"#,
    );
    assert_eq!(undo_code, 200);

    let (mcode, mhead, mbody) = http_get(admin_addr, "/metrics", Some(&cookie));
    assert_eq!(mcode, 200, "Admin /metrics must return 200");
    assert!(
        mhead.to_ascii_lowercase().contains("text/plain; version=0.0.4"),
        "expected Prometheus text content-type, got: {mhead}"
    );
    assert!(mbody.contains("idis_ipad_sessions{transport=\"usb\"} 1\n"), "missing USB session gauge:\n{mbody}");
    assert!(mbody.contains("# TYPE idis_frame_ack_rtt_ms histogram\n"));
    assert!(mbody.contains("# TYPE idis_frame_interval_ms histogram\n"));
    assert!(mbody.contains("# TYPE idis_frame_bytes histogram\n"));
    assert!(mbody.contains("# TYPE idis_frame_write_duration_ms histogram\n"));
    assert!(mbody.contains("# TYPE idis_main_runloop_tick_ms histogram\n"));

    let parse_metric = |body: &str, prefix: &str| -> u64 {
        body
            .lines()
            .find_map(|l| l.strip_prefix(prefix).and_then(|v| v.trim().parse::<u64>().ok()))
            .unwrap_or(0)
    };
    let sent_before = parse_metric(&mbody, "idis_frames_sent_total{channel=\"ipad\"} ");
    assert!(sent_before >= 2, "expected >=2 process-monotonic iPad sent frames:\n{mbody}");
    assert!(parse_metric(&mbody, "idis_frame_ack_rtt_ms_count ") >= 2, "expected >=2 RTT samples:\n{mbody}");
    assert!(parse_metric(&mbody, "idis_frame_bytes_count{kind=\"idr\"} ") >= 2, "expected >=2 IDR byte samples:\n{mbody}");
    assert!(
        parse_metric(&mbody, "idis_frame_write_duration_ms_count{channel=\"ipad\"} ") >= 2,
        "expected >=2 iPad write latency samples:\n{mbody}"
    );
    assert!(
        parse_metric(&mbody, "idis_frame_interval_ms_count{channel=\"ipad\"} ") >= 1,
        "expected >=1 iPad frame interval sample:\n{mbody}"
    );
    assert!(
        parse_metric(&mbody, "idis_browser_faults_total{kind=\"tab_crash\"} ") >= 1,
        "expected >=1 browser tab_crash counter:\n{mbody}"
    );
    assert!(
        parse_metric(&mbody, "idis_diagnostics_root_causes_total{node=\"browser_player\"} ") >= 1,
        "expected >=1 diagnostics root_cause counter for browser_player:\n{mbody}"
    );
    assert!(
        parse_metric(
            &mbody,
            "idis_diagnostics_tuning_recommendations_total{category=\"browser_decode_pressure\"} "
        ) >= 1,
        "expected >=1 diagnostics tuning category counter for browser_decode_pressure:\n{mbody}"
    );
    assert!(
        parse_metric(
            &mbody,
            "idis_diagnostics_tuning_actions_total{category=\"browser_decode_pressure\",action=\"apply\"} "
        ) >= 1,
        "expected >=1 tuning apply action counter:\n{mbody}"
    );
    assert!(
        parse_metric(
            &mbody,
            "idis_diagnostics_tuning_actions_total{category=\"browser_decode_pressure\",action=\"undo\"} "
        ) >= 1,
        "expected >=1 tuning undo action counter:\n{mbody}"
    );

    // 4) Disconnect USB iPad and prove process-lifetime counters stay strictly monotonic (never reset to 0!)
    drop(client_sock);
    let _ = srv_thread.join();
    let mut disconnected_body = String::new();
    for _ in 0..30 {
        let (c2, _, b2) = http_get(admin_addr, "/metrics", Some(&cookie));
        assert_eq!(c2, 200);
        if b2.contains("idis_ipad_sessions{transport=\"usb\"} 0\n") {
            disconnected_body = b2;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        disconnected_body.contains("idis_ipad_sessions{transport=\"usb\"} 0\n"),
        "expected usb session gauge to drop to 0 after disconnect"
    );
    let sent_after = parse_metric(&disconnected_body, "idis_frames_sent_total{channel=\"ipad\"} ");
    assert!(
        sent_after >= sent_before,
        "idis_frames_sent_total must remain strictly monotonic after disconnect ({sent_after} < {sent_before})"
    );

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}

#[test]
fn web_client_cursor_ws_overlay_and_pip_fallback_e2e() {
    use idis::config::WebScreenMode;
    use idis::platform::mock::MockBackend;
    use idis::session::SessionRegistry;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use std::time::Instant;

    fn http_get(addr: SocketAddr, path: &str, cookie: Option<&str>) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\n{ck}Connection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), body_out.to_string())
    }

    fn http_post_json(
        addr: SocketAddr,
        path: &str,
        cookie: Option<&str>,
        body: &str,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), body_out.to_string())
    }

    fn extract_cookie(head: &str, name: &str) -> Option<String> {
        let prefix = format!("{name}=");
        for line in head.lines() {
            if let Some(rest) = line
                .strip_prefix("Set-Cookie:")
                .or_else(|| line.strip_prefix("set-cookie:"))
            {
                let pair = rest.trim().split(';').next().unwrap_or("").trim();
                if pair.starts_with(&prefix) {
                    return Some(pair.to_string());
                }
            }
        }
        None
    }

    fn ws_open(addr: SocketAddr, cookie: &str) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let ck = if cookie.is_empty() {
            String::new()
        } else {
            format!("Cookie: {cookie}\r\n")
        };
        let req = format!(
            "GET /ws/stream HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{ck}\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        assert!(
            String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 101"),
            "WS upgrade failed: {}",
            String::from_utf8_lossy(&hdr)
        );
        s
    }

    fn ws_read(ws: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 2];
        ws.read_exact(&mut hdr).ok()?;
        let opcode = hdr[0] & 0x0f;
        let len7 = (hdr[1] & 0x7f) as usize;
        let len = if len7 == 126 {
            let mut ext = [0u8; 2];
            ws.read_exact(&mut ext).ok()?;
            u16::from_be_bytes(ext) as usize
        } else if len7 == 127 {
            let mut ext = [0u8; 8];
            ws.read_exact(&mut ext).ok()?;
            u64::from_be_bytes(ext) as usize
        } else {
            len7
        };
        let mut payload = vec![0u8; len];
        ws.read_exact(&mut payload).ok()?;
        Some((opcode, payload))
    }

    fn ws_send_text(ws: &mut TcpStream, txt: &str) {
        let payload = txt.as_bytes();
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut frame = Vec::with_capacity(payload.len() + 10);
        frame.push(0x81);
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        ws.write_all(&frame).unwrap();
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "idis-web-cursor-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let cfg_path = tmp_dir.join("idis.yaml");
    let mut cfg = test_config();
    cfg.config_file = Some(cfg_path.display().to_string());
    cfg.max_web_viewers = 4;
    // Physical main display retains client-side cursor preference (virtual displays force server cursor).
    cfg.web_screen_mode = Some(WebScreenMode::Main);
    let mock = Arc::new(MockBackend::new());
    *mock.cursor_png.lock().unwrap() = Some(b"\x89PNG\r\n\x1a\nMOCKCURSOR1234".to_vec());
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("cursor-admin-secret".into()),
        Some("cursor-view-secret".into()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;
    let viewer_addr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));

    // 1) Admin login & verify web_client_cursor defaults to true (independent from iPad client_cursor=false)
    let (code, head, _) = http_post_json(
        admin_addr,
        "/api/admin/login",
        None,
        &login_body(admin_addr, "cursor-admin-secret"),
    );
    assert_eq!(code, 200);
    let cookie = extract_cookie(&head, "idis_admin").expect("admin cookie");
    let (st_code, _, st_body) = http_get(admin_addr, "/api/admin/state", Some(&cookie));
    assert_eq!(st_code, 200);
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["settings"]["web_client_cursor"], true);
    assert_eq!(st_json["settings"]["client_cursor"], false);

    // 2) Viewer login & connect WebSocket viewer to standalone Web screen
    let (vcode, vhead, _) = http_post_json(
        viewer_addr,
        "/api/view/login",
        None,
        r#"{"token":"cursor-view-secret"}"#,
    );
    assert_eq!(vcode, 200);
    let view_cookie = extract_cookie(&vhead, "idis_view").expect("viewer cookie");
    let mut ws = ws_open(viewer_addr, &view_cookie);
    ws.set_read_timeout(Some(Duration::from_millis(500))).unwrap();

    // Wait for initial video init frame AND initial cursor_mode=true JSON (and zero legacy 0x04/0x05 frames)
    let mut got_init = false;
    let mut saw_mode_on = false;
    let mut saw_legacy_cursor_bin = false;
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(4) && (!got_init || !saw_mode_on) {
        if let Some((op, payload)) = ws_read(&mut ws) {
            if op == 0x1 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if v["type"] == "init" {
                        got_init = true;
                    } else if v["type"] == "cursor_mode" && v["enabled"] == true {
                        saw_mode_on = true;
                    }
                }
            } else if op == 0x2 && !payload.is_empty() && matches!(payload[0], 0x04 | 0x05) {
                saw_legacy_cursor_bin = true;
            }
        }
    }
    assert!(got_init, "expected initial video init frame on /ws/stream");
    assert!(saw_mode_on, "expected default cursor_mode=true JSON frame");
    assert!(
        !saw_legacy_cursor_bin,
        "viewer WS stream must no longer poll/send unused 0x04/0x05 cursor bitmap frames"
    );

    // 3) Entering native Video PiP MUST temporarily fall back to composited cursor (cursor_mode=false)
    ws_send_text(&mut ws, r#"{"type":"viewer_pip","active":true}"#);
    let mut saw_pip_off = false;
    let t2 = Instant::now();
    while t2.elapsed() < Duration::from_secs(3) {
        if let Some((op, payload)) = ws_read(&mut ws) {
            if op == 0x1 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if v["type"] == "cursor_mode" && v["enabled"] == false {
                        saw_pip_off = true;
                        break;
                    }
                }
            }
        }
    }
    assert!(saw_pip_off, "entering Video PiP must emit cursor_mode=false fallback");

    // 4) Leaving Video PiP MUST resume client cursor mode (cursor_mode=true)
    ws_send_text(&mut ws, r#"{"type":"viewer_pip","active":false}"#);
    let mut saw_pip_resume = false;
    let t3 = Instant::now();
    while t3.elapsed() < Duration::from_secs(3) {
        if let Some((op, payload)) = ws_read(&mut ws) {
            if op == 0x1 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if v["type"] == "cursor_mode" && v["enabled"] == true {
                        saw_pip_resume = true;
                        break;
                    }
                }
            }
        }
    }
    assert!(saw_pip_resume, "leaving Video PiP must resume cursor_mode=true");

    // 5) Disabling web_client_cursor via Admin API persists to YAML and pushes cursor_mode=false
    let (off_code, _, off_body) = http_post_json(
        admin_addr,
        "/api/admin/settings",
        Some(&cookie),
        r#"{"web_client_cursor":false}"#,
    );
    assert_eq!(off_code, 200);
    let off_json: serde_json::Value = serde_json::from_str(&off_body).unwrap();
    assert_eq!(off_json["web_client_cursor"], false);
    assert_eq!(off_json["client_cursor"], false);
    assert!(!reg.is_web_client_cursor());
    let yaml_text = std::fs::read_to_string(&cfg_path).expect("YAML persisted");
    assert!(
        yaml_text.contains("client_cursor: false"),
        "expected web.client_cursor=false persisted in YAML:\n{yaml_text}"
    );
    let mut saw_mode_off = false;
    let t4 = Instant::now();
    while t4.elapsed() < Duration::from_secs(3) {
        if let Some((op, payload)) = ws_read(&mut ws) {
            if op == 0x1 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if v["type"] == "cursor_mode" && v["enabled"] == false {
                        saw_mode_off = true;
                        break;
                    }
                }
            }
        }
    }
    assert!(saw_mode_off, "disabling web_client_cursor must emit cursor_mode=false");

    // 6) Re-enabling web_client_cursor via Admin API restores cursor_mode=true
    let (on_code, _, on_body) = http_post_json(
        admin_addr,
        "/api/admin/settings",
        Some(&cookie),
        r#"{"web_client_cursor":true}"#,
    );
    assert_eq!(on_code, 200);
    let on_json: serde_json::Value = serde_json::from_str(&on_body).unwrap();
    assert_eq!(on_json["web_client_cursor"], true);
    let mut saw_mode_re_on = false;
    let t5 = Instant::now();
    while t5.elapsed() < Duration::from_secs(3) {
        if let Some((op, payload)) = ws_read(&mut ws) {
            if op == 0x1 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if v["type"] == "cursor_mode" && v["enabled"] == true {
                        saw_mode_re_on = true;
                        break;
                    }
                }
            }
        }
    }
    assert!(saw_mode_re_on, "re-enabling web_client_cursor must emit cursor_mode=true");

    // 7) Verify host capture `set_show_cursor` transitions: true (PiP) -> false (leave PiP) -> true (disable) -> false (re-enable)
    let show_seq = mock.recorded_show_cursor.lock().unwrap().clone();
    assert!(
        show_seq.windows(4).any(|w| w == [true, false, true, false]),
        "expected set_show_cursor sequence [true, false, true, false] across PiP/resume/disable/re-enable, got: {show_seq:?}"
    );

    drop(ws);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn virtual_display_server_cursor_and_security_hud_e2e() {
    let _auth_ban_guard = AUTH_BAN_LOG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use idis::config::WebScreenMode;
    use idis::platform::mock::MockBackend;
    use idis::session::SessionRegistry;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use std::time::Instant;

    fn extract_cookie(head: &str, name: &str) -> Option<String> {
        head.lines()
            .filter(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .find_map(|l| {
                let pair = l.split(':').nth(1)?.trim().split(';').next()?.trim();
                let (k, _) = pair.split_once('=')?;
                (k == name).then(|| pair.to_string())
            })
    }

    fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = match body {
            Some(b) => format!(
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            ),
            None => format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{ck}Connection: close\r\n\r\n"),
        };
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), body_out.to_string())
    }

    fn ws_open(addr: SocketAddr, cookie: &str) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET /ws/stream HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 101"));
        s
    }

    fn ws_send_text(ws: &mut TcpStream, txt: &str) {
        let payload = txt.as_bytes();
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut frame = Vec::with_capacity(payload.len() + 10);
        frame.push(0x81);
        frame.push(0x80 | (payload.len() as u8));
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        ws.write_all(&frame).unwrap();
    }

    fn ws_read(ws: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
        let mut h = [0u8; 2];
        match ws.read_exact(&mut h) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => return None,
            Err(_) => return None,
        }
        let op = h[0] & 0x0F;
        let masked = (h[1] & 0x80) != 0;
        let mut len = (h[1] & 0x7F) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            ws.read_exact(&mut ext).unwrap();
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            ws.read_exact(&mut ext).unwrap();
            len = u64::from_be_bytes(ext) as usize;
        }
        let mut mask = [0u8; 4];
        if masked {
            ws.read_exact(&mut mask).unwrap();
        }
        let mut payload = vec![0u8; len];
        ws.read_exact(&mut payload).unwrap();
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        Some((op, payload))
    }

    fn wait_cursor_mode(ws: &mut TcpStream, enabled: bool, forced: bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if let Some((0x1, payload)) = ws_read(ws) {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if v["type"] == "cursor_mode"
                        && v["enabled"] == enabled
                        && v["forced"] == forced
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "idis-vd-cursor-hud-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut cfg = test_config();
    cfg.config_file = Some(tmp_dir.join("idis.yaml").display().to_string());
    cfg.max_web_viewers = 4;
    cfg.web_screen_mode = Some(WebScreenMode::Main);
    cfg.port_idle_close_secs = 0;
    let mock = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    reg.set_auth_fail_cooldown_secs(60);
    reg.set_auth_fail_max_attempts(2);
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("vdhud-admin-secret".into()),
        Some("vdhud-view-secret".into()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;
    let viewer_addr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));

    let (ac, ah, _) = http_req(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(&login_body(admin_addr, "vdhud-admin-secret")),
    );
    assert_eq!(ac, 200);
    let admin_cookie = extract_cookie(&ah, "idis_admin").unwrap();
    let (sc, _, sb) = http_req(admin_addr, "GET", "/api/admin/state", Some(&admin_cookie), None);
    assert_eq!(sc, 200);
    let st: serde_json::Value = serde_json::from_str(&sb).unwrap();
    assert_eq!(st["settings"]["web_client_cursor"], true);
    assert_eq!(st["settings"]["virtual_display_server_cursor"], true);

    let (vc, vh, _) = http_req(
        viewer_addr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"vdhud-view-secret"}"#),
    );
    assert_eq!(vc, 200);
    let view_cookie = extract_cookie(&vh, "idis_view").unwrap();
    let mut ws = ws_open(viewer_addr, &view_cookie);
    assert!(
        wait_cursor_mode(&mut ws, true, false),
        "physical main display must keep default client cursor (forced=false)"
    );
    let viewer_id = reg.list_web_viewers()[0].id;

    // Create & assign a standalone virtual display -> WS pushes cursor_mode {enabled:false, forced:true}.
    mock.recorded_show_cursor.lock().unwrap().clear();
    let vd = reg.create_standalone_virtual_display("E2EVD", 1280, 720).unwrap();
    let (swc, _, swb) = http_req(
        admin_addr,
        "POST",
        "/api/admin/viewers/screen",
        Some(&admin_cookie),
        Some(&serde_json::json!({"id": viewer_id, "screen_id": format!("vd:{}", vd.id)}).to_string()),
    );
    assert_eq!(swc, 200, "assign vd failed: {swb}");
    assert!(
        wait_cursor_mode(&mut ws, false, true),
        "virtual display must force server-rendered cursor (enabled=false, forced=true)"
    );
    ws_send_text(&mut ws, r#"{"type":"viewer_cursor_mode","mode":"client"}"#);
    assert!(!reg.is_web_viewer_client_cursor_enabled(viewer_id));
    assert!(
        !mock.recorded_show_cursor.lock().unwrap().contains(&false),
        "virtual display capture must never hide the host-composited cursor"
    );

    // Ordinary web viewing keeps every persistent HUD slot empty.
    reg.refresh_all_host_huds();
    let watch_huds = mock.recorded_host_hud_updates.lock().unwrap().clone();
    let last_watch = watch_huds.last().map(|(_, j)| serde_json::from_str::<serde_json::Value>(j).unwrap()).unwrap();
    for key in ["share_badge", "status_card", "security_alert", "qr_card", "osd", "identify"] {
        assert!(last_watch[key].is_null(), "ordinary viewing must not keep persistent {key}");
    }

    // Switch back to physical main display -> client cursor resumes.
    let (bwc, _, _) = http_req(
        admin_addr,
        "POST",
        "/api/admin/viewers/screen",
        Some(&admin_cookie),
        Some(&serde_json::json!({"id": viewer_id, "screen_id": "main"}).to_string()),
    );
    assert_eq!(bwc, 200);
    assert!(
        wait_cursor_mode(&mut ws, true, false),
        "physical main display must restore client cursor"
    );

    // Brute-force 2 wrong viewer passcodes -> ban triggers prominent main-display security alert.
    mock.recorded_host_hud_updates.lock().unwrap().clear();
    for _ in 0..2 {
        let (fc, _, _) = http_req(
            viewer_addr,
            "POST",
            "/api/view/login",
            None,
            Some(r#"{"token":"wrong-vdhud-secret"}"#),
        );
        assert_eq!(fc, 401);
    }
    assert_eq!(reg.current_banned_ip_count(), 1);
    let alert_card = mock
        .recorded_host_hud_updates
        .lock()
        .unwrap()
        .iter()
        .filter(|(did, _)| *did == 1)
        .filter_map(|(_, j)| serde_json::from_str::<serde_json::Value>(j).ok())
        .find_map(|v| if v["security_alert"].is_object() { Some(v["security_alert"].clone()) } else { None })
        .expect("brute-force ban must push security_alert to main display");
    assert_eq!(alert_card["title"], "检测到口令爆破攻击");
    assert_eq!(alert_card["attempt_count"], 2);
    assert_eq!(alert_card["banned_ip_count"], 1);
    assert!(alert_card["ban_secs"].as_u64().unwrap() >= 1);
    assert_eq!(alert_card["duration_ms"], 18_000);
    let alert_text = alert_card["lines"].to_string();
    assert!(alert_text.contains("127.0.*.*"), "peer IP must be masked on HUD: {alert_text}");
    assert!(!alert_text.contains("127.0.0.1"));

    // Hotkey global status overview surfaces iPad/VD + web viewers + security ban count.
    mock.recorded_host_hud_updates.lock().unwrap().clear();
    let hk = idis::user_config::GlobalHotkeyEntry {
        id: "hk-e2e-status".to_string(),
        enabled: true,
        keys: "F9".to_string(),
        action: idis::user_config::GlobalHotkeyAction::ShowScreenStatus,
    };
    assert!(reg.execute_global_hotkey_entry(&hk, 1).ok);
    let global_text = mock
        .recorded_host_hud_updates
        .lock()
        .unwrap()
        .iter()
        .filter(|(did, _)| *did == 1)
        .filter_map(|(_, j)| serde_json::from_str::<serde_json::Value>(j).ok())
        .find_map(|v| if v["status_card"].is_object() { Some(v["status_card"]["lines"].to_string()) } else { None })
        .expect("global status card must be pushed to main display");
    assert!(global_text.contains("E2EVD"), "{global_text}");
    assert!(global_text.contains("网页观众：1 人"), "{global_text}");
    assert!(global_text.contains("封禁中 1 个来源 IP"), "{global_text}");

    drop(ws);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn unified_mirror_screen_targets_and_ws_self_switch_e2e() {
    use idis::config::{IpadScreenMode, WebScreenMode};
    use idis::platform::mock::MockBackend;
    use idis::session::SessionRegistry;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use std::time::Instant;

    fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = match body {
            Some(b) => format!(
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            ),
            None => format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{ck}Connection: close\r\n\r\n"),
        };
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), body_out.to_string())
    }

    fn extract_cookie(head: &str, name: &str) -> Option<String> {
        let prefix = format!("{name}=");
        for line in head.lines() {
            if let Some(rest) = line
                .strip_prefix("Set-Cookie:")
                .or_else(|| line.strip_prefix("set-cookie:"))
            {
                let pair = rest.trim().split(';').next().unwrap_or("").trim();
                if pair.starts_with(&prefix) {
                    return Some(pair.to_string());
                }
            }
        }
        None
    }

    fn ws_open(addr: SocketAddr, cookie: &str) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET /ws/stream HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 101"));
        s
    }

    fn ws_read(ws: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 2];
        ws.read_exact(&mut hdr).ok()?;
        let opcode = hdr[0] & 0x0f;
        let len7 = (hdr[1] & 0x7f) as usize;
        let len = if len7 == 126 {
            let mut ext = [0u8; 2];
            ws.read_exact(&mut ext).ok()?;
            u16::from_be_bytes(ext) as usize
        } else if len7 == 127 {
            let mut ext = [0u8; 8];
            ws.read_exact(&mut ext).ok()?;
            u64::from_be_bytes(ext) as usize
        } else {
            len7
        };
        let mut payload = vec![0u8; len];
        ws.read_exact(&mut payload).ok()?;
        Some((opcode, payload))
    }

    fn ws_send_text(ws: &mut TcpStream, txt: &str) {
        let payload = txt.as_bytes();
        let mask = [0x21u8, 0x43, 0x65, 0x87];
        let mut frame = Vec::with_capacity(payload.len() + 10);
        frame.push(0x81);
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        ws.write_all(&frame).unwrap();
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "idis-unified-mirror-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let cfg_path = tmp_dir.join("idis.yaml");
    let mut cfg = test_config();
    cfg.config_file = Some(cfg_path.display().to_string());
    cfg.max_web_viewers = 4;
    let reg = Arc::new(SessionRegistry::new(cfg, Arc::new(MockBackend::new())));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("mirror-admin-secret".into()),
        Some("mirror-view-secret".into()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;
    let viewer_addr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));

    let (c_login, h_login, _) = http_req(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "mirror-admin-secret").as_str()),
    );
    assert_eq!(c_login, 200);
    let admin_cookie = extract_cookie(&h_login, "idis_admin").unwrap();

    // 1) Create a standalone virtual display `vd:1`
    let (c_vd, _, b_vd) = http_req(
        admin_addr,
        "POST",
        "/api/admin/virtual-displays",
        Some(&admin_cookie),
        Some(r#"{"name":"演示副屏","width":1280,"height":720}"#),
    );
    assert_eq!(c_vd, 200, "create VD failed: {b_vd}");
    let vd_json: serde_json::Value = serde_json::from_str(&b_vd).unwrap();
    let vd_id = vd_json["virtual_display"]["id"].as_u64().unwrap();
    let vd_sid = format!("vd:{vd_id}");

    // 2) Set BOTH global iPad and global Web mirror targets to `vd:<id>` and verify persistence + description
    let patch_body = format!(
        r#"{{"ipad_screen_mode":"main","ipad_mirror_screen":"{vd_sid}","web_screen_mode":"main","web_mirror_screen":"{vd_sid}"}}"#
    );
    let (c_set, _, b_set) = http_req(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(&patch_body),
    );
    assert_eq!(c_set, 200, "set mirror targets failed: {b_set}");
    let set_json: serde_json::Value = serde_json::from_str(&b_set).unwrap();
    assert_eq!(set_json["ipad_mirror_screen"], vd_sid);
    assert_eq!(set_json["web_mirror_screen"], vd_sid);
    assert_eq!(reg.ipad_screen_mode(), IpadScreenMode::Main);
    assert_eq!(reg.web_screen_mode(), WebScreenMode::Main);
    assert_eq!(reg.ipad_mirror_screen(), vd_sid);
    assert_eq!(reg.web_mirror_screen(), vd_sid);
    assert!(
        reg.describe_target_screen(None).contains("演示副屏"),
        "default label must reflect custom web_mirror_screen, got: {}",
        reg.describe_target_screen(None)
    );
    let yaml_disk = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(
        yaml_disk.contains(&format!("mirror_screen: {vd_sid}")),
        "expected mirror_screen persisted in YAML:\n{yaml_disk}"
    );

    // 3) Security boundary: external non-admin viewer MUST NOT be able to list_screens or switch_screen
    let (c_vlogin, h_vlogin, _) = http_req(
        viewer_addr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"mirror-view-secret"}"#),
    );
    assert_eq!(c_vlogin, 200);
    let view_cookie = extract_cookie(&h_vlogin, "idis_view").unwrap();
    let mut ext_ws = ws_open(viewer_addr, &view_cookie);
    ws_send_text(&mut ext_ws, r#"{"type":"list_screens"}"#);
    ws_send_text(&mut ext_ws, r#"{"type":"switch_screen","screen_id":"main"}"#);
    let t_ext = Instant::now();
    while t_ext.elapsed() < Duration::from_millis(500) {
        if let Some((0x1, payload)) = ws_read(&mut ext_ws) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                assert_ne!(
                    v["type"], "screens_list",
                    "non-admin viewer must NEVER receive screens_list"
                );
                assert_ne!(
                    v["type"], "switch_screen_ack",
                    "non-admin viewer must NEVER receive switch_screen_ack"
                );
            }
        }
    }
    drop(ext_ws);

    // 4) Preview session (admin-created) MUST receive screens_list and switch ONLY its own screen
    //    WITHOUT modifying global `web_screen_mode` / `web_mirror_screen`!
    let (c_browse, _, b_browse) = http_req(
        admin_addr,
        "POST",
        "/api/admin/screens/browse",
        Some(&admin_cookie),
        Some(r#"{"screen_id":null}"#),
    );
    assert_eq!(c_browse, 200, "browse failed: {b_browse}");
    let browse_json: serde_json::Value = serde_json::from_str(&b_browse).unwrap();
    let preview_path = browse_json["path"].as_str().unwrap();
    let (c_pv, h_pv, _) = http_req(viewer_addr, "GET", preview_path, None, None);
    assert!(c_pv == 200 || c_pv == 302, "preview bootstrap failed: {c_pv}");
    let preview_cookie = extract_cookie(&h_pv, "idis_preview").expect("preview cookie");

    let mut pv_ws = ws_open(viewer_addr, &preview_cookie);
    ws_send_text(&mut pv_ws, r#"{"type":"list_screens"}"#);
    let mut got_screens_list = false;
    let t_list = Instant::now();
    while t_list.elapsed() < Duration::from_secs(3) {
        if let Some((0x1, payload)) = ws_read(&mut pv_ws) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                if v["type"] == "screens_list" {
                    let arr = v["screens"].as_array().unwrap();
                    assert!(
                        arr.iter().any(|sc| sc["id"] == vd_sid),
                        "screens_list must include {vd_sid}: {v}"
                    );
                    got_screens_list = true;
                    break;
                }
            }
        }
    }
    assert!(got_screens_list, "preview session must receive screens_list");

    ws_send_text(
        &mut pv_ws,
        &format!(r#"{{"type":"switch_screen","screen_id":"{vd_sid}"}}"#),
    );
    let mut got_switch_ack = false;
    let t_sw = Instant::now();
    while t_sw.elapsed() < Duration::from_secs(3) {
        if let Some((0x1, payload)) = ws_read(&mut pv_ws) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                if v["type"] == "switch_screen_ack" {
                    assert_eq!(v["ok"], true);
                    assert_eq!(v["target_screen"], vd_sid);
                    got_switch_ack = true;
                    break;
                }
            }
        }
    }
    assert!(got_switch_ack, "preview session must receive switch_screen_ack");
    // Global settings remain completely untouched
    assert_eq!(reg.web_screen_mode(), WebScreenMode::Main);
    assert_eq!(reg.web_mirror_screen(), vd_sid);

    drop(pv_ws);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn persistent_admin_cookie_survives_restart_and_honors_configurable_ttl_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_raw(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let set_cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, set_cookies, resp_body.to_string())
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "idis-persist-cookie-e2e-{}",
        idis::web::generate_random_hex(6)
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let yaml_path = tmp_dir.join("idis.yaml");
    let key_path = tmp_dir.join("idis.auth.key");

    // 1) Boot server #1 with explicit admin token on loopback (enforces login even on 127.0.0.1).
    let mut cfg1 = test_config();
    cfg1.config_file = Some(yaml_path.display().to_string());
    cfg1.wifi = false;
    let reg1 = Arc::new(SessionRegistry::new(cfg1, Arc::new(MockBackend::new())));
    let stop1 = Arc::new(AtomicBool::new(false));
    let mut web1 = start_web_server(
        "127.0.0.1:0",
        Some("secret-admin-pass-1".to_string()),
        None,
        reg1.clone(),
        LogBuffer::new(),
        stop1.clone(),
    )
    .unwrap();
    let addr1 = web1.addr;

    // Unauthenticated request is rejected.
    let (c_unauth, _, _) = http_raw(addr1, "GET", "/api/admin/state", None, None);
    assert_eq!(c_unauth, 401);

    // Log in -> receives signed persistent cookie with default 720h (2592000s) Max-Age.
    let (c_login, sc_login, b_login) = http_raw(
        addr1,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(addr1, "secret-admin-pass-1").as_str()),
    );
    assert_eq!(c_login, 200, "login failed: {b_login}");
    let login_cookie_hdr = sc_login
        .iter()
        .find(|h| h.starts_with("idis_admin="))
        .expect("must set idis_admin cookie");
    assert!(
        login_cookie_hdr.contains("Max-Age=2592000"),
        "default cookie Max-Age should be 720h (2592000s), got: {login_cookie_hdr}"
    );
    let cookie_pair_1 = login_cookie_hdr.split(';').next().unwrap().to_string();
    assert!(cookie_pair_1.starts_with("idis_admin=v1."));

    // Reject out-of-range TTL (0h and 9000h).
    let (c_bad0, _, _) = http_raw(
        addr1,
        "POST",
        "/api/admin/settings",
        Some(&cookie_pair_1),
        Some(r#"{"admin_cookie_ttl_hours":0}"#),
    );
    assert_eq!(c_bad0, 400);
    let (c_bad_hi, _, _) = http_raw(
        addr1,
        "POST",
        "/api/admin/settings",
        Some(&cookie_pair_1),
        Some(r#"{"admin_cookie_ttl_hours":9000}"#),
    );
    assert_eq!(c_bad_hi, 400);

    // Update cookie TTL to 168h (7 days) -> persists to YAML and re-issues cookie with Max-Age=604800.
    let (c_set, sc_set, b_set) = http_raw(
        addr1,
        "POST",
        "/api/admin/settings",
        Some(&cookie_pair_1),
        Some(r#"{"admin_cookie_ttl_hours":168}"#),
    );
    assert_eq!(c_set, 200, "settings update failed: {b_set}");
    let refreshed_hdr = sc_set
        .iter()
        .find(|h| h.starts_with("idis_admin="))
        .expect("updating TTL must refresh current admin cookie");
    assert!(
        refreshed_hdr.contains("Max-Age=604800"),
        "refreshed cookie Max-Age should be 168h (604800s), got: {refreshed_hdr}"
    );
    let cookie_pair_2 = refreshed_hdr.split(';').next().unwrap().to_string();
    assert!(key_path.exists(), "idis.auth.key must exist alongside idis.yaml");
    let yaml_text = std::fs::read_to_string(&yaml_path).unwrap();
    assert!(yaml_text.contains("admin_cookie_ttl_hours: 168"));
    assert!(
        !yaml_text.contains("secret_hex"),
        "signing secret must NEVER be stored inside idis.yaml"
    );

    // Shut down server #1 completely (simulating idle-exit or restart).
    stop1.store(true, Ordering::SeqCst);
    reg1.close_all();
    web1.stop();

    // 2) Boot brand-new server #2 pointing to the same config dir -> cookie MUST remain valid!
    let mut cfg2 = test_config();
    cfg2.config_file = Some(yaml_path.display().to_string());
    cfg2.wifi = false;
    let reg2 = Arc::new(SessionRegistry::new(cfg2, Arc::new(MockBackend::new())));
    let stop2 = Arc::new(AtomicBool::new(false));
    let mut web2 = start_web_server(
        "127.0.0.1:0",
        Some("secret-admin-pass-1".to_string()),
        None,
        reg2.clone(),
        LogBuffer::new(),
        stop2.clone(),
    )
    .unwrap();
    let addr2 = web2.addr;

    let (c_after_restart, _, b_after_restart) =
        http_raw(addr2, "GET", "/api/admin/state", Some(&cookie_pair_2), None);
    assert_eq!(
        c_after_restart, 200,
        "persistent cookie must survive full server restart: {b_after_restart}"
    );
    let st2: serde_json::Value = serde_json::from_str(&b_after_restart).unwrap();
    assert_eq!(st2["settings"]["admin_cookie_ttl_hours"], 168);

    // Logout on server #2 persists revocation of cookie_pair_2.
    let (c_logout, _, _) =
        http_raw(addr2, "POST", "/api/admin/logout", Some(&cookie_pair_2), Some("{}"));
    assert_eq!(c_logout, 200);
    let (c_revoked_now, _, _) =
        http_raw(addr2, "GET", "/api/admin/state", Some(&cookie_pair_2), None);
    assert_eq!(c_revoked_now, 401);

    // cookie_pair_1 (from another browser session) is still valid until logout/revoke_all or password change.
    let (c_other_ok, _, _) =
        http_raw(addr2, "GET", "/api/admin/state", Some(&cookie_pair_1), None);
    assert_eq!(c_other_ok, 200);

    stop2.store(true, Ordering::SeqCst);
    reg2.close_all();
    web2.stop();

    // 3) Boot server #3 with same password: logged-out cookie_pair_2 stays revoked across restart.
    let mut cfg3 = test_config();
    cfg3.config_file = Some(yaml_path.display().to_string());
    cfg3.wifi = false;
    let reg3 = Arc::new(SessionRegistry::new(cfg3, Arc::new(MockBackend::new())));
    let stop3 = Arc::new(AtomicBool::new(false));
    let mut web3 = start_web_server(
        "127.0.0.1:0",
        Some("secret-admin-pass-1".to_string()),
        None,
        reg3.clone(),
        LogBuffer::new(),
        stop3.clone(),
    )
    .unwrap();
    let (c_still_revoked, _, _) =
        http_raw(web3.addr, "GET", "/api/admin/state", Some(&cookie_pair_2), None);
    assert_eq!(
        c_still_revoked, 401,
        "logged-out cookie must remain revoked across restarts"
    );
    stop3.store(true, Ordering::SeqCst);
    reg3.close_all();
    web3.stop();

    // 4) Boot server #4 with rotated admin password -> prior cookies MUST be rejected immediately.
    let mut cfg4 = test_config();
    cfg4.config_file = Some(yaml_path.display().to_string());
    cfg4.wifi = false;
    let reg4 = Arc::new(SessionRegistry::new(cfg4, Arc::new(MockBackend::new())));
    let stop4 = Arc::new(AtomicBool::new(false));
    let mut web4 = start_web_server(
        "127.0.0.1:0",
        Some("rotated-admin-pass-2".to_string()),
        None,
        reg4.clone(),
        LogBuffer::new(),
        stop4.clone(),
    )
    .unwrap();
    let (c_pw_changed, _, _) =
        http_raw(web4.addr, "GET", "/api/admin/state", Some(&cookie_pair_1), None);
    assert_eq!(
        c_pw_changed, 401,
        "changing explicit admin password must invalidate all prior cookies"
    );

    stop4.store(true, Ordering::SeqCst);
    reg4.close_all();
    web4.stop();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn brute_force_login_metrics_listen_ip_and_diagnostics_e2e() {
    let _auth_ban_guard = AUTH_BAN_LOG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use idis::web::{start_web_server, LogBuffer, LogBufferLayer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use tracing_subscriber::layer::SubscriberExt;

    fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let set_cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, set_cookies, resp_body.to_string())
    }

    fn metric_value(body: &str, series: &str) -> Option<u64> {
        body.lines().find_map(|line| {
            let rest = line.strip_prefix(series)?;
            rest.trim().parse::<u64>().ok()
        })
    }

    let logs = LogBuffer::new();
    let sub = tracing_subscriber::registry().with(LogBufferLayer::new(logs.clone()));
    let _ = tracing::subscriber::set_global_default(sub);

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.max_web_viewers = 2;
    cfg.port_idle_close_secs = 0;
    let reg = Arc::new(SessionRegistry::new(cfg, Arc::new(MockBackend::new())));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("bf-admin-pass-1".to_string()),
        Some("bf-view-pass-1".to_string()),
        reg.clone(),
        logs.clone(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;
    let viewer_raw = web.viewer_addr().expect("viewer listener must be active");
    let viewer_addr = SocketAddr::from(([127, 0, 0, 1], viewer_raw.port()));

    // 1) Obtain a valid admin session cookie first so we can scrape /metrics after tripping 429.
    let (c_ok, sc_ok, _) = http_call(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "bf-admin-pass-1").as_str()),
    );
    assert_eq!(c_ok, 200);
    let admin_cookie = sc_ok
        .iter()
        .find(|h| h.starts_with("idis_admin="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Baseline snapshot (process-global counters may already have counts from sibling tests).
    let (cm0, _, base_metrics) = http_call(admin_addr, "GET", "/metrics", Some(&admin_cookie), None);
    assert_eq!(cm0, 200);
    let base_admin_inv = metric_value(
        &base_metrics,
        r#"idis_auth_attempts_total{listen_ip="127.0.0.1",scope="admin",entry="login",outcome="invalid_token"}"#,
    )
    .unwrap_or(0);
    let base_admin_rl = metric_value(
        &base_metrics,
        r#"idis_auth_attempts_total{listen_ip="127.0.0.1",scope="admin",entry="login",outcome="rate_limited"}"#,
    )
    .unwrap_or(0);
    let base_admin_bad_cookie = metric_value(
        &base_metrics,
        r#"idis_auth_invalid_cookie_total{listen_ip="127.0.0.1",scope="admin"}"#,
    )
    .unwrap_or(0);

    // 2) Probe forged admin cookie + viewer listener across all 3 entry points + forged viewer cookie.
    let (c_forged, _, _) = http_call(
        admin_addr,
        "GET",
        "/api/admin/state",
        Some("idis_admin=v1.00112233445566778899aabbccddeeff.1.9999999999.0000000000000000000000000000000000000000000000000000000000000000"),
        None,
    );
    assert_eq!(c_forged, 401);
    let (cv_bad_c, _, _) = http_call(
        viewer_addr,
        "GET",
        "/api/auth/status",
        Some("idis_view=forged-viewer-cookie"),
        None,
    );
    assert_eq!(cv_bad_c, 200);
    let (cv_login_bad, _, _) = http_call(
        viewer_addr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"wrong-viewer"}"#),
    );
    assert_eq!(cv_login_bad, 401);
    let (cv_q_bad, _, _) = http_call(viewer_addr, "GET", "/view?token=wrong-query", None, None);
    assert_eq!(cv_q_bad, 200);
    let (cv_ws_bad, _, _) = http_call(viewer_addr, "GET", "/ws/stream?token=wrong-ws", None, None);
    assert_eq!(cv_ws_bad, 401);
    let (cv_login_ok, _, _) = http_call(
        viewer_addr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"bf-view-pass-1"}"#),
    );
    assert_eq!(cv_login_ok, 200);

    // 3) Brute-force 8 wrong admin passwords -> 8th failure triggers ban; subsequent HTTP requests
    // (including /metrics with a valid admin cookie) must immediately redirect 302 -> https://example.com.
    let admin_fail_bodies: Vec<String> = (0..8)
        .map(|i| login_body(admin_addr, &format!("wrong-guess-{i}")))
        .collect();
    let idis_1205_before = logs
        .snapshot()
        .iter()
        .filter(|e| {
            e.event_id.as_deref() == Some("IDIS-1205")
                && e.message.contains("scope=admin, entry=login")
        })
        .count();
    for (i, b) in admin_fail_bodies.iter().enumerate() {
        let (code, _, _) = http_call(admin_addr, "POST", "/api/admin/login", None, Some(b.as_str()));
        assert_eq!(code, 401, "attempt {i} must return 401");
    }
    for j in 0..2 {
        let (code, _, _) = http_call(
            admin_addr,
            "POST",
            "/api/admin/login",
            None,
            Some(login_body(admin_addr, &format!("still-blocked-{j}")).as_str()),
        );
        assert_eq!(code, 302, "post-threshold attempt {j} must redirect 302");
    }
    let (cm_banned, _, banned_metrics) = http_call(admin_addr, "GET", "/metrics", Some(&admin_cookie), None);
    assert_eq!(cm_banned, 302, "banned IP must be redirected even on /metrics");
    assert!(banned_metrics.is_empty(), "302 ban redirect body must be empty");

    // 4) Restart the web handle (fresh rate-limit map, same registry + log buffer) to scrape
    // /metrics and run diagnostics, which must record the ban-triggered rate_limited event.
    web.stop();
    let mut web2 = start_web_server(
        "127.0.0.1:0",
        Some("bf-admin-pass-1".to_string()),
        Some("bf-view-pass-1".to_string()),
        reg.clone(),
        logs.clone(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web2.addr;
    let (c_ok2, sc_ok2, _) = http_call(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "bf-admin-pass-1").as_str()),
    );
    assert_eq!(c_ok2, 200);
    let admin_cookie2 = sc_ok2
        .iter()
        .find(|h| h.starts_with("idis_admin="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let (cm1, _, metrics_body) = http_call(admin_addr, "GET", "/metrics", Some(&admin_cookie2), None);
    assert_eq!(cm1, 200);
    let after_admin_inv = metric_value(
        &metrics_body,
        r#"idis_auth_attempts_total{listen_ip="127.0.0.1",scope="admin",entry="login",outcome="invalid_token"}"#,
    )
    .expect("missing admin invalid_token metric");
    let after_admin_rl = metric_value(
        &metrics_body,
        r#"idis_auth_attempts_total{listen_ip="127.0.0.1",scope="admin",entry="login",outcome="rate_limited"}"#,
    )
    .expect("missing admin rate_limited metric");
    let after_admin_bad_cookie = metric_value(
        &metrics_body,
        r#"idis_auth_invalid_cookie_total{listen_ip="127.0.0.1",scope="admin"}"#,
    )
    .expect("missing admin invalid_cookie metric");
    assert!(
        after_admin_inv >= base_admin_inv + 8,
        "expected >=8 new admin invalid_token attempts: before={base_admin_inv}, after={after_admin_inv}"
    );
    assert!(
        after_admin_rl > base_admin_rl,
        "expected >=1 new admin rate_limited attempt on ban trigger: before={base_admin_rl}, after={after_admin_rl}"
    );
    assert!(
        after_admin_bad_cookie > base_admin_bad_cookie,
        "expected >=1 new admin invalid cookie: before={base_admin_bad_cookie}, after={after_admin_bad_cookie}"
    );
    assert!(metrics_body.contains(
        r#"idis_auth_attempts_total{listen_ip="127.0.0.1",scope="viewer",entry="login",outcome="invalid_token"}"#
    ));
    assert!(metrics_body.contains(
        r#"idis_auth_attempts_total{listen_ip="127.0.0.1",scope="viewer",entry="query_token",outcome="invalid_token"}"#
    ));
    assert!(metrics_body.contains(
        r#"idis_auth_attempts_total{listen_ip="127.0.0.1",scope="viewer",entry="ws_token",outcome="invalid_token"}"#
    ));
    assert!(metrics_body.contains(
        r#"idis_auth_attempts_total{listen_ip="127.0.0.1",scope="viewer",entry="login",outcome="success"}"#
    ));
    assert!(metrics_body.contains(
        r#"idis_auth_invalid_cookie_total{listen_ip="127.0.0.1",scope="viewer"}"#
    ));

    // 5) Verify self-check diagnostics catches IDIS-1205 in `auth_lock` (and throttles duplicate logs).
    let (cd, _, diag_body) = http_call(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&admin_cookie2),
        Some(r#"{"symptom":"auto"}"#),
    );
    assert_eq!(cd, 200, "diagnostics failed: {diag_body}");
    let diag: serde_json::Value = serde_json::from_str(&diag_body).unwrap();
    let root_ids: Vec<&str> = diag["root_cause_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        root_ids.contains(&"auth_lock"),
        "expected auth_lock in root_cause_ids after 302 brute-force ban: {root_ids:?}"
    );
    let auth_node = diag["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "auth_lock")
        .unwrap();
    assert_eq!(auth_node["status"], "error");
    // Throttling check: consecutive blocked attempts within 60s must only emit 1 IDIS-1205 log entry.
    let idis_1205_count = logs
        .snapshot()
        .iter()
        .filter(|e| {
            e.event_id.as_deref() == Some("IDIS-1205")
                && e.message.contains("scope=admin, entry=login")
        })
        .count();
    assert_eq!(
        idis_1205_count.saturating_sub(idis_1205_before),
        1,
        "ban log emission must fire once when the ban triggers"
    );

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web2.stop();
}

#[test]
fn sidecar_touch_admin_api_ipad_vs_web_routing_and_restore_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use std::time::Instant;

    fn http_call_full(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let set_cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, set_cookies, resp_body.to_string())
    }

    let dir = std::env::temp_dir().join(format!(
        "idis-sidecar-touch-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("idis.yaml");

    let mut cfg = test_config();
    cfg.config_file = Some(cfg_path.to_string_lossy().into_owned());
    cfg.max_web_viewers = 2;

    let backend = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg.clone(), backend.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let logs = LogBuffer::new();

    let mut wifi_srv =
        start_wifi_server(cfg.clone(), backend.clone(), reg.clone(), stop.clone()).unwrap();
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("sidecar-admin-secret".to_string()),
        None,
        reg.clone(),
        logs,
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;
    let (c_login, sc_login, _) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "sidecar-admin-secret").as_str()),
    );
    assert_eq!(c_login, 200);
    let admin_cookie = sc_login
        .iter()
        .find(|h| h.starts_with("idis_admin="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // 1) Initial state: sidecar_touch defaults to true, capability advertised as true on MockBackend
    let (cs, _, st_body) =
        http_call_full(admin_addr, "GET", "/api/admin/state", Some(&admin_cookie), None);
    assert_eq!(cs, 200, "state failed: {st_body}");
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["settings"]["sidecar_touch"], true);
    assert_eq!(st_json["host"]["capabilities"]["sidecar_touch"], true);
    assert!(reg.is_sidecar_touch());
    assert_eq!(
        backend.sidecar_touch_enabled_calls.lock().unwrap().last().copied(),
        Some(true)
    );

    // 2) Connect a simulated Wi-Fi iPad client
    let mut tel = TcpStream::connect(wifi_srv.telemetry_addr).unwrap();
    tel.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write_canal_block(&mut tel, &make_handshake_packet(1024, 768, "5")).unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap(); // AccessConfirmed
    let port_pkt = MessagePacket::decode(&read_canal_block(&mut tel).unwrap().unwrap()).unwrap();
    let data_port = port_pkt.param.as_u64().unwrap() as u16;
    let mut data = TcpStream::connect(("127.0.0.1", data_port)).unwrap();
    data.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let _ = read_canal_block(&mut data).unwrap().unwrap(); // first video frame

    // 3) Explicitly toggling sidecar_touch=false persists to YAML and notifies backend, then re-enable true
    let (cd0, _, off0_body) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"sidecar_touch":false}"#),
    );
    assert_eq!(cd0, 200, "disable sidecar_touch failed: {off0_body}");
    assert!(!reg.is_sidecar_touch());
    assert_eq!(
        backend.sidecar_touch_enabled_calls.lock().unwrap().last().copied(),
        Some(false)
    );
    let yaml_off = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(
        yaml_off.contains("sidecar_touch: false"),
        "expected sidecar_touch: false persisted in YAML:\n{yaml_off}"
    );

    let (cu, _, set_body) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"sidecar_touch":true}"#),
    );
    assert_eq!(cu, 200, "re-enable sidecar_touch failed: {set_body}");
    let set_json: serde_json::Value = serde_json::from_str(&set_body).unwrap();
    assert_eq!(set_json["sidecar_touch"], true);
    assert!(reg.is_sidecar_touch());
    assert_eq!(
        backend.sidecar_touch_enabled_calls.lock().unwrap().last().copied(),
        Some(true)
    );
    let yaml_text = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(
        yaml_text.contains("sidecar_touch: true"),
        "expected sidecar_touch persisted in YAML:\n{yaml_text}"
    );

    // 4) iPad touch events MUST route with sidecar_touch=true
    backend.recorded_sidecar_inputs.lock().unwrap().clear();
    write_canal_block(&mut data, &make_touch_event_bytes(0, 320.0, 240.0)).unwrap();
    write_canal_block(&mut data, &make_touch_event_bytes(3, 320.0, 240.0)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let len = backend.recorded_sidecar_inputs.lock().unwrap().len();
        if len >= 2 || Instant::now() > deadline {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let ipad_inputs = backend.recorded_sidecar_inputs.lock().unwrap().clone();
    assert!(
        ipad_inputs
            .iter()
            .any(|(ev, sc)| matches!(ev, InputEvent::MouseDown { .. }) && *sc),
        "expected iPad MouseDown with sidecar_touch=true, got {ipad_inputs:?}"
    );
    assert!(
        ipad_inputs
            .iter()
            .any(|(ev, sc)| matches!(ev, InputEvent::MouseUp { .. }) && *sc),
        "expected iPad MouseUp with sidecar_touch=true, got {ipad_inputs:?}"
    );

    // 4c) Physical cursor anchor preservation across iPad taps over the real Canal data channel.
    let sim = backend.touch_cursor_sim.clone();
    *sim.video_size.lock().unwrap() = (1024.0, 768.0);
    sim.enabled.store(true, Ordering::Release);
    let ipad_bounds = backend
        .mock_display_bounds
        .lock()
        .unwrap()
        .iter()
        .find(|(id, _)| **id >= 100)
        .map(|(id, b)| (*id, *b))
        .expect("iPad virtual display bounds must be registered");

    // (a) Cursor on main display -> iPad tap -> restores to exact pre-tap main coordinates.
    sim.set_physical_pos((420, 315));
    write_canal_block(&mut data, &make_touch_event_bytes(0, 512.0, 384.0)).unwrap();
    write_canal_block(&mut data, &make_touch_event_bytes(3, 512.0, 384.0)).unwrap();
    let anchor_deadline = Instant::now() + Duration::from_secs(2);
    while sim.restore_log.lock().unwrap().is_empty() && Instant::now() < anchor_deadline {
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(
        *sim.physical_pos.lock().unwrap(),
        (420, 315),
        "tap from main display must restore exact pre-tap main coordinates"
    );

    // (b) Cursor already on iPad extended display (negative/above offset) -> rapid double-tap ->
    // stays at exact pre-tap iPad coordinates, never jumps back to main.
    let (ipad_id, (_, _, ipad_w, ipad_h)) = ipad_bounds;
    backend
        .mock_display_bounds
        .lock()
        .unwrap()
        .insert(ipad_id, (-1024, -768, ipad_w, ipad_h));
    sim.restore_log.lock().unwrap().clear();
    sim.set_physical_pos((-512, -384));
    for (phase, x, y) in [(0, 512.0, 384.0), (3, 512.0, 384.0), (0, 600.0, 420.0), (3, 600.0, 420.0)] {
        write_canal_block(&mut data, &make_touch_event_bytes(phase, x, y)).unwrap();
    }
    let double_deadline = Instant::now() + Duration::from_secs(2);
    while sim.restore_log.lock().unwrap().len() < 2 && Instant::now() < double_deadline {
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(
        *sim.physical_pos.lock().unwrap(),
        (-512, -384),
        "double-tap with cursor already on iPad must stay on iPad at exact pre-tap coordinates"
    );

    // (c) Physical mouse movement during the pending restore window cancels the restore.
    backend
        .mock_display_bounds
        .lock()
        .unwrap()
        .insert(ipad_id, ipad_bounds.1);
    sim.restore_log.lock().unwrap().clear();
    sim.set_physical_pos((300, 200));
    write_canal_block(&mut data, &make_touch_event_bytes(0, 512.0, 384.0)).unwrap();
    write_canal_block(&mut data, &make_touch_event_bytes(3, 512.0, 384.0)).unwrap();
    let pending_deadline = Instant::now() + Duration::from_secs(2);
    while !sim.anchor.lock().unwrap().has_pending_restore() && Instant::now() < pending_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(sim.anchor.lock().unwrap().has_pending_restore());
    sim.set_physical_pos((1460, 400));
    thread::sleep(Duration::from_millis(120));
    assert!(
        sim.restore_log.lock().unwrap().is_empty(),
        "physical mouse movement must cancel pending cursor restore"
    );
    assert_eq!(*sim.physical_pos.lock().unwrap(), (1460, 400));
    sim.enabled.store(false, Ordering::Release);

    // 4b) iPad edge-gesture Hotkey with move_cursor_to_ipad=true MUST also route sidecar_touch=true
    let (cg_cfg, _, cg_cfg_body) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"gestures":{"enabled":true,"edge_zone_pct":10,"min_swipe_pct":8,"move_cursor_on_hotkey":true,"left_top_swipe_right":{"kind":"hotkey","keys":"ctrl+left","move_cursor_to_ipad":true}}}"#),
    );
    assert_eq!(cg_cfg, 200, "enable hotkey gesture failed: {cg_cfg_body}");
    backend.recorded_move_cursor_sidecar.lock().unwrap().clear();
    write_canal_block(&mut data, &make_touch_event_bytes(0, 12.0, 100.0)).unwrap();
    write_canal_block(&mut data, &make_touch_event_bytes(1, 180.0, 100.0)).unwrap();
    write_canal_block(&mut data, &make_touch_event_bytes(3, 180.0, 100.0)).unwrap();
    let gesture_deadline = Instant::now() + Duration::from_secs(2);
    while backend.recorded_move_cursor_sidecar.lock().unwrap().is_empty()
        && Instant::now() < gesture_deadline
    {
        thread::sleep(Duration::from_millis(20));
    }
    let moved_sidecar = backend.recorded_move_cursor_sidecar.lock().unwrap().clone();
    assert!(
        moved_sidecar.contains(&true),
        "expected edge-gesture Hotkey move_cursor_to_display with sidecar_touch=true, got {moved_sidecar:?}"
    );
    assert!(
        backend.finish_sidecar_hotkey_calls.load(Ordering::Acquire) >= 1,
        "edge-gesture Hotkey with sidecar_touch=true must invoke backend.finish_sidecar_hotkey() for post-Spaces hide guard"
    );

    // 5) Web remote control input MUST NEVER set sidecar_touch=true
    let viewer = reg
        .subscribe_web_stream("127.0.0.1:49999".to_string(), None)
        .unwrap();
    let viewer_id = viewer.id;
    let (cg, _, cg_body) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/viewers/control",
        Some(&admin_cookie),
        Some(&format!(r#"{{"id":{viewer_id},"grant":true}}"#)),
    );
    assert_eq!(cg, 200, "grant control failed: {cg_body}");
    backend.recorded_sidecar_inputs.lock().unwrap().clear();
    let injected = reg
        .inject_web_viewer_normalized_input(
            viewer_id,
            "down",
            Some(0.5),
            Some(0.5),
            false,
            0.0,
            0.0,
            None,
            None,
            None,
            0,
        )
        .unwrap();
    assert!(injected, "web viewer click must be injected");
    let web_inputs = backend.recorded_sidecar_inputs.lock().unwrap().clone();
    assert!(
        web_inputs
            .iter()
            .any(|(ev, sc)| matches!(ev, InputEvent::MouseDown { .. }) && !*sc),
        "Web remote control input MUST keep sidecar_touch=false, got {web_inputs:?}"
    );
    drop(viewer);

    // 6) Disconnecting iPad MUST restore any hidden sidecar cursor
    let before_restore = backend.restore_sidecar_cursor_calls.load(Ordering::Acquire);
    drop(data);
    drop(tel);
    let restore_deadline = Instant::now() + Duration::from_secs(3);
    while backend.restore_sidecar_cursor_calls.load(Ordering::Acquire) <= before_restore
        && Instant::now() < restore_deadline
    {
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        backend.restore_sidecar_cursor_calls.load(Ordering::Acquire) > before_restore,
        "iPad disconnect must call backend.restore_sidecar_cursor()"
    );

    // 7) Disabling sidecar_touch updates backend & YAML
    let (cd, _, off_body) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"sidecar_touch":false}"#),
    );
    assert_eq!(cd, 200, "disable sidecar_touch failed: {off_body}");
    assert!(!reg.is_sidecar_touch());
    assert_eq!(
        backend.sidecar_touch_enabled_calls.lock().unwrap().last().copied(),
        Some(false)
    );

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    wifi_srv.stop();
    web.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wifi_send_timeout_global_config_and_diagnostics_closed_loop_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_call_full(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let set_cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, set_cookies, resp_body.to_string())
    }

    let dir = std::env::temp_dir().join(format!(
        "idis-wifi-send-timeout-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("idis.yaml");
    let mut cfg = test_config();
    cfg.config_file = Some(cfg_path.to_string_lossy().into_owned());

    let backend = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg.clone(), backend));
    let logs = LogBuffer::new();
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("adm-timeout-42".to_string()),
        None,
        reg.clone(),
        logs.clone(),
        stop.clone(),
    )
    .expect("start admin web server");
    let admin_addr = web.addr;

    let (cl, login_hdrs, login_body) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "adm-timeout-42").as_str()),
    );
    assert_eq!(cl, 200, "admin login failed: {login_body}");
    let admin_cookie = login_hdrs
        .iter()
        .find_map(|c| c.split(';').next().filter(|kv| kv.starts_with("idis_admin=")))
        .expect("idis_admin cookie")
        .to_string();

    // 1) Initial default wifi_send_timeout_secs == 8 exposed in /api/admin/state
    let (cs, _, st_body) =
        http_call_full(admin_addr, "GET", "/api/admin/state", Some(&admin_cookie), None);
    assert_eq!(cs, 200);
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["settings"]["wifi_send_timeout_secs"], 8);
    assert_eq!(reg.wifi_send_timeout_secs(), 8);

    // 2) Record a real IDIS-3107 Wi-Fi write-timeout disconnect log matching actual production
    //    format (deadline=8001ms while SO_SNDTIMEO=timeout-1=7s) -> self-check must diagnose
    //    wifi_transport and recommend bumping wifi_send_timeout_secs -> 12
    logs.push(
        "WARN".to_string(),
        "idis::events".to_string(),
        "[IDIS-3107] [<redacted>] Wi-Fi video send failed after 29257 frames: write_vectored frame deadline exceeded (8001ms, SO_SNDTIMEO=7s)".to_string(),
    );

    let (cd1, _, diag1_body) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&admin_cookie),
        Some(r#"{"symptom":"auto"}"#),
    );
    assert_eq!(cd1, 200, "diagnostics analyze failed: {diag1_body}");
    let diag1: serde_json::Value = serde_json::from_str(&diag1_body).unwrap();
    let wifi_node = diag1["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "wifi_transport")
        .expect("wifi_transport node in diagnostics");
    assert!(
        matches!(wifi_node["status"].as_str(), Some("warn" | "error")),
        "expected wifi_transport warn/error, got: {wifi_node}"
    );
    let rec = diag1["recommended_tuning"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["category"] == "wifi_send_timeout")
        .expect("expected wifi_send_timeout tuning recommendation in /api/admin/diagnostics/analyze");
    assert_eq!(rec["settings_patch"]["wifi_send_timeout_secs"], 12);

    // 3) Apply 1-click tuning patch via POST /api/admin/settings -> live atomic + YAML + metrics updated
    let (cp, _, patch_body) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"wifi_send_timeout_secs":12,"tuning_action":"apply","tuning_category":"wifi_send_timeout"}"#),
    );
    assert_eq!(cp, 200, "apply wifi_send_timeout_secs failed: {patch_body}");
    let patch_json: serde_json::Value = serde_json::from_str(&patch_body).unwrap();
    assert_eq!(patch_json["wifi_send_timeout_secs"], 12);
    assert_eq!(reg.wifi_send_timeout_secs(), 12);
    let yaml_text = std::fs::read_to_string(&cfg_path).expect("read persisted yaml");
    assert!(
        yaml_text.contains("wifi_send_timeout_secs: 12"),
        "expected wifi_send_timeout_secs: 12 in YAML:\n{yaml_text}"
    );

    // 4) Re-analyze -> 1-click convergence (wifi_send_timeout recommendation is gone)
    let (cd2, _, diag2_body) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&admin_cookie),
        Some(r#"{"symptom":"auto"}"#),
    );
    assert_eq!(cd2, 200);
    let diag2: serde_json::Value = serde_json::from_str(&diag2_body).unwrap();
    assert!(
        !diag2["recommended_tuning"]
            .as_array()
            .map(|a| a.as_slice())
            .unwrap_or(&[])
            .iter()
            .any(|r| r["category"] == "wifi_send_timeout"),
        "expected wifi_send_timeout tuning to converge after apply, got: {diag2_body}"
    );

    // 5) Prometheus /metrics must expose wifi_send_timeout tuning action + Wi-Fi disconnect & ABR counters
    let (cm, _, metrics_body) =
        http_call_full(admin_addr, "GET", "/metrics", Some(&admin_cookie), None);
    assert_eq!(cm, 200);
    assert!(
        metrics_body.contains(
            "idis_diagnostics_tuning_actions_total{category=\"wifi_send_timeout\",action=\"apply\"} "
        ),
        "expected wifi_send_timeout apply counter in /metrics"
    );
    assert!(
        metrics_body.contains("idis_wifi_disconnects_total{reason=\"send_timeout\"} ")
            && metrics_body.contains("idis_wifi_stall_recoveries_total ")
            && metrics_body.contains("idis_abr_downgrades_total "),
        "expected Wi-Fi disconnect, stall recovery & ABR downgrade counters in /metrics"
    );

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn power_policy_unplug_closes_and_charge_opens_ipad_and_web_independently_e2e() {
    use idis::platform::{HostPowerStatus, PowerSourceKind};
    use idis::web::{start_web_server, LogBuffer};

    fn http_call_full(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        use std::io::{Read, Write};
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let set_cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, set_cookies, resp_body.to_string())
    }

    let dir = std::env::temp_dir().join(format!(
        "idis_power_policy_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("idis.yaml");

    let mut cfg = test_config();
    cfg.config_file = Some(cfg_path.to_string_lossy().into_owned());
    cfg.max_web_viewers = 4;
    cfg.port_idle_close_secs = 0;

    let mock = Arc::new(MockBackend::new());
    mock.set_power_status(HostPowerStatus {
        supported: true,
        has_battery: true,
        source: PowerSourceKind::AcPower,
        is_charging: true,
        battery_percent: Some(90),
    });
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let logs = LogBuffer::new();
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("pwrtok88".to_string()),
        Some("view8899".to_string()),
        reg.clone(),
        logs.clone(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;
    let wifi_ctrl = web.wifi_controller();
    wifi_ctrl.start().expect("open initial Wi-Fi listener");
    assert!(wifi_ctrl.is_running());
    assert!(web.viewer_addr().is_some());

    // Login as Admin
    let (cl, hl, _) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "pwrtok88").as_str()),
    );
    assert_eq!(cl, 200);
    let admin_cookie = hl
        .iter()
        .find_map(|h| h.split(';').next().filter(|p| p.starts_with("idis_admin=")))
        .expect("admin cookie")
        .to_string();

    // 1) Enable power policy for iPad Wi-Fi ONLY (toggle_web_sharing = false)
    let (cs1, _, sb1) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"power_policy":{"enabled":true,"toggle_ipad_wifi":true,"toggle_web_sharing":false}}"#),
    );
    assert_eq!(cs1, 200, "save power_policy failed: {sb1}");
    let yaml_text = std::fs::read_to_string(&cfg_path).expect("read persisted yaml");
    assert!(yaml_text.contains("power_policy:"));
    assert!(yaml_text.contains("toggle_ipad_wifi: true"));

    fn wait_power_policy_action<F: Fn(&str) -> bool>(
        reg: &SessionRegistry,
        pred: F,
    ) -> Option<String> {
        if let Some(act) = reg.tick_power_policy() {
            return Some(act);
        }
        // Background web watcher (`src/web/mod.rs`) may consume the power-source edge right
        // between `mock.set_power_status(...)` and `reg.tick_power_policy()`; wait briefly
        // for the in-flight transition to finish writing `last_action`.
        for _ in 0..80 {
            if let Some(last) = reg.power_policy_snapshot().last_action {
                if pred(&last) {
                    return Some(last);
                }
            }
            thread::sleep(Duration::from_millis(25));
            if let Some(act) = reg.tick_power_policy() {
                return Some(act);
            }
        }
        reg.power_policy_snapshot().last_action
    }

    // Simulate unplug (AC -> Battery): ONLY iPad Wi-Fi closes; Web sharing stays open!
    mock.set_power_status(HostPowerStatus {
        supported: true,
        has_battery: true,
        source: PowerSourceKind::Battery,
        is_charging: false,
        battery_percent: Some(88),
    });
    let act1 = wait_power_policy_action(&reg, |s| {
        s.contains("拔掉电源") && s.contains("iPad Wi-Fi")
    });
    assert!(
        act1.as_deref()
            .is_some_and(|s| s.contains("拔掉电源") && s.contains("iPad Wi-Fi")),
        "expected iPad Wi-Fi close summary, got {act1:?}"
    );
    assert!(!wifi_ctrl.is_running(), "iPad Wi-Fi must close when unplugged");
    assert!(
        web.viewer_addr().is_some(),
        "Web sharing must remain open when toggle_web_sharing=false"
    );

    // Simulate plug-in / charging (Battery -> AC): iPad Wi-Fi automatically reopens!
    mock.set_power_status(HostPowerStatus {
        supported: true,
        has_battery: true,
        source: PowerSourceKind::AcPower,
        is_charging: true,
        battery_percent: Some(89),
    });
    let act2 = wait_power_policy_action(&reg, |s| {
        s.contains("开始充电") && s.contains("iPad Wi-Fi")
    });
    assert!(
        act2.as_deref()
            .is_some_and(|s| s.contains("开始充电") && s.contains("iPad Wi-Fi")),
        "expected iPad Wi-Fi reopen summary, got {act2:?}"
    );
    assert!(wifi_ctrl.is_running(), "iPad Wi-Fi must reopen when charging starts");

    // 2) Enable BOTH iPad Wi-Fi and Web sharing power toggles
    let (cs2, _, sb2) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"power_policy":{"enabled":true,"toggle_ipad_wifi":true,"toggle_web_sharing":true}}"#),
    );
    assert_eq!(cs2, 200, "update power_policy failed: {sb2}");

    // Unplug (AC -> Battery): BOTH iPad Wi-Fi and Web sharing ports close!
    mock.set_power_status(HostPowerStatus {
        supported: true,
        has_battery: true,
        source: PowerSourceKind::Battery,
        is_charging: false,
        battery_percent: Some(85),
    });
    let act3 = wait_power_policy_action(&reg, |s| {
        s.contains("拔掉电源") && s.contains("iPad Wi-Fi") && s.contains("网页分享")
    });
    assert!(
        act3.as_deref()
            .is_some_and(|s| s.contains("拔掉电源") && s.contains("iPad Wi-Fi") && s.contains("网页分享")),
        "expected both ports closed, got {act3:?}"
    );
    assert!(!wifi_ctrl.is_running(), "iPad Wi-Fi must close on battery");
    assert!(web.viewer_addr().is_none(), "Web sharing port must close on battery");
    assert_eq!(reg.max_web_viewers(), 0);

    // Edge-triggered guarantee: manually reopening Web sharing while STILL on battery must NOT be
    // overridden by subsequent ticks!
    let (cm, _, _) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"auto_open_web_viewers":true}"#),
    );
    assert_eq!(cm, 200);
    assert!(web.viewer_addr().is_some());
    assert!(
        reg.tick_power_policy().is_none(),
        "steady battery state must never fight manual user toggle"
    );
    assert!(web.viewer_addr().is_some());

    // Close Web sharing again, then simulate charging (Battery -> AC): BOTH ports reopen!
    reg.set_max_web_viewers_runtime(0);
    assert!(web.viewer_addr().is_none());
    mock.set_power_status(HostPowerStatus {
        supported: true,
        has_battery: true,
        source: PowerSourceKind::AcPower,
        is_charging: true,
        battery_percent: Some(86),
    });
    let act4 = wait_power_policy_action(&reg, |s| {
        s.contains("开始充电") && s.contains("iPad Wi-Fi") && s.contains("网页分享")
    });
    assert!(
        act4.as_deref()
            .is_some_and(|s| s.contains("开始充电") && s.contains("iPad Wi-Fi") && s.contains("网页分享")),
        "expected both ports reopened on charging, got {act4:?}"
    );
    assert!(wifi_ctrl.is_running(), "iPad Wi-Fi must reopen on charging");
    assert!(web.viewer_addr().is_some(), "Web sharing must reopen on charging");
    assert!(reg.max_web_viewers() >= 1);

    // Verify /api/admin/state reports live power_status & settings.power_policy
    let (cst, _, st_body) = http_call_full(
        admin_addr,
        "GET",
        "/api/admin/state",
        Some(&admin_cookie),
        None,
    );
    assert_eq!(cst, 200);
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["settings"]["power_policy"]["enabled"], true);
    assert_eq!(st_json["settings"]["power_policy"]["toggle_ipad_wifi"], true);
    assert_eq!(st_json["settings"]["power_policy"]["toggle_web_sharing"], true);
    assert_eq!(st_json["power_status"]["source"], "ac_power");
    assert_eq!(st_json["power_status"]["is_charging"], true);
    assert_eq!(st_json["power_status"]["battery_percent"], 86);
    assert!(st_json["power_status"]["last_action"]
        .as_str()
        .is_some_and(|s| s.contains("开始充电")));

    // 3) Enable `auto_low_power` + verify unplugging enters runtime low_power (clamping max_pixel_edge <= 1920
    //    and pausing active continuous screenshot without persisting `low_power: true` to YAML), and charging restores!
    let _ = reg.update_video_settings(idis::session::VideoSettingsPatch {
        max_pixel_edge: Some(2560),
        ..Default::default()
    });
    assert_eq!(reg.video_settings().max_pixel_edge, 2560);
    let shot_dir = dir.join("shots");
    let _ = std::fs::create_dir_all(&shot_dir);
    let _ = reg.set_screenshot_dir(&shot_dir.to_string_lossy());
    reg.start_auto_screenshot(idis::user_config::AutoScreenshotConfig {
        screen_id: "main".into(),
        mode: idis::user_config::AutoScreenshotMode::Interval,
        interval_secs: 60,
        min_change_percent: 1,
        duration_secs: 0,
        max_count: 0,
        stop_on_lock: false,
        ..Default::default()
    })
    .expect("start continuous screenshot before unplug");
    assert!(reg.auto_screenshot_status().running);

    let (cs3, _, sb3) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"power_policy":{"enabled":true,"toggle_ipad_wifi":false,"toggle_web_sharing":false,"auto_low_power":true}}"#),
    );
    assert_eq!(cs3, 200, "save auto_low_power failed: {sb3}");

    mock.set_power_status(HostPowerStatus {
        supported: true,
        has_battery: true,
        source: PowerSourceKind::Battery,
        is_charging: false,
        battery_percent: Some(80),
    });
    let act5 = wait_power_policy_action(&reg, |s| {
        s.contains("拔掉电源") && s.contains("省电模式")
    });
    assert!(
        act5.as_deref()
            .is_some_and(|s| s.contains("拔掉电源") && s.contains("省电模式")),
        "expected auto_low_power summary on unplug, got {act5:?}"
    );
    assert!(reg.is_low_power(), "unplug must auto-enable runtime low_power");
    assert_eq!(reg.video_settings().max_pixel_edge, 1920, "low_power must clamp max_pixel_edge <= 1920");
    assert!(!reg.auto_screenshot_status().running, "low_power must pause active continuous screenshot");
    assert!(
        reg.start_auto_screenshot(idis::user_config::AutoScreenshotConfig::default()).is_err(),
        "starting continuous screenshot must be rejected while low_power is active"
    );
    let yaml_after_unplug = std::fs::read_to_string(&cfg_path).unwrap();
    let parsed_after_unplug = idis::user_config::UserConfigFile::from_yaml_str(&yaml_after_unplug).unwrap();
    assert!(
        !parsed_after_unplug.low_power,
        "battery auto_low_power must be runtime-only and not clobber YAML low_power: false"
    );

    mock.set_power_status(HostPowerStatus {
        supported: true,
        has_battery: true,
        source: PowerSourceKind::AcPower,
        is_charging: true,
        battery_percent: Some(81),
    });
    let act6 = wait_power_policy_action(&reg, |s| {
        s.contains("开始充电") && s.contains("标准模式")
    });
    assert!(
        act6.as_deref()
            .is_some_and(|s| s.contains("开始充电") && s.contains("标准模式")),
        "expected standard mode restore summary on charging, got {act6:?}"
    );
    assert!(!reg.is_low_power(), "charging must exit auto-enabled low_power");
    assert_eq!(reg.video_settings().max_pixel_edge, 2560, "exiting low_power must restore max_pixel_edge");

    // 4) Custom `low_power_policy` via POST /api/admin/settings: allow Web sharing & custom 24fps/8M/2x/1600px/400ms
    let (cs4, _, sb4) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(
            r#"{"low_power_policy":{"pause_web_sharing":false,"disable_p2p":false,"pause_auto_screenshot":false,"trusted_devices_only":false,"allow_display_sleep":false,"hardware_power_efficiency":true,"idle_cursor_backoff":false,"apply_low_power_polling":true,"override_video":true,"fps":24,"bitrate_mbps":8,"hidpi":2,"max_pixel_edge":1600,"polling":{"main_loop_ms":400,"cursor_poll_ms":30,"usb_retry_ms":2000,"admin_poll_ms":4000}}}"#,
        ),
    );
    assert_eq!(cs4, 200, "save custom low_power_policy failed: {sb4}");
    let (clon, _, _) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"low_power":true}"#),
    );
    assert_eq!(clon, 200);
    assert!(reg.is_low_power());
    assert!(
        web.viewer_addr().is_some(),
        "custom low_power_policy with pause_web_sharing=false must keep viewer port open"
    );
    assert!(reg.is_p2p_relay_enabled(), "disable_p2p=false must keep P2P enabled");
    let lp_vs = reg.video_settings();
    assert_eq!((lp_vs.fps, lp_vs.bitrate_mbps, lp_vs.hidpi, lp_vs.max_pixel_edge), (24, 8, 2, 1600));
    assert_eq!(reg.polling_config().main_loop_ms, 400);
    assert_eq!(reg.capture_low_power_flags(), 1 | 4, "allow_display_sleep=false must clear bit 1 and keep bits 0|2");

    // Live-updating low_power_policy while already in low_power immediately enforces pause_web_sharing=true & fps=12
    let (cs5, _, sb5) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(
            r#"{"low_power_policy":{"pause_web_sharing":true,"disable_p2p":true,"pause_auto_screenshot":true,"trusted_devices_only":true,"allow_display_sleep":true,"hardware_power_efficiency":true,"idle_cursor_backoff":true,"apply_low_power_polling":true,"override_video":true,"fps":12,"bitrate_mbps":3,"hidpi":1,"max_pixel_edge":1280,"polling":{"main_loop_ms":600,"cursor_poll_ms":60,"usb_retry_ms":3500,"admin_poll_ms":6000}}}"#,
        ),
    );
    assert_eq!(cs5, 200, "live update low_power_policy failed: {sb5}");
    assert!(web.viewer_addr().is_none(), "live pause_web_sharing=true must immediately close viewer port");
    assert_eq!(reg.video_settings().fps, 12);
    assert_eq!(reg.video_settings().max_pixel_edge, 1280);
    assert_eq!(reg.polling_config().main_loop_ms, 600);
    assert_eq!(reg.capture_low_power_flags(), 1 | 2 | 4);

    // Exiting low_power restores pre-low-power max_pixel_edge=2560
    let (cloff, _, _) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"low_power":false}"#),
    );
    assert_eq!(cloff, 200);
    assert_eq!(reg.video_settings().max_pixel_edge, 2560);

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_ctl_manages_ipad_web_and_qr_end_to_end() {
    use idis::web::{start_web_server, LogBuffer};
    use std::process::Command;

    let dir = std::env::temp_dir().join(format!(
        "idis_cli_ctl_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("idis.yaml");

    let mut cfg = test_config();
    cfg.config_file = Some(cfg_path.to_string_lossy().into_owned());
    cfg.max_web_viewers = 0;
    cfg.port_idle_close_secs = 0;

    let mock = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg, mock));
    let stop = Arc::new(AtomicBool::new(false));
    let logs = LogBuffer::new();
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("clitok99".to_string()),
        None,
        reg.clone(),
        logs,
        stop.clone(),
    )
    .unwrap();
    let base_url = format!("http://{}", web.addr);
    let wifi_ctrl = web.wifi_controller();
    assert!(!wifi_ctrl.is_running());
    assert!(web.viewer_addr().is_none());

    let run_cli = |extra: &[&str]| -> (bool, String, String) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_idis"));
        cmd.args(extra)
            .args(["--url", &base_url, "--token", "clitok99"]);
        let out = cmd.output().expect("execute idis CLI");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    // 1) `idis status --json` authenticates and reads live server state
    let (ok, out, err) = run_cli(&["status", "--json"]);
    assert!(ok, "idis status --json failed: {err}");
    let st: serde_json::Value = serde_json::from_str(&out).expect("valid status JSON");
    assert_eq!(st["connection"]["wifi_enabled"], false);
    assert_eq!(st["connection"]["web_viewer_listening"], false);

    // 2) `idis ipad on --qr` opens Wi-Fi listener & prints terminal QR code
    let (ok, out, err) = run_cli(&["ipad", "on", "--qr"]);
    assert!(ok, "idis ipad on --qr failed: {err}");
    assert!(wifi_ctrl.is_running(), "Wi-Fi listener must be running after `idis ipad on`");
    assert!(
        out.contains("\x1b[47;30m"),
        "expected ANSI terminal QR code in `idis ipad on --qr` output:\n{out}"
    );

    // 3) `idis ipad mode main` + `idis ipad input on` + `idis ipad off`
    let (ok, _, err) = run_cli(&["ipad", "mode", "main"]);
    assert!(ok, "idis ipad mode main failed: {err}");
    assert_eq!(reg.ipad_screen_mode(), idis::config::IpadScreenMode::Main);
    let (ok, _, err) = run_cli(&["ipad", "input", "on"]);
    assert!(ok, "idis ipad input on failed: {err}");
    assert!(reg.is_input_allowed());
    let (ok, _, err) = run_cli(&["ipad", "off"]);
    assert!(ok, "idis ipad off failed: {err}");
    assert!(!wifi_ctrl.is_running(), "Wi-Fi listener must stop after `idis ipad off`");

    // 4) `idis web on --max-viewers 3 --view-token cli8899 --qr` opens Web sharing & renders QR
    let (ok, out, err) = run_cli(&[
        "web",
        "on",
        "--max-viewers",
        "3",
        "--view-token",
        "cli8899",
        "--qr",
    ]);
    assert!(ok, "idis web on failed: {err}");
    assert!(web.viewer_addr().is_some(), "Web viewer listener must be open");
    assert_eq!(reg.max_web_viewers(), 3);
    assert!(out.contains("cli8899"), "output must display passcode:\n{out}");
    assert!(
        out.contains("\x1b[47;30m"),
        "expected ANSI terminal QR code in `idis web on --qr` output:\n{out}"
    );

    // 5) `idis web mode independent` + `idis qr web` + `idis qr ipad --auto-open`
    let (ok, _, err) = run_cli(&["web", "mode", "independent"]);
    assert!(ok, "idis web mode independent failed: {err}");
    assert_eq!(
        reg.web_screen_mode(),
        idis::config::WebScreenMode::Independent
    );
    let (ok, out, err) = run_cli(&["qr", "web"]);
    assert!(ok, "idis qr web failed: {err}");
    assert!(out.contains("#token=cli8899"), "default web QR must include #token=:\n{out}");
    assert!(out.contains("\x1b[47;30m"));

    let (ok, out, err) = run_cli(&["qr", "ipad", "--auto-open"]);
    assert!(ok, "idis qr ipad --auto-open failed: {err}");
    assert!(wifi_ctrl.is_running(), "`idis qr ipad --auto-open` must open Wi-Fi listener");
    assert!(out.contains("\x1b[47;30m"));

    // 6) `idis web off` closes Web sharing port while preserving passcode
    let (ok, _, err) = run_cli(&["web", "off"]);
    assert!(ok, "idis web off failed: {err}");
    assert!(web.viewer_addr().is_none(), "Web viewer listener must close after `idis web off`");
    let (ok, out, err) = run_cli(&["web", "token"]);
    assert!(ok, "idis web token failed: {err}");
    assert!(out.contains("cli8899"), "view token must remain preserved after `idis web off`");

    // 7) `idis web on --qr` with preserved passcode reopens synchronously and prints QR
    let (ok, out, err) = run_cli(&["web", "on", "--qr"]);
    assert!(ok, "idis web on --qr with preserved passcode failed: {err}");
    assert!(web.viewer_addr().is_some(), "Web viewer listener must open synchronously");
    assert!(out.contains("已开启网页分享端口"), "expected success header:\n{out}");
    assert!(out.contains("分享端口:   已开启"), "expected open status:\n{out}");
    assert!(out.contains("#token=cli8899"), "expected preserved token QR:\n{out}");
    assert!(out.contains("\x1b[47;30m"));

    // 8) Under Low-Power Mode (pause_web_sharing=true):
    //    - POST /api/admin/settings { auto_open_web_viewers: true } returns 409 Conflict
    //    - `idis web on --qr` MUST NOT falsely print "已开启网页分享端口" or tell user to re-run `idis web on --qr`
    //    - `idis web status` explicitly notes `省电模式已暂停`
    //    - `idis web on --exit-low-power --qr` exits low power atomically, opens port, and prints QR
    reg.set_low_power(true);
    assert!(reg.is_low_power_web_paused());
    assert!(web.viewer_addr().is_none());

    let (ok, out, err) = run_cli(&["web", "status"]);
    assert!(ok, "idis web status under low_power failed: {err}");
    assert!(out.contains("省电模式已暂停"), "expected low-power pause note in web status:\n{out}");

    let (ok, out, err) = run_cli(&["web", "on", "--qr"]);
    assert!(!ok, "idis web on --qr must fail when low_power pauses web sharing");
    assert!(
        !out.contains("已开启网页分享端口"),
        "must NEVER print false success when low_power blocks opening:\nstdout={out}\nstderr={err}"
    );
    assert!(
        err.contains("省电模式") && err.contains("--exit-low-power"),
        "expected actionable low-power error with --exit-low-power hint, got:\n{err}"
    );
    assert!(
        !err.contains("可运行 `idis web on --qr`"),
        "must NEVER suggest re-running the exact failing command:\n{err}"
    );

    let (ok, out, err) = run_cli(&["web", "on", "--exit-low-power", "--qr"]);
    assert!(ok, "idis web on --exit-low-power --qr failed: {err}");
    assert!(!reg.is_low_power(), "--exit-low-power must exit low_power mode");
    assert!(web.viewer_addr().is_some(), "Web viewer listener must open after --exit-low-power");
    assert!(out.contains("已开启网页分享端口") && out.contains("分享端口:   已开启"));
    assert!(out.contains("\x1b[47;30m"));

    // 9) `idis qr web --auto-open --exit-low-power` also recovers cleanly from low_power
    reg.set_low_power(true);
    assert!(web.viewer_addr().is_none());
    let (ok, _, err) = run_cli(&["qr", "web", "--auto-open"]);
    assert!(!ok, "idis qr web --auto-open must fail clearly under low_power");
    assert!(err.contains("省电模式") && err.contains("--exit-low-power"), "got: {err}");

    let (ok, out, err) = run_cli(&["qr", "web", "--auto-open", "--exit-low-power"]);
    assert!(ok, "idis qr web --auto-open --exit-low-power failed: {err}");
    assert!(!reg.is_low_power());
    assert!(web.viewer_addr().is_some());
    assert!(out.contains("\x1b[47;30m"));

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn admin_settings_auto_open_web_viewers_respects_low_power_and_atomic_exit() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};

    let post_settings = |addr: std::net::SocketAddr, body: &str| -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "POST /api/admin/settings HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        let _ = s.read_to_string(&mut raw);
        let status = raw
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let resp_body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("").to_string();
        (status, resp_body)
    };

    let mut cfg = test_config();
    cfg.max_web_viewers = 4;
    cfg.port_idle_close_secs = 0;

    let reg = Arc::new(SessionRegistry::new(cfg, Arc::new(MockBackend::new())));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        None,
        Some("tok12345".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;

    // 1) Enable low_power (pause_web_sharing defaults to true) -> viewer listener closes
    reg.set_low_power(true);
    assert!(reg.is_low_power_web_paused());
    assert!(web.viewer_addr().is_none());

    // 2) POST { auto_open_web_viewers: true } while low_power pauses Web sharing -> 409 Conflict
    let (status, body) = post_settings(admin_addr, r#"{"auto_open_web_viewers":true}"#);
    assert_eq!(status, 409, "expected 409 Conflict under low_power, got {status}: {body}");
    assert!(body.contains("省电模式"), "expected low_power reason in 409 body: {body}");
    assert_eq!(reg.max_web_viewers(), 0);
    assert!(web.viewer_addr().is_none());

    // 3) Atomic POST { low_power: false, auto_open_web_viewers: true } succeeds and opens synchronously
    let (status, body) = post_settings(
        admin_addr,
        r#"{"low_power":false,"auto_open_web_viewers":true}"#,
    );
    assert_eq!(status, 200, "atomic low_power=false + auto_open_web_viewers must succeed: {body}");
    assert!(!reg.is_low_power());
    assert!(reg.max_web_viewers() >= 1);
    assert!(web.viewer_addr().is_some(), "viewer listener must be open synchronously after 200 OK");

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}

#[test]
fn admin_sse_events_push_realtime_state_changes_e2e() {
    use clap::Parser;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::time::Instant;

    let dir = std::env::temp_dir().join(format!(
        "idis-admin-sse-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let mut cfg = AppConfig::try_parse_from(["idis", "--mock"]).unwrap();
    cfg.config_file = Some(dir.join("idis.yaml").to_string_lossy().into_owned());
    cfg.port_idle_close_secs = 0;

    let reg = Arc::new(SessionRegistry::new(cfg, Arc::new(MockBackend::new())));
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
    let admin_addr = web.addr;

    // 1) Open real TCP SSE stream to GET /api/admin/events
    let mut sse = TcpStream::connect(admin_addr).unwrap();
    sse.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    sse.write_all(
        format!(
            "GET /api/admin/events HTTP/1.1\r\nHost: {admin_addr}\r\nAccept: text/event-stream\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();

    let mut initial = String::new();
    let mut buf = [0u8; 1024];
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && !initial.contains("event: ready") {
        let n = sse.read(&mut buf).unwrap();
        assert!(n > 0, "SSE stream closed unexpectedly before ready event");
        initial.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(
        initial.contains("200 OK") && initial.contains("text/event-stream"),
        "expected HTTP 200 text/event-stream response, got: {initial}"
    );
    assert!(
        initial.contains("event: ready"),
        "expected initial SSE ready event, got: {initial}"
    );

    // 2) Mutate server state via POST /api/admin/settings and confirm immediate `event: state` push
    let mut post_sock = TcpStream::connect(admin_addr).unwrap();
    post_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let json_body = r#"{"allow_input":false}"#;
    post_sock
        .write_all(
            format!(
                "POST /api/admin/settings HTTP/1.1\r\nHost: {admin_addr}\r\nOrigin: http://{admin_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                json_body.len()
            )
            .as_bytes(),
        )
        .unwrap();
    let mut post_resp = String::new();
    let _ = post_sock.read_to_string(&mut post_resp);
    assert!(
        post_resp.starts_with("HTTP/1.1 200"),
        "settings update failed: {post_resp}"
    );

    let mut pushed = String::new();
    let push_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < push_deadline && !pushed.contains("event: state") {
        let n = sse.read(&mut buf).unwrap();
        assert!(n > 0, "SSE stream closed before delivering state push");
        pushed.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(
        pushed.contains("event: state"),
        "expected real-time `event: state` push after settings mutation, got: {pushed}"
    );

    drop(sse);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn usb_metrics_and_diagnostics_closed_loop_e2e() {
    let _usb_test_guard = USB_WATCHER_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    use idis::transport::usbmux::start_usbmux_watcher;
    use idis::web::{start_web_server, LogBuffer};
    use plist::{Dictionary, Value};
    use std::io::{Read, Write};
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;

    fn read_usbmux_msg(s: &mut TcpStream) -> Option<(u32, Dictionary)> {
        let mut hdr = [0u8; 16];
        s.read_exact(&mut hdr).ok()?;
        let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let tag = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
        let mut body = vec![0u8; len.saturating_sub(16)];
        s.read_exact(&mut body).ok()?;
        let val = Value::from_reader(std::io::Cursor::new(&body)).ok()?;
        Some((tag, val.into_dictionary()?))
    }

    fn write_usbmux_msg(s: &mut TcpStream, tag: u32, dict: &Dictionary) {
        let mut xml = Vec::new();
        Value::Dictionary(dict.clone()).to_writer_xml(&mut xml).unwrap();
        let total = (16 + xml.len()) as u32;
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&total.to_le_bytes());
        hdr[4..8].copy_from_slice(&1u32.to_le_bytes());
        hdr[8..12].copy_from_slice(&8u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&tag.to_le_bytes());
        s.write_all(&hdr).unwrap();
        s.write_all(&xml).unwrap();
        s.flush().unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mux_addr = listener.local_addr().unwrap();
    let srv_stop = Arc::new(AtomicBool::new(false));
    let srv_stop_c = srv_stop.clone();
    let send_detach = Arc::new(AtomicBool::new(false));
    let send_detach_c = send_detach.clone();
    let refused_seen = Arc::new(AtomicUsize::new(0));
    let refused_seen_c = refused_seen.clone();

    let mux_srv = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let mut listen_sock: Option<TcpStream> = None;
        let mut sent_detach_flag = false;
        let start = Instant::now();
        while !srv_stop_c.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(10) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                if let Some((tag, dict)) = read_usbmux_msg(&mut s) {
                    let mt = dict.get("MessageType").and_then(|v| v.as_string()).unwrap_or("");
                    if mt == "Listen" {
                        let mut ok = Dictionary::new();
                        ok.insert("MessageType".into(), Value::String("Result".into()));
                        ok.insert("Number".into(), Value::Integer(0i64.into()));
                        write_usbmux_msg(&mut s, tag, &ok);

                        let mut props = Dictionary::new();
                        props.insert("ConnectionType".into(), Value::String("USB".into()));
                        let mut att = Dictionary::new();
                        att.insert("MessageType".into(), Value::String("Attached".into()));
                        att.insert("DeviceID".into(), Value::Integer(77i64.into()));
                        att.insert("Properties".into(), Value::Dictionary(props));
                        write_usbmux_msg(&mut s, 0, &att);
                        listen_sock = Some(s);
                    } else if mt == "Connect" {
                        // Refuse port 2345 (simulate iPad plugged in but app not opened)
                        let mut refused = Dictionary::new();
                        refused.insert("MessageType".into(), Value::String("Result".into()));
                        refused.insert("Number".into(), Value::Integer(3i64.into()));
                        write_usbmux_msg(&mut s, tag, &refused);
                        refused_seen_c.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
            if !sent_detach_flag && send_detach_c.load(Ordering::Acquire) {
                if let Some(ref mut ls) = listen_sock {
                    let mut det = Dictionary::new();
                    det.insert("MessageType".into(), Value::String("Detached".into()));
                    det.insert("DeviceID".into(), Value::Integer(77i64.into()));
                    write_usbmux_msg(ls, 0, &det);
                    sent_detach_flag = true;
                }
            }
            thread::sleep(Duration::from_millis(15));
        }
    });

    let mut cfg = test_config();
    cfg.no_usb = false;
    cfg.wifi = false;
    cfg.web = true;
    cfg.web_bind = "127.0.0.1:0".to_string();
    let mock = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg, mock));
    let _ = reg.update_polling_config(idis::session::PollingPatch {
        usb_retry_ms: Some(500),
        ..Default::default()
    });

    let stop = Arc::new(AtomicBool::new(false));
    let mut watcher = start_usbmux_watcher(mux_addr.to_string(), reg.clone(), stop.clone());
    let mut web = start_web_server(
        "127.0.0.1:0",
        None,
        None,
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .expect("start web server");
    let admin_addr = web.addr;

    // Wait for >= 3 refused Connect attempts on DeviceID=77
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline && refused_seen.load(Ordering::SeqCst) < 3 {
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        refused_seen.load(Ordering::SeqCst) >= 3,
        "expected >= 3 USB PeerTalk refused connect attempts"
    );

    // 1) Scrape GET /metrics and verify all USB gauges & counters reflect live usbmuxd state
    let http_req = |req_str: String| -> String {
        let mut s = TcpStream::connect(admin_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req_str.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    };
    let metrics_resp = http_req(format!(
        "GET /metrics HTTP/1.1\r\nHost: {admin_addr}\r\nConnection: close\r\n\r\n"
    ));
    assert!(metrics_resp.contains("idis_usb_enabled 1\n"), "metrics:\n{metrics_resp}");
    assert!(metrics_resp.contains("idis_usb_usbmuxd_up 1\n"), "metrics:\n{metrics_resp}");
    assert!(metrics_resp.contains("idis_usb_attached_devices 1\n"), "metrics:\n{metrics_resp}");
    assert!(metrics_resp.contains("idis_usb_device_events_total{event=\"attached\"} "), "metrics:\n{metrics_resp}");
    assert!(metrics_resp.contains("idis_usb_connect_attempts_total{outcome=\"refused\"} "), "metrics:\n{metrics_resp}");

    // 2) Run Self-Check diagnostics with symptom=cannot_connect -> must surface `usb_transport`
    let diag_body = r#"{"symptom":"cannot_connect"}"#;
    let diag_resp = http_req(format!(
        "POST /api/admin/diagnostics/analyze HTTP/1.1\r\nHost: {admin_addr}\r\nOrigin: http://{admin_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{diag_body}",
        diag_body.len()
    ));
    let diag_json: serde_json::Value =
        serde_json::from_str(diag_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let roots: Vec<&str> = diag_json["root_cause_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        roots.contains(&"usb_transport"),
        "self-check must attribute refused USB port 2345 to usb_transport, got: {diag_json}"
    );

    // 3) Trigger Detached and verify attached gauge drops back to 0 cleanly
    send_detach.store(true, Ordering::Release);
    let detach_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < detach_deadline
        && idis::metrics::usb_metrics_snapshot().attached_devices > 0
    {
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(idis::metrics::usb_metrics_snapshot().attached_devices, 0);
    assert!(idis::metrics::usb_metrics_snapshot().detached_events_total >= 1);

    srv_stop.store(true, Ordering::Release);
    stop.store(true, Ordering::SeqCst);
    watcher.stop();
    reg.close_all();
    web.stop();
    let _ = mux_srv.join();
}

#[test]
fn multi_viewer_bidirectional_screen_annotations_and_unique_colors_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpStream};

    fn http_json(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).expect("http connect");
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                b.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let cookies: Vec<String> = head
            .lines()
            .filter_map(|l| l.strip_prefix("Set-Cookie: ").or_else(|| l.strip_prefix("set-cookie: ")))
            .map(|v| v.to_string())
            .collect();
        (code, cookies, body_part.to_string())
    }

    fn ws_connect(addr: SocketAddr, cookie: &str, path: &str) -> TcpStream {
        let mut s = TcpStream::connect(addr).expect("ws connect");
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {cookie}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).expect("ws upgrade head");
            buf.push(b[0]);
        }
        let head = String::from_utf8_lossy(&buf);
        assert!(head.contains("101 Switching Protocols"), "ws upgrade failed: {head}");
        s
    }

    fn ws_send_text(s: &mut TcpStream, txt: &str) {
        let payload = txt.as_bytes();
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x81);
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        s.write_all(&frame).expect("ws write");
    }

    fn ws_read_frame(s: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 2];
        s.read_exact(&mut hdr).ok()?;
        let opcode = hdr[0] & 0x0f;
        let len7 = (hdr[1] & 0x7f) as usize;
        let len = if len7 == 126 {
            let mut ext = [0u8; 2];
            s.read_exact(&mut ext).ok()?;
            u16::from_be_bytes(ext) as usize
        } else if len7 == 127 {
            let mut ext = [0u8; 8];
            s.read_exact(&mut ext).ok()?;
            u64::from_be_bytes(ext) as usize
        } else {
            len7
        };
        let mut data = vec![0u8; len];
        s.read_exact(&mut data).ok()?;
        Some((opcode, data))
    }

    fn wait_annot_state(
        ws: &mut TcpStream,
        pred: impl Fn(&serde_json::Value) -> bool,
    ) -> serde_json::Value {
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        while std::time::Instant::now() < deadline {
            if let Some((op, data)) = ws_read_frame(ws) {
                if op == 1 {
                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&data) {
                        if v.get("type").and_then(|t| t.as_str()) == Some("annotation_state") && pred(&v) {
                            return v;
                        }
                    }
                }
            }
        }
        panic!("timed out waiting for matching annotation_state WS message");
    }

    let dir = std::env::temp_dir().join(format!(
        "idis_annot_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("idis.yaml");

    let mut cfg = test_config();
    cfg.web = true;
    cfg.web_bind = "127.0.0.1:0".to_string();
    cfg.max_web_viewers = 4;
    cfg.web_screen_mode = Some(idis::config::WebScreenMode::Main);
    cfg.config_file = Some(cfg_path.to_string_lossy().into_owned());

    let mock = Arc::new(MockBackend::default());
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    SessionRegistry::attach_global_hotkey_dispatcher(&reg);
    let logs = LogBuffer::new();
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("annotadm99".to_string()),
        Some("annotview99".to_string()),
        reg.clone(),
        logs,
        stop.clone(),
    )
    .expect("start web");
    let admin_addr = web.addr;
    let viewer_addr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().expect("viewer port").port()));

    let (ca, ha, _) = http_json(admin_addr, "POST", "/api/admin/login", None, Some(login_body(admin_addr, "annotadm99").as_str()));
    assert_eq!(ca, 200);
    let admin_cookie = ha
        .iter()
        .find_map(|h| h.split(';').next().filter(|p| p.starts_with("idis_admin=")))
        .unwrap()
        .to_string();

    // Two distinct viewers login and connect to /ws/stream?screen=main
    let (cv1, hv1, _) = http_json(viewer_addr, "POST", "/api/view/login", None, Some(r#"{"token":"annotview99"}"#));
    assert_eq!(cv1, 200);
    let vc1 = hv1
        .iter()
        .find_map(|h| h.split(';').next().filter(|p| p.starts_with("idis_view=")))
        .unwrap()
        .to_string();
    let (cv2, hv2, _) = http_json(viewer_addr, "POST", "/api/view/login", None, Some(r#"{"token":"annotview99"}"#));
    assert_eq!(cv2, 200);
    let vc2 = hv2
        .iter()
        .find_map(|h| h.split(';').next().filter(|p| p.starts_with("idis_view=")))
        .unwrap()
        .to_string();

    let mut ws1 = ws_connect(viewer_addr, &vc1, "/ws/stream?screen=main");
    let st1 = wait_annot_state(&mut ws1, |_| true);
    let color1 = st1["my_color"].as_str().unwrap().to_string();

    let mut ws2 = ws_connect(viewer_addr, &vc2, "/ws/stream?screen=main");
    let st2 = wait_annot_state(&mut ws2, |_| true);
    let color2 = st2["my_color"].as_str().unwrap().to_string();

    // 1) Each viewer gets a distinct default Chinese traditional color (and distinct from Host 茜红 #C85C5C)
    assert_ne!(color1, color2, "two simultaneous viewers must receive distinct default colors");
    assert_ne!(color1, "#C85C5C");
    assert_ne!(color2, "#C85C5C");
    let pnames: Vec<&str> = st1["palette_names"]
        .as_array()
        .expect("palette_names in annotation_state")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(pnames.first().copied(), Some("茜红"));
    assert_eq!(pnames.get(1).copied(), Some("霁蓝"));

    // Admin state exposes both viewers' assigned colors
    let (cs, _, sb) = http_json(admin_addr, "GET", "/api/admin/state", Some(&admin_cookie), None);
    assert_eq!(cs, 200);
    let st_json: serde_json::Value = serde_json::from_str(&sb).unwrap();
    let v_colors: Vec<String> = st_json["web_viewers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["annotation_color"].as_str().map(|s| s.to_string()))
        .collect();
    assert!(v_colors.contains(&color1) && v_colors.contains(&color2), "admin viewers must expose colors: {v_colors:?}");

    // 2) Viewer 1 & Viewer 2 draw simultaneously -> Host native overlay + both peers see both colored strokes!
    ws_send_text(&mut ws1, &format!(r#"{{"type":"annotate_start","color":"{color1}","width":4,"laser":false,"x":0.1,"y":0.2}}"#));
    ws_send_text(&mut ws1, r#"{"type":"annotate_move","points":[[0.2,0.3],[0.3,0.4]]}"#);
    ws_send_text(&mut ws1, r#"{"type":"annotate_end"}"#);

    ws_send_text(&mut ws2, &format!(r#"{{"type":"annotate_start","color":"{color2}","width":5,"laser":false,"x":0.6,"y":0.7}}"#));
    ws_send_text(&mut ws2, r#"{"type":"annotate_end"}"#);

    let synced_v1 = wait_annot_state(&mut ws1, |v| {
        v["strokes"].as_array().is_some_and(|arr| arr.len() == 2)
    });
    let stroke_colors: Vec<&str> = synced_v1["strokes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["color"].as_str())
        .collect();
    assert!(stroke_colors.contains(&color1.as_str()) && stroke_colors.contains(&color2.as_str()));

    // Verify Host native overlay received display_id=1 update with both viewer strokes
    let overlay_has_both = mock
        .recorded_annotation_updates
        .lock()
        .unwrap()
        .iter()
        .any(|(did, json)| *did == 1 && json.contains(&color1) && json.contains(&color2));
    assert!(overlay_has_both, "native overlay on display 1 must receive both viewers' strokes");

    // 3) Reverse direction: Host enables local drawing mode on main & draws with mouse -> Viewers receive Host's stroke!
    let (ch, _, hb) = http_json(
        admin_addr,
        "POST",
        "/api/admin/annotations/host-draw",
        Some(&admin_cookie),
        Some(r##"{"screen_id":"main","enabled":true,"color":"#C85C5C","laser":false}"##),
    );
    assert_eq!(ch, 200, "host-draw failed: {hb}");
    mock.emit_host_annotation_event(1, 0, 0.5, 0.5);
    mock.emit_host_annotation_event(1, 1, 0.55, 0.55);
    mock.emit_host_annotation_event(1, 2, 0.55, 0.55);

    let after_host = wait_annot_state(&mut ws2, |v| {
        v["strokes"]
            .as_array()
            .is_some_and(|arr| arr.len() == 3 && arr.iter().any(|s| s["author_id"] == 0 && s["color"] == "#C85C5C"))
    });
    assert_eq!(after_host["host_drawing"], true);

    // Esc exits Host drawing mode cleanly
    mock.emit_host_annotation_event(1, 3, 0.0, 0.0);
    let after_esc = wait_annot_state(&mut ws2, |v| v["host_drawing"] == false);
    assert_eq!(after_esc["host_drawing"], false);

    // 4) Viewer 1 undo removes ONLY Viewer 1's stroke (Viewer 2 & Host strokes stay)
    ws_send_text(&mut ws1, r#"{"type":"annotate_undo"}"#);
    let after_undo = wait_annot_state(&mut ws1, |v| {
        v["strokes"]
            .as_array()
            .is_some_and(|arr| arr.len() == 2 && arr.iter().any(|s| s["author_id"] == 0))
    });
    assert!(
        !after_undo["strokes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["color"].as_str() == Some(color1.as_str())),
        "viewer 1 undo must remove only viewer 1's stroke"
    );

    // 5) Unified Host Global Hotkey Manager: annotation controls + edge-gesture actions!
    let (chk_status, _, chk_body) = http_json(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(
            r#"{"global_hotkeys":[
                {"id":"annot-draw","enabled":true,"keys":"cmd+shift+a","action":{"kind":"toggle_host_draw"}},
                {"id":"annot-toggle","enabled":true,"keys":"ctrl+alt+p","action":{"kind":"toggle_annotations_enabled"}},
                {"id":"annot-clear","enabled":true,"keys":"ctrl+alt+k","action":{"kind":"clear_all_annotations"}},
                {"id":"hk-input","enabled":true,"keys":"ctrl+alt+i","action":{"kind":"toggle_input"}},
                {"id":"hk-lock","enabled":true,"keys":"ctrl+alt+l","action":{"kind":"lock_host"}}
            ]}"#,
        ),
    );
    assert_eq!(chk_status, 200, "save global_hotkeys failed: {chk_body}");
    assert!(
        mock.recorded_global_hotkeys
            .lock()
            .unwrap()
            .last()
            .is_some_and(|b| {
                b.len() == 5
                    && b[0] == (0, 0x00, idis::protocol::messages::KEY_MOD_SHIFT | idis::protocol::messages::KEY_MOD_META)
                    && b[2] == (2, 0x28, idis::protocol::messages::KEY_MOD_CTRL | idis::protocol::messages::KEY_MOD_ALT)
                    && b[3] == (3, 0x22, idis::protocol::messages::KEY_MOD_CTRL | idis::protocol::messages::KEY_MOD_ALT)
            }),
        "custom global hotkeys must be pushed to platform backend"
    );

    // Slot 0 (toggle_host_draw on main display=1): enables Host draw, then pauses Host draw keeping strokes
    mock.emit_global_hotkey(0, 1);
    let hk_draw_on = wait_annot_state(&mut ws2, |v| v["host_drawing"] == true);
    assert_eq!(hk_draw_on["host_drawing"], true);
    mock.emit_global_hotkey(0, 1);
    let hk_draw_off = wait_annot_state(&mut ws2, |v| v["host_drawing"] == false);
    assert_eq!(hk_draw_off["host_drawing"], false);
    assert_eq!(hk_draw_off["strokes"].as_array().unwrap().len(), 2, "pausing host draw keeps existing strokes");

    // Slot 1 (toggle_annotations_enabled): globally pauses then resumes annotations
    mock.emit_global_hotkey(1, 1);
    let hk_paused = wait_annot_state(&mut ws2, |v| v["enabled"] == false);
    assert_eq!(hk_paused["enabled"], false);
    mock.emit_global_hotkey(1, 1);
    let hk_resumed = wait_annot_state(&mut ws2, |v| v["enabled"] == true);
    assert_eq!(hk_resumed["enabled"], true);

    // Slot 2 (clear_all_annotations): clears all strokes across all screens
    mock.emit_global_hotkey(2, 1);
    let after_hk_clear = wait_annot_state(&mut ws1, |v| {
        v["strokes"].as_array().is_some_and(|arr| arr.is_empty())
    });
    assert!(after_hk_clear["strokes"].as_array().unwrap().is_empty());

    // Slot 3 (edge-gesture action `toggle_input` via global hotkey) + API test trigger (`POST /api/admin/hotkeys/trigger`)
    let was_input = reg.is_input_allowed();
    mock.emit_global_hotkey(3, 1);
    let mut toggled_ok = false;
    for _ in 0..40 {
        if reg.is_input_allowed() == !was_input {
            toggled_ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(toggled_ok, "global hotkey slot 3 must execute edge-gesture ToggleInput action");

    let locks_before = mock.lock_host_screen_calls.load(Ordering::Acquire);
    let (ct, _, tb) = http_json(
        admin_addr,
        "POST",
        "/api/admin/hotkeys/trigger",
        Some(&admin_cookie),
        Some(r#"{"id":"hk-lock"}"#),
    );
    assert_eq!(ct, 200, "hotkeys/trigger failed: {tb}");
    assert_eq!(
        mock.lock_host_screen_calls.load(Ordering::Acquire),
        locks_before + 1,
        "API hotkeys/trigger must execute LockHost action"
    );
    // Unlock mock host screen after testing LockHost so subsequent iPad annotation test runs unlocked
    mock.screen_locked.store(false, Ordering::Release);
    reg.on_host_screen_lock_changed(false);

    // 6) Native iPad App cursor-free direct draw + collision-free color + edge gesture toggle/clear
    let wifi_cfg = test_config();
    let mut wifi = start_wifi_server(wifi_cfg, mock.clone(), reg.clone(), stop.clone())
        .expect("start wifi for ipad annotation test");
    let mut tel = TcpStream::connect(wifi.telemetry_addr).expect("connect ipad telemetry");
    tel.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write_canal_block(
        &mut tel,
        &make_handshake_packet_custom("uid-annot-ipad", "AnnotPad", 1024, 768, "5"),
    )
    .expect("send handshake");
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let mut data_ch = TcpStream::connect(wifi.data_addr).expect("connect ipad data");
    data_ch.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    // Wait until iPad session is authorized & streaming
    let mut ipad_key = String::new();
    let mut ipad_color = String::new();
    for _ in 0..40 {
        let snaps = reg.list_sessions();
        if let Some(s) = snaps.iter().find(|s| s.authorized && s.streaming) {
            ipad_key = s.key.clone();
            ipad_color = s.annotation_color.clone();
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(!ipad_key.is_empty(), "iPad must connect and authorize");
    assert_ne!(ipad_color, color1, "iPad color must not collide with viewer 1");
    assert_ne!(ipad_color, color2, "iPad color must not collide with viewer 2");
    assert_ne!(ipad_color, "#C85C5C", "iPad color must not collide with Host 茜红");

    // Enable iPad direct-draw via Admin API & verify touch draws WITHOUT injecting any host mouse events!
    let inputs_before = mock.recorded_inputs.lock().unwrap().len();
    let (ci, _, ib) = http_json(
        admin_addr,
        "POST",
        "/api/admin/annotations/ipad-draw",
        Some(&admin_cookie),
        Some(&serde_json::json!({ "key": ipad_key, "enabled": true }).to_string()),
    );
    assert_eq!(ci, 200, "ipad-draw enable failed: {ib}");
    // Send iPad MouseDown -> MouseDragged -> MouseUp via real iDisplay touch protocol packets on data channel
    write_canal_block(&mut data_ch, &make_touch_event_bytes(0, 200.0, 200.0)).expect("send ipad touch down");
    write_canal_block(&mut data_ch, &make_touch_event_bytes(1, 400.0, 300.0)).expect("send ipad touch drag");
    write_canal_block(&mut data_ch, &make_touch_event_bytes(3, 400.0, 300.0)).expect("send ipad touch up");

    let mut ipad_drew = false;
    for _ in 0..40 {
        let snap = reg.annotation_admin_snapshot();
        if snap.total_strokes >= 1 {
            ipad_drew = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(ipad_drew, "iPad direct-draw touches must create annotation stroke");
    assert_eq!(
        mock.recorded_inputs.lock().unwrap().len(),
        inputs_before,
        "iPad direct-draw must NEVER inject host mouse events or steal host cursor"
    );

    // Admin clear wipes all strokes & exits iPad draw mode
    let (cc, _, _) = http_json(
        admin_addr,
        "POST",
        "/api/admin/annotations/clear",
        Some(&admin_cookie),
        Some(r#"{}"#),
    );
    assert_eq!(cc, 200);
    assert_eq!(reg.annotation_admin_snapshot().total_strokes, 0);

    // 7) Phase 1 closed-loop: annotation approval, non-controller clear-self isolation,
    //    unified interaction hotkeys persistence + WS push, and host-draw vs remote-control exclusion.
    let (cap_code, _, cap_body) = http_json(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"allow_annotations":true,"annotation_require_approval":true,"web_control_toggle_hotkey":"ctrl+shift+q","exit_annotation_hotkey":"ctrl+esc"}"#),
    );
    assert_eq!(cap_code, 200, "save Phase 1 annotation/hotkey settings failed: {cap_body}");
    assert!(reg.is_annotation_approval_required());
    assert_eq!(reg.web_control_toggle_hotkey(), "ctrl+shift+q");
    assert_eq!(reg.exit_annotation_hotkey(), "ctrl+esc");
    let yaml_saved = std::fs::read_to_string(&cfg_path).unwrap();
    let parsed_cfg = idis::user_config::UserConfigFile::from_yaml_str(&yaml_saved).unwrap();
    assert!(parsed_cfg.annotation_require_approval);
    assert_eq!(parsed_cfg.web_control_toggle_hotkey, "ctrl+shift+q");
    assert_eq!(parsed_cfg.exit_annotation_hotkey, "ctrl+esc");

    // Viewer 1 (unapproved non-controller) cannot draw before approval, receives updated hotkeys
    let st_req = wait_annot_state(&mut ws1, |v| {
        v.get("require_approval").and_then(|b| b.as_bool()) == Some(true)
            && v.get("control_toggle_hotkey").and_then(|s| s.as_str()) == Some("ctrl+shift+q")
            && v.get("exit_annotation_hotkey").and_then(|s| s.as_str()) == Some("ctrl+esc")
    });
    assert_eq!(st_req.get("can_annotate").and_then(|b| b.as_bool()), Some(false));
    assert_eq!(st_req.get("can_clear_all").and_then(|b| b.as_bool()), Some(false));
    ws_send_text(&mut ws1, r#"{"type":"annotate_start","x":0.2,"y":0.2,"width":4,"laser":false}"#);
    ws_send_text(&mut ws1, r#"{"type":"annotate_end"}"#);
    thread::sleep(Duration::from_millis(80));
    assert_eq!(
        reg.annotation_admin_snapshot().total_strokes,
        0,
        "unapproved viewer must be blocked when annotation_require_approval=true"
    );

    // Viewer 1 sends annotate_request -> Admin sees annotation_requested=true and grants via /api/admin/viewers/annotate
    ws_send_text(&mut ws1, r#"{"type":"annotate_request"}"#);
    let _ = wait_annot_state(&mut ws1, |v| {
        v.get("annotation_requested").and_then(|b| b.as_bool()) == Some(true)
    });
    let v1_id = reg.list_web_viewers().into_iter().find(|v| v.annotation_requested).map(|v| v.id).expect("viewer 1 requested annotation");
    let v2_id = reg.list_web_viewers().into_iter().find(|v| v.id != v1_id).map(|v| v.id).expect("viewer 2 exists");
    let (cg1, _, gb1) = http_json(
        admin_addr,
        "POST",
        "/api/admin/viewers/annotate",
        Some(&admin_cookie),
        Some(&serde_json::json!({ "id": v1_id, "action": "grant" }).to_string()),
    );
    assert_eq!(cg1, 200, "grant viewer 1 annotate failed: {gb1}");
    let (cg2, _, gb2) = http_json(
        admin_addr,
        "POST",
        "/api/admin/viewers/annotate",
        Some(&admin_cookie),
        Some(&serde_json::json!({ "id": v2_id, "action": "grant" }).to_string()),
    );
    assert_eq!(cg2, 200, "grant viewer 2 annotate failed: {gb2}");
    let _ = wait_annot_state(&mut ws1, |v| v.get("can_annotate").and_then(|b| b.as_bool()) == Some(true));

    // Both viewers draw; non-controller viewer 1 sending scope="all" MUST ONLY clear own stroke!
    ws_send_text(&mut ws1, r#"{"type":"annotate_start","x":0.15,"y":0.15,"width":4,"laser":false}"#);
    ws_send_text(&mut ws1, r#"{"type":"annotate_end"}"#);
    ws_send_text(&mut ws2, r#"{"type":"annotate_start","x":0.65,"y":0.65,"width":4,"laser":false}"#);
    ws_send_text(&mut ws2, r#"{"type":"annotate_end"}"#);
    let _ = wait_annot_state(&mut ws1, |v| {
        v.get("strokes").and_then(|s| s.as_array()).map(|a| a.len()).unwrap_or(0) == 2
    });
    ws_send_text(&mut ws1, r#"{"type":"annotate_clear","scope":"all"}"#);
    let after_non_ctrl_clear = wait_annot_state(&mut ws1, |v| {
        v.get("strokes").and_then(|s| s.as_array()).map(|a| a.len()).unwrap_or(0) == 1
    });
    let remaining_author = after_non_ctrl_clear["strokes"][0]["author_id"].as_u64().unwrap();
    assert_eq!(remaining_author, v2_id, "non-controller scope=all MUST preserve other viewer's stroke");

    // Host draw mode freezes remote keyboard/mouse input until exited, and pushes dynamic exit_hotkey_label
    reg.set_input_allowed(true);
    assert!(reg.set_web_viewer_control(v1_id, true).unwrap());
    let (chd, _, hdb) = http_json(
        admin_addr,
        "POST",
        "/api/admin/annotations/host-draw",
        Some(&admin_cookie),
        Some(r##"{"screen_id":"main","enabled":true,"color":"#C85C5C","laser":false}"##),
    );
    assert_eq!(chd, 200, "enable host draw failed: {hdb}");
    assert!(reg.is_host_draw_active());
    let inputs_before_freeze = mock.recorded_inputs.lock().unwrap().len();
    let injected_while_host_draw = reg
        .inject_web_viewer_normalized_input(
            v1_id,
            "mouse_down",
            Some(0.1),
            Some(0.1),
            false,
            0.0,
            0.0,
            None,
            None,
            None,
            0,
        )
        .unwrap();
    assert!(!injected_while_host_draw, "remote mouse_down MUST return false while host draw is active");
    assert_eq!(
        mock.recorded_inputs.lock().unwrap().len(),
        inputs_before_freeze,
        "remote keyboard/mouse input MUST be frozen while host draw mode is active"
    );
    let (chd_off, _, _) = http_json(
        admin_addr,
        "POST",
        "/api/admin/annotations/host-draw",
        Some(&admin_cookie),
        Some(r#"{"screen_id":"main","enabled":false}"#),
    );
    assert_eq!(chd_off, 200);
    assert!(!reg.is_host_draw_active());

    drop(data_ch);
    drop(tel);
    drop(ws1);
    drop(ws2);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    wifi.stop();
    web.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn phase2_dual_layer_hud_and_privacy_blur_non_bypassable_e2e() {
    use idis::platform::ShareableWindowInfo;
    use idis::web::{start_web_server, LogBuffer};

    let dir = std::env::temp_dir().join(format!(
        "idis_phase2_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("idis.yaml");

    let mut cfg = test_config();
    cfg.web = true;
    cfg.web_bind = "127.0.0.1:0".to_string();
    cfg.max_web_viewers = 4;
    cfg.allow_input = true;
    cfg.web_screen_mode = Some(idis::config::WebScreenMode::Main);
    cfg.config_file = Some(cfg_path.to_string_lossy().into_owned());

    let mock = Arc::new(MockBackend::default());
    mock.shareable_windows.lock().unwrap().push(ShareableWindowInfo {
        id: 777,
        app: "SecretChat".to_string(),
        title: "Confidential".to_string(),
        width: 800,
        height: 600,
        on_screen: true,
    });
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    SessionRegistry::attach_global_hotkey_dispatcher(&reg);
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("p2adm99".to_string()),
        Some("p2view99".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .expect("start web");
    let admin_addr = web.addr;

    fn http_call_full(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Vec<String>, String) {
        use std::io::{Read, Write};
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let set_cookies = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("set-cookie") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .collect();
        (code, set_cookies, resp_body.to_string())
    }

    let (cl, hl, _) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "p2adm99").as_str()),
    );
    assert_eq!(cl, 200);
    let admin_cookie = hl
        .iter()
        .find_map(|h| h.split(';').next().filter(|p| p.starts_with("idis_admin=")))
        .unwrap()
        .to_string();

    // 1) Mark window:777 privacy blurred -> collaboration overlay receives privacy_window_ids=[777],
    //    and single-window browse is HARD-BLOCKED!
    let (cb, _, bb) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/windows/privacy-blur",
        Some(&admin_cookie),
        Some(r#"{"window_id":777,"blurred":true}"#),
    );
    assert_eq!(cb, 200, "privacy-blur POST failed: {bb}");
    assert!(reg.is_window_privacy_protected(777));
    assert!(
        mock.recorded_annotation_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(_, j)| j.contains(r#""privacy_blur_enabled":true"#) && j.contains("[777]")),
        "collaboration overlay must receive privacy_window_ids=[777]"
    );

    let (cbr, _, bbr) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/screens/browse",
        Some(&admin_cookie),
        Some(r#"{"screen_id":"window:777"}"#),
    );
    assert_eq!(cbr, 400, "privacy-blurred window MUST hard-block single-window browse: {bbr}");
    assert!(bbr.contains("窗口遮罩"), "error message should explain window mask block: {bbr}");

    // 2) Turn privacy blur off -> viewer switches onto window:777 -> re-enabling privacy blur
    //    immediately evicts/switches that viewer off window:777!
    let (c_off, _, _) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/windows/privacy-blur",
        Some(&admin_cookie),
        Some(r#"{"enabled":false}"#),
    );
    assert_eq!(c_off, 200);
    let sub = reg
        .subscribe_web_stream("127.0.0.1:50001".parse().unwrap(), Some("fp:p2v1".into()))
        .expect("subscribe viewer");
    let vid = sub.id;
    assert!(reg.set_web_viewer_target_screen(vid, Some("window:777")).is_ok());
    let (c_on, _, b_on) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/windows/privacy-blur",
        Some(&admin_cookie),
        Some(r#"{"enabled":true}"#),
    );
    assert_eq!(c_on, 200, "re-enable privacy blur failed: {b_on}");
    let v_on: serde_json::Value = serde_json::from_str(&b_on).unwrap();
    assert!(v_on["evicted_viewers"].as_u64().unwrap_or(0) >= 1, "re-enabling privacy blur must evict/switch viewer off window:777: {b_on}");
    let cur_target = reg
        .list_web_viewers()
        .into_iter()
        .find(|v| v.id == vid)
        .and_then(|v| v.target_screen);
    assert_ne!(cur_target.as_deref(), Some("window:777"), "viewer must no longer target privacy-blurred window:777");

    // 3) Identify Displays pushes Host-only HUD `identify` card
    mock.recorded_host_hud_updates.lock().unwrap().clear();
    let (cid, _, bid) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/displays/identify",
        Some(&admin_cookie),
        Some(r#"{}"#),
    );
    assert_eq!(cid, 200, "displays/identify failed: {bid}");
    assert!(
        mock.recorded_host_hud_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(_, j)| j.contains(r#""identify""#) && j.contains(r#""number":1"#)),
        "POST /api/admin/displays/identify must push identify card to Host HUD"
    );

    // 4) Remote keyboard/mouse mouse_down emits click ripple; low_power keeps privacy blur ON while suppressing ripples
    assert!(reg.set_web_viewer_control(vid, true).unwrap());
    mock.recorded_annotation_updates.lock().unwrap().clear();
    let ok_inj = reg
        .inject_web_viewer_normalized_input(vid, "down", Some(0.4), Some(0.5), false, 0.0, 0.0, None, None, None, 0)
        .unwrap();
    assert!(ok_inj);
    assert!(
        mock.recorded_annotation_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(_, j)| j.contains(r#""ripples":[{"#)),
        "remote mouse_down must emit click ripple to collaboration overlay"
    );

    // 5) Persist host_hud via POST /api/admin/settings & verify low_power never disables privacy blur
    let (chud, _, bhud) = http_call_full(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"host_hud":{"show_osd":false,"show_share_badge":true,"show_click_ripples":false},"low_power":true}"#),
    );
    assert_eq!(chud, 200, "save host_hud & low_power failed: {bhud}");
    assert!(reg.is_window_privacy_protected(777), "low_power MUST NEVER disable window privacy blur");
    let yaml = std::fs::read_to_string(&cfg_path).unwrap();
    let parsed = idis::user_config::UserConfigFile::from_yaml_str(&yaml).unwrap();
    assert!(!parsed.host_hud.show_osd);
    assert!(parsed.host_hud.show_share_badge);
    assert!(!parsed.host_hud.show_click_ripples);

    drop(sub);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

fn phase2_http_call(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&str>,
) -> (u16, Vec<String>, String) {
    use std::io::{Read, Write};
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let b = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
    );
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    if !b.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    req.push_str(b);
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let set_cookies = head
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("set-cookie")
                .then(|| v.trim().to_string())
        })
        .collect();
    (code, set_cookies, resp_body.to_string())
}

#[test]
fn v082_window_mask_rules_ipad_draw_status_card_metrics_and_diagnostics_e2e() {
    use idis::platform::ShareableWindowInfo;
    use idis::web::{start_web_server, LogBuffer};

    let dir = std::env::temp_dir().join(format!(
        "idis_v082_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("idis.yaml");

    let mut cfg = test_config();
    cfg.web = true;
    cfg.web_bind = "127.0.0.1:0".to_string();
    cfg.max_web_viewers = 4;
    cfg.allow_input = true;
    cfg.web_screen_mode = Some(idis::config::WebScreenMode::Main);
    cfg.config_file = Some(cfg_path.to_string_lossy().into_owned());

    let mock = Arc::new(MockBackend::default());
    mock.shareable_windows.lock().unwrap().push(ShareableWindowInfo {
        id: 888,
        app: "SecretChat".to_string(),
        title: "TopSecret Room".to_string(),
        width: 800,
        height: 600,
        on_screen: true,
    });
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    SessionRegistry::attach_global_hotkey_dispatcher(&reg);
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("v082adm9".to_string()),
        Some("v082view".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .expect("start web");
    let admin_addr = web.addr;

    let (cl, hl, _) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "v082adm9").as_str()),
    );
    assert_eq!(cl, 200);
    let admin_cookie = hl
        .iter()
        .find_map(|h| h.split(';').next().filter(|p| p.starts_with("idis_admin=")))
        .unwrap()
        .to_string();

    // 1) Persistent window_mask_groups + window_mask_label + style/color saved to YAML,
    //    rule-matches SecretChat without any ad-hoc window_id blur, hard-blocks browse, and pushes rules+style+color to overlay!
    mock.recorded_annotation_updates.lock().unwrap().clear();
    let (cm, _, bm) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/windows/privacy-blur",
        Some(&admin_cookie),
        Some(
            r##"{"enabled":true,"window_mask_label":"机密遮罩","style":"solid","color":"#1B3A4B","window_mask_groups":[{"id":"g-secret","name":"机密通讯","enabled":true,"label":"请勿偷窥","targets":[{"app":"SecretChat"}]}]}"##,
        ),
    );
    assert_eq!(cm, 200, "window mask rules POST failed: {bm}");
    assert_eq!(reg.window_mask_style(), "solid");
    assert_eq!(reg.window_mask_color(), "#1B3A4B");
    assert!(reg.privacy_blurred_windows().is_empty());
    assert!(reg.is_window_privacy_protected(888));
    let has_overlay_rules = mock
        .recorded_annotation_updates
        .lock()
        .unwrap()
        .iter()
        .any(|(_, j)| {
            j.contains(r#""privacy_mask_label":"机密遮罩""#)
                && j.contains(r#""privacy_mask_style":"solid""#)
                && j.contains(r##""privacy_mask_color":"#1B3A4B""##)
                && j.contains(r#""privacy_window_rules":[{"app":"SecretChat","label":"请勿偷窥"}]"#)
        });
    assert!(
        has_overlay_rules,
        "overlay payload must contain privacy_mask_label, style, color and privacy_window_rules"
    );

    let (cbr, _, bbr) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/screens/browse",
        Some(&admin_cookie),
        Some(r#"{"screen_id":"window:888"}"#),
    );
    assert_eq!(cbr, 400, "rule-matched window MUST hard-block single-window browse: {bbr}");
    assert!(bbr.contains("窗口遮罩"), "error message should mention 窗口遮罩: {bbr}");

    // 2) hotkey_record_cancel_key + F1-F12 across builtin & global hotkeys + allow_annotations=false
    let (cs, _, bs) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(
            r#"{"web_control_toggle_hotkey":"F1","exit_annotation_hotkey":"F2","hotkey_record_cancel_key":"F12","allow_annotations":false,"global_hotkeys":[{"id":"hk-status","enabled":true,"keys":"F1","action":{"kind":"show_screen_status"}}]}"#,
        ),
    );
    assert_eq!(cs, 200, "save v0.8.2 F1-F12 settings failed: {bs}");
    let parsed_yaml =
        idis::user_config::UserConfigFile::from_yaml_str(&std::fs::read_to_string(&cfg_path).unwrap())
            .unwrap();
    assert_eq!(parsed_yaml.web_control_toggle_hotkey, "f1");
    assert_eq!(parsed_yaml.exit_annotation_hotkey, "f2");
    assert_eq!(parsed_yaml.hotkey_record_cancel_key, "f12");
    assert_eq!(parsed_yaml.global_hotkeys[0].keys, "f1");
    assert!(
        mock.recorded_global_hotkeys
            .lock()
            .unwrap()
            .last()
            .is_some_and(|b| b.contains(&(0usize, 0x7A, 0))),
        "standalone F1 global hotkey must bind HIToolbox VK 0x7A with mods=0"
    );
    assert_eq!(parsed_yaml.window_mask_label, "机密遮罩");
    assert_eq!(parsed_yaml.window_mask_groups.len(), 1);

    // 3) iPad direct draw works even when allow_annotations == false!
    let wifi_cfg = test_config();
    let mut wifi = start_wifi_server(wifi_cfg, mock.clone(), reg.clone(), stop.clone())
        .expect("start wifi for ipad direct draw");
    let mut tel = TcpStream::connect(wifi.telemetry_addr).expect("connect ipad telemetry");
    tel.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write_canal_block(
        &mut tel,
        &make_handshake_packet_custom("uid-v082-ipad", "V082Pad", 1024, 768, "5"),
    )
    .expect("send handshake");
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let mut data_ch = TcpStream::connect(wifi.data_addr).expect("connect ipad data");
    data_ch.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut ipad_key = String::new();
    for _ in 0..40 {
        if let Some(s) = reg.list_sessions().into_iter().find(|s| s.authorized && s.streaming) {
            ipad_key = s.key;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(!ipad_key.is_empty(), "simulated iPad must authorize");

    let (cid, _, bid) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/annotations/ipad-draw",
        Some(&admin_cookie),
        Some(&serde_json::json!({ "key": ipad_key, "enabled": true }).to_string()),
    );
    assert_eq!(cid, 200, "iPad direct draw MUST succeed when allow_annotations=false: {bid}");
    assert!(reg.is_ipad_annotation_drawing(&ipad_key));
    assert!(reg.ipad_annotation_start(&ipad_key, 0.3, 0.4));
    assert!(reg.ipad_annotation_finish(&ipad_key));

    // Trigger straight edge gesture on iPad so edge gesture metric increments
    write_canal_block(&mut data_ch, &make_touch_event_bytes(0, 1012.0, 150.0)).unwrap();
    write_canal_block(&mut data_ch, &make_touch_event_bytes(1, 720.0, 154.0)).unwrap();
    write_canal_block(&mut data_ch, &make_touch_event_bytes(3, 720.0, 154.0)).unwrap();
    thread::sleep(Duration::from_millis(80));

    // 3b) Per-client annotation clear (`session_key` clears ONLY that iPad's strokes, leaving host/other strokes intact)
    reg.set_allow_annotations(true);
    assert!(reg.ipad_annotation_start(&ipad_key, 0.2, 0.2));
    assert!(reg.ipad_annotation_append(&ipad_key, 0.4, 0.4));
    assert!(reg.ipad_annotation_finish(&ipad_key));
    let sess_before_clear = reg
        .list_sessions()
        .into_iter()
        .find(|s| s.key == ipad_key)
        .expect("iPad session listed");
    assert!(
        sess_before_clear.annotation_strokes >= 1,
        "iPad session must report active annotation_strokes >= 1"
    );
    let clear_body = serde_json::json!({ "session_key": ipad_key }).to_string();
    let (cc, _, bc) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/annotations/clear",
        Some(&admin_cookie),
        Some(&clear_body),
    );
    assert_eq!(cc, 200, "per-session annotation clear failed: {bc}");
    let sess_after_clear = reg
        .list_sessions()
        .into_iter()
        .find(|s| s.key == ipad_key)
        .expect("iPad session still listed");
    assert_eq!(
        sess_after_clear.annotation_strokes, 0,
        "per-session clear must zero that iPad's annotation_strokes"
    );

    // 4) Host draw ON emits transient OSD and NEVER emits persistent draw_pill;
    //    live brush color & laser updates via POST /api/admin/annotations/host-draw (without `enabled`)
    //    take effect immediately on active host_draw + native overlay without re-emitting OSD,
    //    and are remembered for subsequent ToggleHostDraw re-entry;
    //    GlobalHotkeyAction::ShowScreenStatus pushes status_card to Host HUD!
    mock.recorded_host_hud_updates.lock().unwrap().clear();
    let (chd, _, bhd) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/annotations/host-draw",
        Some(&admin_cookie),
        Some(r#"{"screen_id":"main","enabled":true}"#),
    );
    assert_eq!(chd, 200, "host-draw enable failed: {bhd}");
    {
        let huds = mock.recorded_host_hud_updates.lock().unwrap();
        assert!(
            huds.iter().any(|(_, j)| j.contains("已开启本机涂鸦")),
            "enabling host draw must emit brief OSD"
        );
        assert!(
            huds.iter().all(|(_, j)| !j.contains("draw_pill")),
            "Host HUD must never emit persistent draw_pill"
        );
    }

    mock.recorded_annotation_updates.lock().unwrap().clear();
    mock.recorded_host_hud_updates.lock().unwrap().clear();
    let (cbu, _, bbu) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/annotations/host-draw",
        Some(&admin_cookie),
        Some(r##"{"screen_id":"main","color":"#5286B8","laser":true}"##),
    );
    assert_eq!(cbu, 200, "live host brush update failed: {bbu}");
    let snap_after_brush = reg.annotation_admin_snapshot();
    assert_eq!(snap_after_brush.host_brush_color, "#5286B8");
    assert!(snap_after_brush.host_brush_laser);
    let hd_after_brush = snap_after_brush.host_draw.as_ref().expect("host_draw stays active");
    assert_eq!(hd_after_brush.color, "#5286B8");
    assert!(hd_after_brush.laser);
    assert!(
        mock.recorded_annotation_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(_, j)| j.contains(r##""draw_color":"#5286B8""##) && j.contains(r#""draw_laser":true"#)),
        "live brush update must push updated draw_color & draw_laser to native overlay immediately"
    );
    assert!(
        mock.recorded_host_hud_updates
            .lock()
            .unwrap()
            .iter()
            .all(|(_, j)| !j.contains("已开启本机涂鸦")),
        "live brush update must not spam start-draw OSD"
    );
    // Pause and re-enable without color/laser (as ToggleHostDraw hotkey does) -> preserves chosen color & laser
    let (cpause, _, _) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/annotations/host-draw",
        Some(&admin_cookie),
        Some(r#"{"screen_id":"main","enabled":false}"#),
    );
    assert_eq!(cpause, 200);
    let (cresume, _, _) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/annotations/host-draw",
        Some(&admin_cookie),
        Some(r#"{"screen_id":"main","enabled":true}"#),
    );
    assert_eq!(cresume, 200);
    let hd_resumed = reg.annotation_admin_snapshot().host_draw.expect("host_draw resumed");
    assert_eq!(hd_resumed.color, "#5286B8", "resumed host_draw must remember chosen color");
    assert!(hd_resumed.laser, "resumed host_draw must remember laser pen state");

    mock.recorded_host_hud_updates.lock().unwrap().clear();
    let (ct, _, bt) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/hotkeys/trigger",
        Some(&admin_cookie),
        Some(r#"{"id":"hk-status"}"#),
    );
    assert_eq!(ct, 200, "trigger ShowScreenStatus failed: {bt}");
    let has_status_card = mock
        .recorded_host_hud_updates
        .lock()
        .unwrap()
        .iter()
        .any(|(did, j)| {
            *did == 1
                && j.contains(r#""status_card""#)
                && j.contains(r#""duration_ms":7000"#)
                && j.contains("全局屏幕状态总览")
                && j.contains("iPad/虚拟屏")
                && j.contains("网页观众")
                && j.contains("窗口遮罩")
                && j.contains("安全状态")
                && j.contains("主机模式")
                && !j.contains("draw_pill")
        });
    assert!(has_status_card, "ShowScreenStatus must push global main-display status_card without draw_pill");

    // 5) Prometheus /metrics exposes new v0.8.2 feature counters
    let (cmet, _, bmet) = phase2_http_call(admin_addr, "GET", "/metrics", Some(&admin_cookie), None);
    assert_eq!(cmet, 200, "/metrics failed");
    for metric_name in [
        "idis_window_mask_blocked_shares_total",
        "idis_annotations_strokes_total",
        "idis_global_hotkeys_triggered_total",
        "idis_edge_gestures_triggered_total",
    ] {
        assert!(
            bmet.contains(metric_name),
            "/metrics must expose {metric_name}"
        );
    }

    // 6) Diagnostics analyze surfaces live probes: pending annotation request & non-overlay window mask warning
    reg.set_allow_annotations(true);
    reg.set_annotation_require_approval(true);
    let sub = reg
        .subscribe_web_stream("127.0.0.1:50099".parse().unwrap(), Some("fp:v082v".into()))
        .expect("subscribe viewer");
    assert!(reg.viewer_request_annotation(sub.id));
    mock.supports_native_annotation_overlay
        .store(false, Ordering::Release);

    let (cdiag, _, bdiag) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&admin_cookie),
        Some(r#"{"symptom":"auto"}"#),
    );
    assert_eq!(cdiag, 200, "diagnostics analyze failed: {bdiag}");
    assert!(
        bdiag.contains("等待屏幕涂鸦权限审批"),
        "diagnostics must surface pending annotation request probe: {bdiag}"
    );
    assert!(
        bdiag.contains("当前平台不支持原生窗口遮罩层"),
        "diagnostics must surface non-overlay window mask warning probe: {bdiag}"
    );

    drop(sub);
    drop(data_ch);
    drop(tel);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    wifi.stop();
    web.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn admin_screen_direct_redirect_auto_opens_viewer_and_sets_controller_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    const TEST_UA: &str =
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0 Safari/537.36";

    fn raw_http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        host_header: Option<&str>,
        cookie: Option<&str>,
        json_body: Option<&str>,
    ) -> (u16, String, Vec<String>, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let host_val = host_header
            .map(str::to_string)
            .unwrap_or_else(|| addr.to_string());
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_val}\r\nUser-Agent: {TEST_UA}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if let Some(body) = json_body {
            req.push_str(&format!(
                "Origin: http://{host_val}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ));
        } else {
            req.push_str("\r\n");
        }
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let set_cookies: Vec<String> = head
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("set-cookie")
                    .then(|| v.trim().to_string())
            })
            .collect();
        (code, head.to_string(), set_cookies, body.to_string())
    }

    fn open_viewer_ws(addr: SocketAddr, cookie: &str) -> TcpStream {
        let mut ws = TcpStream::connect(addr).unwrap();
        ws.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET /ws/stream HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nUser-Agent: {TEST_UA}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n"
        );
        ws.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        while !hdr.ends_with(b"\r\n\r\n") {
            let mut b1 = [0u8; 1];
            ws.read_exact(&mut b1).unwrap();
            hdr.push(b1[0]);
        }
        let hdr_str = String::from_utf8_lossy(&hdr);
        assert!(
            hdr_str.contains("101 Switching Protocols"),
            "expected 101 Switching Protocols, got: {hdr_str}"
        );
        ws
    }

    fn header_value(head: &str, name: &str) -> Option<String> {
        head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    }

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.max_web_viewers = 0;
    cfg.web_require_approval = true;
    cfg.port_idle_close_secs = 0;

    let reg = Arc::new(SessionRegistry::new(cfg, Arc::new(MockBackend::new())));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("screen-admin-secret".to_string()),
        None,
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;

    assert!(
        web.viewer_addr().is_none(),
        "viewer listener must start closed when view_token=None and max_web_viewers=0"
    );

    // 0) Legacy GET /watch and GET /screen are removed and MUST return 404.
    let (st_legacy_watch, _, _, _) = raw_http(admin_addr, "GET", "/watch", None, None, None);
    assert_eq!(st_legacy_watch, 404, "removed GET /watch must return 404");
    let (st_legacy_screen, _, _, _) = raw_http(admin_addr, "GET", "/screen", None, None, None);
    assert_eq!(st_legacy_screen, 404, "removed GET /screen must return 404");

    // 1) Unauthenticated GET /view?id=main (and /view?id=vd:1, /view) redirects to /?next=... without opening viewer port.
    let (st_unauth, h_unauth, sc_unauth, body_unauth) = raw_http(
        admin_addr,
        "GET",
        "/view?id=main",
        None,
        None,
        None,
    );
    assert_eq!(st_unauth, 302);
    let loc_unauth = header_value(&h_unauth, "location").expect("missing Location on unauth /view");
    assert_eq!(loc_unauth, "/?next=%2Fview%3Fid%3Dmain");
    assert_eq!(
        header_value(&h_unauth, "cache-control").as_deref(),
        Some("no-store")
    );
    assert!(
        !body_unauth.contains("screenVideo"),
        "unauthenticated Admin /view must never serve viewer.html"
    );
    assert!(
        !sc_unauth.iter().any(|c| c.starts_with("idis_vid=")),
        "unauthenticated /view redirect must not mint idis_vid: {sc_unauth:?}"
    );
    assert!(
        web.viewer_addr().is_none(),
        "unauthenticated /view must NOT open the viewer listener"
    );
    assert_eq!(reg.max_web_viewers(), 0);

    let (st_unauth_vd, h_unauth_vd, _, _) = raw_http(
        admin_addr,
        "GET",
        "/view?id=vd:1",
        None,
        None,
        None,
    );
    assert_eq!(st_unauth_vd, 302);
    assert_eq!(
        header_value(&h_unauth_vd, "location").as_deref(),
        Some("/?next=%2Fview%3Fid%3Dvd%3A1")
    );

    let (st_unauth_plain, h_unauth_plain, _, _) = raw_http(
        admin_addr,
        "GET",
        "/view",
        None,
        None,
        None,
    );
    assert_eq!(st_unauth_plain, 302);
    assert_eq!(
        header_value(&h_unauth_plain, "location").as_deref(),
        Some("/?next=%2Fview")
    );

    // 2) Login as Admin.
    let (st_login, _, sc_login, _) = raw_http(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        None,
        Some(login_body(admin_addr, "screen-admin-secret").as_str()),
    );
    assert_eq!(st_login, 200);
    let admin_cookie = sc_login
        .iter()
        .find(|c| c.starts_with("idis_admin="))
        .expect("admin login must set idis_admin cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Even authenticated GET /watch and GET /screen must return 404.
    let (st_legacy_watch_authed, _, _, _) = raw_http(
        admin_addr,
        "GET",
        "/watch",
        None,
        Some(&admin_cookie),
        None,
    );
    assert_eq!(st_legacy_watch_authed, 404);
    let (st_legacy_screen_authed, _, _, _) = raw_http(
        admin_addr,
        "GET",
        "/screen",
        None,
        Some(&admin_cookie),
        None,
    );
    assert_eq!(st_legacy_screen_authed, 404);

    // 3) Authenticated GET /view with MagicDNS Host opens dynamic viewer port, preserves host,
    //    emits clean /view#token=... (NO fs=1!), sets no-store + no-referrer, mints idis_vid,
    //    trusts browser fingerprint, pins auto_web_control=true, and auto-approves on Viewer port.
    let (st_screen, h_screen, sc_screen, _) = raw_http(
        admin_addr,
        "GET",
        "/view",
        Some("demo-host.ts.net:8787"),
        Some(&admin_cookie),
        None,
    );
    assert_eq!(st_screen, 302);
    let raw_vaddr = web
        .viewer_addr()
        .expect("authenticated GET /view must auto-open the dynamic viewer listener");
    assert!(reg.max_web_viewers() >= 1);
    let viewer_port = raw_vaddr.port();
    let viewer_addr = SocketAddr::from(([127, 0, 0, 1], viewer_port));

    let loc_screen = header_value(&h_screen, "location").expect("missing Location on /view");
    assert!(
        !loc_screen.contains("fs="),
        "GET /view redirect must NEVER emit fs= parameter: {loc_screen}"
    );
    let expected_prefix = format!("http://demo-host.ts.net:{viewer_port}/view?screen=main#token=");
    let view_token = loc_screen
        .strip_prefix(&expected_prefix)
        .unwrap_or_else(|| panic!("unexpected /view Location: {loc_screen}"))
        .to_string();
    assert_eq!(
        view_token.len(),
        16,
        "auto-generated view_token must be 16 hex chars, got: {view_token}"
    );
    assert!(
        view_token.bytes().all(|b| b.is_ascii_hexdigit()),
        "auto-generated view_token must be hex, got: {view_token}"
    );
    assert_eq!(
        header_value(&h_screen, "cache-control").as_deref(),
        Some("no-store")
    );
    assert_eq!(
        header_value(&h_screen, "referrer-policy").as_deref(),
        Some("no-referrer")
    );

    let vid_hdr = sc_screen
        .iter()
        .find(|c| c.starts_with("idis_vid="))
        .expect("authenticated GET /view without existing idis_vid must mint idis_vid");
    assert!(
        vid_hdr.contains("SameSite=Lax"),
        "minted idis_vid must be SameSite=Lax: {vid_hdr}"
    );
    let vid_cookie = vid_hdr.split(';').next().unwrap().to_string();

    // Verify the viewer port accepts the minted view_token, sees this browser as approved,
    // AND trust store marks this fingerprint as trusted + auto_web_control=true (主控设备).
    let login_payload = format!(r#"{{"token":"{view_token}"}}"#);
    let (st_vlogin, _, sc_vlogin, _) = raw_http(
        viewer_addr,
        "POST",
        "/api/view/login",
        None,
        Some(&vid_cookie),
        Some(&login_payload),
    );
    assert_eq!(st_vlogin, 200);
    let view_cookie = sc_vlogin
        .iter()
        .find(|c| c.starts_with("idis_view="))
        .expect("viewer login must set idis_view cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let viewer_cookies = format!("{view_cookie}; {vid_cookie}");
    let (st_status, _, _, b_status) = raw_http(
        viewer_addr,
        "GET",
        "/api/auth/status",
        None,
        Some(&viewer_cookies),
        None,
    );
    assert_eq!(st_status, 200);
    let status_json: serde_json::Value = serde_json::from_str(&b_status).unwrap();
    assert_eq!(status_json["viewer_logged_in"], true);
    assert_eq!(
        status_json["viewer_approved"], true,
        "GET /view must auto-approve the admin browser's idis_vid fingerprint: {status_json}"
    );
    let admin_fp = status_json["viewer_fingerprint"]
        .as_str()
        .expect("missing viewer_fingerprint in /api/auth/status")
        .to_string();
    assert!(
        reg.trust_store().is_trusted(Some(&admin_fp)),
        "GET /view must trust the admin browser fingerprint {admin_fp}"
    );
    assert!(
        reg.trust_store().is_auto_web_control(&admin_fp),
        "GET /view must set auto_web_control=true for the admin browser fingerprint {admin_fp}"
    );

    // Repeat GET /view with existing idis_vid + ?id=display:1: must NOT clobber idis_vid,
    // must reuse token, and must redirect to /view?screen=display:1#token=... (NO fs=).
    let admin_with_vid = format!("{admin_cookie}; {vid_cookie}");
    let (st_screen2, h_screen2, sc_screen2, _) = raw_http(
        admin_addr,
        "GET",
        "/view?id=display:1&fs=0",
        Some("demo-host.ts.net:8787"),
        Some(&admin_with_vid),
        None,
    );
    assert_eq!(st_screen2, 302);
    assert!(
        !sc_screen2.iter().any(|c| c.starts_with("idis_vid=")),
        "GET /view must not clobber an existing idis_vid cookie: {sc_screen2:?}"
    );
    assert_eq!(
        header_value(&h_screen2, "location").as_deref(),
        Some(
            format!(
                "http://demo-host.ts.net:{viewer_port}/view?screen=display:1#token={view_token}"
            )
            .as_str()
        )
    );

    // Fallback ?screen=display:2 when ?id is absent also works without fs=.
    let (st_screen_fb, h_screen_fb, _, _) = raw_http(
        admin_addr,
        "GET",
        "/view?screen=display:2",
        Some("demo-host.ts.net:8787"),
        Some(&admin_with_vid),
        None,
    );
    assert_eq!(st_screen_fb, 302);
    assert_eq!(
        header_value(&h_screen_fb, "location").as_deref(),
        Some(
            format!(
                "http://demo-host.ts.net:{viewer_port}/view?screen=display:2#token={view_token}"
            )
            .as_str()
        )
    );

    // 4) Controller handoff: even when another viewer already holds remote control,
    //    the /view-launched Admin browser immediately receives remote control on WS connect!
    let (st_cfg, _, _, _) = raw_http(
        admin_addr,
        "POST",
        "/api/admin/settings",
        None,
        Some(&admin_cookie),
        Some(r#"{"max_web_viewers":2}"#),
    );
    assert_eq!(st_cfg, 200);

    let other_vid_cookie = "idis_vid=abcdef0123456789abcdef0123456789";
    let (st_ologin, _, sc_ologin, _) = raw_http(
        viewer_addr,
        "POST",
        "/api/view/login",
        None,
        Some(other_vid_cookie),
        Some(&login_payload),
    );
    assert_eq!(st_ologin, 200);
    let other_view_cookie = sc_ologin
        .iter()
        .find(|c| c.starts_with("idis_view="))
        .expect("other viewer login must set idis_view cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let other_cookies = format!("{other_view_cookie}; {other_vid_cookie}");
    let (st_ostatus, _, _, b_ostatus) = raw_http(
        viewer_addr,
        "GET",
        "/api/auth/status",
        None,
        Some(&other_cookies),
        None,
    );
    assert_eq!(st_ostatus, 200);
    let other_status_json: serde_json::Value = serde_json::from_str(&b_ostatus).unwrap();
    let other_fp = other_status_json["viewer_fingerprint"]
        .as_str()
        .expect("missing other viewer_fingerprint")
        .to_string();
    assert_ne!(other_fp, admin_fp);
    reg.trust_device_and_save(&other_fp, "", "Other Browser", "Web Browser")
        .unwrap();

    let ws_other = open_viewer_ws(viewer_addr, &other_cookies);
    let mut other_id = 0;
    for _ in 0..40 {
        if let Some(v) = reg.list_web_viewers().into_iter().next() {
            other_id = v.id;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert_ne!(other_id, 0, "other viewer WS must register in registry");
    assert!(reg.set_web_viewer_control(other_id, true).unwrap());
    assert_eq!(reg.web_controller_id(), other_id);

    // Admin browser hits GET /view (grants one-time immediate control) and connects to /ws/stream.
    let (st_re_screen, _, _, _) = raw_http(
        admin_addr,
        "GET",
        "/view",
        Some("demo-host.ts.net:8787"),
        Some(&admin_with_vid),
        None,
    );
    assert_eq!(st_re_screen, 302);

    let ws_admin = open_viewer_ws(viewer_addr, &viewer_cookies);
    let mut admin_viewer_id = 0;
    for _ in 0..40 {
        if let Some(v) = reg
            .list_web_viewers()
            .into_iter()
            .find(|v| v.id != other_id)
        {
            admin_viewer_id = v.id;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert_ne!(admin_viewer_id, 0, "admin browser WS must register in registry");
    assert_eq!(
        reg.web_controller_id(),
        admin_viewer_id,
        "/view-launched Admin browser must immediately take over remote control from existing controller"
    );
    assert!(reg.is_web_viewer_controller(admin_viewer_id));
    assert!(!reg.is_web_viewer_controller(other_id));
    drop(ws_admin);
    drop(ws_other);

    // 5) Viewer port MUST strictly reject removed GET /screen and GET /watch with 404.
    let (st_viewer_screen, _, _, _) = raw_http(
        viewer_addr,
        "GET",
        "/screen",
        None,
        Some(&viewer_cookies),
        None,
    );
    assert_eq!(st_viewer_screen, 404, "Viewer port must return 404 for GET /screen");
    let (st_viewer_watch, _, _, _) = raw_http(
        viewer_addr,
        "GET",
        "/watch",
        None,
        Some(&viewer_cookies),
        None,
    );
    assert_eq!(st_viewer_watch, 404, "Viewer port must return 404 for GET /watch");

    // 6) Invalid Host header (`evil.com/foo`) falls back safely to 127.0.0.1 without reflecting injected path.
    let (st_bad_host, h_bad_host, _, _) = raw_http(
        admin_addr,
        "GET",
        "/view",
        Some("evil.com/foo"),
        Some(&admin_with_vid),
        None,
    );
    assert_eq!(st_bad_host, 302);
    let loc_bad_host = header_value(&h_bad_host, "location").unwrap();
    assert_eq!(
        loc_bad_host,
        format!("http://127.0.0.1:{viewer_port}/view?screen=main#token={view_token}"),
        "invalid Host header must fall back safely to listen_ip"
    );

    // Bracketed IPv6 Host header is preserved cleanly.
    let (st_v6_host, h_v6_host, _, _) = raw_http(
        admin_addr,
        "GET",
        "/view",
        Some("[::1]:8787"),
        Some(&admin_with_vid),
        None,
    );
    assert_eq!(st_v6_host, 302);
    assert_eq!(
        header_value(&h_v6_host, "location").as_deref(),
        Some(format!("http://[::1]:{viewer_port}/view?screen=main#token={view_token}").as_str())
    );

    // 7) When low_power=true (pause_web_sharing=true), GET /view returns 503 HTML with return link.
    reg.set_low_power(true);
    assert!(reg.is_low_power_web_paused());
    let (st_lp, h_lp, _, body_lp) = raw_http(
        admin_addr,
        "GET",
        "/view",
        Some("demo-host.ts.net:8787"),
        Some(&admin_with_vid),
        None,
    );
    assert_eq!(st_lp, 503);
    assert_eq!(
        header_value(&h_lp, "cache-control").as_deref(),
        Some("no-store")
    );
    assert!(
        header_value(&h_lp, "content-type")
            .unwrap_or_default()
            .contains("text/html"),
        "503 response must be text/html"
    );
    assert!(
        body_lp.contains(r#"<a href="/">返回管理端</a>"#),
        "503 response must include link back to admin console: {body_lp}"
    );

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}

#[test]
fn ipad_disconnect_clears_annotation_draw_mode_and_refreshes_hud_e2e() {
    let mut cfg = test_config();
    cfg.allow_input = true;
    let mock = Arc::new(MockBackend::default());
    let reg = Arc::new(SessionRegistry::new(cfg.clone(), mock.clone()));
    SessionRegistry::attach_global_hotkey_dispatcher(&reg);
    let stop = Arc::new(AtomicBool::new(false));
    let mut wifi = start_wifi_server(cfg, mock.clone(), reg.clone(), stop.clone())
        .expect("start wifi for ipad disconnect annotation test");

    // 1) Connect simulated iPad -> enable direct iPad annotation draw mode.
    let mut tel = TcpStream::connect(wifi.telemetry_addr).expect("connect ipad telemetry");
    tel.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write_canal_block(
        &mut tel,
        &make_handshake_packet_custom("uid-annot-disc", "AnnotDiscPad", 1024, 768, "5"),
    )
    .expect("send handshake");
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let _data_ch = TcpStream::connect(wifi.data_addr).expect("connect ipad data");

    let mut ipad_key = String::new();
    for _ in 0..40 {
        if let Some(s) = reg.list_sessions().into_iter().find(|s| s.authorized && s.streaming) {
            ipad_key = s.key;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(!ipad_key.is_empty(), "simulated iPad must authorize and stream");

    mock.recorded_annotation_updates.lock().unwrap().clear();
    let enabled = reg
        .set_ipad_annotation_draw(&ipad_key, true)
        .expect("enable ipad draw");
    assert!(enabled);
    assert!(reg.is_ipad_annotation_drawing(&ipad_key));
    assert!(
        mock.recorded_annotation_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(_, j)| j.contains(r#""ipad_draw_mode":true"#)),
        "overlay must record ipad_draw_mode:true when enabled"
    );
    // Leave an active stroke unfinished to verify teardown finishes it cleanly.
    assert!(reg.ipad_annotation_start(&ipad_key, 0.25, 0.35));

    // 2) Disconnect iPad -> overlay must receive ipad_draw_mode:false and Host HUD must refresh!
    mock.recorded_annotation_updates.lock().unwrap().clear();
    mock.recorded_host_hud_updates.lock().unwrap().clear();
    reg.close_session(&ipad_key);
    assert!(!reg.is_ipad_annotation_drawing(&ipad_key));
    {
        let annots = mock.recorded_annotation_updates.lock().unwrap();
        assert!(
            annots.iter().any(|(_, j)| j.contains(r#""ipad_draw_mode":false"#)),
            "overlay must receive ipad_draw_mode:false on iPad disconnect: {:?}",
            *annots
        );
    }
    {
        let huds = mock.recorded_host_hud_updates.lock().unwrap();
        assert!(
            !huds.is_empty(),
            "host HUD must be refreshed on iPad disconnect"
        );
    }

    // 3) Host mouse-only pause (kind=3) keeps strokes & emits pause OSD; exit-and-clear (kind=6) wipes all strokes & emits clear OSD.
    reg.admin_set_host_draw("main", true, None, None, None)
        .expect("enable host draw");
    mock.emit_host_annotation_event(1, 0, 0.2, 0.2);
    mock.emit_host_annotation_event(1, 1, 0.4, 0.4);
    mock.emit_host_annotation_event(1, 2, 0.4, 0.4);
    assert!(reg.is_host_draw_active());
    assert!(reg.annotation_admin_snapshot().total_strokes >= 1);

    mock.recorded_annotation_updates.lock().unwrap().clear();
    mock.recorded_host_hud_updates.lock().unwrap().clear();
    mock.emit_host_annotation_event(1, 3, 0.0, 0.0);
    assert!(!reg.is_host_draw_active(), "kind=3 must pause host draw mode");
    assert!(
        reg.annotation_admin_snapshot().total_strokes >= 1,
        "kind=3 pause must keep existing strokes on screen"
    );
    assert!(
        mock.recorded_host_hud_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(_, j)| j.contains("已暂停涂鸦（笔迹已保留）")),
        "kind=3 pause must emit brief pause OSD"
    );

    reg.admin_set_host_draw("main", true, None, None, None)
        .expect("re-enable host draw");
    mock.recorded_host_hud_updates.lock().unwrap().clear();
    mock.emit_host_annotation_event(1, 6, 0.0, 0.0);
    assert!(!reg.is_host_draw_active(), "kind=6 must exit host draw mode");
    assert_eq!(
        reg.annotation_admin_snapshot().total_strokes,
        0,
        "kind=6 exit-and-clear must wipe all strokes"
    );
    assert!(
        mock.recorded_host_hud_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(_, j)| j.contains("已退出涂鸦并清屏")),
        "kind=6 exit-and-clear must emit brief exit+clear OSD"
    );

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    wifi.stop();
}

#[test]
fn windows_firewall_blocked_self_check_and_metrics_e2e() {
    use idis::platform::WindowsFirewallInboundStatus;
    use idis::web::{start_web_server, LogBuffer};

    let mut cfg = test_config();
    cfg.web = true;
    cfg.web_bind = "127.0.0.1:0".to_string();
    cfg.max_web_viewers = 4;
    cfg.no_usb = true;

    let mock = Arc::new(MockBackend::default());
    mock.set_windows_firewall_status(WindowsFirewallInboundStatus::MissingAllowRule);
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("fwadm123".to_string()),
        None,
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .expect("start web");
    let admin_addr = web.addr;

    let (cl, hl, _) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "fwadm123").as_str()),
    );
    assert_eq!(cl, 200);
    let admin_cookie = hl
        .iter()
        .find_map(|h| h.split(';').next().filter(|p| p.starts_with("idis_admin=")))
        .unwrap()
        .to_string();

    // 1) MissingAllowRule -> diagnostics surfaces wifi_transport Error root cause & /metrics reports 1
    let (cd1, _, bd1) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&admin_cookie),
        Some(r#"{"symptom":"auto"}"#),
    );
    assert_eq!(cd1, 200, "diagnostics analyze failed: {bd1}");
    let j1: serde_json::Value = serde_json::from_str(&bd1).expect("valid diagnostics json");
    assert_eq!(j1["overall_status"], "error");
    assert!(
        j1["root_cause_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "wifi_transport"),
        "expected wifi_transport root cause, got: {bd1}"
    );
    assert!(bd1.contains("Windows 防火墙未放行当前路径的 idis.exe 入站连接"));
    assert!(bd1.contains("idis daemon migrate"));

    let (cm1, _, bm1) = phase2_http_call(admin_addr, "GET", "/metrics", Some(&admin_cookie), None);
    assert_eq!(cm1, 200, "/metrics failed");
    assert!(
        bm1.contains("# TYPE idis_windows_firewall_blocked gauge\nidis_windows_firewall_blocked 1\n"),
        "/metrics must expose idis_windows_firewall_blocked 1, got: {bm1}"
    );

    // 2) Flip mock firewall status to Allowed -> wifi_transport converges to ok & /metrics reports 0
    // (Note: inspect wifi_transport specifically rather than global overall_status because sibling
    // parallel tests in protocol_e2e share the process-wide debug_trace ring buffer.)
    mock.set_windows_firewall_status(WindowsFirewallInboundStatus::Allowed);
    let (cd2, _, bd2) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&admin_cookie),
        Some(r#"{"symptom":"auto"}"#),
    );
    assert_eq!(cd2, 200, "diagnostics analyze after fix failed: {bd2}");
    let j2: serde_json::Value = serde_json::from_str(&bd2).expect("valid diagnostics json");
    assert!(
        !j2["root_cause_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "wifi_transport"),
        "wifi_transport must clear from root_cause_ids after fix, got: {bd2}"
    );
    let wifi_node_after = j2["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "wifi_transport")
        .expect("wifi_transport node present");
    assert_eq!(
        wifi_node_after["status"], "ok",
        "wifi_transport must converge to ok after fix, got: {wifi_node_after}"
    );
    assert!(
        !bd2.contains("Windows 防火墙未放行当前路径的 idis.exe 入站连接"),
        "firewall evidence must clear after fix, got: {bd2}"
    );

    let (cm2, _, bm2) = phase2_http_call(admin_addr, "GET", "/metrics", Some(&admin_cookie), None);
    assert_eq!(cm2, 200, "/metrics after fix failed");
    assert!(
        bm2.contains("# TYPE idis_windows_firewall_blocked gauge\nidis_windows_firewall_blocked 0\n"),
        "/metrics must expose idis_windows_firewall_blocked 0 after fix, got: {bm2}"
    );

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}

#[test]
fn dynamic_port_range_applies_to_wifi_and_web_viewer_e2e() {
    use idis::web::{start_web_server, LogBuffer};

    let tmp_cfg = std::env::temp_dir().join(format!(
        "idis_dyn_port_e2e_{}_{}.yaml",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut cfg = test_config();
    cfg.config_file = Some(tmp_cfg.to_string_lossy().to_string());
    cfg.web = true;
    cfg.web_bind = "127.0.0.1:0".to_string();
    cfg.max_web_viewers = 4;
    cfg.no_usb = true;
    cfg.wifi = true;
    cfg.telemetry_port = 0;
    cfg.data_port = 0;

    let mock = Arc::new(MockBackend::default());
    let reg = Arc::new(SessionRegistry::new(cfg.clone(), mock.clone()));
    assert_eq!(reg.dynamic_port_range(), (53434, 59898));

    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("portadm1".to_string()),
        Some("viewpass1".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .expect("start web");
    let admin_addr = web.addr;

    // 1) Default Web Viewer port and Wi-Fi telemetry/data ports must bind inside 53434..=59898
    let v_port_default = web.viewer_addr().expect("viewer listener open").port();
    assert!(
        (53434..=59898).contains(&v_port_default),
        "default Web Viewer port {v_port_default} must be inside 53434..=59898"
    );
    let mut wifi1 = start_wifi_server(cfg.clone(), mock.clone(), reg.clone(), stop.clone())
        .expect("start wifi with default range");
    let tel1 = wifi1.telemetry_addr.port();
    let data1 = wifi1.data_addr.port();
    assert!(
        (53434..=59898).contains(&tel1) && (53434..=59898).contains(&data1),
        "default Wi-Fi ports ({tel1}, {data1}) must be inside 53434..=59898"
    );
    wifi1.stop();

    let (cl, hl, _) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "portadm1").as_str()),
    );
    assert_eq!(cl, 200);
    let admin_cookie = hl
        .iter()
        .find_map(|h| h.split(';').next().filter(|p| p.starts_with("idis_admin=")))
        .unwrap()
        .to_string();

    // 2) Invalid range rejected atomically with 400
    let (cb, _, _) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"dynamic_port_min":55000,"dynamic_port_max":55001}"#),
    );
    assert_eq!(cb, 400, "range with fewer than 3 ports must be rejected");
    assert_eq!(reg.dynamic_port_range(), (53434, 59898));

    // 3) Custom range persisted to YAML, rebinds idle Web Viewer listener & applies to Wi-Fi
    let (cs, _, bs) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"dynamic_port_min":56100,"dynamic_port_max":56140}"#),
    );
    assert_eq!(cs, 200, "saving valid custom port range failed: {bs}");
    assert_eq!(reg.dynamic_port_range(), (56100, 56140));
    let parsed_yaml = idis::user_config::UserConfigFile::from_yaml_str(
        &std::fs::read_to_string(&tmp_cfg).expect("read persisted yaml"),
    )
    .expect("parse yaml");
    assert_eq!(
        (parsed_yaml.dynamic_port_min, parsed_yaml.dynamic_port_max),
        (56100, 56140)
    );

    let v_port_custom = web.viewer_addr().expect("rebound viewer listener").port();
    assert!(
        (56100..=56140).contains(&v_port_custom),
        "idle Web Viewer must seamlessly rebind inside 56100..=56140, got {v_port_custom}"
    );
    let mut wifi2 = start_wifi_server(cfg, mock, reg.clone(), stop.clone())
        .expect("start wifi with custom range");
    assert!(
        (56100..=56140).contains(&wifi2.telemetry_addr.port())
            && (56100..=56140).contains(&wifi2.data_addr.port()),
        "custom Wi-Fi ports ({}, {}) must be inside 56100..=56140",
        wifi2.telemetry_addr.port(),
        wifi2.data_addr.port()
    );
    wifi2.stop();

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_file(&tmp_cfg);
    let _ = std::fs::remove_file(tmp_cfg.with_extension("auth.key"));
}

#[test]
fn linux_firewall_capture_env_degraded_and_channel_metrics_e2e() {
    use idis::platform::{LinuxCaptureEnvStatus, LinuxFirewallInboundStatus};
    use idis::web::{start_web_server, LogBuffer};

    let mut cfg = test_config();
    cfg.web = true;
    cfg.web_bind = "127.0.0.1:0".to_string();
    cfg.max_web_viewers = 4;
    cfg.no_usb = true;
    cfg.wifi = false;
    cfg.dynamic_port_range = "54100-54200".to_string();

    let mock = Arc::new(MockBackend::default());
    mock.set_linux_firewall_status(LinuxFirewallInboundStatus::UfwConfirmedBlocked);
    mock.set_linux_capture_env(LinuxCaptureEnvStatus {
        checked: true,
        ffmpeg_available: false,
        display_missing: true,
        is_wayland: true,
    });
    mock.set_capture_degraded(true);

    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("lnxfw123".to_string()),
        Some("vpass123".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .expect("start web");
    let admin_addr = web.addr;

    let (cl, hl, _) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "lnxfw123").as_str()),
    );
    assert_eq!(cl, 200);
    let admin_cookie = hl
        .iter()
        .find_map(|h| h.split(';').next().filter(|p| p.starts_with("idis_admin=")))
        .unwrap()
        .to_string();

    // 1) Metrics expose host_firewall_blocked=1, capture_degraded=1, wifi_enabled=0, web_viewer_listening=1
    let (cm, _, metrics_body) =
        phase2_http_call(admin_addr, "GET", "/metrics", Some(&admin_cookie), None);
    assert_eq!(cm, 200);
    assert!(metrics_body.contains("idis_host_firewall_blocked 1\n"));
    assert!(metrics_body.contains("idis_host_firewall_unverified 0\n"));
    assert!(metrics_body.contains("idis_capture_degraded 1\n"));
    assert!(metrics_body.contains("idis_wifi_enabled 0\n"));
    assert!(metrics_body.contains("idis_web_viewer_listening 1\n"));

    // 2) Diagnostics CannotConnect flags UFW with configured port range, Wi-Fi disabled, and Linux capture env
    let (cd, _, diag_body) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&admin_cookie),
        Some(r#"{"symptom":"cannot_connect"}"#),
    );
    assert_eq!(cd, 200);
    let diag: serde_json::Value = serde_json::from_str(&diag_body).unwrap();
    assert_eq!(diag["overall_status"], "error");
    assert!(diag_body.contains("sudo ufw allow 54100:54200/tcp"));
    assert!(diag_body.contains("iPad Wi-Fi 无线连接当前未开启"));
    assert!(diag_body.contains("未检测到可用的 ffmpeg"));
    assert!(diag_body.contains("DISPLAY"));
    assert!(diag_body.contains("Wayland"));

    // 3) Switching to UfwUnverifiedDefaultDrop + healthy capture flips gauges cleanly
    mock.set_linux_firewall_status(LinuxFirewallInboundStatus::UfwUnverifiedDefaultDrop);
    mock.set_linux_capture_env(LinuxCaptureEnvStatus {
        checked: true,
        ffmpeg_available: true,
        display_missing: false,
        is_wayland: false,
    });
    mock.set_capture_degraded(false);

    let (cm2, _, metrics_body2) =
        phase2_http_call(admin_addr, "GET", "/metrics", Some(&admin_cookie), None);
    assert_eq!(cm2, 200);
    assert!(metrics_body2.contains("idis_host_firewall_blocked 0\n"));
    assert!(metrics_body2.contains("idis_host_firewall_unverified 1\n"));
    assert!(metrics_body2.contains("idis_capture_degraded 0\n"));

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}

#[test]
fn diagnostics_ws_error_recovers_after_live_web_viewer_streams_e2e() {
    let _diag_trace_guard = DIAG_TRACE_E2E_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn read_ws_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).unwrap();
        let op = hdr[0] & 0x0F;
        let len_code = (hdr[1] & 0x7F) as usize;
        let len = match len_code {
            126 => {
                let mut ext = [0u8; 2];
                stream.read_exact(&mut ext).unwrap();
                u16::from_be_bytes(ext) as usize
            }
            127 => {
                let mut ext = [0u8; 8];
                stream.read_exact(&mut ext).unwrap();
                u64::from_be_bytes(ext) as usize
            }
            n => n,
        };
        let mut payload = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut payload).unwrap();
        }
        (op, payload)
    }

    let mut cfg = test_config();
    cfg.web = true;
    cfg.web_bind = "127.0.0.1:0".to_string();
    cfg.max_web_viewers = 4;
    cfg.no_usb = true;
    cfg.wifi = false;

    let mock = Arc::new(MockBackend::default());
    let reg = Arc::new(SessionRegistry::new(cfg, mock));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("wsrec123".to_string()),
        Some("viewrec1".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .expect("start web");
    let admin_addr = web.addr;
    let viewer_addr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));

    let (cl, hl, _) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "wsrec123").as_str()),
    );
    assert_eq!(cl, 200);
    let admin_cookie = hl
        .iter()
        .find_map(|h| h.split(';').next().filter(|p| p.starts_with("idis_admin=")))
        .unwrap()
        .to_string();

    // 1) Simulate a viewer reporting ws_error (code 1006)
    let (vl, vhl, _) = phase2_http_call(
        viewer_addr,
        "POST",
        "/api/view/login",
        None,
        Some(r#"{"token":"viewrec1"}"#),
    );
    assert_eq!(vl, 200);
    let view_cookie = vhl
        .iter()
        .find_map(|h| h.split(';').next().filter(|p| p.starts_with("idis_view=")))
        .unwrap()
        .to_string();
    let (ce, _, _) = phase2_http_call(
        viewer_addr,
        "POST",
        "/api/debug/event",
        Some(&view_cookie),
        Some(r#"{"event":"ws_error","data":{"code":1006,"got_frame":true}}"#),
    );
    assert_eq!(ce, 200);

    // Ensure subsequent healthy frame has strictly newer millisecond timestamp
    thread::sleep(Duration::from_millis(15));

    // 2) A real Web viewer connects over WS and receives a media frame -> records `web_viewer_stream_healthy`
    let mut ws = TcpStream::connect(viewer_addr).unwrap();
    ws.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let ws_req = format!(
        "GET /ws/stream HTTP/1.1\r\n\
         Host: {viewer_addr}\r\n\
         Origin: http://{viewer_addr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Cookie: {view_cookie}\r\n\r\n"
    );
    ws.write_all(ws_req.as_bytes()).unwrap();
    let mut resp_buf = Vec::new();
    let mut b = [0u8; 1];
    while !resp_buf.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut b).unwrap();
        resp_buf.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&resp_buf).contains("101"));
    let mut media_frames = 0usize;
    for _ in 0..40 {
        let (op, payload) = read_ws_frame(&mut ws);
        if op == 0x2 && !payload.is_empty() && payload[0] == 0x02 {
            media_frames += 1;
            if media_frames >= 2 {
                break;
            }
        }
    }
    assert!(media_frames >= 2, "viewer must receive live fMP4 media frames");
    drop(ws);

    // Wait briefly until server WS thread finishes recording `web_viewer_stream_healthy`
    // (eliminates the tiny race between socket write completion and post-write metric recording).
    let healthy_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while std::time::Instant::now() < healthy_deadline {
        let seen = idis::debug_trace::recent_events().iter().any(|ev| {
            ev.get("cat").and_then(|v| v.as_str()) == Some("lifecycle")
                && ev.get("event").and_then(|v| v.as_str()) == Some("web_viewer_stream_healthy")
        });
        if seen {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    // 3) Diagnostics must now classify the earlier ws_error as Info (已恢复) rather than active Warn
    let (cd, _, diag_body) = phase2_http_call(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&admin_cookie),
        Some(r#"{"symptom":"auto"}"#),
    );
    assert_eq!(cd, 200);
    let diag: serde_json::Value = serde_json::from_str(&diag_body).unwrap();
    let bp = diag["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "browser_player")
        .unwrap();
    assert!(
        bp["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["severity"] == "info"
                && e["summary"].as_str().unwrap_or("").contains("已恢复")),
        "recovered ws_error must downgrade to info (已恢复), got: {bp}"
    );
    assert_ne!(bp["status"], "warn");

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}

#[test]
fn global_hotkey_show_web_qr_opens_port_prefers_lan_and_toggles_hud_e2e() {
    use idis::platform::DisplayBackend;
    use idis::user_config::{GlobalHotkeyAction, GlobalHotkeyEntry};
    use idis::web::{start_web_server, LogBuffer};

    let mut cfg = test_config();
    cfg.max_web_viewers = 0;
    cfg.port_idle_close_secs = 0;
    let mock = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        None,
        None,
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .expect("start web");

    // Start in Low-Power Mode with closed Web viewer port and no passcode.
    reg.set_low_power(true);
    assert!(reg.is_low_power_web_paused());
    assert!(web.viewer_addr().is_none());

    let entry = GlobalHotkeyEntry {
        id: "quick-web-qr".to_string(),
        enabled: true,
        keys: "ctrl+alt+q".to_string(),
        action: GlobalHotkeyAction::ShowWebQr,
    };

    // 1) First press: auto-exits low power, generates passcode, opens viewer listener,
    //    and pushes a valid scannable QR card onto the main display HUD.
    let snap1 = reg.execute_global_hotkey_entry(&entry, 999);
    assert!(snap1.ok, "ShowWebQr hotkey must succeed: {snap1:?}");
    assert!(!reg.is_low_power(), "ShowWebQr must exit low_power when pausing web sharing");
    assert!(reg.max_web_viewers() >= 1);
    let viewer_port = web
        .viewer_addr()
        .expect("ShowWebQr must open Web viewer listener synchronously")
        .port();

    let main_did = mock.main_display_id();
    let hud_raw = mock
        .recorded_host_hud_updates
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(did, _)| *did == main_did)
        .map(|(_, p)| p.clone())
        .expect("main display must receive HUD payload with qr_card");
    let hud: serde_json::Value = serde_json::from_str(&hud_raw).unwrap();
    let qr_card = hud
        .get("qr_card")
        .filter(|v| v.is_object())
        .expect("main display HUD must include qr_card object");
    let size = qr_card["size"].as_u64().unwrap_or(0) as usize;
    let modules = qr_card["modules"].as_str().unwrap_or("");
    let url = qr_card["url"].as_str().unwrap_or("");
    let token = qr_card["token"].as_str().unwrap_or("");
    assert!(size >= 21, "QR code matrix must be >= 21x21, got {size}");
    assert_eq!(modules.len(), size * size, "modules bitstring must match size^2");
    assert!(
        modules.bytes().all(|b| b == b'0' || b == b'1'),
        "modules must only contain 0/1"
    );
    assert!(
        url.contains(&format!(":{viewer_port}/view")),
        "QR card URL must target the opened viewer port {viewer_port}, got {url}"
    );
    assert!(token.len() >= 4, "QR card must include generated view passcode");
    assert!(
        qr_card["subtitle"]
            .as_str()
            .unwrap_or("")
            .contains("退出省电"),
        "subtitle should indicate low-power auto-exit: {qr_card}"
    );

    // 2) Second press while QR card is still visible: toggles QR card OFF immediately.
    let snap2 = reg.execute_global_hotkey_entry(&entry, main_did);
    assert!(snap2.ok, "second ShowWebQr toggle-off must succeed: {snap2:?}");
    let hud_after_raw = mock
        .recorded_host_hud_updates
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(did, _)| *did == main_did)
        .map(|(_, p)| p.clone())
        .unwrap_or_default();
    let hud_after: serde_json::Value = serde_json::from_str(&hud_after_raw).unwrap();
    assert!(
        hud_after["qr_card"].is_null(),
        "second ShowWebQr press must dismiss qr_card from main display HUD: {hud_after}"
    );

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}

#[test]
fn global_hotkey_toggle_wifi_port_opens_and_closes_listener_e2e() {
    use idis::user_config::{GlobalHotkeyAction, GlobalHotkeyEntry};
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};

    fn get_state(addr: std::net::SocketAddr) -> serde_json::Value {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = format!(
            "GET /api/admin/state HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw);
        let (head, body) = text.split_once("\r\n\r\n").expect("http response");
        assert!(head.contains("200 OK"), "GET /api/admin/state failed: {head}");
        serde_json::from_str(body.trim()).expect("state json")
    }

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.max_web_viewers = 0;
    cfg.port_idle_close_secs = 0;
    let reg = Arc::new(SessionRegistry::new(cfg, Arc::new(MockBackend::new())));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        None,
        None,
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .expect("start web");

    let entry = GlobalHotkeyEntry {
        id: "hk-toggle-wifi".to_string(),
        enabled: true,
        keys: "ctrl+alt+w".to_string(),
        action: GlobalHotkeyAction::ToggleWifiPort,
    };
    reg.set_global_hotkeys(vec![entry.clone()]).unwrap();

    // Initially closed.
    let s0 = get_state(web.addr);
    assert_eq!(s0["connection"]["wifi_enabled"], false);

    // 1st press: opens real Wi-Fi listener (telemetry + data ports).
    let snap1 = reg.execute_global_hotkey_entry(&entry, 1);
    assert!(snap1.ok, "first ToggleWifiPort must open listener: {snap1:?}");
    let s1 = get_state(web.addr);
    assert_eq!(s1["connection"]["wifi_enabled"], true);
    let tel_port = s1["connection"]["wifi_telemetry_port"].as_u64().unwrap_or(0);
    assert!(tel_port > 0, "opened Wi-Fi telemetry port must be > 0: {s1}");
    assert!(
        snap1.detail.as_deref().unwrap_or("").contains(&tel_port.to_string()),
        "OSD detail should mention opened port {tel_port}: {snap1:?}"
    );

    // 2nd press: closes real Wi-Fi listener.
    let snap2 = reg.execute_global_hotkey_entry(&entry, 1);
    assert!(snap2.ok, "second ToggleWifiPort must close listener: {snap2:?}");
    let s2 = get_state(web.addr);
    assert_eq!(s2["connection"]["wifi_enabled"], false);

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}

#[test]
fn handshake_policy_decline_and_plaintext_admin_exposure_self_check_e2e() {
    let _diag_trace_guard = DIAG_TRACE_E2E_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use idis::log_events::{HandshakeDeclineReason, LogEvent, Public, RenderMode, Sensitive};
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};

    // 1) Simulated untrusted iPad handshake is declined by policy (reason=4).
    let mut cfg = test_config();
    cfg.auto_accept = false;
    cfg.no_confirm = true;
    cfg.wifi = false;
    cfg.max_web_viewers = 0;
    cfg.port_idle_close_secs = 0;
    let backend = Arc::new(MockBackend::new());
    let registry = Arc::new(SessionRegistry::new(cfg.clone(), backend.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut srv = start_wifi_server(cfg, backend, registry.clone(), stop.clone()).unwrap();
    let mut tel = TcpStream::connect(srv.telemetry_addr).unwrap();
    tel.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write_canal_block(&mut tel, &make_handshake_packet(1024, 768, "5")).unwrap();
    let resp = MessagePacket::decode(&read_canal_block(&mut tel).unwrap().unwrap()).unwrap();
    let d = resp.param.as_dict().unwrap();
    assert_eq!(d.get("isAccess").and_then(|v| v.as_bool()), Some(false));
    assert_eq!(d.get("reason").and_then(|v| v.as_i64()), Some(4));

    // 2) The structured event (as the tracing layer would buffer it) feeds diagnostics analyze.
    let peer = "198.51.100.7:50123";
    let msg = LogEvent::HandshakeDeclinedByPolicy {
        peer: Sensitive(&peer),
        reason: Public(HandshakeDeclineReason::NoConfirm),
    }
    .render(RenderMode::Sanitized);
    assert!(msg.contains("[IDIS-1206]") && !msg.contains("198.51.100.7"));
    let logs = LogBuffer::new();
    logs.push("WARN".into(), "idis::events".into(), msg);

    let mut web = start_web_server(
        "0.0.0.0:0",
        Some("adminpass99".into()),
        None,
        registry.clone(),
        logs,
        stop.clone(),
    )
    .unwrap();
    let addr: std::net::SocketAddr = ([127, 0, 0, 1], web.addr.port()).into();
    let call = |path: &str, cookie: Option<&str>, body: &str| -> (String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (h, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        (h.to_string(), b.to_string())
    };
    let (login_head, _) = call("/api/admin/login", None, &login_body(addr, "adminpass99"));
    let cookie = login_head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:") && l.contains("idis_admin="))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
        .unwrap_or_default(); // loopback peers are auto-admin (no cookie issued)
    let (_, body) = call(
        "/api/admin/diagnostics/analyze",
        (!cookie.is_empty()).then_some(cookie.as_str()),
        r#"{"symptom":"cannot_connect"}"#,
    );
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    let auth = json["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "auth_lock")
        .expect("auth_lock node");
    let evidence = auth["evidence"].as_array().unwrap();
    assert!(
        evidence.iter().any(|e| e["event_id"] == "IDIS-1206"),
        "IDIS-1206 must surface on auth_lock: {auth}"
    );
    assert!(
        evidence
            .iter()
            .any(|e| e["summary"].as_str().unwrap_or("").contains("明文 HTTP")),
        "non-loopback plaintext admin must warn: {auth}"
    );

    stop.store(true, Ordering::SeqCst);
    registry.close_all();
    web.stop();
    srv.stop();
}

#[test]
fn admin_login_challenge_response_closed_loop_e2e() {
    let _auth_ban_guard = AUTH_BAN_LOG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};

    fn post(addr: std::net::SocketAddr, path: &str, body: &str) -> (u16, String, String) {
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
        (code, head.to_string(), b.to_string())
    }

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.max_web_viewers = 0;
    cfg.port_idle_close_secs = 0;
    let reg = Arc::new(SessionRegistry::new(cfg, Arc::new(MockBackend::new())));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("challenge-pass-1".into()),
        None,
        reg,
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let addr = web.addr;

    // Challenge shape.
    let (code, _, body) = post(addr, "/api/admin/login/challenge", "{}");
    assert_eq!(code, 200);
    let ch: serde_json::Value = serde_json::from_str(body.trim()).unwrap();
    let nonce = ch["nonce"].as_str().unwrap().to_string();
    let salt = ch["salt"].as_str().unwrap().to_string();
    assert_eq!(nonce.len(), 32);
    assert_eq!(salt.len(), 32);
    assert_eq!(ch["iterations"].as_u64(), Some(20_000));

    // Good proof -> 200 + cookie; replay of the same proof -> 401.
    let proof = idis::util::compute_login_proof("challenge-pass-1", &salt, &nonce, 20_000);
    let good = format!(r#"{{"nonce":"{nonce}","proof":"{proof}"}}"#);
    let (code, head, _) = post(addr, "/api/admin/login", &good);
    assert_eq!(code, 200, "{head}");
    assert!(head.contains("Set-Cookie: idis_admin="));
    let (code, head, _) = post(addr, "/api/admin/login", &good);
    assert_eq!(code, 401, "replayed nonce must be rejected");
    assert!(!head.contains("idis_admin="));

    // Wrong passcode proof consumes the nonce; the right proof for it is then rejected.
    let (n2, s2, i2) = raw_challenge(addr, &addr.to_string());
    let bad = idis::util::compute_login_proof("nope", &s2, &n2, i2);
    let (code, _, _) = post(addr, "/api/admin/login", &format!(r#"{{"nonce":"{n2}","proof":"{bad}"}}"#));
    assert_eq!(code, 401);
    let right = idis::util::compute_login_proof("challenge-pass-1", &s2, &n2, i2);
    let (code, _, _) = post(addr, "/api/admin/login", &format!(r#"{{"nonce":"{n2}","proof":"{right}"}}"#));
    assert_eq!(code, 401, "nonce is consumed on any attempt");

    // Unknown nonce -> 401.
    let (code, _, _) = post(addr, "/api/admin/login", r#"{"nonce":"00000000000000000000000000000000","proof":"00"}"#);
    assert_eq!(code, 401);

    // Legacy plaintext body is removed -> 400.
    let (code, _, body) = post(addr, "/api/admin/login", r#"{"token":"challenge-pass-1"}"#);
    assert_eq!(code, 400);
    assert!(body.contains("登录协议已升级"), "{body}");

    // Failed attempts trigger a per-IP ban (challenge endpoint shares the limiter). Only the challenge
    // endpoint is probed once banned so the global IDIS-1205 log stays untouched for other tests.
    let mut limited = false;
    for _ in 0..12 {
        let (code, _, _) = post(addr, "/api/admin/login", r#"{"nonce":"ff","proof":"00"}"#);
        assert_eq!(code, 401);
        if post(addr, "/api/admin/login/challenge", "{}").0 == 302 {
            limited = true;
            break;
        }
    }
    assert!(limited, "repeated failures must trigger the exponential-backoff ban");

    stop.store(true, Ordering::SeqCst);
    web.stop();
}

#[test]
fn admin_session_id_rotates_with_grace_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: &str,
    ) -> (u16, Vec<String>) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let head = text.split_once("\r\n\r\n").map_or(text.as_str(), |(h, _)| h);
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let cookies = head
            .lines()
            .filter_map(|l| l.strip_prefix("Set-Cookie: "))
            .map(str::to_string)
            .collect();
        (status, cookies)
    }
    fn admin_set(cookies: &[String]) -> Option<&String> {
        cookies.iter().find(|c| c.starts_with("idis_admin="))
    }

    // Test-only knob (debug builds): rotate after 1s, 2s grace, scoped to this admin token.
    std::env::set_var("IDIS_TEST_ADMIN_ROTATE", "1,2,rotate-e2e-token");
    let registry = Arc::new(SessionRegistry::new(
        test_config(),
        Arc::new(MockBackend::new()),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("rotate-e2e-token".to_string()),
        None,
        registry,
        LogBuffer::new(),
        stop,
    )
    .unwrap();
    let addr = web.addr;
    let (code, cookies) = call(
        addr,
        "POST",
        "/api/admin/login",
        None,
        &login_body(addr, "rotate-e2e-token"),
    );
    assert_eq!(code, 200);
    let c1 = admin_set(&cookies)
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Open a popup preview session tied to C1.
    let mut browse_s = TcpStream::connect(addr).unwrap();
    browse_s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let browse_body = "{}";
    write!(
        browse_s,
        "POST /api/admin/screens/browse HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {c1}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{browse_body}",
        browse_body.len()
    )
    .unwrap();
    let mut browse_raw = Vec::new();
    let _ = browse_s.read_to_end(&mut browse_raw);
    let browse_text = String::from_utf8_lossy(&browse_raw);
    let browse_json: serde_json::Value =
        serde_json::from_str(browse_text.split_once("\r\n\r\n").unwrap().1).unwrap();
    let preview_path = browse_json["path"].as_str().expect("browse path");
    let vaddr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));
    let mut redeem_s = TcpStream::connect(vaddr).unwrap();
    redeem_s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(
        redeem_s,
        "GET {preview_path} HTTP/1.1\r\nHost: {vaddr}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut redeem_raw = Vec::new();
    let _ = redeem_s.read_to_end(&mut redeem_raw);
    let redeem_text = String::from_utf8_lossy(&redeem_raw);
    let preview_cookie = redeem_text
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .filter(|v| v.starts_with("idis_preview="))
        .map(|v| v.split(';').next().unwrap().to_string())
        .expect("preview cookie");

    fn read_sse_until(stream: &mut TcpStream, needle: &str) -> String {
        let mut acc = String::new();
        let mut buf = [0u8; 512];
        while !acc.contains(needle) {
            let n = stream.read(&mut buf).expect("sse read failed");
            assert!(n > 0, "sse closed before {needle:?}: {acc}");
            acc.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        acc
    }

    std::thread::sleep(Duration::from_millis(1300));
    // SSE must NOT rotate C1 (cannot emit Set-Cookie on an event stream).
    {
        let mut sse1 = TcpStream::connect(addr).unwrap();
        sse1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write!(
            sse1,
            "GET /api/admin/events HTTP/1.1\r\nHost: {addr}\r\nCookie: {c1}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let head = read_sse_until(&mut sse1, "event: ready");
        assert!(head.contains("200 OK") && head.contains("event: ready"), "{head}");
    }

    let (code, cookies) = call(addr, "GET", "/api/admin/state", Some(&c1), "");
    assert_eq!(code, 200);
    let hdr = admin_set(&cookies)
        .expect("rotated Set-Cookie after interval (SSE must not have rotated C1)")
        .clone();
    assert!(
        hdr.contains("HttpOnly")
            && hdr.contains("SameSite=Strict")
            && hdr.contains("Path=/")
            && hdr.contains("Max-Age=")
    );
    let c2 = hdr.split(';').next().unwrap().to_string();
    assert_ne!(c1, c2);

    let (code, cookies) = call(addr, "GET", "/api/admin/state", Some(&c1), "");
    assert_eq!(code, 200, "old id accepted during grace");
    assert!(
        admin_set(&cookies).is_none(),
        "grace request must not rotate again"
    );
    let (code, _) = call(addr, "GET", "/api/admin/state", Some(&c2), "");
    assert_eq!(code, 200);

    std::thread::sleep(Duration::from_millis(2300));
    let (code, _) = call(addr, "GET", "/api/admin/state", Some(&c1), "");
    assert_eq!(code, 401, "old id rejected after grace");

    // Preview popup minted under C1 MUST still be alive (re-linked to C2 on rotation).
    let preview_logged_in = |cookie: &str| -> bool {
        let mut s = TcpStream::connect(vaddr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write!(
            s,
            "GET /api/auth/status HTTP/1.1\r\nHost: {vaddr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw);
        let json: serde_json::Value =
            serde_json::from_str(text.split_once("\r\n\r\n").unwrap().1).unwrap();
        json["viewer_logged_in"].as_bool().unwrap_or(false)
    };
    assert!(
        preview_logged_in(&preview_cookie),
        "preview session must survive parent admin cookie rotation"
    );

    // Logout with C2 must close an active SSE stream promptly and revoke the re-linked preview.
    let mut sse2 = TcpStream::connect(addr).unwrap();
    sse2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(
        sse2,
        "GET /api/admin/events HTTP/1.1\r\nHost: {addr}\r\nCookie: {c2}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let init_head = read_sse_until(&mut sse2, "\n\n");
    let init_head = if init_head.contains("event: ready") {
        init_head
    } else {
        let mut rest = init_head;
        rest.push_str(&read_sse_until(&mut sse2, "\n\n"));
        rest
    };
    assert!(init_head.contains("event: ready"), "{init_head}");

    let logout_t0 = std::time::Instant::now();
    let (code, _) = call(addr, "POST", "/api/admin/logout", Some(&c2), "{}");
    assert_eq!(code, 200);
    let mut drain_buf = Vec::new();
    let _ = sse2.read_to_end(&mut drain_buf);
    assert!(
        logout_t0.elapsed() < Duration::from_secs(2),
        "SSE stream must terminate promptly on logout (elapsed={:?})",
        logout_t0.elapsed()
    );
    assert!(
        web.viewer_addr().is_none(),
        "logout with rotated cookie C2 must revoke preview session and close ephemeral viewer port"
    );
    let (code, _) = call(addr, "GET", "/api/admin/state", Some(&c2), "");
    assert_eq!(code, 401);
    web.stop();
}

#[test]
fn configurable_passcode_backoff_redirect_e2e() {
    let _auth_ban_guard = AUTH_BAN_LOG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n"
        );
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        if !b.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        req.push_str(b);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, head.to_string(), resp_body.to_string())
    }

    fn assert_ban_redirect(addr: SocketAddr, method: &str, path: &str, cookie: Option<&str>) {
        let (code, head, body) = http_req(addr, method, path, cookie, None);
        assert_eq!(code, 302, "{method} {path} must redirect banned IP, head={head}");
        let lower = head.to_ascii_lowercase();
        assert!(
            lower.contains("location: https://example.com"),
            "missing Location: https://example.com in {head}"
        );
        assert!(lower.contains("cache-control: no-store"), "missing no-store in {head}");
        assert!(lower.contains("connection: close"), "missing Connection: close in {head}");
        assert!(body.is_empty(), "302 ban redirect body must be empty");
    }

    let tmp_cfg = std::env::temp_dir().join(format!("idis_auth_bf_cfg_{}.yaml", std::process::id()));
    let _ = std::fs::remove_file(&tmp_cfg);
    idis::user_config::save_yaml_file(&tmp_cfg, &idis::user_config::UserConfigFile::default()).unwrap();

    let mut cfg = test_config();
    cfg.wifi = false;
    cfg.max_web_viewers = 2;
    cfg.port_idle_close_secs = 0;
    cfg.config_file = Some(tmp_cfg.display().to_string());
    let reg = Arc::new(SessionRegistry::new(cfg, Arc::new(MockBackend::new())));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("bf-cfg-admin".to_string()),
        Some("bf-cfg-view".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;
    let viewer_addr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));

    // 1) Configure small cooldown (1s) and max_failures (2) via /api/admin/settings.
    let (c0, sc0, _) = http_req(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "bf-cfg-admin").as_str()),
    );
    assert_eq!(c0, 200);
    let admin_cookie = sc0
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .map(|v| v.split(';').next().unwrap().to_string())
        .expect("missing admin cookie");

    let (cs, _, body_s) = http_req(
        admin_addr,
        "POST",
        "/api/admin/settings",
        Some(&admin_cookie),
        Some(r#"{"auth_fail_cooldown_secs":1,"auth_fail_max_attempts":2}"#),
    );
    assert_eq!(cs, 200, "settings update failed: {body_s}");
    let saved_yaml = std::fs::read_to_string(&tmp_cfg).unwrap();
    assert!(saved_yaml.contains("auth_fail_cooldown_secs: 1"), "YAML missing cooldown:\n{saved_yaml}");
    assert!(saved_yaml.contains("auth_fail_max_attempts: 2"), "YAML missing max_attempts:\n{saved_yaml}");
    let (cst, _, state_body) = http_req(admin_addr, "GET", "/api/admin/state", Some(&admin_cookie), None);
    assert_eq!(cst, 200);
    let st_json: serde_json::Value = serde_json::from_str(&state_body).unwrap();
    assert_eq!(st_json["settings"]["auth_fail_cooldown_secs"], 1);
    assert_eq!(st_json["settings"]["auth_fail_max_attempts"], 2);

    for bad in [
        r#"{"auth_fail_cooldown_secs":0}"#,
        r#"{"auth_fail_cooldown_secs":3601}"#,
        r#"{"auth_fail_max_attempts":0}"#,
        r#"{"auth_fail_max_attempts":101}"#,
    ] {
        let (cbad, _, _) = http_req(admin_addr, "POST", "/api/admin/settings", Some(&admin_cookie), Some(bad));
        assert_eq!(cbad, 400, "out-of-bounds settings {bad} must return 400");
    }

    // 2) Two failed admin logins trigger strike-1 ban (1s * 2 = 2s).
    // Pre-mint challenges so PBKDF2 work cannot stretch the 1s failure window under parallel load.
    let admin_fail_bodies: Vec<String> = (0..2)
        .map(|i| login_body(admin_addr, &format!("wrong-{i}")))
        .collect();
    for b in &admin_fail_bodies {
        let (code, _, _) = http_req(admin_addr, "POST", "/api/admin/login", None, Some(b.as_str()));
        assert_eq!(code, 401);
    }
    assert_ban_redirect(admin_addr, "GET", "/", None);
    assert_ban_redirect(admin_addr, "GET", "/api/admin/state", Some(&admin_cookie));
    assert_ban_redirect(admin_addr, "POST", "/api/admin/login/challenge", None);
    assert_ban_redirect(admin_addr, "POST", "/api/admin/login", None);
    assert_ban_redirect(viewer_addr, "GET", "/view", None);
    assert_ban_redirect(viewer_addr, "POST", "/api/view/login", None);

    // 3) After strike-1 ban expires (2s), trigger the limit again via viewer logins -> strike-2 ban (4s).
    std::thread::sleep(Duration::from_millis(2200));
    let (c_ch, _, _) = http_req(
        admin_addr,
        "POST",
        "/api/admin/login/challenge",
        None,
        Some("{}"),
    );
    assert_eq!(c_ch, 200, "strike-1 ban must expire after ~2s");
    for i in 0..2 {
        let (code, _, _) = http_req(
            viewer_addr,
            "POST",
            "/api/view/login",
            None,
            Some(&format!(r#"{{"token":"wrong-view-{i}"}}"#)),
        );
        assert_eq!(code, 401);
    }
    assert_ban_redirect(admin_addr, "POST", "/api/admin/login/challenge", None);

    // 4) At ~2.3s into the strike-2 ban (past the old 2s duration, within the new 4s duration),
    // the IP must still be banned -> proves exponential doubling to 4s.
    std::thread::sleep(Duration::from_millis(2300));
    assert_ban_redirect(admin_addr, "GET", "/api/admin/state", None);

    // 5) After the 4s ban expires, a successful login resets both failure count and strike count.
    std::thread::sleep(Duration::from_millis(2000));
    let (c_rel, sc_rel, _) = http_req(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "bf-cfg-admin").as_str()),
    );
    assert_eq!(c_rel, 200, "successful login after ban expiry must succeed");
    let fresh_cookie = sc_rel
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .map(|v| v.split(';').next().unwrap().to_string())
        .expect("missing fresh admin cookie");
    let (c_1fail, _, _) = http_req(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "wrong-after-reset").as_str()),
    );
    assert_eq!(c_1fail, 401);
    let (c_after, _, _) = http_req(admin_addr, "GET", "/api/admin/state", Some(&fresh_cookie), None);
    assert_eq!(c_after, 200, "single failure after reset must not trigger a ban");

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = std::fs::remove_file(&tmp_cfg);
}

#[test]
fn codesign_trust_gap_with_healthy_tcc_does_not_flag_permissions_root_cause_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), body_out.to_string())
    }

    // Simulated macOS host: persistent codesign configured + running in app bundle + stable
    // designated requirement, but the local self-signed cert is NOT in the System trust domain.
    // Effective TCC grants (screen recording / accessibility) are healthy.
    let mock = Arc::new(MockBackend::new());
    let cfg = test_config();
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    reg.set_codesign_status_override(Some(idis::macos_codesign::MacosCodesignStatus {
        supported: true,
        configured: true,
        running_in_bundle: true,
        tcc_stable: false,
        mode: idis::macos_codesign::CodesignMode::LocalSelfSigned,
        identity: Some("idis Local Code Signing".to_string()),
        bundle_path: None,
        designated_requirement: Some(
            "identifier \"com.mrlyc.idis\" and certificate root = H\"0123456789abcdef0123456789abcdef01234567\""
                .to_string(),
        ),
        summary: "本地证书未写入系统信任域（升级后仍需重授权，请执行 idis daemon codesign-setup --sudo-trust）".to_string(),
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("csignpass99".into()),
        None,
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;

    // Admin login (challenge-response; salt is derived from the host portion of the Origin).
    let (lcode, lhead, _) = http_req(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "csignpass99").as_str()),
    );
    assert_eq!(lcode, 200, "admin login failed");
    let cookie = lhead
        .lines()
        .find_map(|l| {
            if l.to_ascii_lowercase().starts_with("set-cookie:") && l.contains("idis_admin=") {
                l.split_once(':').map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
            } else {
                None
            }
        })
        .expect("admin cookie");

    // 1) Healthy TCC + configured-but-untrusted local cert: evidence must surface as a
    //    below-Warn convenience notice and must NOT hoist `permissions` into root causes.
    let (acode, _, abody) = http_req(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&cookie),
        Some(r#"{"symptom":"auto"}"#),
    );
    assert_eq!(acode, 200, "analyze failed: {abody}");
    let report: serde_json::Value = serde_json::from_str(&abody).unwrap();
    let roots: Vec<&str> = report["root_cause_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        !roots.contains(&"permissions"),
        "healthy TCC + codesign trust gap must not mark 系统权限门禁 as root cause: {abody}"
    );
    let perm_node = report["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "permissions")
        .expect("permissions node");
    let codesign_ev: Vec<&serde_json::Value> = perm_node["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["source_hint"].as_str() == Some("src/macos_codesign.rs"))
        .collect();
    assert_eq!(
        codesign_ev.len(),
        1,
        "exactly one codesign evidence expected: {abody}"
    );
    let sev = codesign_ev[0]["severity"].as_str().unwrap_or("");
    assert!(
        sev == "info" || sev == "ok",
        "codesign trust gap with healthy TCC must be info-level, got {sev}: {abody}"
    );

    // 2) When the trust entry is effective (tcc_stable=true), no codesign evidence at all.
    reg.set_codesign_status_override(Some(idis::macos_codesign::MacosCodesignStatus {
        supported: true,
        configured: true,
        running_in_bundle: true,
        tcc_stable: true,
        mode: idis::macos_codesign::CodesignMode::LocalSelfSigned,
        identity: Some("idis Local Code Signing".to_string()),
        bundle_path: None,
        designated_requirement: None,
        summary: "升级免重授权 · 系统信任本地持久签名 (idis.app)".to_string(),
    }));
    let (bcode, _, bbody) = http_req(
        admin_addr,
        "POST",
        "/api/admin/diagnostics/analyze",
        Some(&cookie),
        Some(r#"{"symptom":"auto"}"#),
    );
    assert_eq!(bcode, 200, "analyze failed: {bbody}");
    let report2: serde_json::Value = serde_json::from_str(&bbody).unwrap();
    let perm2 = report2["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "permissions")
        .expect("permissions node");
    assert!(
        perm2["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["source_hint"].as_str() != Some("src/macos_codesign.rs")),
        "tcc-stable codesign must emit no evidence: {bbody}"
    );

    reg.set_codesign_status_override(None);
    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
}

#[test]
fn ipad_annotation_exit_via_admin_api_clears_strokes_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let b = body.unwrap_or("");
        let ck = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), body_out.to_string())
    }

    // Real simulated iPad client (Wi-Fi telemetry+data handshakes) + Admin web server.
    let mock = Arc::new(MockBackend::new());
    let cfg = test_config();
    let wifi_cfg = cfg.clone();
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let wifi = start_wifi_server(wifi_cfg, mock.clone(), reg.clone(), stop.clone()).unwrap();
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("annotexit99".into()),
        None,
        reg.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let admin_addr = web.addr;

    let mut tel = TcpStream::connect(wifi.telemetry_addr).unwrap();
    tel.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write_canal_block(
        &mut tel,
        &make_handshake_packet_custom("annot-exit-ipad-1", "Sim iPad", 1024, 768, "5"),
    )
    .unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let _ = read_canal_block(&mut tel).unwrap().unwrap();
    let key = "127.0.0.1";
    assert!(
        reg.list_sessions().iter().any(|s| s.authorized),
        "simulated iPad must be auto-accepted & authorized"
    );

    let (lcode, lhead, _) = http_req(
        admin_addr,
        "POST",
        "/api/admin/login",
        None,
        Some(login_body(admin_addr, "annotexit99").as_str()),
    );
    assert_eq!(lcode, 200, "admin login failed");
    let cookie = lhead
        .lines()
        .find_map(|l| {
            if l.to_ascii_lowercase().starts_with("set-cookie:") && l.contains("idis_admin=") {
                l.split_once(':').map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
            } else {
                None
            }
        })
        .expect("admin cookie");

    // 1) Enable iPad annotation draw mode via the Admin API.
    let body = format!(r#"{{"key":"{key}","enabled":true}}"#);
    let (acode, _, abody) = http_req(
        admin_addr,
        "POST",
        "/api/admin/annotations/ipad-draw",
        Some(&cookie),
        Some(&body),
    );
    assert_eq!(acode, 200, "enable ipad-draw failed: {abody}");
    let aresp: serde_json::Value = serde_json::from_str(&abody).unwrap();
    assert_eq!(aresp["enabled"], true);

    // 2) iPad draws a finished stroke + a dangling in-progress stroke.
    assert!(reg.ipad_annotation_start(key, 0.10, 0.10));
    assert!(reg.ipad_annotation_append(key, 0.20, 0.20));
    assert!(reg.ipad_annotation_finish(key));
    assert!(reg.ipad_annotation_start(key, 0.30, 0.30));
    let stroke_count = || reg.annotation_admin_snapshot().total_strokes;
    assert_eq!(stroke_count(), 2, "two iPad strokes must be stored");

    // 3) Exit annotation mode via the Admin API: strokes must be cleared immediately.
    let body = format!(r#"{{"key":"{key}","enabled":false}}"#);
    let (dcode, _, dbody) = http_req(
        admin_addr,
        "POST",
        "/api/admin/annotations/ipad-draw",
        Some(&cookie),
        Some(&body),
    );
    assert_eq!(dcode, 200, "disable ipad-draw failed: {dbody}");
    let dresp: serde_json::Value = serde_json::from_str(&dbody).unwrap();
    assert_eq!(dresp["enabled"], false);
    assert_eq!(
        dresp["annotations"]["total_strokes"], 0,
        "exiting iPad annotation mode must clear strokes server-side: {dbody}"
    );
    assert_eq!(stroke_count(), 0, "annotation store must be empty after exit");

    // 4) Web viewer-facing annotation snapshot confirms the clear propagated.
    let (scode, _, sbody) = http_req(admin_addr, "GET", "/api/admin/state", Some(&cookie), None);
    assert_eq!(scode, 200);
    let state: serde_json::Value = serde_json::from_str(&sbody).unwrap();
    assert_eq!(
        state["annotations"]["total_strokes"], 0,
        "admin state must show zero annotation strokes after exit"
    );

    stop.store(true, Ordering::SeqCst);
    reg.close_all();
    web.stop();
    let _ = wifi;
}

fn t1_loopback(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    if addr.ip().is_unspecified() {
        std::net::SocketAddr::from(([127, 0, 0, 1], addr.port()))
    } else {
        addr
    }
}

fn t1_http_req(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    cookies: Option<&str>,
    body: Option<&str>,
) -> (u16, Vec<String>, String) {
    use std::io::{Read, Write};
    let addr = t1_loopback(addr);
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nUser-Agent: TestBrowser/1\r\nConnection: close\r\n"
    );
    if let Some(c) = cookies {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
            b.len()
        ));
    } else {
        req.push_str("\r\n");
    }
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(0);
    let set_cookies = lines
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("set-cookie") {
                Some(v.trim().split(';').next().unwrap_or("").to_string())
            } else {
                None
            }
        })
        .collect();
    (status, set_cookies, body_out.to_string())
}

fn t1_ws_connect(addr: std::net::SocketAddr, cookie_hdr: &str) -> Result<TcpStream, u16> {
    use std::io::{Read, Write};
    let addr = t1_loopback(addr);
    let mut ws = TcpStream::connect(addr).unwrap();
    ws.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let req = format!(
        "GET /ws/stream HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Origin: http://{addr}\r\n\
         User-Agent: TestBrowser/1\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Cookie: {cookie_hdr}\r\n\r\n"
    );
    ws.write_all(req.as_bytes()).unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if ws.read_exact(&mut b).is_err() {
            break;
        }
        head.push(b[0]);
    }
    let hdr = String::from_utf8_lossy(&head).to_string();
    if hdr.contains("101 Switching Protocols") {
        Ok(ws)
    } else {
        Err(hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0))
    }
}

fn t1_start() -> (
    Arc<SessionRegistry>,
    Arc<MockBackend>,
    idis::web::WebServerHandle,
    std::net::SocketAddr,
    std::net::SocketAddr,
    String,
    String,
) {
    use idis::web::{start_web_server, LogBuffer};
    let mut cfg = test_config();
    cfg.max_web_viewers = 2;
    cfg.web_require_approval = true;
    cfg.port_idle_close_secs = 0;
    let mock = Arc::new(MockBackend::new());
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let web = start_web_server(
        "127.0.0.1:0",
        Some("adm-hk-t1".to_string()),
        Some("view-hk-t1".to_string()),
        reg.clone(),
        LogBuffer::new(),
        stop,
    )
    .expect("start web");
    let addr = web.addr;
    let vaddr = std::net::SocketAddr::from((
        [127, 0, 0, 1],
        web.viewer_addr().expect("viewer listener open").port(),
    ));
    let (ca, admin_cookies, _) = t1_http_req(addr, "POST", "/api/admin/login", None, Some(&login_body(addr, "adm-hk-t1")));
    assert_eq!(ca, 200, "admin login failed");
    let admin_cookie = admin_cookies.join("; ");
    let vb = r#"{"token":"view-hk-t1"}"#.to_string();
    let (cv, viewer_cookies, _) = t1_http_req(vaddr, "POST", "/api/view/login", None, Some(&vb));
    assert_eq!(cv, 200, "viewer login failed");
    let viewer_cookie = viewer_cookies.join("; ");
    (reg, mock, web, addr, vaddr, admin_cookie, viewer_cookie)
}

fn t1_save_tier1_hotkeys(addr: std::net::SocketAddr, admin_cookie: &str) {
    let body = r#"{"global_hotkeys":[
        {"id":"hk-approve","enabled":true,"keys":"ctrl+alt+1","action":{"kind":"approve_pending_once"}},
        {"id":"hk-deny","enabled":true,"keys":"ctrl+alt+2","action":{"kind":"deny_pending_request"}},
        {"id":"hk-undo","enabled":true,"keys":"ctrl+alt+3","action":{"kind":"undo_last_annotation"}},
        {"id":"hk-pause","enabled":true,"keys":"ctrl+alt+4","action":{"kind":"toggle_pause_web_viewers"}},
        {"id":"hk-revoke","enabled":true,"keys":"ctrl+alt+5","action":{"kind":"revoke_active_web_controller"}}
    ]}"#;
    let (c, _, b) = t1_http_req(addr, "POST", "/api/admin/settings", Some(admin_cookie), Some(body));
    assert_eq!(c, 200, "save tier-1 global hotkeys failed: {b}");
}

fn t1_trigger(addr: std::net::SocketAddr, admin_cookie: &str, id: &str) -> serde_json::Value {
    let b = format!(r#"{{"id":"{id}"}}"#);
    let (c, _, body) = t1_http_req(addr, "POST", "/api/admin/hotkeys/trigger", Some(admin_cookie), Some(&b));
    assert_eq!(c, 200, "trigger hotkey {id} failed: {body}");
    serde_json::from_str(&body).unwrap()
}

fn t1_admin_state(addr: std::net::SocketAddr, admin_cookie: &str) -> serde_json::Value {
    let (c, _, body) = t1_http_req(addr, "GET", "/api/admin/state", Some(admin_cookie), None);
    assert_eq!(c, 200, "admin state failed");
    serde_json::from_str(&body).unwrap()
}

#[test]
fn global_hotkey_pending_approval_approve_deny_and_masked_hud_e2e() {
    use idis::platform::DisplayBackend;
    let (reg, mock, mut web, addr, vaddr, admin_cookie, viewer_cookie) = t1_start();
    t1_save_tier1_hotkeys(addr, &admin_cookie);
    let main_did = mock.main_display_id();
    assert_ne!(main_did, 0);

    // 1) Queue a pending web-viewer approval in a background thread, then approve-once by hotkey.
    let viewer_cookie2 = viewer_cookie.clone();
    let req_t = thread::spawn(move || {
        t1_http_req(vaddr, "POST", "/api/view/request-approval", Some(&viewer_cookie), Some("{}"))
    });
    let mut head_name = None;
    for _ in 0..60 {
        let st = t1_admin_state(addr, &admin_cookie);
        if let Some(p) = st["pending_approvals"].as_array().and_then(|a| a.first()) {
            head_name = p["name"].as_str().map(|s| s.to_string());
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let head_name = head_name.expect("pending approval must appear in admin state");

    // While pending, the host main display shows a compact card with the masked peer only.
    let hud = mock
        .recorded_host_hud_updates
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(did, j)| *did == main_did && j.contains(r#""status_card":{"#))
        .map(|(_, j)| j.clone())
        .expect("pending approval must push a HUD status card on the main display");
    assert!(hud.contains("待审批连接"), "HUD card: {hud}");
    assert!(hud.contains("127.0.*.*"), "masked peer must appear: {hud}");
    assert!(hud.contains(&head_name), "head device name must appear: {hud}");
    assert!(!hud.contains("127.0.0.1"), "raw peer IP must never appear on HUD: {hud}");

    let resp = t1_trigger(addr, &admin_cookie, "hk-approve");
    let snap = &resp["last_hotkey"];
    assert_eq!(snap["ok"], true, "approve-once snapshot: {snap}");
    assert_eq!(
        snap["detail"].as_str().unwrap_or(""),
        format!("已允许一次：{head_name}")
    );
    let (rc, _, _) = req_t.join().unwrap();
    assert_eq!(rc, 200, "allow-once hotkey must let the queued viewer request finish");
    let st = t1_admin_state(addr, &admin_cookie);
    assert!(
        st["pending_approvals"].as_array().is_some_and(|a| a.is_empty()),
        "queue must drain after approve-once"
    );

    // HUD card clears immediately once the queue is empty (panel destroys when idle).
    let cleared = mock
        .recorded_host_hud_updates
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(did, _)| *did == main_did)
        .map(|(_, j)| j.clone())
        .unwrap_or_default();
    assert!(
        serde_json::from_str::<serde_json::Value>(&cleared).unwrap()["status_card"].is_null(),
        "status card must clear right after the queue drains: {cleared}"
    );

    // 2) Queue a second pending approval and deny it by hotkey. The first AllowOnce grant is
    //    still live for this fingerprint, so toggle web_require_approval to revoke it
    //    (false -> true also clears once-approvals and re-enqueues untrusted viewers).
    let (cw, _, bw) = t1_http_req(addr, "POST", "/api/admin/settings", Some(&admin_cookie), Some(r#"{"web_require_approval":false}"#));
    assert_eq!(cw, 200, "disable web_require_approval failed: {bw}");
    let (cw2, _, bw2) = t1_http_req(addr, "POST", "/api/admin/settings", Some(&admin_cookie), Some(r#"{"web_require_approval":true}"#));
    assert_eq!(cw2, 200, "re-enable web_require_approval failed: {bw2}");
    let req_t2 = thread::spawn(move || {
        t1_http_req(vaddr, "POST", "/api/view/request-approval", Some(&viewer_cookie2), Some("{}"))
    });
    let mut denied_name = None;
    for _ in 0..60 {
        let st = t1_admin_state(addr, &admin_cookie);
        if let Some(p) = st["pending_approvals"].as_array().and_then(|a| a.first()) {
            denied_name = p["name"].as_str().map(|s| s.to_string());
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let denied_name = denied_name.expect("second pending approval must appear");
    let resp = t1_trigger(addr, &admin_cookie, "hk-deny");
    let snap = &resp["last_hotkey"];
    assert_eq!(snap["ok"], true, "deny snapshot: {snap}");
    assert_eq!(
        snap["detail"].as_str().unwrap_or(""),
        format!("已拒绝：{denied_name}")
    );
    let (dc, _, _) = req_t2.join().unwrap();
    assert_eq!(dc, 403, "deny hotkey must reject the queued viewer request");

    // Empty-queue edge against the real WebState queue.
    let resp = t1_trigger(addr, &admin_cookie, "hk-approve");
    assert_eq!(
        resp["last_hotkey"]["detail"].as_str().unwrap_or(""),
        "当前无待审批请求"
    );

    reg.close_all();
    web.stop();
}

#[test]
fn global_hotkey_pause_undo_revoke_web_viewers_closed_loop_e2e() {
    let (reg, _mock, mut web, addr, _vaddr, admin_cookie, _viewer_cookie) = t1_start();
    t1_save_tier1_hotkeys(addr, &admin_cookie);
    // This scenario watches live viewer streams; skip the approval gate (covered by the
    // pending-approval test above).
    reg.set_web_require_approval(false);

    // 1) Pause Web viewer intake: slots clamp to 0 at runtime while the passcode survives
    //    (distinct from CloseWebSharing, which also rotates the passcode). The dedicated viewer
    //    port closes like the admin「暂停网页观看」toggle and auto-reopens on resume.
    assert_eq!(reg.max_web_viewers(), 2);
    // Bake a persisted YAML baseline (3 -> 2) so resume can restore the exact prior capacity
    // (with `config_file = "none"` the in-memory baseline otherwise defaults to 0).
    for limit in ["3", "2"] {
        let b = format!(r#"{{"max_web_viewers":{limit}}}"#);
        let (c, _, body) = t1_http_req(addr, "POST", "/api/admin/settings", Some(&admin_cookie), Some(&b));
        assert_eq!(c, 200, "set max_web_viewers={limit} failed: {body}");
    }
    let resp = t1_trigger(addr, &admin_cookie, "hk-pause");
    assert_eq!(
        resp["last_hotkey"]["detail"].as_str().unwrap_or(""),
        "已暂停网页观众接入（保留端口与口令）"
    );
    assert_eq!(reg.max_web_viewers(), 0);

    // 2) Resume restores the exact prior capacity; the SAME passcode still works on the
    //    reopened viewer port and WS intake flows again.
    let resp = t1_trigger(addr, &admin_cookie, "hk-pause");
    assert_eq!(
        resp["last_hotkey"]["detail"].as_str().unwrap_or(""),
        "已恢复网页观众接入"
    );
    assert_eq!(reg.max_web_viewers(), 2);
    let vaddr2 = std::net::SocketAddr::from((
        [127, 0, 0, 1],
        web.viewer_addr()
            .expect("resuming intake must reopen the viewer listener port")
            .port(),
    ));
    let vb = r#"{"token":"view-hk-t1"}"#.to_string();
    let (cl, vc2, _) = t1_http_req(vaddr2, "POST", "/api/view/login", None, Some(&vb));
    assert_eq!(cl, 200, "passcode must survive the pause/resume cycle");
    let viewer_cookie2 = vc2.join("; ");
    let ws = t1_ws_connect(vaddr2, &viewer_cookie2).expect("viewer WS must open after resume");
    let vid = reg
        .list_web_viewers()
        .into_iter()
        .find(|v| !v.is_preview_only)
        .map(|v| v.id)
        .expect("viewer must be listed");

    // 3) UndoLastAnnotation removes the current screen's last stroke via hotkey dispatch.
    let resp = t1_trigger(addr, &admin_cookie, "hk-undo");
    assert_eq!(
        resp["last_hotkey"]["detail"].as_str().unwrap_or(""),
        "当前屏幕无可撤销涂鸦"
    );
    reg.viewer_annotation_start(vid, Some("#ff0000"), 4.0, false, 0.2, 0.2)
        .unwrap();
    let _ = reg.viewer_annotation_finish(vid);
    assert_eq!(reg.annotation_admin_snapshot().total_strokes, 1);
    let resp = t1_trigger(addr, &admin_cookie, "hk-undo");
    assert_eq!(
        resp["last_hotkey"]["detail"].as_str().unwrap_or(""),
        "已撤销上一笔涂鸦"
    );
    assert_eq!(
        resp["annotations"]["total_strokes"].as_u64().unwrap_or(99),
        0,
        "undo hotkey must drain the stroke and refresh subscribers"
    );

    // 4) RevokeActiveWebController demotes the controller to view-only without disconnecting.
    assert!(reg.set_web_viewer_control(vid, true).unwrap());
    assert_eq!(reg.web_controller_id(), vid);
    let resp = t1_trigger(addr, &admin_cookie, "hk-revoke");
    assert_eq!(
        resp["last_hotkey"]["detail"].as_str().unwrap_or(""),
        "已收回网页主控权"
    );
    assert_eq!(reg.web_controller_id(), 0, "controller must be demoted to view-only");
    assert!(
        reg.list_web_viewers().iter().any(|v| v.id == vid),
        "viewer must stay connected after controller revoke"
    );

    // No-controller edge case.
    let resp = t1_trigger(addr, &admin_cookie, "hk-revoke");
    assert_eq!(
        resp["last_hotkey"]["detail"].as_str().unwrap_or(""),
        "当前无网页主控"
    );

    drop(ws);
    reg.close_all();
    web.stop();
}

#[test]
fn security_audit_adversarial_defenses_e2e() {
    let _auth_ban_guard = AUTH_BAN_LOG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn send_raw(addr: SocketAddr, req: &str) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (status, text)
    }

    // A) Loopback auto-admin GET /view CSRF guard + cross-site admin API guard.
    let mut cfg_a = test_config();
    cfg_a.max_web_viewers = 0;
    let reg_a = Arc::new(SessionRegistry::new(cfg_a, Arc::new(MockBackend::new())));
    let stop_a = Arc::new(AtomicBool::new(false));
    let mut web_a = start_web_server(
        "127.0.0.1:0",
        None,
        None,
        reg_a.clone(),
        LogBuffer::new(),
        stop_a,
    )
    .unwrap();
    let a = web_a.addr;
    for extra in [
        "Sec-Fetch-Mode: no-cors\r\nSec-Fetch-Dest: image\r\n",
        "Sec-Fetch-Site: cross-site\r\n",
        "Sec-Fetch-Dest: iframe\r\n",
    ] {
        let req = format!("GET /view HTTP/1.1\r\nHost: {a}\r\n{extra}Connection: close\r\n\r\n");
        let (code, _) = send_raw(a, &req);
        assert_eq!(code, 403, "unsafe GET /view must be rejected ({extra})");
        assert!(web_a.viewer_addr().is_none(), "viewer port must stay closed");
        assert_eq!(reg_a.max_web_viewers(), 0);
        assert!(reg_a.trust_store().list().is_empty());
    }
    for path in ["/api/admin/state", "/api/admin/events"] {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {a}\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n"
        );
        let (code, _) = send_raw(a, &req);
        assert_eq!(code, 403, "cross-site {path} must be rejected");
    }
    let ok_view = format!(
        "GET /view HTTP/1.1\r\nHost: {a}\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\nConnection: close\r\n\r\n"
    );
    let (code, _) = send_raw(a, &ok_view);
    assert_eq!(code, 302);
    assert!(web_a.viewer_addr().is_some());
    web_a.stop();

    // B) Viewer login must not clear prior admin brute-force failures.
    let mut cfg_b = test_config();
    cfg_b.max_web_viewers = 2;
    let reg_b = Arc::new(SessionRegistry::new(cfg_b, Arc::new(MockBackend::new())));
    reg_b.set_auth_fail_cooldown_secs(5);
    reg_b.set_auth_fail_max_attempts(3);
    let stop_b = Arc::new(AtomicBool::new(false));
    let mut web_b = start_web_server(
        "127.0.0.1:0",
        Some("sec-adm-pass".to_string()),
        Some("sec-view-pass".to_string()),
        reg_b,
        LogBuffer::new(),
        stop_b,
    )
    .unwrap();
    let ab = web_b.addr;
    let vb = SocketAddr::from(([127, 0, 0, 1], web_b.viewer_addr().unwrap().port()));
    let fail_bodies: Vec<String> = (0..3)
        .map(|i| login_body(ab, &format!("wrong-{i}")))
        .collect();
    for body in &fail_bodies[..2] {
        let req = format!(
            "POST /api/admin/login HTTP/1.1\r\nHost: {ab}\r\nOrigin: http://{ab}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        assert_eq!(send_raw(ab, &req).0, 401);
    }
    let vbody = r#"{"token":"sec-view-pass"}"#;
    let vreq = format!(
        "POST /api/view/login HTTP/1.1\r\nHost: {vb}\r\nOrigin: http://{vb}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{vbody}",
        vbody.len()
    );
    assert_eq!(send_raw(vb, &vreq).0, 200);
    let last_fail = &fail_bodies[2];
    let last_req = format!(
        "POST /api/admin/login HTTP/1.1\r\nHost: {ab}\r\nOrigin: http://{ab}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{last_fail}",
        last_fail.len()
    );
    assert_eq!(send_raw(ab, &last_req).0, 401);
    let (ban_code, ban_resp) = send_raw(
        ab,
        &format!("GET / HTTP/1.1\r\nHost: {ab}\r\nConnection: close\r\n\r\n"),
    );
    assert_eq!(ban_code, 302, "viewer login must not reset admin failures");
    assert!(
        ban_resp.contains("Location: https://example.com"),
        "expected ban redirect: {ban_resp}"
    );
    web_b.stop();
}

#[test]
fn win_no_active_display_diagnostics_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_post(
        addr: SocketAddr,
        path: &str,
        cookie: Option<&str>,
        body: &str,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let ck = cookie
            .map(|c| format!("Cookie: {c}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (hdr, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, hdr.to_string(), b.to_string())
    }

    let cfg = test_config();
    let mock = Arc::new(MockBackend::new());
    mock.set_capture_degraded(true);
    mock.set_win_no_active_display(true);
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let logs = LogBuffer::new();
    logs.push(
        "WARN".into(),
        "idis::events".into(),
        "[IDIS-2306] Windows DXGI found no active display output (output_idx=0)".into(),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("diag-win-pass".to_string()),
        None,
        reg,
        logs.clone(),
        stop,
    )
    .unwrap();
    let (lcode, lhead, _) = http_post(
        web.addr,
        "/api/admin/login",
        None,
        &login_body(web.addr, "diag-win-pass"),
    );
    assert_eq!(lcode, 200);
    let cookie = lhead
        .lines()
        .find_map(|l| {
            if l.to_ascii_lowercase().starts_with("set-cookie:") && l.contains("idis_admin=") {
                l.split_once(':')
                    .map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
            } else {
                None
            }
        })
        .expect("admin cookie");

    let (dcode, _, dbody) = http_post(
        web.addr,
        "/api/admin/diagnostics/analyze",
        Some(&cookie),
        r#"{"symptom":"black_screen"}"#,
    );
    assert_eq!(dcode, 200);
    let rep: serde_json::Value = serde_json::from_str(&dbody).unwrap();
    assert_eq!(rep["overall_status"], "error", "headless black_screen must be error: {rep}");
    assert!(
        rep["root_cause_ids"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == "capture_ffmpeg")),
        "capture_ffmpeg must be root_cause: {rep}"
    );
    let cap_node = rep["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "capture_ffmpeg")
        .unwrap();
    assert!(
        cap_node["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["remediation"].as_str().unwrap_or("").contains("虚拟显示器")),
        "expected dummy-plug/virtual-display remediation: {cap_node}"
    );

    mock.set_win_no_active_display(false);
    mock.set_capture_degraded(false);
    let (dcode2, _, dbody2) = http_post(
        web.addr,
        "/api/admin/diagnostics/analyze",
        Some(&cookie),
        r#"{"symptom":"black_screen"}"#,
    );
    assert_eq!(dcode2, 200);
    let rep2: serde_json::Value = serde_json::from_str(&dbody2).unwrap();
    let cap_node2 = rep2["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "capture_ffmpeg")
        .unwrap();
    assert!(
        !cap_node2["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "live_state"),
        "clearing win_no_active_display must clear live_state evidence: {cap_node2}"
    );
    web.stop();
}

#[test]
fn ws_stream_discontinuity_resets_epoch_and_drops_stale_p_frame_e2e() {
    use idis::platform::EncodedFrame;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_post(
        addr: SocketAddr,
        path: &str,
        cookie: Option<&str>,
        body: &str,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let ck = cookie
            .map(|c| format!("Cookie: {c}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (hdr, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, hdr.to_string(), b.to_string())
    }

    fn extract_tfdt(mp4: &[u8]) -> Option<u64> {
        let pos = mp4.windows(4).position(|w| w == b"tfdt")?;
        let ver = *mp4.get(pos + 4)?;
        if ver == 0 {
            let b = mp4.get(pos + 8..pos + 12)?;
            Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64)
        } else {
            let b = mp4.get(pos + 8..pos + 16)?;
            Some(u64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
    }

    fn ws_open(addr: SocketAddr, cookie: &str) -> TcpStream {
        let mut ws = TcpStream::connect(addr).unwrap();
        ws.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET /ws/stream HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n"
        );
        ws.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut b).unwrap();
            hdr.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&hdr).contains("101 Switching Protocols"));
        ws
    }

    fn ws_read(ws: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut h = [0u8; 2];
        ws.read_exact(&mut h).unwrap();
        let opcode = h[0] & 0x0F;
        let len = match h[1] & 0x7F {
            126 => {
                let mut b = [0u8; 2];
                ws.read_exact(&mut b).unwrap();
                u16::from_be_bytes(b) as usize
            }
            127 => {
                let mut b = [0u8; 8];
                ws.read_exact(&mut b).unwrap();
                u64::from_be_bytes(b) as usize
            }
            n => n as usize,
        };
        let mut pay = vec![0u8; len];
        ws.read_exact(&mut pay).unwrap();
        (opcode, pay)
    }

    let mut cfg = test_config();
    cfg.max_web_viewers = 2;
    let mock = Arc::new(MockBackend::new());
    mock.manual_frame_mode.store(true, Ordering::Release);
    let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("disc-adm-pass".to_string()),
        Some("disc-view-pass".to_string()),
        reg,
        LogBuffer::new(),
        stop,
    )
    .unwrap();
    let vaddr = SocketAddr::from(([127, 0, 0, 1], web.viewer_addr().unwrap().port()));
    let (vcode, vhead, _) = http_post(vaddr, "/api/view/login", None, r#"{"token":"disc-view-pass"}"#);
    assert_eq!(vcode, 200);
    let vcookie = vhead
        .lines()
        .find_map(|l| {
            if l.to_ascii_lowercase().starts_with("set-cookie:") && l.contains("idis_view=") {
                l.split_once(':')
                    .map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
            } else {
                None
            }
        })
        .expect("viewer cookie");

    let mut ws = ws_open(vaddr, &vcookie);
    for _ in 0..50 {
        if !mock.frame_senders.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let sender = mock.frame_senders.lock().unwrap()[0].clone();
    let idr = || EncodedFrame {
        width: 1280,
        height: 720,
        bytes_per_row: 1280 * 4,
        annex_b: SYNTHETIC_H264_ANNEX_B.to_vec(),
        is_keyframe: true,
    };
    let p_frame = || EncodedFrame {
        width: 1280,
        height: 720,
        bytes_per_row: 1280 * 4,
        annex_b: vec![0, 0, 0, 1, 0x41, 0x9a, 0x22, 0x33],
        is_keyframe: false,
    };

    // Push initial IDR + P-frame to advance tfdt > 0.
    assert!(sender.send_latest(idr()));
    let mut first_epoch = None;
    let mut got_first_idr = false;
    for _ in 0..20 {
        let (op, pay) = ws_read(&mut ws);
        if op == 1 {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&pay) {
                if v["type"] == "init" {
                    first_epoch = v["epoch"].as_u64();
                }
            }
        } else if op == 2 && pay.first() == Some(&0x02) {
            got_first_idr = true;
            break;
        }
    }
    let first_epoch = first_epoch.expect("must receive initial init meta");
    assert!(got_first_idr, "must receive initial IDR segment");

    assert!(sender.send_latest(p_frame()));
    let mut got_p = false;
    for _ in 0..10 {
        let (op, pay) = ws_read(&mut ws);
        if op == 2 && pay.first() == Some(&0x03) {
            got_p = true;
            break;
        }
    }
    assert!(got_p, "must receive P-frame advancing tfdt");

    // Simulate Windows Default <-> Winlogon FFmpeg hot-swap: queue stale P-frame, mark discontinuity,
    // send another pre-IDR P-frame (must be dropped), then push the new encoder's first IDR.
    let _ = sender.send_latest(p_frame());
    sender.mark_stream_discontinuity();
    let _ = sender.send_latest(p_frame());
    thread::sleep(Duration::from_millis(40));
    assert!(sender.send_latest(idr()));

    let mut reset_epoch = None;
    let mut reset_flag = false;
    let mut reset_tfdt = None;
    let mut saw_stale_p_after_swap = false;
    for _ in 0..25 {
        let (op, pay) = ws_read(&mut ws);
        if op == 1 {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&pay) {
                if v["type"] == "init" && v["epoch"].as_u64().is_some_and(|e| e > first_epoch) {
                    reset_epoch = v["epoch"].as_u64();
                    reset_flag = v["reset"].as_bool().unwrap_or(false);
                }
            }
        } else if op == 2 {
            if pay.first() == Some(&0x03) && reset_epoch.is_none() {
                saw_stale_p_after_swap = true;
            } else if pay.first() == Some(&0x02) && reset_epoch.is_some() {
                reset_tfdt = extract_tfdt(&pay[1..]);
                break;
            }
        }
    }
    assert!(!saw_stale_p_after_swap, "stale P-frame after discontinuity must be dropped");
    assert!(
        reset_epoch.is_some_and(|e| e > first_epoch),
        "discontinuity must bump init epoch (first={first_epoch}, got={reset_epoch:?})"
    );
    assert!(reset_flag, "discontinuity init meta must set reset=true");
    assert_eq!(reset_tfdt, Some(0), "new timeline IDR after discontinuity must start at tfdt=0");
    web.stop();
}

#[test]
fn custom_low_power_policy_diagnostics_e2e() {
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_post(
        addr: SocketAddr,
        path: &str,
        cookie: Option<&str>,
        body: &str,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let ck = cookie
            .map(|c| format!("Cookie: {c}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (hdr, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, hdr.to_string(), b.to_string())
    }

    let cfg = test_config();
    let reg = Arc::new(SessionRegistry::new(cfg, Arc::new(MockBackend::new())));
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = start_web_server(
        "127.0.0.1:0",
        Some("lp-diag-pass".to_string()),
        None,
        reg,
        LogBuffer::new(),
        stop,
    )
    .unwrap();
    let (lcode, lhead, _) = http_post(
        web.addr,
        "/api/admin/login",
        None,
        &login_body(web.addr, "lp-diag-pass"),
    );
    assert_eq!(lcode, 200);
    let cookie = lhead
        .lines()
        .find_map(|l| {
            if l.to_ascii_lowercase().starts_with("set-cookie:") && l.contains("idis_admin=") {
                l.split_once(':')
                    .map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
            } else {
                None
            }
        })
        .expect("admin cookie");

    let (scode, _, sbody) = http_post(
        web.addr,
        "/api/admin/settings",
        Some(&cookie),
        r#"{"low_power":true,"low_power_policy":{"pause_web_sharing":false,"disable_p2p":false,"override_video":false,"trusted_devices_only":false,"allow_display_sleep":true,"hardware_power_efficiency":true}}"#,
    );
    assert_eq!(scode, 200, "settings update failed: {sbody}");

    let (dcode, _, dbody) = http_post(
        web.addr,
        "/api/admin/diagnostics/analyze",
        Some(&cookie),
        r#"{"symptom":"lag_stutter"}"#,
    );
    assert_eq!(dcode, 200);
    let rep: serde_json::Value = serde_json::from_str(&dbody).unwrap();
    assert_ne!(rep["overall_status"], "warn", "custom low_power_policy must not warn on lag_stutter: {rep}");
    assert!(
        !rep["root_cause_ids"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == "config_lifecycle")),
        "config_lifecycle must not be flagged when override_video=false & disable_p2p=false: {rep}"
    );
    let cfg_node = rep["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "config_lifecycle")
        .unwrap();
    let detail = cfg_node["evidence"][0]["detail"].as_str().unwrap_or("");
    assert!(!detail.contains("15fps"), "stale hardcoded detail: {detail}");
    assert!(!detail.contains("暂停对外网页观看"), "stale hardcoded detail: {detail}");
    web.stop();
}

#[test]
fn cluster_approval_pairing_rpc_display_claim_wake_and_hotkeys_e2e() {
    use idis::platform::PhysicalMonitorInfo;
    use idis::web::{start_web_server, LogBuffer};
    use std::io::{Read, Write};
    use std::net::SocketAddr;

    fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        let ck = cookie
            .map(|c| format!("Cookie: {c}\r\n"))
            .unwrap_or_default();
        let mut extra = String::new();
        for (k, v) in extra_headers {
            extra.push_str(&format!("{k}: {v}\r\n"));
        }
        let body_hdr = if method == "POST" {
            format!("Content-Type: application/json\r\nContent-Length: {}\r\n", body.len())
        } else {
            String::new()
        };
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{ck}{extra}{body_hdr}Connection: close\r\n\r\n{body}"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (hdr, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, hdr.to_string(), b.to_string())
    }

    fn admin_login(addr: SocketAddr, pass: &str) -> String {
        let (code, hdr, body) =
            http_req(addr, "POST", "/api/admin/login", None, &[], &login_body(addr, pass));
        assert_eq!(code, 200, "login failed on {addr}: {body}");
        hdr.lines()
            .find_map(|l| {
                if l.to_ascii_lowercase().starts_with("set-cookie:") && l.contains("idis_admin=") {
                    l.split_once(':')
                        .map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
                } else {
                    None
                }
            })
            .expect("admin cookie")
    }

    fn get_state(addr: SocketAddr, cookie: &str) -> (String, serde_json::Value) {
        let (code, _, body) = http_req(addr, "GET", "/api/admin/state", Some(cookie), &[], "");
        assert_eq!(code, 200, "GET /api/admin/state failed: {body}");
        let val = serde_json::from_str(&body).unwrap();
        (body, val)
    }

    let mock_a = Arc::new(MockBackend::new());
    mock_a.fail_ddc_switch.store(true, Ordering::Release);
    let mut cfg_a = test_config();
    cfg_a.host_name = "node-mac".to_string();
    let reg_a = Arc::new(SessionRegistry::new(cfg_a, mock_a.clone()));
    SessionRegistry::attach_display_wake_hook(&reg_a);

    let mock_b = Arc::new(MockBackend::new());
    mock_b.mock_physical_monitors.lock().unwrap().push(PhysicalMonitorInfo {
        index: 0,
        id: "mon:0".to_string(),
        name: "Shared-4K".to_string(),
        ddc_supported: true,
        current_input: Some(0x0f),
        current_input_label: "DP1".to_string(),
    });
    let mut cfg_b = test_config();
    cfg_b.host_name = "node-win".to_string();
    let reg_b = Arc::new(SessionRegistry::new(cfg_b, mock_b.clone()));
    SessionRegistry::attach_display_wake_hook(&reg_b);

    let stop = Arc::new(AtomicBool::new(false));
    let mut web_a = start_web_server(
        "127.0.0.1:0",
        Some("cluster-pass-a".to_string()),
        None,
        reg_a.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();
    let mut web_b = start_web_server(
        "127.0.0.1:0",
        Some("cluster-pass-b".to_string()),
        None,
        reg_b.clone(),
        LogBuffer::new(),
        stop.clone(),
    )
    .unwrap();

    let cookie_a = admin_login(web_a.addr, "cluster-pass-a");
    let cookie_b = admin_login(web_b.addr, "cluster-pass-b");

    // 1. Enable cluster on both nodes (A = HDMI1 / 0x11, B = DP1 / 0x0f)
    let (ca, _, ba) = http_req(
        web_a.addr,
        "POST",
        "/api/admin/cluster/config",
        Some(&cookie_a),
        &[],
        r#"{"enabled":true,"discovery_enabled":false,"local_input_code":17,"auto_claim_on_wake":true}"#,
    );
    assert_eq!(ca, 200, "cluster config A failed: {ba}");
    let (cb, _, bb) = http_req(
        web_b.addr,
        "POST",
        "/api/admin/cluster/config",
        Some(&cookie_b),
        &[],
        r#"{"enabled":true,"discovery_enabled":false,"local_input_code":15,"auto_claim_on_wake":true}"#,
    );
    assert_eq!(cb, 200, "cluster config B failed: {bb}");

    let a_node_id = get_state(web_a.addr, &cookie_a).1["cluster"]["node_id"]
        .as_str()
        .unwrap()
        .to_string();
    let b_node_id = get_state(web_b.addr, &cookie_b).1["cluster"]["node_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!a_node_id.is_empty() && !b_node_id.is_empty() && a_node_id != b_node_id);

    // 2. Unauthenticated & bad-signature /api/peer/rpc must be rejected with 401
    let (unauth_code, _, _) = http_req(
        web_b.addr,
        "POST",
        "/api/peer/rpc",
        None,
        &[],
        r#"{"method":"peer.status","params":{}}"#,
    );
    assert_eq!(unauth_code, 401);
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let (badsig_code, _, _) = http_req(
        web_b.addr,
        "POST",
        "/api/peer/rpc",
        None,
        &[
            ("X-Idis-Node", &a_node_id),
            ("X-Idis-Ts", &now_s),
            ("X-Idis-Nonce", "badnonce123456"),
            ("X-Idis-Sig", "deadbeef"),
        ],
        r#"{"method":"peer.status","params":{}}"#,
    );
    assert_eq!(badsig_code, 401);

    // 3. Approval pairing A -> B
    let b_ep = format!("http://127.0.0.1:{}", web_b.addr.port());
    let (ps_code, _, ps_body) = http_req(
        web_a.addr,
        "POST",
        "/api/admin/cluster/pair/start",
        Some(&cookie_a),
        &[],
        &format!(r#"{{"endpoint":"{b_ep}","target_name":"node-win"}}"#),
    );
    assert_eq!(ps_code, 200, "pair/start failed: {ps_body}");
    let ps_val: serde_json::Value = serde_json::from_str(&ps_body).unwrap();
    let req_id = ps_val["pair"]["request_id"].as_str().unwrap().to_string();
    let verify_code = ps_val["pair"]["verify_code"].as_str().unwrap().to_string();
    assert_eq!(verify_code.len(), 6);

    let (_, st_b) = get_state(web_b.addr, &cookie_b);
    let pend = st_b["cluster"]["pending_pair_requests"].as_array().unwrap();
    assert_eq!(pend.len(), 1);
    assert_eq!(pend[0]["request_id"], req_id);
    assert_eq!(pend[0]["verify_code"], verify_code);

    let (dec_code, _, dec_body) = http_req(
        web_b.addr,
        "POST",
        "/api/admin/cluster/pair/decide",
        Some(&cookie_b),
        &[],
        &format!(r#"{{"request_id":"{req_id}","approve":true}}"#),
    );
    assert_eq!(dec_code, 200, "pair/decide failed: {dec_body}");

    let mut paired_on_a = false;
    for _ in 0..100 {
        let (raw_a, st_a) = get_state(web_a.addr, &cookie_a);
        assert!(!raw_a.contains("peer_key"), "GET /api/admin/state must never leak peer_key");
        if st_a["cluster"]["peers"].as_array().is_some_and(|p| p.len() == 1) {
            paired_on_a = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(paired_on_a, "Node A background poller must complete pairing after B approval");
    let (raw_b, _) = get_state(web_b.addr, &cookie_b);
    assert!(!raw_b.contains("peer_key"), "Node B /api/admin/state must never leak peer_key");

    // 4. Display wake on A (local DDC fails) must claim shared monitor through B (0x11)
    mock_a.emit_display_wake();
    let mut saw_claim_0x11 = false;
    for _ in 0..60 {
        if mock_b
            .recorded_ddc_switches
            .lock()
            .unwrap()
            .iter()
            .any(|(_, code)| *code == 0x11)
        {
            saw_claim_0x11 = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(saw_claim_0x11, "A display wake must ask B to switch shared monitor to 0x11");

    // 5. Anti-ping-pong: immediate B wake (post-yield suppress) & A wake (cooldown) do not bounce
    let switches_before = mock_b.recorded_ddc_switches.lock().unwrap().len();
    mock_b.emit_display_wake();
    mock_a.emit_display_wake();
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        mock_b.recorded_ddc_switches.lock().unwrap().len(),
        switches_before,
        "anti-ping-pong cooldown & post-yield suppression must prevent bounce"
    );

    // 6. Global hotkeys on B: SwitchDisplayToPeer, ClaimDisplay, CycleDisplayHost
    let hk_payload = serde_json::json!({
        "global_hotkeys": [
            {
                "id": "hk-switch",
                "enabled": true,
                "keys": "ctrl+alt+1",
                "action": { "kind": "switch_display_to_peer", "peer_id": a_node_id, "input_code": 17 }
            },
            {
                "id": "hk-claim",
                "enabled": true,
                "keys": "ctrl+alt+2",
                "action": { "kind": "claim_display", "input_code": 15 }
            },
            {
                "id": "hk-cycle",
                "enabled": true,
                "keys": "ctrl+alt+3",
                "action": { "kind": "cycle_display_host" }
            }
        ]
    });
    let (hks_code, _, hks_body) = http_req(
        web_b.addr,
        "POST",
        "/api/admin/settings",
        Some(&cookie_b),
        &[],
        &hk_payload.to_string(),
    );
    assert_eq!(hks_code, 200, "saving cluster hotkeys failed: {hks_body}");

    for id in ["hk-switch", "hk-claim", "hk-cycle"] {
        let (tc, _, tb) = http_req(
            web_b.addr,
            "POST",
            "/api/admin/hotkeys/trigger",
            Some(&cookie_b),
            &[],
            &format!(r#"{{"id":"{id}"}}"#),
        );
        assert_eq!(tc, 200, "hotkey {id} failed: {tb}");
        let tv: serde_json::Value = serde_json::from_str(&tb).unwrap();
        assert_eq!(tv["ok"], true, "hotkey {id} returned ok=false: {tb}");
    }
    let after_hk: Vec<u8> = mock_b
        .recorded_ddc_switches
        .lock()
        .unwrap()
        .iter()
        .skip(switches_before)
        .map(|(_, c)| *c)
        .collect();
    assert_eq!(after_hk.len(), 3, "expected 3 DDC switches from 3 hotkeys, got {after_hk:?}");
    assert_eq!(after_hk[0], 0x11, "hk-switch must switch to 0x11");
    assert_eq!(after_hk[1], 0x0f, "hk-claim must switch to 0x0f");

    // 7. Cross-node notification A -> B
    let (nc, _, nb) = http_req(
        web_a.addr,
        "POST",
        "/api/admin/cluster/notify",
        Some(&cookie_a),
        &[],
        &format!(r#"{{"peer_id":"{b_node_id}","title":"切屏","message":"已唤醒 Mac"}}"#),
    );
    assert_eq!(nc, 200, "cluster notify failed: {nb}");
    let (_, st_b_msg) = get_state(web_b.addr, &cookie_b);
    let msgs = st_b_msg["cluster"]["recent_messages"].as_array().unwrap();
    assert!(
        msgs.iter().any(|m| m["message"] == "已唤醒 Mac"),
        "B recent_messages must record notification: {msgs:?}"
    );

    // 8. Unpair removes both sides & rejects subsequent RPC
    let (uc, _, ub) = http_req(
        web_a.addr,
        "POST",
        "/api/admin/cluster/peers/remove",
        Some(&cookie_a),
        &[],
        &format!(r#"{{"node_id":"{b_node_id}"}}"#),
    );
    assert_eq!(uc, 200, "cluster unpair failed: {ub}");
    assert!(get_state(web_a.addr, &cookie_a).1["cluster"]["peers"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(get_state(web_b.addr, &cookie_b).1["cluster"]["peers"]
        .as_array()
        .unwrap()
        .is_empty());
    let (post_unpair_code, _, _) = http_req(
        web_b.addr,
        "POST",
        "/api/peer/rpc",
        None,
        &[
            ("X-Idis-Node", &a_node_id),
            ("X-Idis-Ts", &now_s),
            ("X-Idis-Nonce", "afterunpair1234"),
            ("X-Idis-Sig", "0000"),
        ],
        r#"{"method":"peer.status","params":{}}"#,
    );
    assert_eq!(post_unpair_code, 401);

    stop.store(true, Ordering::SeqCst);
    web_a.stop();
    web_b.stop();
}
