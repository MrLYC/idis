use super::config_store::{load_persisted_settings, save_persisted_settings, PersistedSettings};
use super::*;
use crate::platform::{FrameReceiver, RecvFrameError};
use std::thread;
use std::time::Duration;

    #[test]
    fn flow_control_backpressure_and_ack_recovery() {
        let fc = FlowControl::new(2);
        // Before client sends any ACK, never stalls
        assert!(fc.try_acquire_send());
        assert!(fc.try_acquire_send());
        assert!(fc.try_acquire_send());

        // Once client sends an ACK, max_in_flight = 2 is enforced
        fc.on_ack();
        assert!(fc.try_acquire_send()); // in_flight -> 1
        assert!(fc.try_acquire_send()); // in_flight -> 2
        assert!(!fc.try_acquire_send()); // dropped!
        assert_eq!(fc.dropped_frames(), 1);

        // ACK frees a slot immediately
        fc.on_ack();
        assert_eq!(fc.in_flight(), 1);
        assert!(fc.try_acquire_send()); // in_flight -> 2

        // Safety timeout recovers even if no more ACKs arrive
        thread::sleep(Duration::from_millis(360));
        assert!(fc.try_acquire_send());
    }

    #[test]
    fn session_registry_wake_records_timestamp_and_resets_session_rtt() {
        use clap::Parser;
        let cfg = AppConfig::try_parse_from(["idis", "--auto-accept", "--config", "none"]).unwrap();
        let backend = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = SessionRegistry::new(cfg, backend);
        assert_eq!(reg.last_system_wake_at(), None);

        struct DummyWriter;
        impl crate::transport::FrameWriter for DummyWriter {
            fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
                Ok(())
            }
            fn close(&self) {}
        }
        let key = "127.0.0.1";
        let sid = reg
            .register_telemetry(key.to_string(), Arc::new(DummyWriter), 56846, false)
            .unwrap();
        let mut hdict = std::collections::BTreeMap::new();
        hdict.insert(
            "uniqueIdentifier".to_string(),
            crate::protocol::keyed_archive::ArchivedValue::String("ipad-wake-rtt".to_string()),
        );
        let hs = crate::protocol::messages::MessagePacket::new_send(
            "Handshake",
            crate::protocol::keyed_archive::ArchivedValue::Dict(hdict),
        );
        reg.handle_telemetry_bytes_for_session(key, Some(sid), &hs.encode().unwrap())
            .unwrap();

        let flow = reg.sessions.lock().unwrap().get(key).unwrap().flow.clone();
        assert!(flow.try_acquire_send_at(0, true));
        flow.on_frame_received_at(24);
        assert_eq!(flow.ewma_rtt_ms_at(24), Some(24.0));

        reg.on_system_wake();
        assert!(reg.last_system_wake_at().is_some());
        assert_eq!(flow.ewma_rtt_ms(), None);
        assert!(flow.try_acquire_send_at(100, true));
        flow.on_frame_received_at(120);
        assert_eq!(flow.ewma_rtt_ms_at(120), None);
        reg.close_all();
    }

    #[test]
    fn adaptive_per_screen_max_pixel_edge_handles_multi_screen_and_override() {
        let make_hs = |w: u32, h: u32| ClientHandshake {
            uid: "u".to_string(),
            name: "iPad".to_string(),
            model: "iPad".to_string(),
            system_name: "iOS".to_string(),
            system_version: "12.5".to_string(),
            client_version: "6.2".to_string(),
            data_protocol_version: 5,
            orientation: 1,
            screen_width: w,
            screen_height: h,
            udp_port: 0,
            supports_telemetry_cursor: true,
            supports_mirror_mode: false,
            supports_shared_main_mode: false,
            max_compression: None,
            preferred_compression: None,
            preferred_fps: None,
        };
        let mut vs = VideoSettings {
            width: 0,
            height: 0,
            fps: 30,
            bitrate_mbps: 16,
            hidpi: 2,
            integer_scale: false,
            max_pixel_edge: 0,
            adaptive_quality: true,
            abr_sensitivity: crate::config::AbrSensitivity::Balanced,
            half_fps_when_unfocused: false,
            quality: QualityPreset::Balanced,
            web_width: 1280,
            web_height: 720,
            web_fps: 30,
            web_bitrate_mbps: 16,
            web_hidpi: 1,
            web_max_pixel_edge: 0,
            web_quality: QualityPreset::Balanced,
        };
        // Default auto (0): adapts independently per connected screen, respecting 2x Retina!
        assert_eq!(SessionRegistry::effective_ipad_max_pixel_edge(&make_hs(2048, 1536), &vs), 2048);
        assert_eq!(SessionRegistry::effective_ipad_max_pixel_edge(&make_hs(2732, 2048), &vs), 2732);
        // Legacy iPad reporting 1024x768 points at 2x Retina streams true 2048px (not clamped to 1024px)
        assert_eq!(SessionRegistry::effective_ipad_max_pixel_edge(&make_hs(1024, 768), &vs), 2048);
        assert_eq!(SessionRegistry::effective_web_max_pixel_edge(&vs), 3840);
        // Manual 2048x1536 @ 2x with auto max_pixel_edge=0 on a 2048x1536 iPad MUST cap at the
        // iPad's physical 2048px long edge instead of oversampling to 3840x2880 (3.5x wasted pixels).
        vs.width = 2048;
        vs.height = 1536;
        assert_eq!(SessionRegistry::effective_ipad_max_pixel_edge(&make_hs(2048, 1536), &vs), 2048);
        assert_eq!(SessionRegistry::effective_ipad_max_pixel_edge(&make_hs(2732, 2048), &vs), 2732);
        // Manual lower 1x resolution does not wastefully upscale beyond its own backing size.
        vs.width = 1024;
        vs.height = 768;
        vs.hidpi = 1;
        assert_eq!(SessionRegistry::effective_ipad_max_pixel_edge(&make_hs(2048, 1536), &vs), 1024);
        // Explicit manual max_pixel_edge override still takes precedence.
        vs.width = 2048;
        vs.height = 1536;
        vs.hidpi = 2;
        vs.max_pixel_edge = 3840;
        assert_eq!(SessionRegistry::effective_ipad_max_pixel_edge(&make_hs(2048, 1536), &vs), 3840);
        vs.width = 0;
        vs.height = 0;
        vs.max_pixel_edge = 0;
        vs.hidpi = 1;
        assert_eq!(SessionRegistry::effective_ipad_max_pixel_edge(&make_hs(1024, 768), &vs), 1024);
        vs.hidpi = 2;

        // Explicit manual overrides for iPad and Web are independent
        vs.max_pixel_edge = 1536;
        assert_eq!(SessionRegistry::effective_ipad_max_pixel_edge(&make_hs(2732, 2048), &vs), 1536);
        assert_eq!(SessionRegistry::effective_web_max_pixel_edge(&vs), 3840);
        vs.web_max_pixel_edge = 1920;
        assert_eq!(SessionRegistry::effective_web_max_pixel_edge(&vs), 1920);
        vs.web_max_pixel_edge = 0;

        // Auto-resolution + 2x HiDPI on Retina iPad Air (2048x1536) resolves to 1024x768 logical (exact 1:1)
        vs.max_pixel_edge = 0;
        assert_eq!(
            SessionRegistry::resolve_dimensions_for_settings(&make_hs(2048, 1536), &vs, true),
            (1024, 768)
        );

        // Persisted settings round-trip
        let tmp = std::env::temp_dir().join(format!("idis_settings_test_{}.json", std::process::id()));
        let saved = PersistedSettings {
            width: 1280,
            height: 960,
            web_width: 1920,
            web_height: 1080,
            web_fps: 60,
            web_bitrate_mbps: 24,
            web_hidpi: 2,
            web_max_pixel_edge: 2560,
            fps: 60,
            bitrate_mbps: 24,
            hidpi: 2,
            integer_scale: true,
            max_pixel_edge: 2048,
            adaptive_quality: false,
            web_independent_screen: true,
            lock_action_ipad: LockAction::Disconnect,
            lock_action_web: LockAction::Keep,
            lock_delay_secs: 15,
            auto_max_in_flight: false,
            max_in_flight: 4,
            max_extended_screens: 3,
            max_web_viewers: 5,
            low_power: true,
        };
        save_persisted_settings(&tmp, &saved).unwrap();
        let loaded = load_persisted_settings(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!((loaded.width, loaded.height, loaded.fps, loaded.bitrate_mbps, loaded.hidpi), (1280, 960, 60, 24, 2));
        assert_eq!((loaded.web_width, loaded.web_height, loaded.web_fps, loaded.web_bitrate_mbps, loaded.web_hidpi, loaded.web_max_pixel_edge), (1920, 1080, 60, 24, 2, 2560));
        assert!(loaded.integer_scale);
        assert_eq!(loaded.max_pixel_edge, 2048);
        assert!(!loaded.adaptive_quality);
        assert!(loaded.web_independent_screen);
        assert_eq!(loaded.lock_action_ipad, LockAction::Disconnect);
        assert_eq!(loaded.lock_action_web, LockAction::Keep);
        assert_eq!(loaded.lock_delay_secs, 15);
        assert!(!loaded.auto_max_in_flight);
        assert_eq!(loaded.max_in_flight, 4);
        assert_eq!(loaded.max_extended_screens, 3);
        assert_eq!(loaded.max_web_viewers, 5);
    }

    #[test]
    fn new_feature_settings_round_trip_and_cli_override_isolation() {
        use clap::Parser;
        let tmp = std::env::temp_dir().join(format!(
            "idis_feat_cfg_{}.yaml",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);

        let mut cfg = AppConfig::try_parse_from([
            "idis",
            "--client-cursor",
            "--half-fps-unfocused",
            "--web-screen-mode",
            "main",
            "--web-require-approval",
        ])
        .unwrap();
        cfg.config_file = Some(tmp.display().to_string());
        let reg = SessionRegistry::new(cfg, Arc::new(crate::platform::mock::MockBackend::new()));
        assert!(reg.is_client_cursor());
        assert!(reg.video_settings().half_fps_when_unfocused);
        assert_eq!(reg.web_screen_mode(), crate::config::WebScreenMode::Main);
        assert!(!reg.is_web_independent_screen());
        assert!(reg.is_web_require_approval());

        // Modifying an unrelated setting must NOT leak CLI overrides to disk baseline (CFG-1)
        reg.set_max_web_viewers(3);
        let on_disk = crate::user_config::UserConfigFile::from_yaml_str(
            &std::fs::read_to_string(&tmp).unwrap(),
        )
        .unwrap();
        assert_eq!(on_disk.max_web_viewers, 3);
        assert!(!on_disk.client_cursor, "CLI --client-cursor must not leak");
        assert!(
            !on_disk.ipad.half_fps_when_unfocused,
            "CLI --half-fps-unfocused must not leak"
        );
        assert_eq!(
            on_disk.web_screen_mode,
            crate::config::WebScreenMode::FollowIpad,
            "CLI --web-screen-mode must not leak"
        );
        assert!(
            !on_disk.web_require_approval,
            "CLI --web-require-approval must not leak"
        );

        // Explicit runtime toggles MUST persist to disk
        reg.set_client_cursor(true);
        reg.set_web_require_approval(true);
        reg.set_web_screen_mode(crate::config::WebScreenMode::Main)
            .unwrap();
        let _ = reg.update_video_settings(VideoSettingsPatch {
            half_fps_when_unfocused: Some(true),
            ..Default::default()
        });
        let on_disk2 = crate::user_config::UserConfigFile::from_yaml_str(
            &std::fs::read_to_string(&tmp).unwrap(),
        )
        .unwrap();
        assert!(on_disk2.client_cursor);
        assert!(on_disk2.web_require_approval);
        assert_eq!(on_disk2.web_screen_mode, crate::config::WebScreenMode::Main);
        assert!(!on_disk2.web_independent_screen);
        assert!(on_disk2.ipad.half_fps_when_unfocused);

        // FFmpeg executable path runtime update, validation, persistence & reset to default
        assert_eq!(reg.ffmpeg_path(), "ffmpeg");
        assert!(reg.set_ffmpeg_path("/bad/path\nnewline").is_err());
        let custom_ffmpeg = std::env::temp_dir().join("ffmpeg").to_string_lossy().into_owned();
        assert_eq!(
            reg.set_ffmpeg_path(&format!("  {custom_ffmpeg}  ")).unwrap(),
            custom_ffmpeg
        );
        assert_eq!(reg.ffmpeg_path(), custom_ffmpeg);
        let on_disk3 = crate::user_config::UserConfigFile::from_yaml_str(
            &std::fs::read_to_string(&tmp).unwrap(),
        )
        .unwrap();
        assert_eq!(on_disk3.ffmpeg_path, custom_ffmpeg);
        assert_eq!(reg.set_ffmpeg_path("").unwrap(), "ffmpeg");
        assert_eq!(reg.ffmpeg_path(), "ffmpeg");
        let on_disk4 = crate::user_config::UserConfigFile::from_yaml_str(
            &std::fs::read_to_string(&tmp).unwrap(),
        )
        .unwrap();
        assert!(on_disk4.ffmpeg_path.is_empty());

        // iPad screen mode (Extend preferred vs Share Main) runtime update & YAML persistence
        assert_eq!(reg.ipad_screen_mode(), crate::config::IpadScreenMode::Extend);
        assert_eq!(reg.effective_ipad_capture_mode(), crate::config::CaptureMode::Extend);
        reg.set_ipad_screen_mode(crate::config::IpadScreenMode::Main);
        assert_eq!(reg.ipad_screen_mode(), crate::config::IpadScreenMode::Main);
        assert_eq!(reg.effective_ipad_capture_mode(), crate::config::CaptureMode::Main);
        let on_disk5 = crate::user_config::UserConfigFile::from_yaml_str(
            &std::fs::read_to_string(&tmp).unwrap(),
        )
        .unwrap();
        assert_eq!(on_disk5.ipad_screen_mode, crate::config::IpadScreenMode::Main);
        reg.set_ipad_screen_mode(crate::config::IpadScreenMode::Extend);

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn host_screen_lock_policies_pause_disconnect_and_keep() {
        use clap::Parser;
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        let backend = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = SessionRegistry::new(cfg, backend.clone());
        assert_eq!(reg.max_extended_screens(), 2);
        assert_eq!(reg.max_web_viewers(), 0);
        // Default max_web_viewers == 0 must disallow Web viewing!
        assert!(reg
            .subscribe_web_stream("127.0.0.1:50000".to_string(), None)
            .is_err());
        reg.set_max_web_viewers(2);

        assert_eq!(reg.lock_action_ipad(), LockAction::Pause);
        assert_eq!(reg.lock_action_web(), LockAction::Pause);
        assert_eq!(reg.lock_delay_secs(), 10);
        assert!(!reg.is_host_screen_locked());
        assert!(!reg.is_host_lock_paused_ipad());
        assert!(!reg.is_host_lock_paused_web());
        assert!(!reg.is_ipad_lock_disconnect_blocking());
        assert!(!reg.is_web_lock_disconnect_blocking());

        // 0) Default 10s grace delay: locking then unlocking quickly must NOT pause or disconnect!
        let sub1 = reg
            .subscribe_web_stream("127.0.0.1:50001".to_string(), None)
            .unwrap();
        reg.on_host_screen_lock_changed(true);
        assert!(reg.is_host_screen_locked());
        assert!(!reg.is_host_lock_enforced());
        assert!(!reg.is_host_lock_paused_web());
        assert!(!reg.is_web_lock_disconnect_blocking());
        assert_eq!(reg.list_web_viewers().len(), 1);
        reg.on_host_screen_lock_changed(false);
        assert!(!reg.is_host_screen_locked());

        // 1) Independent policies (delay=0): iPad=Keep while Web=Pause
        reg.set_lock_delay_secs(0);
        reg.set_lock_action_ipad(LockAction::Keep);
        reg.set_lock_action_web(LockAction::Pause);
        reg.on_host_screen_lock_changed(true);
        assert!(reg.is_host_lock_enforced());
        assert!(!reg.is_host_lock_paused_ipad());
        assert!(reg.is_host_lock_paused_web());
        assert_eq!(reg.list_web_viewers().len(), 1);
        reg.on_host_screen_lock_changed(false);
        assert!(!reg.is_host_lock_paused_web());

        let assert_disconnected = |rx: &FrameReceiver| {
            for _ in 0..2 {
                match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(_) => continue,
                    Err(RecvFrameError::Disconnected) => return,
                    Err(RecvFrameError::Timeout) => {
                        panic!("expected channel to be Disconnected, got Timeout");
                    }
                }
            }
            panic!("channel never reported Disconnected after draining buffered frame");
        };

        // 2) Web=Disconnect while iPad=Pause: lock kicks Web viewers without blocking iPad disconnect
        reg.set_lock_action_ipad(LockAction::Pause);
        reg.set_lock_action_web(LockAction::Disconnect);
        backend.screen_locked.store(true, Ordering::Release);
        reg.on_host_screen_lock_changed(true);
        assert!(reg.is_web_lock_disconnect_blocking());
        assert!(!reg.is_ipad_lock_disconnect_blocking());
        assert!(reg.is_host_lock_paused_ipad());
        assert!(!reg.is_host_lock_paused_web());
        assert_eq!(reg.list_web_viewers().len(), 0);
        assert_disconnected(&sub1.rx);
        assert!(reg
            .subscribe_web_stream("127.0.0.1:50002".to_string(), None)
            .is_err());
        drop(sub1);
        backend.screen_locked.store(false, Ordering::Release);
        reg.on_host_screen_lock_changed(false);
        assert!(!reg.is_web_lock_disconnect_blocking());

        // 2b) BUG-A2 regression: idle-wakeup race — even if lock entered with 10s grace,
        // `refresh_host_lock_state_now(true)` immediately enforces on incoming admission!
        reg.set_lock_delay_secs(10);
        backend.screen_locked.store(true, Ordering::Release);
        reg.on_host_screen_lock_changed(true);
        assert!(reg.is_host_screen_locked());
        assert!(!reg.is_host_lock_enforced());
        reg.refresh_host_lock_state_now(true);
        assert!(
            reg.is_host_lock_enforced(),
            "refresh_host_lock_state_now(true) must enforce immediately without leaking 10s grace"
        );
        assert!(reg
            .subscribe_web_stream("127.0.0.1:50099".to_string(), None)
            .is_err());
        backend.screen_locked.store(false, Ordering::Release);
        reg.refresh_host_lock_state_now(true);
        assert!(!reg.is_host_screen_locked());
        assert!(!reg.is_web_lock_disconnect_blocking());
        reg.set_lock_delay_secs(0);

        // 3) Both Keep: lock keeps viewers alive and does not pause or disconnect.
        reg.set_lock_action(LockAction::Keep);
        let sub2 = reg
            .subscribe_web_stream("127.0.0.1:50003".to_string(), None)
            .unwrap();
        reg.on_host_screen_lock_changed(true);
        assert!(reg.is_host_screen_locked());
        assert!(!reg.is_host_lock_paused_web());
        assert!(!reg.is_web_lock_disconnect_blocking());
        assert_eq!(reg.list_web_viewers().len(), 1);

        // 4) Switching Web policy to Disconnect while already locked kicks active viewers immediately.
        reg.set_lock_action_web(LockAction::Disconnect);
        assert!(reg.is_web_lock_disconnect_blocking());
        assert_eq!(reg.list_web_viewers().len(), 0);
        assert_disconnected(&sub2.rx);
        drop(sub2);
        reg.close_all();
    }

    #[test]
    fn wait_idle_wakes_immediately_on_activity_or_stop() {
        use clap::Parser;
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        cfg.max_web_viewers = 2;
        let backend = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, backend));
        assert!(!reg.has_any_sessions_or_viewers());

        // 1. Wakes promptly when a stop flag + lifecycle notification fires
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = stop.clone();
        let reg_c = reg.clone();
        let t0 = std::time::Instant::now();
        let waker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            stop_c.store(true, Ordering::SeqCst);
            reg_c.notify_lifecycle_wakeup();
        });
        reg.wait_idle(&stop, Some(Duration::from_secs(5)));
        assert!(
            t0.elapsed() < Duration::from_millis(400),
            "wait_idle should wake immediately on notify_lifecycle_wakeup"
        );
        waker.join().unwrap();

        // 2. Returns immediately without blocking when a Web viewer is active
        stop.store(false, Ordering::SeqCst);
        let sub = reg
            .subscribe_web_stream("127.0.0.1:50099".to_string(), None)
            .unwrap();
        assert!(reg.has_any_sessions_or_viewers());
        let t1 = std::time::Instant::now();
        reg.wait_idle(&stop, Some(Duration::from_secs(5)));
        assert!(
            t1.elapsed() < Duration::from_millis(100),
            "wait_idle must return immediately while viewers are active"
        );
        drop(sub);
        assert!(!reg.has_any_sessions_or_viewers());
        reg.close_all();
    }

    #[test]
    fn config_presets_save_apply_delete_preserve_trusted_devices() {
        use clap::Parser;
        let tmp = std::env::temp_dir().join(format!(
            "idis_presets_test_{}.yaml",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);

        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some(tmp.display().to_string());
        let backend = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = SessionRegistry::new(cfg, backend);

        // Seed a trusted device — switching presets must NEVER clobber it.
        reg.trust_device_and_save("fp:a1b2c3d4e5f60718293a4b5c", "", "My iPad", "iPad")
            .unwrap();

        // Customize runtime settings and save as custom preset "会议投屏"
        reg.set_max_web_viewers(5);
        reg.update_polling_config(PollingPatch {
            main_loop_ms: Some(333),
            cursor_poll_ms: Some(25),
            usb_retry_ms: Some(1500),
            admin_poll_ms: Some(3500),
        });
        let saved = reg.save_current_as_preset("会议投屏").unwrap();
        assert_eq!(saved.name, "会议投屏");
        assert_eq!(saved.max_web_viewers, 5);
        assert_eq!(saved.polling.main_loop_ms, 333);

        // Apply built-in "极简省电" preset -> switches to low_power & eco polling while keeping trusted device
        let eco = reg.apply_preset("极简省电").unwrap();
        assert!(eco.low_power);
        assert_eq!(eco.max_web_viewers, 0);
        assert_eq!(eco.polling.main_loop_ms, 500);
        assert_eq!(eco.active_preset.as_deref(), Some("极简省电"));
        assert!(reg
            .trust_store()
            .is_trusted(Some("fp:a1b2c3d4e5f60718293a4b5c")));

        // Switch back to custom preset "会议投屏"
        let meeting = reg.apply_preset("会议投屏").unwrap();
        assert!(!meeting.low_power);
        assert_eq!(meeting.max_web_viewers, 5);
        assert_eq!(meeting.polling.main_loop_ms, 333);
        assert_eq!(meeting.polling.admin_poll_ms, 3500);
        assert_eq!(meeting.active_preset.as_deref(), Some("会议投屏"));
        assert!(reg
            .trust_store()
            .is_trusted(Some("fp:a1b2c3d4e5f60718293a4b5c")));

        // Delete custom preset -> clears active_preset & persists cleanly
        assert!(reg.delete_preset("会议投屏").unwrap());
        let (active_after, list_after) = reg.list_presets();
        assert!(active_after.is_none());
        assert!(list_after.is_empty());
        assert!(reg
            .trust_store()
            .is_trusted(Some("fp:a1b2c3d4e5f60718293a4b5c")));

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn apply_preset_guards_corrupt_yaml_and_preserves_allow_input_on_builtins() {
        use clap::Parser;
        let tmp = std::env::temp_dir().join(format!(
            "idis_preset_invariants_{}.yaml",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);

        // 1) Invariant CFG-2: corrupt disk YAML MUST reject apply_preset without overwriting disk.
        let corrupt_body = "version: 1\nallow_input: [broken yaml\n";
        std::fs::write(&tmp, corrupt_body).unwrap();
        let mut cfg_corrupt = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg_corrupt.config_file = Some(tmp.display().to_string());
        let reg_corrupt = SessionRegistry::new(
            cfg_corrupt,
            Arc::new(crate::platform::mock::MockBackend::new()),
        );
        assert!(reg_corrupt.is_config_corrupt());
        assert!(
            reg_corrupt.apply_preset("极简省电").is_err(),
            "apply_preset must refuse to overwrite corrupt YAML (Invariant CFG-2)"
        );
        assert_eq!(
            std::fs::read_to_string(&tmp).unwrap(),
            corrupt_body,
            "corrupt disk YAML must remain byte-for-byte untouched"
        );
        let _ = std::fs::remove_file(&tmp);

        // 2) Applying built-in starter presets must preserve persisted `allow_input: true`.
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some(tmp.display().to_string());
        let reg = SessionRegistry::new(cfg, Arc::new(crate::platform::mock::MockBackend::new()));
        reg.set_input_allowed(true);
        assert!(reg.is_input_allowed());

        let eco = reg.apply_preset("极简省电").unwrap();
        assert!(
            eco.allow_input && reg.is_input_allowed(),
            "built-in starter presets must not silently revoke allow_input"
        );

        let hd = reg.apply_preset("高清副屏").unwrap();
        assert!(
            hd.allow_input && reg.is_input_allowed(),
            "built-in starter presets must preserve allow_input across switches"
        );

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn input_stats_tracks_view_only_drops_and_successful_injection() {
        use clap::Parser;
        let mut cfg = AppConfig::try_parse_from(["idis", "--auto-accept", "--config", "none"]).unwrap();
        cfg.allow_input = false;
        let backend = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = SessionRegistry::new(cfg, backend.clone());

        struct DummyWriter;
        impl crate::transport::FrameWriter for DummyWriter {
            fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
                Ok(())
            }
            fn close(&self) {}
        }
        let key = "127.0.0.1";
        let sid = reg
            .register_telemetry(key.to_string(), Arc::new(DummyWriter), 56846, false)
            .unwrap();
        let mut hdict = std::collections::BTreeMap::new();
        hdict.insert(
            "uniqueIdentifier".to_string(),
            crate::protocol::keyed_archive::ArchivedValue::String("ipad-in-1".to_string()),
        );
        hdict.insert(
            "name".to_string(),
            crate::protocol::keyed_archive::ArchivedValue::String("iPad".to_string()),
        );
        let hs = crate::protocol::messages::MessagePacket::new_send(
            "Handshake",
            crate::protocol::keyed_archive::ArchivedValue::Dict(hdict),
        );
        reg.handle_telemetry_bytes_for_session(key, Some(sid), &hs.encode().unwrap())
            .unwrap();
        let (_sid, dgen) = reg
            .attach_data_channel_checked(key, Some(sid), Arc::new(DummyWriter))
            .unwrap();

        let mut kb = std::collections::BTreeMap::new();
        kb.insert(
            "specialValue".to_string(),
            crate::protocol::keyed_archive::ArchivedValue::Int(0),
        );
        kb.insert(
            "value".to_string(),
            crate::protocol::keyed_archive::ArchivedValue::Int(b'x' as i64),
        );
        let kb_bytes = crate::protocol::keyed_archive::archive(
            &crate::protocol::keyed_archive::ArchivedValue::Object {
                class_name: "MSMKeyboardEvent".to_string(),
                classes: vec!["MSMKeyboardEvent".to_string(), "NSObject".to_string()],
                fields: kb,
            },
        )
        .unwrap();

        // While view-only (allow_input=false), event is counted as dropped_view_only.
        reg.handle_data_bytes_for_session(key, Some(sid), Some(dgen), &kb_bytes)
            .unwrap();
        let st1 = reg.input_stats();
        assert_eq!(st1.received, 1);
        assert_eq!(st1.dropped_view_only, 1);
        assert_eq!(st1.injected, 0);

        // Enable allow_input -> event is injected and counted.
        reg.set_input_allowed(true);
        reg.handle_data_bytes_for_session(key, Some(sid), Some(dgen), &kb_bytes)
            .unwrap();
        let st2 = reg.input_stats();
        assert_eq!(st2.received, 2);
        assert_eq!(st2.injected, 1);
        assert!(backend
            .recorded_inputs
            .lock()
            .unwrap()
            .contains(&crate::protocol::messages::InputEvent::KeyUnicode { ch: b'x' as u16 }));

        reg.close_session_if_id(key, sid);
    }

    #[test]
    fn edge_gestures_trigger_custom_actions_pause_toggle_input_and_disconnect() {
        use crate::protocol::keyed_archive::{archive, ArchivedValue};
        use crate::protocol::messages::{InputEvent, KEY_MOD_CTRL};
        use crate::user_config::{EdgeGestureSlot, EdgeGesturesConfig, GestureAction};
        use clap::Parser;
        use std::collections::BTreeMap;

        let mut cfg =
            AppConfig::try_parse_from(["idis", "--auto-accept", "--allow-input", "--config", "none"])
                .unwrap();
        cfg.allow_input = true;
        let backend = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = SessionRegistry::new(cfg, backend.clone());

        struct DummyWriter;
        impl crate::transport::FrameWriter for DummyWriter {
            fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
                Ok(())
            }
            fn close(&self) {}
        }

        let encode_touch = |phase: i64, x: f64, y: f64| -> Vec<u8> {
            let mut touch_fields = BTreeMap::new();
            touch_fields.insert("_phase".to_string(), ArchivedValue::Int(phase));
            touch_fields.insert("_tapCount".to_string(), ArchivedValue::Int(1));
            touch_fields.insert("_location.x".to_string(), ArchivedValue::Real(x));
            touch_fields.insert("_location.y".to_string(), ArchivedValue::Real(y));
            let touch = ArchivedValue::Object {
                class_name: "MSMTouch".to_string(),
                classes: vec!["MSMTouch".to_string(), "NSObject".to_string()],
                fields: touch_fields,
            };
            let mut ev_fields = BTreeMap::new();
            ev_fields.insert("_subtype".to_string(), ArchivedValue::Int(0));
            ev_fields.insert("_allTouches".to_string(), ArchivedValue::Set(vec![touch]));
            archive(&ArchivedValue::Object {
                class_name: "MSMTouchEvent".to_string(),
                classes: vec![
                    "MSMTouchEvent".to_string(),
                    "MSMEvent".to_string(),
                    "NSObject".to_string(),
                ],
                fields: ev_fields,
            })
            .unwrap()
        };

        let key = "127.0.0.1";
        let sid = reg
            .register_telemetry(key.to_string(), Arc::new(DummyWriter), 56846, false)
            .unwrap();
        let mut hdict = BTreeMap::new();
        hdict.insert(
            "uniqueIdentifier".to_string(),
            ArchivedValue::String("ipad-gesture-1".to_string()),
        );
        hdict.insert("name".to_string(), ArchivedValue::String("iPad".to_string()));
        hdict.insert("width".to_string(), ArchivedValue::Int(1024));
        hdict.insert("height".to_string(), ArchivedValue::Int(768));
        let hs = crate::protocol::messages::MessagePacket::new_send(
            "Handshake",
            ArchivedValue::Dict(hdict),
        );
        reg.handle_telemetry_bytes_for_session(key, Some(sid), &hs.encode().unwrap())
            .unwrap();
        let (_sid, dgen) = reg
            .attach_data_channel_checked(key, Some(sid), Arc::new(DummyWriter))
            .unwrap();

        let (sw, sh) = {
            let map = reg.sessions.lock().unwrap();
            let sz = *map
                .get(key)
                .unwrap()
                .capture
                .as_ref()
                .unwrap()
                .actual_size
                .lock()
                .unwrap();
            sz
        };
        assert!(sw >= 320 && sh >= 240);

        reg.set_gestures_config(EdgeGesturesConfig {
            enabled: true,
            edge_zone_pct: 10,
            min_swipe_pct: 8,
            screenshot_dir: String::new(),
            move_cursor_on_hotkey: false,
            left_top_swipe_right: GestureAction::Hotkey {
                keys: "ctrl+left".to_string(),
                move_cursor_to_ipad: None,
            },
            left_bottom_swipe_right: GestureAction::RightClick,
            right_top_swipe_left: GestureAction::TogglePause,
            right_bottom_swipe_left: GestureAction::ToggleInput,
            ..Default::default()
        })
        .unwrap();

        let send_swipe = |sx: f64, sy: f64, ex: f64, ey: f64| {
            reg.handle_data_bytes_for_session(key, Some(sid), Some(dgen), &encode_touch(0, sx, sy))
                .unwrap();
            reg.handle_data_bytes_for_session(key, Some(sid), Some(dgen), &encode_touch(1, ex, ey))
                .unwrap();
            reg.handle_data_bytes_for_session(key, Some(sid), Some(dgen), &encode_touch(3, ex, ey))
                .unwrap();
        };

        // 1) Left-top swipe right -> injects ctrl+left hotkey without moving cursor when move_cursor_on_hotkey=false.
        send_swipe(12.0, sh as f64 * 0.2, sw as f64 * 0.25, sh as f64 * 0.21);
        {
            let rec = backend.recorded_inputs.lock().unwrap();
            assert_eq!(
                *rec,
                vec![InputEvent::KeyModified {
                    key_code: Some(0x7B),
                    ch: None,
                    modifiers: KEY_MOD_CTRL,
                }]
            );
        }
        assert_eq!(
            backend.move_cursor_to_display_calls.load(Ordering::Acquire),
            0,
            "move_cursor_on_hotkey=false must keep host cursor untouched"
        );
        assert_eq!(
            reg.last_gesture().unwrap().slot,
            EdgeGestureSlot::LeftTopSwipeRight
        );
        backend.recorded_inputs.lock().unwrap().clear();

        // 1b) Enabling move_cursor_on_hotkey=true MUST move cursor to this display before hotkey injection!
        let mut mc_cfg = reg.gestures_config();
        mc_cfg.move_cursor_on_hotkey = true;
        reg.set_gestures_config(mc_cfg).unwrap();
        send_swipe(12.0, sh as f64 * 0.2, sw as f64 * 0.25, sh as f64 * 0.21);
        assert_eq!(
            backend.move_cursor_to_display_calls.load(Ordering::Acquire),
            1,
            "move_cursor_on_hotkey=true must move host cursor onto this iPad display before hotkey"
        );
        // 1c) Per-slot override: move_cursor_to_ipad=Some(false) overrides global true,
        //     and Some(true) overrides global false!
        let mut slot_cfg = reg.gestures_config();
        slot_cfg.move_cursor_on_hotkey = true;
        slot_cfg.left_top_swipe_right = GestureAction::Hotkey {
            keys: "ctrl+left".to_string(),
            move_cursor_to_ipad: Some(false),
        };
        reg.set_gestures_config(slot_cfg).unwrap();
        send_swipe(12.0, sh as f64 * 0.2, sw as f64 * 0.25, sh as f64 * 0.21);
        assert_eq!(
            backend.move_cursor_to_display_calls.load(Ordering::Acquire),
            1,
            "per-slot move_cursor_to_ipad=Some(false) must override global true"
        );
        let mut slot_cfg2 = reg.gestures_config();
        slot_cfg2.move_cursor_on_hotkey = false;
        slot_cfg2.left_top_swipe_right = GestureAction::Hotkey {
            keys: "ctrl+left".to_string(),
            move_cursor_to_ipad: Some(true),
        };
        reg.set_gestures_config(slot_cfg2).unwrap();
        send_swipe(12.0, sh as f64 * 0.2, sw as f64 * 0.25, sh as f64 * 0.21);
        assert_eq!(
            backend.move_cursor_to_display_calls.load(Ordering::Acquire),
            2,
            "per-slot move_cursor_to_ipad=Some(true) must override global false"
        );
        backend.recorded_inputs.lock().unwrap().clear();

        // 2) Edge tap near left-top replays normal MouseDown + MouseUp (never breaks edge buttons).
        reg.handle_data_bytes_for_session(key, Some(sid), Some(dgen), &encode_touch(0, 14.0, 30.0))
            .unwrap();
        reg.handle_data_bytes_for_session(key, Some(sid), Some(dgen), &encode_touch(3, 16.0, 31.0))
            .unwrap();
        {
            let rec = backend.recorded_inputs.lock().unwrap();
            assert_eq!(rec.len(), 2);
            assert!(matches!(rec[0], InputEvent::MouseDown { .. }));
            assert!(matches!(rec[1], InputEvent::MouseUp { .. }));
        }
        backend.recorded_inputs.lock().unwrap().clear();

        // 3) Right-top swipe left -> toggles stream_paused ON then OFF while preserving session.
        send_swipe(
            sw as f64 - 12.0,
            sh as f64 * 0.2,
            sw as f64 * 0.75,
            sh as f64 * 0.21,
        );
        assert!(reg.list_sessions()[0].stream_paused);
        send_swipe(
            sw as f64 - 12.0,
            sh as f64 * 0.2,
            sw as f64 * 0.75,
            sh as f64 * 0.21,
        );
        assert!(!reg.list_sessions()[0].stream_paused);

        // 4) Right-bottom swipe left -> toggles allow_input OFF; hotkey gesture is blocked while
        //    view-only, yet right-bottom swipe left still re-enables allow_input!
        send_swipe(
            sw as f64 - 12.0,
            sh as f64 * 0.8,
            sw as f64 * 0.75,
            sh as f64 * 0.81,
        );
        assert!(!reg.is_input_allowed());
        send_swipe(12.0, sh as f64 * 0.2, sw as f64 * 0.25, sh as f64 * 0.21);
        assert!(backend.recorded_inputs.lock().unwrap().is_empty());
        assert!(reg.last_gesture().unwrap().blocked_reason.is_some());
        send_swipe(
            sw as f64 - 12.0,
            sh as f64 * 0.8,
            sw as f64 * 0.75,
            sh as f64 * 0.81,
        );
        assert!(reg.is_input_allowed());

        // 4.5) Rebind left-bottom swipe right to Screenshot into a custom temp directory ->
        //      creates `<dir>/idis-YYYY-MM-DD/*.png` with valid PNG header even when view-only.
        let shot_tmp = std::env::temp_dir().join(format!(
            "idis-shot-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut scfg = reg.gestures_config();
        scfg.screenshot_dir = shot_tmp.to_string_lossy().into_owned();
        scfg.left_bottom_swipe_right = GestureAction::Screenshot;
        reg.set_gestures_config(scfg).unwrap();
        reg.set_input_allowed(false);
        send_swipe(12.0, sh as f64 * 0.8, sw as f64 * 0.25, sh as f64 * 0.81);
        let lg = reg.last_gesture().unwrap();
        assert_eq!(lg.slot, EdgeGestureSlot::LeftBottomSwipeRight);
        assert!(lg.blocked_reason.is_none());
        let saved_path = std::path::PathBuf::from(lg.detail.expect("screenshot saved path"));
        assert!(saved_path.is_file());
        let parent_name = saved_path
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy();
        assert!(
            parent_name.starts_with("idis-") && parent_name.len() == "idis-YYYY-MM-DD".len(),
            "unexpected dated folder name: {parent_name}"
        );
        let shot_fname = saved_path.file_name().unwrap().to_string_lossy();
        assert!(
            shot_fname.starts_with("idis-")
                && shot_fname.ends_with(".png")
                && shot_fname.len() >= "idis-YYYY-MM-DD_HH-MM-SS-mmm.png".len(),
            "gesture screenshot filename must contain full date+time timestamp: {shot_fname}"
        );
        let png_bytes = std::fs::read(&saved_path).unwrap();
        assert!(png_bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));
        let _ = std::fs::remove_dir_all(&shot_tmp);

        // 4.6) Rebind left-top to CloseWebSharing & left-bottom to LockHost (both work while view-only!)
        let close_web_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let close_web_calls_cb = close_web_calls.clone();
        reg.set_close_web_sharing_handler(Arc::new(move || {
            close_web_calls_cb.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            true
        }));
        let mut g_priv = reg.gestures_config();
        g_priv.left_top_swipe_right = GestureAction::CloseWebSharing;
        g_priv.left_bottom_swipe_right = GestureAction::LockHost;
        reg.set_gestures_config(g_priv).unwrap();

        send_swipe(12.0, sh as f64 * 0.2, sw as f64 * 0.25, sh as f64 * 0.21);
        assert_eq!(close_web_calls.load(std::sync::atomic::Ordering::Acquire), 1);
        assert!(reg.last_gesture().unwrap().blocked_reason.is_none());

        send_swipe(12.0, sh as f64 * 0.8, sw as f64 * 0.25, sh as f64 * 0.81);
        assert_eq!(
            backend
                .lock_host_screen_calls
                .load(std::sync::atomic::Ordering::Acquire),
            1
        );
        assert!(reg.is_host_screen_locked());
        assert!(reg.last_gesture().unwrap().blocked_reason.is_none());
        backend
            .screen_locked
            .store(false, std::sync::atomic::Ordering::Release);
        reg.refresh_host_lock_state_now(true);
        reg.set_input_allowed(true);

        // 5) Rebind right-top swipe left to Disconnect -> closes the session cleanly.
        let mut gcfg = reg.gestures_config();
        gcfg.right_top_swipe_left = GestureAction::Disconnect;
        reg.set_gestures_config(gcfg).unwrap();
        send_swipe(
            sw as f64 - 12.0,
            sh as f64 * 0.2,
            sw as f64 * 0.75,
            sh as f64 * 0.21,
        );
        assert!(reg.list_sessions().is_empty());
    }

    #[test]
    fn edge_gestures_including_90_bend_work_in_ipad_annotation_mode_without_leaking_strokes() {
        use crate::protocol::keyed_archive::{archive, ArchivedValue};
        use crate::user_config::{EdgeGestureSlot, EdgeGesturesConfig, GestureAction};
        use clap::Parser;
        use std::collections::BTreeMap;

        let mut cfg =
            AppConfig::try_parse_from(["idis", "--auto-accept", "--allow-input", "--config", "none"])
                .unwrap();
        cfg.allow_input = true;
        let backend = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = SessionRegistry::new(cfg, backend.clone());

        struct DummyWriter;
        impl crate::transport::FrameWriter for DummyWriter {
            fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
                Ok(())
            }
            fn close(&self) {}
        }

        let encode_touch = |phase: i64, x: f64, y: f64| -> Vec<u8> {
            let mut touch_fields = BTreeMap::new();
            touch_fields.insert("_phase".to_string(), ArchivedValue::Int(phase));
            touch_fields.insert("_tapCount".to_string(), ArchivedValue::Int(1));
            touch_fields.insert("_location.x".to_string(), ArchivedValue::Real(x));
            touch_fields.insert("_location.y".to_string(), ArchivedValue::Real(y));
            let touch = ArchivedValue::Object {
                class_name: "MSMTouch".to_string(),
                classes: vec!["MSMTouch".to_string(), "NSObject".to_string()],
                fields: touch_fields,
            };
            let mut ev_fields = BTreeMap::new();
            ev_fields.insert("_subtype".to_string(), ArchivedValue::Int(0));
            ev_fields.insert("_allTouches".to_string(), ArchivedValue::Set(vec![touch]));
            let ev = ArchivedValue::Object {
                class_name: "MSMTouchEvent".to_string(),
                classes: vec![
                    "MSMTouchEvent".to_string(),
                    "MSMEvent".to_string(),
                    "NSObject".to_string(),
                ],
                fields: ev_fields,
            };
            archive(&ev).unwrap()
        };

        let key = "127.0.0.1";
        let sid = reg
            .register_telemetry(key.to_string(), Arc::new(DummyWriter), 56846, false)
            .unwrap();
        let mut hdict = BTreeMap::new();
        hdict.insert(
            "uniqueIdentifier".to_string(),
            ArchivedValue::String("ipad-annot-bend-1".to_string()),
        );
        hdict.insert("name".to_string(), ArchivedValue::String("iPad".to_string()));
        hdict.insert("width".to_string(), ArchivedValue::Int(1024));
        hdict.insert("height".to_string(), ArchivedValue::Int(768));
        let hs = crate::protocol::messages::MessagePacket::new_send(
            "Handshake",
            ArchivedValue::Dict(hdict),
        );
        reg.handle_telemetry_bytes_for_session(key, Some(sid), &hs.encode().unwrap())
            .unwrap();
        let (_sid, dgen) = reg
            .attach_data_channel_checked(key, Some(sid), Arc::new(DummyWriter))
            .unwrap();

        let (sw, sh) = {
            let map = reg.sessions.lock().unwrap();
            let sz = *map
                .get(key)
                .unwrap()
                .capture
                .as_ref()
                .unwrap()
                .actual_size
                .lock()
                .unwrap();
            sz
        };
        let swf = sw as f64;
        let shf = sh as f64;

        // Enable annotations + iPad direct-draw mode, and configure both straight & 90°-bend gestures.
        reg.set_allow_annotations(true);
        assert!(reg.set_ipad_annotation_draw(key, true).unwrap());
        assert!(reg.is_ipad_annotation_drawing(key));

        reg.set_gestures_config(EdgeGesturesConfig {
            enabled: true,
            edge_zone_pct: 10,
            min_swipe_pct: 8,
            left_top_swipe_right: GestureAction::None,
            left_top_swipe_right_up: GestureAction::ClearAnnotations,
            left_top_swipe_right_down: GestureAction::ToggleAnnotation,
            right_top_swipe_left: GestureAction::TogglePause,
            ..Default::default()
        })
        .unwrap();

        let screen_id = reg.ipad_effective_annotation_screen(key);
        let stroke_count = || {
            reg.annotations
                .lock()
                .unwrap()
                .strokes_for_screen(&screen_id, crate::session::annotation::now_unix_ms())
                .len()
        };

        // 1) Non-edge touch in center draws a stroke on the annotation canvas!
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(0, swf * 0.5, shf * 0.5),
        )
        .unwrap();
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(1, swf * 0.55, shf * 0.55),
        )
        .unwrap();
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(3, swf * 0.55, shf * 0.55),
        )
        .unwrap();
        assert_eq!(stroke_count(), 1, "center touch must draw annotation stroke");

        // 2) Straight edge gesture (RightTopSwipeLeft -> TogglePause) STILL triggers in draw mode
        //    and does NOT leak a stroke onto the canvas!
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(0, swf - 12.0, shf * 0.2),
        )
        .unwrap();
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(1, swf * 0.75, shf * 0.21),
        )
        .unwrap();
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(3, swf * 0.75, shf * 0.21),
        )
        .unwrap();
        assert!(reg.list_sessions()[0].stream_paused);
        assert_eq!(
            stroke_count(),
            1,
            "straight edge gesture must not leak any stroke onto annotation canvas"
        );

        // 3) 90°-bend gesture (LeftTopSwipeRightUp -> ClearAnnotations) STILL triggers in draw mode
        //    and clears the canvas without leaking a new stroke!
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(0, 12.0, shf * 0.3),
        )
        .unwrap();
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(1, swf * 0.22, shf * 0.3),
        )
        .unwrap();
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(1, swf * 0.22 + 4.0, shf * 0.3 - 80.0),
        )
        .unwrap();
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(3, swf * 0.22 + 4.0, shf * 0.3 - 80.0),
        )
        .unwrap();
        assert_eq!(
            reg.last_gesture().unwrap().slot,
            EdgeGestureSlot::LeftTopSwipeRightUp
        );
        assert_eq!(
            stroke_count(),
            0,
            "90°-bend ClearAnnotations must clear canvas and never leak tail strokes"
        );

        // 4) 90°-bend gesture (LeftTopSwipeRightDown -> ToggleAnnotation) cleanly exits draw mode!
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(0, 12.0, shf * 0.3),
        )
        .unwrap();
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(1, swf * 0.22, shf * 0.3),
        )
        .unwrap();
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(1, swf * 0.22 + 4.0, shf * 0.3 + 80.0),
        )
        .unwrap();
        reg.handle_data_bytes_for_session(
            key,
            Some(sid),
            Some(dgen),
            &encode_touch(3, swf * 0.22 + 4.0, shf * 0.3 + 80.0),
        )
        .unwrap();
        assert_eq!(
            reg.last_gesture().unwrap().slot,
            EdgeGestureSlot::LeftTopSwipeRightDown
        );
        assert!(
            !reg.is_ipad_annotation_drawing(key),
            "90°-bend ToggleAnnotation must toggle draw mode off cleanly"
        );
        assert_eq!(stroke_count(), 0);
    }

    #[test]
    fn exiting_ipad_annotation_mode_clears_that_ipads_strokes() {
        use crate::protocol::keyed_archive::ArchivedValue;
        use clap::Parser;
        use std::collections::BTreeMap;

        let cfg = AppConfig::try_parse_from(["idis", "--auto-accept", "--config", "none"]).unwrap();
        let backend = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = SessionRegistry::new(cfg, backend.clone());

        struct DummyWriter;
        impl crate::transport::FrameWriter for DummyWriter {
            fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
                Ok(())
            }
            fn close(&self) {}
        }

        let key = "127.0.0.1";
        let sid = reg
            .register_telemetry(key.to_string(), Arc::new(DummyWriter), 56846, false)
            .unwrap();
        let mut hdict = BTreeMap::new();
        hdict.insert(
            "uniqueIdentifier".to_string(),
            ArchivedValue::String("ipad-annot-exit-1".to_string()),
        );
        hdict.insert("name".to_string(), ArchivedValue::String("iPad".to_string()));
        hdict.insert("width".to_string(), ArchivedValue::Int(1024));
        hdict.insert("height".to_string(), ArchivedValue::Int(768));
        let hs = crate::protocol::messages::MessagePacket::new_send(
            "Handshake",
            ArchivedValue::Dict(hdict),
        );
        reg.handle_telemetry_bytes_for_session(key, Some(sid), &hs.encode().unwrap())
            .unwrap();
        reg.attach_data_channel_checked(key, Some(sid), Arc::new(DummyWriter))
            .unwrap();

        reg.set_allow_annotations(true);
        assert!(reg.set_ipad_annotation_draw(key, true).unwrap());
        let screen_id = reg.ipad_effective_annotation_screen(key);
        let stroke_count = || {
            reg.annotations
                .lock()
                .unwrap()
                .strokes_for_screen(&screen_id, crate::session::annotation::now_unix_ms())
                .len()
        };
        let total_strokes = || {
            reg.annotations
                .lock()
                .unwrap()
                .screen_summaries(crate::session::annotation::now_unix_ms())
                .1
        };

        // iPad draws a finished stroke plus a dangling in-progress stroke.
        assert!(reg.ipad_annotation_start(key, 0.1, 0.1));
        assert!(reg.ipad_annotation_append(key, 0.2, 0.2));
        assert!(reg.ipad_annotation_finish(key));
        assert!(reg.ipad_annotation_start(key, 0.3, 0.3));
        assert_eq!(stroke_count(), 2, "two strokes (one dangling) before exit");

        // Exiting annotation mode (gesture / hotkey / admin button all funnel here) must
        // reliably clear THIS iPad's strokes — including the dangling in-progress one.
        assert!(!reg.set_ipad_annotation_draw(key, false).unwrap());
        assert_eq!(stroke_count(), 0, "exit must clear the iPad's strokes");
        assert_eq!(total_strokes(), 0, "no strokes may linger on any screen");
        let author_id = crate::session::annotation::IPAD_ANNOTATION_AUTHOR_BASE.saturating_add(sid);
        assert_eq!(
            reg.annotations
                .lock()
                .unwrap()
                .active_stroke_count_for_author(author_id, crate::session::annotation::now_unix_ms()),
            0
        );

        // Re-entering draw mode and exiting with zero strokes must be a clean no-op.
        assert!(reg.set_ipad_annotation_draw(key, true).unwrap());
        assert!(!reg.set_ipad_annotation_draw(key, false).unwrap());
        assert_eq!(stroke_count(), 0);

        // Disconnect while draw mode is active must also clear the iPad's strokes.
        assert!(reg.set_ipad_annotation_draw(key, true).unwrap());
        assert!(reg.ipad_annotation_start(key, 0.4, 0.4));
        assert!(reg.ipad_annotation_finish(key));
        assert_eq!(stroke_count(), 1);
        reg.close_session(key);
        assert_eq!(stroke_count(), 0, "disconnect must clear the iPad's strokes");
        assert_eq!(total_strokes(), 0);
    }

    #[test]
    fn list_sessions_reports_live_os_display_bounds_when_windowserver_clamps_mode() {
        use crate::protocol::keyed_archive::ArchivedValue;
        use clap::Parser;
        use std::collections::BTreeMap;

        let cfg = AppConfig::try_parse_from(["idis", "--auto-accept", "--config", "none"]).unwrap();
        let backend = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = SessionRegistry::new(cfg, backend.clone());

        struct DummyWriter;
        impl crate::transport::FrameWriter for DummyWriter {
            fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
                Ok(())
            }
            fn close(&self) {}
        }

        let key = "127.0.0.1";
        let sid = reg
            .register_telemetry(key.to_string(), Arc::new(DummyWriter), 56846, false)
            .unwrap();
        let mut hdict = BTreeMap::new();
        hdict.insert(
            "uniqueIdentifier".to_string(),
            ArchivedValue::String("ipad-bounds-1".to_string()),
        );
        hdict.insert("name".to_string(), ArchivedValue::String("iPad".to_string()));
        hdict.insert("width".to_string(), ArchivedValue::Int(2048));
        hdict.insert("height".to_string(), ArchivedValue::Int(1536));
        let hs = crate::protocol::messages::MessagePacket::new_send(
            "Handshake",
            ArchivedValue::Dict(hdict),
        );
        reg.handle_telemetry_bytes_for_session(key, Some(sid), &hs.encode().unwrap())
            .unwrap();
        reg.attach_data_channel_checked(key, Some(sid), Arc::new(DummyWriter))
            .unwrap();

        // Simulate macOS WindowServer falling back the virtual display mode to 1600x1200.
        let did = {
            let map = reg.sessions.lock().unwrap();
            let hdl = map.get(key).unwrap().capture.as_ref().unwrap().handle.clone();
            let id = hdl.lock().unwrap().display_id().unwrap();
            id
        };
        backend
            .mock_display_bounds
            .lock()
            .unwrap()
            .insert(did, (0, 900, 1600, 1200));

        let snap = &reg.list_sessions()[0];
        assert_eq!(snap.logical_width, 1600);
        assert_eq!(snap.logical_height, 1200);
        assert!(!snap.is_pixel_exact);

        reg.close_session_if_id(key, sid);
    }

    #[test]
    fn usb_input_handles_be_prefix_coalesced_blocks_and_telemetry_channel() {
        use clap::Parser;
        let mut cfg =
            AppConfig::try_parse_from(["idis", "--auto-accept", "--allow-input", "--config", "none"])
                .unwrap();
        cfg.allow_input = true;
        let backend = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = SessionRegistry::new(cfg, backend.clone());

        struct DummyWriter;
        impl crate::transport::FrameWriter for DummyWriter {
            fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
                Ok(())
            }
            fn close(&self) {}
        }
        let key = "127.0.0.1:usb-99-1";
        let sid = reg
            .register_usb_telemetry(
                key.to_string(),
                Arc::new(DummyWriter),
                Arc::new(DummyWriter),
                2345,
            )
            .unwrap();
        let mut hdict = std::collections::BTreeMap::new();
        hdict.insert(
            "uniqueIdentifier".to_string(),
            crate::protocol::keyed_archive::ArchivedValue::String("ipad-usb-1".to_string()),
        );
        hdict.insert(
            "name".to_string(),
            crate::protocol::keyed_archive::ArchivedValue::String("iPad USB".to_string()),
        );
        let hs = crate::protocol::messages::MessagePacket::new_send(
            "Handshake",
            crate::protocol::keyed_archive::ArchivedValue::Dict(hdict),
        );
        reg.handle_telemetry_bytes_for_session(key, Some(sid), &hs.encode().unwrap())
            .unwrap();
        let ping_start = crate::protocol::messages::MessagePacket::new_request(
            "Ping",
            crate::protocol::keyed_archive::ArchivedValue::String("START".to_string()),
            5.0,
        );
        reg.handle_telemetry_bytes_for_session(key, Some(sid), &ping_start.encode().unwrap())
            .unwrap();

        let make_kb = |ch: u8| {
            let mut kb = std::collections::BTreeMap::new();
            kb.insert(
                "specialValue".to_string(),
                crate::protocol::keyed_archive::ArchivedValue::Int(0),
            );
            kb.insert(
                "value".to_string(),
                crate::protocol::keyed_archive::ArchivedValue::Int(ch as i64),
            );
            crate::protocol::keyed_archive::archive(
                &crate::protocol::keyed_archive::ArchivedValue::Object {
                    class_name: "MSMKeyboardEvent".to_string(),
                    classes: vec!["MSMKeyboardEvent".to_string(), "NSObject".to_string()],
                    fields: kb,
                },
            )
            .unwrap()
        };

        // 1) Big-endian u32 length prefix on PT_FRAME_TYPE_DATA
        let kb_a = make_kb(b'a');
        let mut be_framed = (kb_a.len() as u32).to_be_bytes().to_vec();
        be_framed.extend_from_slice(&kb_a);
        reg.handle_data_bytes_for_session(key, Some(sid), None, &be_framed)
            .unwrap();

        // 2) Two coalesced u32_le Canal blocks in a single USB PeerTalk frame
        let kb_b = make_kb(b'b');
        let kb_c = make_kb(b'c');
        let mut coalesced = Vec::new();
        coalesced.extend_from_slice(&(kb_b.len() as u32).to_le_bytes());
        coalesced.extend_from_slice(&kb_b);
        coalesced.extend_from_slice(&(kb_c.len() as u32).to_le_bytes());
        coalesced.extend_from_slice(&kb_c);
        reg.handle_data_bytes_for_session(key, Some(sid), None, &coalesced)
            .unwrap();

        // 3) Direct input event arriving on USB Telemetry channel (PT type 100)
        let kb_d = make_kb(b'd');
        reg.handle_telemetry_bytes_for_session(key, Some(sid), &kb_d)
            .unwrap();

        let recorded = backend.recorded_inputs.lock().unwrap().clone();
        for ch in *b"abcd" {
            assert!(
                recorded.contains(&crate::protocol::messages::InputEvent::KeyUnicode {
                    ch: ch as u16
                }),
                "missing expected USB key '{}'",
                ch as char
            );
        }
        assert_eq!(reg.input_stats().injected, 4);

        reg.close_session_if_id(key, sid);
    }

    #[test]
    fn flow_control_fifo_rtt_avoids_pipelining_aliasing_and_clears_on_reset() {
        let fc = FlowControl::new(4);
        // Prime `acked_ever = true` so strict pipelined accounting is active.
        assert!(fc.try_acquire_send());
        fc.on_picture_rendered();
        fc.reset_in_flight();
        assert_eq!(fc.ewma_rtt_ms(), None);

        // Send frame #1, wait 25ms, send frame #2, wait 25ms, then ACK frame #1 (~50ms true RTT).
        assert!(fc.try_acquire_send());
        std::thread::sleep(Duration::from_millis(25));
        assert!(fc.try_acquire_send());
        std::thread::sleep(Duration::from_millis(25));
        fc.on_picture_rendered();
        let rtt = fc.ewma_rtt_ms().expect("RTT should be recorded");
        assert!(
            rtt >= 40.0,
            "pipelined FIFO RTT must measure frame #1 (~50ms), not alias against frame #2 (~25ms); got {rtt:.1}ms"
        );
        fc.reset_in_flight();
        assert_eq!(fc.ewma_rtt_ms(), None);

        // Safety-release probe (after >120ms stall with empty send_times_ms) must seed a timestamp
        // so returning ACKs unfreeze `ewma_rtt_ms` instead of staying stuck on a stale high value!
        let fc2 = FlowControl::new(1);
        assert!(fc2.try_acquire_send());
        std::thread::sleep(Duration::from_millis(20));
        fc2.on_picture_rendered();
        let rtt_initial = fc2.ewma_rtt_ms().expect("initial RTT recorded");
        assert!(rtt_initial >= 15.0);
        // Saturate max_in_flight=1, let send_times_ms drain, then hit 120ms safety release probe
        assert!(fc2.try_acquire_send());
        assert!(!fc2.try_acquire_send());
        // Simulate empty timestamp queue (as happens after expired timestamps) while in_flight == limit
        fc2.clear_send_timestamps_for_test();
        std::thread::sleep(Duration::from_millis(130));
        assert!(fc2.try_acquire_send(), "120ms safety probe must release");
        std::thread::sleep(Duration::from_millis(5));
        fc2.on_picture_rendered();
        let rtt_after_probe = fc2.ewma_rtt_ms().expect("probe ACK must refresh RTT");
        assert!(
            rtt_after_probe < rtt_initial || rtt_after_probe <= 30.0,
            "returning ACK after safety probe must update EWMA instead of freezing; initial={rtt_initial:.1}, after={rtt_after_probe:.1}"
        );
    }

    #[test]
    fn apply_preset_and_reset_clear_stale_per_device_prefs() {
        use clap::Parser;
        let tmp = std::env::temp_dir().join(format!(
            "idis_dev_prefs_sync_{}.yaml",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);

        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some(tmp.display().to_string());
        let reg = SessionRegistry::new(cfg, Arc::new(crate::platform::mock::MockBackend::new()));
        let fp = "fp:020000000001a1b2c3d4e5f6";
        reg.trust_device_and_save(fp, "u1", "iPad", "iPad").unwrap();
        reg.trust_store()
            .update_device_prefs(
                fp,
                crate::trust::DevicePreferences {
                    fps: Some(60),
                    bitrate_mbps: Some(24),
                    hidpi: Some(2),
                    adaptive_quality: Some(false),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(reg.effective_video_for_fingerprint(Some(fp)).fps, 60);

        // Applying a preset clears stale per-device overrides so preset settings take effect cleanly.
        reg.apply_preset("极简省电").unwrap();
        assert!(reg.trust_store().get_device(fp).unwrap().prefs.is_empty());
        assert_eq!(reg.effective_video_for_fingerprint(Some(fp)).fps, 15);

        // Re-set per-device prefs while device is offline -> reset_video_settings must clear them too.
        reg.trust_store()
            .update_device_prefs(
                fp,
                crate::trust::DevicePreferences {
                    fps: Some(60),
                    ..Default::default()
                },
            )
            .unwrap();
        reg.reset_video_settings().unwrap();
        assert!(reg.trust_store().get_device(fp).unwrap().prefs.is_empty());
        // Low-power mode ("极简省电") remains enforced at runtime (15fps Eco cap) until turned off,
        // at which point the reset Balanced default (30fps) takes effect (Iter-6 P2-C4).
        assert_eq!(reg.effective_video_for_fingerprint(Some(fp)).fps, 15);
        reg.set_low_power(false);
        assert_eq!(reg.effective_video_for_fingerprint(Some(fp)).fps, 30);

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn iter1_hidpi_integer_scale_clear_prefs_corrupt_guard_and_lock_reap_invariants() {
        use clap::Parser;
        // 1) BUG-A3 regression: legacy 1x-point Retina iPad (1024x768) with hidpi=2 + integer_scale=true
        //    must stay 1024x768 logical (2048x1536 backing), NEVER halved to 512x384!
        let make_hs = |w: u32, h: u32| ClientHandshake {
            uid: "u".to_string(),
            name: "iPad".to_string(),
            model: "iPad Air".to_string(),
            system_name: "iOS".to_string(),
            system_version: "12.5".to_string(),
            client_version: "3.3".to_string(),
            screen_width: w,
            screen_height: h,
            orientation: if w > h { 1 } else { 0 },
            data_protocol_version: 5,
            udp_port: 0,
            supports_telemetry_cursor: true,
            supports_mirror_mode: false,
            supports_shared_main_mode: false,
            max_compression: None,
            preferred_compression: None,
            preferred_fps: None,
        };
        let vs_int = VideoSettings {
            width: 0,
            height: 0,
            fps: 30,
            bitrate_mbps: 16,
            hidpi: 2,
            integer_scale: true,
            max_pixel_edge: 0,
            adaptive_quality: true,
            abr_sensitivity: crate::config::AbrSensitivity::Balanced,
            half_fps_when_unfocused: false,
            quality: QualityPreset::Balanced,
            web_width: 1280,
            web_height: 720,
            web_fps: 30,
            web_bitrate_mbps: 16,
            web_hidpi: 1,
            web_max_pixel_edge: 0,
            web_quality: QualityPreset::Balanced,
        };
        assert_eq!(
            SessionRegistry::resolve_dimensions_for_settings(&make_hs(1024, 768), &vs_int, true),
            (1024, 768),
            "1024x768 legacy Retina iPad with hidpi=2 + integer_scale must NOT shrink to 512x384"
        );
        assert_eq!(
            SessionRegistry::resolve_dimensions_for_settings(&make_hs(2048, 1536), &vs_int, true),
            (1024, 768)
        );
        assert_eq!(
            SessionRegistry::resolve_dimensions_for_settings(&make_hs(2732, 2048), &vs_int, true),
            (1366, 1024)
        );

        // 2) BUG-C1 regression: clear_trusted_device_prefs_and_save MUST persist cleared prefs to YAML disk!
        let tmp = std::env::temp_dir().join(format!("idis_iter1_clear_{}.yaml", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some(tmp.display().to_string());
        let reg = SessionRegistry::new(cfg.clone(), Arc::new(crate::platform::mock::MockBackend::new()));
        let fp = "fp:1234567890abcdef12345678";
        reg.trust_device_and_save(fp, "u1", "iPad", "iPad").unwrap();
        reg.trust_store()
            .update_device_prefs(
                fp,
                crate::trust::DevicePreferences {
                    fps: Some(60),
                    ..Default::default()
                },
            )
            .unwrap();
        reg.save_config_file().unwrap();
        assert!(reg.clear_trusted_device_prefs_and_save(fp).unwrap());
        let reloaded = crate::user_config::UserConfigFile::from_yaml_str(
            &std::fs::read_to_string(&tmp).unwrap(),
        )
        .unwrap();
        assert!(
            reloaded
                .trusted_devices
                .iter()
                .find(|d| d.fingerprint == fp)
                .unwrap()
                .prefs
                .is_empty(),
            "cleared per-device prefs must persist to disk"
        );

        // 3) BUG-C6 regression: apply_user_config with low_power=true enforces hidpi=1 & low_power polling
        let mut lp_cfg = crate::user_config::UserConfigFile {
            low_power: true,
            ..Default::default()
        };
        lp_cfg.ipad.hidpi = 2;
        lp_cfg.polling.cursor_poll_ms = 8;
        let applied = reg.apply_user_config(lp_cfg, true).unwrap();
        assert_eq!(applied.ipad.hidpi, 1);
        assert_eq!(
            applied.polling,
            crate::user_config::PollingConfigSection::low_power_defaults()
        );
        let _ = std::fs::remove_file(&tmp);

        // 4) BUG-C6 regression: corrupt YAML rejects trust_device_and_save with Err & rolls back RAM
        let tmp_bad =
            std::env::temp_dir().join(format!("idis_iter1_corrupt_{}.yaml", std::process::id()));
        let broken = "trusted_devices:\n  - [unclosed_yaml\n";
        std::fs::write(&tmp_bad, broken).unwrap();
        let mut cfg_bad = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg_bad.config_file = Some(tmp_bad.display().to_string());
        let reg_bad =
            SessionRegistry::new(cfg_bad, Arc::new(crate::platform::mock::MockBackend::new()));
        assert!(reg_bad.is_config_corrupt());
        assert!(
            reg_bad
                .trust_device_and_save(fp, "u1", "iPad", "iPad")
                .is_err(),
            "trust_device_and_save must return Err when disk YAML is corrupt"
        );
        assert!(
            !reg_bad.trust_store().is_trusted(Some(fp)),
            "failed trust_device_and_save must roll back RAM trust_store"
        );
        reg_bad.set_client_cursor(true);
        assert!(
            !reg_bad.export_persisted_config().client_cursor,
            "persist_config_patch must NOT mutate persisted_baseline while corrupt"
        );
        assert_eq!(std::fs::read_to_string(&tmp_bad).unwrap(), broken);
        let _ = std::fs::remove_file(&tmp_bad);
    }

    #[test]
    fn iter2_session_isolation_quota_flow_control_lock_grace_and_config_rollback() {
        use clap::Parser;

        struct CapturingWriter {
            frames: Arc<Mutex<Vec<Vec<u8>>>>,
            closed: Arc<AtomicBool>,
        }
        impl crate::transport::FrameWriter for CapturingWriter {
            fn send_frame(&self, payload: &[u8]) -> anyhow::Result<()> {
                self.frames.lock().unwrap().push(payload.to_vec());
                Ok(())
            }
            fn close(&self) {
                self.closed.store(true, Ordering::SeqCst);
            }
            fn is_peer_closed(&self) -> bool {
                self.closed.load(Ordering::Acquire)
            }
        }

        // 1) GAP-A10: FlowControl ACK dedup (FrameReceived ignored after PictureRendered),
        //    no-drop-count acquire, & 500ms idle decay.
        let fc = FlowControl::new(2);
        assert!(fc.try_acquire_send());
        fc.on_frame_received(); // enables backpressure (`seen_any_ack = true`) and measures RTT
        assert_eq!(fc.in_flight(), 0);
        assert!(fc.ewma_rtt_ms().is_some());
        assert!(fc.try_acquire_send());
        assert!(fc.try_acquire_send());
        assert!(!fc.try_acquire_send_no_drop_count());
        assert_eq!(fc.dropped_frames(), 0);
        fc.on_picture_rendered();
        assert_eq!(fc.in_flight(), 1);
        fc.on_picture_rendered();
        assert_eq!(fc.in_flight(), 0);
        assert!(fc.try_acquire_send());
        assert!(fc.try_acquire_send());
        fc.on_frame_received(); // Must be ignored once PictureRendered seen!
        assert_eq!(fc.in_flight(), 2);
        std::thread::sleep(Duration::from_millis(530));
        assert!(fc.try_acquire_send());
        assert!(fc.try_acquire_send());
        assert_eq!(fc.in_flight(), 2);

        // 2) GAP-A1 + GAP-A3 + BUG-A2-4: Stale session_id isolation, unauth_count>=4 cap,
        //    on_system_wake() real reap survival, & active-iPad lock policy!
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        let mut cfg = AppConfig::try_parse_from(["idis", "--auto-accept", "--allow-input", "--config", "none"]).unwrap();
        cfg.max_extended_screens = 2;
        cfg.max_web_viewers = 2;
        let reg = SessionRegistry::new(cfg, mock.clone());

        for i in 1..=4 {
            let w: SharedFrameWriter = Arc::new(CapturingWriter {
                frames: Arc::new(Mutex::new(Vec::new())),
                closed: Arc::new(AtomicBool::new(false)),
            });
            assert!(reg.register_telemetry(format!("10.0.0.{i}"), w, 5027, false).is_some());
        }
        let w5: SharedFrameWriter = Arc::new(CapturingWriter {
            frames: Arc::new(Mutex::new(Vec::new())),
            closed: Arc::new(AtomicBool::new(false)),
        });
        assert!(
            reg.register_telemetry("10.0.0.5".to_string(), w5, 5027, false).is_none(),
            "5th concurrent unauthenticated IP must be rejected"
        );
        reg.close_all();

        let frames1 = Arc::new(Mutex::new(Vec::new()));
        let closed1 = Arc::new(AtomicBool::new(false));
        let tw1: SharedFrameWriter = Arc::new(CapturingWriter {
            frames: frames1.clone(),
            closed: closed1.clone(),
        });
        let dw1: SharedFrameWriter = Arc::new(CapturingWriter {
            frames: Arc::new(Mutex::new(Vec::new())),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let sid1 = reg.register_telemetry("10.0.1.1".to_string(), tw1, 5027, false).unwrap();
        let mut hs_dict = std::collections::BTreeMap::new();
        hs_dict.insert("uid".to_string(), crate::protocol::keyed_archive::ArchivedValue::String("u-lock".into()));
        hs_dict.insert("name".to_string(), crate::protocol::keyed_archive::ArchivedValue::String("iPad Lock".into()));
        hs_dict.insert("screenWidth".to_string(), crate::protocol::keyed_archive::ArchivedValue::Int(1024));
        hs_dict.insert("screenHeight".to_string(), crate::protocol::keyed_archive::ArchivedValue::Int(768));
        hs_dict.insert("clientDataProtocolVersionKey".to_string(), crate::protocol::keyed_archive::ArchivedValue::String("5".into()));
        let hs_pkt = crate::protocol::messages::MessagePacket::new_send(
            "Handshake",
            crate::protocol::keyed_archive::ArchivedValue::Dict(hs_dict.clone()),
        )
        .encode()
        .unwrap();
        reg.handle_telemetry_bytes_for_session("10.0.1.1", Some(sid1), &hs_pkt).unwrap();
        let (_sid, dgen1) = reg.attach_data_channel_checked("10.0.1.1", Some(sid1), dw1).unwrap();

        let stop_pkt = crate::protocol::messages::MessagePacket::new_send(
            "StopStream",
            crate::protocol::keyed_archive::ArchivedValue::Null,
        )
        .encode()
        .unwrap();
        reg.handle_telemetry_bytes_for_session("10.0.1.1", Some(sid1 + 999), &stop_pkt).unwrap();
        assert!(!reg.sessions.lock().unwrap().get("10.0.1.1").unwrap().stream_paused.load(Ordering::Acquire));

        let hijack_w: SharedFrameWriter = Arc::new(CapturingWriter {
            frames: Arc::new(Mutex::new(Vec::new())),
            closed: Arc::new(AtomicBool::new(false)),
        });
        assert!(
            reg.register_telemetry("10.0.1.1".to_string(), hijack_w, 5027, false).is_none(),
            "same-IP hijack must be rejected while active stream is healthy"
        );

        std::thread::sleep(Duration::from_millis(70));
        reg.on_system_wake();
        assert_eq!(reg.reap_timed_out_with_limit(Duration::from_millis(50)), 0);

        // BUG-A2-4 + GAP-A3: Unauth handshake during 10s grace rejected with 0 frames & active iPad survives
        reg.set_lock_delay_secs(10);
        reg.set_lock_action_ipad(LockAction::Disconnect);
        mock.screen_locked.store(true, Ordering::Release);
        reg.on_host_screen_lock_changed(true);
        assert!(!reg.is_host_lock_enforced(), "10s grace countdown must be active");
        let frames_intruder = Arc::new(Mutex::new(Vec::new()));
        let tw_intruder: SharedFrameWriter = Arc::new(CapturingWriter {
            frames: frames_intruder.clone(),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let sid_intr = reg.register_telemetry("10.0.9.9".to_string(), tw_intruder, 5027, false).unwrap();
        reg.handle_telemetry_bytes_for_session("10.0.9.9", Some(sid_intr), &hs_pkt).unwrap();
        assert!(
            frames_intruder.lock().unwrap().is_empty(),
            "locked ipad=disconnect rejection must send ZERO AccessConfirmed blacklist packets"
        );
        assert!(
            reg.sessions.lock().unwrap().contains_key("10.0.1.1"),
            "BUG-A2-4 regression: unauth probe during grace must NOT prematurely kill active iPad #1"
        );

        // Switch to ipad=pause with delay=0 -> dropped_locked increments, PingTimeout exempt!
        reg.set_lock_action_ipad(LockAction::Pause);
        reg.set_lock_delay_secs(0);
        assert!(reg.is_host_lock_paused_ipad());
        reg.handle_data_bytes_for_session("10.0.1.1", Some(sid1), Some(dgen1), b"bplist00").unwrap();
        assert_eq!(reg.input_stats().dropped_locked, 1);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(
            reg.reap_timed_out_with_limit(Duration::from_millis(40)),
            0,
            "BUG-A6 regression: host_lock_paused_ipad must exempt active sessions from PingTimeout"
        );
        mock.screen_locked.store(false, Ordering::Release);
        reg.on_host_screen_lock_changed(false);

        // 3) BUG-A2-3 regression: max_extended_screens=1 with 1 active iPad + 1 FollowIpad Web viewer
        reg.set_max_extended_screens(1);
        let sub = reg.subscribe_web_stream("127.0.0.1:50123".to_string(), None).unwrap();
        assert!(
            reg.set_web_screen_mode(crate::config::WebScreenMode::Independent).is_err(),
            "BUG-A2-3 regression: live switch to Independent must enforce max_extended_screens=1"
        );
        assert!(
            reg.set_web_screen_mode(crate::config::WebScreenMode::Main).is_ok(),
            "switching to Main must succeed without consuming virtual screen quota"
        );
        drop(sub);
        reg.close_all();

        // 4) BUG-C2-3 + BUG-C2-4 + GAP-C6 + GAP-C7
        let tmp_dir = std::env::temp_dir().join(format!("idis_iter2_cfg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let cfg_file = tmp_dir.join("idis.yaml");

        std::fs::write(
            &cfg_file,
            "low_power: true\nipad:\n  hidpi: 2\npolling:\n  cursor_poll_ms: 8\ntrusted_devices:\n  - mac: \"aa:bb:cc:dd:ee:ff\"\n  - fingerprint: \"fp:abcdef0123456789abcdef01\"\n    name: \"Kept iPad\"\n",
        )
        .unwrap();
        let mut cfg_lp = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg_lp.config_file = Some(cfg_file.display().to_string());
        let reg_lp = SessionRegistry::new(cfg_lp, Arc::new(crate::platform::mock::MockBackend::new()));
        assert_eq!(reg_lp.video_settings().hidpi, 1, "BUG-C2-3: low_power startup must enforce hidpi=1");
        assert_eq!(
            reg_lp.polling_config(),
            crate::user_config::PollingConfigSection::low_power_defaults(),
            "BUG-C2-3: low_power startup must enforce low_power_defaults polling"
        );
        assert!(reg_lp.trust_store().is_trusted(Some("fp:abcdef0123456789abcdef01")));
        assert_eq!(reg_lp.trust_store().list().len(), 1, "legacy mac-only entry must be dropped");

        reg_lp.set_low_power(false);
        let _ = reg_lp.update_video_settings(VideoSettingsPatch { fps: Some(60), ..Default::default() });
        reg_lp.set_low_power(true);
        reg_lp.apply_preset("极简省电").unwrap();
        reg_lp.set_low_power(false);
        assert_eq!(
            reg_lp.video_settings().fps,
            15,
            "BUG-C2-4: apply_preset must clear stale low_power_snapshot"
        );

        std::fs::remove_file(&cfg_file).unwrap();
        std::fs::create_dir_all(&cfg_file).unwrap();
        let fp_new = "fp:99887766554433221100ffaa";
        assert!(reg_lp.trust_device_and_save(fp_new, "u", "Fail", "iPad").is_err());
        assert!(!reg_lp.trust_store().is_trusted(Some(fp_new)), "failed trust_device_and_save must roll back RAM");
        assert!(reg_lp.revoke_trusted_device_and_save("fp:abcdef0123456789abcdef01").is_err());
        assert!(reg_lp.trust_store().is_trusted(Some("fp:abcdef0123456789abcdef01")), "failed revoke must roll back RAM");
        assert!(reg_lp.save_current_as_preset("ShouldNotSave").is_err());
        assert!(!reg_lp.list_presets().1.iter().any(|p| p.name == "ShouldNotSave"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn iter3_session_lifecycle_lock_grace_failover_and_migration_tests() {
        use crate::platform::mock::MockBackend;
        use crate::protocol::keyed_archive::ArchivedValue;
        use crate::protocol::messages::MessagePacket;
        use crate::transport::FrameWriter;
        use anyhow::Result;
        use clap::Parser;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct ControllableWriter {
            peer_closed: Arc<AtomicBool>,
            closed: Arc<AtomicBool>,
        }
        impl FrameWriter for ControllableWriter {
            fn send_frame(&self, _payload: &[u8]) -> Result<()> {
                Ok(())
            }
            fn close(&self) {
                self.closed.store(true, Ordering::Release);
            }
            fn is_peer_closed(&self) -> bool {
                self.peer_closed.load(Ordering::Acquire)
            }
        }

        // 1) PeerClosedWhilePending: disconnecting mid-approval fires cancel_pending_handler
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".into());
        cfg.auto_accept = false;
        cfg.max_web_viewers = 4;
        cfg.max_extended_screens = 2;
        let mock = Arc::new(MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));

        let cancel_count = Arc::new(AtomicUsize::new(0));
        let cancel_c = cancel_count.clone();
        reg.set_cancel_pending_handler(Arc::new(move |_sid, _key| {
            cancel_c.fetch_add(1, Ordering::AcqRel);
        }));
        let confirm_entered = Arc::new(AtomicBool::new(false));
        let ce_c = confirm_entered.clone();
        let release_confirm = Arc::new(AtomicBool::new(false));
        let rc_c = release_confirm.clone();
        reg.set_confirm_handler(Arc::new(move |_pending| {
            ce_c.store(true, Ordering::Release);
            while !rc_c.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
            ConfirmDecision::Deny
        }));

        let peer_closed = Arc::new(AtomicBool::new(false));
        let tw = Arc::new(ControllableWriter {
            peer_closed: peer_closed.clone(),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let sid = reg
            .register_telemetry("10.0.5.5".to_string(), tw, 5027, false)
            .unwrap();
        let reg_hs = reg.clone();
        let hs_t = std::thread::spawn(move || {
            let mut hs = std::collections::BTreeMap::new();
            hs.insert("uid".into(), ArchivedValue::String("u-pending".into()));
            hs.insert("name".into(), ArchivedValue::String("Pending iPad".into()));
            hs.insert("model".into(), ArchivedValue::String("iPad".into()));
            hs.insert("screenWidth".into(), ArchivedValue::Int(1024));
            hs.insert("screenHeight".into(), ArchivedValue::Int(768));
            let pkt = MessagePacket::new_send("Handshake", ArchivedValue::Dict(hs))
                .encode()
                .unwrap();
            let _ = reg_hs.handle_telemetry_bytes_for_session("10.0.5.5", Some(sid), &pkt);
        });
        for _ in 0..50 {
            if confirm_entered.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(confirm_entered.load(Ordering::Acquire));
        peer_closed.store(true, Ordering::Release);
        reg.close_session_if_id("10.0.5.5", sid);
        assert!(
            cancel_count.load(Ordering::Acquire) >= 1,
            "closing a pending session must fire cancel_pending_handler"
        );
        release_confirm.store(true, Ordering::Release);
        hs_t.join().unwrap();

        // 2) DataChannelNeverConnected + stale data_generation guards
        let mut cfg2 = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg2.config_file = Some("none".into());
        cfg2.auto_accept = true;
        cfg2.max_web_viewers = 4;
        cfg2.max_extended_screens = 2;
        let mock2 = Arc::new(MockBackend::new());
        mock2.manual_frame_mode.store(true, Ordering::Release);
        let reg2 = Arc::new(SessionRegistry::new(cfg2, mock2.clone()));

        let make_hs = |uid: &str, name: &str| {
            let mut hs = std::collections::BTreeMap::new();
            hs.insert("uid".into(), ArchivedValue::String(uid.into()));
            hs.insert("name".into(), ArchivedValue::String(name.into()));
            hs.insert("model".into(), ArchivedValue::String("iPad".into()));
            hs.insert("screenWidth".into(), ArchivedValue::Int(1024));
            hs.insert("screenHeight".into(), ArchivedValue::Int(768));
            hs.insert("clientDataProtocolVersionKey".into(), ArchivedValue::String("5".into()));
            MessagePacket::new_send("Handshake", ArchivedValue::Dict(hs))
                .encode()
                .unwrap()
        };

        // Never-connect-data session reaps cleanly on timeout
        let tw_nodata = Arc::new(ControllableWriter {
            peer_closed: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let sid_nd = reg2
            .register_telemetry("10.0.6.1".to_string(), tw_nodata, 5027, false)
            .unwrap();
        reg2.handle_telemetry_bytes_for_session("10.0.6.1", Some(sid_nd), &make_hs("u-nd", "NoData"))
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            reg2.reap_timed_out_with_limit(Duration::from_millis(20)),
            1,
            "telemetry-only session whose Data channel never connected must reap cleanly"
        );

        // 3) P1-A1 + P1-A2: Pre-poll OS lock probe preserves grace for active iPad, rejects new Web
        //    viewer during grace, AND 2-iPad FollowIpad failover immediately unpauses iPad #2!
        let tw1 = Arc::new(ControllableWriter {
            peer_closed: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let dw1 = Arc::new(ControllableWriter {
            peer_closed: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let sid1 = reg2
            .register_telemetry("10.0.7.1".to_string(), tw1, 5027, false)
            .unwrap();
        reg2.handle_telemetry_bytes_for_session("10.0.7.1", Some(sid1), &make_hs("u-f1", "iPad 1"))
            .unwrap();
        let (_, dgen1) = reg2.attach_data_channel("10.0.7.1", dw1).unwrap();

        // Stale data_generation must NOT detach active capture or inject input!
        reg2.close_data_attachment_if_match("10.0.7.1", sid1, dgen1 + 99);
        assert!(
            reg2.sessions.lock().unwrap().get("10.0.7.1").unwrap().capture.is_some(),
            "stale data_generation must not detach active capture"
        );
        reg2.handle_data_bytes_for_session("10.0.7.1", Some(sid1), Some(dgen1 + 99), b"bplist00")
            .unwrap();

        // P1-A1: Host OS locks BEFORE main loop polls (`cached_locked=false`, `os_locked=true`),
        // with `on_lock_ipad=disconnect`, `on_lock_web=disconnect`, `delay=30s`.
        // Incoming Web viewer admission calls `refresh_host_lock_state_now(true)`:
        // - MUST reject the new Web viewer immediately (even during grace!)
        // - MUST preserve grace delay for active iPad #1 (NOT kill iPad #1 with 0s grace!)
        reg2.set_lock_action_ipad(LockAction::Disconnect);
        reg2.set_lock_action_web(LockAction::Disconnect);
        reg2.set_lock_delay_secs(30);
        mock2.screen_locked.store(true, Ordering::Release);
        assert!(
            reg2.subscribe_web_stream("127.0.0.1:59001".to_string(), None).is_err(),
            "P1-A1: incoming Web viewer must be rejected immediately while host OS is locked (even during grace)"
        );
        assert!(
            reg2.sessions.lock().unwrap().contains_key("10.0.7.1"),
            "P1-A1: pre-poll incoming probe must preserve grace period for already-active iPad #1"
        );
        assert!(!reg2.is_host_lock_enforced(), "grace must still be active, not immediately enforced");
        mock2.screen_locked.store(false, Ordering::Release);
        reg2.refresh_host_lock_state_now(false);

        // P1-A2: Connect iPad #2 (paused via StopStream) + FollowIpad Web viewer.
        // iPad #1 is FollowIpad owner; iPad #2 is paused (`set_paused(true)`).
        // When iPad #1 disconnects, iPad #2 MUST immediately be elected & unpaused (`set_paused(false)`)!
        let tw2 = Arc::new(ControllableWriter {
            peer_closed: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let dw2 = Arc::new(ControllableWriter {
            peer_closed: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let sid2 = reg2
            .register_telemetry("10.0.7.2".to_string(), tw2, 5027, false)
            .unwrap();
        reg2.handle_telemetry_bytes_for_session("10.0.7.2", Some(sid2), &make_hs("u-f2", "iPad 2"))
            .unwrap();
        let _ = reg2.attach_data_channel("10.0.7.2", dw2).unwrap();

        let _web_sub = reg2
            .subscribe_web_stream("127.0.0.1:59002".to_string(), None)
            .unwrap();
        // Force iPad #1 as owner and pause iPad #2
        reg2.web_follow_ipad_session_id.store(sid1, Ordering::Release);
        let stop_pkt = MessagePacket::new_send("StopStream", ArchivedValue::Null)
            .encode()
            .unwrap();
        reg2.handle_telemetry_bytes_for_session("10.0.7.2", Some(sid2), &stop_pkt)
            .unwrap();
        mock2.recorded_pauses.lock().unwrap().clear();
        // Disconnect iPad #1 -> iPad #2 must immediately be unpaused and elected as FollowIpad owner!
        reg2.close_session("10.0.7.1");
        assert_eq!(
            reg2.web_follow_ipad_session_id.load(Ordering::Acquire),
            sid2,
            "P1-A2: closing FollowIpad owner iPad #1 must deterministically elect iPad #2"
        );
        assert!(
            mock2.recorded_pauses.lock().unwrap().contains(&false),
            "P1-A2: closing FollowIpad owner iPad #1 must immediately unpause paused iPad #2 for Web viewers"
        );
        drop(_web_sub);
        reg2.close_all();

        // 4) P2-C5 + Legacy Migration + CFG-1 CLI isolation:
        let tmp_dir = std::env::temp_dir().join(format!("idis_iter3_mig_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let cfg_file = tmp_dir.join("idis.yaml");
        let legacy_settings = tmp_dir.join("settings.json");
        let legacy_trusted = tmp_dir.join("trusted_devices.txt");
        std::fs::write(
            &legacy_settings,
            r#"{"fps":45,"bitrate_mbps":22,"allow_input":true,"max_web_viewers":3}"#,
        )
        .unwrap();
        std::fs::write(&legacy_trusted, "# comment\n11:22:33:44:55:66\n").unwrap();

        // Launch with CLI `--fps 60` override: migration must save migrated fps=45 to disk, NOT CLI 60 (CFG-1)!
        let mut cfg_mig = AppConfig::try_parse_from(["idis", "--fps", "60"]).unwrap();
        cfg_mig.config_file = Some(cfg_file.display().to_string());
        let reg_mig = SessionRegistry::new(cfg_mig, Arc::new(MockBackend::new()));
        assert_eq!(reg_mig.video_settings().fps, 60, "runtime honors CLI --fps 60");
        assert_eq!(
            reg_mig.export_persisted_config().ipad.fps,
            45,
            "CFG-1: legacy migration must preserve migrated fps=45 on baseline, never CLI 60"
        );
        assert!(cfg_file.exists(), "legacy migration must create unified idis.yaml");
        let on_disk = crate::user_config::load_yaml_file(&cfg_file).unwrap();
        assert_eq!(on_disk.ipad.fps, 45);
        assert_eq!(on_disk.max_web_viewers, 3);

        // P2-C5: Make config path unwritable (directory) -> persist_config_patch must NOT advance persisted_baseline!
        std::fs::remove_file(&cfg_file).unwrap();
        std::fs::create_dir_all(&cfg_file).unwrap();
        let prev_base_input = reg_mig.export_persisted_config().allow_input;
        reg_mig.set_input_allowed(!prev_base_input);
        assert_eq!(
            reg_mig.export_persisted_config().allow_input,
            prev_base_input,
            "P2-C5: failed persist_config_patch must NOT advance persisted_baseline ahead of disk"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn iter4_adversarial_regression_tests() {
        use crate::platform::mock::MockBackend;
        use crate::protocol::keyed_archive::ArchivedValue;
        use crate::protocol::messages::MessagePacket;
        use crate::transport::FrameWriter;
        use anyhow::Result;
        use clap::Parser;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct LiveWriter {
            peer_closed: Arc<AtomicBool>,
        }
        impl FrameWriter for LiveWriter {
            fn send_frame(&self, _payload: &[u8]) -> Result<()> {
                Ok(())
            }
            fn close(&self) {}
            fn is_peer_closed(&self) -> bool {
                self.peer_closed.load(Ordering::Acquire)
            }
        }

        let make_hs = |uid: &str, name: &str, w: i64, h: i64| {
            let mut hs = std::collections::BTreeMap::new();
            hs.insert("uid".into(), ArchivedValue::String(uid.into()));
            hs.insert("name".into(), ArchivedValue::String(name.into()));
            hs.insert("model".into(), ArchivedValue::String("iPad".into()));
            hs.insert("screenWidth".into(), ArchivedValue::Int(w));
            hs.insert("screenHeight".into(), ArchivedValue::Int(h));
            hs.insert("clientDataProtocolVersionKey".into(), ArchivedValue::String("5".into()));
            MessagePacket::new_send("Handshake", ArchivedValue::Dict(hs))
                .encode()
                .unwrap()
        };

        // 1) P1-A1: Pre-auth / lock-rejected handshakes & pre-auth closes must NOT reset idle_duration()
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".into());
        cfg.auto_accept = false;
        cfg.max_web_viewers = 4;
        let mock = Arc::new(MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
        reg.set_lock_action_ipad(LockAction::Disconnect);
        reg.set_lock_delay_secs(0);
        mock.screen_locked.store(true, Ordering::Release);
        reg.refresh_host_lock_state_now(true);
        std::thread::sleep(Duration::from_millis(60));
        let idle_before = reg.idle_duration();
        let tw_rej = Arc::new(LiveWriter {
            peer_closed: Arc::new(AtomicBool::new(false)),
        });
        let sid_rej = reg
            .register_telemetry("10.1.1.1".into(), tw_rej, 5027, false)
            .unwrap();
        reg.handle_telemetry_bytes_for_session("10.1.1.1", Some(sid_rej), &make_hs("u-rej", "Rej", 1024, 768))
            .unwrap();
        let idle_after = reg.idle_duration();
        assert!(
            idle_after >= idle_before,
            "P1-A1: lock-rejected pre-auth handshake must NOT reset idle_duration (before={idle_before:?}, after={idle_after:?})"
        );
        mock.screen_locked.store(false, Ordering::Release);
        reg.refresh_host_lock_state_now(false);

        // 2) P1-A2 + P1-C3: Post-approval lock TOCTOU AND iPad ghost-trust prevention
        let mock_lock_c = mock.clone();
        reg.set_lock_action_ipad(LockAction::Disconnect);
        reg.set_lock_delay_secs(30);
        reg.set_confirm_handler(Arc::new(move |_p| {
            // Simulate host locking mid-approval while admin clicks AllowOnce!
            mock_lock_c.screen_locked.store(true, Ordering::Release);
            ConfirmDecision::AllowOnce
        }));
        let tw_toctou = Arc::new(LiveWriter {
            peer_closed: Arc::new(AtomicBool::new(false)),
        });
        let sid_toctou = reg
            .register_telemetry("10.1.1.2".into(), tw_toctou, 5027, false)
            .unwrap();
        reg.handle_telemetry_bytes_for_session(
            "10.1.1.2",
            Some(sid_toctou),
            &make_hs("u-toctou", "TOCTOU iPad", 1024, 768),
        )
        .unwrap();
        assert!(
            !reg.sessions.lock().unwrap().contains_key("10.1.1.2"),
            "P1-A2: iPad must be rejected if host locked during confirm_handler wait"
        );
        mock.screen_locked.store(false, Ordering::Release);
        reg.refresh_host_lock_state_now(false);

        // P1-C3: iPad disconnects (`peer_closed = true`) before confirm_handler returns AllowAndTrust -> NO ghost trust!
        let peer_gone = Arc::new(AtomicBool::new(false));
        let pg_c = peer_gone.clone();
        reg.set_confirm_handler(Arc::new(move |_p| {
            pg_c.store(true, Ordering::Release);
            ConfirmDecision::AllowAndTrust
        }));
        let tw_ghost = Arc::new(LiveWriter {
            peer_closed: peer_gone,
        });
        let sid_ghost = reg
            .register_telemetry("10.1.1.3".into(), tw_ghost, 5027, false)
            .unwrap();
        reg.handle_telemetry_bytes_for_session(
            "10.1.1.3",
            Some(sid_ghost),
            &make_hs("u-ghost", "Ghost iPad", 1024, 768),
        )
        .unwrap();
        assert!(
            reg.trust_store().list().is_empty(),
            "P1-C3: disconnected iPad must NOT be persisted into trust_store (ghost trust)"
        );

        // 3) P1-A3: FollowIpad + ipad=disconnect + web=pause must NOT spawn standalone capture while locked,
        //    and MUST spawn standalone capture cleanly once unlocked!
        let mut cfg_a3 = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg_a3.config_file = Some("none".into());
        cfg_a3.auto_accept = true;
        cfg_a3.max_web_viewers = 4;
        let mock_a3 = Arc::new(MockBackend::new());
        let reg_a3 = Arc::new(SessionRegistry::new(cfg_a3, mock_a3.clone()));
        reg_a3.set_lock_action_ipad(LockAction::Disconnect);
        reg_a3.set_lock_action_web(LockAction::Pause);
        reg_a3.set_lock_delay_secs(0);
        let tw_a3 = Arc::new(LiveWriter { peer_closed: Arc::new(AtomicBool::new(false)) });
        let dw_a3 = Arc::new(LiveWriter { peer_closed: Arc::new(AtomicBool::new(false)) });
        let sid_a3 = reg_a3.register_telemetry("10.1.2.1".into(), tw_a3, 5027, false).unwrap();
        reg_a3.handle_telemetry_bytes_for_session("10.1.2.1", Some(sid_a3), &make_hs("u-a3", "A3", 1024, 768)).unwrap();
        let _ = reg_a3.attach_data_channel("10.1.2.1", dw_a3).unwrap();
        let _sub_a3 = reg_a3.subscribe_web_stream("127.0.0.1:59100".into(), None).unwrap();
        assert!(reg_a3.standalone_web_capture.lock().unwrap().is_none());
        // Lock host -> iPad disconnects, Web pauses -> standalone capture MUST stay None while locked!
        mock_a3.screen_locked.store(true, Ordering::Release);
        reg_a3.on_host_screen_lock_changed(true);
        reg_a3.resume_standalone_web_capture_if_needed();
        assert!(
            reg_a3.standalone_web_capture.lock().unwrap().is_none(),
            "P1-A3: standalone Web capture must NOT spawn while host is locked & Web paused"
        );
        // Unlock host -> standalone Web capture MUST resume automatically for connected Web viewer!
        mock_a3.screen_locked.store(false, Ordering::Release);
        reg_a3.on_host_screen_lock_changed(false);
        assert!(
            reg_a3.standalone_web_capture.lock().unwrap().is_some(),
            "P1-A3: unlocking host must resume standalone Web capture when iPad was disconnected while locked"
        );
        drop(_sub_a3);
        reg_a3.close_all();

        // 4) P1-B1 + P2-B2: ResolutionChange enlarging 1024x768 -> 2048x1536 updates max_pixel_edge,
        //    AND low_power(true->false) / partial video patch preserves trusted iPad DevicePreferences!
        let mut cfg_b = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg_b.config_file = Some("none".into());
        cfg_b.auto_accept = true;
        let mock_b = Arc::new(MockBackend::new());
        let reg_b = Arc::new(SessionRegistry::new(cfg_b, mock_b.clone()));
        let tw_b = Arc::new(LiveWriter { peer_closed: Arc::new(AtomicBool::new(false)) });
        let dw_b = Arc::new(LiveWriter { peer_closed: Arc::new(AtomicBool::new(false)) });
        let sid_b = reg_b.register_telemetry("10.1.3.1".into(), tw_b, 5027, false).unwrap();
        reg_b.handle_telemetry_bytes_for_session("10.1.3.1", Some(sid_b), &make_hs("u-b1", "B1", 1024, 768)).unwrap();
        let _ = reg_b.attach_data_channel("10.1.3.1", dw_b).unwrap();
        let fp_b = reg_b.sessions.lock().unwrap().get("10.1.3.1").unwrap().fingerprint.clone().unwrap();

        mock_b.recorded_reconfigures.lock().unwrap().clear();
        let gen_before = reg_b.ipad_video_settings_gen.load(Ordering::Acquire);
        let mut rc_dict = std::collections::BTreeMap::new();
        rc_dict.insert("screenWidth".into(), ArchivedValue::Int(2048));
        rc_dict.insert("screenHeight".into(), ArchivedValue::Int(1536));
        let rc_pkt = MessagePacket::new_send("ResolutionChange", ArchivedValue::Dict(rc_dict))
            .encode()
            .unwrap();
        reg_b.handle_telemetry_bytes_for_session("10.1.3.1", Some(sid_b), &rc_pkt).unwrap();
        let recs = mock_b.recorded_reconfigures.lock().unwrap().clone();
        assert_eq!(recs.len(), 1, "P1-B1: ResolutionChange must invoke reconfigure()");
        assert_eq!(recs[0].0, 2048);
        assert_eq!(recs[0].1, 1536);
        assert_eq!(recs[0].5, 2048, "P1-B1: ResolutionChange must update max_pixel_edge to 2048, not stale 1024");
        assert!(
            reg_b.ipad_video_settings_gen.load(Ordering::Acquire) > gen_before,
            "P1-B1: ResolutionChange must bump ipad_video_settings_gen"
        );

        // P2-B2: Trust iPad with DevicePreferences { fps: 60, bitrate_mbps: 24, hidpi: 2 } while global is 30fps/16M/1x
        reg_b.trust_device_and_save(&fp_b, "u-b1", "B1", "iPad").unwrap();
        reg_b
            .trust_store()
            .update_device_prefs(
                &fp_b,
                crate::trust::DevicePreferences {
                    fps: Some(60),
                    bitrate_mbps: Some(24),
                    hidpi: Some(2),
                    ..Default::default()
                },
            )
            .unwrap();
        reg_b.set_low_power(true);
        mock_b.recorded_reconfigures.lock().unwrap().clear();
        reg_b.set_low_power(false);
        let recs_lp = mock_b.recorded_reconfigures.lock().unwrap().clone();
        let expected_hidpi = if mock_b.supports_hidpi() { 2 } else { 1 };
        assert!(
            recs_lp.iter().any(|r| r.2 == 60 && r.3 == 24 && r.4 == expected_hidpi),
            "P2-B2: exiting low_power must hot-reconfigure active trusted iPad with its DevicePreferences (60fps/24M/hidpi={expected_hidpi}); got {recs_lp:?}"
        );
        reg_b.close_all();

        // 5) P1-C1 + P1-C2 + P2-C6 + P2-C7: CFG-3 concurrent writes, CFG-4 low_power reload reversibility,
        //    Independent quota pre-check before disk write, and `--low-power --fps 45` CLI precedence!
        let tmp_dir = std::env::temp_dir().join(format!("idis_iter4_cfg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let cfg_file = tmp_dir.join("idis.yaml");

        // P1-C2: set_low_power(true) -> reload_user_config_from_disk() -> set_low_power(false) preserves pre-LP settings!
        let mut cfg_c = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg_c.config_file = Some(cfg_file.display().to_string());
        cfg_c.auto_accept = true;
        let reg_c = Arc::new(SessionRegistry::new(cfg_c, Arc::new(MockBackend::new())));
        let _ = reg_c.update_video_settings(VideoSettingsPatch {
            fps: Some(60),
            bitrate_mbps: Some(24),
            hidpi: Some(2),
            ..Default::default()
        });
        reg_c.set_max_web_viewers(4);
        reg_c.set_p2p_relay_enabled(true);
        reg_c.set_low_power(true);
        // Reload from disk while low_power: true!
        let reloaded = reg_c.reload_user_config_from_disk().unwrap();
        assert!(reloaded.low_power);
        assert_eq!(reloaded.ipad.fps, 15, "runtime under low_power must enforce Eco 15fps");
        // Now turn low_power OFF -> MUST restore pre-low-power 60fps / 24Mbps / 2x / 4 viewers!
        reg_c.set_low_power(false);
        assert_eq!(reg_c.video_settings().fps, 60, "P1-C2: turning off low_power after disk reload must restore 60fps");
        assert_eq!(reg_c.video_settings().bitrate_mbps, 24);
        assert_eq!(reg_c.video_settings().hidpi, 2);
        assert_eq!(reg_c.max_web_viewers(), 4);

        // P1-C1: Concurrent persist_config_patch + apply_user_config + trust_device_and_save -> disk == persisted_baseline!
        let reg_t1 = reg_c.clone();
        let reg_t2 = reg_c.clone();
        let t1 = std::thread::spawn(move || {
            for i in 0..8 {
                reg_t1.set_input_allowed(i % 2 == 0);
                let _ = reg_t1.trust_device_and_save(
                    &format!("fp:{:024x}", i + 1),
                    "u",
                    "Dev",
                    "iPad",
                );
            }
        });
        let t2 = std::thread::spawn(move || {
            for i in 0..5 {
                let mut u = reg_t2.export_persisted_config();
                u.lock_delay_secs = 10 + i;
                let _ = reg_t2.apply_user_config(u, true);
            }
        });
        t1.join().unwrap();
        t2.join().unwrap();
        let disk_final = crate::user_config::load_yaml_file(&cfg_file).unwrap();
        let base_final = reg_c.export_persisted_config();
        assert_eq!(
            disk_final.allow_input, base_final.allow_input,
            "P1-C1 (CFG-3): disk allow_input must match persisted_baseline after concurrent writes"
        );
        assert_eq!(
            disk_final.lock_delay_secs, base_final.lock_delay_secs,
            "P1-C1 (CFG-3): disk lock_delay_secs must match persisted_baseline after concurrent writes"
        );
        assert_eq!(
            disk_final.trusted_devices.len(),
            base_final.trusted_devices.len(),
            "P1-C1 (CFG-3): disk trusted_devices must match memory after concurrent writes"
        );

        // P2-C6: apply_user_config with Independent exceeding max_extended_screens=1 must fail BEFORE touching disk!
        reg_c.set_max_extended_screens(1);
        reg_c.set_max_web_viewers(4);
        let tw_q = Arc::new(LiveWriter { peer_closed: Arc::new(AtomicBool::new(false)) });
        let dw_q = Arc::new(LiveWriter { peer_closed: Arc::new(AtomicBool::new(false)) });
        let sid_q = reg_c.register_telemetry("10.1.9.1".into(), tw_q, 5027, false).unwrap();
        reg_c
            .handle_telemetry_bytes_for_session("10.1.9.1", Some(sid_q), &make_hs("u-q", "Q", 1024, 768))
            .unwrap();
        let _ = reg_c.attach_data_channel("10.1.9.1", dw_q).unwrap();
        let _sub_q = reg_c.subscribe_web_stream("127.0.0.1:59199".into(), None).unwrap();
        let mut indep_cfg = reg_c.export_persisted_config();
        indep_cfg.max_extended_screens = 1;
        indep_cfg.max_web_viewers = 4;
        indep_cfg.web_screen_mode = crate::config::WebScreenMode::Independent;
        indep_cfg.web_independent_screen = true;
        assert!(
            reg_c.apply_user_config(indep_cfg, true).is_err(),
            "P2-C6: apply_user_config must reject Independent mode when quota is full"
        );
        let disk_after_rej = crate::user_config::load_yaml_file(&cfg_file).unwrap();
        assert_ne!(
            disk_after_rej.web_screen_mode,
            crate::config::WebScreenMode::Independent,
            "P2-C6: rejected Independent mode must NOT have been written to disk"
        );
        drop(_sub_q);
        reg_c.close_session_if_id("10.1.9.1", sid_q);

        // P2-C7: `--low-power --fps 45` (without `--bitrate-mbps`) applies Eco bitrate (4 Mbps) while honoring `--fps 45`!
        let mut cfg_cli = AppConfig::try_parse_from(["idis", "--low-power", "--fps", "45"]).unwrap();
        cfg_cli.config_file = Some(cfg_file.display().to_string());
        let reg_cli = SessionRegistry::new(cfg_cli, Arc::new(MockBackend::new()));
        assert_eq!(reg_cli.video_settings().fps, 45);
        assert_eq!(
            reg_cli.video_settings().bitrate_mbps,
            4,
            "P2-C7: --low-power --fps 45 must still apply Eco bitrate (4 Mbps) when --bitrate-mbps is omitted"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn iter5_adversarial_regression_tests() {
        use crate::platform::mock::MockBackend;
        use crate::protocol::keyed_archive::ArchivedValue;
        use crate::protocol::messages::MessagePacket;
        use crate::transport::FrameWriter;
        use anyhow::Result;
        use clap::Parser;
        use std::sync::atomic::Ordering;

        struct OkWriter;
        impl FrameWriter for OkWriter {
            fn send_frame(&self, _payload: &[u8]) -> Result<()> {
                Ok(())
            }
            fn close(&self) {}
        }

        // 1) P2-A3: Unlock -> rapid re-lock with grace delay MUST clear residual `web_lock_disconnecting`
        //    and `host_lock_paused_*` during the grace window!
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".into());
        cfg.auto_accept = true;
        cfg.max_web_viewers = 4;
        let mock = Arc::new(MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
        reg.set_lock_action_ipad(LockAction::Pause);
        reg.set_lock_action_web(LockAction::Disconnect);
        reg.set_lock_delay_secs(0);
        mock.screen_locked.store(true, Ordering::Release);
        reg.on_host_screen_lock_changed(true);
        assert!(reg.is_web_lock_disconnect_blocking());
        assert!(reg.is_host_lock_paused_ipad());

        // Simulate stale unlock + rapid re-lock with delay=30s
        reg.set_lock_delay_secs(30);
        reg.host_screen_locked.store(false, Ordering::SeqCst);
        // Note: residual flags still true before re-lock!
        reg.on_host_screen_lock_changed_with_grace(true, true);
        assert!(
            !reg.is_web_lock_disconnect_blocking(),
            "P2-A3: entering unenforced grace window must clear residual web_lock_disconnecting"
        );
        assert!(
            !reg.is_host_lock_paused_ipad(),
            "P2-A3: entering unenforced grace window must clear residual host_lock_paused_ipad"
        );
        mock.screen_locked.store(false, Ordering::Release);
        reg.on_host_screen_lock_changed(false);

        // 2) P1-A2: ensure_standalone_web_capture refuses while locked with web=disconnect or web=pause
        reg.set_lock_delay_secs(0);
        mock.screen_locked.store(true, Ordering::Release);
        reg.on_host_screen_lock_changed(true);
        assert!(reg.subscribe_web_stream("127.0.0.1:59200".into(), None).is_err());
        reg.ensure_standalone_web_capture().unwrap();
        assert!(
            reg.standalone_web_capture.lock().unwrap().is_none(),
            "P1-A2: standalone capture must never spawn while host is locked"
        );
        mock.screen_locked.store(false, Ordering::Release);
        reg.on_host_screen_lock_changed(false);

        // 3) P2-B1: reset_video_settings() with an ONLINE connected trusted iPad must NOT re-stamp
        //    non-empty DevicePreferences onto that online device!
        let mut hs = std::collections::BTreeMap::new();
        hs.insert("uid".into(), ArchivedValue::String("u-online-reset".into()));
        hs.insert("name".into(), ArchivedValue::String("Online iPad".into()));
        hs.insert("model".into(), ArchivedValue::String("iPad".into()));
        hs.insert("screenWidth".into(), ArchivedValue::Int(1024));
        hs.insert("screenHeight".into(), ArchivedValue::Int(768));
        hs.insert("clientDataProtocolVersionKey".into(), ArchivedValue::String("5".into()));
        let hs_pkt = MessagePacket::new_send("Handshake", ArchivedValue::Dict(hs))
            .encode()
            .unwrap();
        let sid = reg.register_telemetry("10.2.1.1".into(), Arc::new(OkWriter), 5027, false).unwrap();
        reg.handle_telemetry_bytes_for_session("10.2.1.1", Some(sid), &hs_pkt).unwrap();
        let _ = reg.attach_data_channel("10.2.1.1", Arc::new(OkWriter)).unwrap();
        let fp = reg.sessions.lock().unwrap().get("10.2.1.1").unwrap().fingerprint.clone().unwrap();
        reg.trust_device_and_save(&fp, "u-online-reset", "Online iPad", "iPad").unwrap();
        reg.trust_store()
            .update_device_prefs(
                &fp,
                crate::trust::DevicePreferences {
                    fps: Some(60),
                    ..Default::default()
                },
            )
            .unwrap();
        reg.reset_video_settings().unwrap();
        let dev_after = reg.trust_store().get_device(&fp).unwrap();
        assert!(
            dev_after.prefs.is_empty(),
            "P2-B1: reset_video_settings() must NOT re-stamp DevicePreferences onto online trusted iPad; got {:?}",
            dev_after.prefs
        );

        // 4) P1-B1: web_source_epoch bumps on mode switch and tagged FrameSlot preserves epoch tag
        let ep0 = reg.web_source_epoch();
        reg.set_web_screen_mode(crate::config::WebScreenMode::Main).unwrap();
        assert!(reg.web_source_epoch() > ep0, "P1-B1: mode switch must bump web_source_epoch");
        let (tx, rx) = crate::platform::latest_frame_channel();
        tx.send_latest_shared_tagged(
            1,
            42,
            Arc::new(crate::platform::EncodedFrame {
                width: 640,
                height: 480,
                bytes_per_row: 2560,
                annex_b: vec![0, 0, 0, 1, 0x65],
                is_keyframe: true,
            }),
        );
        let (seq, tag, _f, ov) = rx.recv_timeout_shared_tagged(Duration::from_millis(100)).unwrap();
        assert_eq!((seq, tag, ov), (1, 42, 0));
        reg.close_all();
    }

    #[test]
    fn iter6_adversarial_regression_tests() {
        use crate::platform::mock::MockBackend;
        use crate::protocol::keyed_archive::ArchivedValue;
        use crate::protocol::messages::MessagePacket;
        use crate::transport::FrameWriter;
        use anyhow::Result;
        use clap::Parser;
        use std::sync::atomic::Ordering;

        struct OkWriter;
        impl FrameWriter for OkWriter {
            fn send_frame(&self, _payload: &[u8]) -> Result<()> {
                Ok(())
            }
            fn close(&self) {}
        }

        let tmp_dir = std::env::temp_dir().join(format!(
            "idis_iter6_unit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let cfg_path = tmp_dir.join("idis.yaml");

        // 1) Iter-6 P1-A3: Active iPad + Web viewer joining while host is locked (`on_lock_web=Pause`)
        //    in `Main` mode -> host unlocks -> standalone Web capture MUST resume!
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some(cfg_path.display().to_string());
        cfg.auto_accept = true;
        cfg.max_web_viewers = 4;
        cfg.max_extended_screens = 1;
        let mock = Arc::new(MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
        reg.set_lock_action_ipad(LockAction::Keep);
        reg.set_lock_action_web(LockAction::Pause);
        reg.set_lock_delay_secs(0);
        reg.set_web_screen_mode(crate::config::WebScreenMode::Main).unwrap();

        let mut hs = std::collections::BTreeMap::new();
        hs.insert("uid".into(), ArchivedValue::String("u-iter6-ipad".into()));
        hs.insert("name".into(), ArchivedValue::String("Iter6 iPad".into()));
        hs.insert("model".into(), ArchivedValue::String("iPad".into()));
        hs.insert("screenWidth".into(), ArchivedValue::Int(1024));
        hs.insert("screenHeight".into(), ArchivedValue::Int(768));
        hs.insert("clientDataProtocolVersionKey".into(), ArchivedValue::String("5".into()));
        let hs_pkt = MessagePacket::new_send("Handshake", ArchivedValue::Dict(hs))
            .encode()
            .unwrap();
        let sid = reg.register_telemetry("10.6.1.1".into(), Arc::new(OkWriter), 5027, false).unwrap();
        reg.handle_telemetry_bytes_for_session("10.6.1.1", Some(sid), &hs_pkt).unwrap();
        let _ = reg.attach_data_channel("10.6.1.1", Arc::new(OkWriter)).unwrap();

        // Lock host BEFORE Web viewer joins -> viewer joins while paused -> unlock!
        mock.screen_locked.store(true, Ordering::Release);
        reg.on_host_screen_lock_changed(true);
        let _sub = reg.subscribe_web_stream("127.0.0.1:59601".into(), None).unwrap();
        assert!(reg.standalone_web_capture.lock().unwrap().is_none());
        mock.screen_locked.store(false, Ordering::Release);
        reg.on_host_screen_lock_changed(false);
        assert!(
            reg.standalone_web_capture.lock().unwrap().is_some(),
            "Iter-6 P1-A3: unlocking host in Main mode with active iPad MUST start standalone capture"
        );

        // 2) Iter-6 P2-A4: Switching Main -> Independent fails due to max_extended_screens=1 quota
        //    (1 active iPad) -> rollback MUST restore Main standalone capture so viewer isn't stuck black!
        let sw_res = reg.set_web_screen_mode(crate::config::WebScreenMode::Independent);
        if reg.supports_independent_web_screen() {
            assert!(sw_res.is_err());
            assert_eq!(reg.web_screen_mode(), crate::config::WebScreenMode::Main);
            assert!(
                reg.standalone_web_capture.lock().unwrap().is_some(),
                "Iter-6 P2-A4: failed mode switch rollback must restore prev Main standalone capture"
            );
        }
        drop(_sub);

        // 3) Iter-6 P2-C3: reset_polling_config() while low_power=true must NOT clobber disk baseline
        //    with low-power defaults; turning low_power off must restore standard defaults (250/8/1000/2000)!
        let _ = reg.update_polling_config(crate::session::PollingPatch {
            main_loop_ms: Some(100),
            ..Default::default()
        });
        reg.set_low_power(true);
        let lp_poll = reg.reset_polling_config();
        assert_eq!(lp_poll.main_loop_ms, crate::user_config::PollingConfigSection::low_power_defaults().main_loop_ms);
        let disk_after_poll_reset = crate::user_config::load_yaml_file(&cfg_path).unwrap();
        assert_eq!(
            disk_after_poll_reset.polling.main_loop_ms,
            crate::user_config::PollingConfigSection::default().main_loop_ms,
            "Iter-6 P2-C3: reset_polling_config under low_power must persist standard defaults, not low_power_defaults"
        );
        reg.set_low_power(false);
        assert_eq!(
            reg.polling_config().main_loop_ms,
            crate::user_config::PollingConfigSection::default().main_loop_ms,
            "Iter-6 P2-C3: exiting low_power after reset_polling_config must restore standard defaults"
        );

        // 4) Iter-6 P2-C4: reset_video_settings() under low_power=true preserves Eco runtime caps
        //    while resetting disk baseline + clearing device prefs; and refuses on corrupt YAML!
        let fp = reg.sessions.lock().unwrap().get("10.6.1.1").unwrap().fingerprint.clone().unwrap();
        reg.trust_device_and_save(&fp, "u-iter6-ipad", "Iter6 iPad", "iPad").unwrap();
        reg.trust_store()
            .update_device_prefs(
                &fp,
                crate::trust::DevicePreferences {
                    fps: Some(60),
                    ..Default::default()
                },
            )
            .unwrap();
        reg.set_low_power(true);
        let vs_lp = reg.reset_video_settings().unwrap();
        let (eco_fps, eco_br) = crate::config::QualityPreset::Eco.defaults();
        assert_eq!(vs_lp.fps, eco_fps, "Iter-6 P2-C4: reset_video_settings must keep Eco fps under low_power");
        assert_eq!(vs_lp.bitrate_mbps, eco_br, "Iter-6 P2-C4: reset_video_settings must keep Eco bitrate under low_power");
        assert!(reg.trust_store().get_device(&fp).unwrap().prefs.is_empty());
        let disk_after_vid_reset = crate::user_config::load_yaml_file(&cfg_path).unwrap();
        assert_eq!(disk_after_vid_reset.ipad.fps, 30);
        reg.set_low_power(false);
        assert_eq!(reg.video_settings().fps, 30, "exiting low_power restores reset Balanced 30fps");

        // Corrupt-YAML read-only guard on reset_video_settings
        reg.trust_store()
            .update_device_prefs(
                &fp,
                crate::trust::DevicePreferences {
                    fps: Some(45),
                    ..Default::default()
                },
            )
            .unwrap();
        reg.config_read_only_corrupt.store(true, Ordering::Release);
        assert!(reg.reset_video_settings().is_err());
        assert_eq!(
            reg.trust_store().get_device(&fp).unwrap().prefs.fps,
            Some(45),
            "Iter-6 P2-C4: corrupt YAML must block reset_video_settings without wiping device prefs"
        );
        reg.config_read_only_corrupt.store(false, Ordering::Release);

        // 5) Iter-6 P1-C2: apply_user_config revoking trusted device updates trust_store atomically inside settings_save_lock
        let mut revoke_cfg = reg.export_persisted_config();
        revoke_cfg.trusted_devices.clear();
        reg.apply_user_config(revoke_cfg, true).unwrap();
        reg.set_input_allowed(true);
        let disk_after_revoke = crate::user_config::load_yaml_file(&cfg_path).unwrap();
        assert!(
            disk_after_revoke.trusted_devices.is_empty(),
            "Iter-6 P1-C2: revoked trusted device must stay absent on disk after subsequent persist_config_patch"
        );

        reg.close_all();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn iter7_adversarial_regression_tests() {
        use crate::platform::mock::MockBackend;
        use clap::Parser;
        use std::sync::atomic::Ordering;

        let tmp_dir = std::env::temp_dir().join(format!(
            "idis_iter7_unit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let cfg_path = tmp_dir.join("idis.yaml");

        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some(cfg_path.display().to_string());
        cfg.auto_accept = true;
        cfg.max_web_viewers = 4;
        let mock = Arc::new(MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));

        // 1) Iter-7 P2-A3: Actually exercise `set_web_screen_mode_inner` rollback & restore AFTER
        //    `prev_cap` teardown by injecting a one-shot `start_capture` failure!
        reg.set_web_screen_mode(crate::config::WebScreenMode::Main).unwrap();
        let _sub = reg.subscribe_web_stream("127.0.0.1:59701".into(), None).unwrap();
        let cap_id_before = reg
            .standalone_web_capture
            .lock()
            .unwrap()
            .as_ref()
            .expect("Main standalone capture must be running")
            .id;
        mock.fail_next_start_capture.store(true, Ordering::Release);
        let sw_err = reg.set_web_screen_mode(crate::config::WebScreenMode::FollowIpad);
        assert!(sw_err.is_err(), "injected start_capture failure must fail mode switch");
        assert_eq!(reg.web_screen_mode(), crate::config::WebScreenMode::Main);
        let cap_id_after = reg
            .standalone_web_capture
            .lock()
            .unwrap()
            .as_ref()
            .expect("Iter-7 P2-A3: rollback must restart previous Main standalone capture")
            .id;
        assert_ne!(
            cap_id_before, cap_id_after,
            "Iter-7 P2-A3: prev_cap must have been torn down and cleanly restarted on rollback"
        );

        // 2) Iter-7 P1-B1: `cached_web_idr_frame()` MUST reject a cached frame whose recorded
        //    `source_epoch` differs from `web_source_epoch()` (blocks dead-iPad & lock write-back races)!
        let stale_ep = reg.web_source_epoch();
        let fake_idr = Arc::new(crate::platform::EncodedFrame {
            width: 1280,
            height: 720,
            bytes_per_row: 1280 * 4,
            annex_b: crate::platform::mock::SYNTHETIC_H264_ANNEX_B.to_vec(),
            is_keyframe: true,
        });
        *reg.last_standalone_web_frame.lock().unwrap() = Some((stale_ep, fake_idr.clone()));
        assert!(reg.cached_web_idr_frame().is_some());
        reg.bump_web_source_epoch();
        assert!(
            reg.cached_web_idr_frame().is_none(),
            "Iter-7 P1-B1: cached_web_idr_frame() MUST reject frame from previous web_source_epoch"
        );
        drop(_sub);

        // 3) Iter-7 P2-C1: `reset_video_settings()` clears `active_preset` both in memory and on disk!
        reg.apply_preset("高清副屏").unwrap();
        assert_eq!(reg.list_presets().0.as_deref(), Some("高清副屏"));
        reg.reset_video_settings().unwrap();
        assert_eq!(
            reg.list_presets().0, None,
            "Iter-7 P2-C1: reset_video_settings() must clear active_preset in memory"
        );
        let disk_after_reset = crate::user_config::load_yaml_file(&cfg_path).unwrap();
        assert_eq!(
            disk_after_reset.active_preset, None,
            "Iter-7 P2-C1: reset_video_settings() must clear active_preset on disk"
        );

        // 4) Iter-7 P2-C2: Under `low_power == true`, `update_video_settings`, `update_polling_config`,
        //    `set_max_web_viewers(0)`, and `set_p2p_relay_enabled(true)` keep runtime Eco/low-power
        //    caps enforced while updating persisted_baseline + low_power_snapshot so exiting low_power
        //    applies user edits cleanly without CFG-4 divergence!
        reg.set_max_web_viewers(4);
        reg.set_low_power(true);
        let (eco_fps, eco_br) = crate::config::QualityPreset::Eco.defaults();
        let vs_during_lp = reg
            .update_video_settings(VideoSettingsPatch {
                fps: Some(60),
                bitrate_mbps: Some(24),
                hidpi: Some(2),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(vs_during_lp.fps, eco_fps, "Iter-7 P2-C2: Eco fps cap must hold during low_power");
        assert_eq!(vs_during_lp.bitrate_mbps, eco_br, "Iter-7 P2-C2: Eco bitrate cap must hold during low_power");
        assert_eq!(vs_during_lp.hidpi, 1, "Iter-7 P2-C2: Eco 1x HiDPI cap must hold during low_power");
        let pol_during_lp = reg.update_polling_config(PollingPatch {
            main_loop_ms: Some(150),
            ..Default::default()
        });
        assert_eq!(
            pol_during_lp.main_loop_ms,
            crate::user_config::PollingConfigSection::low_power_defaults().main_loop_ms,
            "Iter-7 P2-C2: low-power polling cap must hold during low_power"
        );
        reg.set_max_web_viewers(0);
        reg.set_p2p_relay_enabled(true);
        reg.set_low_power(false);
        let vs_after_lp = reg.video_settings();
        assert_eq!(vs_after_lp.fps, 60, "Iter-7 P2-C2: exiting low_power must apply edited 60fps");
        assert_eq!(vs_after_lp.bitrate_mbps, 24, "Iter-7 P2-C2: exiting low_power must apply edited 24Mbps");
        assert_eq!(vs_after_lp.hidpi, 2, "Iter-7 P2-C2: exiting low_power must apply edited 2x HiDPI");
        assert_eq!(reg.polling_config().main_loop_ms, 150, "Iter-7 P2-C2: exiting low_power must apply edited polling");
        assert_eq!(reg.max_web_viewers(), 0, "Iter-7 P2-C2: exiting low_power must NOT resurrect max_web_viewers=4 after reset to 0");
        assert!(reg.is_p2p_relay_enabled(), "Iter-7 P2-C2: exiting low_power must apply p2p_relay_enabled=true");

        reg.close_all();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn iter8_adversarial_regression_tests() {
        use crate::platform::mock::{MockBackend, SYNTHETIC_H264_ANNEX_B};
        use crate::platform::EncodedFrame;
        use crate::protocol::keyed_archive::ArchivedValue;
        use crate::protocol::messages::MessagePacket;
        use crate::transport::FrameWriter;
        use anyhow::Result;
        use clap::Parser;
        use std::sync::atomic::Ordering;

        struct OkWriter;
        impl FrameWriter for OkWriter {
            fn send_frame(&self, _payload: &[u8]) -> Result<()> {
                Ok(())
            }
            fn close(&self) {}
        }

        let tmp_dir = std::env::temp_dir().join(format!(
            "idis_iter8_unit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let cfg_path = tmp_dir.join("idis.yaml");

        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some(cfg_path.display().to_string());
        cfg.auto_accept = true;
        cfg.max_web_viewers = 4;
        cfg.max_extended_screens = 4;
        let mock = Arc::new(MockBackend::new());
        mock.manual_frame_mode.store(true, Ordering::Release);
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));

        let make_hs = |uid: &str, name: &str| {
            let mut hs = std::collections::BTreeMap::new();
            hs.insert("uid".into(), ArchivedValue::String(uid.into()));
            hs.insert("name".into(), ArchivedValue::String(name.into()));
            hs.insert("model".into(), ArchivedValue::String("iPad".into()));
            hs.insert("screenWidth".into(), ArchivedValue::Int(1024));
            hs.insert("screenHeight".into(), ArchivedValue::Int(768));
            hs.insert("clientDataProtocolVersionKey".into(), ArchivedValue::String("5".into()));
            MessagePacket::new_send("Handshake", ArchivedValue::Dict(hs))
                .encode()
                .unwrap()
        };
        let make_idr = |w: u32, h: u32| EncodedFrame {
            width: w,
            height: h,
            bytes_per_row: w * 4,
            annex_b: SYNTHETIC_H264_ANNEX_B.to_vec(),
            is_keyframe: true,
        };

        // 1) Iter-8 P1-B1: `on_lock_web=disconnect` + `on_lock_ipad=keep` with active FollowIpad iPad
        //    pushing IDRs while locked -> after unlock, `cached_web_idr_frame()` MUST be None!
        reg.set_lock_action_ipad(LockAction::Keep);
        reg.set_lock_action_web(LockAction::Disconnect);
        reg.set_lock_delay_secs(0);
        let sid1 = reg.register_telemetry("10.8.1.1".into(), Arc::new(OkWriter), 5027, false).unwrap();
        reg.handle_telemetry_bytes_for_session("10.8.1.1", Some(sid1), &make_hs("u-i8-1", "iPad1")).unwrap();
        let _ = reg.attach_data_channel("10.8.1.1", Arc::new(OkWriter)).unwrap();
        let ipad1_idx = mock.frame_senders.lock().unwrap().len() - 1;
        mock.push_frame_to(ipad1_idx, make_idr(1024, 768));
        std::thread::sleep(Duration::from_millis(40));
        assert!(reg.cached_web_idr_frame().is_some());

        mock.screen_locked.store(true, Ordering::Release);
        reg.on_host_screen_lock_changed(true);
        // Push IDRs while host is STILL locked (iPad stays running under LockAction::Keep!)
        for _ in 0..3 {
            mock.push_frame_to(ipad1_idx, make_idr(1024, 768));
            std::thread::sleep(Duration::from_millis(20));
        }
        mock.screen_locked.store(false, Ordering::Release);
        reg.on_host_screen_lock_changed(false);
        assert!(
            reg.cached_web_idr_frame().is_none(),
            "Iter-8 P1-B1: IDR emitted while host was locked under web=disconnect MUST NOT be cached after unlock"
        );

        // 2) Iter-8 P2-C2: `set_max_in_flight(0)` on an active session -> BOTH `reset_video_settings()`
        //    and `apply_preset("日常均衡")` MUST restore `sess.flow.max_in_flight()` from 0 to 2!
        reg.set_max_in_flight(0);
        assert_eq!(
            reg.sessions.lock().unwrap().get("10.8.1.1").unwrap().flow.max_in_flight(),
            0
        );
        reg.reset_video_settings().unwrap();
        assert_eq!(
            reg.sessions.lock().unwrap().get("10.8.1.1").unwrap().flow.max_in_flight(),
            2,
            "Iter-8 P2-C2: reset_video_settings() must restore live session flow window from 0 to 2"
        );
        reg.set_max_in_flight(12);
        assert_eq!(
            reg.sessions.lock().unwrap().get("10.8.1.1").unwrap().flow.max_in_flight(),
            12
        );
        reg.apply_preset("日常均衡").unwrap();
        assert_eq!(
            reg.sessions.lock().unwrap().get("10.8.1.1").unwrap().flow.max_in_flight(),
            2,
            "Iter-8 P2-C2: apply_preset with auto_max_in_flight=true must restore live session flow window from 12 to 2"
        );

        // 3) Iter-8 P1-B2: Multi-iPad FollowIpad teardown while disconnecting iPad #1 pushes IDRs ->
        //    `web_follow_ipad_session_id` MUST NOT stay stuck on dead iPad #1 and `cached_web_idr_frame()`
        //    MUST NOT serve dead iPad #1's IDR!
        let sid2 = reg.register_telemetry("10.8.1.2".into(), Arc::new(OkWriter), 5027, false).unwrap();
        reg.handle_telemetry_bytes_for_session("10.8.1.2", Some(sid2), &make_hs("u-i8-2", "iPad2")).unwrap();
        let _ = reg.attach_data_channel("10.8.1.2", Arc::new(OkWriter)).unwrap();
        mock.push_frame_to(ipad1_idx, make_idr(1024, 768));
        std::thread::sleep(Duration::from_millis(30));
        let mock_push = mock.clone();
        let stop_push = Arc::new(AtomicBool::new(false));
        let sp_c = stop_push.clone();
        let pusher = std::thread::spawn(move || {
            while !sp_c.load(Ordering::Acquire) {
                mock_push.push_frame_to(ipad1_idx, make_idr(1024, 768));
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        reg.close_session("10.8.1.1");
        stop_push.store(true, Ordering::Release);
        let _ = pusher.join();
        assert_ne!(
            reg.web_follow_ipad_session_id.load(Ordering::Acquire),
            sid1,
            "Iter-8 P1-B2: web_follow_ipad_session_id must never stay stuck on torn-down iPad #1"
        );
        assert!(
            reg.cached_web_idr_frame().is_none(),
            "Iter-8 P1-B2: dead iPad #1 IDR must not survive teardown in cached_web_idr_frame()"
        );

        reg.close_all();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn iter9_adversarial_regression_tests() {
        use crate::platform::mock::{MockBackend, SYNTHETIC_H264_ANNEX_B};
        use crate::platform::EncodedFrame;
        use crate::protocol::keyed_archive::ArchivedValue;
        use crate::protocol::messages::MessagePacket;
        use crate::transport::FrameWriter;
        use anyhow::Result;
        use clap::Parser;
        use std::sync::atomic::Ordering;

        struct OkWriter;
        impl FrameWriter for OkWriter {
            fn send_frame(&self, _payload: &[u8]) -> Result<()> {
                Ok(())
            }
            fn close(&self) {}
        }

        let tmp_dir = std::env::temp_dir().join(format!(
            "idis_iter9_unit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let cfg_path = tmp_dir.join("idis.yaml");

        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some(cfg_path.display().to_string());
        cfg.auto_accept = true;
        cfg.max_web_viewers = 4;
        cfg.max_extended_screens = 4;
        let mock = Arc::new(MockBackend::new());
        mock.manual_frame_mode.store(true, Ordering::Release);
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));

        let make_hs = |uid: &str, name: &str| {
            let mut hs = std::collections::BTreeMap::new();
            hs.insert("uid".into(), ArchivedValue::String(uid.into()));
            hs.insert("name".into(), ArchivedValue::String(name.into()));
            hs.insert("model".into(), ArchivedValue::String("iPad".into()));
            hs.insert("screenWidth".into(), ArchivedValue::Int(1024));
            hs.insert("screenHeight".into(), ArchivedValue::Int(768));
            hs.insert("clientDataProtocolVersionKey".into(), ArchivedValue::String("5".into()));
            MessagePacket::new_send("Handshake", ArchivedValue::Dict(hs))
                .encode()
                .unwrap()
        };
        let make_idr = |w: u32, h: u32| EncodedFrame {
            width: w,
            height: h,
            bytes_per_row: w * 4,
            annex_b: SYNTHETIC_H264_ANNEX_B.to_vec(),
            is_keyframe: true,
        };

        // 1) Iter-9 P1-B1: Visible Web viewer subscribed in FollowIpad with 2 iPads; when iPad #1's
        //    capture is removed mid-teardown BEFORE teardown's owner CAS runs and `sync_capture_pause_states()`
        //    elects iPad #2, `web_source_epoch` MUST bump and `cached_web_idr_frame()` MUST be None!
        let sid1 = reg.register_telemetry("10.9.1.1".into(), Arc::new(OkWriter), 5027, false).unwrap();
        reg.handle_telemetry_bytes_for_session("10.9.1.1", Some(sid1), &make_hs("u-i9-1", "iPad1")).unwrap();
        let _ = reg.attach_data_channel("10.9.1.1", Arc::new(OkWriter)).unwrap();
        let ipad1_idx = mock.frame_senders.lock().unwrap().len() - 1;

        let sid2 = reg.register_telemetry("usb:9".into(), Arc::new(OkWriter), 5027, true).unwrap();
        reg.handle_telemetry_bytes_for_session("usb:9", Some(sid2), &make_hs("u-i9-2", "iPad2USB")).unwrap();
        let _ = reg.attach_data_channel("usb:9", Arc::new(OkWriter)).unwrap();

        let _sub = reg.subscribe_web_stream("127.0.0.1:59901".into(), None).unwrap();
        mock.push_frame_to(ipad1_idx, make_idr(1024, 768));
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(reg.web_follow_ipad_session_id.load(Ordering::Acquire), sid1);
        assert!(reg.cached_web_idr_frame().is_some());
        let ep_before = reg.web_source_epoch();

        // Simulate mid-teardown: remove sid1 from `sessions` while `web_follow_ipad_session_id` is still `sid1`
        let removed_s1 = reg.sessions.lock().unwrap().remove("10.9.1.1");
        reg.sync_capture_pause_states();
        assert_eq!(
            reg.web_follow_ipad_session_id.load(Ordering::Acquire),
            sid2,
            "sync_capture_pause_states must elect sid2"
        );
        assert!(
            reg.web_source_epoch() > ep_before,
            "Iter-9 P1-B1: sync_capture_pause_states owner handover must bump web_source_epoch"
        );
        assert!(
            reg.cached_web_idr_frame().is_none(),
            "Iter-9 P1-B1: sync_capture_pause_states owner handover must clear dead iPad #1 cached IDR"
        );
        if let Some(mut s) = removed_s1 {
            if let Some(mut cap) = s.capture.take() {
                cap.shutdown();
            }
        }
        drop(_sub);

        // 2) Iter-9 P2-C1: USB session (`is_usb = true`) with manual `max_in_flight = 4` -> returning
        //    to `auto_max_in_flight = true` via `set_auto_max_in_flight`, `reset_video_settings`, or
        //    `apply_preset` MUST clamp USB flow window back to 2 (USB_MAX_WINDOW)!
        reg.set_max_in_flight(4);
        assert_eq!(reg.sessions.lock().unwrap().get("usb:9").unwrap().flow.max_in_flight(), 4);
        reg.set_auto_max_in_flight(true);
        assert_eq!(
            reg.sessions.lock().unwrap().get("usb:9").unwrap().flow.max_in_flight(),
            2,
            "Iter-9 P2-C1: USB session must reset from manual 4 to USB auto cap 2"
        );
        reg.set_max_in_flight(3);
        reg.reset_video_settings().unwrap();
        assert_eq!(reg.sessions.lock().unwrap().get("usb:9").unwrap().flow.max_in_flight(), 2);
        reg.set_max_in_flight(4);
        reg.apply_preset("日常均衡").unwrap();
        assert_eq!(reg.sessions.lock().unwrap().get("usb:9").unwrap().flow.max_in_flight(), 2);

        reg.close_all();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn standalone_virtual_displays_and_per_viewer_screen_assignment() {
        use crate::platform::mock::MockBackend;
        use crate::user_config::UserConfigFile;
        use clap::Parser;

        // Backward-compatibility: legacy YAML files containing `window_rules:` must still parse cleanly.
        let legacy_yaml = "port_idle_close_secs: 180\nwindow_rules:\n  - id: r1\n    app_name: Notion\n";
        let parsed = UserConfigFile::from_yaml_str(legacy_yaml).unwrap();
        assert_eq!(parsed.port_idle_close_secs, 180);

        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".into());
        cfg.max_web_viewers = 0;
        let mock = Arc::new(MockBackend::new());
        mock.manual_frame_mode.store(true, Ordering::Release);

        let reg = SessionRegistry::new(cfg, mock.clone());
        assert!(!reg.has_any_sessions_or_viewers());
        assert!(reg.idle_duration().is_some());

        // 1) Create standalone virtual display -> listed in target screens, prevents idle exit.
        let vd = reg
            .create_standalone_virtual_display("隐藏屏", 1024, 768)
            .unwrap();
        assert_eq!(vd.name, "隐藏屏");
        assert!(reg.has_any_sessions_or_viewers());
        assert!(reg.idle_duration().is_none());
        let screens = reg.list_target_screens();
        assert!(screens.iter().any(|s| s.kind == "main"));
        assert!(screens
            .iter()
            .any(|s| s.kind == "virtual" && s.display_id == vd.display_id && s.name == "隐藏屏"));

        // 2) Preview-only popup subscription MUST succeed even when max_web_viewers == 0,
        //    and MUST capture the existing standalone virtual display by display_id (no ghost VD!).
        let vd_screen_id = format!("vd:{}", vd.id);
        let preview_sub = reg
            .subscribe_web_stream_for_screen(
                "127.0.0.1:50001".into(),
                Some("preview-1".into()),
                None,
                Some("管理端预览".into()),
                true,
                Some(&vd_screen_id),
                true,
                false,
            )
            .unwrap();
        assert_eq!(
            preview_sub.target_screen().as_deref(),
            Some(vd_screen_id.as_str())
        );
        assert!(
            mock.recorded_capture_display_ids
                .lock()
                .unwrap()
                .contains(&vd.display_id),
            "on-demand browse capture must target the existing standalone virtual display_id"
        );
        assert_eq!(
            mock.live_virtual_display_ids().len(),
            1,
            "browsing a standalone virtual display must NOT create an extra ghost virtual display"
        );

        // 3) Regular viewer can be dynamically reassigned between default -> vd:1 -> main -> default.
        reg.set_max_web_viewers(2);
        let viewer_sub = reg
            .subscribe_web_stream("192.168.1.20:50002".into(), Some("viewer-1".into()))
            .unwrap();
        assert_eq!(viewer_sub.target_screen(), None);
        let ep0 = viewer_sub.screen_epoch();

        let assigned = reg
            .set_web_viewer_target_screen(viewer_sub.id, Some(&vd_screen_id))
            .unwrap();
        assert_eq!(assigned.as_deref(), Some(vd_screen_id.as_str()));
        assert!(viewer_sub.screen_epoch() > ep0);
        let ep1 = viewer_sub.screen_epoch();
        let viewers = reg.list_web_viewers();
        let snap = viewers.iter().find(|v| v.id == viewer_sub.id).unwrap();
        assert_eq!(snap.target_screen.as_deref(), Some(vd_screen_id.as_str()));
        assert!(snap.screen_label.contains("隐藏屏"));

        let assigned_main = reg
            .set_web_viewer_target_screen(viewer_sub.id, Some("main"))
            .unwrap();
        assert_eq!(assigned_main.as_deref(), Some("main"));
        assert!(viewer_sub.screen_epoch() > ep1);

        // Pin viewer back to vd:1, then destroy the standalone virtual display:
        // preview-only popup MUST be kicked, while regular viewer falls back cleanly to default (`None`).
        reg.set_web_viewer_target_screen(viewer_sub.id, Some(&vd_screen_id))
            .unwrap();
        assert!(reg.remove_standalone_virtual_display(vd.id));
        assert!(
            preview_sub
                .rx
                .recv_timeout_shared_tagged(Duration::from_millis(50))
                .is_err(),
            "preview-only viewer must be kicked when its standalone virtual display is destroyed"
        );
        assert_eq!(
            viewer_sub.target_screen(),
            None,
            "regular viewer pinned to a destroyed virtual display must fall back to default"
        );
        drop(preview_sub);
        drop(viewer_sub);

        // 4) Enforce max 4 ephemeral virtual displays & clean close_all teardown.
        let vd1 = reg.create_standalone_virtual_display("V1", 1280, 720).unwrap();
        let vd2 = reg.create_standalone_virtual_display("V2", 1280, 720).unwrap();
        let vd3 = reg.create_standalone_virtual_display("V3", 1280, 720).unwrap();
        let vd4 = reg.create_standalone_virtual_display("V4", 1280, 720).unwrap();
        assert!(reg.create_standalone_virtual_display("V5", 1280, 720).is_err());

        assert!(reg.remove_standalone_virtual_display(vd2.id));
        assert!(!reg.remove_standalone_virtual_display(vd2.id));
        let _ = (vd1, vd3, vd4);
        reg.close_all();
        assert!(!reg.has_standalone_virtual_displays());
        assert!(!reg.has_any_sessions_or_viewers());
        assert!(mock.live_virtual_display_ids().is_empty());
    }

    #[test]
    fn web_auto_resolution_follows_host_main_display_and_virtual_display() {
        use clap::Parser;
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        let main_id = mock.main_display_id();
        let (_, _, main_w, main_h) = mock.display_bounds(main_id).unwrap();
        let reg = SessionRegistry::new(cfg, mock);

        // Set web resolution to Auto (0x0) via update_video_settings
        let updated = reg
            .update_video_settings(VideoSettingsPatch {
                web_width: Some(0),
                web_height: Some(0),
                ..Default::default()
            })
            .unwrap();
        assert_eq!((updated.web_width, updated.web_height), (0, 0));
        assert_eq!(
            reg.resolve_web_dimensions(&updated),
            (main_w & !1, main_h & !1),
            "web Auto (0x0) must resolve to host main display dimensions"
        );

        // Standalone virtual display with (0, 0) also matches host main display dimensions!
        let vd = reg
            .create_standalone_virtual_display("AutoVD", 0, 0)
            .unwrap();
        assert_eq!((vd.width, vd.height), (main_w & !1, main_h & !1));
        reg.close_all();
    }

    #[test]
    fn windows_service_secure_desktop_and_sas_control_gating() {
        use clap::Parser;
        let mut cfg = AppConfig::try_parse_from([
            "idis",
            "--on-lock-web",
            "keep",
            "--on-lock-delay-secs",
            "0",
        ])
        .unwrap();
        cfg.config_file = Some("none".to_string());
        cfg.max_web_viewers = 2;
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        mock.secure_desktop_capture.store(true, Ordering::Release);
        mock.can_send_sas.store(true, Ordering::Release);
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));

        let sub = reg
            .subscribe_web_stream_with_identity(
                "10.0.0.9:51234".to_string(),
                None,
                Some("fp:testviewer".to_string()),
                Some("Chrome / macOS".to_string()),
                false,
            )
            .unwrap();
        let vid = sub.id;

        // Read-only viewer MUST NOT trigger SAS.
        assert!(!reg.send_host_sas(vid).unwrap());
        assert_eq!(mock.sas_sent_calls.load(Ordering::Acquire), 0);

        // Promote viewer to remote controller and lock the host screen (LockAction::Keep).
        assert!(reg.set_web_viewer_control(vid, true).unwrap());
        mock.screen_locked.store(true, Ordering::Release);
        reg.on_host_screen_lock_changed_with_grace(true, false);
        assert!(reg.is_host_screen_locked());
        assert!(
            !reg.is_host_lock_paused_web(),
            "LockAction::Keep must keep Web stream active on secure desktop"
        );
        assert!(
            reg.is_web_viewer_controller(vid),
            "LockAction::Keep must preserve remote controller lease for remote unlock"
        );

        // Authorized controller can trigger Ctrl+Alt+Del (SAS) on the lock screen.
        assert!(reg.send_host_sas(vid).unwrap());
        assert_eq!(mock.sas_sent_calls.load(Ordering::Acquire), 1);

        // Immediate repeat within 1.5s cooldown is rate-limited.
        assert!(!reg.send_host_sas(vid).unwrap());
        assert_eq!(mock.sas_sent_calls.load(Ordering::Acquire), 1);

        // Switching policy to Pause revokes controller and blocks SAS.
        reg.set_lock_action_web(LockAction::Pause);
        assert!(!reg.is_web_viewer_controller(vid));
        assert!(!reg.send_host_sas(vid).unwrap());

        drop(sub);
        reg.close_all();
    }

    #[test]
    fn pinned_trusted_web_controller_auto_grants_self_toggles_and_auto_locks_on_disconnect() {
        use clap::Parser;
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        cfg.max_web_viewers = 3;
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));

        let pinned_fp = "fp:aabb11223344556677889900";
        let other_fp = "fp:00998877665544332211bbaa";
        reg.trust_store()
            .trust_device(pinned_fp, pinned_fp, "Chrome / macOS", "Web Browser")
            .unwrap();
        reg.trust_store()
            .trust_device(other_fp, other_fp, "Safari / iOS", "Web Browser")
            .unwrap();
        assert!(reg.set_trusted_auto_web_control(pinned_fp, true).unwrap());
        assert!(reg.trust_store().is_auto_web_control(pinned_fp));

        // 1) Pinned trusted viewer automatically receives remote control on connect.
        let sub1 = reg
            .subscribe_web_stream_with_identity(
                "10.0.0.10:50001".to_string(),
                None,
                Some(pinned_fp.to_string()),
                Some("Chrome / macOS".to_string()),
                false,
            )
            .unwrap();
        let v1 = sub1.id;
        assert!(reg.is_web_viewer_controller(v1));
        assert!(reg.is_web_viewer_auto_control_pinned(v1));

        // 2) Pinned controller can toggle control OFF and back ON from the viewer page.
        reg.set_auto_lock_on_disconnect_secs(1);
        assert!(!reg.viewer_set_self_control(v1, false).unwrap());
        assert!(!reg.is_web_viewer_controller(v1));
        assert!(
            reg.pending_auto_lock_remaining().is_none(),
            "toggling control off while still connected must not arm disconnect auto-lock"
        );

        // Unpinned viewer MUST NOT be able to self-grant control.
        let sub2 = reg
            .subscribe_web_stream_with_identity(
                "10.0.0.11:50002".to_string(),
                None,
                Some(other_fp.to_string()),
                Some("Safari / iOS".to_string()),
                false,
            )
            .unwrap();
        let v2 = sub2.id;
        assert!(!reg.viewer_set_self_control(v2, true).unwrap());
        assert!(!reg.is_web_viewer_controller(v2));

        // Pinned viewer reclaims control from the viewer page.
        assert!(reg.viewer_set_self_control(v1, true).unwrap());
        assert!(reg.is_web_viewer_controller(v1));

        // 3) Disconnecting the active Web controller arms disconnect auto-lock even if a read-only viewer remains.
        drop(sub1);
        assert!(
            reg.pending_auto_lock_remaining().is_some(),
            "disconnecting active Web controller must arm auto-lock countdown"
        );

        // 4) Reconnecting the pinned controller before deadline cancels pending auto-lock & auto-grants control.
        let sub1_re = reg
            .subscribe_web_stream_with_identity(
                "10.0.0.10:50003".to_string(),
                None,
                Some(pinned_fp.to_string()),
                Some("Chrome / macOS".to_string()),
                false,
            )
            .unwrap();
        assert!(reg.is_web_viewer_controller(sub1_re.id));
        assert!(
            reg.pending_auto_lock_remaining().is_none(),
            "reconnecting pinned controller must cancel pending disconnect auto-lock"
        );

        // 5) Disconnect again and let the 1s delay elapse -> triggers lock_host_screen().
        drop(sub1_re);
        assert!(reg.pending_auto_lock_remaining().is_some());
        std::thread::sleep(Duration::from_millis(1050));
        assert!(reg.tick_auto_lock_on_disconnect());
        assert_eq!(mock.lock_host_screen_calls.load(Ordering::Acquire), 1);
        assert!(reg.pending_auto_lock_remaining().is_none());

        // 6) Unpinning disables auto-grant and self-toggle on future connections.
        assert!(reg.set_trusted_auto_web_control(pinned_fp, false).unwrap());
        let sub1_after = reg
            .subscribe_web_stream_with_identity(
                "10.0.0.10:50004".to_string(),
                None,
                Some(pinned_fp.to_string()),
                Some("Chrome / macOS".to_string()),
                false,
            )
            .unwrap();
        assert!(!reg.is_web_viewer_controller(sub1_after.id));
        assert!(!reg.is_web_viewer_auto_control_pinned(sub1_after.id));
        assert!(!reg.viewer_set_self_control(sub1_after.id, true).unwrap());

        drop(sub1_after);
        drop(sub2);
        reg.close_all();
    }

    #[test]
    fn rename_virtual_display_preset_trusted_device_and_reject_ipad_auto_control() {
        use clap::Parser;
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock));

        // 1) Standalone virtual display rename updates list + target screen descriptions.
        let vd = reg
            .create_standalone_virtual_display("初始虚拟屏", 1280, 720)
            .unwrap();
        let renamed_vd = reg
            .rename_standalone_virtual_display(vd.id, "工作参考屏")
            .unwrap();
        assert_eq!(renamed_vd.name, "工作参考屏");
        assert_eq!(
            reg.describe_target_screen(Some(&format!("vd:{}", vd.id))),
            "虚拟屏 · 工作参考屏"
        );
        assert!(reg
            .list_target_screens()
            .iter()
            .any(|s| s.id == format!("vd:{}", vd.id) && s.name == "工作参考屏"));
        assert!(reg.rename_standalone_virtual_display(vd.id, "   ").is_err());
        assert!(reg
            .rename_standalone_virtual_display(99999, "不存在")
            .is_err());

        // 2) Custom config preset rename updates active_preset & rejects collisions.
        reg.save_current_as_preset("会议模式").unwrap();
        let renamed_preset = reg.rename_preset("会议模式", "演示模式").unwrap();
        assert_eq!(renamed_preset.name, "演示模式");
        let (active, presets) = reg.list_presets();
        assert_eq!(active.as_deref(), Some("演示模式"));
        assert!(presets.iter().any(|p| p.name == "演示模式"));
        assert!(!presets.iter().any(|p| p.name == "会议模式"));
        assert!(reg.rename_preset("不存在的预设", "新名字").is_err());
        assert!(reg.rename_preset("演示模式", "   ").is_err());

        // 3) Trusted device rename keeps fingerprint intact; iPad rejects auto_web_control!
        let ipad_fp = "fp:11223344556677889900aabb";
        let web_fp = "fp:ffeeddccbbaa998877665544";
        reg.trust_device_and_save(ipad_fp, "u-ipad", "Old iPad", "iPad")
            .unwrap();
        reg.trust_device_and_save(web_fp, "", "Chrome / iOS", "Web Browser")
            .unwrap();

        let renamed_ipad = reg
            .rename_trusted_device_and_save(ipad_fp, "书房 iPad Pro")
            .unwrap()
            .expect("ipad trusted device must exist");
        assert_eq!(renamed_ipad.fingerprint, ipad_fp);
        assert_eq!(renamed_ipad.name, "书房 iPad Pro");
        assert!(reg.trust_store().is_trusted(Some(ipad_fp)));
        assert!(!renamed_ipad.is_web_browser());

        assert!(
            reg.set_trusted_auto_web_control(ipad_fp, true).is_err(),
            "iPad trusted devices must reject fixed Web remote controller pinning"
        );
        assert!(!reg.trust_store().is_auto_web_control(ipad_fp));

        let renamed_web = reg
            .rename_trusted_device_and_save(web_fp, "我的手机")
            .unwrap()
            .expect("web trusted device must exist");
        assert_eq!(renamed_web.name, "我的手机");
        assert!(renamed_web.is_web_browser());
        assert!(reg.set_trusted_auto_web_control(web_fp, true).unwrap());
        assert!(reg.trust_store().is_auto_web_control(web_fp));

        reg.close_all();
    }

    #[test]
    fn ipad_live_mirror_any_screen_and_vd_removal_fallback() {
        use crate::protocol::keyed_archive::ArchivedValue;
        use crate::protocol::messages::MessagePacket;
        use crate::transport::FrameWriter;
        use clap::Parser;
        use std::sync::atomic::AtomicUsize;

        struct TrackingWriter {
            closed: Arc<AtomicUsize>,
        }
        impl FrameWriter for TrackingWriter {
            fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
                Ok(())
            }
            fn close(&self) {
                self.closed.fetch_add(1, Ordering::Relaxed);
            }
        }

        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        cfg.auto_accept = true;
        cfg.allow_input = true;
        cfg.max_extended_screens = 4;
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        mock.manual_frame_mode.store(true, Ordering::Release);
        mock.additional_displays
            .lock()
            .unwrap()
            .push((42, "外接 4K 显示器".to_string(), 1440, 0, 1920, 1080));
        mock.mock_display_bounds
            .lock()
            .unwrap()
            .insert(42, (1440, 0, 1920, 1080));

        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
        let vd = reg
            .create_standalone_virtual_display("演示虚拟屏", 1280, 720)
            .unwrap();
        let vd_id = format!("vd:{}", vd.id);

        let closed_count = Arc::new(AtomicUsize::new(0));
        let dw: Arc<dyn FrameWriter> = Arc::new(TrackingWriter {
            closed: closed_count.clone(),
        });
        let tel_w: Arc<dyn FrameWriter> = Arc::new(TrackingWriter {
            closed: Arc::new(AtomicUsize::new(0)),
        });
        let make_hs = || {
            let mut hs = std::collections::BTreeMap::new();
            hs.insert("uid".into(), ArchivedValue::String("u-mirror-1".into()));
            hs.insert("name".into(), ArchivedValue::String("Studio iPad".into()));
            hs.insert("model".into(), ArchivedValue::String("iPad14,5".into()));
            hs.insert("screenWidth".into(), ArchivedValue::Int(1024));
            hs.insert("screenHeight".into(), ArchivedValue::Int(768));
            hs.insert("clientDataProtocolVersionKey".into(), ArchivedValue::String("5".into()));
            MessagePacket::new_send("Handshake", ArchivedValue::Dict(hs))
                .encode()
                .unwrap()
        };

        let key = "10.9.9.1";
        let sid = reg.register_telemetry(key.into(), tel_w, 5027, false).unwrap();
        reg.handle_telemetry_bytes_for_session(key, Some(sid), &make_hs())
            .unwrap();
        let (_attach_sid, orig_data_gen) = reg.attach_data_channel(key, dw).unwrap();

        let screens = reg.list_target_screens();
        assert!(screens.iter().any(|s| s.id == "main"));
        assert!(screens.iter().any(|s| s.id == "display:42"));
        assert!(screens.iter().any(|s| s.id == vd_id));
        let self_fp = reg
            .list_sessions()
            .into_iter()
            .find(|s| s.key == key)
            .and_then(|s| s.fingerprint)
            .expect("ipad fingerprint");
        assert!(
            reg.set_ipad_session_target_screen(key, Some(&format!("ipad:{self_fp}")))
                .is_err(),
            "iPad must reject mirroring itself by fingerprint"
        );
        assert!(
            reg.set_ipad_session_target_screen(key, Some("ipad:Studio iPad"))
                .is_err(),
            "iPad must reject mirroring itself by name"
        );
        assert!(
            reg.set_ipad_session_target_screen(key, Some(&format!("ipad:{key}")))
                .is_err(),
            "iPad must reject mirroring itself by session key"
        );

        // Live-switch iPad to main, external physical display:42, standalone vd:<id>, and back to extend
        // without closing the live TCP/USB data socket OR breaking transport `data_generation`.
        for (target, expected_mode, expected_did) in [
            ("main", crate::config::CaptureMode::Mirror, 1u32),
            ("display:42", crate::config::CaptureMode::Mirror, 42u32),
            (vd_id.as_str(), crate::config::CaptureMode::Mirror, vd.display_id),
            ("extend", crate::config::CaptureMode::Extend, 0u32),
        ] {
            let applied = reg
                .set_ipad_session_target_screen(key, Some(target))
                .unwrap();
            assert_eq!(applied.as_deref(), Some(target));
            assert_eq!(
                closed_count.load(Ordering::Relaxed),
                0,
                "live screen switch to {target} must NOT close iPad data socket"
            );
            assert_eq!(
                mock.recorded_capture_modes.lock().unwrap().last().copied(),
                Some(expected_mode)
            );
            assert_eq!(
                mock.recorded_capture_display_ids
                    .lock()
                    .unwrap()
                    .last()
                    .copied(),
                Some(expected_did)
            );
        }
        // Transport `data_generation` must stay intact after live screen switches so Wi-Fi input works.
        let touch_bytes = {
            let mut touch_fields = std::collections::BTreeMap::new();
            touch_fields.insert("_phase".to_string(), ArchivedValue::Int(0));
            touch_fields.insert("_tapCount".to_string(), ArchivedValue::Int(1));
            touch_fields.insert("_location.x".to_string(), ArchivedValue::Real(512.0));
            touch_fields.insert("_location.y".to_string(), ArchivedValue::Real(384.0));
            let touch = ArchivedValue::Object {
                class_name: "MSMTouch".to_string(),
                classes: vec!["MSMTouch".to_string(), "NSObject".to_string()],
                fields: touch_fields,
            };
            let mut ev_fields = std::collections::BTreeMap::new();
            ev_fields.insert("_subtype".to_string(), ArchivedValue::Int(0));
            ev_fields.insert("_allTouches".to_string(), ArchivedValue::Set(vec![touch]));
            crate::protocol::keyed_archive::archive(&ArchivedValue::Object {
                class_name: "MSMTouchEvent".to_string(),
                classes: vec![
                    "MSMTouchEvent".to_string(),
                    "MSMEvent".to_string(),
                    "NSObject".to_string(),
                ],
                fields: ev_fields,
            })
            .unwrap()
        };
        reg.handle_data_bytes_for_session(key, Some(sid), Some(orig_data_gen), &touch_bytes)
            .unwrap();
        assert!(
            !mock.recorded_inputs.lock().unwrap().is_empty(),
            "Wi-Fi input under original transport data_generation must keep working after live mirror switch"
        );

        // Connect iPad B; iPad A mirrors iPad B -> list_sessions() MUST NOT self-deadlock!
        // Disconnecting iPad B must automatically reset iPad A's target_screen to None.
        let key_b = "10.9.9.2";
        let tel_b: Arc<dyn FrameWriter> = Arc::new(TrackingWriter {
            closed: Arc::new(AtomicUsize::new(0)),
        });
        let dw_b: Arc<dyn FrameWriter> = Arc::new(TrackingWriter {
            closed: Arc::new(AtomicUsize::new(0)),
        });
        let make_hs_b = || {
            let mut hs = std::collections::BTreeMap::new();
            hs.insert("uid".into(), ArchivedValue::String("u-mirror-2".into()));
            hs.insert("name".into(), ArchivedValue::String("Second iPad".into()));
            hs.insert("model".into(), ArchivedValue::String("iPad13,1".into()));
            hs.insert("screenWidth".into(), ArchivedValue::Int(1024));
            hs.insert("screenHeight".into(), ArchivedValue::Int(768));
            hs.insert("clientDataProtocolVersionKey".into(), ArchivedValue::String("5".into()));
            MessagePacket::new_send("Handshake", ArchivedValue::Dict(hs))
                .encode()
                .unwrap()
        };
        let sid_b = reg.register_telemetry(key_b.into(), tel_b, 5027, false).unwrap();
        reg.handle_telemetry_bytes_for_session(key_b, Some(sid_b), &make_hs_b())
            .unwrap();
        reg.attach_data_channel(key_b, dw_b).unwrap();
        let fp_b = reg
            .list_sessions()
            .into_iter()
            .find(|s| s.key == key_b)
            .and_then(|s| s.fingerprint)
            .expect("ipad B fingerprint");
        reg.set_ipad_session_target_screen(key, Some(&format!("ipad:{fp_b}")))
            .unwrap();
        let snap_a = reg
            .list_sessions()
            .into_iter()
            .find(|s| s.key == key)
            .expect("list_sessions must not deadlock when iPad A mirrors iPad B");
        assert_eq!(snap_a.screen_label, "iPad · Second iPad");
        // Cycle guard: iPad B MUST NOT be allowed to mirror iPad A while A mirrors B!
        assert!(
            reg.set_ipad_session_target_screen(key_b, Some(&format!("ipad:{self_fp}")))
                .is_err(),
            "mirroring an iPad that is itself mirroring another screen must be rejected"
        );
        // Switching iPad B to main (tearing down B's virtual display) must cleanly reset iPad A to default.
        reg.set_ipad_session_target_screen(key_b, Some("main"))
            .unwrap();
        let snap_a_reset = reg
            .list_sessions()
            .into_iter()
            .find(|s| s.key == key)
            .expect("iPad A stays connected after iPad B switches off extend");
        assert_eq!(snap_a_reset.target_screen, None);
        // Re-mirror B (after restoring B to extend) and verify disconnect also resets A.
        reg.set_ipad_session_target_screen(key_b, Some("extend"))
            .unwrap();
        reg.set_ipad_session_target_screen(key, Some(&format!("ipad:{fp_b}")))
            .unwrap();
        reg.close_session(key_b);
        let snap_a_after = reg
            .list_sessions()
            .into_iter()
            .find(|s| s.key == key)
            .expect("iPad A stays connected after iPad B disconnects");
        assert_eq!(snap_a_after.target_screen, None);

        // Failed live switch must roll back AND re-attach previous capture (not leave iPad frozen).
        mock.fail_next_start_capture.store(true, Ordering::Release);
        assert!(reg.set_ipad_session_target_screen(key, Some("main")).is_err());
        let snap_after_fail = reg
            .list_sessions()
            .into_iter()
            .find(|s| s.key == key)
            .expect("session stays alive after failed switch rollback");
        assert_eq!(snap_after_fail.target_screen, None);
        assert!(
            snap_after_fail.streaming,
            "failed live switch rollback must restore previous active capture instead of freezing"
        );

        // Mirroring a standalone virtual display automatically resets to default when that VD is removed.
        reg.set_ipad_session_target_screen(key, Some(&vd_id))
            .unwrap();
        assert!(reg.remove_standalone_virtual_display(vd.id));
        let snap = reg
            .list_sessions()
            .into_iter()
            .find(|s| s.key == key)
            .expect("session remains alive");
        assert_eq!(snap.target_screen, None);

        reg.close_all();
    }

    #[test]
    fn continuous_screenshot_on_change_dedup_stop_conditions_and_gesture_toggle() {
        use crate::user_config::{AutoScreenshotConfig, AutoScreenshotMode, UserConfigFile};
        use clap::Parser;

        // 1) Legacy `gestures.screenshot_dir` automatically migrates to top-level `screenshot_dir`
        //    and clears the legacy field (no zombie resurrection); hostile paths are rejected.
        let legacy_abs = if cfg!(windows) {
            "C:/legacy-shots"
        } else {
            "/tmp/legacy-shots"
        };
        let migrated = UserConfigFile::from_yaml_str(&format!(
            "gestures:\n  enabled: true\n  screenshot_dir: {legacy_abs}\n"
        ))
        .unwrap();
        assert_eq!(migrated.screenshot_dir, legacy_abs);
        assert!(migrated.gestures.screenshot_dir.is_empty());
        assert!(crate::user_config::normalize_screenshot_dir("-f").is_err());
        assert!(crate::user_config::normalize_screenshot_dir("http://evil.invalid/shot").is_err());
        assert!(crate::user_config::normalize_screenshot_dir("/tmp/../etc").is_err());
        assert!(crate::user_config::normalize_screenshot_dir("C:/tmp/../etc").is_err());
        assert!(crate::user_config::normalize_screenshot_dir("~/../etc").is_err());
        assert!(crate::user_config::normalize_screenshot_dir(r"\\attacker\share").is_err());
        assert!(crate::user_config::normalize_screenshot_dir("//attacker/share").is_err());
        assert!(crate::user_config::normalize_screenshot_dir(r"\/attacker\share").is_err());
        assert!(crate::user_config::normalize_screenshot_dir(r"/\attacker/share").is_err());
        assert!(crate::user_config::normalize_screenshot_dir("~/C:foo").is_err());
        assert!(crate::user_config::normalize_screenshot_dir("~//etc").is_err());
        assert_eq!(
            crate::user_config::normalize_screenshot_dir("~/Pictures/idis").unwrap(),
            "~/Pictures/idis"
        );

        let tmp_dir = std::env::temp_dir().join(format!(
            "idis_auto_shot_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        cfg.auto_accept = true;
        cfg.allow_input = true;
        cfg.max_extended_screens = 4;
        cfg.screenshot_dir = Some(tmp_dir.to_string_lossy().to_string());
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));

        assert_eq!(reg.screenshot_dir(), tmp_dir.to_string_lossy());
        let vd = reg
            .create_standalone_virtual_display("截屏目标虚拟屏", 1024, 768)
            .unwrap();
        let vd_id = format!("vd:{}", vd.id);

        // 2) On-change mode captures initial PNG, skips static screen, captures again when pixels change,
        //    and stops immediately when the target virtual display is destroyed.
        let st = reg
            .start_auto_screenshot(AutoScreenshotConfig {
                screen_id: vd_id.clone(),
                mode: AutoScreenshotMode::OnChange,
                interval_secs: 1,
                min_change_percent: 0,
                duration_secs: 60,
                max_count: 0,
                stop_on_lock: true,
                stop_on_screen_gone: true,
            })
            .unwrap();
        assert!(st.running);

        let wait_until = |cond: &dyn Fn() -> bool, max_ms: u64| -> bool {
            let start = std::time::Instant::now();
            while start.elapsed() < Duration::from_millis(max_ms) {
                if cond() {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
            cond()
        };

        assert!(
            wait_until(&|| reg.auto_screenshot_status().captured_count >= 1, 2500),
            "initial PNG should be captured promptly"
        );
        let first_path = reg
            .auto_screenshot_status()
            .last_saved_path
            .expect("first saved path");
        assert!(std::path::Path::new(&first_path).exists());
        let first_fname = std::path::Path::new(&first_path)
            .file_name()
            .unwrap()
            .to_string_lossy();
        assert!(
            first_fname.starts_with("auto_")
                && first_fname.ends_with(".png")
                && first_fname.contains("_20")
                && first_fname.len() >= "auto_x_YYYY-MM-DD_HH-MM-SS-mmm.png".len(),
            "continuous screenshot filename must contain full date+time timestamp: {first_fname}"
        );

        // Keep screenshot_version constant for >1.2s -> must skip static frame without saving duplicates.
        assert!(
            wait_until(
                &|| reg.auto_screenshot_status().skipped_unchanged >= 1,
                2500
            ),
            "unchanged screen must increment skipped_unchanged"
        );
        assert_eq!(
            reg.auto_screenshot_status().captured_count,
            1,
            "unchanged screen must NOT save duplicate PNGs"
        );

        // Mutate screen content -> next interval captures a second distinct PNG.
        mock.screenshot_version.fetch_add(1, Ordering::Release);
        assert!(
            wait_until(&|| reg.auto_screenshot_status().captured_count >= 2, 2500),
            "changed screen must capture a new PNG"
        );
        let second_path = reg
            .auto_screenshot_status()
            .last_saved_path
            .expect("second saved path");
        assert_ne!(first_path, second_path);
        assert!(std::path::Path::new(&second_path).exists());

        // Destroy target virtual display -> must auto-stop with target_screen_removed.
        assert!(reg.remove_standalone_virtual_display(vd.id));
        assert!(
            wait_until(&|| !reg.auto_screenshot_status().running, 2500),
            "auto screenshot must stop when target virtual display is removed"
        );
        assert_eq!(
            reg.auto_screenshot_status().stop_reason.as_deref(),
            Some("target_screen_removed")
        );

        // 3) max_count stop condition.
        reg.start_auto_screenshot(AutoScreenshotConfig {
            screen_id: "main".to_string(),
            mode: AutoScreenshotMode::Interval,
            interval_secs: 1,
            min_change_percent: 0,
            duration_secs: 0,
            max_count: 1,
            stop_on_lock: true,
            stop_on_screen_gone: true,
        })
        .unwrap();
        assert!(wait_until(&|| !reg.auto_screenshot_status().running, 2500));
        let st_max = reg.auto_screenshot_status();
        assert_eq!(st_max.captured_count, 1);
        assert_eq!(st_max.stop_reason.as_deref(), Some("max_count_reached"));

        // 4) Host screen lock stop condition.
        reg.start_auto_screenshot(AutoScreenshotConfig {
            screen_id: "main".to_string(),
            mode: AutoScreenshotMode::OnChange,
            interval_secs: 10,
            min_change_percent: 0,
            duration_secs: 0,
            max_count: 0,
            stop_on_lock: true,
            stop_on_screen_gone: true,
        })
        .unwrap();
        assert!(wait_until(&|| reg.auto_screenshot_status().captured_count >= 1, 2500));
        mock.screen_locked.store(true, Ordering::Release);
        reg.on_host_screen_lock_changed(true);
        assert!(wait_until(&|| !reg.auto_screenshot_status().running, 2500));
        assert_eq!(
            reg.auto_screenshot_status().stop_reason.as_deref(),
            Some("host_screen_locked")
        );
        mock.screen_locked.store(false, Ordering::Release);
        reg.on_host_screen_lock_changed(false);

        // 5) iPad edge gesture toggle respects `prefer_ipad_screen` (default true) vs configured screen.
        let vd_gesture = reg
            .create_standalone_virtual_display("手势目标虚拟屏", 1024, 768)
            .unwrap();
        let vd_gesture_id = format!("vd:{}", vd_gesture.id);
        // Saved continuous-screenshot config is currently `"main"`; with `prefer_ipad_screen = true`,
        // gesture toggle targets the passed iPad screen (`vd_gesture_id`).
        let (started, desc1) = reg.toggle_auto_screenshot(&vd_gesture_id, true).unwrap();
        assert!(started, "gesture toggle should start continuous screenshot: {desc1}");
        assert!(reg.auto_screenshot_status().running);
        assert_eq!(reg.auto_screenshot_status().screen_id, vd_gesture_id);
        let (still_running, desc2) = reg.toggle_auto_screenshot(&vd_gesture_id, true).unwrap();
        assert!(!still_running, "second gesture toggle should stop it: {desc2}");
        assert!(!reg.auto_screenshot_status().running);
        assert_eq!(
            reg.auto_screenshot_status().stop_reason.as_deref(),
            Some("gesture_toggle")
        );

        // Reset saved target back to `"main"` and verify `prefer_ipad_screen = false` keeps `"main"`.
        reg.start_auto_screenshot(AutoScreenshotConfig {
            screen_id: "main".to_string(),
            mode: AutoScreenshotMode::OnChange,
            interval_secs: 10,
            min_change_percent: 0,
            duration_secs: 0,
            max_count: 0,
            stop_on_lock: true,
            stop_on_screen_gone: true,
        })
        .unwrap();
        reg.stop_auto_screenshot("manual");
        let (started_cfg, _) = reg.toggle_auto_screenshot(&vd_gesture_id, false).unwrap();
        assert!(started_cfg);
        assert_eq!(
            reg.auto_screenshot_status().screen_id,
            "main",
            "prefer_ipad_screen=false must preserve the continuous screenshot card's configured screen"
        );
        let _ = reg.toggle_auto_screenshot(&vd_gesture_id, false).unwrap();

        // Legacy YAML without `use_ipad_screen` must default to `true`.
        let legacy_gesture = UserConfigFile::from_yaml_str(
            "gestures:\n  enabled: true\n  left_top_swipe_right:\n    kind: toggle_auto_screenshot\n",
        )
        .unwrap();
        assert_eq!(
            legacy_gesture.gestures.left_top_swipe_right,
            crate::user_config::GestureAction::ToggleAutoScreenshot { use_ipad_screen: true }
        );
        let explicit_false_gesture = UserConfigFile::from_yaml_str(
            "gestures:\n  enabled: true\n  left_top_swipe_right:\n    kind: toggle_auto_screenshot\n    use_ipad_screen: false\n",
        )
        .unwrap();
        assert_eq!(
            explicit_false_gesture.gestures.left_top_swipe_right,
            crate::user_config::GestureAction::ToggleAutoScreenshot { use_ipad_screen: false }
        );

        reg.close_all();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn screen_target_roundtrip_and_ipad_aliases_are_canonical_lowercase() {
        assert_eq!(ScreenTarget::parse(""), None);
        assert_eq!(ScreenTarget::parse("default"), None);
        assert_eq!(ScreenTarget::parse("AUTO"), None);
        assert_eq!(ScreenTarget::parse("MAIN"), Some(ScreenTarget::Main));
        assert_eq!(
            ScreenTarget::parse("web:independent"),
            Some(ScreenTarget::Independent)
        );
        assert_eq!(
            ScreenTarget::parse("virtual:42"),
            Some(ScreenTarget::VirtualDisplay(42))
        );
        assert_eq!(ScreenTarget::parse("vd:0"), None);
        assert_eq!(
            ScreenTarget::parse("display:3"),
            Some(ScreenTarget::Display(3))
        );
        let win = ScreenTarget::parse("window:777").unwrap();
        assert_eq!(win, ScreenTarget::Window(777));
        assert!(win.is_window());
        assert_eq!(win.to_string(), "window:777");
        assert_eq!(ScreenTarget::parse("window:0"), None);

        let ipad = ScreenTarget::parse("ipad:My-iPad-PRO").unwrap();
        assert_eq!(ipad, ScreenTarget::Ipad("my-ipad-pro".to_string()));
        assert_eq!(ipad.to_string(), "ipad:my-ipad-pro");

        let aliases = ClientSession::build_ipad_aliases(
            "USB:12",
            Some("FP:ABCD"),
            Some("  My iPad  "),
        );
        assert_eq!(
            aliases,
            vec![
                "ipad:usb:12".to_string(),
                "ipad:fp:abcd".to_string(),
                "ipad:my ipad".to_string(),
            ]
        );
        let dedup = ClientSession::build_ipad_aliases("My iPad", None, Some("my ipad"));
        assert_eq!(dedup, vec!["ipad:my ipad".to_string()]);
    }

    #[test]
    fn standalone_virtual_display_toggle_preserves_serial_and_persists_across_restart() {
        use clap::Parser;

        let dir = std::env::temp_dir().join(format!(
            "idis_vd_toggle_persist_{}_{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let yaml_path = dir.join("idis.yaml");

        let make_cfg = || {
            let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
            cfg.config_file = Some(yaml_path.to_string_lossy().to_string());
            cfg
        };

        // 1) Create active VD -> verify persisted in YAML and live in mock backend
        let mock1 = Arc::new(crate::platform::mock::MockBackend::new());
        let reg1 = SessionRegistry::new(make_cfg(), mock1.clone());
        let vd = reg1
            .create_standalone_virtual_display("工作隐藏屏", 1280, 720)
            .unwrap();
        assert!(vd.active);
        assert!(vd.display_id > 0);
        assert!(vd.serial_num != 0);
        assert!(reg1.has_standalone_virtual_displays());
        assert!(reg1
            .list_target_screens()
            .iter()
            .any(|s| s.id == format!("vd:{}", vd.id)));

        // 2) Deactivate -> OS display torn down, entry & serial_num preserved, idle standby unblocked
        let deactivated = reg1
            .set_standalone_virtual_display_active(vd.id, false)
            .unwrap();
        assert!(!deactivated.active);
        assert_eq!(deactivated.display_id, 0);
        assert_eq!(deactivated.serial_num, vd.serial_num);
        assert!(!reg1.has_standalone_virtual_displays());
        assert!(!reg1.has_any_sessions_or_viewers());
        assert!(mock1.live_virtual_display_ids().is_empty());
        assert!(!reg1
            .list_target_screens()
            .iter()
            .any(|s| s.id == format!("vd:{}", vd.id)));
        assert!(
            reg1.resolve_browse_screen(&format!("vd:{}", vd.id))
                .is_err(),
            "inactive virtual display must not be streamable until activated"
        );

        // Rename while inactive must succeed and persist
        let renamed = reg1
            .rename_standalone_virtual_display(vd.id, "文档副屏")
            .unwrap();
        assert_eq!(renamed.name, "文档副屏");
        assert!(!renamed.active);

        // 3) Re-activate -> must reuse the EXACT same serial_num and dimensions
        let reactivated = reg1
            .set_standalone_virtual_display_active(vd.id, true)
            .unwrap();
        assert!(reactivated.active);
        assert!(reactivated.display_id > 0);
        assert_eq!(reactivated.serial_num, vd.serial_num);
        assert!(reg1.has_standalone_virtual_displays());
        assert!(reg1
            .list_target_screens()
            .iter()
            .any(|s| s.id == format!("vd:{}", vd.id)));
        {
            let creations = mock1.recorded_virtual_display_creations.lock().unwrap();
            assert_eq!(creations.len(), 2);
            assert_eq!(creations[0].1, 1280);
            assert_eq!(creations[0].2, 720);
            assert_eq!(creations[1].1, 1280);
            assert_eq!(creations[1].2, 720);
            assert_eq!(
                creations[0].3, creations[1].3,
                "re-activating virtual display must pass the exact same EDID serial_num"
            );
        }

        // Also create an inactive standby VD to verify mixed active/inactive persistence
        let standby = reg1
            .create_standalone_virtual_display_with_active("待机屏", 800, 600, false)
            .unwrap();
        assert!(!standby.active);
        assert_eq!(standby.display_id, 0);

        // 4) Shutdown process -> OS handles stopped, YAML keeps saved profiles & active state
        reg1.close_all();
        assert!(mock1.live_virtual_display_ids().is_empty());

        // 5) Restart with fresh SessionRegistry -> active VD auto-restored with exact same serial_num
        let mock2 = Arc::new(crate::platform::mock::MockBackend::new());
        let reg2 = SessionRegistry::new(make_cfg(), mock2.clone());
        let restored = reg2.list_standalone_virtual_displays();
        assert_eq!(restored.len(), 2);
        let r1 = restored.iter().find(|v| v.id == vd.id).unwrap();
        assert_eq!(r1.name, "文档副屏");
        assert_eq!(r1.width, 1280);
        assert_eq!(r1.height, 720);
        assert_eq!(r1.serial_num, vd.serial_num);
        assert!(r1.active);
        assert!(r1.display_id > 0);
        let r2 = restored.iter().find(|v| v.id == standby.id).unwrap();
        assert_eq!(r2.name, "待机屏");
        assert!(!r2.active);
        assert_eq!(r2.display_id, 0);
        {
            let creations = mock2.recorded_virtual_display_creations.lock().unwrap();
            assert_eq!(creations.len(), 1);
            assert_eq!(creations[0].3, vd.serial_num);
        }

        // 6) Remove permanently updates YAML
        assert!(reg2.remove_standalone_virtual_display(vd.id));
        assert!(reg2.remove_standalone_virtual_display(standby.id));
        reg2.close_all();
        let loaded = crate::user_config::load_yaml_file(&yaml_path).unwrap();
        assert!(loaded.virtual_displays.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reap_timed_out_never_kills_wifi_session_during_live_screen_switch() {
        use clap::Parser;
        struct DummyWriter(Arc<AtomicBool>);
        impl crate::transport::FrameWriter for DummyWriter {
            fn send_frame(&self, _data: &[u8]) -> anyhow::Result<()> {
                Ok(())
            }
            fn close(&self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let cfg = AppConfig::try_parse_from(["idis", "--auto-accept", "--config", "none"]).unwrap();
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        mock.additional_displays.lock().unwrap().push((
            2,
            "外接显示器 1".to_string(),
            -2560,
            -540,
            2560,
            1440,
        ));
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
        let key = "192.0.2.88";
        let tel_w: SharedFrameWriter = Arc::new(DummyWriter(Arc::new(AtomicBool::new(false))));
        let data_w: SharedFrameWriter = Arc::new(DummyWriter(Arc::new(AtomicBool::new(false))));

        let sid = reg
            .register_telemetry(key.to_string(), tel_w, 62504, false)
            .unwrap();
        let make_hs_pkt = |uid: &str, name: &str| {
            let mut d = std::collections::BTreeMap::new();
            d.insert("uid".to_string(), crate::protocol::keyed_archive::ArchivedValue::String(uid.into()));
            d.insert("name".to_string(), crate::protocol::keyed_archive::ArchivedValue::String(name.into()));
            d.insert("screenWidth".to_string(), crate::protocol::keyed_archive::ArchivedValue::Int(2048));
            d.insert("screenHeight".to_string(), crate::protocol::keyed_archive::ArchivedValue::Int(1536));
            d.insert("clientDataProtocolVersionKey".to_string(), crate::protocol::keyed_archive::ArchivedValue::String("5".into()));
            crate::protocol::messages::MessagePacket::new_send(
                "Handshake",
                crate::protocol::keyed_archive::ArchivedValue::Dict(d),
            )
            .encode()
            .unwrap()
        };
        reg.handle_telemetry_bytes_for_session(key, Some(sid), &make_hs_pkt("TEST-UID-DISP2", "Test iPad"))
            .unwrap();
        reg.attach_data_channel_checked(key, Some(sid), data_w).unwrap();
        assert_eq!(reg.active_session_count(), 1);

        // Simulate a Wi-Fi session that has been connected for >15s (`authorized_at` 60s ago).
        {
            let mut map = reg.sessions.lock().unwrap();
            let sess = map.get_mut(key).unwrap();
            sess.authorized_at = Some(Instant::now() - Duration::from_secs(60));
            sess.last_activity = Instant::now();
        }

        // 1) Even while `capture` is temporarily `None` (mid-`start_capture` during screen switch),
        //    `data_writer` is still `Some(...)`, so `reap_timed_out_with_limit` MUST NOT reap it!
        let saved_cap = {
            let mut map = reg.sessions.lock().unwrap();
            map.get_mut(key).unwrap().capture.take()
        };
        assert_eq!(
            reg.reap_timed_out_with_limit(Duration::from_secs(20)),
            0,
            "reaper must not kill a live Wi-Fi session whose data_writer is still attached during start_capture"
        );
        assert_eq!(reg.active_session_count(), 1);
        {
            let mut map = reg.sessions.lock().unwrap();
            map.get_mut(key).unwrap().capture = saved_cap;
        }

        // 2) Live screen switch to external monitor `display:2` while concurrent reaper ticks run
        //    must succeed without false IDIS-3102 disconnects.
        let stop_reaper = Arc::new(AtomicBool::new(false));
        let reg_r = reg.clone();
        let stop_r = stop_reaper.clone();
        let reaper_t = thread::spawn(move || {
            while !stop_r.load(Ordering::Relaxed) {
                reg_r.reap_timed_out_with_limit(Duration::from_secs(20));
                thread::sleep(Duration::from_millis(2));
            }
        });
        let updated = reg
            .set_ipad_session_target_screen(key, Some("display:2"))
            .expect("switching >15s-old Wi-Fi iPad to external display:2 must succeed");
        stop_reaper.store(true, Ordering::Relaxed);
        reaper_t.join().unwrap();
        assert_eq!(updated.as_deref(), Some("display:2"));
        assert_eq!(reg.active_session_count(), 1);

        // 3) Genuine half-connected Wi-Fi session (`data_writer == None`, `capture == None`,
        //    `authorized_at` >15s ago) MUST still be reaped cleanly!
        let key2 = "192.0.2.89";
        let tel_w2: SharedFrameWriter = Arc::new(DummyWriter(Arc::new(AtomicBool::new(false))));
        let sid2 = reg
            .register_telemetry(key2.to_string(), tel_w2, 62504, false)
            .unwrap();
        reg.handle_telemetry_bytes_for_session(
            key2,
            Some(sid2),
            &make_hs_pkt("TEST-UID-HALFOPEN", "HalfOpen iPad"),
        )
        .unwrap();
        {
            let mut map = reg.sessions.lock().unwrap();
            let sess2 = map.get_mut(key2).unwrap();
            sess2.authorized_at = Some(Instant::now() - Duration::from_secs(20));
            sess2.last_activity = Instant::now();
        }
        assert_eq!(
            reg.reap_timed_out_with_limit(Duration::from_secs(20)),
            1,
            "genuinely half-connected Wi-Fi session without data_writer must still be reaped after 15s"
        );
        assert_eq!(reg.active_session_count(), 1);

        reg.close_all();
    }

    #[test]
    fn continuous_screenshot_prevents_idle_exit_and_refreshes_idle_window_on_finish() {
        use clap::Parser;
        let dir = std::env::temp_dir().join(format!(
            "idis-autoshot-idle-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        cfg.screenshot_dir = Some(dir.to_string_lossy().into_owned());
        let backend = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, backend));

        // 1) Before starting: 0 sessions/viewers/VDs/auto_screenshot -> idle_duration() is Some
        assert!(!reg.has_any_sessions_or_viewers());
        assert!(reg.idle_duration().is_some());

        // 2) Start continuous screenshot targeting primary display with no connected clients
        let auto_cfg = crate::user_config::AutoScreenshotConfig {
            screen_id: "main".to_string(),
            mode: crate::user_config::AutoScreenshotMode::Interval,
            interval_secs: 60,
            min_change_percent: 2,
            duration_secs: 0,
            max_count: 10,
            stop_on_lock: true,
            stop_on_screen_gone: true,
        };
        let st = reg.start_auto_screenshot(auto_cfg).unwrap();
        assert!(st.running);
        assert!(
            reg.has_any_sessions_or_viewers(),
            "running continuous screenshot must keep process active"
        );
        assert!(
            reg.idle_duration().is_none(),
            "idle_duration() must be None while continuous screenshot is running"
        );

        // Backdate last_global_activity to simulate a long-running continuous screenshot task
        *reg.last_global_activity.lock().unwrap() = Instant::now() - Duration::from_secs(600);
        assert!(reg.idle_duration().is_none());

        // 3) Stop continuous screenshot -> returns to idle with a fresh idle countdown (< 5s)
        let st_stopped = reg.stop_auto_screenshot("test_stop");
        assert!(!st_stopped.running);
        assert!(!reg.has_any_sessions_or_viewers());
        let idle_after_stop = reg
            .idle_duration()
            .expect("idle_duration() must resume once continuous screenshot stops");
        assert!(
            idle_after_stop < Duration::from_secs(5),
            "stopping continuous screenshot must refresh idle window, got {idle_after_stop:?}"
        );

        // 4) Auto-completion (`max_count: 1`) must also refresh idle_duration() and wake lifecycle
        let one_shot_cfg = crate::user_config::AutoScreenshotConfig {
            screen_id: "main".to_string(),
            mode: crate::user_config::AutoScreenshotMode::Interval,
            interval_secs: 1,
            min_change_percent: 2,
            duration_secs: 0,
            max_count: 1,
            stop_on_lock: false,
            stop_on_screen_gone: true,
        };
        reg.start_auto_screenshot(one_shot_cfg).unwrap();
        // Backdate right after start so only the worker's auto-finish refreshes the timestamp
        *reg.last_global_activity.lock().unwrap() = Instant::now() - Duration::from_secs(600);
        let deadline = Instant::now() + Duration::from_secs(5);
        while reg.is_auto_screenshot_running() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            !reg.is_auto_screenshot_running(),
            "one-shot continuous screenshot must auto-finish"
        );
        assert!(!reg.has_any_sessions_or_viewers());
        let idle_after_auto_finish = reg
            .idle_duration()
            .expect("idle_duration() must resume after auto-finish");
        assert!(
            idle_after_auto_finish < Duration::from_secs(5),
            "auto-finish must refresh idle window rather than triggering immediate idle exit, got {idle_after_auto_finish:?}"
        );

        reg.close_all();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn viewer_cursor_mode_hides_server_cursor_for_sole_controller_and_restores_on_multi_viewer_or_revoke() {
        use clap::Parser;
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        cfg.max_web_viewers = 4;
        cfg.web_screen_mode = Some(crate::config::WebScreenMode::Main);
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));

        let sub1 = reg
            .subscribe_web_stream_with_identity(
                "10.0.0.10:51001".to_string(),
                None,
                Some("fp:ctrlcursor1".to_string()),
                Some("Chrome".to_string()),
                false,
            )
            .unwrap();
        let vid1 = sub1.id;

        let last_show_cursor = || {
            mock.recorded_show_cursor
                .lock()
                .unwrap()
                .last()
                .copied()
                .unwrap_or(true)
        };

        // Default: Web secondary screen defaults to client-side cursor (capture starts with
        // show_cursor=false and no redundant set_show_cursor call is needed)
        assert!(reg.is_web_client_cursor());
        assert!(reg.is_web_viewer_client_cursor_enabled(vid1));
        assert!(mock.recorded_show_cursor.lock().unwrap().is_empty());

        // Grant controller & switch Viewer preference to server cursor -> server cursor is shown
        assert!(reg.set_web_viewer_control(vid1, true).unwrap());
        reg.set_web_viewer_prefer_client_cursor(vid1, false);
        assert!(
            last_show_cursor(),
            "sole active controller requesting server cursor must show host-composited cursor even when web_client_cursor=true"
        );
        assert!(!reg.is_web_viewer_client_cursor_enabled(vid1));

        // Switch global web_client_cursor=false, then sole controller requests client cursor -> hides host cursor
        reg.set_web_client_cursor(false);
        reg.set_web_viewer_prefer_client_cursor(vid1, true);
        assert!(
            !last_show_cursor(),
            "sole active controller requesting client cursor must hide host-composited cursor"
        );
        assert!(reg.is_web_viewer_client_cursor_enabled(vid1));

        // Authorized controller can also read/write clipboard even when global iPad allow_input=false
        *mock.clipboard_text.lock().unwrap() = "from-host".to_string();
        assert_eq!(reg.read_host_clipboard_for_viewer(vid1).unwrap(), "from-host");

        // Second viewer joins same capture -> server cursor MUST restore so read-only viewer sees cursor
        let sub2 = reg
            .subscribe_web_stream_with_identity(
                "10.0.0.11:51002".to_string(),
                None,
                Some("fp:readonly2".to_string()),
                Some("Safari".to_string()),
                false,
            )
            .unwrap();
        reg.sync_web_captures_show_cursor();
        assert!(
            last_show_cursor(),
            "when another viewer shares the capture, server cursor must be restored"
        );
        drop(sub2);
        reg.sync_web_captures_show_cursor();
        assert!(!last_show_cursor());

        // Revoking controller immediately restores server cursor
        assert!(!reg.set_web_viewer_control(vid1, false).unwrap());
        assert!(
            last_show_cursor(),
            "revoking controller must immediately restore host-composited cursor"
        );

        drop(sub1);
        reg.close_all();
    }

    #[test]
    fn virtual_display_forces_server_rendered_cursor_while_physical_display_keeps_client_cursor() {
        use clap::Parser;
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        cfg.max_web_viewers = 4;
        cfg.web_screen_mode = Some(crate::config::WebScreenMode::Main);
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));

        let sub = reg
            .subscribe_web_stream_with_identity(
                "10.0.0.20:51010".to_string(),
                None,
                Some("fp:vd-cursor".to_string()),
                Some("Chrome".to_string()),
                false,
            )
            .unwrap();
        let vid = sub.id;
        let last_show_cursor = || {
            mock.recorded_show_cursor
                .lock()
                .unwrap()
                .last()
                .copied()
                .unwrap_or(true)
        };

        // Physical main display honors default client-side cursor even for the sole controller.
        assert!(reg.is_web_viewer_client_cursor_enabled(vid));
        assert!(!reg.is_web_viewer_virtual_display_target(vid));
        assert!(reg.set_web_viewer_control(vid, true).unwrap());
        reg.set_web_viewer_prefer_client_cursor(vid, true);
        assert!(reg.is_web_viewer_client_cursor_enabled(vid));

        // Switching to a standalone virtual display forces server-rendered cursor.
        let vd = reg
            .create_standalone_virtual_display("VD-Cursor", 1280, 720)
            .unwrap();
        let vd_target = format!("vd:{}", vd.id);
        reg.set_web_viewer_target_screen(vid, Some(&vd_target))
            .unwrap();
        assert!(reg.is_web_viewer_virtual_display_target(vid));
        assert!(!reg.is_web_viewer_client_cursor_enabled(vid));
        assert!(last_show_cursor(), "virtual display must show composited cursor");
        assert!(reg.set_web_viewer_control(vid, true).unwrap());
        reg.set_web_viewer_prefer_client_cursor(vid, true);
        reg.sync_web_captures_show_cursor();
        assert!(
            !reg.is_web_viewer_client_cursor_enabled(vid),
            "virtual display must ignore client-cursor preference"
        );
        assert!(last_show_cursor());

        // Switching back to the physical main display restores client-side cursor mode.
        reg.set_web_viewer_target_screen(vid, Some("main")).unwrap();
        assert!(!reg.is_web_viewer_virtual_display_target(vid));
        assert!(reg.is_web_viewer_client_cursor_enabled(vid));
        assert!(reg.set_web_viewer_control(vid, true).unwrap());
        reg.set_web_viewer_prefer_client_cursor(vid, false);
        assert!(last_show_cursor());
        reg.set_web_viewer_prefer_client_cursor(vid, true);
        assert!(!last_show_cursor());

        drop(sub);
        reg.close_all();
    }

    #[test]
    fn brute_force_ban_triggers_main_display_security_alert_with_auto_expiry() {
        use clap::Parser;
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        cfg.max_web_viewers = 4;
        cfg.web_screen_mode = Some(crate::config::WebScreenMode::Main);
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        mock.additional_displays.lock().unwrap().push((
            2,
            "Side Display".to_string(),
            1920,
            0,
            1920,
            1080,
        ));
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
        reg.set_auth_fail_max_attempts(2);
        reg.set_banned_ip_count_provider(Some(Arc::new(|| 1)));

        reg.notify_brute_force_ban("203.0.113.7".parse().unwrap(), 4);
        let updates = mock.recorded_host_hud_updates.lock().unwrap().clone();
        let main_alert = updates
            .iter()
            .filter(|(did, _)| *did == 1)
            .filter_map(|(_, j)| serde_json::from_str::<serde_json::Value>(j).ok())
            .find_map(|v| if v["security_alert"].is_object() { Some(v) } else { None })
            .expect("main display must receive security_alert card");
        let alert = &main_alert["security_alert"];
        assert_eq!(alert["title"], "检测到口令爆破攻击");
        assert_eq!(alert["attempt_count"], 2);
        assert_eq!(alert["ban_secs"], 4);
        assert_eq!(alert["banned_ip_count"], 1);
        assert_eq!(alert["duration_ms"], 18_000);
        let rendered = alert["lines"].to_string();
        assert!(rendered.contains("203.0.*.*"), "peer IP must be masked: {rendered}");
        assert!(!rendered.contains("203.0.113.7"), "raw peer IP must never appear on HUD");
        assert!(updates
            .iter()
            .filter(|(did, _)| *did == 2)
            .all(|(_, j)| !j.contains(r#""security_alert":{"#)));

        // Once the 18s window elapses, subsequent HUD refreshes clear the alert (panel destroys).
        if let Ok(mut guard) = reg.host_hud_security_alert.lock() {
            if let Some(a) = guard.as_mut() {
                a.ts_ms = a.ts_ms.saturating_sub(19_000);
            }
        }
        mock.recorded_host_hud_updates.lock().unwrap().clear();
        reg.push_host_hud_for_display(1);
        let cleared = mock.recorded_host_hud_updates.lock().unwrap().clone();
        assert!(cleared.iter().any(|(did, j)| {
            *did == 1 && serde_json::from_str::<serde_json::Value>(j).unwrap()["security_alert"].is_null()
        }));
        assert_eq!(
            crate::session::web_screen::mask_peer_ip_for_hud("2001:db8::1".parse().unwrap()),
            "<redacted>"
        );
        reg.close_all();
    }

    #[test]
    fn ordinary_web_viewer_has_no_persistent_hud_and_hotkey_shows_global_overview() {
        use clap::Parser;
        let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
        cfg.config_file = Some("none".to_string());
        cfg.max_web_viewers = 4;
        cfg.web_screen_mode = Some(crate::config::WebScreenMode::Main);
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));
        reg.set_banned_ip_count_provider(Some(Arc::new(|| 2)));

        let vd = reg.create_standalone_virtual_display("GlobalVD", 1280, 720).unwrap();
        let sub = reg
            .subscribe_web_stream_with_identity(
                "10.0.0.30:51030".to_string(),
                None,
                Some("fp:global-hud".to_string()),
                Some("Chrome".to_string()),
                false,
            )
            .unwrap();
        assert!(reg.set_web_viewer_control(sub.id, true).unwrap());
        reg.viewer_annotation_start(sub.id, Some("#ff0000"), 4.0, false, 0.2, 0.2)
            .unwrap();
        let _ = reg.viewer_annotation_finish(sub.id);
        reg.admin_set_host_draw("main", true, None, None, None).unwrap();
        if let Ok(mut osd) = reg.host_hud_osd.lock() {
            if let Some(o) = osd.as_mut() {
                o.expires_ms = 0;
            }
        }
        mock.recorded_host_hud_updates.lock().unwrap().clear();

        // Ordinary watching + control with no transient card active -> all HUD slots empty.
        reg.refresh_all_host_huds();
        let idle_huds = mock.recorded_host_hud_updates.lock().unwrap().clone();
        assert!(!idle_huds.is_empty());
        for (_, json_str) in &idle_huds {
            let v: serde_json::Value = serde_json::from_str(json_str).unwrap();
            for key in ["share_badge", "status_card", "security_alert", "qr_card", "osd", "identify"] {
                assert!(v[key].is_null(), "ordinary viewing must keep {key} empty, got {v}");
            }
        }

        // Trigger status hotkey while cursor is on VD display -> global card lands on main display.
        mock.recorded_host_hud_updates.lock().unwrap().clear();
        let hk = crate::user_config::GlobalHotkeyEntry {
            id: "hk-global-status".to_string(),
            enabled: true,
            keys: "F8".to_string(),
            action: crate::user_config::GlobalHotkeyAction::ShowScreenStatus,
        };
        let snap = reg.execute_global_hotkey_entry(&hk, vd.display_id);
        assert!(snap.ok);
        let card = mock
            .recorded_host_hud_updates
            .lock()
            .unwrap()
            .iter()
            .filter(|(did, _)| *did == 1)
            .filter_map(|(_, j)| serde_json::from_str::<serde_json::Value>(j).ok())
            .find_map(|v| if v["status_card"].is_object() { Some(v["status_card"].clone()) } else { None })
            .expect("global status card must render on main display");
        assert_eq!(card["title"], "全局屏幕状态总览");
        assert_eq!(card["duration_ms"], 7_000);
        let text = card["lines"].to_string();
        assert!(text.contains("GlobalVD"), "overview must list virtual display: {text}");
        assert!(text.contains("网页观众：1 人（控制 1 / 观看 0）"), "{text}");
        assert!(text.contains("本机涂鸦中"), "{text}");
        assert!(text.contains("笔迹 1 条 / 1 块屏"), "{text}");
        assert!(text.contains("窗口遮罩"), "{text}");
        assert!(text.contains("封禁中 2 个来源 IP"), "{text}");
        assert!(text.contains("主机模式：正常运行"), "{text}");

        // Pressing the hotkey again dismisses the transient card immediately.
        mock.recorded_host_hud_updates.lock().unwrap().clear();
        let snap_off = reg.execute_global_hotkey_entry(&hk, vd.display_id);
        assert!(snap_off.ok);
        assert!(mock
            .recorded_host_hud_updates
            .lock()
            .unwrap()
            .iter()
            .any(|(did, j)| *did == 1 && serde_json::from_str::<serde_json::Value>(j).unwrap()["status_card"].is_null()));

        drop(sub);
        reg.close_all();
    }

    #[test]
    fn reclaim_idle_buffers_drops_cached_frames_only_when_idle() {
        use clap::Parser;
        let mut cfg = AppConfig::try_parse_from(["idis", "--mock"]).unwrap();
        cfg.max_web_viewers = 2;
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock));

        let sample_frame = Arc::new(EncodedFrame {
            width: 1280,
            height: 720,
            bytes_per_row: 1280 * 4,
            is_keyframe: true,
            annex_b: vec![0u8; 64 * 1024],
        });
        // While a Web viewer is active, reclaim_idle_buffers() MUST be a no-op.
        let sub = reg
            .subscribe_web_stream("127.0.0.1:52001".to_string(), None)
            .unwrap();
        *reg.last_ipad_web_frame.lock().unwrap() = Some((1, sample_frame.clone()));
        *reg.last_standalone_web_frame.lock().unwrap() = Some((2, sample_frame.clone()));
        reg.custom_web_last_frames
            .lock()
            .unwrap()
            .insert("main".to_string(), (3, 1, sample_frame));
        reg.reclaim_idle_buffers();
        assert!(reg.last_ipad_web_frame.lock().unwrap().is_some());
        assert!(reg.last_standalone_web_frame.lock().unwrap().is_some());
        assert!(!reg.custom_web_last_frames.lock().unwrap().is_empty());

        // Once all viewers disconnect and registry is idle, cached frames are dropped and maps shrink.
        drop(sub);
        assert!(!reg.has_any_sessions_or_viewers());
        reg.reclaim_idle_buffers();
        assert!(reg.last_ipad_web_frame.lock().unwrap().is_none());
        assert!(reg.last_standalone_web_frame.lock().unwrap().is_none());
        assert!(reg.custom_web_last_frames.lock().unwrap().is_empty());
        assert_eq!(reg.custom_web_last_frames.lock().unwrap().capacity(), 0);
    }

    #[test]
    fn sidecar_tap_starts_only_while_sessions_or_viewers_active() {
        use clap::Parser;
        use crate::transport::FrameWriter;
        struct OkWriter;
        impl FrameWriter for OkWriter {
            fn send_frame(&self, _payload: &[u8]) -> anyhow::Result<()> {
                Ok(())
            }
            fn close(&self) {}
        }
        let mut cfg = AppConfig::try_parse_from(["idis", "--mock"]).unwrap();
        cfg.max_web_viewers = 2;
        let mock = Arc::new(crate::platform::mock::MockBackend::new());
        let reg = Arc::new(SessionRegistry::new(cfg, mock.clone()));

        // At startup with 0 iPads and 0 Web viewers, CGEventTap MUST remain parked (zero idle IPC).
        assert!(
            mock.sidecar_tap_active_calls.lock().unwrap().is_empty(),
            "idle startup must not activate global CGEventTap"
        );

        // 1) Web viewer connects -> activates tap
        let sub = reg
            .subscribe_web_stream("127.0.0.1:52101".to_string(), None)
            .unwrap();
        assert_eq!(*mock.sidecar_tap_active_calls.lock().unwrap(), vec![true]);

        // 2) iPad connects while Web viewer is already active -> idempotent (no duplicate true)
        let sid = reg
            .register_telemetry("10.0.0.50".to_string(), Arc::new(OkWriter), 5027, false)
            .unwrap();
        assert_eq!(*mock.sidecar_tap_active_calls.lock().unwrap(), vec![true]);

        // 3) Web viewer disconnects while iPad remains connected -> tap stays active
        drop(sub);
        assert_eq!(*mock.sidecar_tap_active_calls.lock().unwrap(), vec![true]);

        // 4) Last iPad disconnects -> tap parks immediately back to false
        reg.close_session_if_id("10.0.0.50", sid);
        assert_eq!(
            *mock.sidecar_tap_active_calls.lock().unwrap(),
            vec![true, false]
        );
    }

fn make_hotkey_web_admin_registry() -> (
    Arc<SessionRegistry>,
    Arc<crate::platform::mock::MockBackend>,
) {
    use clap::Parser;
    let mut cfg = AppConfig::try_parse_from(["idis"]).unwrap();
    cfg.config_file = Some("none".to_string());
    cfg.max_web_viewers = 4;
    cfg.web_screen_mode = Some(crate::config::WebScreenMode::Main);
    let mock = Arc::new(crate::platform::mock::MockBackend::new());
    (Arc::new(SessionRegistry::new(cfg, mock.clone())), mock)
}

fn hk_entry(
    id: &str,
    action: crate::user_config::GlobalHotkeyAction,
) -> crate::user_config::GlobalHotkeyEntry {
    crate::user_config::GlobalHotkeyEntry {
        id: id.to_string(),
        enabled: true,
        keys: "F5".to_string(),
        action,
    }
}

#[test]
fn hotkey_pending_approval_approve_once_and_deny_resolve_head_only() {
    let (reg, _mock) = make_hotkey_web_admin_registry();
    use crate::user_config::GlobalHotkeyAction;

    // No provider installed: both actions must report an empty queue instead of no-op'ing silently.
    let snap = reg.execute_global_hotkey_entry(&hk_entry("hk-approve", GlobalHotkeyAction::ApprovePendingOnce), 1);
    assert!(snap.ok);
    assert_eq!(snap.detail.as_deref(), Some("当前无待审批请求"));

    // Fake Web approval queue bridged through the same weak provider/resolver hooks.
    let queue = Arc::new(Mutex::new(Vec::<PendingApprovalHeadView>::new()));
    let decisions = Arc::new(Mutex::new(Vec::<ConfirmDecision>::new()));
    let q = queue.clone();
    reg.set_pending_approval_head_provider(Some(Arc::new(move || {
        q.lock().unwrap().first().cloned()
    })));
    let q2 = queue.clone();
    let dec = decisions.clone();
    reg.set_pending_approval_head_resolver(Some(Arc::new(move |d| {
        dec.lock().unwrap().push(d);
        q2.lock().unwrap().remove(0);
        true
    })));

    // ApprovePendingOnce resolves ONLY the head as allow-once (never permanent trust).
    queue.lock().unwrap().push(PendingApprovalHeadView {
        kind: PendingApprovalKind::IpadUsb,
        name: "QA-iPad".to_string(),
        masked_addr: "203.0.*.*".to_string(),
    });
    let snap = reg.execute_global_hotkey_entry(&hk_entry("hk-approve", GlobalHotkeyAction::ApprovePendingOnce), 1);
    assert!(snap.ok);
    assert_eq!(snap.detail.as_deref(), Some("已允许一次：QA-iPad"));
    assert!(queue.lock().unwrap().is_empty());
    assert_eq!(
        *decisions.lock().unwrap(),
        vec![ConfirmDecision::AllowOnce]
    );

    // Second press on the drained queue reports nothing pending.
    let snap = reg.execute_global_hotkey_entry(&hk_entry("hk-approve", GlobalHotkeyAction::ApprovePendingOnce), 1);
    assert_eq!(snap.detail.as_deref(), Some("当前无待审批请求"));

    // Deny path resolves the head with Deny.
    queue.lock().unwrap().push(PendingApprovalHeadView {
        kind: PendingApprovalKind::WebViewer,
        name: "QA-Browser".to_string(),
        masked_addr: "198.51.*.*".to_string(),
    });
    let snap = reg.execute_global_hotkey_entry(&hk_entry("hk-deny", GlobalHotkeyAction::DenyPendingRequest), 1);
    assert!(snap.ok);
    assert_eq!(snap.detail.as_deref(), Some("已拒绝：QA-Browser"));
    assert_eq!(
        *decisions.lock().unwrap(),
        vec![ConfirmDecision::AllowOnce, ConfirmDecision::Deny]
    );

    // Resolver race (slot decided elsewhere between inspect & resolve) falls back cleanly.
    reg.set_pending_approval_head_resolver(Some(Arc::new(|_| false)));
    queue.lock().unwrap().push(PendingApprovalHeadView {
        kind: PendingApprovalKind::IpadWifi,
        name: "QA-iPad-2".to_string(),
        masked_addr: "<redacted>".to_string(),
    });
    let snap = reg.execute_global_hotkey_entry(&hk_entry("hk-deny", GlobalHotkeyAction::DenyPendingRequest), 1);
    assert!(snap.ok);
    assert_eq!(snap.detail.as_deref(), Some("当前无待审批请求"));
    reg.close_all();
}

#[test]
fn hotkey_pending_approval_hud_card_shows_head_and_clears_when_drained() {
    let (reg, mock) = make_hotkey_web_admin_registry();
    let queue = Arc::new(Mutex::new(Vec::<PendingApprovalHeadView>::new()));
    let q = queue.clone();
    reg.set_pending_approval_head_provider(Some(Arc::new(move || {
        q.lock().unwrap().first().cloned()
    })));
    let q2 = queue.clone();
    reg.set_pending_approval_head_resolver(Some(Arc::new(move |_| {
        q2.lock().unwrap().remove(0);
        true
    })));

    // Drained queue -> no card.
    mock.recorded_host_hud_updates.lock().unwrap().clear();
    reg.refresh_pending_approval_hud();
    let idle = mock.recorded_host_hud_updates.lock().unwrap().clone();
    assert!(idle.iter().all(|(_, j)| {
        serde_json::from_str::<serde_json::Value>(j).unwrap()["status_card"].is_null()
    }));

    // Head queued -> compact card on the main display with masked peer only.
    queue.lock().unwrap().push(PendingApprovalHeadView {
        kind: PendingApprovalKind::IpadWifi,
        name: "QA-iPad".to_string(),
        masked_addr: "203.0.*.*".to_string(),
    });
    reg.refresh_pending_approval_hud();
    let updates = mock.recorded_host_hud_updates.lock().unwrap().clone();
    let card = updates
        .iter()
        .filter(|(did, _)| *did == 1)
        .filter_map(|(_, j)| serde_json::from_str::<serde_json::Value>(j).ok())
        .find_map(|v| {
            if v["status_card"].is_object() {
                Some(v["status_card"].clone())
            } else {
                None
            }
        })
        .expect("pending approval card must render on main display");
    assert_eq!(card["title"], "待审批连接");
    let text = card["lines"].to_string();
    assert!(text.contains("iPad 连接申请（Wi-Fi）"), "{text}");
    assert!(text.contains("QA-iPad"), "{text}");
    assert!(text.contains("203.0.*.*"), "{text}");
    assert!(!text.contains("203.0.113.7"), "raw peer IP must never appear on HUD: {text}");

    // Address masking helpers: SocketAddr masks to a.b.*.*, non-IP keys redact.
    assert_eq!(
        super::web_screen::mask_peer_addr_for_hud("203.0.113.7:5001"),
        "203.0.*.*"
    );
    assert_eq!(super::web_screen::mask_peer_addr_for_hud("usb:42"), "<redacted>");

    // Queue drained -> card cleared immediately so the panel destroys when idle.
    queue.lock().unwrap().clear();
    mock.recorded_host_hud_updates.lock().unwrap().clear();
    reg.refresh_pending_approval_hud();
    let cleared = mock.recorded_host_hud_updates.lock().unwrap().clone();
    assert!(cleared.iter().any(|(did, j)| {
        *did == 1 && serde_json::from_str::<serde_json::Value>(j).unwrap()["status_card"].is_null()
    }));
    reg.close_all();
}

#[test]
fn hotkey_undo_last_annotation_handles_empty_and_existing_stroke() {
    let (reg, _mock) = make_hotkey_web_admin_registry();
    use crate::user_config::GlobalHotkeyAction;

    // Nothing to undo on an empty screen.
    let snap = reg.execute_global_hotkey_entry(&hk_entry("hk-undo", GlobalHotkeyAction::UndoLastAnnotation), 1);
    assert!(snap.ok);
    assert_eq!(snap.detail.as_deref(), Some("当前屏幕无可撤销涂鸦"));

    // One viewer stroke -> undo removes it and refreshes subscribers.
    let sub = reg
        .subscribe_web_stream_with_identity(
            "10.0.0.30:51030".to_string(),
            None,
            Some("fp:hk-undo".to_string()),
            Some("Chrome".to_string()),
            false,
        )
        .unwrap();
    reg.viewer_annotation_start(sub.id, Some("#ff0000"), 4.0, false, 0.2, 0.2)
        .unwrap();
    let _ = reg.viewer_annotation_finish(sub.id);
    assert_eq!(reg.annotation_admin_snapshot().total_strokes, 1);

    let snap = reg.execute_global_hotkey_entry(&hk_entry("hk-undo", GlobalHotkeyAction::UndoLastAnnotation), 1);
    assert!(snap.ok);
    assert_eq!(snap.detail.as_deref(), Some("已撤销上一笔涂鸦"));
    assert_eq!(reg.annotation_admin_snapshot().total_strokes, 0);

    // Undo with nothing left reports the empty state again.
    let snap = reg.execute_global_hotkey_entry(&hk_entry("hk-undo", GlobalHotkeyAction::UndoLastAnnotation), 1);
    assert_eq!(snap.detail.as_deref(), Some("当前屏幕无可撤销涂鸦"));
    drop(sub);
    reg.close_all();
}

#[test]
fn hotkey_toggle_pause_web_viewers_preserves_baseline_capacity() {
    let (reg, _mock) = make_hotkey_web_admin_registry();
    use crate::user_config::GlobalHotkeyAction;

    let sub = reg
        .subscribe_web_stream_with_identity(
            "10.0.0.31:51031".to_string(),
            None,
            Some("fp:hk-pause".to_string()),
            Some("Chrome".to_string()),
            false,
        )
        .unwrap();
    assert_eq!(reg.active_web_viewers(), 1);
    assert_eq!(reg.max_web_viewers(), 4);
    // Seed the persisted YAML baseline (mirrors production where it comes from the saved
    // config file); runtime slots come from CLI config in this fixture.
    reg.persisted_baseline.lock().unwrap().max_web_viewers = 4;

    // Pause: slots clamp to 0 at runtime (active regular viewers kicked), listener/port untouched.
    let snap = reg.execute_global_hotkey_entry(&hk_entry("hk-pause", GlobalHotkeyAction::TogglePauseWebViewers), 1);
    assert!(snap.ok);
    assert_eq!(
        snap.detail.as_deref(),
        Some("已暂停网页观众接入（保留端口与口令）")
    );
    assert_eq!(reg.max_web_viewers(), 0);
    assert_eq!(reg.active_web_viewers(), 0, "pausing slots must kick regular viewers");
    assert_eq!(
        reg.persisted_baseline.lock().unwrap().max_web_viewers,
        4,
        "runtime clamp must not overwrite the persisted YAML baseline"
    );

    // Resume: restores the exact prior capacity from the persisted baseline.
    let snap = reg.execute_global_hotkey_entry(&hk_entry("hk-pause", GlobalHotkeyAction::TogglePauseWebViewers), 1);
    assert!(snap.ok);
    assert_eq!(snap.detail.as_deref(), Some("已恢复网页观众接入"));
    assert_eq!(reg.max_web_viewers(), 4);
    drop(sub);
    reg.close_all();
}

#[test]
fn hotkey_revoke_active_web_controller_demotes_to_view_only() {
    let (reg, _mock) = make_hotkey_web_admin_registry();
    use crate::user_config::GlobalHotkeyAction;

    // No controller -> clear "none" OSD.
    let snap = reg.execute_global_hotkey_entry(&hk_entry("hk-revoke", GlobalHotkeyAction::RevokeActiveWebController), 1);
    assert!(snap.ok);
    assert_eq!(snap.detail.as_deref(), Some("当前无网页主控"));

    // Grant control to a viewer, then revoke via hotkey: demoted to view-only, viewer stays connected.
    let sub = reg
        .subscribe_web_stream_with_identity(
            "10.0.0.32:51032".to_string(),
            None,
            Some("fp:hk-revoke".to_string()),
            Some("Chrome".to_string()),
            false,
        )
        .unwrap();
    assert!(reg.set_web_viewer_control(sub.id, true).unwrap());
    assert_eq!(reg.web_controller_id(), sub.id);
    let snap = reg.execute_global_hotkey_entry(&hk_entry("hk-revoke", GlobalHotkeyAction::RevokeActiveWebController), 1);
    assert!(snap.ok);
    assert_eq!(snap.detail.as_deref(), Some("已收回网页主控权"));
    assert_eq!(reg.web_controller_id(), 0, "controller must be demoted to view-only");
    assert_eq!(reg.active_web_viewers(), 1, "viewer must stay connected after revoke");
    drop(sub);
    reg.close_all();
}

#[test]
fn hotkey_toggle_wifi_port_roundtrip_and_outcomes() {
    use crate::user_config::GlobalHotkeyAction;
    let (reg, _mock) = make_hotkey_web_admin_registry();

    // JSON serde + Chinese label contract.
    let json = serde_json::to_string(&GlobalHotkeyAction::ToggleWifiPort).unwrap();
    assert_eq!(json, r#"{"kind":"toggle_wifi_port"}"#);
    let parsed: GlobalHotkeyAction = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, GlobalHotkeyAction::ToggleWifiPort);
    assert_eq!(parsed.describe(), "开关 iPad 无线端口");

    // Without handler -> blocked cleanly.
    let snap = reg.execute_global_hotkey_entry(&hk_entry("hk-wifi", GlobalHotkeyAction::ToggleWifiPort), 1);
    assert!(!snap.ok);
    assert_eq!(snap.blocked_reason.as_deref(), Some("当前未启用 iPad 无线端口控制器"));

    // Wire mock handler covering open -> close -> error.
    let step = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let step_cb = step.clone();
    reg.set_wifi_port_toggle_handler(Arc::new(move || {
        match step_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 => Ok(Some(55694)),
            1 => Ok(None),
            _ => Err("开启 iPad 无线端口失败: bind error".to_string()),
        }
    }));

    let open_snap = reg.execute_global_hotkey_entry(&hk_entry("hk-wifi", GlobalHotkeyAction::ToggleWifiPort), 1);
    assert!(open_snap.ok);
    assert_eq!(open_snap.detail.as_deref(), Some("已开启 iPad 无线端口（端口 55694）"));

    let close_snap = reg.execute_global_hotkey_entry(&hk_entry("hk-wifi", GlobalHotkeyAction::ToggleWifiPort), 1);
    assert!(close_snap.ok);
    assert_eq!(close_snap.detail.as_deref(), Some("已关闭 iPad 无线端口"));

    let err_snap = reg.execute_global_hotkey_entry(&hk_entry("hk-wifi", GlobalHotkeyAction::ToggleWifiPort), 1);
    assert!(!err_snap.ok);
    assert_eq!(err_snap.blocked_reason.as_deref(), Some("开启 iPad 无线端口失败: bind error"));
    reg.close_all();
}
