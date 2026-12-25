use super::flow_control::LowPowerSnapshot;
use super::{
    default_lock_delay_secs, default_max_extended_screens, default_max_in_flight, default_true,
    default_web_bitrate_mbps, default_web_fps, default_web_hidpi, PollingPatch, SessionRegistry,
    VideoSettings, VideoSettingsPatch,
};
use crate::config::{LockAction, QualityPreset, WebScreenMode};
use crate::platform::{CaptureHandle, IPAD_MAX_PIXEL_EDGE, WEB_MAX_PIXEL_EDGE};
use crate::protocol::messages::ClientHandshake;
use crate::trust::{DevicePreferences, TrustedDevice};
use crate::user_config::{
    load_yaml_file, save_yaml_file, ConfigPreset, IpadConfigSection, PollingConfigSection,
    UserConfigFile, WebConfigSection, MAX_CUSTOM_PRESETS,
};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct PersistedSettings {
    #[serde(default)]
    pub(super) width: u32,
    #[serde(default)]
    pub(super) height: u32,
    #[serde(default)]
    pub(super) web_width: u32,
    #[serde(default)]
    pub(super) web_height: u32,
    #[serde(default = "default_web_fps")]
    pub(super) web_fps: u32,
    #[serde(default = "default_web_bitrate_mbps")]
    pub(super) web_bitrate_mbps: u32,
    #[serde(default = "default_web_hidpi")]
    pub(super) web_hidpi: u32,
    #[serde(default)]
    pub(super) web_max_pixel_edge: u32,
    #[serde(default = "default_web_fps")]
    pub(super) fps: u32,
    #[serde(default = "default_web_bitrate_mbps")]
    pub(super) bitrate_mbps: u32,
    #[serde(default = "default_web_hidpi")]
    pub(super) hidpi: u32,
    #[serde(default)]
    pub(super) integer_scale: bool,
    #[serde(default)]
    pub(super) max_pixel_edge: u32,
    #[serde(default = "default_true")]
    pub(super) adaptive_quality: bool,
    #[serde(default)]
    pub(super) web_independent_screen: bool,
    #[serde(default, alias = "lock_action")]
    pub(super) lock_action_ipad: LockAction,
    #[serde(default)]
    pub(super) lock_action_web: LockAction,
    #[serde(default = "default_lock_delay_secs")]
    pub(super) lock_delay_secs: u64,
    #[serde(default = "default_true")]
    pub(super) auto_max_in_flight: bool,
    #[serde(default = "default_max_in_flight")]
    pub(super) max_in_flight: u32,
    #[serde(default = "default_max_extended_screens")]
    pub(super) max_extended_screens: usize,
    #[serde(default)]
    pub(super) max_web_viewers: usize,
    #[serde(default)]
    pub(super) low_power: bool,
}

pub(super) fn has_cli_flag(flag: &str) -> bool {
    let prefix = format!("{flag}=");
    std::env::args().skip(1).any(|a| a == flag || a.starts_with(&prefix))
}

pub(super) fn load_persisted_settings(path: &std::path::Path) -> Option<PersistedSettings> {
    let content = std::fs::read_to_string(path).ok()?;
    match serde_json::from_str::<PersistedSettings>(&content) {
        Ok(s) => {
            info!(
                "Loaded persisted settings from {} (ipad={}x{} {}fps {}Mbps {}x, web={}x{} {}fps {}Mbps {}x, lock_ipad={:?}, lock_web={:?}, max_ext={}, max_web_viewers={})",
                path.display(),
                s.width,
                s.height,
                s.fps,
                s.bitrate_mbps,
                s.hidpi,
                s.web_width,
                s.web_height,
                s.web_fps,
                s.web_bitrate_mbps,
                s.web_hidpi,
                s.lock_action_ipad,
                s.lock_action_web,
                s.max_extended_screens,
                s.max_web_viewers
            );
            Some(s)
        }
        Err(e) => {
            warn!("Ignoring invalid persisted settings file {}: {e}", path.display());
            None
        }
    }
}

#[cfg(test)]
pub(super) fn save_persisted_settings(path: &std::path::Path, settings: &PersistedSettings) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(settings)?;
    let tmp_name = format!(
        "{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("settings.json"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write;
        let mut f = opts.open(&tmp_path)?;
        f.write_all(json.as_bytes())?;
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    Ok(())
}


/// RAII guard that batches multiple `persist_config_patch` calls within one settings request
/// into a single atomic `save_yaml_file` (`fsync`) on drop.
pub struct ConfigSaveBatchGuard<'a> {
    registry: &'a SessionRegistry,
}

impl Drop for ConfigSaveBatchGuard<'_> {
    fn drop(&mut self) {
        if self
            .registry
            .config_save_batch_depth
            .fetch_sub(1, Ordering::AcqRel)
            == 1
            && self
                .registry
                .config_save_batch_dirty
                .swap(false, Ordering::AcqRel)
        {
            self.registry.flush_persisted_baseline();
        }
    }
}

impl SessionRegistry {
    /// Batch subsequent `persist_config_patch` writes into a single atomic YAML flush when the
    /// returned guard drops.
    pub fn begin_config_save_batch(&self) -> ConfigSaveBatchGuard<'_> {
        self.config_save_batch_depth.fetch_add(1, Ordering::AcqRel);
        ConfigSaveBatchGuard { registry: self }
    }

    fn flush_persisted_baseline(&self) {
        let Some(ref path) = self.config_path else {
            return;
        };
        if self.config_read_only_corrupt.load(Ordering::Acquire) {
            return;
        }
        let _guard = self.settings_save_lock.lock().unwrap();
        let mut snapshot = self.persisted_baseline.lock().unwrap().clone();
        snapshot.trusted_devices = self.trust_store.list();
        if let Err(e) = save_yaml_file(path, &snapshot) {
            let path_str = path.display().to_string();
            let err_msg = format!("{e:#}");
            crate::log_events::emit(crate::log_events::LogEvent::ConfigPersistFailed {
                path: crate::log_events::Sensitive(&path_str),
                err: crate::log_events::Scrubbed(&err_msg),
            });
        }
    }

    pub fn export_user_config(&self) -> UserConfigFile {
        let v = self.video_settings();
        let (tls_cert, tls_key, tls_tailscale) = {
            let base = self.persisted_baseline.lock().unwrap();
            (base.tls_cert.clone(), base.tls_key.clone(), base.tls_tailscale)
        };
        UserConfigFile {
            cluster: self.cluster_config(),
            low_power: self.is_low_power(),
            low_power_policy: self.low_power_policy(),
            host_hud: self.host_hud_config(),
            allow_input: self.is_input_allowed(),
            allow_annotations: self.is_annotations_allowed(),
            annotation_require_approval: self.is_annotation_approval_required(),
            web_control_toggle_hotkey: self.web_control_toggle_hotkey(),
            exit_annotation_hotkey: self.exit_annotation_hotkey(),
            hotkey_record_cancel_key: self.hotkey_record_cancel_key(),
            window_mask_enabled: self.is_privacy_blur_enabled(),
            window_mask_label: self.window_mask_label(),
            window_mask_style: self.window_mask_style(),
            window_mask_color: self.window_mask_color(),
            window_mask_groups: self.window_mask_groups(),
            global_hotkeys: self.global_hotkeys(),
            annotation_hotkeys: None,
            client_cursor: self.is_client_cursor(),
            sidecar_touch: self.is_sidecar_touch(),
            max_extended_screens: self.max_extended_screens(),
            max_web_viewers: self.max_web_viewers(),
            auto_max_in_flight: self.is_auto_max_in_flight(),
            max_in_flight: self.max_in_flight(),
            lock_action_ipad: self.lock_action_ipad(),
            lock_action_web: self.lock_action_web(),
            lock_delay_secs: self.lock_delay_secs(),
            auto_lock_on_disconnect_secs: self.auto_lock_on_disconnect_secs(),
            port_idle_close_secs: self.port_idle_close_secs(),
            dynamic_port_min: self.dynamic_port_range().0,
            dynamic_port_max: self.dynamic_port_range().1,
            wifi_send_timeout_secs: self.wifi_send_timeout_secs(),
            power_policy: self.power_policy(),
            web_independent_screen: self.is_web_independent_screen(),
            ipad_screen_mode: self.ipad_screen_mode(),
            web_screen_mode: self.web_screen_mode(),
            web_require_approval: self.is_web_require_approval(),
            trust_ttl_hours: self.trust_ttl_hours(),
            trust_cleanup_mins: self.trust_cleanup_mins(),
            admin_cookie_ttl_hours: self.admin_cookie_ttl_hours(),
            auth_fail_cooldown_secs: self.auth_fail_cooldown_secs(),
            auth_fail_max_attempts: self.auth_fail_max_attempts(),
            p2p_relay_enabled: self.is_p2p_relay_enabled(),
            ipad: IpadConfigSection {
                width: v.width,
                height: v.height,
                fps: v.fps,
                bitrate_mbps: v.bitrate_mbps,
                hidpi: v.hidpi,
                integer_scale: v.integer_scale,
                max_pixel_edge: v.max_pixel_edge,
                adaptive_quality: v.adaptive_quality,
                abr_sensitivity: v.abr_sensitivity,
                half_fps_when_unfocused: v.half_fps_when_unfocused,
                mirror_screen: self.ipad_mirror_screen(),
            },
            web: WebConfigSection {
                width: v.web_width,
                height: v.web_height,
                fps: v.web_fps,
                bitrate_mbps: v.web_bitrate_mbps,
                hidpi: v.web_hidpi,
                max_pixel_edge: v.web_max_pixel_edge,
                client_cursor: self.is_web_client_cursor(),
                mirror_screen: self.web_mirror_screen(),
            },
            polling: self.polling_config(),
            active_preset: self.active_preset.lock().unwrap().clone(),
            presets: self.presets.lock().unwrap().clone(),
            virtual_displays: self.export_virtual_display_configs(),
            gestures: self.gestures_config(),
            screenshot_dir: self.screenshot_dir(),
            auto_screenshot: self.auto_screenshot.config(),
            ffmpeg_path: crate::user_config::normalize_ffmpeg_path(&self.ffmpeg_path())
                .unwrap_or_default(),
            tls_cert,
            tls_key,
            tls_tailscale,
            tls_allow_http: self.is_tls_allow_http(),
            trusted_devices: self.trust_store.list(),
        }
    }

    /// Snapshot the persisted YAML baseline + current trusted devices (excluding temporary CLI overrides).
    pub fn export_persisted_config(&self) -> UserConfigFile {
        let mut cfg = self.persisted_baseline.lock().unwrap().clone();
        cfg.trusted_devices = self.trust_store.list();
        cfg.virtual_displays = self.export_virtual_display_configs();
        cfg
    }

    /// Update specific fields on the persisted baseline (never polluting disk with one-shot CLI
    /// flags like `--allow-input` or `--fps 60`) and atomically write `~/.config/idis.yaml`.
    pub(super) fn persist_config_patch(&self, mutate: impl FnOnce(&mut UserConfigFile)) {
        let Some(ref path) = self.config_path else {
            let mut base = self.persisted_baseline.lock().unwrap();
            mutate(&mut base);
            return;
        };
        if self.config_read_only_corrupt.load(Ordering::Acquire) {
            let path_str = path.display().to_string();
            crate::log_events::emit(crate::log_events::LogEvent::ConfigSkipAutoWrite {
                path: crate::log_events::Sensitive(&path_str),
            });
            return;
        }
        let _guard = self.settings_save_lock.lock().unwrap();
        if self.config_save_batch_depth.load(Ordering::Acquire) > 0 {
            let mut base = self.persisted_baseline.lock().unwrap();
            mutate(&mut base);
            self.config_save_batch_dirty.store(true, Ordering::Release);
            return;
        }
        let mut candidate = self.persisted_baseline.lock().unwrap().clone();
        mutate(&mut candidate);
        let mut snapshot = candidate.clone();
        snapshot.trusted_devices = self.trust_store.list();
        // Write to disk FIRST (CFG-3) so an I/O failure never leaves `persisted_baseline` ahead of disk.
        match save_yaml_file(path, &snapshot) {
            Ok(()) => {
                *self.persisted_baseline.lock().unwrap() = candidate;
            }
            Err(e) => {
                let path_str = path.display().to_string();
                let err_msg = format!("{e:#}");
                crate::log_events::emit(crate::log_events::LogEvent::ConfigPersistFailed {
                    path: crate::log_events::Sensitive(&path_str),
                    err: crate::log_events::Scrubbed(&err_msg),
                });
            }
        }
    }

    /// Persist the unified `~/.config/idis.yaml` atomically to disk from `persisted_baseline` +
    /// current `trusted_devices` (preserving disk baseline values for CLI-overridden fields).
    pub fn save_config_file(&self) -> Result<()> {
        let Some(ref path) = self.config_path else {
            return Ok(());
        };
        if self.config_read_only_corrupt.load(Ordering::Acquire) {
            return Err(anyhow!(
                "配置文件 {} 存在语法错误，当前处于只读保护模式；请先在「配置文件」修复并保存有效 YAML 后再修改受信设备",
                path.display()
            ));
        }
        let _guard = self.settings_save_lock.lock().unwrap();
        let mut snapshot = self.persisted_baseline.lock().unwrap().clone();
        snapshot.trusted_devices = self.trust_store.list();
        save_yaml_file(path, &snapshot)
    }

    /// Atomically mutate `trust_store` and persist `idis.yaml` with rollback on disk write failure.
    fn mutate_trust_store_and_save<T>(
        &self,
        mutate: impl FnOnce(&crate::trust::TrustStore) -> Result<(T, bool)>,
    ) -> Result<T> {
        let _tx = self.config_tx_lock.lock().unwrap();
        let _save = self.settings_save_lock.lock().unwrap();
        if let Some(ref path) = self.config_path {
            if self.config_read_only_corrupt.load(Ordering::Acquire) {
                return Err(anyhow!(
                    "配置文件 {} 存在语法错误，当前处于只读保护模式；请先在「配置文件」修复并保存有效 YAML 后再修改受信设备",
                    path.display()
                ));
            }
        }
        let prev_devices = self.trust_store.list();
        let (result, changed) = mutate(&self.trust_store)?;
        if changed {
            if let Some(ref path) = self.config_path {
                let mut snapshot = self.persisted_baseline.lock().unwrap().clone();
                snapshot.trusted_devices = self.trust_store.list();
                if let Err(e) = save_yaml_file(path, &snapshot) {
                    self.trust_store.replace_all_in_memory(prev_devices);
                    return Err(e);
                }
                *self.persisted_baseline.lock().unwrap() = snapshot;
            } else {
                self.persisted_baseline.lock().unwrap().trusted_devices = self.trust_store.list();
            }
        }
        Ok(result)
    }

    /// Trust a device (updating fingerprint/label) and persist `~/.config/idis.yaml`.
    pub fn trust_device_and_save(
        &self,
        fingerprint: &str,
        uid: &str,
        name: &str,
        model: &str,
    ) -> Result<TrustedDevice> {
        self.mutate_trust_store_and_save(|ts| {
            let rec = ts.trust_device(fingerprint, uid, name, model)?;
            Ok((rec, true))
        })
    }

    /// Rename a trusted device's display label without changing its fingerprint, and persist `~/.config/idis.yaml`.
    pub fn rename_trusted_device_and_save(
        &self,
        fingerprint: &str,
        raw_name: &str,
    ) -> Result<Option<TrustedDevice>> {
        self.mutate_trust_store_and_save(|ts| {
            let rec = ts.rename_device(fingerprint, raw_name)?;
            let changed = rec.is_some();
            Ok((rec, changed))
        })
    }

    /// Revoke a trusted device by fingerprint, disconnect active sessions for it, and persist `~/.config/idis.yaml`.
    pub fn revoke_trusted_device_and_save(&self, fingerprint: &str) -> Result<bool> {
        let removed = self.mutate_trust_store_and_save(|ts| {
            let removed = ts.revoke_device(fingerprint)?;
            Ok((removed, removed))
        })?;
        if removed {
            // Release `config_tx_lock` before disconnecting/joining session capture threads.
            self.disconnect_sessions_matching(fingerprint);
        }
        Ok(removed)
    }

    /// Validate, hot-apply, and optionally persist a full `UserConfigFile` (from Web UI or disk reload).
    pub fn apply_user_config(&self, cfg: UserConfigFile, persist: bool) -> Result<UserConfigFile> {
        let tx = self.config_tx_lock.lock().unwrap();
        self.apply_user_config_locked(tx, cfg, persist)
    }

    fn validate_independent_web_quota(&self, cfg: &UserConfigFile) -> Result<()> {
        // Pre-validate Independent virtual-display quota BEFORE writing disk (P2-C6 / CFG-3).
        if cfg.web_screen_mode == WebScreenMode::Independent
            && !cfg.low_power
            && cfg.max_web_viewers > 0
            && cfg.max_extended_screens > 0
        {
            let has_viewers = !self.web_subscribers.lock().unwrap().is_empty();
            if has_viewers {
                let auth_ipads = self
                    .sessions
                    .lock()
                    .unwrap()
                    .values()
                    .filter(|s| s.authorized)
                    .count();
                if auth_ipads + 1 > cfg.max_extended_screens.min(32) {
                    anyhow::bail!(
                        "扩展屏数量已达上限 ({}/{})，无法切换为独立网页副屏（请先断开一台设备、调大最大扩展屏数或选择「电脑主屏幕」）",
                        auth_ipads,
                        cfg.max_extended_screens.min(32)
                    );
                }
            }
        }
        Ok(())
    }

    fn derive_effective_user_config(mut eff_cfg: UserConfigFile) -> UserConfigFile {
        eff_cfg.low_power_policy.normalize();
        if eff_cfg.low_power {
            let lpp = eff_cfg.low_power_policy.clone();
            if lpp.disable_p2p {
                eff_cfg.p2p_relay_enabled = false;
            }
            if lpp.pause_web_sharing {
                eff_cfg.max_web_viewers = 0;
            }
            if lpp.override_video {
                eff_cfg.ipad.fps = lpp.fps;
                eff_cfg.ipad.bitrate_mbps = lpp.bitrate_mbps;
                eff_cfg.ipad.hidpi = lpp.hidpi;
                eff_cfg.ipad.max_pixel_edge = lpp.clamp_pixel_edge(eff_cfg.ipad.max_pixel_edge);
            }
            if lpp.apply_low_power_polling {
                eff_cfg.polling = lpp.polling;
            }
        }
        eff_cfg
    }

    fn commit_user_config_persistence(
        &self,
        baseline_cfg: UserConfigFile,
        trusted_devices: Vec<TrustedDevice>,
        persist: bool,
    ) -> Result<Vec<String>> {
        // Write to disk AND atomically update `persisted_baseline` + `trust_store` + corrupt flag
        // inside ONE `settings_save_lock` critical section BEFORE slow capture reconfigures so
        // concurrent `persist_config_patch` calls can never snapshot stale pre-revoke `trusted_devices`
        // back onto disk (Iter-6 P1-C2 / CFG-3).
        let _guard = self.settings_save_lock.lock().unwrap();
        if persist {
            if let Some(ref path) = self.config_path {
                save_yaml_file(path, &baseline_cfg)?;
            }
        }
        self.config_read_only_corrupt.store(false, Ordering::Release);
        *self.config_parse_error.lock().unwrap() = None;
        *self.persisted_baseline.lock().unwrap() = baseline_cfg;
        let prev: Vec<String> = self
            .trust_store
            .list()
            .into_iter()
            .map(|d| d.fingerprint)
            .collect();
        self.trust_store.replace_all_in_memory(trusted_devices);
        Ok(prev)
    }

    fn apply_input_and_low_power_fields(&self, eff_cfg: &UserConfigFile) {
        let prev_allow = self.allow_input.swap(eff_cfg.allow_input, Ordering::AcqRel);
        self.allow_annotations
            .store(eff_cfg.allow_annotations, Ordering::Release);
        self.annotation_require_approval
            .store(eff_cfg.annotation_require_approval, Ordering::Release);
        *self.web_control_toggle_hotkey.lock().unwrap() =
            eff_cfg.web_control_toggle_hotkey.clone();
        *self.exit_annotation_hotkey.lock().unwrap() = eff_cfg.exit_annotation_hotkey.clone();
        *self.hotkey_record_cancel_key.lock().unwrap() =
            eff_cfg.hotkey_record_cancel_key.clone();
        self.privacy_blur_enabled
            .store(eff_cfg.window_mask_enabled, Ordering::Release);
        *self.window_mask_label.lock().unwrap() = eff_cfg.window_mask_label.clone();
        *self.window_mask_style.lock().unwrap() = eff_cfg.window_mask_style.clone();
        *self.window_mask_color.lock().unwrap() = eff_cfg.window_mask_color.clone();
        *self.window_mask_groups.lock().unwrap() = eff_cfg.window_mask_groups.clone();
        self.sync_window_mask_after_config_apply();
        self.bump_and_notify_annotation_config_change();
        {
            let mut hk = self.global_hotkeys.lock().unwrap();
            *hk = eff_cfg.global_hotkeys.clone();
        }
        self.sync_global_hotkeys_to_backend(&eff_cfg.global_hotkeys);
        if prev_allow && !eff_cfg.allow_input {
            self.release_all_stuck_mouse_buttons();
            self.revoke_web_controller("allow_input_disabled");
        }
        self.set_client_cursor_inner(eff_cfg.client_cursor, false);
        self.set_sidecar_touch_inner(eff_cfg.sidecar_touch, false);
        self.set_web_client_cursor_inner(eff_cfg.web.client_cursor, false);
        self.web_require_approval
            .store(eff_cfg.web_require_approval, Ordering::Release);
        self.low_power.store(eff_cfg.low_power, Ordering::Release);
        *self.low_power_policy.lock().unwrap() = eff_cfg.low_power_policy.clone();
        *self.host_hud.lock().unwrap() = eff_cfg.host_hud;
        // Always clear any prior toggle snapshot when applying a full config or preset (ConfigAndPresets.tla).
        if let Ok(mut snap) = self.low_power_snapshot.lock() {
            *snap = None;
        }
        if eff_cfg.low_power && eff_cfg.low_power_policy.trusted_devices_only {
            self.notify_cancel_pending(None, None);
        }
        if eff_cfg.low_power && eff_cfg.low_power_policy.pause_web_sharing {
            self.revoke_web_controller("low_power_enabled");
        }
        if eff_cfg.low_power && eff_cfg.low_power_policy.pause_auto_screenshot {
            let _ = self.stop_auto_screenshot("low_power_enabled");
        }
        self.p2p_relay_enabled
            .store(eff_cfg.p2p_relay_enabled, Ordering::Release);
    }

    fn apply_misc_and_policy_fields(&self, eff_cfg: &UserConfigFile) {
        *self.polling.lock().unwrap() = eff_cfg.polling.clone();
        *self.active_preset.lock().unwrap() = eff_cfg.active_preset.clone();
        *self.presets.lock().unwrap() = eff_cfg.presets.clone();
        self.ipad_screen_mode
            .store(eff_cfg.ipad_screen_mode.as_u8(), Ordering::Release);
        *self.ipad_mirror_screen.lock().unwrap() =
            crate::user_config::normalize_mirror_screen_id(&eff_cfg.ipad.mirror_screen);
        *self.web_mirror_screen.lock().unwrap() =
            crate::user_config::normalize_mirror_screen_id(&eff_cfg.web.mirror_screen);
        *self.gestures.lock().unwrap() = eff_cfg.gestures.clone();
        *self.screenshot_dir.lock().unwrap() = eff_cfg.screenshot_dir.clone();
        self.auto_screenshot
            .set_default_config(eff_cfg.auto_screenshot.clone());
        *self.ffmpeg_path.lock().unwrap() = if eff_cfg.ffmpeg_path.is_empty() {
            "ffmpeg".to_string()
        } else {
            eff_cfg.ffmpeg_path.clone()
        };
        self.max_extended_screens
            .store(eff_cfg.max_extended_screens.min(32), Ordering::Release);
        self.set_max_web_viewers_inner(eff_cfg.max_web_viewers, false);
        self.auto_max_in_flight
            .store(eff_cfg.auto_max_in_flight, Ordering::Release);
        let eff_mif = eff_cfg.max_in_flight.min(12);
        self.max_in_flight.store(eff_mif, Ordering::Release);
        if !eff_cfg.auto_max_in_flight {
            if let Ok(map) = self.sessions.lock() {
                for sess in map.values() {
                    sess.flow.set_max_in_flight(eff_mif);
                }
            }
        } else {
            self.reset_live_sessions_auto_in_flight();
        }
        *self.lock_action_ipad.lock().unwrap() = eff_cfg.lock_action_ipad;
        *self.lock_action_web.lock().unwrap() = eff_cfg.lock_action_web;
        self.lock_delay_secs
            .store(eff_cfg.lock_delay_secs.min(3600), Ordering::Release);
        let auto_lock_secs = eff_cfg.auto_lock_on_disconnect_secs.min(3600);
        self.auto_lock_on_disconnect_secs
            .store(auto_lock_secs, Ordering::Release);
        if auto_lock_secs == 0 {
            self.cancel_auto_lock_on_disconnect("config_disabled");
        }
        self.port_idle_close_secs
            .store(eff_cfg.port_idle_close_secs.min(86_400), Ordering::Release);
        if let Ok(range) = crate::user_config::normalize_dynamic_port_range(
            eff_cfg.dynamic_port_min,
            eff_cfg.dynamic_port_max,
        ) {
            *self.dynamic_port_range.lock().unwrap() = range;
        }
        self.wifi_send_timeout_secs.store(
            eff_cfg.wifi_send_timeout_secs.clamp(
                crate::user_config::MIN_WIFI_SEND_TIMEOUT_SECS,
                crate::user_config::MAX_WIFI_SEND_TIMEOUT_SECS,
            ),
            Ordering::Release,
        );
        *self.power_policy.lock().unwrap() = eff_cfg.power_policy.clone();
        self.trust_ttl_hours
            .store(eff_cfg.trust_ttl_hours.min(8_760), Ordering::Release);
        self.trust_cleanup_mins
            .store(eff_cfg.trust_cleanup_mins.min(10_080), Ordering::Release);
        self.admin_cookie_ttl_hours.store(
            eff_cfg.admin_cookie_ttl_hours.clamp(
                crate::user_config::MIN_ADMIN_COOKIE_TTL_HOURS,
                crate::user_config::MAX_ADMIN_COOKIE_TTL_HOURS,
            ),
            Ordering::Release,
        );
        self.auth_fail_cooldown_secs.store(
            eff_cfg.auth_fail_cooldown_secs.clamp(
                crate::user_config::MIN_AUTH_FAIL_COOLDOWN_SECS,
                crate::user_config::MAX_AUTH_FAIL_COOLDOWN_SECS,
            ),
            Ordering::Release,
        );
        self.auth_fail_max_attempts.store(
            eff_cfg.auth_fail_max_attempts.clamp(
                crate::user_config::MIN_AUTH_FAIL_MAX_ATTEMPTS,
                crate::user_config::MAX_AUTH_FAIL_MAX_ATTEMPTS,
            ),
            Ordering::Release,
        );
        self.tls_allow_http
            .store(eff_cfg.tls_allow_http, Ordering::Release);
        self.notify_lifecycle_wakeup();
        self.refresh_lock_policy_if_locked();
        let _ = self.set_web_screen_mode_inner(eff_cfg.web_screen_mode, false);
    }

    fn user_config_to_video_patch(eff_cfg: &UserConfigFile) -> VideoSettingsPatch {
        VideoSettingsPatch {
            width: Some(eff_cfg.ipad.width),
            height: Some(eff_cfg.ipad.height),
            fps: Some(eff_cfg.ipad.fps),
            bitrate_mbps: Some(eff_cfg.ipad.bitrate_mbps),
            hidpi: Some(eff_cfg.ipad.hidpi),
            integer_scale: Some(eff_cfg.ipad.integer_scale),
            max_pixel_edge: Some(eff_cfg.ipad.max_pixel_edge),
            adaptive_quality: Some(eff_cfg.ipad.adaptive_quality),
            abr_sensitivity: Some(eff_cfg.ipad.abr_sensitivity),
            half_fps_when_unfocused: Some(eff_cfg.ipad.half_fps_when_unfocused),
            web_width: Some(eff_cfg.web.width),
            web_height: Some(eff_cfg.web.height),
            web_fps: Some(eff_cfg.web.fps),
            web_bitrate_mbps: Some(eff_cfg.web.bitrate_mbps),
            web_hidpi: Some(eff_cfg.web.hidpi),
            web_max_pixel_edge: Some(eff_cfg.web.max_pixel_edge),
            ..Default::default()
        }
    }

    fn apply_user_config_locked(
        &self,
        _tx: std::sync::MutexGuard<'_, ()>,
        mut cfg: UserConfigFile,
        persist: bool,
    ) -> Result<UserConfigFile> {
        cfg.validate_and_normalize()?;
        if !self.supports_independent_web_screen()
            && cfg.web_screen_mode == WebScreenMode::Independent
        {
            cfg.web_screen_mode = WebScreenMode::FollowIpad;
            cfg.web_independent_screen = false;
        }
        self.validate_independent_web_quota(&cfg)?;
        // Keep `baseline_cfg` with the user's pre-low-power settings intact on disk & in
        // `persisted_baseline` (CFG-4: reloading/saving YAML with `low_power: true` must remain
        // reversible when turning low-power OFF!), while deriving `eff_cfg` with low-power runtime
        // invariants enforced for active execution.
        let baseline_cfg = cfg.clone();
        let eff_cfg = Self::derive_effective_user_config(cfg);
        let prev_fps = self.commit_user_config_persistence(
            baseline_cfg,
            eff_cfg.trusted_devices.clone(),
            persist,
        )?;

        self.apply_input_and_low_power_fields(&eff_cfg);
        self.apply_misc_and_policy_fields(&eff_cfg);
        self.cluster.set_config(eff_cfg.cluster.clone());

        // Do NOT overwrite per-device preferences when loading/applying the full YAML file, and do
        // NOT perform redundant disk writes here (already persisted cleanly above when `persist == true`).
        let _ = self.update_video_settings_inner(
            Self::user_config_to_video_patch(&eff_cfg),
            false,
            false,
        );
        self.apply_low_power_to_captures();

        let final_cfg = self.export_user_config();
        drop(_tx);
        self.push_all_collaboration_overlays();
        self.refresh_all_host_huds();

        // Disconnect any active sessions whose fingerprint was removed from `trusted_devices`
        // AFTER releasing `config_tx_lock` so teardown thread joins never block config updates.
        for old_fp in prev_fps {
            if !self.trust_store.is_trusted(Some(&old_fp)) {
                self.disconnect_sessions_matching(&old_fp);
            }
        }
        Ok(final_cfg)
    }

    /// Reload `~/.config/idis.yaml` from disk and hot-apply it to the running host.
    pub fn reload_user_config_from_disk(&self) -> Result<UserConfigFile> {
        let Some(ref path) = self.config_path else {
            anyhow::bail!("当前为纯内存配置模式（--config none），无磁盘配置文件可重载");
        };
        let cfg = load_yaml_file(path)?;
        self.apply_user_config(cfg, false)
    }

    pub fn video_settings(&self) -> VideoSettings {
        self.video.lock().unwrap().clone()
    }

    pub(super) fn persist_current_settings(&self) {
        if let Err(e) = self.save_config_file() {
            if let Some(ref p) = self.config_path {
                let path_str = p.display().to_string();
                let err_msg = format!("{e:#}");
                crate::log_events::emit(crate::log_events::LogEvent::ConfigPersistFailed {
                    path: crate::log_events::Sensitive(&path_str),
                    err: crate::log_events::Scrubbed(&err_msg),
                });
            }
        }
    }

    /// Reset iPad video quality & resolution settings back to safe defaults (without altering standalone Web screen settings).
    /// Also clears saved per-device overrides across trusted devices (including offline ones) atomically
    /// with disk persistence (rolling back on I/O error) and preserves low-power runtime caps (Iter-6 P2-C4).
    pub fn reset_video_settings(&self) -> Result<VideoSettings> {
        // Hold `config_tx_lock` across both disk persistence AND runtime low-power cap application
        // so a concurrent `set_low_power(true)` cannot race between disk save and runtime apply.
        let _tx = self.config_tx_lock.lock().unwrap();
        {
            let _save = self.settings_save_lock.lock().unwrap();
            if let Some(ref path) = self.config_path {
                if self.config_read_only_corrupt.load(Ordering::Acquire) {
                    return Err(anyhow!(
                        "配置文件 {} 存在语法错误，当前处于只读保护模式；请先在「配置文件」修复并保存有效 YAML 后再重置视频设置",
                        path.display()
                    ));
                }
            }
            let prev_devices = self.trust_store.list();
            let mut next_baseline = self.persisted_baseline.lock().unwrap().clone();
            next_baseline.active_preset = None;
            next_baseline.auto_max_in_flight = true;
            next_baseline.ipad.width = 0;
            next_baseline.ipad.height = 0;
            next_baseline.ipad.fps = 30;
            next_baseline.ipad.bitrate_mbps = 16;
            next_baseline.ipad.hidpi = 1;
            next_baseline.ipad.integer_scale = false;
            next_baseline.ipad.max_pixel_edge = 0;
            next_baseline.ipad.adaptive_quality = true;
            next_baseline.ipad.abr_sensitivity = crate::config::AbrSensitivity::Balanced;
            next_baseline.ipad.half_fps_when_unfocused = false;
            let _ = self.trust_store.clear_all_device_prefs();
            if let Some(ref path) = self.config_path {
                let mut snapshot = next_baseline.clone();
                snapshot.trusted_devices = self.trust_store.list();
                if let Err(e) = save_yaml_file(path, &snapshot) {
                    self.trust_store.replace_all_in_memory(prev_devices);
                    return Err(e);
                }
            }
            *self.persisted_baseline.lock().unwrap() = next_baseline;
        }
        *self.active_preset.lock().unwrap() = None;
        self.auto_max_in_flight.store(true, Ordering::Release);
        self.reset_live_sessions_auto_in_flight();
        let lp_video = self.is_low_power_video_overridden();
        if lp_video {
            let lpp = self.low_power_policy();
            if let Ok(mut snap) = self.low_power_snapshot.lock() {
                if let Some(ref mut s) = *snap {
                    s.fps = 30;
                    s.bitrate_mbps = 16;
                    s.hidpi = 1;
                    s.max_pixel_edge = 0;
                }
            }
            // Keep low-power video caps active while override_video is enabled; persisted_baseline &
            // low_power_snapshot already carry the reset Balanced defaults for when low_power ends.
            self.update_video_settings_inner(
                VideoSettingsPatch {
                    width: Some(0),
                    height: Some(0),
                    fps: Some(lpp.fps),
                    bitrate_mbps: Some(lpp.bitrate_mbps),
                    hidpi: Some(lpp.hidpi),
                    integer_scale: Some(false),
                    max_pixel_edge: Some(lpp.clamp_pixel_edge(0)),
                    adaptive_quality: Some(true),
                    abr_sensitivity: Some(crate::config::AbrSensitivity::Balanced),
                    half_fps_when_unfocused: Some(false),
                    ..Default::default()
                },
                false,
                false,
            )
        } else {
            // Pass `persist = false, record_device_prefs = false` because disk was already persisted
            // atomically above and online trusted iPads must NOT be re-stamped with DevicePreferences.
            self.update_video_settings_inner(
                VideoSettingsPatch {
                    quality: Some(QualityPreset::Balanced),
                    width: Some(0),
                    height: Some(0),
                    fps: Some(30),
                    bitrate_mbps: Some(16),
                    hidpi: Some(1),
                    integer_scale: Some(false),
                    max_pixel_edge: Some(0),
                    adaptive_quality: Some(true),
                    abr_sensitivity: Some(crate::config::AbrSensitivity::Balanced),
                    half_fps_when_unfocused: Some(false),
                    ..Default::default()
                },
                false,
                false,
            )
        }
    }

    /// Reset standalone Web extended-screen video settings back to defaults (without altering iPad settings).
    pub fn reset_web_video_settings(&self) -> Result<VideoSettings> {
        self.update_video_settings(VideoSettingsPatch {
            web_quality: Some(QualityPreset::Balanced),
            web_width: Some(1280),
            web_height: Some(720),
            web_fps: Some(30),
            web_bitrate_mbps: Some(16),
            web_hidpi: Some(1),
            web_max_pixel_edge: Some(0),
            ..Default::default()
        })
    }

    /// Compute the effective streaming long-edge pixel ceiling for a specific iPad session.
    /// In auto mode (`vs.max_pixel_edge == 0`), adapts per screen while respecting 2x Retina HiDPI
    /// (e.g. legacy iPad reporting `1024x768` logical points at `2x HiDPI` streams true `2048x1536`),
    /// and never oversamples beyond the connected iPad's actual physical panel long edge
    /// (preventing 3840x2880 streams onto a 2048x1536 panel when a user selects 2048x1536 @ 2x).
    pub fn effective_ipad_max_pixel_edge(hs: &ClientHandshake, vs: &VideoSettings) -> u32 {
        if vs.max_pixel_edge >= 640 {
            vs.max_pixel_edge.clamp(640, WEB_MAX_PIXEL_EDGE) & !1
        } else {
            let (pw, ph) = hs.effective_resolution();
            let panel_edge = pw.max(ph);
            let scale = if vs.hidpi >= 2 { 2 } else { 1 };
            let physical_panel_edge = if panel_edge >= 640 {
                if scale >= 2 && panel_edge <= 1400 {
                    // Legacy iDisplay on Retina iPads often reports 1x UIKit points (e.g. 1024x768);
                    // allow full 2x Retina pixels (2048x1536) in auto mode.
                    panel_edge.saturating_mul(2)
                } else {
                    panel_edge
                }
            } else {
                IPAD_MAX_PIXEL_EDGE
            };
            let target_edge = if vs.width >= 320 && vs.height >= 240 {
                vs.width
                    .max(vs.height)
                    .saturating_mul(scale)
                    .min(physical_panel_edge)
            } else {
                physical_panel_edge
            };
            if target_edge >= 640 {
                target_edge.clamp(640, WEB_MAX_PIXEL_EDGE) & !1
            } else {
                IPAD_MAX_PIXEL_EDGE
            }
        }
    }

    /// Compute the effective streaming long-edge pixel ceiling for the standalone Web extended screen.
    /// In auto mode (`vs.web_max_pixel_edge == 0`), allows full scaling up to `WEB_MAX_PIXEL_EDGE` (3840)
    /// independently of any connected iPad's panel limit.
    pub fn effective_web_max_pixel_edge(vs: &VideoSettings) -> u32 {
        if vs.web_max_pixel_edge >= 640 {
            vs.web_max_pixel_edge.clamp(640, WEB_MAX_PIXEL_EDGE) & !1
        } else {
            WEB_MAX_PIXEL_EDGE
        }
    }

    /// Update runtime video quality/resolution settings and hot-reconfigure only affected active captures.
    pub fn update_video_settings(&self, patch: VideoSettingsPatch) -> Result<VideoSettings> {
        self.update_video_settings_inner(patch, true, true)
    }

    fn patch_affects_ipad(patch: &VideoSettingsPatch) -> bool {
        patch.quality.is_some()
            || patch.width.is_some()
            || patch.height.is_some()
            || patch.fps.is_some()
            || patch.bitrate_mbps.is_some()
            || patch.hidpi.is_some()
            || patch.integer_scale.is_some()
            || patch.max_pixel_edge.is_some()
    }

    fn patch_affects_web(patch: &VideoSettingsPatch) -> bool {
        patch.web_quality.is_some()
            || patch.web_width.is_some()
            || patch.web_height.is_some()
            || patch.web_fps.is_some()
            || patch.web_bitrate_mbps.is_some()
            || patch.web_hidpi.is_some()
            || patch.web_max_pixel_edge.is_some()
    }

    fn normalize_hidpi(h: u32) -> u32 {
        if h >= 2 { 2 } else { 1 }
    }

    fn normalize_pixel_edge(edge: u32) -> u32 {
        if edge == 0 {
            0
        } else {
            edge.clamp(640, WEB_MAX_PIXEL_EDGE) & !1
        }
    }

    fn normalize_dim_pair(w: &mut u32, h: &mut u32) {
        if *w == 0 || *h == 0 {
            *w = 0;
            *h = 0;
        }
    }

    fn apply_ipad_rate_and_hidpi_patch(
        v: &mut VideoSettings,
        patch: &VideoSettingsPatch,
        low_power_enforce: bool,
        lpp_video: Option<&crate::user_config::LowPowerConfig>,
    ) -> (u32, u32, u32, u32) {
        let mut want_fps = v.fps;
        let mut want_br = v.bitrate_mbps;
        let mut want_hidpi = v.hidpi;
        let mut want_edge = v.max_pixel_edge;
        if let Some(q) = patch.quality {
            let (f, b) = q.defaults();
            want_fps = f;
            want_br = b;
            if !low_power_enforce {
                v.fps = f;
                v.bitrate_mbps = b;
                v.quality = q;
            }
        }
        if let Some(fps) = patch.fps {
            let clamped = fps.clamp(5, 120);
            want_fps = clamped;
            if !low_power_enforce {
                v.fps = clamped;
            }
        }
        if let Some(br) = patch.bitrate_mbps {
            let clamped = br.clamp(2, 60);
            want_br = clamped;
            if !low_power_enforce {
                v.bitrate_mbps = clamped;
            }
        }
        if let Some(h) = patch.hidpi {
            let clamped = Self::normalize_hidpi(h);
            want_hidpi = clamped;
            if !low_power_enforce {
                v.hidpi = clamped;
            }
        }
        if let Some(lpp) = lpp_video {
            // Keep configured low-power video caps enforced while low_power + override_video
            // is active; user's requested values are saved into persisted_baseline + snapshot.
            v.fps = lpp.fps;
            v.bitrate_mbps = lpp.bitrate_mbps;
            v.hidpi = lpp.hidpi;
            v.quality = QualityPreset::from_fps_bitrate(lpp.fps, lpp.bitrate_mbps);
        }
        if let Some(edge) = patch.max_pixel_edge {
            let norm = Self::normalize_pixel_edge(edge);
            want_edge = norm;
            v.max_pixel_edge = match lpp_video {
                Some(lpp) => lpp.clamp_pixel_edge(norm),
                None => norm,
            };
        } else if let Some(lpp) = lpp_video {
            v.max_pixel_edge = lpp.clamp_pixel_edge(v.max_pixel_edge);
        }
        (want_fps, want_br, want_hidpi, want_edge)
    }

    fn apply_ipad_layout_and_flags_patch(
        v: &mut VideoSettings,
        patch: &VideoSettingsPatch,
        low_power_enforce: bool,
    ) {
        if let Some(int_scale) = patch.integer_scale {
            v.integer_scale = int_scale;
        }
        if let Some(adaptive) = patch.adaptive_quality {
            v.adaptive_quality = adaptive;
        }
        if let Some(sens) = patch.abr_sensitivity {
            v.abr_sensitivity = sens;
        }
        if let Some(half_fps) = patch.half_fps_when_unfocused {
            v.half_fps_when_unfocused = half_fps;
        }
        if let Some(w) = patch.width {
            v.width = if w == 0 { 0 } else { w.clamp(320, 3840) & !1 };
        }
        if let Some(h) = patch.height {
            v.height = if h == 0 { 0 } else { h.clamp(240, 2160) & !1 };
        }
        // If only one of width/height is zero, treat both as auto (0x0)
        Self::normalize_dim_pair(&mut v.width, &mut v.height);
        if !low_power_enforce
            && patch.quality.is_none()
            && (patch.fps.is_some() || patch.bitrate_mbps.is_some())
        {
            v.quality = QualityPreset::from_fps_bitrate(v.fps, v.bitrate_mbps);
        }
    }

    fn apply_web_video_patch(v: &mut VideoSettings, patch: &VideoSettingsPatch) {
        // Independent standalone Web extended-screen video settings
        if let Some(wq) = patch.web_quality {
            let (f, b) = wq.defaults();
            v.web_fps = f;
            v.web_bitrate_mbps = b;
            v.web_quality = wq;
        }
        if let Some(ww) = patch.web_width {
            v.web_width = if ww >= 320 {
                ww.clamp(320, 3840) & !1
            } else {
                0
            };
        }
        if let Some(wh) = patch.web_height {
            v.web_height = if wh >= 240 {
                wh.clamp(240, 2160) & !1
            } else {
                0
            };
        }
        Self::normalize_dim_pair(&mut v.web_width, &mut v.web_height);
        if let Some(wfps) = patch.web_fps {
            v.web_fps = wfps.clamp(5, 120);
        }
        if let Some(wbr) = patch.web_bitrate_mbps {
            v.web_bitrate_mbps = wbr.clamp(2, 60);
        }
        if let Some(whidpi) = patch.web_hidpi {
            v.web_hidpi = Self::normalize_hidpi(whidpi);
        }
        if let Some(wedge) = patch.web_max_pixel_edge {
            v.web_max_pixel_edge = Self::normalize_pixel_edge(wedge);
        }
        if patch.web_quality.is_none()
            && (patch.web_fps.is_some() || patch.web_bitrate_mbps.is_some())
        {
            v.web_quality = QualityPreset::from_fps_bitrate(v.web_fps, v.web_bitrate_mbps);
        }
    }

    fn update_low_power_snapshot_from_patch(
        &self,
        patch: &VideoSettingsPatch,
        desired: (u32, u32, u32, u32),
    ) {
        let (persist_ipad_fps, persist_ipad_br, persist_ipad_hidpi, persist_ipad_edge) = desired;
        if let Ok(mut snap) = self.low_power_snapshot.lock() {
            if let Some(ref mut s) = *snap {
                if patch.quality.is_some() || patch.fps.is_some() {
                    s.fps = persist_ipad_fps;
                }
                if patch.quality.is_some() || patch.bitrate_mbps.is_some() {
                    s.bitrate_mbps = persist_ipad_br;
                }
                if patch.hidpi.is_some() {
                    s.hidpi = persist_ipad_hidpi;
                }
                if patch.max_pixel_edge.is_some() {
                    s.max_pixel_edge = persist_ipad_edge;
                }
            }
        }
    }

    fn log_video_settings_updated(updated: &VideoSettings) {
        info!(
            "Runtime video settings updated: ipad={}x{} {}fps {}Mbps {}x max_edge={} abr={}; web={}x{} {}fps {}Mbps {}x max_edge={}",
            updated.width,
            updated.height,
            updated.fps,
            updated.bitrate_mbps,
            updated.hidpi,
            updated.max_pixel_edge,
            updated.adaptive_quality,
            updated.web_width,
            updated.web_height,
            updated.web_fps,
            updated.web_bitrate_mbps,
            updated.web_hidpi,
            updated.web_max_pixel_edge,
        );
        crate::debug_trace::record(
            "video",
            "settings_updated",
            serde_json::json!({
                "width": updated.width,
                "height": updated.height,
                "fps": updated.fps,
                "bitrate_mbps": updated.bitrate_mbps,
                "hidpi": updated.hidpi,
                "integer_scale": updated.integer_scale,
                "max_pixel_edge": updated.max_pixel_edge,
                "adaptive_quality": updated.adaptive_quality,
                "half_fps_when_unfocused": updated.half_fps_when_unfocused,
                "quality": updated.quality,
                "web_width": updated.web_width,
                "web_height": updated.web_height,
                "web_fps": updated.web_fps,
                "web_bitrate_mbps": updated.web_bitrate_mbps,
                "web_hidpi": updated.web_hidpi,
                "web_max_pixel_edge": updated.web_max_pixel_edge,
                "web_quality": updated.web_quality,
            }),
        );
    }

    fn record_connected_device_video_prefs(
        &self,
        patch: &VideoSettingsPatch,
        updated: &VideoSettings,
        desired: (u32, u32, u32, u32),
    ) {
        let (persist_ipad_fps, persist_ipad_br, persist_ipad_hidpi, persist_ipad_edge) = desired;
        let connected_fps: Vec<String> = {
            let map = self.sessions.lock().unwrap();
            map.values()
                .filter(|s| s.authorized)
                .filter_map(|s| s.fingerprint.clone())
                .collect()
        };
        let has_dims = patch.width.is_some() || patch.height.is_some();
        let prefs = DevicePreferences {
            width: has_dims.then_some(updated.width),
            height: has_dims.then_some(updated.height),
            fps: if patch.quality.is_some() || patch.fps.is_some() {
                Some(persist_ipad_fps)
            } else {
                None
            },
            bitrate_mbps: if patch.quality.is_some() || patch.bitrate_mbps.is_some() {
                Some(persist_ipad_br)
            } else {
                None
            },
            hidpi: patch.hidpi.map(|_| persist_ipad_hidpi),
            max_pixel_edge: patch.max_pixel_edge.map(|_| persist_ipad_edge),
            adaptive_quality: patch.adaptive_quality.map(|_| updated.adaptive_quality),
        };
        if !prefs.is_empty() {
            for fp in connected_fps {
                if let Err(e) = self.trust_store.update_device_prefs(&fp, prefs.clone()) {
                    warn!("Failed to persist device preferences for {fp}: {e:#}");
                }
            }
        }
    }

    fn reconfigure_active_ipad_captures(&self, updated: &VideoSettings, supports_hidpi: bool) {
        if let Ok(mut lf) = self.last_ipad_web_frame.lock() {
            *lf = None;
        }
        let lp_video = self.is_low_power_video_overridden();
        type SharedCapture = Arc<Mutex<Box<dyn CaptureHandle>>>;
        struct IpadReconfigureTarget {
            key: String,
            w: u32,
            h: u32,
            fps: u32,
            br: u32,
            eff_hidpi: u32,
            eff_edge: u32,
            hdl: SharedCapture,
        }
        let session_targets: Vec<IpadReconfigureTarget> = {
            let map = self.sessions.lock().unwrap();
            map.iter()
                .filter_map(|(k, s)| {
                    let hdl = s.capture.as_ref()?.handle.clone();
                    let dev_prefs = s
                        .fingerprint
                        .as_deref()
                        .and_then(|fp| self.trust_store.get_device(fp))
                        .map(|d| d.prefs);
                    let eff_vs =
                        Self::overlay_device_prefs(updated.clone(), dev_prefs.as_ref(), lp_video);
                    let eff_hidpi = if supports_hidpi { eff_vs.hidpi } else { 1 };
                    let fallback_edge = if eff_vs.max_pixel_edge >= 640 {
                        eff_vs.max_pixel_edge
                    } else {
                        IPAD_MAX_PIXEL_EDGE
                    };
                    let (w, h, eff_edge) = if let Some(ref hs) = s.handshake {
                        let (rw, rh) =
                            Self::resolve_dimensions_for_settings(hs, &eff_vs, supports_hidpi);
                        (rw, rh, Self::effective_ipad_max_pixel_edge(hs, &eff_vs))
                    } else if eff_vs.width >= 320 && eff_vs.height >= 240 {
                        (eff_vs.width, eff_vs.height, fallback_edge)
                    } else {
                        (1024, 768, fallback_edge)
                    };
                    Some(IpadReconfigureTarget {
                        key: k.clone(),
                        w,
                        h,
                        fps: eff_vs.fps,
                        br: eff_vs.bitrate_mbps,
                        eff_hidpi,
                        eff_edge,
                        hdl,
                    })
                })
                .collect()
        };
        for t in session_targets {
            self.notify_lifecycle_wakeup();
            if let Ok(mut g) = t.hdl.lock() {
                if let Err(e) = g.reconfigure(t.w, t.h, t.fps, t.br, t.eff_hidpi, t.eff_edge) {
                    let err_msg = format!("{e:#}");
                    crate::log_events::emit(
                        crate::log_events::LogEvent::LiveVideoReconfigureFailed {
                            session: crate::log_events::Sensitive(t.key.as_str()),
                            err: crate::log_events::Scrubbed(&err_msg),
                        },
                    );
                }
            }
            self.notify_lifecycle_wakeup();
        }
    }

    fn reconfigure_standalone_web_capture(&self, updated: &VideoSettings, supports_hidpi: bool) {
        let standalone_hdl = {
            let guard = self.standalone_web_capture.lock().unwrap();
            guard.as_ref().map(|c| c.handle.clone())
        };
        if let Some(hdl) = standalone_hdl {
            if let Ok(mut lf) = self.last_standalone_web_frame.lock() {
                *lf = None;
            }
            let (w, h) = self.resolve_web_dimensions(updated);
            let web_hidpi = if supports_hidpi { updated.web_hidpi } else { 1 };
            let web_edge = Self::effective_web_max_pixel_edge(updated);
            self.notify_lifecycle_wakeup();
            if let Ok(mut g) = hdl.lock() {
                if let Err(e) = g.reconfigure(
                    w,
                    h,
                    updated.web_fps,
                    updated.web_bitrate_mbps,
                    web_hidpi,
                    web_edge,
                ) {
                    warn!("Live standalone Web capture reconfigure failed: {e:#}");
                }
            }
            self.notify_lifecycle_wakeup();
        }
    }

    fn reconfigure_custom_web_captures(&self, updated: &VideoSettings, supports_hidpi: bool) {
        let custom_hdls: Vec<(String, super::flow_control::SharedCaptureHandle, (u32, u32))> = {
            let guard = self.custom_web_captures.lock().unwrap();
            guard
                .iter()
                .map(|(tid, c)| {
                    let sz = c
                        .actual_size
                        .lock()
                        .map(|g| *g)
                        .unwrap_or((updated.web_width, updated.web_height));
                    (tid.clone(), c.handle.clone(), sz)
                })
                .collect()
        };
        if custom_hdls.is_empty() {
            return;
        }
        let web_hidpi = if supports_hidpi { updated.web_hidpi } else { 1 };
        let web_edge = Self::effective_web_max_pixel_edge(updated);
        for (tid, hdl, (cur_w, cur_h)) in custom_hdls {
            let (rw, rh) = if tid == "independent" || tid == "main" {
                self.resolve_web_dimensions(updated)
            } else if cur_w >= 320 && cur_h >= 240 {
                (cur_w, cur_h)
            } else {
                self.resolve_web_dimensions(updated)
            };
            if let Ok(mut g) = hdl.lock() {
                if let Err(e) = g.reconfigure(
                    rw,
                    rh,
                    updated.web_fps,
                    updated.web_bitrate_mbps,
                    web_hidpi,
                    web_edge,
                ) {
                    warn!("Live custom Web capture ({tid}) reconfigure failed: {e:#}");
                }
            }
        }
        self.notify_lifecycle_wakeup();
    }

    fn reconfigure_active_web_captures(&self, updated: &VideoSettings, supports_hidpi: bool) {
        self.bump_web_source_epoch();
        if let Ok(mut clf) = self.custom_web_last_frames.lock() {
            clf.clear();
        }
        self.reconfigure_standalone_web_capture(updated, supports_hidpi);
        self.reconfigure_custom_web_captures(updated, supports_hidpi);
    }

    fn patch_persisted_ipad_video(
        c: &mut UserConfigFile,
        patch: &VideoSettingsPatch,
        updated: &VideoSettings,
        desired: (u32, u32, u32, u32),
    ) {
        let (persist_ipad_fps, persist_ipad_br, persist_ipad_hidpi, persist_ipad_edge) = desired;
        if patch.width.is_some() || patch.height.is_some() {
            c.ipad.width = updated.width;
            c.ipad.height = updated.height;
        }
        if patch.quality.is_some() || patch.fps.is_some() {
            c.ipad.fps = persist_ipad_fps;
        }
        if patch.quality.is_some() || patch.bitrate_mbps.is_some() {
            c.ipad.bitrate_mbps = persist_ipad_br;
        }
        if patch.hidpi.is_some() {
            c.ipad.hidpi = persist_ipad_hidpi;
        }
        if patch.integer_scale.is_some() {
            c.ipad.integer_scale = updated.integer_scale;
        }
        if patch.max_pixel_edge.is_some() {
            c.ipad.max_pixel_edge = persist_ipad_edge;
        }
        if patch.adaptive_quality.is_some() {
            c.ipad.adaptive_quality = updated.adaptive_quality;
        }
        if patch.abr_sensitivity.is_some() {
            c.ipad.abr_sensitivity = updated.abr_sensitivity;
        }
        if patch.half_fps_when_unfocused.is_some() {
            c.ipad.half_fps_when_unfocused = updated.half_fps_when_unfocused;
        }
    }

    fn patch_persisted_web_video(
        c: &mut UserConfigFile,
        patch: &VideoSettingsPatch,
        updated: &VideoSettings,
    ) {
        if patch.web_width.is_some() {
            c.web.width = updated.web_width;
        }
        if patch.web_height.is_some() {
            c.web.height = updated.web_height;
        }
        if patch.web_quality.is_some() || patch.web_fps.is_some() {
            c.web.fps = updated.web_fps;
        }
        if patch.web_quality.is_some() || patch.web_bitrate_mbps.is_some() {
            c.web.bitrate_mbps = updated.web_bitrate_mbps;
        }
        if patch.web_hidpi.is_some() {
            c.web.hidpi = updated.web_hidpi;
        }
        if patch.web_max_pixel_edge.is_some() {
            c.web.max_pixel_edge = updated.web_max_pixel_edge;
        }
    }

    fn persist_video_settings_patch(
        &self,
        patch: &VideoSettingsPatch,
        updated: &VideoSettings,
        desired: (u32, u32, u32, u32),
        affects_ipad: bool,
        affects_web: bool,
    ) {
        let clears_preset = affects_ipad
            || affects_web
            || patch.adaptive_quality.is_some()
            || patch.abr_sensitivity.is_some()
            || patch.half_fps_when_unfocused.is_some();
        if clears_preset {
            *self.active_preset.lock().unwrap() = None;
        }
        // Only patch fields explicitly included in `patch` so temporary CLI overrides
        // (e.g. `--fps 60` or `--bitrate-mbps 24`) never leak into `~/.config/idis.yaml`
        // when the user updates an unrelated field.
        self.persist_config_patch(|c| {
            if clears_preset {
                c.active_preset = None;
            }
            Self::patch_persisted_ipad_video(c, patch, updated, desired);
            Self::patch_persisted_web_video(c, patch, updated);
        });
    }

    fn update_video_settings_inner(
        &self,
        patch: VideoSettingsPatch,
        persist: bool,
        record_device_prefs: bool,
    ) -> Result<VideoSettings> {
        let affects_ipad = Self::patch_affects_ipad(&patch);
        let affects_web = Self::patch_affects_web(&patch);
        let low_power_enforce = persist && self.is_low_power_video_overridden();
        let lpp_video = low_power_enforce.then(|| self.low_power_policy());
        let (updated, desired) = {
            let mut v = self.video.lock().unwrap();
            let desired = Self::apply_ipad_rate_and_hidpi_patch(
                &mut v,
                &patch,
                low_power_enforce,
                lpp_video.as_ref(),
            );
            Self::apply_ipad_layout_and_flags_patch(&mut v, &patch, low_power_enforce);
            Self::apply_web_video_patch(&mut v, &patch);
            (v.clone(), desired)
        };
        if low_power_enforce {
            self.update_low_power_snapshot_from_patch(&patch, desired);
        }
        if affects_ipad {
            // Bump iPad generation so iPad ABR controllers reset cleanly to Tier 0 for the new target.
            self.ipad_video_settings_gen.fetch_add(1, Ordering::AcqRel);
        }
        if affects_web {
            // Bump Web generation independently so standalone Web ABR resets cleanly without cross-talk.
            self.web_video_settings_gen.fetch_add(1, Ordering::AcqRel);
        }

        Self::log_video_settings_updated(&updated);

        let supports_hidpi = self.backend.supports_hidpi();
        // Record updated iPad preferences onto currently connected trusted devices so each device
        // reconnects with its saved preferences automatically in `~/.config/idis.yaml`.
        if (affects_ipad || patch.adaptive_quality.is_some()) && record_device_prefs {
            self.record_connected_device_video_prefs(&patch, &updated, desired);
        }
        // Hot-reconfigure active iPad captures only when iPad-affecting parameters changed,
        // respecting each trusted device's persisted `DevicePreferences` overlay (P2-B2).
        if affects_ipad {
            self.reconfigure_active_ipad_captures(&updated, supports_hidpi);
        }
        // Hot-reconfigure standalone Web capture only when Web-affecting parameters changed.
        if affects_web {
            self.reconfigure_active_web_captures(&updated, supports_hidpi);
        }
        if persist {
            self.persist_video_settings_patch(&patch, &updated, desired, affects_ipad, affects_web);
        }
        Ok(updated)
    }

    pub(super) fn resolve_host_main_dimensions(&self) -> (u32, u32) {
        let main_id = self.backend.main_display_id();
        if let Some((_, _, mw, mh)) = self
            .backend
            .display_bounds(main_id)
            .filter(|(_, _, w, h)| *w >= 320 && *h >= 240)
        {
            return (mw.clamp(320, 3840) & !1, mh.clamp(240, 2160) & !1);
        }
        (1280, 720)
    }

    pub(super) fn resolve_web_dimensions(&self, v: &VideoSettings) -> (u32, u32) {
        if v.web_width >= 320 && v.web_height >= 240 {
            return (
                v.web_width.clamp(320, 3840) & !1,
                v.web_height.clamp(240, 2160) & !1,
            );
        }
        // Auto (0x0): follow the host main display's resolution cleanly (used for Main screen,
        // Independent virtual display, and FollowIpad fallback when no iPad is connected).
        self.resolve_host_main_dimensions()
    }


    pub fn polling_config(&self) -> PollingConfigSection {
        self.polling.lock().unwrap().clone()
    }

    pub fn update_polling_config(&self, patch: PollingPatch) -> PollingConfigSection {
        let lp_polling = self.is_low_power_polling_overridden();
        if lp_polling {
            // Keep runtime polling clamped to low_power_defaults(), while persisting user edits
            // to `persisted_baseline` and updating `low_power_snapshot` so exiting low_power
            // applies them cleanly without CFG-4 divergence (Iter-7 P2-C2).
            let mut next_base = self
                .low_power_snapshot
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|s| s.polling.clone()))
                .unwrap_or_else(|| self.persisted_baseline.lock().unwrap().polling.clone());
            if let Some(v) = patch.main_loop_ms {
                next_base.main_loop_ms = v;
            }
            if let Some(v) = patch.cursor_poll_ms {
                next_base.cursor_poll_ms = v;
            }
            if let Some(v) = patch.usb_retry_ms {
                next_base.usb_retry_ms = v;
            }
            if let Some(v) = patch.admin_poll_ms {
                next_base.admin_poll_ms = v;
            }
            next_base.normalize();
            if let Ok(mut snap) = self.low_power_snapshot.lock() {
                if let Some(ref mut s) = *snap {
                    s.polling = next_base.clone();
                }
            }
            self.persist_config_patch(|c| {
                if patch.main_loop_ms.is_some() {
                    c.polling.main_loop_ms = next_base.main_loop_ms;
                }
                if patch.cursor_poll_ms.is_some() {
                    c.polling.cursor_poll_ms = next_base.cursor_poll_ms;
                }
                if patch.usb_retry_ms.is_some() {
                    c.polling.usb_retry_ms = next_base.usb_retry_ms;
                }
                if patch.admin_poll_ms.is_some() {
                    c.polling.admin_poll_ms = next_base.admin_poll_ms;
                }
            });
            return self.polling.lock().unwrap().clone();
        }
        let updated = {
            let mut p = self.polling.lock().unwrap();
            if let Some(v) = patch.main_loop_ms {
                p.main_loop_ms = v;
            }
            if let Some(v) = patch.cursor_poll_ms {
                p.cursor_poll_ms = v;
            }
            if let Some(v) = patch.usb_retry_ms {
                p.usb_retry_ms = v;
            }
            if let Some(v) = patch.admin_poll_ms {
                p.admin_poll_ms = v;
            }
            p.normalize();
            p.clone()
        };
        info!(
            "Runtime polling config updated: main_loop={}ms, cursor={}ms, usb_retry={}ms, admin={}ms",
            updated.main_loop_ms,
            updated.cursor_poll_ms,
            updated.usb_retry_ms,
            updated.admin_poll_ms,
        );
        self.persist_config_patch(|c| {
            if patch.main_loop_ms.is_some() {
                c.polling.main_loop_ms = updated.main_loop_ms;
            }
            if patch.cursor_poll_ms.is_some() {
                c.polling.cursor_poll_ms = updated.cursor_poll_ms;
            }
            if patch.usb_retry_ms.is_some() {
                c.polling.usb_retry_ms = updated.usb_retry_ms;
            }
            if patch.admin_poll_ms.is_some() {
                c.polling.admin_poll_ms = updated.admin_poll_ms;
            }
        });
        updated
    }

    pub fn reset_polling_config(&self) -> PollingConfigSection {
        let std_default = PollingConfigSection::default();
        let target = if self.is_low_power_polling_overridden() {
            self.low_power_policy().polling
        } else {
            std_default.clone()
        };
        *self.polling.lock().unwrap() = target.clone();
        if let Ok(mut snap) = self.low_power_snapshot.lock() {
            if let Some(ref mut s) = *snap {
                s.polling = std_default.clone();
            }
        }
        info!(
            "Runtime polling config reset: main_loop={}ms, cursor={}ms, usb_retry={}ms, admin={}ms",
            target.main_loop_ms, target.cursor_poll_ms, target.usb_retry_ms, target.admin_poll_ms,
        );
        // Always persist standard defaults to disk baseline (CFG-4: never clobber baseline with
        // low-power polling defaults when resetting while `low_power == true`; Iter-6 P2-C3).
        self.persist_config_patch(|c| c.polling = std_default);
        target
    }

    pub fn list_presets(&self) -> (Option<String>, Vec<ConfigPreset>) {
        let active = self.active_preset.lock().unwrap().clone();
        let list = self.presets.lock().unwrap().clone();
        (active, list)
    }

    /// Snapshot current runtime configuration into a named preset and persist to `~/.config/idis.yaml`.
    pub fn save_current_as_preset(&self, raw_name: &str) -> Result<ConfigPreset> {
        self.save_current_as_preset_with_overwrite(raw_name, true)
    }

    pub fn save_current_as_preset_with_overwrite(
        &self,
        raw_name: &str,
        overwrite: bool,
    ) -> Result<ConfigPreset> {
        if self.is_config_corrupt() {
            return Err(anyhow!(
                "当前配置文件格式有误，请先在「配置文件」卡片中修复并保存后再管理预设"
            ));
        }
        let name = ConfigPreset::sanitize_name(raw_name)?;
        let _tx = self.config_tx_lock.lock().unwrap();
        let current = self.export_user_config();
        let mut preset = ConfigPreset::from_user_config(name.clone(), &current);
        preset.validate_and_normalize()?;

        let mut next_presets = self.presets.lock().unwrap().clone();
        if let Some(pos) = next_presets.iter().position(|p| p.name == name) {
            if !overwrite {
                return Err(anyhow!("预设名称已存在：{name}"));
            }
            next_presets[pos] = preset.clone();
        } else {
            if next_presets.len() >= MAX_CUSTOM_PRESETS {
                return Err(anyhow!("自定义预设数量已达上限（{MAX_CUSTOM_PRESETS}）"));
            }
            next_presets.push(preset.clone());
        }

        if let Some(ref path) = self.config_path {
            let _guard = self.settings_save_lock.lock().unwrap();
            let mut to_write = self.persisted_baseline.lock().unwrap().clone();
            to_write.trusted_devices = self.trust_store.list();
            to_write.presets = next_presets.clone();
            to_write.active_preset = Some(name.clone());
            save_yaml_file(path, &to_write)?;
            *self.persisted_baseline.lock().unwrap() = to_write;
        } else {
            let mut base = self.persisted_baseline.lock().unwrap();
            base.presets = next_presets.clone();
            base.active_preset = Some(name.clone());
        }
        *self.presets.lock().unwrap() = next_presets;
        *self.active_preset.lock().unwrap() = Some(name.clone());
        info!("Saved current configuration as preset {:?}", name);
        Ok(preset)
    }

    /// Apply a named preset (custom YAML preset takes precedence over built-in starter presets),
    /// hot-updating all live settings and persisting while keeping `trusted_devices` untouched.
    pub fn apply_preset(&self, raw_name: &str) -> Result<UserConfigFile> {
        // Invariant CFG-2: never overwrite a corrupt disk YAML via preset switching.
        if self.is_config_corrupt() {
            return Err(anyhow!(
                "当前配置文件格式有误，请先在「配置文件」卡片中修复并保存后再切换预设"
            ));
        }
        let name = ConfigPreset::sanitize_name(raw_name)?;
        // Invariant CFG-3: hold `config_tx_lock` across preset lookup, baseline/trust snapshot,
        // and disk-first atomic commit so concurrent mutations cannot be clobbered.
        let tx = self.config_tx_lock.lock().unwrap();
        let (chosen, is_custom) = {
            let custom = self.presets.lock().unwrap();
            if let Some(p) = custom.iter().find(|p| p.name == name).cloned() {
                (p, true)
            } else if let Some(p) = ConfigPreset::builtin_presets()
                .into_iter()
                .find(|p| p.name == name)
            {
                (p, false)
            } else {
                return Err(anyhow!("未找到名为 {:?} 的配置预设", name));
            }
        };

        let mut next_cfg = self.export_persisted_config();
        let prev_baseline_allow_input = next_cfg.allow_input;
        next_cfg.presets = self.presets.lock().unwrap().clone();
        next_cfg.virtual_displays = self.export_virtual_display_configs();
        next_cfg.trusted_devices = self.trust_store.list();
        // Clear per-device overrides when explicitly applying a preset so stale per-device prefs
        // never silently defeat the chosen preset on the next ABR tick or device reconnect.
        for dev in &mut next_cfg.trusted_devices {
            dev.prefs = crate::trust::DevicePreferences::default();
        }
        chosen.apply_into_config(&mut next_cfg);
        if !is_custom {
            // Built-in starter presets only tune display/power/polling profiles; preserve the
            // user's persisted `allow_input` preference (matches `ConfigAndPresets.tla`).
            next_cfg.allow_input = prev_baseline_allow_input;
        }
        let applied = self.apply_user_config_locked(tx, next_cfg, true)?;
        info!("Applied configuration preset {:?}", name);
        Ok(applied)
    }

    /// Delete a custom preset from `~/.config/idis.yaml` by name.
    pub fn delete_preset(&self, raw_name: &str) -> Result<bool> {
        if self.is_config_corrupt() {
            return Err(anyhow!(
                "当前配置文件格式有误，请先在「配置文件」卡片中修复并保存后再管理预设"
            ));
        }
        let name = ConfigPreset::sanitize_name(raw_name)?;
        let _tx = self.config_tx_lock.lock().unwrap();
        let mut next_presets = self.presets.lock().unwrap().clone();
        let before = next_presets.len();
        next_presets.retain(|p| p.name != name);
        if next_presets.len() == before {
            return Ok(false);
        }
        let next_active = {
            let cur = self.active_preset.lock().unwrap().clone();
            if cur.as_deref() == Some(name.as_str()) {
                None
            } else {
                cur
            }
        };
        if let Some(ref path) = self.config_path {
            let _guard = self.settings_save_lock.lock().unwrap();
            let mut to_write = self.persisted_baseline.lock().unwrap().clone();
            to_write.trusted_devices = self.trust_store.list();
            to_write.presets = next_presets.clone();
            to_write.active_preset = next_active.clone();
            save_yaml_file(path, &to_write)?;
            *self.persisted_baseline.lock().unwrap() = to_write;
        } else {
            let mut base = self.persisted_baseline.lock().unwrap();
            base.presets = next_presets.clone();
            base.active_preset = next_active.clone();
        }
        *self.presets.lock().unwrap() = next_presets;
        *self.active_preset.lock().unwrap() = next_active;
        info!("Deleted custom configuration preset {:?}", name);
        Ok(true)
    }

    /// Rename a custom preset in `~/.config/idis.yaml` (updating `active_preset` when applicable).
    pub fn rename_preset(&self, raw_old_name: &str, raw_new_name: &str) -> Result<ConfigPreset> {
        if self.is_config_corrupt() {
            return Err(anyhow!(
                "当前配置文件格式有误，请先在「配置文件」卡片中修复并保存后再管理预设"
            ));
        }
        let old_name = ConfigPreset::sanitize_name(raw_old_name)?;
        let new_name = ConfigPreset::sanitize_name(raw_new_name)?;
        let _tx = self.config_tx_lock.lock().unwrap();
        let mut next_presets = self.presets.lock().unwrap().clone();
        let Some(pos) = next_presets.iter().position(|p| p.name == old_name) else {
            return Err(anyhow!("未找到名为 {:?} 的自定义预设（内置预设不可改名）", old_name));
        };
        if old_name != new_name && next_presets.iter().any(|p| p.name == new_name) {
            return Err(anyhow!("已存在名为 {:?} 的自定义预设，请换一个名称", new_name));
        }
        if old_name != new_name
            && ConfigPreset::builtin_presets()
                .iter()
                .any(|p| p.name == new_name)
        {
            return Err(anyhow!("名称 {:?} 与内置预设冲突，请换一个名称", new_name));
        }
        next_presets[pos].name = new_name.clone();
        let updated = next_presets[pos].clone();
        let next_active = {
            let cur = self.active_preset.lock().unwrap().clone();
            if cur.as_deref() == Some(old_name.as_str()) {
                Some(new_name.clone())
            } else {
                cur
            }
        };
        if let Some(ref path) = self.config_path {
            let _guard = self.settings_save_lock.lock().unwrap();
            let mut to_write = self.persisted_baseline.lock().unwrap().clone();
            to_write.trusted_devices = self.trust_store.list();
            to_write.presets = next_presets.clone();
            to_write.active_preset = next_active.clone();
            save_yaml_file(path, &to_write)?;
            *self.persisted_baseline.lock().unwrap() = to_write;
        } else {
            let mut base = self.persisted_baseline.lock().unwrap();
            base.presets = next_presets.clone();
            base.active_preset = next_active.clone();
        }
        *self.presets.lock().unwrap() = next_presets;
        *self.active_preset.lock().unwrap() = next_active;
        info!(
            "Renamed custom configuration preset {:?} -> {:?}",
            old_name, new_name
        );
        Ok(updated)
    }

    pub fn is_low_power(&self) -> bool {
        self.low_power.load(Ordering::Acquire)
    }

    pub fn low_power_policy(&self) -> crate::user_config::LowPowerConfig {
        self.low_power_policy.lock().unwrap().clone()
    }

    pub fn is_low_power_web_paused(&self) -> bool {
        self.is_low_power() && self.low_power_policy().pause_web_sharing
    }

    pub fn is_low_power_p2p_disabled(&self) -> bool {
        self.is_low_power() && self.low_power_policy().disable_p2p
    }

    pub fn is_low_power_auto_screenshot_paused(&self) -> bool {
        self.is_low_power() && self.low_power_policy().pause_auto_screenshot
    }

    pub fn is_low_power_video_overridden(&self) -> bool {
        self.is_low_power() && self.low_power_policy().override_video
    }

    pub fn is_low_power_polling_overridden(&self) -> bool {
        self.is_low_power() && self.low_power_policy().apply_low_power_polling
    }

    pub fn is_low_power_trusted_only(&self) -> bool {
        self.is_low_power() && self.low_power_policy().trusted_devices_only
    }

    pub fn capture_low_power_flags(&self) -> u32 {
        if !self.is_low_power() {
            return 0;
        }
        let p = self.low_power_policy();
        let mut flags = 1u32;
        if p.allow_display_sleep {
            flags |= 2;
        }
        if p.hardware_power_efficiency {
            flags |= 4;
        }
        flags
    }

    fn effective_low_power_restore_snapshot(&self) -> LowPowerSnapshot {
        if let Some(snap) = self.low_power_snapshot.lock().unwrap().clone() {
            return snap;
        }
        let base = self.persisted_baseline.lock().unwrap();
        LowPowerSnapshot {
            p2p_relay_enabled: base.p2p_relay_enabled,
            max_web_viewers: base.max_web_viewers,
            fps: base.ipad.fps,
            bitrate_mbps: base.ipad.bitrate_mbps,
            hidpi: base.ipad.hidpi,
            max_pixel_edge: base.ipad.max_pixel_edge,
            polling: base.polling.clone(),
        }
    }

    /// Update the user-customizable Low-Power Mode policy (`low_power_policy`), persist to YAML,
    /// and immediately re-apply active toggles/caps if Low-Power Mode is currently ON.
    pub fn set_low_power_policy(&self, mut next: crate::user_config::LowPowerConfig) {
        let _tx = self.config_tx_lock.lock().unwrap();
        next.normalize();
        let prev = {
            let mut g = self.low_power_policy.lock().unwrap();
            let old = g.clone();
            *g = next.clone();
            old
        };
        if prev != next {
            info!(
                "Runtime setting updated: low_power_policy web_pause={} p2p_off={} shot_pause={} trusted_only={} disp_sleep={} hw_eff={} cursor_backoff={} poll={} video={}({}fps/{}M/{}x/edge={})",
                next.pause_web_sharing,
                next.disable_p2p,
                next.pause_auto_screenshot,
                next.trusted_devices_only,
                next.allow_display_sleep,
                next.hardware_power_efficiency,
                next.idle_cursor_backoff,
                next.apply_low_power_polling,
                next.override_video,
                next.fps,
                next.bitrate_mbps,
                next.hidpi,
                next.max_pixel_edge,
            );
            let next_persist = next.clone();
            self.persist_config_patch(|c| c.low_power_policy = next_persist);
        }
        if self.is_low_power() {
            let base = self.effective_low_power_restore_snapshot();
            if next.trusted_devices_only {
                self.notify_cancel_pending(None, None);
            }
            if next.pause_web_sharing {
                self.revoke_web_controller("low_power_enabled");
                self.set_max_web_viewers_inner(0, false);
            } else if prev.pause_web_sharing {
                self.set_max_web_viewers_inner(base.max_web_viewers, false);
            }
            if next.disable_p2p {
                self.p2p_relay_enabled.store(false, Ordering::Release);
            } else if prev.disable_p2p {
                self.p2p_relay_enabled
                    .store(base.p2p_relay_enabled, Ordering::Release);
            }
            if next.pause_auto_screenshot {
                let _ = self.stop_auto_screenshot("low_power_enabled");
            }
            if next.apply_low_power_polling {
                *self.polling.lock().unwrap() = next.polling.clone();
            } else if prev.apply_low_power_polling {
                *self.polling.lock().unwrap() = base.polling.clone();
            }
            if next.override_video {
                let _ = self.update_video_settings_inner(
                    VideoSettingsPatch {
                        fps: Some(next.fps),
                        bitrate_mbps: Some(next.bitrate_mbps),
                        hidpi: Some(next.hidpi),
                        max_pixel_edge: Some(next.clamp_pixel_edge(base.max_pixel_edge)),
                        ..Default::default()
                    },
                    false,
                    false,
                );
            } else if prev.override_video {
                let _ = self.update_video_settings_inner(
                    VideoSettingsPatch {
                        fps: Some(base.fps),
                        bitrate_mbps: Some(base.bitrate_mbps),
                        hidpi: Some(base.hidpi),
                        max_pixel_edge: Some(base.max_pixel_edge),
                        ..Default::default()
                    },
                    false,
                    false,
                );
            }
            self.apply_low_power_to_captures();
            self.notify_lifecycle_wakeup();
        }
    }

    pub fn set_low_power(&self, enabled: bool) {
        // Explicit user toggle clears any power-policy ownership so charging later won't override it.
        self.power_policy_activated_low_power
            .store(false, Ordering::Release);
        self.set_low_power_inner(enabled, true);
    }

    pub(super) fn set_low_power_runtime(&self, enabled: bool) {
        self.set_low_power_inner(enabled, false);
    }

    fn set_low_power_inner(&self, enabled: bool, persist: bool) {
        let _tx = self.config_tx_lock.lock().unwrap();
        let prev = self.low_power.load(Ordering::Acquire);
        let lpp = self.low_power_policy();
        if enabled && !prev {
            // Populate `low_power_snapshot` BEFORE publishing `low_power = true` so no concurrent
            // reader observes `low_power == true` with `low_power_snapshot == None`.
            let vs = self.video_settings();
            let pol = self.polling_config();
            let mut snap = self.low_power_snapshot.lock().unwrap();
            if snap.is_none() {
                *snap = Some(LowPowerSnapshot {
                    p2p_relay_enabled: self.is_p2p_relay_enabled(),
                    max_web_viewers: self.max_web_viewers(),
                    fps: vs.fps,
                    bitrate_mbps: vs.bitrate_mbps,
                    hidpi: vs.hidpi,
                    max_pixel_edge: vs.max_pixel_edge,
                    polling: pol,
                });
            }
        }
        self.low_power.store(enabled, Ordering::Release);
        if prev != enabled {
            info!("Runtime setting updated: low_power={enabled}");
        }
        if enabled {
            if lpp.pause_web_sharing {
                self.revoke_web_controller("low_power_enabled");
                self.set_max_web_viewers_inner(0, false);
            }
            if lpp.pause_auto_screenshot {
                // Pause any active continuous screenshot worker to eliminate background capture & disk I/O.
                let _ = self.stop_auto_screenshot("low_power_enabled");
            }
            if lpp.trusted_devices_only {
                self.notify_cancel_pending(None, None);
            }
            if lpp.disable_p2p {
                self.p2p_relay_enabled.store(false, Ordering::Release);
            }
            if lpp.apply_low_power_polling {
                *self.polling.lock().unwrap() = lpp.polling.clone();
            }
            if lpp.override_video {
                let base_edge = self
                    .low_power_snapshot
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().map(|s| s.max_pixel_edge))
                    .unwrap_or_else(|| self.video_settings().max_pixel_edge);
                let _ = self.update_video_settings_inner(
                    VideoSettingsPatch {
                        fps: Some(lpp.fps),
                        bitrate_mbps: Some(lpp.bitrate_mbps),
                        hidpi: Some(lpp.hidpi),
                        max_pixel_edge: Some(lpp.clamp_pixel_edge(base_edge)),
                        ..Default::default()
                    },
                    false,
                    false,
                );
            }
            self.apply_low_power_to_captures();
        } else if prev {
            // Reversibly restore pre-low-power runtime settings (from snapshot, or from persisted YAML baseline).
            let restore = self.low_power_snapshot.lock().unwrap().take().unwrap_or_else(|| {
                let base = self.persisted_baseline.lock().unwrap();
                LowPowerSnapshot {
                    p2p_relay_enabled: base.p2p_relay_enabled,
                    max_web_viewers: base.max_web_viewers,
                    fps: base.ipad.fps,
                    bitrate_mbps: base.ipad.bitrate_mbps,
                    hidpi: base.ipad.hidpi,
                    max_pixel_edge: base.ipad.max_pixel_edge,
                    polling: base.polling.clone(),
                }
            });
            self.p2p_relay_enabled
                .store(restore.p2p_relay_enabled, Ordering::Release);
            self.set_max_web_viewers_inner(restore.max_web_viewers, false);
            *self.polling.lock().unwrap() = restore.polling;
            let _ = self.update_video_settings_inner(
                VideoSettingsPatch {
                    fps: Some(restore.fps),
                    bitrate_mbps: Some(restore.bitrate_mbps),
                    hidpi: Some(restore.hidpi),
                    max_pixel_edge: Some(restore.max_pixel_edge),
                    ..Default::default()
                },
                false,
                false,
            );
            self.apply_low_power_to_captures();
        }
        if persist && prev != enabled {
            self.persist_config_patch(|c| {
                c.low_power = enabled;
            });
        }
        drop(_tx);
        self.on_low_power_transition_overlays(prev != enabled);
    }

    fn on_low_power_transition_overlays(&self, changed: bool) {
        if changed {
            if self.is_low_power() {
                if let Ok(mut ripples) = self.click_ripples.lock() {
                    ripples.clear();
                }
            }
            self.push_all_collaboration_overlays();
        }
    }

    pub fn is_input_allowed(&self) -> bool {
        self.allow_input.load(Ordering::Relaxed)
    }

    pub fn is_client_cursor(&self) -> bool {
        self.client_cursor.load(Ordering::Acquire)
    }

    /// Dynamically toggle client-side cursor rendering vs OS-composited cursor on all active iPad captures.
    pub fn set_client_cursor(&self, enabled: bool) {
        self.set_client_cursor_inner(enabled, true);
    }

    fn set_client_cursor_inner(&self, enabled: bool, persist: bool) {
        let prev = self.client_cursor.swap(enabled, Ordering::AcqRel);
        if prev != enabled {
            if let Ok(_g) = self.client_cursor_wake.0.lock() {
                self.client_cursor_wake.1.notify_all();
            }
            info!(
                "Runtime setting updated: client_cursor={enabled} ({})",
                if enabled { "client-telemetry" } else { "composited" }
            );
        }
        if persist
            && (prev != enabled || self.persisted_baseline.lock().unwrap().client_cursor != enabled)
        {
            self.persist_config_patch(|c| c.client_cursor = enabled);
        }
        // Re-sync cursor visibility across iPad + Web captures (preserving composited cursor when
        // an iPad lacks a cursor channel or when a PiP window is watching the iPad) and wake viewers.
        self.sync_web_captures_show_cursor();
    }

    pub fn is_sidecar_touch(&self) -> bool {
        self.sidecar_touch.load(Ordering::Acquire)
    }

    pub fn sidecar_tap_ready(&self) -> Option<bool> {
        self.backend.sidecar_tap_ready()
    }

    /// Install (or clear, with `None`) a synthetic macOS codesign status so protocol-level
    /// integration tests can drive the self-check codesign/TCC-stability evidence path on
    /// platforms without a real macOS `security` toolchain. `None` restores native probing.
    pub fn set_codesign_status_override(
        &self,
        status: Option<crate::macos_codesign::MacosCodesignStatus>,
    ) {
        if let Ok(mut g) = self.codesign_status_override.lock() {
            *g = status;
        }
    }

    pub fn codesign_status_override(&self) -> Option<crate::macos_codesign::MacosCodesignStatus> {
        self.codesign_status_override
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    /// Dynamically toggle macOS Sidecar-style iPad touch (hide cursor during iPad touch; restore to previous screen/position on physical mouse move).
    pub fn set_sidecar_touch(&self, enabled: bool) {
        self.set_sidecar_touch_inner(enabled, true);
    }

    fn set_sidecar_touch_inner(&self, enabled: bool, persist: bool) {
        let prev = self.sidecar_touch.swap(enabled, Ordering::AcqRel);
        if prev != enabled {
            info!("Runtime setting updated: sidecar_touch={enabled}");
        }
        self.backend.set_sidecar_touch_enabled(enabled);
        if persist
            && (prev != enabled || self.persisted_baseline.lock().unwrap().sidecar_touch != enabled)
        {
            self.persist_config_patch(|c| c.sidecar_touch = enabled);
        }
    }

    pub fn is_web_client_cursor(&self) -> bool {
        self.web_client_cursor.load(Ordering::Acquire)
    }

    /// Dynamically toggle client-side cursor overlay vs OS-composited cursor for Web-owned captures.
    pub fn set_web_client_cursor(&self, enabled: bool) {
        self.set_web_client_cursor_inner(enabled, true);
    }

    fn set_web_client_cursor_inner(&self, enabled: bool, persist: bool) {
        let prev = self.web_client_cursor.swap(enabled, Ordering::AcqRel);
        if prev != enabled {
            info!(
                "Runtime setting updated: web_client_cursor={enabled} ({})",
                if enabled { "client-overlay" } else { "composited" }
            );
        }
        if persist
            && (prev != enabled
                || self.persisted_baseline.lock().unwrap().web.client_cursor != enabled)
        {
            self.persist_config_patch(|c| c.web.client_cursor = enabled);
        }
        self.sync_web_captures_show_cursor();
    }

    pub fn is_web_require_approval(&self) -> bool {
        self.web_require_approval.load(Ordering::Acquire)
    }

    pub fn set_web_require_approval(&self, enabled: bool) {
        let prev = self.web_require_approval.swap(enabled, Ordering::AcqRel);
        if prev != enabled {
            info!("Runtime setting updated: web_require_approval={enabled}");
        }
        if prev != enabled || self.persisted_baseline.lock().unwrap().web_require_approval != enabled
        {
            self.persist_config_patch(|c| c.web_require_approval = enabled);
        }
    }

    pub fn gestures_config(&self) -> crate::user_config::EdgeGesturesConfig {
        self.gestures.lock().unwrap().clone()
    }

    pub fn set_gestures_config(
        &self,
        mut cfg: crate::user_config::EdgeGesturesConfig,
    ) -> Result<crate::user_config::EdgeGesturesConfig> {
        cfg.validate_and_normalize()?;
        // Single source of truth: promote any legacy `gestures.screenshot_dir` to top-level `screenshot_dir`
        // and clear the legacy field so YAML never bloats or resurrects cleared paths.
        let promoted_dir = if !cfg.screenshot_dir.is_empty() {
            let d = std::mem::take(&mut cfg.screenshot_dir);
            *self.screenshot_dir.lock().unwrap() = d.clone();
            Some(d)
        } else {
            None
        };
        *self.gestures.lock().unwrap() = cfg.clone();
        if let Ok(mut map) = self.sessions.lock() {
            for sess in map.values_mut() {
                sess.edge_gesture.reset();
            }
        }
        let persisted = cfg.clone();
        self.persist_config_patch(|c| {
            c.gestures = persisted;
            if let Some(d) = promoted_dir {
                c.screenshot_dir = d;
            }
        });
        info!(
            "Runtime setting updated: gestures.enabled={} edge_zone={}% min_swipe={}% move_cursor_on_hotkey={}",
            cfg.enabled, cfg.edge_zone_pct, cfg.min_swipe_pct, cfg.move_cursor_on_hotkey
        );
        Ok(cfg)
    }

    pub fn screenshot_dir(&self) -> String {
        self.screenshot_dir.lock().unwrap().clone()
    }

    pub fn set_screenshot_dir(&self, raw: &str) -> Result<String> {
        let normalized = crate::user_config::normalize_screenshot_dir(raw)?;
        *self.screenshot_dir.lock().unwrap() = normalized.clone();
        if let Ok(mut g) = self.gestures.lock() {
            g.screenshot_dir.clear();
        }
        let persisted = normalized.clone();
        self.persist_config_patch(|c| {
            c.screenshot_dir = persisted;
            c.gestures.screenshot_dir.clear();
        });
        info!("Runtime setting updated: screenshot_dir={normalized:?}");
        Ok(normalized)
    }

    pub fn ffmpeg_path(&self) -> String {
        let cur = self.ffmpeg_path.lock().unwrap().clone();
        if cur.trim().is_empty() {
            "ffmpeg".to_string()
        } else {
            cur
        }
    }

    pub fn set_ffmpeg_path(&self, raw: &str) -> Result<String> {
        let normalized = crate::user_config::normalize_ffmpeg_path(raw)?;
        let effective = if normalized.is_empty() {
            "ffmpeg".to_string()
        } else {
            normalized.clone()
        };
        *self.ffmpeg_path.lock().unwrap() = effective.clone();
        self.persist_config_patch(|c| c.ffmpeg_path = normalized);
        info!("Runtime setting updated: ffmpeg_path={effective:?}");
        Ok(effective)
    }

    pub fn ipad_screen_mode(&self) -> crate::config::IpadScreenMode {
        crate::config::IpadScreenMode::from_u8(self.ipad_screen_mode.load(Ordering::Acquire))
    }

    /// Effective capture mode used for iPad sessions (honors explicit CLI `--mode mirror`,
    /// otherwise maps `ipad_screen_mode` to `Extend` or `Main`).
    pub fn effective_ipad_capture_mode(&self) -> crate::config::CaptureMode {
        if self.config.mode == crate::config::CaptureMode::Mirror {
            crate::config::CaptureMode::Mirror
        } else {
            match self.ipad_screen_mode() {
                crate::config::IpadScreenMode::Extend => crate::config::CaptureMode::Extend,
                crate::config::IpadScreenMode::Main => crate::config::CaptureMode::Main,
            }
        }
    }

    pub fn set_ipad_screen_mode(&self, mode: crate::config::IpadScreenMode) {
        let prev = crate::config::IpadScreenMode::from_u8(
            self.ipad_screen_mode.swap(mode.as_u8(), Ordering::AcqRel),
        );
        self.persist_config_patch(|c| c.ipad_screen_mode = mode);
        if prev != mode {
            info!("Runtime setting updated: ipad_screen_mode={:?}", mode);
            self.restart_default_following_ipad_captures();
        }
    }

    pub fn ipad_mirror_screen(&self) -> String {
        self.ipad_mirror_screen
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "main".to_string())
    }

    pub fn set_ipad_mirror_screen(&self, raw: &str) -> Result<String> {
        self.ensure_screen_target_not_privacy_blocked(raw)?;
        let normalized = crate::user_config::normalize_mirror_screen_id(raw);
        let prev = {
            let mut g = self.ipad_mirror_screen.lock().unwrap();
            let old = g.clone();
            *g = normalized.clone();
            old
        };
        if prev != normalized
            || self.persisted_baseline.lock().unwrap().ipad.mirror_screen != normalized
        {
            let norm_c = normalized.clone();
            self.persist_config_patch(|c| c.ipad.mirror_screen = norm_c);
        }
        if prev != normalized {
            info!("Runtime setting updated: ipad_mirror_screen={normalized}");
            if self.ipad_screen_mode() == crate::config::IpadScreenMode::Main {
                self.restart_default_following_ipad_captures();
            }
        }
        Ok(normalized)
    }

    pub fn web_mirror_screen(&self) -> String {
        self.web_mirror_screen
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "main".to_string())
    }

    pub fn set_web_mirror_screen(&self, raw: &str) -> Result<String> {
        self.ensure_screen_target_not_privacy_blocked(raw)?;
        let normalized = crate::user_config::normalize_mirror_screen_id(raw);
        let prev = {
            let mut g = self.web_mirror_screen.lock().unwrap();
            let old = g.clone();
            *g = normalized.clone();
            old
        };
        if prev != normalized
            || self.persisted_baseline.lock().unwrap().web.mirror_screen != normalized
        {
            let norm_c = normalized.clone();
            self.persist_config_patch(|c| c.web.mirror_screen = norm_c);
        }
        if prev != normalized {
            info!("Runtime setting updated: web_mirror_screen={normalized}");
            if self.web_screen_mode() == crate::config::WebScreenMode::Main {
                self.restart_standalone_web_capture_if_mirror_mode();
            }
        }
        Ok(normalized)
    }

    pub fn set_input_allowed(&self, allowed: bool) {
        let prev = self.allow_input.swap(allowed, Ordering::AcqRel);
        info!("Runtime setting updated: allow_input={allowed}");
        if prev != allowed {
            self.persist_config_patch(|c| c.allow_input = allowed);
            if !allowed {
                self.release_all_stuck_mouse_buttons();
                self.revoke_web_controller("allow_input_disabled");
            }
        }
        let caps = self.backend.capabilities();
        if allowed && caps.accessibility_permission_required && !caps.accessibility_granted {
            crate::log_events::emit(crate::log_events::LogEvent::AccessibilityNotGranted {
                context: crate::log_events::Public("Remote input enabled"),
            });
        }
    }

    pub fn max_extended_screens(&self) -> usize {
        self.max_extended_screens.load(Ordering::Relaxed)
    }

    pub fn set_max_extended_screens(&self, max_screens: usize) {
        let clamped = max_screens.min(32);
        let prev = self.max_extended_screens.swap(clamped, Ordering::AcqRel);
        if prev != clamped {
            info!("Runtime setting updated: max_extended_screens={clamped}");
            self.persist_config_patch(|c| c.max_extended_screens = clamped);
        }
    }

    pub fn max_web_viewers(&self) -> usize {
        self.max_web_viewers.load(Ordering::Relaxed)
    }

    pub fn set_max_web_viewers(&self, max_viewers: usize) {
        let _tx = self.config_tx_lock.lock().unwrap();
        self.set_max_web_viewers_inner(max_viewers, true);
    }

    /// Update runtime `max_web_viewers` without overwriting persisted `idis.yaml` baseline
    /// (used by external port idle auto-close so the user's saved YAML limit is preserved).
    pub fn set_max_web_viewers_runtime(&self, max_viewers: usize) {
        let _tx = self.config_tx_lock.lock().unwrap();
        self.set_max_web_viewers_inner(max_viewers, false);
    }

    /// Re-open runtime `max_web_viewers` from persisted baseline (`>= 1`) without dirtying `idis.yaml`
    /// (CFG-2 safe quick-open when generating/enabling Web viewer QR after idle auto-close or 0 baseline).
    pub fn auto_open_web_viewers_runtime(&self) -> usize {
        let _tx = self.config_tx_lock.lock().unwrap();
        if self.is_low_power_web_paused() {
            return 0;
        }
        let cur = self.max_web_viewers();
        if cur > 0 {
            return cur;
        }
        let baseline_limit = self.persisted_baseline.lock().unwrap().max_web_viewers;
        let target = baseline_limit.max(1);
        self.set_max_web_viewers_inner(target, false);
        self.max_web_viewers()
    }

    fn set_max_web_viewers_inner(&self, max_viewers: usize, persist: bool) {
        let lp_web_paused = self.is_low_power_web_paused();
        let requested = max_viewers.min(128);
        let clamped = if lp_web_paused { 0 } else { requested };
        let prev = self.max_web_viewers.swap(clamped, Ordering::AcqRel);
        if persist && lp_web_paused {
            // Keep runtime Web viewers disabled while low_power pauses Web sharing, but update persisted
            // baseline & low_power_snapshot so explicit changes/resets survive exiting low_power (Iter-7 P2-C2).
            if let Ok(mut snap) = self.low_power_snapshot.lock() {
                if let Some(ref mut s) = *snap {
                    s.max_web_viewers = requested;
                }
            }
            self.persist_config_patch(|c| c.max_web_viewers = requested);
        } else if prev != clamped {
            info!("Runtime setting updated: max_web_viewers={clamped}");
            if persist {
                self.persist_config_patch(|c| c.max_web_viewers = clamped);
            }
        }
        if clamped == 0 {
            if lp_web_paused {
                self.kick_all_web_viewers();
            } else {
                self.kick_regular_web_viewers();
            }
        } else {
            let kicked = {
                let mut subs = self.web_subscribers.lock().unwrap();
                let mut seen_regular = 0usize;
                let mut excess = Vec::new();
                let mut kept = Vec::with_capacity(subs.len());
                for s in subs.drain(..) {
                    if !s.is_preview_only && !s.is_admin_pip {
                        if seen_regular < clamped {
                            seen_regular += 1;
                            kept.push(s);
                        } else {
                            excess.push(s);
                        }
                    } else {
                        kept.push(s);
                    }
                }
                *subs = kept;
                let n = excess.len();
                for s in excess {
                    s.kick();
                }
                n
            };
            if kicked > 0 {
                info!("Disconnected {kicked} excess Web viewer(s) after lowering max_web_viewers to {clamped}");
                self.stop_standalone_web_capture_if_no_viewers();
            }
        }
        self.notify_web_viewer_limit_changed(clamped);
    }

    /// Number of currently active extended screens (authorized iPad sessions + independent virtual Web extended screen if active).
    pub fn active_extended_screens(&self) -> usize {
        let standalone_n = usize::from(
            self.is_web_independent_screen()
                && self.standalone_web_capture.lock().unwrap().is_some(),
        );
        let sess_n = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.authorized)
            .count();
        sess_n + standalone_n
    }

    /// Number of active regular Web viewers subject to `max_web_viewers` quota (excludes Admin popups & Admin PiP).
    pub fn active_web_viewers(&self) -> usize {
        self.web_subscribers
            .lock()
            .unwrap()
            .iter()
            .filter(|s| !s.is_preview_only && !s.is_admin_pip)
            .count()
    }

    /// Number of active subscribers using the external Viewer listener (regular viewers + preview popups; excludes Admin local PiP).
    pub fn active_viewer_port_subscribers(&self) -> usize {
        self.web_subscribers
            .lock()
            .unwrap()
            .iter()
            .filter(|s| !s.is_admin_pip)
            .count()
    }

    pub fn is_auto_max_in_flight(&self) -> bool {
        self.auto_max_in_flight.load(Ordering::Acquire)
    }

    /// Restore live sessions' `flow.max_in_flight` to `2` when returning to auto mode if previously
    /// disabled (`0`) or above transport auto ceiling (`2` for USB, `8` for Wi-Fi; Iter-9 P2-C1).
    fn reset_live_sessions_auto_in_flight(&self) {
        if let Ok(map) = self.sessions.lock() {
            for sess in map.values() {
                let max_bound = crate::abr::InFlightController::max_window_for_transport(sess.is_usb);
                let cur = sess.flow.max_in_flight();
                if cur == 0 || cur > max_bound {
                    sess.flow.set_max_in_flight(2);
                }
            }
        }
    }

    pub fn set_auto_max_in_flight(&self, auto: bool) {
        let prev = self.auto_max_in_flight.swap(auto, Ordering::AcqRel);
        if auto {
            self.reset_live_sessions_auto_in_flight();
        } else {
            let fixed = self.max_in_flight();
            if let Ok(map) = self.sessions.lock() {
                for sess in map.values() {
                    sess.flow.set_max_in_flight(fixed);
                }
            }
        }
        if prev != auto {
            info!(
                "Runtime setting updated: auto_max_in_flight={auto} (manual_fallback={})",
                self.max_in_flight()
            );
            self.persist_config_patch(|c| c.auto_max_in_flight = auto);
        }
    }

    pub fn max_in_flight(&self) -> u32 {
        self.max_in_flight.load(Ordering::Relaxed)
    }

    /// Initial per-session in-flight limit (starts at 2 in auto mode, or fixed value when manual).
    pub(super) fn initial_session_max_in_flight(&self) -> u32 {
        if self.is_auto_max_in_flight() {
            2
        } else {
            self.max_in_flight()
        }
    }

    pub fn set_max_in_flight(&self, max_in_flight: u32) {
        let clamped = max_in_flight.min(12);
        self.auto_max_in_flight.store(false, Ordering::Release);
        self.max_in_flight.store(clamped, Ordering::Relaxed);
        if let Ok(map) = self.sessions.lock() {
            for sess in map.values() {
                sess.flow.set_max_in_flight(clamped);
            }
        }
        info!("Runtime setting updated: max_in_flight={clamped} (manual)");
        self.persist_config_patch(|c| {
            c.auto_max_in_flight = false;
            c.max_in_flight = clamped;
        });
    }

    /// Clear saved per-device display/quality overrides for a trusted device fingerprint and
    /// hot-apply global settings to any currently active session matching that fingerprint.
    pub fn clear_trusted_device_prefs_and_save(&self, fingerprint: &str) -> Result<bool> {
        let Some(norm_fp) = crate::trust::normalize_fingerprint(fingerprint) else {
            return Ok(false);
        };
        let cleared = self.mutate_trust_store_and_save(|ts| {
            let cleared = ts.clear_device_prefs(&norm_fp)?;
            Ok((cleared, cleared))
        })?;
        if cleared {
            self.ipad_video_settings_gen.fetch_add(1, Ordering::AcqRel);
            let vs = self.video_settings();
            let supports_hidpi = self.backend.supports_hidpi();
            let eff_hidpi = if supports_hidpi { vs.hidpi } else { 1 };
            type SharedCapture = Arc<Mutex<Box<dyn CaptureHandle>>>;
            let targets: Vec<(String, u32, u32, u32, SharedCapture)> = {
                let map = self.sessions.lock().unwrap();
                map.iter()
                    .filter(|(_, s)| {
                        s.fingerprint
                            .as_deref()
                            .is_some_and(|fp| fp.eq_ignore_ascii_case(&norm_fp))
                    })
                    .filter_map(|(k, s)| {
                        let hdl = s.capture.as_ref()?.handle.clone();
                        let (w, h, edge) = if let Some(ref hs) = s.handshake {
                            let (rw, rh) =
                                Self::resolve_dimensions_for_settings(hs, &vs, supports_hidpi);
                            (rw, rh, Self::effective_ipad_max_pixel_edge(hs, &vs))
                        } else {
                            (1024, 768, IPAD_MAX_PIXEL_EDGE)
                        };
                        Some((k.clone(), w, h, edge, hdl))
                    })
                    .collect()
            };
            for (key, w, h, edge, hdl) in targets {
                self.notify_lifecycle_wakeup();
                if let Ok(mut g) = hdl.lock() {
                    if let Err(e) = g.reconfigure(w, h, vs.fps, vs.bitrate_mbps, eff_hidpi, edge) {
                        warn!("[{key}] Live reconfigure after clearing device prefs failed: {e:#}");
                    }
                }
                self.notify_lifecycle_wakeup();
            }
            info!("Cleared saved per-device preferences for {norm_fp}");
        }
        Ok(cleared)
    }

    /// Total active authorized screen connections (iPad Wi-Fi + USB sessions + Web extended-screen viewers).
    pub fn total_screen_connections(&self) -> usize {
        let sess_n = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.authorized)
            .count();
        let web_n = self.web_subscribers.lock().unwrap().len();
        sess_n + web_n
    }

}
