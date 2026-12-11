//! Hybrid Bluetooth Proximity Engine (BLE passive primary + Classic BT on-demand range check).
//!
//! Design goals:
//! - Zero wakeups / zero Bluetooth radio usage when disabled.
//! - In `Hybrid` mode (default): stays purely on passive BLE (`CoreBluetooth`) while signal is
//!   clearly within the safe zone; triggers a short, bounded Classic BT (`IOBluetooth`) ACL probe
//!   ONLY when BLE weakens toward the away/return threshold, goes stale (e.g. iOS RPA rotation),
//!   or when only a Classic BT MAC is bound.
//! - Edge-triggered actions with EWMA smoothing + consecutive-hit debounce + Schmitt-trigger
//!   hysteresis (`return_drop_pct < away_drop_pct`):
//!   - `Nearby -> Away`: disconnects the bound active iPad session(s) cleanly (**never** blacklists
//!     or refuses future manual reconnects).
//!   - `Away -> Nearby`: if `reopen_wifi_on_return` is enabled and the iPad Wi-Fi listener was
//!     closed, automatically re-opens the Wi-Fi listener + Bonjour so the iPad can reconnect.

use crate::platform::{BluetoothDeviceCandidate, DisplayBackend};
use crate::user_config::{
    BluetoothProbeMode, BluetoothProximityBinding, BluetoothProximityConfig,
};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Convert RSSI in dBm (`-100..=-30`) into an intuitive `0.0..=100.0` signal strength percentage.
pub fn rssi_to_strength_pct(rssi_dbm: f64) -> f64 {
    ((rssi_dbm.clamp(-100.0, -30.0) + 100.0) / 70.0) * 100.0
}

/// Compute relative signal strength drop percentage (`0.0..=100.0`) compared to `baseline_rssi_dbm`.
pub fn compute_drop_pct(baseline_rssi_dbm: i32, current_rssi_dbm: f64) -> f64 {
    let base_s = rssi_to_strength_pct(baseline_rssi_dbm as f64).max(1.0);
    let cur_s = rssi_to_strength_pct(current_rssi_dbm);
    if cur_s >= base_s {
        0.0
    } else {
        ((base_s - cur_s) / base_s * 100.0).clamp(0.0, 100.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProximityPresence {
    Unknown,
    Nearby,
    Away,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProximityAction {
    None,
    /// Edge-triggered on transition to `Away`: disconnect matching active iPad session(s).
    /// Never blacklists or rejects subsequent connections.
    DisconnectIpad,
    /// Edge-triggered on transition `Away -> Nearby`: reopen Wi-Fi listener if closed.
    ReturnedNearby { reopen_wifi: bool },
}

#[derive(Debug, Clone, Serialize)]
pub struct BluetoothBindingRuntimeStatus {
    pub id: String,
    pub enabled: bool,
    pub label: String,
    pub device_fingerprint: Option<String>,
    pub mode: BluetoothProbeMode,
    pub state: ProximityPresence,
    pub current_rssi_dbm: Option<i32>,
    pub smoothed_rssi_dbm: Option<f64>,
    pub current_strength_pct: Option<f64>,
    pub baseline_rssi_dbm: i32,
    pub baseline_strength_pct: f64,
    pub drop_pct: Option<f64>,
    /// `"ble"` | `"classic"` | `"idle"` | `"missing"`
    pub last_source: String,
    pub weak_streak: u8,
    pub strong_streak: u8,
    pub classic_probes: u64,
    pub away_disconnects: u64,
    pub return_reopens: u64,
    pub last_checked_unix: u64,
    pub last_transition_unix: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BluetoothProximityStatusSnapshot {
    pub supported: bool,
    pub permission: String,
    pub enabled: bool,
    pub ble_scanning: bool,
    pub bindings: Vec<BluetoothBindingRuntimeStatus>,
}

#[derive(Debug, Clone)]
pub struct BindingEvalState {
    pub state: ProximityPresence,
    pub current_rssi_dbm: Option<i32>,
    pub smoothed_rssi_dbm: Option<f64>,
    pub drop_pct: Option<f64>,
    pub last_source: String,
    pub weak_streak: u8,
    pub strong_streak: u8,
    pub classic_probes: u64,
    pub away_disconnects: u64,
    pub return_reopens: u64,
    pub last_checked_at: Option<Instant>,
    pub last_checked_unix: u64,
    pub last_transition_unix: Option<u64>,
}

impl Default for BindingEvalState {
    fn default() -> Self {
        Self {
            state: ProximityPresence::Unknown,
            current_rssi_dbm: None,
            smoothed_rssi_dbm: None,
            drop_pct: None,
            last_source: "idle".to_string(),
            weak_streak: 0,
            strong_streak: 0,
            classic_probes: 0,
            away_disconnects: 0,
            return_reopens: 0,
            last_checked_at: None,
            last_checked_unix: 0,
            last_transition_unix: None,
        }
    }
}

impl BindingEvalState {
    pub fn to_status(&self, cfg: &BluetoothProximityBinding) -> BluetoothBindingRuntimeStatus {
        let cur_strength = self
            .smoothed_rssi_dbm
            .or_else(|| self.current_rssi_dbm.map(|v| v as f64))
            .map(|r| (rssi_to_strength_pct(r) * 10.0).round() / 10.0);
        let base_strength = (rssi_to_strength_pct(cfg.baseline_rssi_dbm as f64) * 10.0).round() / 10.0;
        BluetoothBindingRuntimeStatus {
            id: cfg.id.clone(),
            enabled: cfg.enabled,
            label: cfg.label.clone(),
            device_fingerprint: cfg.device_fingerprint.clone(),
            mode: cfg.mode,
            state: self.state,
            current_rssi_dbm: self.current_rssi_dbm,
            smoothed_rssi_dbm: self.smoothed_rssi_dbm.map(|v| (v * 10.0).round() / 10.0),
            current_strength_pct: cur_strength,
            baseline_rssi_dbm: cfg.baseline_rssi_dbm,
            baseline_strength_pct: base_strength,
            drop_pct: self.drop_pct.map(|v| (v * 10.0).round() / 10.0),
            last_source: self.last_source.clone(),
            weak_streak: self.weak_streak,
            strong_streak: self.strong_streak,
            classic_probes: self.classic_probes,
            away_disconnects: self.away_disconnects,
            return_reopens: self.return_reopens,
            last_checked_unix: self.last_checked_unix,
            last_transition_unix: self.last_transition_unix,
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Evaluate one proximity polling tick for `binding` using `backend` (Hybrid BLE + Classic BT).
///
/// `has_active_matching_ipad`: whether an authorized iPad session matching this binding is currently
/// connected (used to skip unnecessary Classic BT probing when idle & no device is Away).
/// `force_probe`: true when the user clicked "立即测距" / "设为当前基准" in the Admin UI.
pub fn evaluate_binding_tick(
    binding: &BluetoothProximityBinding,
    st: &mut BindingEvalState,
    backend: &dyn DisplayBackend,
    has_active_matching_ipad: bool,
    force_probe: bool,
) -> ProximityAction {
    const HYBRID_MARGIN_PCT: f64 = 8.0;
    const CLASSIC_PROBE_TIMEOUT_MS: u32 = 1800;

    let now = Instant::now();
    let now_unix = unix_now_secs();
    st.last_checked_at = Some(now);
    st.last_checked_unix = now_unix;

    let has_ble = binding.ble_id.as_deref().is_some_and(|s| !s.is_empty());
    let has_classic = binding.classic_mac.as_deref().is_some_and(|s| !s.is_empty());
    if !has_ble && !has_classic {
        st.last_source = "idle".to_string();
        return ProximityAction::None;
    }

    let ble_fresh_limit_ms = binding.poll_interval_secs.saturating_mul(2_500).max(12_000);
    let mut sample: Option<(i32, &'static str)> = None;

    match binding.mode {
        BluetoothProbeMode::Ble => {
            if let Some(ble_id) = binding.ble_id.as_deref() {
                if let Some(s) = backend.get_ble_rssi(ble_id) {
                    if s.age_ms <= ble_fresh_limit_ms {
                        sample = Some((s.rssi_dbm, "ble"));
                    }
                }
            }
        }
        BluetoothProbeMode::Classic => {
            let should_probe = force_probe
                || has_active_matching_ipad
                || st.state == ProximityPresence::Away;
            if !should_probe {
                st.last_source = "idle".to_string();
                return ProximityAction::None;
            }
            if let Some(mac) = binding.classic_mac.as_deref() {
                st.classic_probes = st.classic_probes.saturating_add(1);
                if let Some(rssi) = backend.probe_classic_bt_rssi(mac, CLASSIC_PROBE_TIMEOUT_MS) {
                    sample = Some((rssi, "classic"));
                }
            }
        }
        BluetoothProbeMode::Hybrid => {
            // 1) BLE primary fast path (passive, zero Classic BT disruption)
            let mut ble_decisive = false;
            if let Some(ble_id) = binding.ble_id.as_deref() {
                if let Some(s) = backend.get_ble_rssi(ble_id) {
                    if s.age_ms <= ble_fresh_limit_ms {
                        let ble_drop = compute_drop_pct(binding.baseline_rssi_dbm, s.rssi_dbm as f64);
                        sample = Some((s.rssi_dbm, "ble"));
                        if !force_probe {
                            match st.state {
                                ProximityPresence::Unknown | ProximityPresence::Nearby => {
                                    let safe_ceiling =
                                        (binding.away_drop_pct as f64 - HYBRID_MARGIN_PCT).max(0.0);
                                    if ble_drop < safe_ceiling {
                                        ble_decisive = true;
                                    }
                                }
                                ProximityPresence::Away => {
                                    let away_floor =
                                        (binding.return_drop_pct as f64 + HYBRID_MARGIN_PCT).min(100.0);
                                    if ble_drop > away_floor {
                                        ble_decisive = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 2) Precision Classic BT distance check ONLY when BLE is near/crossing threshold,
            //    stale/missing, or no BLE ID is bound (and monitoring is active or forced).
            let need_classic = has_classic
                && !ble_decisive
                && (force_probe || has_active_matching_ipad || st.state == ProximityPresence::Away || has_ble);
            if need_classic {
                if let Some(mac) = binding.classic_mac.as_deref() {
                    st.classic_probes = st.classic_probes.saturating_add(1);
                    if let Some(rssi) = backend.probe_classic_bt_rssi(mac, CLASSIC_PROBE_TIMEOUT_MS)
                    {
                        sample = Some((rssi, "classic"));
                    } else if sample.is_none() {
                        sample = None;
                    }
                }
            } else if !has_ble && !need_classic {
                st.last_source = "idle".to_string();
                return ProximityAction::None;
            }
        }
    }

    match sample {
        Some((rssi_dbm, source)) => {
            st.current_rssi_dbm = Some(rssi_dbm);
            st.last_source = source.to_string();
            let smoothed = match st.smoothed_rssi_dbm {
                Some(prev) if !force_probe && source == "ble" => {
                    0.55 * (rssi_dbm as f64) + 0.45 * prev
                }
                _ => rssi_dbm as f64,
            };
            st.smoothed_rssi_dbm = Some(smoothed);
            let drop_pct = compute_drop_pct(binding.baseline_rssi_dbm, smoothed);
            st.drop_pct = Some(drop_pct);

            if drop_pct >= binding.away_drop_pct as f64 {
                st.weak_streak = st.weak_streak.saturating_add(1);
                st.strong_streak = 0;
                if st.weak_streak >= binding.away_confirm_count {
                    let was_away = st.state == ProximityPresence::Away;
                    st.state = ProximityPresence::Away;
                    if !was_away {
                        st.last_transition_unix = Some(now_unix);
                        return ProximityAction::DisconnectIpad;
                    }
                }
                ProximityAction::None
            } else if st.state == ProximityPresence::Away {
                if drop_pct <= binding.return_drop_pct as f64 {
                    st.strong_streak = st.strong_streak.saturating_add(1);
                    st.weak_streak = 0;
                    if st.strong_streak >= binding.return_confirm_count {
                        st.state = ProximityPresence::Nearby;
                        st.last_transition_unix = Some(now_unix);
                        return ProximityAction::ReturnedNearby {
                            reopen_wifi: binding.reopen_wifi_on_return,
                        };
                    }
                } else {
                    // Inside hysteresis deadband (`return_drop_pct < drop_pct < away_drop_pct`):
                    // stay Away without resetting state.
                    st.strong_streak = 0;
                }
                ProximityAction::None
            } else {
                st.weak_streak = 0;
                st.strong_streak = st.strong_streak.saturating_add(1).min(10);
                if st.state == ProximityPresence::Unknown {
                    st.state = ProximityPresence::Nearby;
                    st.last_transition_unix = Some(now_unix);
                }
                ProximityAction::None
            }
        }
        None => {
            st.current_rssi_dbm = None;
            st.smoothed_rssi_dbm = None;
            st.drop_pct = Some(100.0);
            st.last_source = "missing".to_string();
            st.strong_streak = 0;
            // Only count missing signal toward Away when we have an active iPad or were Nearby;
            // avoids firing spurious disconnects before a device is ever seen.
            if has_active_matching_ipad || st.state == ProximityPresence::Nearby {
                st.weak_streak = st.weak_streak.saturating_add(1);
                if st.weak_streak >= binding.away_confirm_count {
                    let was_away = st.state == ProximityPresence::Away;
                    st.state = ProximityPresence::Away;
                    if !was_away {
                        st.last_transition_unix = Some(now_unix);
                        return ProximityAction::DisconnectIpad;
                    }
                }
            }
            ProximityAction::None
        }
    }
}

/// Runtime tracker shared between the background proximity worker and Admin API handlers.
#[derive(Default)]
pub struct BluetoothProximityEngine {
    pub states: HashMap<String, BindingEvalState>,
    pub ble_scanning_active: bool,
    pub manual_scan_until: Option<Instant>,
}

impl BluetoothProximityEngine {
    pub fn should_ble_scan(&self, cfg: &BluetoothProximityConfig, now: Instant) -> bool {
        if self.manual_scan_until.is_some_and(|until| now < until) {
            return true;
        }
        if !cfg.enabled {
            return false;
        }
        cfg.bindings.iter().any(|b| {
            b.enabled
                && matches!(b.mode, BluetoothProbeMode::Hybrid | BluetoothProbeMode::Ble)
                && b.ble_id.as_deref().is_some_and(|s| !s.is_empty())
        })
    }

    pub fn sync_ble_scan(&mut self, cfg: &BluetoothProximityConfig, backend: &dyn DisplayBackend) {
        let want = self.should_ble_scan(cfg, Instant::now());
        if want != self.ble_scanning_active {
            backend.set_bluetooth_ble_scanning(want);
            self.ble_scanning_active = want;
        }
    }

    pub fn prune_removed_bindings(&mut self, cfg: &BluetoothProximityConfig) {
        self.states
            .retain(|id, _| cfg.bindings.iter().any(|b| &b.id == id));
    }

    pub fn status_snapshot(
        &self,
        cfg: &BluetoothProximityConfig,
        backend: &dyn DisplayBackend,
    ) -> BluetoothProximityStatusSnapshot {
        let bindings = cfg
            .bindings
            .iter()
            .map(|b| {
                let st = self.states.get(&b.id).cloned().unwrap_or_default();
                st.to_status(b)
            })
            .collect();
        BluetoothProximityStatusSnapshot {
            supported: backend.supports_bluetooth_proximity(),
            permission: backend.bluetooth_permission_status().to_string(),
            enabled: cfg.enabled,
            ble_scanning: self.ble_scanning_active,
            bindings,
        }
    }
}

/// Immediate one-shot range probe (used by Admin UI "立即测距" / "设为当前基准").
#[derive(Debug, Clone, Serialize)]
pub struct BluetoothProbeResult {
    pub ok: bool,
    pub rssi_dbm: Option<i32>,
    pub strength_pct: Option<f64>,
    /// `"ble"` | `"classic"` | `"missing"`
    pub source: String,
    pub permission: String,
    pub message: String,
}

pub fn probe_once(
    backend: &Arc<dyn DisplayBackend>,
    mode: BluetoothProbeMode,
    ble_id: Option<&str>,
    classic_mac: Option<&str>,
) -> BluetoothProbeResult {
    let perm = backend.bluetooth_permission_status().to_string();
    if !backend.supports_bluetooth_proximity() {
        return BluetoothProbeResult {
            ok: false,
            rssi_dbm: None,
            strength_pct: None,
            source: "missing".to_string(),
            permission: perm,
            message: "当前操作系统暂不支持原生蓝牙接近测距".to_string(),
        };
    }
    if perm == "denied" {
        return BluetoothProbeResult {
            ok: false,
            rssi_dbm: None,
            strength_pct: None,
            source: "missing".to_string(),
            permission: perm,
            message: "缺少蓝牙权限，请在系统设置 → 隐私与安全性 → 蓝牙中允许 idis".to_string(),
        };
    }

    // Prefer Classic BT when explicitly probing distance in Hybrid or Classic mode if MAC is given,
    // falling back to BLE; in Ble mode only query BLE.
    if matches!(mode, BluetoothProbeMode::Classic | BluetoothProbeMode::Hybrid) {
        if let Some(mac) = classic_mac.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(rssi) = backend.probe_classic_bt_rssi(mac, 2000) {
                let strength = (rssi_to_strength_pct(rssi as f64) * 10.0).round() / 10.0;
                return BluetoothProbeResult {
                    ok: true,
                    rssi_dbm: Some(rssi),
                    strength_pct: Some(strength),
                    source: "classic".to_string(),
                    permission: perm,
                    message: format!("经典蓝牙测距成功：{rssi} dBm（信号强度 {strength:.0}%）"),
                };
            }
        }
    }
    if matches!(mode, BluetoothProbeMode::Ble | BluetoothProbeMode::Hybrid) {
        if let Some(id) = ble_id.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(s) = backend.get_ble_rssi(id) {
                let strength = (rssi_to_strength_pct(s.rssi_dbm as f64) * 10.0).round() / 10.0;
                return BluetoothProbeResult {
                    ok: true,
                    rssi_dbm: Some(s.rssi_dbm),
                    strength_pct: Some(strength),
                    source: "ble".to_string(),
                    permission: perm,
                    message: format!(
                        "BLE 读取成功：{} dBm（信号强度 {strength:.0}%，{}ms 前更新）",
                        s.rssi_dbm, s.age_ms
                    ),
                };
            }
        }
    }
    BluetoothProbeResult {
        ok: false,
        rssi_dbm: None,
        strength_pct: None,
        source: "missing".to_string(),
        permission: perm,
        message: "暂未探测到目标蓝牙设备信号（确认 iPad 蓝牙已开启、距离在范围内，经典蓝牙模式需先在系统蓝牙中配对过一次）".to_string(),
    }
}

pub fn sort_candidates(mut list: Vec<BluetoothDeviceCandidate>) -> Vec<BluetoothDeviceCandidate> {
    list.sort_by(|a, b| {
        b.connected
            .cmp(&a.connected)
            .then_with(|| b.is_apple.cmp(&a.is_apple))
            .then_with(|| b.rssi_dbm.unwrap_or(-120).cmp(&a.rssi_dbm.unwrap_or(-120)))
            .then_with(|| a.name.cmp(&b.name))
    });
    list
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::mock::MockBackend;
    use crate::platform::BluetoothRssiSample;
    use std::sync::atomic::Ordering;

    #[test]
    fn rssi_strength_and_drop_pct_math_is_monotonic_and_clamped() {
        assert!((rssi_to_strength_pct(-30.0) - 100.0).abs() < 0.01);
        assert!((rssi_to_strength_pct(-100.0) - 0.0).abs() < 0.01);
        // Baseline -50 dBm -> strength 71.43%. At -75 dBm -> strength 35.71% -> exact 50% drop!
        let drop = compute_drop_pct(-50, -75.0);
        assert!((drop - 50.0).abs() < 0.1, "expected ~50% drop, got {drop}");
        assert_eq!(compute_drop_pct(-50, -45.0), 0.0);
    }

    #[test]
    fn hybrid_mode_uses_ble_only_when_nearby_and_classic_only_for_distance_confirmation() {
        let backend = MockBackend::new();
        let binding = BluetoothProximityBinding {
            id: "bt-ipad".into(),
            enabled: true,
            device_fingerprint: Some("fp:ipad1".into()),
            label: "iPad Air".into(),
            ble_id: Some("BLE-UUID-001".into()),
            classic_mac: Some("AA:BB:CC:DD:EE:FF".into()),
            mode: BluetoothProbeMode::Hybrid,
            poll_interval_secs: 5,
            baseline_rssi_dbm: -50,
            away_drop_pct: 35,
            return_drop_pct: 20,
            away_confirm_count: 2,
            return_confirm_count: 2,
            reopen_wifi_on_return: true,
        };
        let mut st = BindingEvalState::default();

        // 1) Strong BLE (-52 dBm -> ~4% drop << 35%-8%=27%): MUST NOT touch Classic BT!
        backend.bt_ble_rssi.lock().unwrap().insert(
            "BLE-UUID-001".into(),
            BluetoothRssiSample {
                rssi_dbm: -52,
                age_ms: 400,
            },
        );
        let a1 = evaluate_binding_tick(&binding, &mut st, &backend, true, false);
        assert_eq!(a1, ProximityAction::None);
        assert_eq!(st.state, ProximityPresence::Nearby);
        assert_eq!(st.last_source, "ble");
        assert_eq!(
            backend.bt_classic_probe_calls.load(Ordering::Acquire),
            0,
            "Hybrid mode must NOT invoke Classic BT while BLE is strongly nearby"
        );

        // 2) BLE weakens into suspect/away zone (-72 dBm -> ~44% drop), Classic confirms -76 dBm:
        //    Hybrid MUST invoke Classic BT to verify distance, and after 2 hits emit DisconnectIpad!
        backend.bt_ble_rssi.lock().unwrap().insert(
            "BLE-UUID-001".into(),
            BluetoothRssiSample {
                rssi_dbm: -72,
                age_ms: 300,
            },
        );
        backend
            .bt_classic_rssi
            .lock()
            .unwrap()
            .insert("AA:BB:CC:DD:EE:FF".into(), -76);
        let a2 = evaluate_binding_tick(&binding, &mut st, &backend, true, false);
        assert_eq!(a2, ProximityAction::None, "first weak hit must wait for away_confirm_count=2");
        assert_eq!(st.last_source, "classic");
        assert_eq!(backend.bt_classic_probe_calls.load(Ordering::Acquire), 1);

        let a3 = evaluate_binding_tick(&binding, &mut st, &backend, true, false);
        assert_eq!(a3, ProximityAction::DisconnectIpad);
        assert_eq!(st.state, ProximityPresence::Away);
        assert_eq!(backend.bt_classic_probe_calls.load(Ordering::Acquire), 2);

        // 3) Staying Away with clearly weak BLE (-82 dBm -> ~64% drop >> 20%+8%):
        //    MUST NOT spam DisconnectIpad or Classic probes!
        backend.bt_ble_rssi.lock().unwrap().insert(
            "BLE-UUID-001".into(),
            BluetoothRssiSample {
                rssi_dbm: -82,
                age_ms: 500,
            },
        );
        let a4 = evaluate_binding_tick(&binding, &mut st, &backend, false, false);
        assert_eq!(a4, ProximityAction::None);
        assert_eq!(st.state, ProximityPresence::Away);
        assert_eq!(
            backend.bt_classic_probe_calls.load(Ordering::Acquire),
            2,
            "Clearly-away BLE must not keep poking Classic BT"
        );

        // 4) Inside hysteresis deadband (-64 dBm -> ~28% drop, between return=20% and away=35%):
        //    Classic confirms -64 dBm -> must stay Away (no flapping!).
        backend.bt_ble_rssi.lock().unwrap().insert(
            "BLE-UUID-001".into(),
            BluetoothRssiSample {
                rssi_dbm: -64,
                age_ms: 200,
            },
        );
        backend
            .bt_classic_rssi
            .lock()
            .unwrap()
            .insert("AA:BB:CC:DD:EE:FF".into(), -64);
        let a5 = evaluate_binding_tick(&binding, &mut st, &backend, false, false);
        assert_eq!(a5, ProximityAction::None);
        assert_eq!(st.state, ProximityPresence::Away);

        // 5) iPad returns close (-54 dBm -> ~8% drop <= 20%): after 2 confirms -> ReturnedNearby!
        backend.bt_ble_rssi.lock().unwrap().insert(
            "BLE-UUID-001".into(),
            BluetoothRssiSample {
                rssi_dbm: -54,
                age_ms: 200,
            },
        );
        backend
            .bt_classic_rssi
            .lock()
            .unwrap()
            .insert("AA:BB:CC:DD:EE:FF".into(), -54);
        assert_eq!(
            evaluate_binding_tick(&binding, &mut st, &backend, false, false),
            ProximityAction::None
        );
        let a6 = evaluate_binding_tick(&binding, &mut st, &backend, false, false);
        assert_eq!(a6, ProximityAction::ReturnedNearby { reopen_wifi: true });
        assert_eq!(st.state, ProximityPresence::Nearby);
    }
}
