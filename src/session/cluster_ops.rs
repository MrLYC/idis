//! `SessionRegistry` orchestration for peer clustering, DDC/CI shared-display claiming/switching,
//! display-wake/unlock triggers, and cross-node HUD messaging.

use super::SessionRegistry;
use crate::cluster::client::call_peer_rpc;
use crate::cluster::{
    ClusterManager, ClusterSnapshot, CycleTarget, DisplaySwitchRecord, PeerNodeInfo,
    PeerRuntimeState,
};
use crate::platform::{format_vcp_input_label, PhysicalMonitorInfo};
use crate::user_config::{ClusterConfig, PairedPeerConfig};
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use tracing::{debug, info, warn};

impl SessionRegistry {
    pub fn cluster_manager(&self) -> Arc<ClusterManager> {
        self.cluster.clone()
    }

    pub fn cluster_config(&self) -> ClusterConfig {
        self.cluster.config()
    }

    pub fn cluster_snapshot(&self) -> ClusterSnapshot {
        let local_mons = self.backend.list_physical_monitors();
        self.cluster.snapshot(local_mons)
    }

    pub fn local_peer_node_info(&self, endpoints: Vec<String>) -> PeerNodeInfo {
        let sys = self.backend.host_system_info(&self.config.host_name);
        let mons = self.backend.list_physical_monitors();
        let ddc_supported = mons.iter().any(|m| m.ddc_supported)
            || matches!(std::env::consts::OS, "windows" | "macos");
        PeerNodeInfo {
            node_id: self.cluster.ensure_node_id(),
            name: sys.host_name,
            os: std::env::consts::OS.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            endpoints,
            ddc_supported,
        }
    }

    pub fn persist_cluster_config(&self, cfg: ClusterConfig) -> Result<()> {
        let _tx = self.config_tx_lock.lock().unwrap();
        let _save = self.settings_save_lock.lock().unwrap();
        {
            let mut base = self.persisted_baseline.lock().unwrap();
            base.cluster = cfg.clone();
        }
        if let Some(ref path) = self.config_path {
            if !self.config_read_only_corrupt.load(std::sync::atomic::Ordering::Acquire) {
                let mut snap = self.persisted_baseline.lock().unwrap().clone();
                snap.trusted_devices = self.trust_store.list();
                crate::user_config::save_yaml_file(path, &snap)?;
            }
        }
        Ok(())
    }

    pub fn apply_and_persist_cluster_config(&self, cfg: ClusterConfig) -> Result<ClusterConfig> {
        let applied = self.cluster.set_config(cfg);
        self.persist_cluster_config(applied.clone())?;
        Ok(applied)
    }

    /// Attach OS display-wake callback (`NSWorkspaceScreensDidWakeNotification` on macOS,
    /// `emit_display_wake()` in tests) so waking a sleeping Mac immediately reclaims its monitor.
    pub fn attach_display_wake_hook(this: &Arc<Self>) {
        if let Ok(mut guard) = this.host_annot_weak_reg.lock() {
            if guard.is_none() {
                *guard = Some(Arc::downgrade(this));
            }
        }
        let weak = Arc::downgrade(this);
        this.backend
            .register_display_wake_callback(Arc::new(move || {
                if let Some(reg) = weak.upgrade() {
                    reg.trigger_auto_claim_on_wake();
                }
            }));
    }

    pub(super) fn trigger_auto_claim_on_wake(&self) {
        let cfg = self.cluster.config();
        if !cfg.enabled || !cfg.auto_claim_on_wake || cfg.local_input_code == 0 {
            return;
        }
        let weak = self.host_annot_weak_reg.lock().ok().and_then(|g| g.clone());
        let Some(weak_reg) = weak else {
            return;
        };
        let _ = std::thread::Builder::new()
            .name("cluster-wake-claim".to_string())
            .spawn(move || {
                if let Some(reg) = weak_reg.upgrade() {
                    if let Err(e) = reg.claim_shared_display(None, "display_wake", false) {
                        debug!("cluster auto-claim on wake skipped/failed: {e:#}");
                    }
                }
            });
    }

    pub(super) fn on_host_unlocked_cluster_hook(&self) {
        let cfg = self.cluster.config();
        if !cfg.enabled || !cfg.auto_claim_on_unlock || cfg.local_input_code == 0 {
            return;
        }
        // Only run when not suppressed by recent peer yield/auto-claim cooldown.
        if !self.cluster.try_begin_auto_claim() {
            return;
        }
        let _ = self.claim_shared_display_inner(None, "host_unlock", true);
    }

    /// Claim the shared external monitor back to this host via local DDC/CI AND yield RPCs to
    /// paired peers (solving single-active-input monitors and Apple Silicon HDMI DDC limits).
    pub fn claim_shared_display(
        &self,
        input_override: Option<u8>,
        trigger: &str,
        manual: bool,
    ) -> Result<String> {
        if !manual && !self.cluster.try_begin_auto_claim() {
            debug!("cluster claim suppressed by anti-ping-pong cooldown (trigger={trigger})");
            return Ok("已跳过（防互抢冷却中）".to_string());
        }
        if manual {
            self.cluster.record_local_claim();
        }
        self.claim_shared_display_inner(input_override, trigger, manual)
    }

    fn claim_shared_display_inner(
        &self,
        input_override: Option<u8>,
        trigger: &str,
        _manual: bool,
    ) -> Result<String> {
        let cfg = self.cluster.config();
        let code = input_override
            .filter(|&c| c > 0)
            .unwrap_or(cfg.local_input_code);
        if code == 0 {
            bail!("请先在集群面板配置本机输入源（如 HDMI1 / DP1）");
        }
        let label = format_vcp_input_label(code);
        let local_name = self.backend.host_system_info(&self.config.host_name).host_name;
        let local_res = self.backend.set_monitor_input(&cfg.monitor_match, code);
        let local_ok = local_res.is_ok();
        let mut details = Vec::new();
        match &local_res {
            Ok(mon) => details.push(format!("本机 DDC 已切 {mon} -> {label}")),
            Err(e) => details.push(format!("本机 DDC 未生效（{e}）")),
        }

        let target_peers: Vec<PairedPeerConfig> = if cfg.enabled {
            cfg.peers
                .iter()
                .filter(|p| {
                    cfg.auto_claim_peer_id.is_empty() || p.node_id == cfg.auto_claim_peer_id
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let mut peer_ok_count = 0usize;
        for peer in &target_peers {
            let params = json!({
                "input_code": code,
                "monitor_match": cfg.monitor_match,
                "reason": trigger,
                "from_name": local_name,
            });
            match call_peer_rpc(
                peer,
                &cfg.node_id,
                "display.switch_input",
                params,
                cfg.allow_insecure_peer_tls,
            ) {
                Ok(_) => {
                    peer_ok_count += 1;
                    details.push(format!("已通知 {} 让位至 {label}", peer.name));
                }
                Err(e) => {
                    debug!("cluster claim RPC to {} failed: {e:#}", peer.name);
                    details.push(format!("通知 {} 失败", peer.name));
                }
            }
        }
        let ok = local_ok || peer_ok_count > 0;
        let detail = details.join("；");
        self.cluster.record_display_switch(DisplaySwitchRecord {
            action: format!("claim ({trigger})"),
            target: local_name,
            input_code: code,
            input_label: label.clone(),
            ok,
            detail: detail.clone(),
            at_unix: crate::cluster::unix_now(),
        });
        if ok {
            self.emit_host_hud_osd_with_duration(
                0,
                format!("已将显示器切回本机（{label}）"),
                "info",
                2_500,
            );
            info!("Cluster claimed shared display ({trigger} -> {label}): {detail}");
            Ok(detail)
        } else {
            let msg = format!("抢回显示器失败：{detail}");
            self.emit_host_hud_osd_with_duration(0, msg.clone(), "warning", 3_000);
            Err(anyhow!(msg))
        }
    }

    /// Switch the shared external monitor to another paired peer node.
    pub fn switch_display_to_peer(
        &self,
        peer_id: Option<&str>,
        input_override: Option<u8>,
    ) -> Result<String> {
        let cfg = self.cluster.config();
        let peer = peer_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|id| cfg.peers.iter().find(|p| p.node_id == id))
            .or_else(|| cfg.peers.iter().find(|p| p.input_code > 0))
            .or_else(|| cfg.peers.first())
            .cloned()
            .ok_or_else(|| anyhow!("当前没有可用的已配对集群节点"))?;
        let code = input_override.filter(|&c| c > 0).unwrap_or(peer.input_code);
        if code == 0 {
            bail!("请先为节点「{}」设置输入源（如 DP1 / HDMI1）", peer.name);
        }
        let label = format_vcp_input_label(code);
        let local_name = self.backend.host_system_info(&self.config.host_name).host_name;
        // Suppress immediate auto-claim echo on this host after voluntarily yielding.
        self.cluster.record_yield_from_peer();

        let local_res = self.backend.set_monitor_input(&cfg.monitor_match, code);
        let mut ok = local_res.is_ok();
        let mut detail = match &local_res {
            Ok(mon) => format!("本机 DDC 已将 {mon} 切至 {} ({label})", peer.name),
            Err(e) => format!("本机 DDC 未生效（{e}）"),
        };
        if !ok {
            let params = json!({
                "input_code": code,
                "monitor_match": cfg.monitor_match,
                "reason": "peer_switch",
                "from_name": local_name,
            });
            match call_peer_rpc(
                &peer,
                &cfg.node_id,
                "display.switch_input",
                params,
                cfg.allow_insecure_peer_tls,
            ) {
                Ok(_) => {
                    ok = true;
                    detail = format!("已请求 {} 自行切入 {label}", peer.name);
                }
                Err(e) => {
                    detail = format!("{detail}；通知 {} 失败（{e}）", peer.name);
                }
            }
        } else {
            let _ = call_peer_rpc(
                &peer,
                &cfg.node_id,
                "peer.notify",
                json!({
                    "title": "显示器已切入",
                    "message": format!("已由 {local_name} 切换至本机（{label}）"),
                }),
                cfg.allow_insecure_peer_tls,
            );
        }

        self.cluster.record_display_switch(DisplaySwitchRecord {
            action: "switch_to_peer".to_string(),
            target: peer.name.clone(),
            input_code: code,
            input_label: label.clone(),
            ok,
            detail: detail.clone(),
            at_unix: crate::cluster::unix_now(),
        });
        if ok {
            self.emit_host_hud_osd_with_duration(
                0,
                format!("已将显示器切至 {}（{label}）", peer.name),
                "info",
                2_500,
            );
            Ok(detail)
        } else {
            Err(anyhow!("切屏至 {} 失败：{detail}", peer.name))
        }
    }

    pub fn cycle_display_host(&self) -> Result<String> {
        let Some(target) = self.cluster.next_cycle_target() else {
            bail!("请先为本机或至少一个集群节点配置输入源（如 HDMI1 / DP1）");
        };
        match target {
            CycleTarget::Local { input_code } => {
                self.claim_shared_display(Some(input_code), "cycle_hotkey", true)
            }
            CycleTarget::Peer {
                peer_id,
                input_code,
            } => self.switch_display_to_peer(Some(&peer_id), Some(input_code)),
        }
    }

    pub fn send_peer_notify(
        &self,
        peer_id: Option<&str>,
        title: &str,
        message: &str,
    ) -> Result<String> {
        let cfg = self.cluster.config();
        let clean_msg = message.trim();
        if clean_msg.is_empty() {
            bail!("消息内容不能为空");
        }
        let targets: Vec<PairedPeerConfig> = match peer_id.map(str::trim).filter(|s| !s.is_empty())
        {
            Some(id) => cfg
                .peers
                .iter()
                .filter(|p| p.node_id == id)
                .cloned()
                .collect(),
            None => cfg.peers.clone(),
        };
        if targets.is_empty() {
            bail!("没有找到可发送的集群节点");
        }
        let mut sent = 0usize;
        let mut last_err = None;
        for peer in &targets {
            match call_peer_rpc(
                peer,
                &cfg.node_id,
                "peer.notify",
                json!({ "title": title.trim(), "message": clean_msg }),
                cfg.allow_insecure_peer_tls,
            ) {
                Ok(_) => sent += 1,
                Err(e) => last_err = Some(e),
            }
        }
        if sent > 0 {
            Ok(format!("已发送消息至 {sent} 个节点"))
        } else {
            Err(last_err.unwrap_or_else(|| anyhow!("发送集群消息失败")))
        }
    }

    pub fn refresh_cluster_peers(&self) {
        let cfg = self.cluster.config();
        if !cfg.enabled {
            return;
        }
        for peer in &cfg.peers {
            match call_peer_rpc(
                peer,
                &cfg.node_id,
                "peer.status",
                json!({}),
                cfg.allow_insecure_peer_tls,
            ) {
                Ok(val) => {
                    let mons: Vec<PhysicalMonitorInfo> = val
                        .get("monitors")
                        .and_then(|v| serde_json::from_value(v.clone()).ok())
                        .unwrap_or_default();
                    let rt = PeerRuntimeState {
                        online: true,
                        last_seen_unix: crate::cluster::unix_now(),
                        host_locked: val
                            .get("host_locked")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        version: val
                            .get("version")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        monitors: mons,
                        last_error: None,
                    };
                    self.cluster.set_peer_runtime(&peer.node_id, rt);
                }
                Err(e) => {
                    self.cluster.set_peer_runtime(
                        &peer.node_id,
                        PeerRuntimeState {
                            online: false,
                            last_error: Some(format!("{e}")),
                            ..Default::default()
                        },
                    );
                }
            }
        }
    }

    /// Handle an authenticated incoming peer RPC (`POST /api/peer/rpc`).
    pub fn handle_incoming_peer_rpc(
        &self,
        peer: &PairedPeerConfig,
        method: &str,
        params: &Value,
    ) -> Result<Value> {
        match method {
            "peer.status" => {
                let sys = self.backend.host_system_info(&self.config.host_name);
                Ok(json!({
                    "node_id": self.cluster.ensure_node_id(),
                    "name": sys.host_name,
                    "os": std::env::consts::OS,
                    "version": env!("CARGO_PKG_VERSION"),
                    "host_locked": self.is_host_screen_locked(),
                    "monitors": self.backend.list_physical_monitors(),
                }))
            }
            "display.switch_input" => {
                let code = params
                    .get("input_code")
                    .and_then(|v| v.as_u64())
                    .filter(|&n| (1..=255).contains(&n))
                    .map(|n| n as u8)
                    .ok_or_else(|| anyhow!("invalid input_code"))?;
                let mon_match = params
                    .get("monitor_match")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("");
                let cfg_match = self.cluster.config().monitor_match;
                let eff_match = if mon_match.is_empty() {
                    cfg_match.as_str()
                } else {
                    mon_match
                };
                self.cluster.record_yield_from_peer();
                let mon = self.backend.set_monitor_input(eff_match, code)?;
                let label = format_vcp_input_label(code);
                let from_name = params
                    .get("from_name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&peer.name);
                self.cluster.record_display_switch(DisplaySwitchRecord {
                    action: "yield_to_peer".to_string(),
                    target: from_name.to_string(),
                    input_code: code,
                    input_label: label.clone(),
                    ok: true,
                    detail: format!("应 {from_name} 请求将 {mon} 切至 {label}"),
                    at_unix: crate::cluster::unix_now(),
                });
                self.emit_host_hud_osd_with_duration(
                    0,
                    format!("已将显示器切给 {from_name}（{label}）"),
                    "info",
                    2_500,
                );
                info!("Cluster yielded display {mon} -> {label} for peer {from_name}");
                Ok(json!({ "ok": true, "monitor": mon, "input_code": code }))
            }
            "peer.notify" => {
                let title = params
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("集群消息");
                let message = params
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if message.is_empty() {
                    bail!("empty message");
                }
                self.cluster
                    .record_message(&peer.node_id, &peer.name, title, message);
                let toast = if title.is_empty() {
                    format!("[{}] {message}", peer.name)
                } else {
                    format!("[{}] {title}：{message}", peer.name)
                };
                self.emit_host_hud_osd_with_duration(0, toast, "info", 3_500);
                Ok(json!({ "ok": true }))
            }
            "peer.unpair" => {
                let (_, next_cfg) = self.cluster.remove_peer(&peer.node_id);
                let _ = self.persist_cluster_config(next_cfg);
                info!("Cluster peer {} unpaired by remote request", peer.name);
                Ok(json!({ "ok": true }))
            }
            _ => {
                warn!("Rejected unknown peer RPC method: {method}");
                Err(anyhow!("unknown method: {method}"))
            }
        }
    }
}
