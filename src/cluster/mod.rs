//! Decentralized `idis` peer cluster: LAN mDNS discovery, Admin-approved pairing with
//! per-pair 256-bit HMAC-SHA256 secrets, replay-protected JSON RPC, anti-ping-pong shared
//! monitor DDC/CI switching, and cross-node HUD notifications.

pub mod client;
pub mod discovery;

use crate::platform::{format_vcp_input_label, PhysicalMonitorInfo};
use crate::user_config::{ClusterConfig, PairedPeerConfig};
use crate::util::{ct_eq, generate_random_hex, hmac_sha256, hex_lower, sha256};
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const PEER_RPC_MAX_SKEW_SECS: u64 = 30;
pub const PAIR_REQUEST_TTL_SECS: u64 = 120;
const MAX_PENDING_PAIR_REQUESTS: usize = 5;
const MAX_PAIR_PER_IP_PER_MIN: usize = 6;
const MAX_NONCE_CACHE: usize = 512;
const MAX_RECENT_MESSAGES: usize = 20;
const AUTO_CLAIM_COOLDOWN: Duration = Duration::from_secs(5);
const POST_YIELD_SUPPRESS: Duration = Duration::from_secs(8);

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Compute `HMAC-SHA256(peer_key, "{node_id}\n{ts_unix}\n{nonce}\n{sha256_hex(body)}")`.
pub fn sign_peer_rpc(peer_key: &str, node_id: &str, ts_unix: u64, nonce: &str, body: &[u8]) -> String {
    let body_hash = hex_lower(&sha256(body));
    let msg = format!("{node_id}\n{ts_unix}\n{nonce}\n{body_hash}");
    hex_lower(&hmac_sha256(peer_key.as_bytes(), msg.as_bytes()))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerNodeInfo {
    pub node_id: String,
    pub name: String,
    pub os: String,
    pub version: String,
    pub endpoints: Vec<String>,
    pub ddc_supported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredPeer {
    pub node_id: String,
    pub name: String,
    pub os: String,
    pub version: String,
    pub endpoints: Vec<String>,
    pub ddc_supported: bool,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPairView {
    pub request_id: String,
    pub requester_node_id: String,
    pub requester_name: String,
    pub requester_os: String,
    pub requester_endpoints: Vec<String>,
    pub verify_code: String,
    pub remote_ip: String,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutgoingPairAttempt {
    pub request_id: String,
    pub target_endpoint: String,
    pub target_name: String,
    pub verify_code: String,
    pub status: String,
    pub detail: Option<String>,
    pub started_at_unix: u64,
}

#[derive(Debug, Clone, Default)]
pub struct PeerRuntimeState {
    pub online: bool,
    pub last_seen_unix: u64,
    pub host_locked: bool,
    pub version: String,
    pub monitors: Vec<PhysicalMonitorInfo>,
    pub last_error: Option<String>,
}

/// Sanitized peer view returned to Admin UI (`peer_key` is intentionally omitted!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedPeerView {
    pub node_id: String,
    pub name: String,
    pub os: String,
    pub endpoints: Vec<String>,
    pub input_code: u8,
    pub input_label: String,
    pub paired_at_unix: u64,
    pub online: bool,
    pub last_seen_unix: u64,
    pub host_locked: bool,
    pub version: String,
    pub monitors: Vec<PhysicalMonitorInfo>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerMessageRecord {
    pub id: u64,
    pub from_node_id: String,
    pub from_name: String,
    pub title: String,
    pub message: String,
    pub received_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplaySwitchRecord {
    pub action: String,
    pub target: String,
    pub input_code: u8,
    pub input_label: String,
    pub ok: bool,
    pub detail: String,
    pub at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterSnapshot {
    pub enabled: bool,
    pub node_id: String,
    pub discovery_enabled: bool,
    pub allow_insecure_peer_tls: bool,
    pub local_input_code: u8,
    pub local_input_label: String,
    pub monitor_match: String,
    pub auto_claim_on_wake: bool,
    pub auto_claim_on_unlock: bool,
    pub auto_claim_peer_id: String,
    pub local_monitors: Vec<PhysicalMonitorInfo>,
    pub discovered_peers: Vec<DiscoveredPeer>,
    pub pending_pair_requests: Vec<PendingPairView>,
    pub outgoing_pairs: Vec<OutgoingPairAttempt>,
    pub peers: Vec<PairedPeerView>,
    pub recent_messages: Vec<PeerMessageRecord>,
    pub last_display_switch: Option<DisplaySwitchRecord>,
}

#[derive(Debug, Clone)]
enum PairRequestState {
    Pending,
    Approved {
        peer_key: String,
        responder_node_id: String,
        responder_name: String,
        responder_os: String,
        responder_endpoints: Vec<String>,
        responder_input_code: u8,
    },
    Denied,
}

#[derive(Debug, Clone)]
struct PendingPairEntry {
    request_id: String,
    requester_node_id: String,
    requester_name: String,
    requester_os: String,
    requester_endpoints: Vec<String>,
    verify_code: String,
    poll_secret_hash: String,
    remote_ip: String,
    created_at_unix: u64,
    status: PairRequestState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairPollResult {
    Pending,
    Denied,
    NotFound,
    Unauthorized,
    Approved {
        peer_key: String,
        responder_node_id: String,
        responder_name: String,
        responder_os: String,
        responder_endpoints: Vec<String>,
        responder_input_code: u8,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CycleTarget {
    Local { input_code: u8 },
    Peer { peer_id: String, input_code: u8 },
}

pub struct IncomingPairRequest<'a> {
    pub request_id: &'a str,
    pub requester_node_id: &'a str,
    pub requester_name: &'a str,
    pub requester_os: &'a str,
    pub requester_endpoints: Vec<String>,
    pub verify_code: &'a str,
    pub poll_secret_hash: &'a str,
    pub remote_ip: &'a str,
}

struct ClusterState {
    config: ClusterConfig,
    discovered: HashMap<String, DiscoveredPeer>,
    pending_pairs: HashMap<String, PendingPairEntry>,
    pair_rate: HashMap<String, VecDeque<u64>>,
    outgoing_pairs: VecDeque<OutgoingPairAttempt>,
    peer_runtime: HashMap<String, PeerRuntimeState>,
    seen_nonces: HashMap<String, u64>,
    messages: VecDeque<PeerMessageRecord>,
    next_msg_id: u64,
    last_display_switch: Option<DisplaySwitchRecord>,
    last_auto_claim_at: Option<Instant>,
    last_yield_at: Option<Instant>,
    cycle_cursor: usize,
}

pub struct ClusterManager {
    inner: Mutex<ClusterState>,
}

impl ClusterManager {
    pub fn new(mut config: ClusterConfig) -> Self {
        config.normalize();
        Self {
            inner: Mutex::new(ClusterState {
                config,
                discovered: HashMap::new(),
                pending_pairs: HashMap::new(),
                pair_rate: HashMap::new(),
                outgoing_pairs: VecDeque::new(),
                peer_runtime: HashMap::new(),
                seen_nonces: HashMap::new(),
                messages: VecDeque::new(),
                next_msg_id: 1,
                last_display_switch: None,
                last_auto_claim_at: None,
                last_yield_at: None,
                cycle_cursor: 0,
            }),
        }
    }

    pub fn config(&self) -> ClusterConfig {
        self.inner.lock().unwrap().config.clone()
    }

    pub fn set_config(&self, mut config: ClusterConfig) -> ClusterConfig {
        config.normalize();
        let mut g = self.inner.lock().unwrap();
        let active_ids: std::collections::HashSet<&str> =
            config.peers.iter().map(|p| p.node_id.as_str()).collect();
        g.peer_runtime.retain(|k, _| active_ids.contains(k.as_str()));
        g.config = config.clone();
        config
    }

    pub fn ensure_node_id(&self) -> String {
        let mut g = self.inner.lock().unwrap();
        if g.config.node_id.is_empty() {
            g.config.node_id = generate_random_hex(16);
        }
        g.config.node_id.clone()
    }

    pub fn upsert_discovered(&self, mut peer: DiscoveredPeer) {
        let mut g = self.inner.lock().unwrap();
        if peer.node_id.is_empty() || peer.node_id == g.config.node_id {
            return;
        }
        peer.last_seen_unix = unix_now();
        g.discovered.insert(peer.node_id.clone(), peer);
    }

    pub fn remove_discovered(&self, node_id: &str) {
        self.inner.lock().unwrap().discovered.remove(node_id);
    }

    pub fn clear_discovered(&self) {
        self.inner.lock().unwrap().discovered.clear();
    }

    pub fn add_or_update_peer(&self, mut peer: PairedPeerConfig) -> Option<ClusterConfig> {
        if !peer.normalize() {
            return None;
        }
        let mut g = self.inner.lock().unwrap();
        if peer.node_id == g.config.node_id {
            return None;
        }
        g.discovered.remove(&peer.node_id);
        if let Some(existing) = g.config.peers.iter_mut().find(|p| p.node_id == peer.node_id) {
            *existing = peer;
        } else if g.config.peers.len() < 32 {
            g.config.peers.push(peer);
        } else {
            return None;
        }
        Some(g.config.clone())
    }

    pub fn update_peer_meta(
        &self,
        node_id: &str,
        name: Option<String>,
        input_code: Option<u8>,
        endpoints: Option<Vec<String>>,
    ) -> Result<ClusterConfig> {
        let mut g = self.inner.lock().unwrap();
        let peer = g
            .config
            .peers
            .iter_mut()
            .find(|p| p.node_id == node_id)
            .ok_or_else(|| anyhow!("未找到指定集群节点"))?;
        if let Some(n) = name {
            let trimmed: String = n.trim().chars().take(64).collect();
            if !trimmed.is_empty() {
                peer.name = trimmed;
            }
        }
        if let Some(code) = input_code {
            peer.input_code = code;
        }
        if let Some(eps) = endpoints {
            peer.endpoints = eps;
            let _ = peer.normalize();
        }
        Ok(g.config.clone())
    }

    pub fn remove_peer(&self, node_id: &str) -> (Option<PairedPeerConfig>, ClusterConfig) {
        let mut g = self.inner.lock().unwrap();
        let removed = g
            .config
            .peers
            .iter()
            .position(|p| p.node_id == node_id)
            .map(|idx| g.config.peers.remove(idx));
        g.peer_runtime.remove(node_id);
        (removed, g.config.clone())
    }

    pub fn set_peer_runtime(&self, node_id: &str, rt: PeerRuntimeState) {
        self.inner
            .lock()
            .unwrap()
            .peer_runtime
            .insert(node_id.to_string(), rt);
    }

    pub fn record_outgoing_pair(&self, attempt: OutgoingPairAttempt) {
        let mut g = self.inner.lock().unwrap();
        g.outgoing_pairs.retain(|x| x.request_id != attempt.request_id);
        g.outgoing_pairs.push_front(attempt);
        while g.outgoing_pairs.len() > 8 {
            g.outgoing_pairs.pop_back();
        }
    }

    pub fn update_outgoing_pair(&self, request_id: &str, status: &str, detail: Option<String>) {
        let mut g = self.inner.lock().unwrap();
        if let Some(item) = g.outgoing_pairs.iter_mut().find(|x| x.request_id == request_id) {
            item.status = status.to_string();
            item.detail = detail;
        }
    }

    pub fn receive_pair_request(&self, req: IncomingPairRequest<'_>) -> Result<()> {
        let now = unix_now();
        let mut g = self.inner.lock().unwrap();
        if !g.config.enabled {
            bail!("对方节点未启用局域网集群");
        }
        if req.request_id.trim().is_empty()
            || req.requester_node_id.trim().is_empty()
            || req.poll_secret_hash.len() != 64
        {
            bail!("配对请求参数无效");
        }
        if req.requester_node_id == g.config.node_id {
            bail!("不能与本机配对");
        }
        Self::prune_pair_state(&mut g, now);
        let hits = g.pair_rate.entry(req.remote_ip.to_string()).or_default();
        if hits.len() >= MAX_PAIR_PER_IP_PER_MIN {
            bail!("配对请求过于频繁，请稍后重试");
        }
        hits.push_back(now);
        let pending_count = g
            .pending_pairs
            .values()
            .filter(|p| matches!(p.status, PairRequestState::Pending))
            .count();
        if pending_count >= MAX_PENDING_PAIR_REQUESTS {
            bail!("待审批配对请求已满");
        }
        g.pending_pairs.insert(
            req.request_id.to_string(),
            PendingPairEntry {
                request_id: req.request_id.to_string(),
                requester_node_id: req.requester_node_id.to_string(),
                requester_name: req.requester_name.chars().take(64).collect(),
                requester_os: req.requester_os.to_ascii_lowercase(),
                requester_endpoints: req.requester_endpoints,
                verify_code: req.verify_code.chars().take(12).collect(),
                poll_secret_hash: req.poll_secret_hash.to_ascii_lowercase(),
                remote_ip: req.remote_ip.to_string(),
                created_at_unix: now,
                status: PairRequestState::Pending,
            },
        );
        Ok(())
    }

    pub fn decide_pair_request(
        &self,
        request_id: &str,
        approve: bool,
        local_info: &PeerNodeInfo,
    ) -> Result<(Option<PairedPeerConfig>, ClusterConfig)> {
        let now = unix_now();
        let mut g = self.inner.lock().unwrap();
        Self::prune_pair_state(&mut g, now);
        let local_input_code = g.config.local_input_code;
        let entry = g
            .pending_pairs
            .get_mut(request_id)
            .ok_or_else(|| anyhow!("未找到或已过期的配对请求"))?;
        if !matches!(entry.status, PairRequestState::Pending) {
            bail!("该配对请求已处理");
        }
        if !approve {
            entry.status = PairRequestState::Denied;
            return Ok((None, g.config.clone()));
        }
        let peer_key = generate_random_hex(32);
        let mut new_peer = PairedPeerConfig {
            node_id: entry.requester_node_id.clone(),
            name: entry.requester_name.clone(),
            os: entry.requester_os.clone(),
            endpoints: entry.requester_endpoints.clone(),
            peer_key: peer_key.clone(),
            input_code: 0,
            paired_at_unix: now,
        };
        if !new_peer.normalize() {
            bail!("申请节点信息不合法");
        }
        entry.status = PairRequestState::Approved {
            peer_key,
            responder_node_id: local_info.node_id.clone(),
            responder_name: local_info.name.clone(),
            responder_os: local_info.os.clone(),
            responder_endpoints: local_info.endpoints.clone(),
            responder_input_code: local_input_code,
        };
        g.discovered.remove(&new_peer.node_id);
        if let Some(ex) = g
            .config
            .peers
            .iter_mut()
            .find(|p| p.node_id == new_peer.node_id)
        {
            *ex = new_peer.clone();
        } else if g.config.peers.len() < 32 {
            g.config.peers.push(new_peer.clone());
        } else {
            bail!("已配对集群节点达到上限 (32)");
        }
        Ok((Some(new_peer), g.config.clone()))
    }

    pub fn poll_pair_request(&self, request_id: &str, poll_secret: &str) -> PairPollResult {
        let now = unix_now();
        let mut g = self.inner.lock().unwrap();
        Self::prune_pair_state(&mut g, now);
        let Some(entry) = g.pending_pairs.get(request_id) else {
            return PairPollResult::NotFound;
        };
        let got_hash = hex_lower(&sha256(poll_secret.as_bytes()));
        if !ct_eq(&got_hash, &entry.poll_secret_hash) {
            return PairPollResult::Unauthorized;
        }
        match entry.status.clone() {
            PairRequestState::Pending => PairPollResult::Pending,
            PairRequestState::Denied => {
                g.pending_pairs.remove(request_id);
                PairPollResult::Denied
            }
            PairRequestState::Approved {
                peer_key,
                responder_node_id,
                responder_name,
                responder_os,
                responder_endpoints,
                responder_input_code,
            } => {
                // One-time retrieval: consume immediately so secret can never be polled twice.
                g.pending_pairs.remove(request_id);
                PairPollResult::Approved {
                    peer_key,
                    responder_node_id,
                    responder_name,
                    responder_os,
                    responder_endpoints,
                    responder_input_code,
                }
            }
        }
    }

    pub fn verify_peer_rpc(
        &self,
        node_id: &str,
        ts_unix: u64,
        nonce: &str,
        sig: &str,
        body: &[u8],
    ) -> Result<PairedPeerConfig> {
        let now = unix_now();
        let mut g = self.inner.lock().unwrap();
        if !g.config.enabled {
            bail!("cluster disabled");
        }
        if now.abs_diff(ts_unix) > PEER_RPC_MAX_SKEW_SECS {
            bail!("rpc timestamp skew exceeded");
        }
        if nonce.len() < 8 || nonce.len() > 128 {
            bail!("invalid rpc nonce");
        }
        let peer = g
            .config
            .peers
            .iter()
            .find(|p| p.node_id == node_id)
            .cloned()
            .ok_or_else(|| anyhow!("unknown peer"))?;
        let expected = sign_peer_rpc(&peer.peer_key, node_id, ts_unix, nonce, body);
        if !ct_eq(&expected, &sig.to_ascii_lowercase()) {
            bail!("invalid rpc signature");
        }
        g.seen_nonces.retain(|_, seen_ts| now.saturating_sub(*seen_ts) <= 90);
        let cache_key = format!("{node_id}:{nonce}");
        if g.seen_nonces.contains_key(&cache_key) {
            bail!("replayed rpc nonce");
        }
        if g.seen_nonces.len() >= MAX_NONCE_CACHE {
            if let Some(oldest) = g
                .seen_nonces
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            {
                g.seen_nonces.remove(&oldest);
            }
        }
        g.seen_nonces.insert(cache_key, now);
        Ok(peer)
    }

    pub fn try_begin_auto_claim(&self) -> bool {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        if g.last_yield_at
            .is_some_and(|t| now.saturating_duration_since(t) < POST_YIELD_SUPPRESS)
        {
            return false;
        }
        if g.last_auto_claim_at
            .is_some_and(|t| now.saturating_duration_since(t) < AUTO_CLAIM_COOLDOWN)
        {
            return false;
        }
        g.last_auto_claim_at = Some(now);
        true
    }

    pub fn record_yield_from_peer(&self) {
        self.inner.lock().unwrap().last_yield_at = Some(Instant::now());
    }

    pub fn record_local_claim(&self) {
        self.inner.lock().unwrap().last_auto_claim_at = Some(Instant::now());
    }

    pub fn record_display_switch(&self, rec: DisplaySwitchRecord) {
        self.inner.lock().unwrap().last_display_switch = Some(rec);
    }

    pub fn record_message(&self, from_node_id: &str, from_name: &str, title: &str, message: &str) {
        let mut g = self.inner.lock().unwrap();
        let id = g.next_msg_id;
        g.next_msg_id = g.next_msg_id.saturating_add(1);
        g.messages.push_front(PeerMessageRecord {
            id,
            from_node_id: from_node_id.to_string(),
            from_name: from_name.chars().take(64).collect(),
            title: title.chars().take(80).collect(),
            message: message.chars().take(240).collect(),
            received_at_unix: unix_now(),
        });
        while g.messages.len() > MAX_RECENT_MESSAGES {
            g.messages.pop_back();
        }
    }

    pub fn next_cycle_target(&self) -> Option<CycleTarget> {
        let mut g = self.inner.lock().unwrap();
        let mut candidates = Vec::new();
        if g.config.local_input_code > 0 {
            candidates.push(CycleTarget::Local {
                input_code: g.config.local_input_code,
            });
        }
        for p in &g.config.peers {
            if p.input_code > 0 {
                candidates.push(CycleTarget::Peer {
                    peer_id: p.node_id.clone(),
                    input_code: p.input_code,
                });
            }
        }
        if candidates.is_empty() {
            return None;
        }
        g.cycle_cursor = (g.cycle_cursor + 1) % candidates.len();
        Some(candidates[g.cycle_cursor].clone())
    }

    pub fn snapshot(&self, local_monitors: Vec<PhysicalMonitorInfo>) -> ClusterSnapshot {
        let now = unix_now();
        let mut g = self.inner.lock().unwrap();
        Self::prune_pair_state(&mut g, now);
        g.discovered
            .retain(|_, d| now.saturating_sub(d.last_seen_unix) <= 90);
        let paired_ids: std::collections::HashSet<&str> =
            g.config.peers.iter().map(|p| p.node_id.as_str()).collect();
        let discovered_peers: Vec<DiscoveredPeer> = g
            .discovered
            .values()
            .filter(|d| !paired_ids.contains(d.node_id.as_str()))
            .cloned()
            .collect();
        let pending_pair_requests: Vec<PendingPairView> = g
            .pending_pairs
            .values()
            .filter(|p| matches!(p.status, PairRequestState::Pending))
            .map(|p| PendingPairView {
                request_id: p.request_id.clone(),
                requester_node_id: p.requester_node_id.clone(),
                requester_name: p.requester_name.clone(),
                requester_os: p.requester_os.clone(),
                requester_endpoints: p.requester_endpoints.clone(),
                verify_code: p.verify_code.clone(),
                remote_ip: p.remote_ip.clone(),
                created_at_unix: p.created_at_unix,
            })
            .collect();
        let peers: Vec<PairedPeerView> = g
            .config
            .peers
            .iter()
            .map(|p| {
                let rt = g.peer_runtime.get(&p.node_id);
                PairedPeerView {
                    node_id: p.node_id.clone(),
                    name: p.name.clone(),
                    os: p.os.clone(),
                    endpoints: p.endpoints.clone(),
                    input_code: p.input_code,
                    input_label: format_vcp_input_label(p.input_code),
                    paired_at_unix: p.paired_at_unix,
                    online: rt.is_some_and(|r| r.online),
                    last_seen_unix: rt.map(|r| r.last_seen_unix).unwrap_or(0),
                    host_locked: rt.is_some_and(|r| r.host_locked),
                    version: rt.map(|r| r.version.clone()).unwrap_or_default(),
                    monitors: rt.map(|r| r.monitors.clone()).unwrap_or_default(),
                    last_error: rt.and_then(|r| r.last_error.clone()),
                }
            })
            .collect();
        ClusterSnapshot {
            enabled: g.config.enabled,
            node_id: g.config.node_id.clone(),
            discovery_enabled: g.config.discovery_enabled,
            allow_insecure_peer_tls: g.config.allow_insecure_peer_tls,
            local_input_code: g.config.local_input_code,
            local_input_label: format_vcp_input_label(g.config.local_input_code),
            monitor_match: g.config.monitor_match.clone(),
            auto_claim_on_wake: g.config.auto_claim_on_wake,
            auto_claim_on_unlock: g.config.auto_claim_on_unlock,
            auto_claim_peer_id: g.config.auto_claim_peer_id.clone(),
            local_monitors,
            discovered_peers,
            pending_pair_requests,
            outgoing_pairs: g.outgoing_pairs.iter().cloned().collect(),
            peers,
            recent_messages: g.messages.iter().cloned().collect(),
            last_display_switch: g.last_display_switch.clone(),
        }
    }

    fn prune_pair_state(g: &mut ClusterState, now: u64) {
        g.pending_pairs
            .retain(|_, p| now.saturating_sub(p.created_at_unix) <= PAIR_REQUEST_TTL_SECS);
        for dq in g.pair_rate.values_mut() {
            while dq.front().is_some_and(|t| now.saturating_sub(*t) >= 60) {
                dq.pop_front();
            }
        }
        g.pair_rate.retain(|_, dq| !dq.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_rpc_signing_rejects_bad_sig_skew_and_replay() {
        let mut cfg = ClusterConfig {
            enabled: true,
            node_id: "node-b".into(),
            ..Default::default()
        };
        let key = "cd".repeat(32);
        cfg.peers.push(PairedPeerConfig {
            node_id: "node-a".into(),
            name: "Mac".into(),
            os: "macos".into(),
            endpoints: vec!["https://10.0.0.2:8787".into()],
            peer_key: key.clone(),
            input_code: 0x11,
            paired_at_unix: 100,
        });
        let mgr = ClusterManager::new(cfg);
        let now = unix_now();
        let body = br#"{"method":"peer.status","params":{}}"#;
        let sig = sign_peer_rpc(&key, "node-a", now, "nonce-123456", body);

        assert!(mgr.verify_peer_rpc("node-a", now, "nonce-123456", &sig, body).is_ok());
        // Replay rejected
        assert!(mgr.verify_peer_rpc("node-a", now, "nonce-123456", &sig, body).is_err());
        // Wrong sig rejected
        assert!(mgr.verify_peer_rpc("node-a", now, "nonce-654321", "00", body).is_err());
        // Expired timestamp rejected
        let old = now - 60;
        let old_sig = sign_peer_rpc(&key, "node-a", old, "nonce-old123", body);
        assert!(mgr.verify_peer_rpc("node-a", old, "nonce-old123", &old_sig, body).is_err());
    }

    #[test]
    fn approval_pairing_consumes_secret_once_and_never_leaks_key_in_snapshot() {
        let mgr = ClusterManager::new(ClusterConfig {
            enabled: true,
            node_id: "node-b".into(),
            ..Default::default()
        });
        let secret = "poll-secret-xyz";
        let secret_hash = hex_lower(&sha256(secret.as_bytes()));
        mgr.receive_pair_request(IncomingPairRequest {
            request_id: "req-1",
            requester_node_id: "node-a",
            requester_name: "MacBook",
            requester_os: "macos",
            requester_endpoints: vec!["https://10.0.0.2:8787".into()],
            verify_code: "123456",
            poll_secret_hash: &secret_hash,
            remote_ip: "10.0.0.2",
        })
        .unwrap();
        assert_eq!(mgr.poll_pair_request("req-1", "wrong"), PairPollResult::Unauthorized);
        assert_eq!(mgr.poll_pair_request("req-1", secret), PairPollResult::Pending);

        let local = PeerNodeInfo {
            node_id: "node-b".into(),
            name: "Studio".into(),
            os: "windows".into(),
            version: "0.8.7".into(),
            endpoints: vec!["https://10.0.0.3:8787".into()],
            ddc_supported: true,
        };
        let (peer_opt, _) = mgr.decide_pair_request("req-1", true, &local).unwrap();
        let peer = peer_opt.unwrap();
        let res = mgr.poll_pair_request("req-1", secret);
        assert!(matches!(res, PairPollResult::Approved { peer_key, .. } if peer_key == peer.peer_key));
        // Second poll MUST fail (one-time consumption)
        assert_eq!(mgr.poll_pair_request("req-1", secret), PairPollResult::NotFound);

        // Snapshot JSON must NEVER contain peer_key
        let snap_json = serde_json::to_string(&mgr.snapshot(vec![])).unwrap();
        assert!(!snap_json.contains(&peer.peer_key));
        assert!(!snap_json.contains("peer_key"));
    }

    #[test]
    fn anti_ping_pong_suppresses_immediate_reclaim_after_yield() {
        let mgr = ClusterManager::new(ClusterConfig {
            enabled: true,
            node_id: "n".into(),
            ..Default::default()
        });
        mgr.record_yield_from_peer();
        assert!(!mgr.try_begin_auto_claim());
    }
}
