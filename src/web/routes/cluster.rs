//! HTTP routes for decentralized peer cluster discovery, approval pairing,
//! HMAC-authenticated peer RPC, shared-display switching, and cross-node messaging.

use super::{send_invalid_json, send_json, send_not_found, RouteCtx};
use crate::cluster::client::{call_peer_rpc, post_peer_json};
use crate::cluster::{unix_now, IncomingPairRequest, OutgoingPairAttempt, PairPollResult};
use crate::user_config::{sanitize_peer_endpoint, PairedPeerConfig};
use crate::util::{generate_random_hex, hex_lower, sha256};
use crate::web::WebState;
use anyhow::Result;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

const PAIR_POLL_MAX_WAIT: Duration = Duration::from_secs(120);

fn send_cluster_err(ctx: &mut RouteCtx, status: &'static str, msg: String) -> Result<()> {
    send_json(&mut ctx.stream, status, &[], &json!({ "error": msg }))
}

fn send_cluster_ok(ctx: &mut RouteCtx, state: &WebState, extra: Option<(&str, Value)>) -> Result<()> {
    let mut obj = serde_json::Map::new();
    obj.insert("ok".to_string(), json!(true));
    obj.insert("cluster".to_string(), json!(state.registry.cluster_snapshot()));
    if let Some((k, v)) = extra {
        obj.insert(k.to_string(), v);
    }
    send_json(&mut ctx.stream, "200 OK", &[], &Value::Object(obj))
}

fn make_verify_code() -> String {
    let hex = generate_random_hex(4);
    let n = u32::from_str_radix(&hex, 16).unwrap_or(0) % 1_000_000;
    format!("{n:06}")
}

pub(super) fn dispatch_peer_route(ctx: &mut RouteCtx) -> Result<()> {
    match ctx.req.path.as_str() {
        "/api/peer/pair/request" => handle_peer_pair_request(ctx),
        "/api/peer/pair/poll" => handle_peer_pair_poll(ctx),
        "/api/peer/rpc" => handle_peer_rpc(ctx),
        _ => send_not_found(&mut ctx.stream),
    }
}

pub(super) fn dispatch_admin_cluster_route(ctx: &mut RouteCtx) -> Result<()> {
    match ctx.req.path.as_str() {
        "/api/admin/cluster/config" => handle_admin_cluster_config(ctx),
        "/api/admin/cluster/pair/start" => handle_admin_pair_start(ctx),
        "/api/admin/cluster/pair/decide" => handle_admin_pair_decide(ctx),
        "/api/admin/cluster/peers/remove" => handle_admin_peer_remove(ctx),
        "/api/admin/cluster/peers/update" => handle_admin_peer_update(ctx),
        "/api/admin/cluster/peers/refresh" => handle_admin_peer_refresh(ctx),
        "/api/admin/cluster/display/claim" => handle_admin_display_claim(ctx),
        "/api/admin/cluster/display/switch" => handle_admin_display_switch(ctx),
        "/api/admin/cluster/notify" => handle_admin_cluster_notify(ctx),
        _ => send_not_found(&mut ctx.stream),
    }
}

#[derive(Deserialize)]
struct PeerPairRequestBody {
    request_id: String,
    node_id: String,
    name: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    endpoints: Vec<String>,
    #[serde(default)]
    verify_code: String,
    poll_secret_hash: String,
}

fn handle_peer_pair_request(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(req) = serde_json::from_slice::<PeerPairRequestBody>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    let endpoints: Vec<String> = req
        .endpoints
        .iter()
        .filter_map(|e| sanitize_peer_endpoint(e))
        .collect();
    let incoming = IncomingPairRequest {
        request_id: req.request_id.trim(),
        requester_node_id: req.node_id.trim(),
        requester_name: req.name.trim(),
        requester_os: req.os.trim(),
        requester_endpoints: endpoints,
        verify_code: req.verify_code.trim(),
        poll_secret_hash: req.poll_secret_hash.trim(),
        remote_ip: &ctx.peer.ip().to_string(),
    };
    match ctx.state.registry.cluster_manager().receive_pair_request(incoming) {
        Ok(()) => {
            let toast = format!(
                "收到来自 {} 的集群配对请求（核验码 {}），请在管理页审批",
                req.name.trim(),
                req.verify_code.trim()
            );
            ctx.state
                .registry
                .emit_host_hud_osd_with_duration(0, toast, "info", 4_000);
            info!(
                "Cluster pair request received from {} ({})",
                req.name.trim(),
                ctx.peer.ip()
            );
            send_json(
                &mut ctx.stream,
                "200 OK",
                &[],
                &json!({ "ok": true, "status": "pending" }),
            )
        }
        Err(e) => send_cluster_err(ctx, "400 Bad Request", format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct PeerPairPollBody {
    request_id: String,
    poll_secret: String,
}

fn handle_peer_pair_poll(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(req) = serde_json::from_slice::<PeerPairPollBody>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    let res = ctx
        .state
        .registry
        .cluster_manager()
        .poll_pair_request(req.request_id.trim(), req.poll_secret.trim());
    match res {
        PairPollResult::Pending => {
            send_json(&mut ctx.stream, "200 OK", &[], &json!({ "status": "pending" }))
        }
        PairPollResult::Denied => {
            send_json(&mut ctx.stream, "200 OK", &[], &json!({ "status": "denied" }))
        }
        PairPollResult::NotFound => send_not_found(&mut ctx.stream),
        PairPollResult::Unauthorized => {
            send_cluster_err(ctx, "403 Forbidden", "unauthorized".to_string())
        }
        PairPollResult::Approved {
            peer_key,
            responder_node_id,
            responder_name,
            responder_os,
            responder_endpoints,
            responder_input_code,
        } => send_json(
            &mut ctx.stream,
            "200 OK",
            &[],
            &json!({
                "status": "approved",
                "peer_key": peer_key,
                "responder_node_id": responder_node_id,
                "responder_name": responder_name,
                "responder_os": responder_os,
                "responder_endpoints": responder_endpoints,
                "responder_input_code": responder_input_code,
            }),
        ),
    }
}

#[derive(Deserialize)]
struct PeerRpcBody {
    method: String,
    #[serde(default)]
    params: Value,
}

fn handle_peer_rpc(ctx: &mut RouteCtx) -> Result<()> {
    let h = &ctx.req.headers;
    let (Some(node_id), Some(ts_str), Some(nonce), Some(sig)) = (
        h.get("x-idis-node"),
        h.get("x-idis-ts"),
        h.get("x-idis-nonce"),
        h.get("x-idis-sig"),
    ) else {
        return send_cluster_err(ctx, "401 Unauthorized", "missing peer auth headers".to_string());
    };
    let Ok(ts_unix) = ts_str.trim().parse::<u64>() else {
        return send_cluster_err(ctx, "401 Unauthorized", "invalid timestamp".to_string());
    };
    let peer = match ctx.state.registry.cluster_manager().verify_peer_rpc(
        node_id.trim(),
        ts_unix,
        nonce.trim(),
        sig.trim(),
        &ctx.req.body,
    ) {
        Ok(p) => p,
        Err(e) => {
            warn!("Rejected peer RPC from {}: {e:#}", ctx.peer.ip());
            return send_cluster_err(ctx, "401 Unauthorized", format!("{e:#}"));
        }
    };
    let Ok(rpc) = serde_json::from_slice::<PeerRpcBody>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    match ctx
        .state
        .registry
        .handle_incoming_peer_rpc(&peer, rpc.method.trim(), &rpc.params)
    {
        Ok(val) => send_json(&mut ctx.stream, "200 OK", &[], &val),
        Err(e) => send_cluster_err(ctx, "400 Bad Request", format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct ClusterConfigUpdateBody {
    enabled: Option<bool>,
    discovery_enabled: Option<bool>,
    allow_insecure_peer_tls: Option<bool>,
    local_input_code: Option<u8>,
    monitor_match: Option<String>,
    auto_claim_on_wake: Option<bool>,
    auto_claim_on_unlock: Option<bool>,
    auto_claim_peer_id: Option<String>,
}

fn handle_admin_cluster_config(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(req) = serde_json::from_slice::<ClusterConfigUpdateBody>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    let mut cfg = ctx.state.registry.cluster_config();
    if let Some(v) = req.enabled {
        cfg.enabled = v;
    }
    if let Some(v) = req.discovery_enabled {
        cfg.discovery_enabled = v;
    }
    if let Some(v) = req.allow_insecure_peer_tls {
        cfg.allow_insecure_peer_tls = v;
    }
    if let Some(v) = req.local_input_code {
        cfg.local_input_code = v;
    }
    if let Some(v) = req.monitor_match {
        cfg.monitor_match = v;
    }
    if let Some(v) = req.auto_claim_on_wake {
        cfg.auto_claim_on_wake = v;
    }
    if let Some(v) = req.auto_claim_on_unlock {
        cfg.auto_claim_on_unlock = v;
    }
    if let Some(v) = req.auto_claim_peer_id {
        cfg.auto_claim_peer_id = v;
    }
    match ctx.state.registry.apply_and_persist_cluster_config(cfg) {
        Ok(_) => {
            ctx.state.sync_cluster_discovery();
            let state = ctx.state.clone();
            send_cluster_ok(ctx, &state, None)
        }
        Err(e) => send_cluster_err(ctx, "500 Internal Server Error", format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct PairStartBody {
    endpoint: String,
    #[serde(default)]
    target_name: String,
}

fn handle_admin_pair_start(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(req) = serde_json::from_slice::<PairStartBody>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    let cfg = ctx.state.registry.cluster_config();
    if !cfg.enabled {
        return send_cluster_err(
            ctx,
            "400 Bad Request",
            "请先开启局域网集群开关后再发起配对".to_string(),
        );
    }
    let Some(endpoint) = sanitize_peer_endpoint(&req.endpoint) else {
        return send_cluster_err(
            ctx,
            "400 Bad Request",
            "节点地址无效，需为 http://host:port 或 https://host:port".to_string(),
        );
    };
    let local_info = ctx
        .state
        .registry
        .local_peer_node_info(ctx.state.build_local_peer_endpoints());
    let request_id = generate_random_hex(12);
    let poll_secret = generate_random_hex(24);
    let poll_secret_hash = hex_lower(&sha256(poll_secret.as_bytes()));
    let verify_code = make_verify_code();
    let body = serde_json::to_vec(&json!({
        "request_id": request_id,
        "node_id": local_info.node_id,
        "name": local_info.name,
        "os": local_info.os,
        "endpoints": local_info.endpoints,
        "verify_code": verify_code,
        "poll_secret_hash": poll_secret_hash,
    }))?;
    match post_peer_json(
        &endpoint,
        "/api/peer/pair/request",
        &[],
        &body,
        cfg.allow_insecure_peer_tls,
    ) {
        Ok((200, _)) => {}
        Ok((status, val)) => {
            let msg = val
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("pair request rejected");
            return send_cluster_err(ctx, "502 Bad Gateway", format!("对方返回 HTTP {status}: {msg}"));
        }
        Err(e) => return send_cluster_err(ctx, "502 Bad Gateway", format!("{e:#}")),
    }

    let attempt = OutgoingPairAttempt {
        request_id: request_id.clone(),
        target_endpoint: endpoint.clone(),
        target_name: req.target_name.trim().to_string(),
        verify_code: verify_code.clone(),
        status: "pending".to_string(),
        detail: Some("等待对方管理页审批".to_string()),
        started_at_unix: unix_now(),
    };
    ctx.state
        .registry
        .cluster_manager()
        .record_outgoing_pair(attempt);
    spawn_pair_poll_thread(
        ctx.state.clone(),
        endpoint,
        request_id.clone(),
        poll_secret,
        cfg.allow_insecure_peer_tls,
    );
    let state = ctx.state.clone();
    send_cluster_ok(
        ctx,
        &state,
        Some((
            "pair",
            json!({ "request_id": request_id, "verify_code": verify_code }),
        )),
    )
}

fn spawn_pair_poll_thread(
    state: Arc<WebState>,
    endpoint: String,
    request_id: String,
    poll_secret: String,
    allow_insecure_tls: bool,
) {
    let _ = thread::Builder::new()
        .name("cluster-pair-poll".to_string())
        .spawn(move || {
            let started = Instant::now();
            let mut ticks = 0u32;
            let body = serde_json::to_vec(&json!({
                "request_id": request_id,
                "poll_secret": poll_secret,
            }))
            .unwrap_or_default();
            while started.elapsed() < PAIR_POLL_MAX_WAIT
                && !state.stopping.load(Ordering::Acquire)
                && !state.global_stop.load(Ordering::Acquire)
            {
                let delay = if ticks < 30 {
                    Duration::from_millis(300)
                } else {
                    Duration::from_secs(1)
                };
                ticks = ticks.saturating_add(1);
                thread::sleep(delay);
                let Ok((status, val)) = post_peer_json(
                    &endpoint,
                    "/api/peer/pair/poll",
                    &[],
                    &body,
                    allow_insecure_tls,
                ) else {
                    continue;
                };
                if handle_pair_poll_response(&state, &request_id, &endpoint, status, &val) {
                    return;
                }
            }
            state
                .registry
                .cluster_manager()
                .update_outgoing_pair(&request_id, "timeout", Some("等待审批超时".to_string()));
        });
}

fn handle_pair_poll_response(
    state: &WebState,
    request_id: &str,
    endpoint: &str,
    status: u16,
    val: &Value,
) -> bool {
    let mgr = state.registry.cluster_manager();
    if status != 200 {
        if status == 404 || status == 403 {
            mgr.update_outgoing_pair(request_id, "expired", Some("配对请求已过期或失效".to_string()));
            return true;
        }
        return false;
    }
    match val.get("status").and_then(|v| v.as_str()).unwrap_or("") {
        "pending" => false,
        "denied" => {
            mgr.update_outgoing_pair(request_id, "denied", Some("对方已拒绝配对".to_string()));
            true
        }
        "approved" => {
            let Some(peer) = build_peer_from_poll_approval(val, endpoint) else {
                mgr.update_outgoing_pair(request_id, "error", Some("审批响应缺少必要字段".to_string()));
                return true;
            };
            let peer_name = peer.name.clone();
            if let Some(next_cfg) = mgr.add_or_update_peer(peer) {
                let _ = state.registry.persist_cluster_config(next_cfg);
                state.registry.refresh_cluster_peers();
            }
            mgr.update_outgoing_pair(request_id, "approved", Some(format!("已与 {peer_name} 完成配对")));
            debug!("Cluster pair poll completed for {peer_name}");
            true
        }
        _ => false,
    }
}

fn build_peer_from_poll_approval(val: &Value, fallback_endpoint: &str) -> Option<PairedPeerConfig> {
    let node_id = val.get("responder_node_id")?.as_str()?.trim().to_string();
    let peer_key = val.get("peer_key")?.as_str()?.trim().to_string();
    let name = val
        .get("responder_name")
        .and_then(|v| v.as_str())
        .unwrap_or("idis-node")
        .trim()
        .to_string();
    let os = val
        .get("responder_os")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut endpoints: Vec<String> = val
        .get("responder_endpoints")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().and_then(sanitize_peer_endpoint))
                .collect()
        })
        .unwrap_or_default();
    if let Some(fb) = sanitize_peer_endpoint(fallback_endpoint) {
        if !endpoints.contains(&fb) {
            endpoints.insert(0, fb);
        }
    }
    let input_code = val
        .get("responder_input_code")
        .and_then(|v| v.as_u64())
        .filter(|&n| n <= 255)
        .unwrap_or(0) as u8;
    Some(PairedPeerConfig {
        node_id,
        name,
        os,
        endpoints,
        peer_key,
        input_code,
        paired_at_unix: unix_now(),
    })
}

#[derive(Deserialize)]
struct PairDecideBody {
    request_id: String,
    approve: bool,
}

fn handle_admin_pair_decide(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(req) = serde_json::from_slice::<PairDecideBody>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    let local_info = ctx
        .state
        .registry
        .local_peer_node_info(ctx.state.build_local_peer_endpoints());
    match ctx
        .state
        .registry
        .cluster_manager()
        .decide_pair_request(req.request_id.trim(), req.approve, &local_info)
    {
        Ok((_peer, next_cfg)) => {
            if req.approve {
                let _ = ctx.state.registry.persist_cluster_config(next_cfg);
            }
            let state = ctx.state.clone();
            send_cluster_ok(ctx, &state, None)
        }
        Err(e) => send_cluster_err(ctx, "400 Bad Request", format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct PeerRemoveBody {
    node_id: String,
}

fn handle_admin_peer_remove(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(req) = serde_json::from_slice::<PeerRemoveBody>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    let cfg = ctx.state.registry.cluster_config();
    let (removed, next_cfg) = ctx
        .state
        .registry
        .cluster_manager()
        .remove_peer(req.node_id.trim());
    let _ = ctx.state.registry.persist_cluster_config(next_cfg);
    if let Some(peer) = removed {
        let _ = call_peer_rpc(
            &peer,
            &cfg.node_id,
            "peer.unpair",
            json!({}),
            cfg.allow_insecure_peer_tls,
        );
    }
    let state = ctx.state.clone();
    send_cluster_ok(ctx, &state, None)
}

#[derive(Deserialize)]
struct PeerUpdateBody {
    node_id: String,
    name: Option<String>,
    input_code: Option<u8>,
    endpoints: Option<Vec<String>>,
}

fn handle_admin_peer_update(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(req) = serde_json::from_slice::<PeerUpdateBody>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    match ctx.state.registry.cluster_manager().update_peer_meta(
        req.node_id.trim(),
        req.name,
        req.input_code,
        req.endpoints,
    ) {
        Ok(next_cfg) => {
            let _ = ctx.state.registry.persist_cluster_config(next_cfg);
            let state = ctx.state.clone();
            send_cluster_ok(ctx, &state, None)
        }
        Err(e) => send_cluster_err(ctx, "400 Bad Request", format!("{e:#}")),
    }
}

fn handle_admin_peer_refresh(ctx: &mut RouteCtx) -> Result<()> {
    ctx.state.registry.refresh_cluster_peers();
    let state = ctx.state.clone();
    send_cluster_ok(ctx, &state, None)
}

#[derive(Deserialize)]
struct DisplayClaimBody {
    #[serde(default)]
    input_code: Option<u8>,
}

fn handle_admin_display_claim(ctx: &mut RouteCtx) -> Result<()> {
    let req: DisplayClaimBody = if ctx.req.body.is_empty() {
        DisplayClaimBody { input_code: None }
    } else {
        match serde_json::from_slice(&ctx.req.body) {
            Ok(v) => v,
            Err(_) => return send_invalid_json(&mut ctx.stream),
        }
    };
    match ctx
        .state
        .registry
        .claim_shared_display(req.input_code, "admin_ui", true)
    {
        Ok(msg) => {
            let state = ctx.state.clone();
            send_cluster_ok(ctx, &state, Some(("message", json!(msg))))
        }
        Err(e) => send_cluster_err(ctx, "400 Bad Request", format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct DisplaySwitchBody {
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    input_code: Option<u8>,
}

fn handle_admin_display_switch(ctx: &mut RouteCtx) -> Result<()> {
    let req: DisplaySwitchBody = if ctx.req.body.is_empty() {
        DisplaySwitchBody {
            peer_id: None,
            input_code: None,
        }
    } else {
        match serde_json::from_slice(&ctx.req.body) {
            Ok(v) => v,
            Err(_) => return send_invalid_json(&mut ctx.stream),
        }
    };
    match ctx
        .state
        .registry
        .switch_display_to_peer(req.peer_id.as_deref(), req.input_code)
    {
        Ok(msg) => {
            let state = ctx.state.clone();
            send_cluster_ok(ctx, &state, Some(("message", json!(msg))))
        }
        Err(e) => send_cluster_err(ctx, "400 Bad Request", format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct ClusterNotifyBody {
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    title: String,
    message: String,
}

fn handle_admin_cluster_notify(ctx: &mut RouteCtx) -> Result<()> {
    let Ok(req) = serde_json::from_slice::<ClusterNotifyBody>(&ctx.req.body) else {
        return send_invalid_json(&mut ctx.stream);
    };
    match ctx
        .state
        .registry
        .send_peer_notify(req.peer_id.as_deref(), &req.title, &req.message)
    {
        Ok(msg) => {
            let state = ctx.state.clone();
            send_cluster_ok(ctx, &state, Some(("message", json!(msg))))
        }
        Err(e) => send_cluster_err(ctx, "400 Bad Request", format!("{e:#}")),
    }
}
