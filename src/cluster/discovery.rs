//! Pure-Rust mDNS-SD discovery (`_idis-peer._tcp.local.`) for automatic LAN `idis` clustering.

use super::{ClusterManager, DiscoveredPeer, PeerNodeInfo};
use mdns_sd::{IfKind, ServiceDaemon, ServiceEvent, ServiceInfo};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tracing::{debug, warn};

const PEER_SERVICE_TYPE: &str = "_idis-peer._tcp.local.";

pub struct ClusterDiscoveryHandle {
    stop: Arc<AtomicBool>,
    daemon: Option<ServiceDaemon>,
    fullname: Option<String>,
    thread: Option<thread::JoinHandle<()>>,
}

impl ClusterDiscoveryHandle {
    pub fn start(local: PeerNodeInfo, manager: Arc<ClusterManager>) -> Option<Self> {
        let daemon = match ServiceDaemon::new() {
            Ok(d) => d,
            Err(e) => {
                warn!("Cluster mDNS discovery failed to start: {e}");
                return None;
            }
        };
        let mut props = HashMap::new();
        props.insert("nid".to_string(), local.node_id.clone());
        props.insert("name".to_string(), local.name.clone());
        props.insert("os".to_string(), local.os.clone());
        props.insert("ver".to_string(), local.version.clone());
        props.insert("ep".to_string(), local.endpoints.join(","));
        props.insert(
            "ddc".to_string(),
            if local.ddc_supported { "1" } else { "0" }.to_string(),
        );
        let short_id = &local.node_id[..local.node_id.len().min(8)];
        let inst = format!("idis-{short_id}");
        let host = format!("idis-{short_id}.local.");
        let port = local
            .endpoints
            .first()
            .and_then(|e| e.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()))
            .unwrap_or(8787);
        let _ = daemon.enable_interface(IfKind::All);
        let fullname = ServiceInfo::new(PEER_SERVICE_TYPE, &inst, &host, "", port, props)
            .ok()
            .map(|info| info.enable_addr_auto())
            .and_then(|info| {
                let fn_name = info.get_fullname().to_string();
                daemon.register(info).ok().map(|_| fn_name)
            });

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let rx_opt = daemon.browse(PEER_SERVICE_TYPE).ok();
        let thread = rx_opt.and_then(|rx| {
            thread::Builder::new()
                .name("idis-cluster-mdns".to_string())
                .spawn(move || {
                    while !stop_bg.load(Ordering::Acquire) {
                        match rx.recv_timeout(Duration::from_millis(400)) {
                            Ok(ServiceEvent::ServiceResolved(info)) => {
                                let txt = info.get_properties();
                                let nid = txt
                                    .get_property_val_str("nid")
                                    .unwrap_or("")
                                    .trim()
                                    .to_string();
                                if nid.is_empty() {
                                    continue;
                                }
                                let eps: Vec<String> = txt
                                    .get_property_val_str("ep")
                                    .unwrap_or("")
                                    .split(',')
                                    .map(str::trim)
                                    .filter(|s| {
                                        s.starts_with("http://") || s.starts_with("https://")
                                    })
                                    .map(str::to_string)
                                    .collect();
                                if eps.is_empty() {
                                    continue;
                                }
                                let peer = DiscoveredPeer {
                                    node_id: nid,
                                    name: txt
                                        .get_property_val_str("name")
                                        .unwrap_or("idis-node")
                                        .to_string(),
                                    os: txt.get_property_val_str("os").unwrap_or("").to_string(),
                                    version: txt
                                        .get_property_val_str("ver")
                                        .unwrap_or("")
                                        .to_string(),
                                    endpoints: eps,
                                    ddc_supported: txt.get_property_val_str("ddc") == Some("1"),
                                    last_seen_unix: super::unix_now(),
                                };
                                debug!("Cluster mDNS discovered {} ({})", peer.name, peer.node_id);
                                manager.upsert_discovered(peer);
                            }
                            Ok(ServiceEvent::ServiceRemoved(_, full)) => {
                                if let Some(short) = full
                                    .strip_prefix("idis-")
                                    .and_then(|s| s.split('.').next())
                                {
                                    let snap = manager.snapshot(vec![]);
                                    for d in snap.discovered_peers {
                                        if d.node_id.starts_with(short) {
                                            manager.remove_discovered(&d.node_id);
                                        }
                                    }
                                }
                            }
                            Ok(_) => {}
                            Err(e) => {
                                if e.to_string().to_ascii_lowercase().contains("disconnected") {
                                    break;
                                }
                            }
                        }
                    }
                })
                .ok()
        });

        Some(Self {
            stop,
            daemon: Some(daemon),
            fullname,
            thread,
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(d) = self.daemon.take() {
            if let Some(name) = self.fullname.take() {
                if let Ok(rx) = d.unregister(&name) {
                    let _ = rx.recv_timeout(Duration::from_millis(250));
                }
            }
            if let Ok(rx) = d.shutdown() {
                let _ = rx.recv_timeout(Duration::from_millis(200));
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for ClusterDiscoveryHandle {
    fn drop(&mut self) {
        self.stop();
    }
}
