use crate::platform::BonjourHandle;
use anyhow::{Context, Result};
use mdns_sd::{DaemonEvent, IfKind, ServiceDaemon, ServiceInfo};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

const SERVICE_TELEMETRY: &str = "_MSM_Video_Control_Service._tcp.local.";
const SERVICE_DATA: &str = "_MSM_Video_Service._tcp.local.";

pub struct MdnsBonjourHandle {
    daemon: Option<ServiceDaemon>,
    fullnames: Vec<String>,
}

impl BonjourHandle for MdnsBonjourHandle {
    fn stop(&mut self) {
        if let Some(daemon) = self.daemon.take() {
            // Wait briefly for each unregister receiver so TTL=0 goodbye packets hit the wire
            // BEFORE shutdown (prevents iOS clients from caching stale ephemeral ports after idle-close).
            let deadline = Instant::now() + Duration::from_millis(350);
            let mut rxs = Vec::new();
            for name in self.fullnames.drain(..) {
                if let Ok(rx) = daemon.unregister(&name) {
                    rxs.push(rx);
                }
            }
            for rx in rxs {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let _ = rx.recv_timeout(rem);
            }
            if let Ok(shut_rx) = daemon.shutdown() {
                let _ = shut_rx.recv_timeout(Duration::from_millis(200));
            }
        }
    }
}

impl Drop for MdnsBonjourHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Publish legacy display client Bonjour services (`_MSM_Video_Control_Service._tcp.` and
/// `_MSM_Video_Service._tcp.`) using pure-Rust mDNS-SD (used on Linux and Windows).
pub fn publish_mdns(
    service_name: &str,
    host_name: &str,
    telemetry_port: u16,
    data_port: u16,
) -> Result<Box<dyn BonjourHandle>> {
    let handle = publish_mdns_inner(service_name, host_name, telemetry_port, data_port)?;
    Ok(Box::new(handle))
}

fn sanitize_mdns_host_label(host_name: &str) -> String {
    let trimmed = host_name.trim().trim_end_matches('.');
    let without_local = if trimmed.len() >= 6
        && trimmed[trimmed.len() - 6..].eq_ignore_ascii_case(".local")
    {
        &trimmed[..trimmed.len() - 6]
    } else {
        trimmed
    };
    let mut clean = String::with_capacity(without_local.len().min(63));
    for ch in without_local.chars() {
        if clean.len() >= 63 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' {
            clean.push(ch);
        } else if ch == ' ' || ch == '_' {
            clean.push('-');
        }
    }
    let clean = clean.trim_matches('-').to_string();
    if clean.is_empty() {
        "idis-host".to_string()
    } else {
        clean
    }
}

fn publish_mdns_inner(
    service_name: &str,
    host_name: &str,
    telemetry_port: u16,
    data_port: u16,
) -> Result<MdnsBonjourHandle> {
    let daemon = ServiceDaemon::new().context("failed to start mDNS-SD daemon")?;
    if let Ok(monitor) = daemon.monitor() {
        let _ = std::thread::Builder::new()
            .name("mdns-monitor".to_string())
            .spawn(move || {
                while let Ok(ev) = monitor.recv() {
                    match ev {
                        DaemonEvent::Error(e) => warn!("mDNS daemon error: {e}"),
                        DaemonEvent::Announce(svc, addr) => {
                            debug!("mDNS announced {svc} on {addr}");
                        }
                        _ => {}
                    }
                }
            });
    }
    let fullnames = register_msm_services(&daemon, service_name, host_name, telemetry_port, data_port)?;
    Ok(MdnsBonjourHandle {
        daemon: Some(daemon),
        fullnames,
    })
}

fn register_msm_services(
    daemon: &ServiceDaemon,
    service_name: &str,
    host_name: &str,
    telemetry_port: u16,
    data_port: u16,
) -> Result<Vec<String>> {
    // Legacy iDisplay Bonjour service names are 25 bytes (`MSM_Video_Control_Service`) and
    // 17 bytes (`MSM_Video_Service`), exceeding mdns-sd's default RFC 6335 cap of 15 bytes.
    // Without raising this limit to 30, mdns-sd silently rejects both registrations asynchronously!
    daemon
        .set_service_name_len_max(30)
        .context("failed to configure mDNS service name length limit")?;
    let host_fqdn = format!("{}.local.", sanitize_mdns_host_label(host_name));

    // Scope announcements to detected physical LAN IPv4 addresses when available so Docker/WSL/Hyper-V
    // virtual adapters do not pollute iOS Bonjour A records; fall back to auto-addr in isolated test envs.
    let lan_ips: Vec<IpAddr> = crate::netinfo::detect_lan_ipv4s()
        .into_iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect();
    let use_explicit_ips = !lan_ips.is_empty();
    if use_explicit_ips {
        let _ = daemon.disable_interface(IfKind::All);
        for &ip in &lan_ips {
            let _ = daemon.enable_interface(IfKind::Addr(ip));
        }
    }
    let ip_list_str = lan_ips
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");

    let empty_props: [(&str, &str); 0] = [];
    let mut tel_info = ServiceInfo::new(
        SERVICE_TELEMETRY,
        service_name,
        &host_fqdn,
        if use_explicit_ips { ip_list_str.as_str() } else { "" },
        telemetry_port,
        &empty_props[..],
    )
    .context("failed to construct telemetry mDNS ServiceInfo")?;
    if !use_explicit_ips {
        tel_info = tel_info.enable_addr_auto();
    }
    // Skip RFC 6762 probing so Windows `dnscache` / Linux `avahi-daemon` owning `<host>.local.`
    // does not trigger false hostname conflicts or stall announcement.
    tel_info.set_requires_probe(false);

    let mut data_info = ServiceInfo::new(
        SERVICE_DATA,
        service_name,
        &host_fqdn,
        if use_explicit_ips { ip_list_str.as_str() } else { "" },
        data_port,
        &empty_props[..],
    )
    .context("failed to construct data mDNS ServiceInfo")?;
    if !use_explicit_ips {
        data_info = data_info.enable_addr_auto();
    }
    data_info.set_requires_probe(false);

    let mut fullnames = Vec::new();
    let tel_full = tel_info.get_fullname().to_string();
    let data_full = data_info.get_fullname().to_string();

    if let Err(e) = daemon.register(tel_info) {
        warn!("mDNS register telemetry failed: {e}");
    } else {
        fullnames.push(tel_full);
    }
    if let Err(e) = daemon.register(data_info) {
        warn!("mDNS register data failed: {e}");
    } else {
        fullnames.push(data_full);
    }

    Ok(fullnames)
}

/// Discovered OpenDisplay receiver event emitted by the `_opensidecar._tcp.local.` browser.
#[derive(Debug, Clone)]
pub enum OpenDisplayMdnsEvent {
    Resolved {
        fullname: String,
        name: String,
        id: Option<String>,
        pv: u32,
        host: String,
        port: u16,
    },
    Removed {
        fullname: String,
    },
}

/// Browse `_opensidecar._tcp.local.` OpenDisplay receivers using the existing `mdns-sd` crate
/// (Linux & Windows). Runs until `stop` becomes true or the returned handle is dropped.
pub struct OpenDisplayMdnsBrowser {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    daemon: Option<ServiceDaemon>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl OpenDisplayMdnsBrowser {
    pub fn start<F>(mut on_event: F) -> Result<Self>
    where
        F: FnMut(OpenDisplayMdnsEvent) + Send + 'static,
    {
        let daemon = ServiceDaemon::new().context("failed to create mDNS browse daemon")?;
        let rx = daemon
            .browse(crate::protocol::opendisplay::OPENDISPLAY_SERVICE_TYPE)
            .context("failed to browse _opensidecar._tcp.local.")?;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_t = stop.clone();
        let thread = std::thread::spawn(move || {
            while !stop_t.load(std::sync::atomic::Ordering::SeqCst) {
                match rx.recv_timeout(Duration::from_millis(400)) {
                    Ok(mdns_sd::ServiceEvent::ServiceResolved(info)) => {
                        let fullname = info.get_fullname().to_string();
                        let short_name = fullname
                            .split("._opensidecar._tcp")
                            .next()
                            .unwrap_or(&fullname)
                            .to_string();
                        let id = info
                            .get_property_val_str("id")
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                        let pv = info
                            .get_property_val_str("pv")
                            .and_then(|s| s.trim().parse::<u32>().ok())
                            .filter(|&v| v >= 1)
                            .unwrap_or(1);
                        let port = info.get_port();
                        let host = info
                            .get_addresses_v4()
                            .into_iter()
                            .next()
                            .map(|ip| ip.to_string())
                            .or_else(|| {
                                info.get_addresses()
                                    .iter()
                                    .next()
                                    .map(|ip| ip.to_string())
                            })
                            .unwrap_or_else(|| info.get_hostname().trim_end_matches('.').to_string());
                        if !host.is_empty() && port > 0 {
                            on_event(OpenDisplayMdnsEvent::Resolved {
                                fullname,
                                name: short_name,
                                id,
                                pv,
                                host,
                                port,
                            });
                        }
                    }
                    Ok(mdns_sd::ServiceEvent::ServiceRemoved(_, fullname)) => {
                        on_event(OpenDisplayMdnsEvent::Removed { fullname });
                    }
                    Ok(_) => {}
                    Err(flume_err) => {
                        let msg = format!("{flume_err}");
                        if msg.contains("disconnected") {
                            break;
                        }
                    }
                }
            }
        });
        Ok(Self {
            stop,
            daemon: Some(daemon),
            thread: Some(thread),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(daemon) = self.daemon.take() {
            let _ = daemon.stop_browse(crate::protocol::opendisplay::OPENDISPLAY_SERVICE_TYPE);
            if let Ok(rx) = daemon.shutdown() {
                let _ = rx.recv_timeout(Duration::from_millis(200));
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for OpenDisplayMdnsBrowser {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdns_sd::DaemonEvent;
    use std::time::{Duration, Instant};

    #[test]
    fn publish_mdns_announces_long_msm_service_names_without_error() {
        let daemon = ServiceDaemon::new().unwrap();
        let monitor = daemon.monitor().unwrap();
        let fullnames =
            register_msm_services(&daemon, "IdisMdnsTest", "IdisMdnsTest", 59026, 59027).unwrap();
        let mut handle = MdnsBonjourHandle {
            daemon: Some(daemon),
            fullnames,
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut announced_tel = false;
        let mut announced_data = false;
        while Instant::now() < deadline && !(announced_tel && announced_data) {
            match monitor.recv_timeout(Duration::from_millis(100)) {
                Ok(DaemonEvent::Error(err)) => {
                    panic!("mDNS daemon emitted error while registering MSM services: {err}");
                }
                Ok(DaemonEvent::Announce(name, _)) => {
                    if name.contains(SERVICE_TELEMETRY) {
                        announced_tel = true;
                    }
                    if name.contains(SERVICE_DATA) {
                        announced_data = true;
                    }
                }
                Ok(_) => {}
                Err(_) => {}
            }
        }
        handle.stop();
        assert!(
            announced_tel && announced_data,
            "expected both _MSM_Video_Control_Service (25B) and _MSM_Video_Service (17B) to be announced (tel={announced_tel}, data={announced_data})"
        );
    }
}
