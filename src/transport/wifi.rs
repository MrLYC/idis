use crate::config::AppConfig;
use crate::platform::{BonjourHandle, DisplayBackend};
#[cfg(not(windows))]
use crate::protocol::framing::write_canal_tcp_parts_with_deadline;
use crate::protocol::framing::{
    read_canal_block_limited, read_canal_block_limited_deadline, MAX_CONTROL_FRAME_SIZE,
    MAX_PREAUTH_FRAME_SIZE,
};
use crate::session::SessionRegistry;
use crate::transport::{
    accept_interruptible, enable_tcp_keepalive, is_tcp_peer_closed, set_tcp_send_buffer,
    tcp_send_readiness, FrameWriter, PollOutcome, SendReadiness, SharedFrameWriter, WakePipe,
};
use anyhow::{Context, Result};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

/// Kernel TCP TX unsent-byte threshold above which Wi-Fi video frame commits pause cleanly
/// before byte 0 so stale frames can be dropped without framing desync. Sized above a single
/// 2048x1536 Retina IDR keyframe (~150-250 KiB) so normal keyframes never false-trigger stalls,
/// while `!POLLOUT` still immediately catches full kernel TX buffers of any size.
const WIFI_TX_CONGESTED_UNSENT_BYTES: usize = 512 * 1024;
/// Explicit `SO_SNDBUF` for accepted Wi-Fi data sockets so macOS's default 128 KiB send buffer
/// never marks a single 130-250 KiB Retina IDR as `!POLLOUT` congestion.
const WIFI_DATA_SO_SNDBUF_BYTES: usize = 1024 * 1024;

/// `MSMCanalSocket` TCP writer (`[u32_le len][payload]`).
/// Uses a separate write serializer lock so `close()` can invoke `TcpStream::shutdown` lock-free
/// and immediately interrupt a thread blocked in `write_all` on a dead/sleeping iPad socket.
pub struct TcpCanalWriter {
    write_lock: Mutex<()>,
    closed: AtomicBool,
    stream: TcpStream,
    timeout_secs: Option<Arc<AtomicU64>>,
}

impl TcpCanalWriter {
    pub fn new(stream: TcpStream) -> Self {
        Self {
            write_lock: Mutex::new(()),
            closed: AtomicBool::new(false),
            stream,
            timeout_secs: None,
        }
    }

    pub fn new_with_timeout(stream: TcpStream, timeout_secs: Arc<AtomicU64>) -> Self {
        Self {
            write_lock: Mutex::new(()),
            closed: AtomicBool::new(false),
            stream,
            timeout_secs: Some(timeout_secs),
        }
    }

    fn effective_timeout(&self) -> Duration {
        if let Some(ref atom) = self.timeout_secs {
            let secs = atom.load(Ordering::Acquire).clamp(
                crate::user_config::MIN_WIFI_SEND_TIMEOUT_SECS,
                crate::user_config::MAX_WIFI_SEND_TIMEOUT_SECS,
            );
            Duration::from_secs(secs)
        } else {
            self.stream
                .write_timeout()
                .ok()
                .flatten()
                .unwrap_or(Duration::from_secs(
                    crate::user_config::DEFAULT_WIFI_SEND_TIMEOUT_SECS,
                ))
        }
    }

    #[cfg(windows)]
    fn write_canal_parts_windows(&self, parts: &[&[u8]]) -> Result<()> {
        use std::io::{IoSlice, Write};

        if self.closed.load(Ordering::Acquire) {
            anyhow::bail!("TCP canal writer closed");
        }
        let total: usize = parts.iter().map(|p| p.len()).sum();
        if total > crate::protocol::framing::MAX_FRAME_SIZE {
            anyhow::bail!("MSMCanalSocket block too large: {total} bytes");
        }
        let len_bytes = (total as u32).to_le_bytes();
        let mut all_parts: Vec<&[u8]> = Vec::with_capacity(1 + parts.len());
        all_parts.push(&len_bytes);
        all_parts.extend_from_slice(parts);

        let orig_timeout = self.stream.write_timeout().ok().flatten();
        let total_budget = self.effective_timeout();
        let budget_secs = total_budget.as_secs().max(1);
        let start = Instant::now();
        let deadline = start + total_budget;
        let mut idx = 0usize;
        let mut off = 0usize;
        let mut s = &self.stream;
        let result: Result<()> = loop {
            while idx < all_parts.len() && off >= all_parts[idx].len() {
                idx += 1;
                off = 0;
            }
            if idx >= all_parts.len() {
                break Ok(());
            }
            if self.closed.load(Ordering::Acquire) {
                break Err(anyhow::anyhow!("TCP canal writer closed"));
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break Err(anyhow::anyhow!(
                    "write timeout (SO_SNDTIMEO={}s, elapsed={}ms)",
                    budget_secs,
                    start.elapsed().as_millis()
                ));
            }
            // Winsock `shutdown()` does not interrupt a synchronous blocking `send()`, so slice
            // `SO_SNDTIMEO` to <=120ms to observe lock-free `close()` promptly without hanging.
            let slice_timeout = rem.min(Duration::from_millis(120));
            let _ = self.stream.set_write_timeout(Some(slice_timeout));

            const MAX_CHUNK: usize = 64 * 1024;
            let mut ios: [IoSlice<'_>; 8] = [IoSlice::new(&[]); 8];
            let mut n_ios = 0usize;
            let mut budget = MAX_CHUNK;
            for (k, p) in all_parts[idx..].iter().enumerate().take(8) {
                let slice = if k == 0 { &p[off..] } else { p };
                if !slice.is_empty() {
                    let take = slice.len().min(budget);
                    ios[n_ios] = IoSlice::new(&slice[..take]);
                    n_ios += 1;
                    budget -= take;
                    if budget == 0 {
                        break;
                    }
                }
            }
            if n_ios == 0 {
                break Ok(());
            }
            match s.write_vectored(&ios[..n_ios]) {
                Ok(0) => break Err(anyhow::anyhow!("TCP canal write returned 0 bytes")),
                Ok(mut n) => {
                    while n > 0 && idx < all_parts.len() {
                        let avail = all_parts[idx].len() - off;
                        if n < avail {
                            off += n;
                            n = 0;
                        } else {
                            n -= avail;
                            idx += 1;
                            off = 0;
                        }
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::Interrupted
                        || e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    continue;
                }
                Err(e) => break Err(e.into()),
            }
        };
        let _ = self.stream.set_write_timeout(orig_timeout);
        result
    }
}

impl FrameWriter for TcpCanalWriter {
    fn send_frame(&self, payload: &[u8]) -> Result<()> {
        let _guard = self.write_lock.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            anyhow::bail!("TCP canal writer closed");
        }
        #[cfg(windows)]
        let res = self.write_canal_parts_windows(&[payload]);
        #[cfg(not(windows))]
        let res = write_canal_tcp_parts_with_deadline(
            &self.stream,
            &[payload],
            Instant::now() + self.effective_timeout(),
        );
        if res.is_err() {
            // Immediately close on any partial-write/timeout error to prevent permanent frame desync.
            self.closed.store(true, Ordering::Release);
            let _ = self.stream.shutdown(Shutdown::Both);
        }
        res
    }

    fn send_frame_parts(&self, parts: &[&[u8]]) -> Result<()> {
        let _guard = self.write_lock.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            anyhow::bail!("TCP canal writer closed");
        }
        #[cfg(windows)]
        let res = self.write_canal_parts_windows(parts);
        #[cfg(not(windows))]
        let res = write_canal_tcp_parts_with_deadline(
            &self.stream,
            parts,
            Instant::now() + self.effective_timeout(),
        );
        if res.is_err() {
            self.closed.store(true, Ordering::Release);
            let _ = self.stream.shutdown(Shutdown::Both);
        }
        res
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    fn is_peer_closed(&self) -> bool {
        is_tcp_peer_closed(&self.stream)
    }

    fn send_readiness(&self) -> SendReadiness {
        if self.closed.load(Ordering::Acquire) {
            return SendReadiness::Closed;
        }
        tcp_send_readiness(&self.stream, WIFI_TX_CONGESTED_UNSENT_BYTES)
    }
}

pub struct WifiServerHandle {
    pub telemetry_addr: SocketAddr,
    pub data_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    wake: Arc<WakePipe>,
    _bonjour: Option<Box<dyn BonjourHandle>>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl WifiServerHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.wake.wake();
        #[cfg(not(unix))]
        {
            crate::transport::wake_blocking_listener_addr(self.telemetry_addr);
            crate::transport::wake_blocking_listener_addr(self.data_addr);
        }
        if let Some(mut b) = self._bonjour.take() {
            b.stop();
        }
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for WifiServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Runtime toggle & idle auto-close controller for the iPad Wi-Fi listener (telemetry + data + Bonjour).
pub struct WifiServerController {
    config: AppConfig,
    backend: Arc<dyn DisplayBackend>,
    registry: Arc<SessionRegistry>,
    global_stop: Arc<AtomicBool>,
    op_lock: Mutex<()>,
    state: Mutex<Option<(WifiServerHandle, std::time::SystemTime)>>,
}

impl WifiServerController {
    pub fn new(
        config: AppConfig,
        backend: Arc<dyn DisplayBackend>,
        registry: Arc<SessionRegistry>,
        global_stop: Arc<AtomicBool>,
    ) -> Self {
        Self {
            config,
            backend,
            registry,
            global_stop,
            op_lock: Mutex::new(()),
            state: Mutex::new(None),
        }
    }

    pub fn start(&self) -> Result<(SocketAddr, SocketAddr)> {
        self.start_with_prebound(None, None)
    }

    pub fn start_with_prebound(
        &self,
        prebound_tel: Option<TcpListener>,
        prebound_data: Option<TcpListener>,
    ) -> Result<(SocketAddr, SocketAddr)> {
        let _op = self.op_lock.lock().unwrap();
        if self.global_stop.load(Ordering::Acquire) {
            anyhow::bail!("Wi-Fi server controller is shutting down");
        }
        if let Some((ref h, _)) = *self.state.lock().unwrap() {
            return Ok((h.telemetry_addr, h.data_addr));
        }
        let handle = start_wifi_server_with_listeners(
            self.config.clone(),
            self.backend.clone(),
            self.registry.clone(),
            self.global_stop.clone(),
            prebound_tel,
            prebound_data,
        )?;
        let addrs = (handle.telemetry_addr, handle.data_addr);
        *self.state.lock().unwrap() = Some((handle, std::time::SystemTime::now()));
        self.registry.record_wifi_activity();
        self.registry.notify_lifecycle_wakeup();
        crate::debug_trace::record(
            "lifecycle",
            "wifi_listener_opened",
            serde_json::json!({
                "telemetry_addr": addrs.0.to_string(),
                "data_addr": addrs.1.to_string(),
            }),
        );
        Ok(addrs)
    }

    pub fn stop(&self) -> bool {
        let _op = self.op_lock.lock().unwrap();
        self.stop_locked()
    }

    fn stop_locked(&self) -> bool {
        let old = self.state.lock().unwrap().take();
        if let Some((mut handle, _)) = old {
            let tel = handle.telemetry_addr;
            let data = handle.data_addr;
            // Stop accept threads FIRST so no late-accepted connection can register a new session
            // after `close_wifi_sessions()` runs.
            handle.stop();
            self.registry.close_wifi_sessions();
            self.registry.notify_lifecycle_wakeup();
            info!("iPad Wi-Fi listener closed (telemetry={tel}, data={data})");
            crate::debug_trace::record(
                "lifecycle",
                "wifi_listener_closed",
                serde_json::json!({
                    "telemetry_addr": tel.to_string(),
                    "data_addr": data.to_string(),
                }),
            );
            true
        } else {
            false
        }
    }

    pub fn addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        self.state
            .lock()
            .unwrap()
            .as_ref()
            .map(|(h, _)| (h.telemetry_addr, h.data_addr))
    }

    pub fn is_running(&self) -> bool {
        self.addrs().is_some()
    }

    pub fn idle_duration(&self) -> Option<Duration> {
        self.idle_duration_at(std::time::SystemTime::now())
    }

    pub fn idle_duration_at(&self, now: std::time::SystemTime) -> Option<Duration> {
        let opened_at = self.state.lock().unwrap().as_ref().map(|(_, ts)| *ts)?;
        if self.registry.has_active_wifi_sessions() {
            self.registry.record_wifi_activity();
            return None;
        }
        let last = opened_at.max(self.registry.last_wifi_activity());
        Some(now.duration_since(last).unwrap_or_default())
    }

    pub fn remaining_idle_close(&self, limit_secs: u64) -> Option<Duration> {
        self.remaining_idle_close_at(limit_secs, std::time::SystemTime::now())
    }

    pub fn remaining_idle_close_at(
        &self,
        limit_secs: u64,
        now: std::time::SystemTime,
    ) -> Option<Duration> {
        if limit_secs == 0 {
            return None;
        }
        let idle = self.idle_duration_at(now)?;
        Some(Duration::from_secs(limit_secs).saturating_sub(idle))
    }

    #[cfg(test)]
    pub(crate) fn set_opened_at_for_test(&self, ts: std::time::SystemTime) {
        if let Some((_, ref mut opened_at)) = *self.state.lock().unwrap() {
            *opened_at = ts;
        }
    }

    pub fn tick_idle_close(&self, limit_secs: u64) -> bool {
        if limit_secs == 0 {
            return false;
        }
        let _op = self.op_lock.lock().unwrap();
        if let Some(idle) = self.idle_duration() {
            if idle >= Duration::from_secs(limit_secs) && !self.registry.has_active_wifi_sessions()
            {
                info!(
                    "iPad Wi-Fi port idle for {}s (limit={}s) — auto-closing.",
                    idle.as_secs(),
                    limit_secs
                );
                return self.stop_locked();
            }
        }
        false
    }
}

pub fn start_wifi_server(
    config: AppConfig,
    backend: Arc<dyn DisplayBackend>,
    registry: Arc<SessionRegistry>,
    global_stop: Arc<AtomicBool>,
) -> Result<WifiServerHandle> {
    start_wifi_server_with_listeners(config, backend, registry, global_stop, None, None)
}

#[derive(Clone)]
struct StopFlags {
    local: Arc<AtomicBool>,
    global: Arc<AtomicBool>,
}

impl StopFlags {
    fn is_stopped(&self, order: Ordering) -> bool {
        self.local.load(order) || self.global.load(order)
    }
}

struct WorkerCounterGuard(Arc<AtomicUsize>);

impl Drop for WorkerCounterGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct SessionGuard {
    reg: Arc<SessionRegistry>,
    key: String,
    id: u64,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.reg.close_session_if_id(&self.key, self.id);
    }
}

struct DataAttachmentGuard {
    reg: Arc<SessionRegistry>,
    key: String,
    session_id: u64,
    data_gen: u64,
}

impl Drop for DataAttachmentGuard {
    fn drop(&mut self) {
        self.reg
            .close_data_attachment_if_match(&self.key, self.session_id, self.data_gen);
    }
}

fn canonical_peer_key(peer: SocketAddr) -> String {
    let canonical_ip = match peer.ip() {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(peer.ip()),
        other => other,
    };
    canonical_ip.to_string()
}

fn configure_accepted_stream(stream: &TcpStream, reg: &SessionRegistry) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    set_tcp_send_buffer(stream, WIFI_DATA_SO_SNDBUF_BYTES);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(reg.wifi_send_timeout_secs())));
    enable_tcp_keepalive(stream);
}

fn bind_wifi_tcp_port(
    bind_ip: std::net::IpAddr,
    port: u16,
    dynamic_range: (u16, u16),
    role: &str,
) -> Result<TcpListener> {
    if port == 0 {
        crate::netinfo::bind_tcp_listener_in_range(bind_ip, dynamic_range.0, dynamic_range.1)
            .with_context(|| {
                format!(
                    "failed to bind {role} TCP listener on {bind_ip} within dynamic port range {}-{}",
                    dynamic_range.0, dynamic_range.1
                )
            })
    } else {
        let addr = SocketAddr::new(bind_ip, port);
        TcpListener::bind(addr)
            .with_context(|| format!("failed to bind {role} TCP listener on {addr}"))
    }
}

fn bind_wifi_listeners(
    config: &AppConfig,
    dynamic_range: (u16, u16),
    prebound_tel: Option<TcpListener>,
    prebound_data: Option<TcpListener>,
) -> Result<(TcpListener, TcpListener)> {
    let resolved = if prebound_tel.is_none() || prebound_data.is_none() {
        Some(
            crate::netinfo::resolve_control_bind(&config.bind_addr, config.telemetry_port)
                .with_context(|| {
                    format!("failed to resolve Wi-Fi bind address {:?}", config.bind_addr)
                })?,
        )
    } else {
        None
    };

    let tel_listener = match prebound_tel {
        Some(l) => l,
        None => {
            let (bind_ip, effective_tel_port) = resolved.unwrap();
            bind_wifi_tcp_port(bind_ip, effective_tel_port, dynamic_range, "telemetry")?
        }
    };
    let data_listener = match prebound_data {
        Some(l) => l,
        None => {
            let bind_ip = resolved.map(|(ip, _)| ip).unwrap_or_else(|| {
                tel_listener
                    .local_addr()
                    .map(|a| a.ip())
                    .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
            });
            bind_wifi_tcp_port(bind_ip, config.data_port, dynamic_range, "data")?
        }
    };

    #[cfg(unix)]
    {
        tel_listener.set_nonblocking(true)?;
        data_listener.set_nonblocking(true)?;
    }
    #[cfg(not(unix))]
    {
        tel_listener.set_nonblocking(false)?;
        data_listener.set_nonblocking(false)?;
    }
    Ok((tel_listener, data_listener))
}

fn publish_wifi_bonjour(
    config: &AppConfig,
    backend: &Arc<dyn DisplayBackend>,
    telemetry_port: u16,
    data_port: u16,
) -> (String, Option<Box<dyn BonjourHandle>>) {
    let sys = backend.host_system_info(&config.host_name);
    // Avoid leaking OS login username in unencrypted LAN Bonjour/mDNS broadcasts.
    let service_name = sys.host_name.clone();
    let bonjour = if config.no_bonjour {
        info!("Bonjour/mDNS broadcast disabled (--no-bonjour); connect manually via IP:port");
        None
    } else {
        match backend.publish_bonjour(&service_name, telemetry_port, data_port) {
            Ok(b) => Some(b),
            Err(e) => {
                let err_msg = format!("{e:#}");
                crate::log_events::emit(
                    crate::log_events::LogEvent::BonjourAdvertisementUnavailable {
                        err: crate::log_events::Scrubbed(&err_msg),
                    },
                );
                None
            }
        }
    };
    (service_name, bonjour)
}

fn run_telemetry_read_loop(
    reader: &mut TcpStream,
    key: &str,
    session_id: u64,
    reg: &SessionRegistry,
    preauth_guard: &mut Option<WorkerCounterGuard>,
) {
    // Enforce a 15s TOTAL pre-auth deadline (allows pre-auth Ping probes while
    // defeating slowloris keepalives) and 64 KiB frame cap until authorized.
    let preauth_deadline = Instant::now() + Duration::from_secs(15);
    let mut auth_timeout_cleared = false;
    loop {
        let read_res = if !auth_timeout_cleared {
            read_canal_block_limited_deadline(reader, MAX_PREAUTH_FRAME_SIZE, preauth_deadline)
        } else {
            read_canal_block_limited(reader, MAX_CONTROL_FRAME_SIZE)
        };
        match read_res {
            Ok(Some(block)) => {
                if let Err(e) =
                    reg.handle_telemetry_bytes_for_session(key, Some(session_id), &block)
                {
                    warn!("[{key}] telemetry packet error: {e:#}");
                    if !auth_timeout_cleared {
                        // Disconnect immediately on invalid pre-auth traffic.
                        break;
                    }
                }
                if !reg.has_session_id(key, session_id) {
                    break;
                }
                if !auth_timeout_cleared && reg.is_authorized_id(key, session_id) {
                    let _ = reader.set_read_timeout(None);
                    auth_timeout_cleared = true;
                    preauth_guard.take();
                }
            }
            Ok(None) => {
                crate::metrics::inc_wifi_disconnect("telemetry_eof");
                info!("[{key}] telemetry EOF");
                break;
            }
            Err(e) => {
                if !auth_timeout_cleared {
                    warn!("[{key}] pre-auth telemetry read ended: {e}");
                } else {
                    debug!("[{key}] telemetry read ended: {e}");
                }
                break;
            }
        }
    }
}

fn handle_telemetry_connection(
    stream: TcpStream,
    peer: SocketAddr,
    key: String,
    data_port: u16,
    reg: Arc<SessionRegistry>,
    workers: Arc<AtomicUsize>,
    stops: StopFlags,
) {
    let mut preauth_guard = Some(WorkerCounterGuard(workers));
    if stops.is_stopped(Ordering::Acquire) {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }
    info!("Wi-Fi telemetry connection accepted from {peer}");
    let writer_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            warn!("failed to clone telemetry stream: {e}");
            return;
        }
    };
    let writer: SharedFrameWriter = Arc::new(TcpCanalWriter::new(writer_stream));
    let Some(session_id) = reg.register_telemetry(key.clone(), writer, data_port, false) else {
        warn!(
            "[{key}] Wi-Fi telemetry connection rejected (connection limit or active session protection)"
        );
        let _ = stream.shutdown(Shutdown::Both);
        return;
    };
    let mut reader = stream;
    // RAII guard ensures session cleanup even if a panic or early return occurs.
    let _session_guard = SessionGuard {
        reg: reg.clone(),
        key: key.clone(),
        id: session_id,
    };
    if stops.is_stopped(Ordering::Acquire) {
        let _ = reader.shutdown(Shutdown::Both);
        return;
    }
    run_telemetry_read_loop(&mut reader, &key, session_id, &reg, &mut preauth_guard);
}

fn run_telemetry_accept_loop(
    tel_listener: TcpListener,
    data_port: u16,
    reg: Arc<SessionRegistry>,
    stops: StopFlags,
    wake: Arc<WakePipe>,
) {
    let preauth_workers = Arc::new(AtomicUsize::new(0));
    while !stops.is_stopped(Ordering::SeqCst) {
        match accept_interruptible(&tel_listener, &wake) {
            Ok(Some((stream, peer))) => {
                configure_accepted_stream(&stream, &reg);
                let key = canonical_peer_key(peer);
                if !reg.is_ip_allowed(&key) {
                    warn!(
                        "[{key}] Wi-Fi telemetry connection from {peer} rejected: IP not in --allow-ip"
                    );
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                // Cap concurrent pre-registration worker threads and move blocking ARP/NDP
                // lookups OFF the accept loop so bursts never stall incoming TCP accepts.
                if preauth_workers.fetch_add(1, Ordering::AcqRel) >= 16 {
                    preauth_workers.fetch_sub(1, Ordering::AcqRel);
                    warn!(
                        "[{key}] Wi-Fi telemetry connection from {peer} rejected: too many concurrent handshakes"
                    );
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let reg_c = reg.clone();
                let workers_c = preauth_workers.clone();
                let stops_w = stops.clone();
                thread::spawn(move || {
                    handle_telemetry_connection(
                        stream, peer, key, data_port, reg_c, workers_c, stops_w,
                    );
                });
            }
            Ok(None) => break,
            Err(e) => {
                warn!("telemetry accept error: {e}");
                if wake.wait_timeout(Duration::from_millis(100)) == PollOutcome::Woken {
                    break;
                }
            }
        }
    }
}

fn handle_data_connection(
    stream: TcpStream,
    key: String,
    writer: SharedFrameWriter,
    reg: Arc<SessionRegistry>,
    workers: Arc<AtomicUsize>,
    stops: StopFlags,
) {
    let _worker_guard = WorkerCounterGuard(workers);
    if stops.is_stopped(Ordering::Acquire) {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }
    let (session_id, data_gen) = match reg.attach_data_channel_checked(&key, None, writer) {
        Ok(ids) => ids,
        Err(e) => {
            warn!("[{key}] failed to attach data channel: {e:#}");
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
    };
    let _attach_guard = DataAttachmentGuard {
        reg: reg.clone(),
        key: key.clone(),
        session_id,
        data_gen,
    };
    if stops.is_stopped(Ordering::Acquire) {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }
    let mut reader = stream;
    loop {
        match read_canal_block_limited(&mut reader, MAX_CONTROL_FRAME_SIZE) {
            Ok(Some(block)) => {
                if let Err(e) = reg.handle_data_bytes_for_session(
                    &key,
                    Some(session_id),
                    Some(data_gen),
                    &block,
                ) {
                    debug!("[{key}] data input decode error: {e:#}");
                }
            }
            Ok(None) => {
                crate::metrics::inc_wifi_disconnect("data_eof");
                info!("[{key}] data channel EOF");
                break;
            }
            Err(e) => {
                debug!("[{key}] data read ended: {e}");
                break;
            }
        }
    }
}

fn run_data_accept_loop(
    data_listener: TcpListener,
    reg: Arc<SessionRegistry>,
    stops: StopFlags,
    wake: Arc<WakePipe>,
) {
    let data_workers = Arc::new(AtomicUsize::new(0));
    while !stops.is_stopped(Ordering::SeqCst) {
        match accept_interruptible(&data_listener, &wake) {
            Ok(Some((stream, peer))) => {
                configure_accepted_stream(&stream, &reg);
                let key = canonical_peer_key(peer);
                if !reg.is_ip_allowed(&key) || !reg.is_authorized(&key) {
                    let reason = reg.unauthorized_data_reason(&key);
                    warn!(
                        "[{key}] Wi-Fi data connection from {peer} rejected: session not authorized ({reason})"
                    );
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                if data_workers.fetch_add(1, Ordering::AcqRel) >= 8 {
                    data_workers.fetch_sub(1, Ordering::AcqRel);
                    warn!(
                        "[{key}] Wi-Fi data connection from {peer} rejected: too many concurrent data channels"
                    );
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                info!("Wi-Fi data connection accepted from {peer}");
                let writer_stream = match stream.try_clone() {
                    Ok(s) => s,
                    Err(e) => {
                        data_workers.fetch_sub(1, Ordering::AcqRel);
                        warn!("failed to clone data stream: {e}");
                        continue;
                    }
                };
                let writer: SharedFrameWriter = Arc::new(TcpCanalWriter::new_with_timeout(
                    writer_stream,
                    reg.wifi_send_timeout_atomic(),
                ));
                let reg_c = reg.clone();
                let dw_count = data_workers.clone();
                let stops_w = stops.clone();
                thread::spawn(move || {
                    handle_data_connection(stream, key, writer, reg_c, dw_count, stops_w);
                });
            }
            Ok(None) => break,
            Err(e) => {
                warn!("data accept error: {e}");
                if wake.wait_timeout(Duration::from_millis(100)) == PollOutcome::Woken {
                    break;
                }
            }
        }
    }
}

pub fn start_wifi_server_with_listeners(
    config: AppConfig,
    backend: Arc<dyn DisplayBackend>,
    registry: Arc<SessionRegistry>,
    global_stop: Arc<AtomicBool>,
    prebound_tel: Option<TcpListener>,
    prebound_data: Option<TcpListener>,
) -> Result<WifiServerHandle> {
    let (tel_listener, data_listener) = bind_wifi_listeners(
        &config,
        registry.dynamic_port_range(),
        prebound_tel,
        prebound_data,
    )?;
    let telemetry_addr = tel_listener.local_addr()?;
    let data_addr = data_listener.local_addr()?;

    let (service_name, bonjour) =
        publish_wifi_bonjour(&config, &backend, telemetry_addr.port(), data_addr.port());

    info!(
        "Wi-Fi listening: telemetry={} data={} (Bonjour: _MSM_Video_Control_Service._tcp. / _MSM_Video_Service._tcp. as {:?})",
        telemetry_addr, data_addr, service_name
    );

    let local_stop = Arc::new(AtomicBool::new(false));
    let stops = StopFlags {
        local: local_stop.clone(),
        global: global_stop,
    };
    let wake = Arc::new(WakePipe::new().context("failed to create Wi-Fi accept wake pipe")?);
    let mut threads = Vec::new();

    // Telemetry accept loop (zero-wakeup kernel wait via poll/blocking accept)
    {
        let reg = registry.clone();
        let stops_t = stops.clone();
        let wake_t = wake.clone();
        let data_port = data_addr.port();
        threads.push(thread::spawn(move || {
            run_telemetry_accept_loop(tel_listener, data_port, reg, stops_t, wake_t);
        }));
    }

    // Data accept loop (kept open permanently, zero-wakeup kernel wait while idle)
    {
        let reg = registry;
        let stops_d = stops;
        let wake_d = wake.clone();
        threads.push(thread::spawn(move || {
            run_data_accept_loop(data_listener, reg, stops_d, wake_d);
        }));
    }

    Ok(WifiServerHandle {
        telemetry_addr,
        data_addr,
        stop: local_stop,
        wake,
        _bonjour: bonjour,
        threads,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::io::{Read, Write};

    #[test]
    fn tcp_canal_writer_send_readiness_detects_congestion_recovery_and_close() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_t = thread::spawn(move || TcpStream::connect(addr).unwrap());
        let (server, _) = listener.accept().unwrap();
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut client = client_t.join().unwrap();
        let writer_fill = server.try_clone().unwrap();
        let writer = TcpCanalWriter::new(server);

        // 1. Idle connected socket is immediately Ready.
        assert_eq!(writer.send_readiness(), SendReadiness::Ready);

        // 2. On Unix, saturating the kernel TX buffer while the peer pauses reading reports
        //    Congested { unsent_bytes > 0 }, then draining on the peer returns to Ready.
        #[cfg(unix)]
        {
            writer_fill.set_nonblocking(true).unwrap();
            let chunk = vec![0xA5u8; 32 * 1024];
            let mut total_written: usize = 0;
            let mut filled_stream = &writer_fill;
            // On macOS XNU `lo0`, loopback delivery runs asynchronously and auto-tunes SO_RCVBUF;
            // run two fill passes separated by a short settle so both peer RCVBUF and local SNDBUF
            // are truly saturated before probing `send_readiness()`.
            for pass in 0..3 {
                while total_written < 64 * 1024 * 1024 {
                    match filled_stream.write(&chunk) {
                        Ok(0) => break,
                        Ok(n) => total_written += n,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => panic!("unexpected fill write error: {e}"),
                    }
                }
                if matches!(writer.send_readiness(), SendReadiness::Congested { unsent_bytes } if unsent_bytes > 0)
                {
                    break;
                }
                if pass < 2 {
                    thread::sleep(Duration::from_millis(15));
                }
            }
            writer_fill.set_nonblocking(false).unwrap();
            assert!(
                total_written > 0,
                "expected to fill kernel socket buffers before WouldBlock"
            );

            match writer.send_readiness() {
                SendReadiness::Congested { unsent_bytes } => {
                    assert!(
                        unsent_bytes > 0,
                        "expected unsent_bytes > 0 when TX queue is saturated"
                    );
                }
                other => panic!("expected SendReadiness::Congested, got {other:?}"),
            }

            // Drain all bytes on the peer so the server kernel TX queue empties.
            let mut drained: usize = 0;
            let mut buf = vec![0u8; 64 * 1024];
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            while drained < total_written {
                let n = client.read(&mut buf).unwrap();
                assert!(n > 0, "unexpected EOF while draining loopback peer");
                drained += n;
            }

            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if writer.send_readiness() == SendReadiness::Ready {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(
                writer.send_readiness(),
                SendReadiness::Ready,
                "socket must return to Ready after peer drains kernel TX buffer"
            );
        }

        // 3. Peer closing connection transitions send_readiness() to Closed.
        drop(client);
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            if writer.send_readiness() == SendReadiness::Closed {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(writer.send_readiness(), SendReadiness::Closed);

        // 4. Local close() immediately forces Closed.
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let c2_t = thread::spawn(move || TcpStream::connect(addr2).unwrap());
        let (s2, _) = listener2.accept().unwrap();
        let _c2 = c2_t.join().unwrap();
        let w2 = TcpCanalWriter::new(s2);
        assert_eq!(w2.send_readiness(), SendReadiness::Ready);
        w2.close();
        assert_eq!(w2.send_readiness(), SendReadiness::Closed);
        drop(writer_fill);
    }
}
