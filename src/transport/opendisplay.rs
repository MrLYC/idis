//! Clean-room OpenDisplay (`pv = 3`) sender transport, discovery, and session manager.
//!
//! Architecture:
//! - Receiver listens on TCP port 9000 (Wi-Fi/LAN or Apple `usbmuxd`); sender dials out.
//! - Single unified session engine (`run_session_loop`) serves both Wi-Fi TCP and Apple USB
//!   `usbmuxd` streams identically, while enforcing USB-never-uses-UDP (spec section 6.3).
//! - Negotiates H.264 / hardware HEVC (5K on macOS VideoToolbox) from `hello.videoCaps` and
//!   automatically falls back to H.264 for the rest of the session if HEVC encoder creation fails.
//! - Drives the optional UDP cursor side channel (default port 9001) with monotonic sequence `s`,
//!   TCP mirroring during `Probing`, `cursorAck` confirmation, and automatic TCP fallback.
//! - Maps `touch`, `scroll`, `pencil`, and `proximity` events into `idis`'s input bridge and
//!   obeys `SessionRegistry` lock-screen & input permissions.

use crate::config::CaptureMode;
use crate::platform::{CaptureHandle, CaptureParams, RecvFrameError};
use crate::protocol::messages::{InputEvent, StylusPhase};
use crate::protocol::opendisplay::{
    decode_receiver_message, encode_cursor, encode_cursor_img, encode_pong, encode_sender_ping,
    encode_stream_config, encode_update_required, encode_welcome, negotiate_stream_plan,
    read_receiver_frame, unix_now_ms, write_control_frame, write_video_frame, NegotiatedStreamPlan,
    PencilPhase, ReceiverHello, ReceiverMessage, SenderPingStats, StreamNegotiationPolicy,
    TouchPhase, UdpCursorState, UdpCursorTracker, MAX_CURSOR_PNG_BYTES, OPENDISPLAY_DEFAULT_PORT,
    OPENDISPLAY_MIN_RECEIVER_PV, OPENDISPLAY_PROTOCOL_VERSION,
};
use crate::protocol::VideoCodec;
use crate::session::SessionRegistry;
use crate::transport::enable_tcp_keepalive;
use crate::transport::usbmux::{
    connect_usbmux_device_port, list_attached_usb_devices, UsbmuxConnectErr, UsbmuxStream,
    OPENDISPLAY_USB_PORT,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const INITIAL_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const RECEIVER_SILENCE_TIMEOUT: Duration = Duration::from_secs(6);
const SENDER_PING_INTERVAL: Duration = Duration::from_secs(2);
const CURSOR_POLL_INTERVAL: Duration = Duration::from_millis(16);

#[cfg(not(target_os = "macos"))]
fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Transport-agnostic byte stream for OpenDisplay (Wi-Fi TCP or Apple USB `usbmuxd`).
enum OpenDisplayStream {
    Tcp(TcpStream),
    Usb(UsbmuxStream),
}

impl OpenDisplayStream {
    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Tcp(s) => Ok(Self::Tcp(s.try_clone()?)),
            Self::Usb(s) => Ok(Self::Usb(s.try_clone()?)),
        }
    }

    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_read_timeout(dur),
            Self::Usb(s) => s.set_read_timeout(dur),
        }
    }

    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_write_timeout(dur),
            Self::Usb(s) => s.set_write_timeout(dur),
        }
    }

    fn shutdown(&self, how: Shutdown) {
        match self {
            Self::Tcp(s) => {
                let _ = s.shutdown(how);
            }
            Self::Usb(s) => {
                let _ = s.shutdown(how);
            }
        }
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        match self {
            Self::Tcp(s) => s.peer_addr().ok().map(|sa| sa.ip()),
            Self::Usb(_) => None,
        }
    }
}

impl Read for OpenDisplayStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            Self::Usb(s) => s.read(buf),
        }
    }
}

impl Write for OpenDisplayStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            Self::Usb(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush(),
            Self::Usb(s) => s.flush(),
        }
    }
}

/// Discovered OpenDisplay receiver advertised over mDNS (`_opensidecar._tcp`).
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredOpenDisplayPeer {
    pub fullname: String,
    pub name: String,
    pub id: Option<String>,
    pub pv: u32,
    pub host: String,
    pub port: u16,
    pub last_seen_unix: u64,
}

/// Attached Apple USB device eligible for OpenDisplay port 9000 dial.
#[derive(Debug, Clone, Serialize)]
pub struct OpenDisplayUsbCandidate {
    pub device_id: i64,
    pub label: String,
}

/// Live snapshot of an active OpenDisplay session (shown in Admin UI & diagnostics).
#[derive(Debug, Clone, Serialize)]
pub struct OpenDisplaySessionSnapshot {
    pub id: u64,
    pub target: String,
    pub transport: String,
    pub device_name: String,
    pub device_id: Option<String>,
    pub receiver_pv: u32,
    pub codec: String,
    pub width: u32,
    pub height: u32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub fps: u32,
    pub udp_cursor_state: String,
    pub udp_cursor_port: Option<u16>,
    pub frames_sent: u64,
    pub keyframes_sent: u64,
    pub pencil_events: u64,
    pub rtt_ms: Option<u32>,
    pub connected_secs: u64,
}

/// Aggregate OpenDisplay subsystem state exposed to Web Admin API & diagnostics.
#[derive(Debug, Clone, Serialize)]
pub struct OpenDisplayStatusSnapshot {
    pub enabled: bool,
    pub prefer_hevc: bool,
    pub udp_cursor_enabled: bool,
    pub hardware_hevc_supported: bool,
    pub discovery_active: bool,
    pub discovered: Vec<DiscoveredOpenDisplayPeer>,
    pub usb_devices: Vec<OpenDisplayUsbCandidate>,
    pub sessions: Vec<OpenDisplaySessionSnapshot>,
}

struct LiveSessionEntry {
    stop: Arc<AtomicBool>,
    stream_shutdown: Arc<Mutex<Option<OpenDisplayStream>>>,
    meta: Arc<Mutex<OpenDisplaySessionMeta>>,
    join: Option<thread::JoinHandle<()>>,
}

struct OpenDisplaySessionMeta {
    id: u64,
    target: String,
    transport: &'static str,
    device_name: String,
    device_id: Option<String>,
    receiver_pv: u32,
    codec: VideoCodec,
    width: u32,
    height: u32,
    logical_width: u32,
    logical_height: u32,
    fps: u32,
    udp_cursor_state: UdpCursorState,
    udp_cursor_port: Option<u16>,
    frames_sent: u64,
    keyframes_sent: u64,
    pencil_events: u64,
    rtt_ms: Option<u32>,
    connected_at: Instant,
}

impl OpenDisplaySessionMeta {
    fn snapshot(&self) -> OpenDisplaySessionSnapshot {
        OpenDisplaySessionSnapshot {
            id: self.id,
            target: self.target.clone(),
            transport: self.transport.to_string(),
            device_name: self.device_name.clone(),
            device_id: self.device_id.clone(),
            receiver_pv: self.receiver_pv,
            codec: self.codec.as_str().to_string(),
            width: self.width,
            height: self.height,
            logical_width: self.logical_width,
            logical_height: self.logical_height,
            fps: self.fps,
            udp_cursor_state: self.udp_cursor_state.as_str().to_string(),
            udp_cursor_port: self.udp_cursor_port,
            frames_sent: self.frames_sent,
            keyframes_sent: self.keyframes_sent,
            pencil_events: self.pencil_events,
            rtt_ms: self.rtt_ms,
            connected_secs: self.connected_at.elapsed().as_secs(),
        }
    }
}

/// Normalizes a user-supplied target (`"192.168.1.20"` or `"192.168.1.20:9000"` or `"[::1]:9000"`)
/// into a `host:port` string defaulting to port `9000`.
pub fn normalize_opendisplay_target(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("OpenDisplay 目标地址不能为空");
    }
    if trimmed.contains('/') || trimmed.contains(' ') || trimmed.contains('\n') {
        bail!("OpenDisplay 目标地址格式非法");
    }
    if trimmed.starts_with('[') {
        if trimmed.contains("]:") {
            return Ok(trimmed.to_string());
        }
        return Ok(format!("{trimmed}:{OPENDISPLAY_DEFAULT_PORT}"));
    }
    // Raw IPv6 without brackets (more than one ':')
    if trimmed.matches(':').count() > 1 {
        return Ok(format!("[{trimmed}]:{OPENDISPLAY_DEFAULT_PORT}"));
    }
    if trimmed.contains(':') {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("{trimmed}:{OPENDISPLAY_DEFAULT_PORT}"))
    }
}

/// Manager owning OpenDisplay discovery, configuration flags, and active outbound sessions.
pub struct OpenDisplayManager {
    registry: Arc<SessionRegistry>,
    usbmux_addr: String,
    enabled: AtomicBool,
    prefer_hevc: AtomicBool,
    udp_cursor_enabled: AtomicBool,
    next_session_id: AtomicU64,
    discovered: Arc<Mutex<BTreeMap<String, DiscoveredOpenDisplayPeer>>>,
    sessions: Arc<Mutex<HashMap<u64, LiveSessionEntry>>>,
    #[cfg(not(target_os = "macos"))]
    mdns_browser: Mutex<Option<crate::platform::mdns::OpenDisplayMdnsBrowser>>,
    discovery_active: AtomicBool,
}

impl OpenDisplayManager {
    pub fn new(
        registry: Arc<SessionRegistry>,
        usbmux_addr: String,
        enabled: bool,
        prefer_hevc: bool,
        udp_cursor_enabled: bool,
    ) -> Arc<Self> {
        let mgr = Arc::new(Self {
            registry,
            usbmux_addr,
            enabled: AtomicBool::new(enabled),
            prefer_hevc: AtomicBool::new(prefer_hevc),
            udp_cursor_enabled: AtomicBool::new(udp_cursor_enabled),
            next_session_id: AtomicU64::new(1),
            discovered: Arc::new(Mutex::new(BTreeMap::new())),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(not(target_os = "macos"))]
            mdns_browser: Mutex::new(None),
            discovery_active: AtomicBool::new(false),
        });
        if enabled {
            mgr.ensure_discovery_started();
        }
        mgr
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub fn prefer_hevc(&self) -> bool {
        self.prefer_hevc.load(Ordering::Acquire)
    }

    pub fn udp_cursor_enabled(&self) -> bool {
        self.udp_cursor_enabled.load(Ordering::Acquire)
    }

    pub fn set_settings(
        self: &Arc<Self>,
        enabled: Option<bool>,
        prefer_hevc: Option<bool>,
        udp_cursor_enabled: Option<bool>,
    ) {
        if let Some(v) = prefer_hevc {
            self.prefer_hevc.store(v, Ordering::Release);
        }
        if let Some(v) = udp_cursor_enabled {
            self.udp_cursor_enabled.store(v, Ordering::Release);
        }
        if let Some(v) = enabled {
            let prev = self.enabled.swap(v, Ordering::AcqRel);
            if v && !prev {
                self.ensure_discovery_started();
            } else if !v && prev {
                self.stop_discovery();
                self.disconnect_all();
            }
        }
        self.registry.notify_lifecycle_wakeup();
    }

    pub fn ensure_discovery_started(&self) {
        if self.registry.config().mock {
            return;
        }
        #[cfg(not(target_os = "macos"))]
        {
            let mut guard = self.mdns_browser.lock().unwrap();
            if guard.is_some() {
                return;
            }
            let disc = self.discovered.clone();
            let reg_disc = self.registry.clone();
            match crate::platform::mdns::OpenDisplayMdnsBrowser::start(move |ev| match ev {
                crate::platform::mdns::OpenDisplayMdnsEvent::Resolved {
                    fullname,
                    name,
                    id,
                    pv,
                    host,
                    port,
                } => {
                    if let Ok(mut map) = disc.lock() {
                        map.insert(
                            fullname.clone(),
                            DiscoveredOpenDisplayPeer {
                                fullname,
                                name,
                                id,
                                pv,
                                host,
                                port,
                                last_seen_unix: now_unix_secs(),
                            },
                        );
                        crate::metrics::set_opendisplay_discovered_devices(map.len());
                    }
                    reg_disc.notify_lifecycle_wakeup();
                }
                crate::platform::mdns::OpenDisplayMdnsEvent::Removed { fullname } => {
                    if let Ok(mut map) = disc.lock() {
                        map.remove(&fullname);
                        crate::metrics::set_opendisplay_discovered_devices(map.len());
                    }
                    reg_disc.notify_lifecycle_wakeup();
                }
            }) {
                Ok(browser) => {
                    *guard = Some(browser);
                    self.discovery_active.store(true, Ordering::Release);
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    crate::log_events::emit(
                        crate::log_events::LogEvent::OpenDisplayDiscoveryUnavailable {
                            err: crate::log_events::Scrubbed(&msg),
                        },
                    );
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            // macOS native Bonjour browse is not yet implemented; keep `discovery_active = false`
            // so the UI honestly guides macOS testers to manual IP or USB 9000 dial.
            self.discovery_active.store(false, Ordering::Release);
        }
    }

    pub fn stop_discovery(&self) {
        #[cfg(not(target_os = "macos"))]
        {
            if let Ok(mut guard) = self.mdns_browser.lock() {
                if let Some(mut b) = guard.take() {
                    b.stop();
                }
            }
        }
        self.discovery_active.store(false, Ordering::Release);
        if let Ok(mut map) = self.discovered.lock() {
            map.clear();
        }
        crate::metrics::set_opendisplay_discovered_devices(0);
    }

    /// Dial an OpenDisplay receiver over Wi-Fi / LAN TCP (`host:port`, default port 9000).
    pub fn connect_tcp(self: &Arc<Self>, raw_target: &str) -> Result<u64> {
        let target = normalize_opendisplay_target(raw_target)?;
        if self.has_active_target(&target) {
            bail!("OpenDisplay 目标 {target} 已处于连接状态，无需重复拨号");
        }
        let addrs: Vec<SocketAddr> = target
            .to_socket_addrs()
            .with_context(|| format!("无法解析 OpenDisplay 地址 {target}"))?
            .collect();
        if addrs.is_empty() {
            bail!("OpenDisplay 地址 {target} 未解析到任何 IP");
        }
        let mut last_err: Option<io::Error> = None;
        let mut connected: Option<TcpStream> = None;
        for sa in addrs {
            match TcpStream::connect_timeout(&sa, DIAL_TIMEOUT) {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    enable_tcp_keepalive(&s);
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let stream = match connected {
            Some(s) => {
                if !self.is_enabled() {
                    self.set_settings(Some(true), None, None);
                }
                crate::metrics::inc_opendisplay_dial_attempt("ok");
                s
            }
            None => {
                let err = last_err
                    .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "dial failed"));
                let outcome = match err.kind() {
                    io::ErrorKind::ConnectionRefused => "refused",
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "timeout",
                    _ => "io_error",
                };
                crate::metrics::inc_opendisplay_dial_attempt(outcome);
                let err_s = err.to_string();
                crate::log_events::emit(crate::log_events::LogEvent::OpenDisplayDialFailed {
                    target: crate::log_events::Sensitive(&target),
                    transport: crate::log_events::Public("wifi"),
                    err: crate::log_events::Scrubbed(&err_s),
                });
                return Err(anyhow!("连接 OpenDisplay ({target}) 失败: {err}"));
            }
        };

        self.spawn_session(OpenDisplayStream::Tcp(stream), target, false)
    }

    /// Dial an OpenDisplay receiver over Apple USB (`usbmuxd` -> port 9000).
    pub fn connect_usb(self: &Arc<Self>, device_id: i64) -> Result<u64> {
        let target = format!("usb:{device_id}:{OPENDISPLAY_USB_PORT}");
        if self.has_active_target(&target) {
            bail!("USB 设备 #{device_id} 的 OpenDisplay 会话已连接，无需重复拨号");
        }
        let stream = match connect_usbmux_device_port(
            &self.usbmux_addr,
            device_id,
            OPENDISPLAY_USB_PORT,
        ) {
            Ok(s) => {
                if !self.is_enabled() {
                    self.set_settings(Some(true), None, None);
                }
                crate::metrics::inc_opendisplay_dial_attempt("ok");
                s
            }
            Err(err) => {
                let (outcome, msg) = match err {
                    UsbmuxConnectErr::Refused => (
                        "refused",
                        "USB 设备未监听 OpenDisplay 端口 9000（请打开接收端 App）",
                    ),
                    UsbmuxConnectErr::Io => ("io_error", "usbmuxd 连接失败（请检查数据线与服务状态）"),
                };
                crate::metrics::inc_opendisplay_dial_attempt(outcome);
                crate::log_events::emit(crate::log_events::LogEvent::OpenDisplayDialFailed {
                    target: crate::log_events::Sensitive(&target),
                    transport: crate::log_events::Public("usb"),
                    err: crate::log_events::Scrubbed(&msg),
                });
                return Err(anyhow!("{msg}"));
            }
        };

        self.spawn_session(OpenDisplayStream::Usb(stream), target, true)
    }

    fn has_active_target(&self, target: &str) -> bool {
        self.sessions
            .lock()
            .map(|g| {
                g.values().any(|e| {
                    e.meta
                        .lock()
                        .is_ok_and(|m| m.target.eq_ignore_ascii_case(target))
                })
            })
            .unwrap_or(false)
    }

    fn spawn_session(
        self: &Arc<Self>,
        stream: OpenDisplayStream,
        target: String,
        is_usb: bool,
    ) -> Result<u64> {
        let id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let stop = Arc::new(AtomicBool::new(false));
        let shutdown_handle = Arc::new(Mutex::new(stream.try_clone().ok()));
        let meta = Arc::new(Mutex::new(OpenDisplaySessionMeta {
            id,
            target: target.clone(),
            transport: if is_usb { "usb" } else { "wifi" },
            device_name: "OpenDisplay".to_string(),
            device_id: None,
            receiver_pv: 1,
            codec: VideoCodec::H264,
            width: 0,
            height: 0,
            logical_width: 0,
            logical_height: 0,
            fps: 60,
            udp_cursor_state: UdpCursorState::Disabled,
            udp_cursor_port: None,
            frames_sent: 0,
            keyframes_sent: 0,
            pencil_events: 0,
            rtt_ms: None,
            connected_at: Instant::now(),
        }));

        // Hold Weak<OpenDisplayManager> so Drop on standalone manager is never blocked by live threads.
        let mgr_weak = Arc::downgrade(self);
        let reg_t = self.registry.clone();
        let prefer_hevc = self.prefer_hevc.load(Ordering::Acquire);
        let udp_cursor_enabled = self.udp_cursor_enabled.load(Ordering::Acquire);
        let stop_t = stop.clone();
        let meta_t = meta.clone();
        let target_t = target.clone();
        reg_t.inc_external_active_session();
        let join = thread::spawn(move || {
            struct ExternalSessionGuard(Arc<SessionRegistry>);
            impl Drop for ExternalSessionGuard {
                fn drop(&mut self) {
                    self.0.dec_external_active_session();
                }
            }
            let _ext_guard = ExternalSessionGuard(reg_t.clone());
            let reason = run_session_loop(
                id,
                stream,
                target_t,
                is_usb,
                reg_t.clone(),
                prefer_hevc,
                udp_cursor_enabled,
                stop_t,
                meta_t,
            );
            crate::metrics::inc_opendisplay_disconnect(reason);
            reg_t.backend().restore_sidecar_cursor();
            if let Some(mgr) = mgr_weak.upgrade() {
                if let Ok(mut guard) = mgr.sessions.lock() {
                    guard.remove(&id);
                }
            }
        });

        let entry = LiveSessionEntry {
            stop,
            stream_shutdown: shutdown_handle,
            meta,
            join: Some(join),
        };
        self.sessions.lock().unwrap().insert(id, entry);
        Ok(id)
    }

    pub fn disconnect(&self, session_id: u64) -> bool {
        let entry = {
            let mut guard = self.sessions.lock().unwrap();
            guard.remove(&session_id)
        };
        if let Some(mut e) = entry {
            e.stop.store(true, Ordering::SeqCst);
            if let Ok(mut sh) = e.stream_shutdown.lock() {
                if let Some(s) = sh.take() {
                    s.shutdown(Shutdown::Both);
                }
            }
            if let Some(j) = e.join.take() {
                let _ = j.join();
            }
            return true;
        }
        false
    }

    pub fn disconnect_all(&self) {
        let entries: Vec<LiveSessionEntry> = {
            let mut guard = self.sessions.lock().unwrap();
            guard.drain().map(|(_, v)| v).collect()
        };
        for mut e in entries {
            e.stop.store(true, Ordering::SeqCst);
            if let Ok(mut sh) = e.stream_shutdown.lock() {
                if let Some(s) = sh.take() {
                    s.shutdown(Shutdown::Both);
                }
            }
            if let Some(j) = e.join.take() {
                let _ = j.join();
            }
        }
    }

    pub fn active_session_counts(&self) -> (usize, usize) {
        let guard = self.sessions.lock().unwrap();
        let mut wifi = 0usize;
        let mut usb = 0usize;
        for entry in guard.values() {
            if let Ok(m) = entry.meta.lock() {
                if m.transport == "usb" {
                    usb += 1;
                } else {
                    wifi += 1;
                }
            }
        }
        (wifi, usb)
    }

    pub fn snapshot(&self) -> OpenDisplayStatusSnapshot {
        let discovered = self
            .discovered
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        let usb_devices = list_attached_usb_devices()
            .into_iter()
            .map(|device_id| OpenDisplayUsbCandidate {
                device_id,
                label: format!("Apple USB 设备 #{device_id}"),
            })
            .collect();
        let mut sessions: Vec<OpenDisplaySessionSnapshot> = self
            .sessions
            .lock()
            .map(|g| {
                g.values()
                    .filter_map(|e| e.meta.lock().ok().map(|m| m.snapshot()))
                    .collect()
            })
            .unwrap_or_default();
        sessions.sort_by_key(|s| s.id);
        OpenDisplayStatusSnapshot {
            enabled: self.is_enabled(),
            prefer_hevc: self.prefer_hevc(),
            udp_cursor_enabled: self.udp_cursor_enabled(),
            hardware_hevc_supported: self.registry.capabilities().hardware_hevc,
            discovery_active: self.discovery_active.load(Ordering::Acquire),
            discovered,
            usb_devices,
            sessions,
        }
    }
}

impl Drop for OpenDisplayManager {
    fn drop(&mut self) {
        self.stop_discovery();
        self.disconnect_all();
    }
}

fn stable_od_display_serial(id: &str) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for b in id.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    if h == 0 {
        0x0D00_9000
    } else {
        h
    }
}

fn send_tcp_control(writer: &Mutex<OpenDisplayStream>, payload: &[u8]) -> Result<()> {
    let mut g = writer.lock().map_err(|_| anyhow!("stream mutex poisoned"))?;
    write_control_frame(&mut *g, payload)
}

fn send_tcp_video(
    writer: &Mutex<OpenDisplayStream>,
    annex_b: &[u8],
    cap_ms: u64,
    snd_ms: u64,
) -> Result<()> {
    let mut g = writer.lock().map_err(|_| anyhow!("stream mutex poisoned"))?;
    write_video_frame(&mut *g, annex_b, Some(cap_ms), Some(snd_ms))
}

#[allow(clippy::too_many_arguments)]
fn start_capture_with_hevc_fallback(
    registry: &SessionRegistry,
    hello: &ReceiverHello,
    prefer_hevc: bool,
    hevc_failed: &mut bool,
    target: &str,
    device_label: &str,
    serial_seed: &str,
) -> Result<(
    Box<dyn CaptureHandle>,
    crate::platform::FrameReceiver,
    NegotiatedStreamPlan,
)> {
    let vs = registry.video_settings();
    let caps = registry.capabilities();
    let mut policy = StreamNegotiationPolicy {
        sender_supports_hevc: caps.hardware_hevc,
        prefer_hevc,
        hevc_failed_this_session: *hevc_failed,
        max_fps: vs.fps.max(60),
        h264_max_edge_override: vs.max_pixel_edge,
    };
    let mut plan = negotiate_stream_plan(hello, &policy);
    let mode = if caps.virtual_display {
        CaptureMode::Extend
    } else {
        CaptureMode::Main
    };
    let build_params = |p: NegotiatedStreamPlan| CaptureParams {
        mode,
        display_id: 0,
        window_id: 0,
        capture_rect: registry.config().capture_rect,
        width: p.logical_width,
        height: p.logical_height,
        hidpi: p.hidpi,
        max_pixel_edge: p.encode_width.max(p.encode_height),
        fps: p.fps,
        bitrate_mbps: vs.bitrate_mbps.max(16),
        encoder: registry.config().encoder.clone(),
        ffmpeg_path: registry.ffmpeg_path(),
        show_cursor: false, // OpenDisplay renders cursor via control/UDP channel
        client_name: format!("OpenDisplay ({device_label})"),
        display_serial: stable_od_display_serial(serial_seed),
        all_intra: registry.config().all_intra,
        start_paused: false,
        codec: p.codec,
    };

    match registry.backend().start_capture(&build_params(plan)) {
        Ok((h, rx)) => Ok((h, rx, plan)),
        Err(err) if plan.codec == VideoCodec::Hevc => {
            // Spec section 6.5: if hardware HEVC fails, fall back to H.264 for the rest of this session.
            *hevc_failed = true;
            crate::metrics::inc_opendisplay_hevc_fallback();
            let reason_s = format!("{err:#}");
            crate::log_events::emit(crate::log_events::LogEvent::OpenDisplayHevcFallbackH264 {
                target: crate::log_events::Sensitive(target),
                reason: crate::log_events::Scrubbed(&reason_s),
            });
            policy.hevc_failed_this_session = true;
            plan = negotiate_stream_plan(hello, &policy);
            let (h, rx) = registry
                .backend()
                .start_capture(&build_params(plan))
                .context("OpenDisplay H.264 fallback capture start failed")?;
            Ok((h, rx, plan))
        }
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_session_loop(
    session_id: u64,
    mut stream: OpenDisplayStream,
    target: String,
    is_usb: bool,
    registry: Arc<SessionRegistry>,
    prefer_hevc: bool,
    udp_cursor_policy: bool,
    stop: Arc<AtomicBool>,
    meta: Arc<Mutex<OpenDisplaySessionMeta>>,
) -> &'static str {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    // 1. Wait for initial `hello` (spec section 6.1 & 9: receiver sends `hello` first).
    let hello_deadline = Instant::now() + INITIAL_HELLO_TIMEOUT;
    let initial_hello = loop {
        if stop.load(Ordering::Acquire) {
            return "user";
        }
        if Instant::now() >= hello_deadline {
            crate::log_events::emit(crate::log_events::LogEvent::OpenDisplaySilenceTimeout {
                target: crate::log_events::Sensitive(&target),
                timeout_secs: crate::log_events::Public(INITIAL_HELLO_TIMEOUT.as_secs()),
            });
            return "silence_timeout";
        }
        match read_receiver_frame(&mut stream, Duration::from_secs(3)) {
            Ok(Some(bytes)) => match decode_receiver_message(&bytes) {
                Ok(Some(ReceiverMessage::Hello(h))) => break h,
                Ok(Some(ReceiverMessage::Closing)) => return "closing",
                Ok(Some(ReceiverMessage::Sleeping)) => return "sleeping",
                Ok(_) => continue,
                Err(e) => {
                    let s = format!("{e:#}");
                    crate::log_events::emit(
                        crate::log_events::LogEvent::OpenDisplayProtocolError {
                            reason: crate::log_events::Public("initial_hello_decode"),
                            err: crate::log_events::Scrubbed(&s),
                        },
                    );
                    return "protocol_error";
                }
            },
            Ok(None) => return "io_error",
            Err(e) => {
                if let Some(ioe) = e.downcast_ref::<io::Error>() {
                    if matches!(ioe.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) {
                        continue;
                    }
                }
                let s = format!("{e:#}");
                crate::log_events::emit(crate::log_events::LogEvent::OpenDisplayProtocolError {
                    reason: crate::log_events::Public("initial_hello_read"),
                    err: crate::log_events::Scrubbed(&s),
                });
                return "protocol_error";
            }
        }
    };

    let peer_ip = stream.peer_ip();
    let writer_stream = match stream.try_clone() {
        Ok(s) => Arc::new(Mutex::new(s)),
        Err(_) => return "io_error",
    };

    // 2. Reply `welcome` (pv 3, min 1).
    let welcome_bytes = encode_welcome(OPENDISPLAY_PROTOCOL_VERSION, OPENDISPLAY_MIN_RECEIVER_PV);
    if send_tcp_control(&writer_stream, &welcome_bytes).is_err() {
        return "io_error";
    }
    if initial_hello.pv < OPENDISPLAY_MIN_RECEIVER_PV {
        let upd = encode_update_required(
            "ios",
            "https://opendisplay.app",
            "Receiver protocol version is below minimum supported version.",
        );
        let _ = send_tcp_control(&writer_stream, &upd);
    }

    let device_label = initial_hello
        .device
        .clone()
        .unwrap_or_else(|| "OpenDisplay".to_string());
    let serial_seed = initial_hello
        .id
        .clone()
        .unwrap_or_else(|| target.clone());

    let mut hevc_failed = false;
    let (cap_handle, mut frame_rx, mut plan) = match start_capture_with_hevc_fallback(
        &registry,
        &initial_hello,
        prefer_hevc,
        &mut hevc_failed,
        &target,
        &device_label,
        &serial_seed,
    ) {
        Ok(v) => v,
        Err(e) => {
            warn!("[opendisplay#{session_id}] failed to start capture: {e:#}");
            return "io_error";
        }
    };

    // 3. Send `streamConfig` BEFORE the first video frame (spec section 5 & 6.2).
    let cfg_bytes = encode_stream_config(plan.codec, plan.encode_width, plan.encode_height, plan.fps);
    if send_tcp_control(&writer_stream, &cfg_bytes).is_err() {
        return "io_error";
    }
    cap_handle.request_keyframe();

    // Shared UDP cursor state + capture handle + dynamic dimension tracking for reader thread.
    let udp_tracker = Arc::new(Mutex::new(UdpCursorTracker::new(is_usb, udp_cursor_policy)));
    let udp_socket: Arc<Mutex<Option<(UdpSocket, SocketAddr)>>> = Arc::new(Mutex::new(None));
    let configure_udp_socket = |port_opt: Option<u16>,
                                tracker_arc: &Arc<Mutex<UdpCursorTracker>>,
                                sock_arc: &Arc<Mutex<Option<(UdpSocket, SocketAddr)>>>| {
        let now = Instant::now();
        let chosen = tracker_arc
            .lock()
            .unwrap()
            .on_hello_cursor_port(port_opt, now);
        let mut sg = sock_arc.lock().unwrap();
        *sg = None;
        if let (Some(port), Some(ip)) = (chosen, peer_ip) {
            let bind_addr: SocketAddr = if ip.is_ipv6() {
                SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0, 0, 0, 0], 0))
            };
            if let Ok(sock) = UdpSocket::bind(bind_addr) {
                let _ = sock.set_nonblocking(true);
                *sg = Some((sock, SocketAddr::new(ip, port)));
            } else if tracker_arc.lock().unwrap().on_udp_error() {
                crate::metrics::inc_opendisplay_udp_cursor_fallback();
                crate::log_events::emit(
                    crate::log_events::LogEvent::OpenDisplayUdpCursorFallbackTcp {
                        target: crate::log_events::Sensitive(&target),
                        reason: crate::log_events::Public("udp_bind_failed"),
                    },
                );
            }
        }
    };
    configure_udp_socket(initial_hello.cursor_port, &udp_tracker, &udp_socket);

    if let Ok(mut m) = meta.lock() {
        m.device_name = device_label.clone();
        m.device_id = initial_hello.id.clone();
        m.receiver_pv = initial_hello.pv;
        m.codec = plan.codec;
        m.width = plan.encode_width;
        m.height = plan.encode_height;
        m.logical_width = plan.logical_width;
        m.logical_height = plan.logical_height;
        m.fps = plan.fps;
        m.udp_cursor_state = udp_tracker.lock().unwrap().state();
        m.udp_cursor_port = udp_tracker.lock().unwrap().udp_port();
    }
    registry.notify_lifecycle_wakeup();

    info!(
        "[opendisplay#{session_id}] session started ({}, pv={}, codec={}, {}x{}@{}fps, udp_cursor={})",
        if is_usb { "usb" } else { "wifi" },
        initial_hello.pv,
        plan.codec.as_str(),
        plan.encode_width,
        plan.encode_height,
        plan.fps,
        udp_tracker.lock().unwrap().state().as_str(),
    );

    // Shared state between reader thread and writer/video loop.
    let shared_cap: Arc<Mutex<Box<dyn CaptureHandle>>> = Arc::new(Mutex::new(cap_handle));
    let pending_rehello: Arc<Mutex<Option<(ReceiverHello, Instant)>>> = Arc::new(Mutex::new(None));
    let last_rx_ms = Arc::new(AtomicU64::new(unix_now_ms()));
    let cur_enc_w = Arc::new(AtomicU32::new(plan.encode_width));
    let cur_enc_h = Arc::new(AtomicU32::new(plan.encode_height));
    let reader_exit_reason: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));

    // Spawn dedicated reader thread to process control messages (ping/pong, input, kf, cursorAck, re-hello).
    let reader_stop = stop.clone();
    let reader_writer = writer_stream.clone();
    let reader_cap = shared_cap.clone();
    let reader_rehello = pending_rehello.clone();
    let reader_last_rx = last_rx_ms.clone();
    let reader_udp = udp_tracker.clone();
    let reader_meta = meta.clone();
    let reader_reg = registry.clone();
    let reader_w = cur_enc_w.clone();
    let reader_h = cur_enc_h.clone();
    let reader_reason = reader_exit_reason.clone();
    let reader_join = thread::spawn(move || {
        let mut logged_unknown: HashSet<String> = HashSet::new();
        let mut touch_down = false;
        while !reader_stop.load(Ordering::Acquire) {
            match read_receiver_frame(&mut stream, Duration::from_secs(3)) {
                Ok(Some(bytes)) => {
                    reader_last_rx.store(unix_now_ms(), Ordering::Release);
                    let parsed = match decode_receiver_message(&bytes) {
                        Ok(Some(m)) => m,
                        Ok(None) => continue,
                        Err(e) => {
                            let s = format!("{e:#}");
                            crate::log_events::emit(
                                crate::log_events::LogEvent::OpenDisplayProtocolError {
                                    reason: crate::log_events::Public("control_decode"),
                                    err: crate::log_events::Scrubbed(&s),
                                },
                            );
                            continue;
                        }
                    };
                    match parsed {
                        ReceiverMessage::Hello(h) => {
                            // Spec 6.1: reply to every hello with a fresh welcome and debounce display rebuild.
                            let w_bytes = encode_welcome(
                                OPENDISPLAY_PROTOCOL_VERSION,
                                OPENDISPLAY_MIN_RECEIVER_PV,
                            );
                            if send_tcp_control(&reader_writer, &w_bytes).is_err() {
                                *reader_reason.lock().unwrap() = Some("io_error");
                                break;
                            }
                            *reader_rehello.lock().unwrap() = Some((h, Instant::now()));
                        }
                        ReceiverMessage::Ping { t } => {
                            let mt = unix_now_ms();
                            let pong = encode_pong(t, mt);
                            if send_tcp_control(&reader_writer, &pong).is_err() {
                                *reader_reason.lock().unwrap() = Some("io_error");
                                break;
                            }
                        }
                        ReceiverMessage::CursorAck => {
                            if reader_udp.lock().unwrap().on_cursor_ack() {
                                if let Ok(mut m) = reader_meta.lock() {
                                    m.udp_cursor_state = UdpCursorState::Confirmed;
                                }
                                reader_reg.notify_lifecycle_wakeup();
                            }
                        }
                        ReceiverMessage::KeyframeRequest => {
                            if let Ok(cap) = reader_cap.lock() {
                                cap.request_keyframe();
                            }
                        }
                        ReceiverMessage::Touch { phase, x, y, .. } => {
                            if !reader_reg.is_input_allowed()
                                || reader_reg.is_host_lock_enforced()
                            {
                                continue;
                            }
                            let vw = reader_w.load(Ordering::Acquire).max(1) as f64;
                            let vh = reader_h.load(Ordering::Acquire).max(1) as f64;
                            let px = x * vw;
                            let py = y * vh;
                            let ev = match phase {
                                TouchPhase::Began => {
                                    touch_down = true;
                                    InputEvent::MouseDown {
                                        x: px,
                                        y: py,
                                        right_click: false,
                                        tap_count: 1,
                                    }
                                }
                                TouchPhase::Moved => {
                                    if touch_down {
                                        InputEvent::MouseDragged { x: px, y: py }
                                    } else {
                                        InputEvent::MouseMoved { x: px, y: py }
                                    }
                                }
                                TouchPhase::Ended | TouchPhase::Cancelled => {
                                    touch_down = false;
                                    InputEvent::MouseUp {
                                        x: px,
                                        y: py,
                                        double_click: false,
                                    }
                                }
                            };
                            let sidecar = reader_reg.is_sidecar_touch();
                            if let Ok(cap) = reader_cap.lock() {
                                let _ = cap.inject_input_with_sidecar_touch(&ev, sidecar);
                            }
                        }
                        ReceiverMessage::Scroll { dx, dy } => {
                            if !reader_reg.is_input_allowed()
                                || reader_reg.is_host_lock_enforced()
                            {
                                continue;
                            }
                            let sidecar = reader_reg.is_sidecar_touch();
                            if let Ok(cap) = reader_cap.lock() {
                                let _ = cap.inject_input_with_sidecar_touch(
                                    &InputEvent::Scroll { dx, dy },
                                    sidecar,
                                );
                            }
                        }
                        ReceiverMessage::Pencil {
                            phase,
                            x,
                            y,
                            pressure,
                            azimuth,
                            altitude,
                            rotation,
                            ..
                        } => {
                            if !reader_reg.is_input_allowed()
                                || reader_reg.is_host_lock_enforced()
                            {
                                continue;
                            }
                            crate::metrics::inc_opendisplay_pencil_event();
                            if let Ok(mut m) = reader_meta.lock() {
                                m.pencil_events = m.pencil_events.saturating_add(1);
                            }
                            let vw = reader_w.load(Ordering::Acquire).max(1) as f64;
                            let vh = reader_h.load(Ordering::Acquire).max(1) as f64;
                            let sp = match phase {
                                PencilPhase::Down => StylusPhase::Down,
                                PencilPhase::Move => StylusPhase::Move,
                                PencilPhase::Up => StylusPhase::Up,
                                PencilPhase::Hover => StylusPhase::Hover,
                            };
                            let ev = InputEvent::Stylus {
                                phase: sp,
                                x: x * vw,
                                y: y * vh,
                                pressure,
                                azimuth,
                                altitude,
                                rotation,
                            };
                            let sidecar = reader_reg.is_sidecar_touch();
                            if let Ok(cap) = reader_cap.lock() {
                                let _ = cap.inject_input_with_sidecar_touch(&ev, sidecar);
                            }
                        }
                        ReceiverMessage::Proximity { entering, x, y } => {
                            if !reader_reg.is_input_allowed()
                                || reader_reg.is_host_lock_enforced()
                            {
                                continue;
                            }
                            let vw = reader_w.load(Ordering::Acquire).max(1) as f64;
                            let vh = reader_h.load(Ordering::Acquire).max(1) as f64;
                            if let Ok(cap) = reader_cap.lock() {
                                let _ = cap.inject_input(&InputEvent::StylusProximity {
                                    entering,
                                    x: x * vw,
                                    y: y * vh,
                                });
                            }
                        }
                        ReceiverMessage::Stats(val) => {
                            if let Some(rtt) = val.get("rtt").and_then(|v| v.as_f64()) {
                                if rtt.is_finite() && (0.0..5000.0).contains(&rtt) {
                                    crate::metrics::observe_opendisplay_ping_rtt_ms(rtt);
                                    if let Ok(mut m) = reader_meta.lock() {
                                        m.rtt_ms = Some(rtt.round() as u32);
                                    }
                                }
                            }
                            debug!("[opendisplay#{session_id}] receiver stats received");
                        }
                        ReceiverMessage::Sleeping => {
                            *reader_reason.lock().unwrap() = Some("sleeping");
                            break;
                        }
                        ReceiverMessage::Closing => {
                            *reader_reason.lock().unwrap() = Some("closing");
                            break;
                        }
                        ReceiverMessage::Unknown(t) => {
                            if logged_unknown.insert(t.clone()) {
                                debug!(
                                    "[opendisplay#{session_id}] ignoring unknown receiver control type={t}"
                                );
                            }
                        }
                    }
                }
                Ok(None) => {
                    *reader_reason.lock().unwrap() = Some("io_error");
                    break;
                }
                Err(e) => {
                    if let Some(ioe) = e.downcast_ref::<io::Error>() {
                        if matches!(ioe.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
                        {
                            continue;
                        }
                    }
                    let s = format!("{e:#}");
                    if !reader_stop.load(Ordering::Acquire) {
                        crate::log_events::emit(
                            crate::log_events::LogEvent::OpenDisplayProtocolError {
                                reason: crate::log_events::Public("frame_read"),
                                err: crate::log_events::Scrubbed(&s),
                            },
                        );
                    }
                    *reader_reason.lock().unwrap() = Some("protocol_error");
                    break;
                }
            }
        }
    });

    // Main video + cursor + sender ping loop.
    let mut last_ping_sent = Instant::now();
    let mut last_cursor_poll = Instant::now();
    let mut last_cursor_pos: Option<(u32, u32, bool)> = None;
    let mut last_cursor_hash: u64 = 0;
    let mut awaiting_first_idr = true;
    let mut exit_reason: &'static str = "user";

    while !stop.load(Ordering::Acquire) {
        if let Some(r) = *reader_exit_reason.lock().unwrap() {
            exit_reason = r;
            break;
        }
        if registry.is_ipad_lock_disconnect_blocking() {
            exit_reason = "user";
            break;
        }
        // Check receiver silence watchdog (spec section 8.2: > 5s silence -> dead link).
        let now_ms = unix_now_ms();
        let rx_ms = last_rx_ms.load(Ordering::Acquire);
        if now_ms.saturating_sub(rx_ms) >= RECEIVER_SILENCE_TIMEOUT.as_millis() as u64 {
            crate::log_events::emit(crate::log_events::LogEvent::OpenDisplaySilenceTimeout {
                target: crate::log_events::Sensitive(&target),
                timeout_secs: crate::log_events::Public(RECEIVER_SILENCE_TIMEOUT.as_secs()),
            });
            exit_reason = "silence_timeout";
            break;
        }

        // Check debounced re-hello (rotation / resize / cursorPort change).
        let ready_rehello = {
            let mut g = pending_rehello.lock().unwrap();
            if let Some((_, ts)) = g.as_ref() {
                if ts.elapsed() >= Duration::from_millis(30) {
                    g.take().map(|(h, _)| h)
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(next_hello) = ready_rehello {
            configure_udp_socket(next_hello.cursor_port, &udp_tracker, &udp_socket);
            let vs = registry.video_settings();
            let caps = registry.capabilities();
            let next_policy = StreamNegotiationPolicy {
                sender_supports_hevc: caps.hardware_hevc,
                prefer_hevc,
                hevc_failed_this_session: hevc_failed,
                max_fps: vs.fps.max(60),
                h264_max_edge_override: vs.max_pixel_edge,
            };
            let next_plan = negotiate_stream_plan(&next_hello, &next_policy);
            if next_plan != plan {
                if let Ok((new_cap, new_rx, applied_plan)) = start_capture_with_hevc_fallback(
                    &registry,
                    &next_hello,
                    prefer_hevc,
                    &mut hevc_failed,
                    &target,
                    &device_label,
                    &serial_seed,
                ) {
                    plan = applied_plan;
                    cur_enc_w.store(plan.encode_width, Ordering::Release);
                    cur_enc_h.store(plan.encode_height, Ordering::Release);
                    *shared_cap.lock().unwrap() = new_cap;
                    frame_rx = new_rx;
                    awaiting_first_idr = true;
                    let cfg = encode_stream_config(
                        plan.codec,
                        plan.encode_width,
                        plan.encode_height,
                        plan.fps,
                    );
                    if send_tcp_control(&writer_stream, &cfg).is_err() {
                        exit_reason = "io_error";
                        break;
                    }
                    shared_cap.lock().unwrap().request_keyframe();
                }
            }
            if let Ok(mut m) = meta.lock() {
                m.codec = plan.codec;
                m.width = plan.encode_width;
                m.height = plan.encode_height;
                m.logical_width = plan.logical_width;
                m.logical_height = plan.logical_height;
                m.fps = plan.fps;
                m.udp_cursor_state = udp_tracker.lock().unwrap().state();
                m.udp_cursor_port = udp_tracker.lock().unwrap().udp_port();
            }
        }

        // Send 2s sender liveness ping (spec section 8.2).
        if last_ping_sent.elapsed() >= SENDER_PING_INTERVAL {
            let ping = encode_sender_ping(&SenderPingStats {
                enc_drops: Some(0),
                net_drops: Some(0),
                pending: Some(0),
                cap_fps: Some(plan.fps),
            });
            if send_tcp_control(&writer_stream, &ping).is_err() {
                exit_reason = "io_error";
                break;
            }
            last_ping_sent = Instant::now();
        }

        // Cursor polling & UDP/TCP side-channel delivery (suppressed while host screen is locked).
        if last_cursor_poll.elapsed() >= CURSOR_POLL_INTERVAL && !registry.is_host_lock_enforced() {
            last_cursor_poll = Instant::now();
            let (cur_state, sprite_opt) = {
                if let Ok(cap) = shared_cap.lock() {
                    (
                        cap.query_cursor(),
                        cap.cursor_sprite_if_changed(&mut last_cursor_hash),
                    )
                } else {
                    (None, None)
                }
            };
            if let Some(sprite) = sprite_opt {
                if sprite.png.len() <= MAX_CURSOR_PNG_BYTES {
                    let nw = (sprite.width as f64) / (plan.logical_width.max(1) as f64);
                    let nh = (sprite.height as f64) / (plan.logical_height.max(1) as f64);
                    let ax = (sprite.hot_x as f64) / (sprite.width.max(1) as f64);
                    let ay = (sprite.hot_y as f64) / (sprite.height.max(1) as f64);
                    if let Ok(img_msg) = encode_cursor_img(nw, nh, ax, ay, &sprite.png) {
                        if send_tcp_control(&writer_stream, &img_msg).is_err() {
                            exit_reason = "io_error";
                            break;
                        }
                    }
                }
            }
            if let Some(cs) = cur_state {
                let tuple = (cs.x, cs.y, cs.visible);
                if last_cursor_pos != Some(tuple)
                    || udp_tracker.lock().unwrap().state() == UdpCursorState::Probing
                {
                    last_cursor_pos = Some(tuple);
                    let (delivery, timed_out) = udp_tracker
                        .lock()
                        .unwrap()
                        .next_cursor_delivery(Instant::now());
                    if timed_out {
                        crate::metrics::inc_opendisplay_udp_cursor_fallback();
                        crate::log_events::emit(
                            crate::log_events::LogEvent::OpenDisplayUdpCursorFallbackTcp {
                                target: crate::log_events::Sensitive(&target),
                                reason: crate::log_events::Public("ack_timeout"),
                            },
                        );
                        if let Ok(mut m) = meta.lock() {
                            m.udp_cursor_state = UdpCursorState::FallbackTcp;
                        }
                    }
                    let vw = plan.encode_width.max(1) as f64;
                    let vh = plan.encode_height.max(1) as f64;
                    let nx = (cs.x as f64 / vw).clamp(0.0, 1.0);
                    let ny = (cs.y as f64 / vh).clamp(0.0, 1.0);
                    let payload = encode_cursor(
                        Some(nx),
                        Some(ny),
                        cs.visible,
                        Some(delivery.seq),
                    );
                    if delivery.send_udp {
                        let udp_err = {
                            let sg = udp_socket.lock().unwrap();
                            if let Some((ref sock, addr)) = *sg {
                                match sock.send_to(&payload, addr) {
                                    Ok(_) => {
                                        crate::metrics::inc_opendisplay_udp_cursor_packet(
                                            delivery.state == UdpCursorState::Confirmed,
                                        );
                                        false
                                    }
                                    Err(_) => true,
                                }
                            } else {
                                true
                            }
                        };
                        if udp_err && udp_tracker.lock().unwrap().on_udp_error() {
                            crate::metrics::inc_opendisplay_udp_cursor_fallback();
                            crate::log_events::emit(
                                crate::log_events::LogEvent::OpenDisplayUdpCursorFallbackTcp {
                                    target: crate::log_events::Sensitive(&target),
                                    reason: crate::log_events::Public("udp_send_error"),
                                },
                            );
                            if let Ok(mut m) = meta.lock() {
                                m.udp_cursor_state = UdpCursorState::FallbackTcp;
                            }
                            if !delivery.send_tcp
                                && send_tcp_control(&writer_stream, &payload).is_err()
                            {
                                exit_reason = "io_error";
                                break;
                            }
                        }
                    }
                    if delivery.send_tcp && send_tcp_control(&writer_stream, &payload).is_err() {
                        exit_reason = "io_error";
                        break;
                    }
                }
            }
        }

        // Wait briefly for the next encoded video frame.
        match frame_rx.recv_timeout(Duration::from_millis(20)) {
            Ok(frame) => {
                if registry.is_host_lock_enforced() {
                    continue;
                }
                if awaiting_first_idr && !frame.is_keyframe {
                    shared_cap.lock().unwrap().request_keyframe();
                    continue;
                }
                let cap_ms = unix_now_ms();
                let snd_ms = unix_now_ms();
                if send_tcp_video(&writer_stream, &frame.annex_b, cap_ms, snd_ms).is_err() {
                    exit_reason = "io_error";
                    break;
                }
                if frame.is_keyframe {
                    awaiting_first_idr = false;
                }
                crate::metrics::inc_opendisplay_frame_sent(plan.codec, frame.is_keyframe);
                if let Ok(mut m) = meta.lock() {
                    m.frames_sent = m.frames_sent.saturating_add(1);
                    if frame.is_keyframe {
                        m.keyframes_sent = m.keyframes_sent.saturating_add(1);
                    }
                }
            }
            Err(RecvFrameError::Timeout) => {}
            Err(RecvFrameError::Disconnected) => {
                exit_reason = "io_error";
                break;
            }
        }
    }

    stop.store(true, Ordering::SeqCst);
    if let Ok(s) = writer_stream.lock() {
        s.shutdown(Shutdown::Both);
    }
    let _ = reader_join.join();
    if let Ok(mut cap) = shared_cap.lock() {
        cap.stop();
    }
    info!("[opendisplay#{session_id}] session ended (reason={exit_reason})");
    exit_reason
}
